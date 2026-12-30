//! Transactions that spend on-chain contract outputs together with the operator.
//!
//! A contract output on Bitcoin, such as the lockup of a unified HTLC on
//! [`crate::unified_htlc::Rail::Bitcoin`], can be spent through its collaborative leaves without
//! waiting for a CSV: everyone else signs a PSBT, and the operator adds its signature and
//! broadcasts the transaction (arkd's `SubmitOnchainTx`, v0.9.28 or later).
//!
//! The PSBT must not contain finalized inputs. The operator finalizes all of them itself, and takes
//! an input that only has a final witness for an unsigned one.

use crate::contract::CovenantSigner;
use crate::contract::SpendSelection;
use crate::intent::encode_witness;
use crate::intent::taptree::TapTree;
use crate::introspector::packet::IntrospectorEntry;
use crate::introspector::packet::Packet;
use crate::renew::reveal_arkade_tweaks;
use crate::unilateral_exit::highest_lock_time;
use crate::Error;
use crate::ErrorContext;
use crate::VTXO_CONDITION_KEY;
use crate::VTXO_TAPROOT_KEY;
use bitcoin::absolute::LockTime;
use bitcoin::ecdsa;
use bitcoin::hashes::Hash;
use bitcoin::psbt;
use bitcoin::secp256k1;
use bitcoin::secp256k1::schnorr;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::sighash::Prevouts;
use bitcoin::sighash::SighashCache;
use bitcoin::taproot;
use bitcoin::transaction;
use bitcoin::Amount;
use bitcoin::OutPoint;
use bitcoin::Psbt;
use bitcoin::PublicKey;
use bitcoin::ScriptBuf;
use bitcoin::Sequence;
use bitcoin::TapLeafHash;
use bitcoin::TapSighashType;
use bitcoin::Transaction;
use bitcoin::TxIn;
use bitcoin::TxOut;
use bitcoin::Witness;
use bitcoin::XOnlyPublicKey;
use std::iter;

/// An on-chain contract output to spend through a collaborative leaf.
#[derive(Debug, Clone)]
pub struct CosignInput {
    pub outpoint: OutPoint,
    pub witness_utxo: TxOut,
    pub selection: SpendSelection,
    /// Every leaf of the output's taptree, in tree order.
    pub tapscripts: Vec<ScriptBuf>,
}

/// Coins that pay the miner fee on top of the contract inputs.
#[derive(Debug, Clone)]
pub struct FeeFunding {
    pub inputs: Vec<(OutPoint, TxOut)>,
    pub change: TxOut,
}

/// Build the unsigned PSBT that drains `inputs` to `payout`.
///
/// The contract inputs come first, in order, then those of `funding`. The payout is output 0, which
/// is where a covenant leaf on input 0 looks for it. A covenant can thus only be spent on its own.
///
/// Whatever the outputs don't pay out is the miner fee.
pub fn build_cosign_psbt(
    inputs: &[CosignInput],
    payout: TxOut,
    funding: Option<&FeeFunding>,
) -> Result<Psbt, Error> {
    if inputs.is_empty() {
        return Err(Error::transaction(
            "cannot create transaction without inputs",
        ));
    }

    // The operator doesn't check for dust before it signs, so its broadcast would fail.
    for output in iter::once(&payout).chain(funding.map(|f| &f.change)) {
        let dust = output.script_pubkey.minimal_non_dust();
        if output.value < dust {
            return Err(Error::transaction(format!(
                "output amount {} is below dust ({dust})",
                output.value
            )));
        }
    }

    let covenant = inputs
        .iter()
        .find_map(|input| input.selection.arkade_script.as_ref().map(|s| (input, s)));
    if let Some((input, _)) = covenant {
        if inputs.len() > 1 {
            return Err(Error::transaction(
                "a covenant leaf can only be spent on its own, one output per transaction",
            ));
        }
        if input.selection.covenant_signer != CovenantSigner::Operator {
            return Err(Error::transaction(
                "the operator doesn't sign this covenant leaf",
            ));
        }
    }

    let funding_inputs = funding.map(|f| f.inputs.as_slice()).unwrap_or_default();
    let prevouts = inputs
        .iter()
        .map(|input| (input.outpoint, input.witness_utxo.clone()))
        .chain(funding_inputs.iter().cloned())
        .collect::<Vec<_>>();

    let mut output = vec![payout];
    if let Some((_, arkade_script)) = covenant {
        let packet = Packet::new(vec![IntrospectorEntry {
            vin: 0,
            script: arkade_script.clone(),
            witness: Witness::default(),
        }])
        .and_then(|packet| packet.to_txout())
        .map_err(Error::ad_hoc)
        .context("failed to encode the Arkade Script packet")?;
        output.push(packet);
    }
    output.extend(funding.map(|f| f.change.clone()));

    let total_in = checked_sum(prevouts.iter().map(|(_, prevout)| prevout.value))?;
    let total_out = checked_sum(output.iter().map(|output| output.value))?;
    if total_out > total_in {
        return Err(Error::transaction(format!(
            "outputs ({total_out}) exceed the inputs ({total_in})"
        )));
    }

    let lock_time = highest_lock_time(inputs.iter().map(|input| &input.selection))?;
    let default_sequence = if lock_time == LockTime::ZERO {
        Sequence::MAX
    } else {
        Sequence::ENABLE_LOCKTIME_NO_RBF
    };

    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: transaction::Version::TWO,
        lock_time,
        input: prevouts
            .iter()
            .enumerate()
            .map(|(i, (outpoint, _))| TxIn {
                previous_output: *outpoint,
                sequence: inputs.get(i).map_or(default_sequence, |input| {
                    input.selection.resolved_sequence(default_sequence)
                }),
                ..Default::default()
            })
            .collect(),
        output,
    })
    .map_err(Error::transaction)?;

    for (psbt_input, (_, prevout)) in psbt.inputs.iter_mut().zip(&prevouts) {
        psbt_input.witness_utxo = Some(prevout.clone());
    }

    for (psbt_input, input) in psbt.inputs.iter_mut().zip(inputs) {
        let (script, control_block) = input.selection.spend_info();
        let leaf_version = control_block.leaf_version;
        psbt_input
            .tap_scripts
            .insert(control_block, (script, leaf_version));
        psbt_input.sighash_type = Some(TapSighashType::Default.into());

        let taptree = TapTree(input.tapscripts.clone())
            .encode()
            .map_err(Error::ad_hoc)
            .context("failed to encode taptree")?;
        psbt_input
            .unknown
            .insert(ark_field(&VTXO_TAPROOT_KEY), taptree);

        if !input.selection.extra_witness.is_empty() {
            psbt_input.unknown.insert(
                ark_field(&VTXO_CONDITION_KEY),
                encode_witness(&input.selection.extra_witness),
            );
        }
        reveal_arkade_tweaks(psbt_input, &input.selection.arkade_tweaks);
    }

    Ok(psbt)
}

/// Sign the first `inputs` inputs of a PSBT from [`build_cosign_psbt`], the contract ones.
///
/// `sign_fn` returns a signature for every key of the leaf except the operator's. Each contract
/// input must have exactly one spend leaf.
pub fn sign_cosign_psbt<S>(psbt: &mut Psbt, inputs: usize, sign_fn: S) -> Result<(), Error>
where
    S: Fn(
        &mut psbt::Input,
        secp256k1::Message,
    ) -> Result<Vec<(schnorr::Signature, XOnlyPublicKey)>, Error>,
{
    let prevouts = psbt
        .inputs
        .iter()
        .enumerate()
        .map(|(i, input)| {
            input
                .witness_utxo
                .clone()
                .ok_or_else(|| Error::ad_hoc(format!("missing witness UTXO for input {i}")))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let secp = Secp256k1::verification_only();
    for (i, input) in psbt.inputs.iter_mut().take(inputs).enumerate() {
        let mut leaves = input.tap_scripts.values();
        let (Some((script, leaf_version)), None) = (leaves.next(), leaves.next()) else {
            return Err(Error::ad_hoc(format!(
                "input {i} must have exactly one spend leaf"
            )));
        };
        let leaf_hash = TapLeafHash::from_script(script, *leaf_version);

        let sighash = SighashCache::new(&psbt.unsigned_tx)
            .taproot_script_spend_signature_hash(
                i,
                &Prevouts::All(&prevouts),
                leaf_hash,
                TapSighashType::Default,
            )
            .map_err(Error::crypto)?;
        let msg = secp256k1::Message::from_digest(sighash.to_raw_hash().to_byte_array());

        for (signature, pk) in sign_fn(input, msg)? {
            secp.verify_schnorr(&signature, &msg, &pk)
                .map_err(Error::crypto)
                .with_context(|| format!("invalid signature by {pk} for input {i}"))?;

            input.tap_script_sigs.insert(
                (pk, leaf_hash),
                taproot::Signature {
                    signature,
                    sighash_type: TapSighashType::Default,
                },
            );
        }
    }

    Ok(())
}

/// Turn the final witness of a wallet's input back into a signature, since the operator only takes
/// unfinalized inputs. Does nothing if the input is signed but not finalized.
///
/// Supports P2TR key-path and P2WPKH inputs, the kinds a BIP-86 or BIP-84 wallet spends.
pub fn unfinalize_wallet_input(input: &mut psbt::Input) -> Result<(), Error> {
    let Some(witness) = input.final_script_witness.take() else {
        if input.tap_key_sig.is_none() && input.partial_sigs.is_empty() {
            return Err(Error::ad_hoc("the wallet did not sign its input"));
        }
        return Ok(());
    };
    let script_pubkey = input
        .witness_utxo
        .as_ref()
        .map(|utxo| utxo.script_pubkey.clone())
        .ok_or_else(|| Error::ad_hoc("missing witness UTXO"))?;

    let items = witness.iter().collect::<Vec<_>>();
    match items.as_slice() {
        [sig] if script_pubkey.is_p2tr() => {
            input.tap_key_sig = Some(
                taproot::Signature::from_slice(sig)
                    .map_err(Error::crypto)
                    .context("invalid Taproot signature")?,
            );
        }
        [sig, pk] if script_pubkey.is_p2wpkh() => {
            let pk = PublicKey::from_slice(pk).map_err(Error::crypto)?;
            let sig = ecdsa::Signature::from_slice(sig)
                .map_err(Error::crypto)
                .context("invalid ECDSA signature")?;
            input.partial_sigs.insert(pk, sig);
        }
        _ => {
            return Err(Error::ad_hoc(
                "only P2TR key-path and P2WPKH wallet inputs can pay the fee",
            ))
        }
    }

    Ok(())
}

fn ark_field(key: &[u8]) -> psbt::raw::Key {
    psbt::raw::Key {
        type_value: 222,
        key: key.to_vec(),
    }
}

fn checked_sum(amounts: impl Iterator<Item = Amount>) -> Result<Amount, Error> {
    amounts
        .into_iter()
        .try_fold(Amount::ZERO, Amount::checked_add)
        .ok_or_else(|| Error::transaction("amounts overflow"))
}

#[cfg(test)]
mod tests;
