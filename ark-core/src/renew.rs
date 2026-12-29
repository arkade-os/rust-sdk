//! Renew covenant VTXOs into a new batch without the owner's key.
//!
//! A covenant VTXO can be spent through a leaf whose only required signature belongs to the
//! operator's signer key tweaked by an Arkade Script (`<OPERATOR_KEY:fn> OP_CHECKSIG`). arkd runs
//! that script against the intent proof and, if it passes, signs the proof and the forfeit
//! itself. Anyone can then renew the coin, e.g. an Executor or a keeper, while the owner is
//! offline.
//!
//! [`Renewal`] checks the coins and builds the register and delete proofs. Driving the batch is up
//! to the caller, typically with [`crate::batch_join::join_batch`].
//!
//! Unlike the ts-sdk helper, a leaf may name keys besides the operator's, as long as the caller
//! lists them and signs for them.

use crate::asset::packet;
use crate::extension;
use crate::intent;
use crate::intent::Intent;
use crate::intent::IntentMessage;
use crate::introspector::packet::IntrospectorEntry;
use crate::server::Asset;
use crate::Error;
use crate::ErrorContext;
use ark_script::tweak::arkade_script_hash;
use ark_script::tweak::compute_arkade_script_public_key;
use bitcoin::key::Keypair;
use bitcoin::key::Secp256k1;
use bitcoin::opcodes::all::OP_CHECKSIG;
use bitcoin::opcodes::all::OP_CHECKSIGADD;
use bitcoin::opcodes::all::OP_CHECKSIGVERIFY;
use bitcoin::opcodes::all::OP_CSV;
use bitcoin::psbt;
use bitcoin::script::Instruction;
use bitcoin::secp256k1;
use bitcoin::secp256k1::schnorr;
use bitcoin::taproot::ControlBlock;
use bitcoin::Amount;
use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use bitcoin::Sequence;
use bitcoin::TxOut;
use bitcoin::Witness;
use bitcoin::XOnlyPublicKey;
use std::collections::HashSet;

/// The PSBT input field revealing the hashes of the other Arkade Scripts that tweak the signer
/// key in an input's taptree, so that arkd accepts every leaf of it.
pub const ARKADE_TWEAK_KEY: &[u8] = b"arkadetweak";

/// The most Arkade Script hashes one [`ARKADE_TWEAK_KEY`] field can reveal.
pub const MAX_ARKADE_TWEAKS: usize = 16;

/// A covenant VTXO to renew, and the leaf to renew it through.
#[derive(Debug, Clone)]
pub struct CovenantVtxo {
    pub outpoint: OutPoint,
    pub amount: Amount,
    /// The VTXO's script, which the renewed output keeps.
    pub script_pubkey: ScriptBuf,
    /// Every leaf of the VTXO's taptree.
    pub tapscripts: Vec<ScriptBuf>,
    /// The leaf the renewal spends and its control block.
    pub leaf: (ScriptBuf, ControlBlock),
    /// The Arkade Script of the leaf's covenant: the operator's signer key is tweaked by its hash.
    pub arkade_script: ScriptBuf,
    /// The covenant's witness stack, empty for a covenant without inputs.
    pub arkade_witness: Witness,
    /// The leaf's condition witness, if the leaf needs one.
    pub condition_witness: Vec<Vec<u8>>,
    /// Hashes of the taptree's other Arkade Scripts, revealed so that arkd accepts the taptree.
    pub other_arkade_script_hashes: Vec<[u8; 32]>,
    /// Signer keys the leaf names besides the operator's, signed for by the caller.
    pub extra_signer_keys: Vec<XOnlyPublicKey>,
    pub assets: Vec<Asset>,
    pub is_swept: bool,
    /// When the VTXO was created and when it expires, in UNIX seconds: the operator's fee programs
    /// may price on them.
    pub created_at: i64,
    pub expires_at: i64,
    /// The most the covenant lets a renewal pay in fees. Zero for a covenant that tunnels the
    /// value of the coin unchanged.
    pub max_fee: Amount,
}

/// Renewal of one or more covenant VTXOs in one intent.
///
/// Proof input `k + 1` spends VTXO `k`, and proof output `k` is the renewed VTXO `k`: same script,
/// same assets, and its amount less its share of the fee.
#[derive(Debug, Clone)]
pub struct Renewal {
    vtxos: Vec<CovenantVtxo>,
    cosigner_kp: Keypair,
}

impl Renewal {
    /// Check the VTXOs to renew.
    ///
    /// `signer_pks` are the operator's signer keys, current and deprecated, which may sign the
    /// leaves themselves or tweaked by their Arkade Script. `cosigner_kp` co-signs the VTXO tree of
    /// the batch.
    pub fn new(
        signer_pks: &[XOnlyPublicKey],
        vtxos: Vec<CovenantVtxo>,
        cosigner_kp: Keypair,
    ) -> Result<Self, Error> {
        if vtxos.is_empty() {
            return Err(Error::ad_hoc("nothing to renew"));
        }

        let mut outpoints = HashSet::new();
        for vtxo in vtxos.iter() {
            if !outpoints.insert(vtxo.outpoint) {
                return Err(Error::ad_hoc(format!(
                    "VTXO {} listed twice",
                    vtxo.outpoint
                )));
            }

            check_vtxo(signer_pks, vtxo)
                .with_context(|| format!("cannot renew VTXO {}", vtxo.outpoint))?;
        }

        Ok(Self { vtxos, cosigner_kp })
    }

    pub fn vtxos(&self) -> &[CovenantVtxo] {
        &self.vtxos
    }

    pub fn cosigner_kp(&self) -> &Keypair {
        &self.cosigner_kp
    }

    /// The most the renewal may pay in fees: the sum of the VTXOs' `max_fee`.
    pub fn max_fee(&self) -> Amount {
        self.vtxos.iter().map(|v| v.max_fee).sum()
    }

    /// The event stream topics of the renewal: the VTXOs' outpoints and the cosigner key.
    pub fn topics(&self) -> Vec<String> {
        self.vtxos
            .iter()
            .map(|v| v.outpoint.to_string())
            .chain([self.cosigner_kp.public_key().to_string()])
            .collect()
    }

    /// The amount each renewed VTXO keeps if the renewal pays `fee`.
    ///
    /// The fee is taken from the VTXOs in order, from each at most its `max_fee`. Fails if `fee`
    /// exceeds [`Renewal::max_fee`].
    pub fn renewed_amounts(&self, fee: Amount) -> Result<Vec<Amount>, Error> {
        let max_fee = self.max_fee();
        if fee > max_fee {
            return Err(Error::ad_hoc(format!(
                "the operator charges {fee}, more than the covenants allow ({max_fee})"
            )));
        }

        let mut remaining = fee;
        let amounts = self
            .vtxos
            .iter()
            .map(|v| {
                let share = remaining.min(v.max_fee).min(v.amount);
                remaining -= share;
                v.amount - share
            })
            .collect::<Vec<_>>();

        if remaining > Amount::ZERO {
            return Err(Error::ad_hoc(format!(
                "the VTXOs cannot pay a fee of {fee}"
            )));
        }

        Ok(amounts)
    }

    /// The intent inputs of the renewal, to build its forfeits from.
    pub fn inputs(&self) -> Vec<intent::Input> {
        self.vtxos
            .iter()
            .map(|v| {
                let witness_utxo = TxOut {
                    value: v.amount,
                    script_pubkey: v.script_pubkey.clone(),
                };

                // The renewal leaf has no CSV, so the input needs no relative locktime.
                match v.condition_witness.is_empty() {
                    true => intent::Input::new(
                        v.outpoint,
                        Sequence::MAX,
                        None,
                        witness_utxo,
                        v.tapscripts.clone(),
                        v.leaf.clone(),
                        false,
                        v.is_swept,
                        v.assets.clone(),
                    ),
                    false => intent::Input::new_with_extra_witness(
                        v.outpoint,
                        Sequence::MAX,
                        None,
                        witness_utxo,
                        v.tapscripts.clone(),
                        v.leaf.clone(),
                        false,
                        v.is_swept,
                        v.assets.clone(),
                        v.condition_witness.clone(),
                    ),
                }
            })
            .collect()
    }

    /// The register and delete proofs of a renewal that pays `fee`.
    ///
    /// `sign_fn` signs proof inputs for the VTXOs' [`CovenantVtxo::extra_signer_keys`]; the
    /// operator signs for its own keys when the intent is registered. It must sign for every extra
    /// key: a proof missing one is refused here.
    ///
    /// The delete proof is built up front so that a renewal that fails after registering can
    /// always withdraw its intent.
    pub fn intents<F>(&self, fee: Amount, sign_fn: F) -> Result<RenewalIntents, Error>
    where
        F: Fn(
            &mut psbt::Input,
            secp256k1::Message,
        ) -> Result<Vec<(schnorr::Signature, XOnlyPublicKey)>, Error>,
    {
        let amounts = self.renewed_amounts(fee)?;

        let mut outputs = self
            .vtxos
            .iter()
            .zip(amounts.iter())
            .map(|(v, amount)| {
                intent::Output::Offchain(TxOut {
                    value: *amount,
                    script_pubkey: v.script_pubkey.clone(),
                })
            })
            .collect::<Vec<_>>();

        outputs.push(intent::Output::AssetPacket(self.extension_output()?));

        let register = self.signed_intent(
            outputs.clone(),
            IntentMessage::Register {
                onchain_output_indexes: vec![],
                valid_at: 0,
                expire_at: 0,
                own_cosigner_pks: vec![self.cosigner_kp.public_key()],
            },
            &sign_fn,
        )?;

        let delete =
            self.signed_intent(outputs, IntentMessage::Delete { expire_at: 0 }, &sign_fn)?;

        Ok(RenewalIntents { register, delete })
    }

    fn signed_intent<F>(
        &self,
        outputs: Vec<intent::Output>,
        message: IntentMessage,
        sign_fn: &F,
    ) -> Result<Intent, Error>
    where
        F: Fn(
            &mut psbt::Input,
            secp256k1::Message,
        ) -> Result<Vec<(schnorr::Signature, XOnlyPublicKey)>, Error>,
    {
        let mut intent = intent::make_intent(
            sign_fn,
            |_, _| Err(Error::ad_hoc("a renewal has no onchain inputs")),
            self.inputs(),
            outputs,
            message,
        )?;

        for (k, vtxo) in self.vtxos.iter().enumerate() {
            let input = &mut intent.proof.inputs[k + 1];

            for key in vtxo.extra_signer_keys.iter() {
                if !input.tap_script_sigs.keys().any(|(pk, _)| pk == key) {
                    return Err(Error::ad_hoc(format!(
                        "no signature for key {key} of VTXO {}",
                        vtxo.outpoint
                    )));
                }
            }

            reveal_arkade_tweaks(input, &vtxo.other_arkade_script_hashes);
        }

        Ok(intent)
    }

    /// The extension output of the proof: the Arkade Script of each VTXO and, if any VTXO holds
    /// assets, the packet that keeps them in its renewed VTXO.
    fn extension_output(&self) -> Result<TxOut, Error> {
        let mut packets = Vec::new();

        if let Some(assets) = self.asset_packet()? {
            packets.push((packet::ASSET_PACKET_TYPE, assets.encode()));
        }

        let entries = self
            .vtxos
            .iter()
            .enumerate()
            .map(|(k, v)| {
                let vin = u16::try_from(k + 1).map_err(|_| Error::ad_hoc("too many VTXOs"))?;

                Ok(IntrospectorEntry {
                    vin,
                    script: v.arkade_script.clone(),
                    witness: v.arkade_witness.clone(),
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;

        let emulator = crate::introspector::packet::Packet { entries }
            .encode()
            .map_err(Error::ad_hoc)
            .context("failed to encode the Arkade Script packet")?;
        packets.push((crate::introspector::packet::PACKET_TYPE, emulator));

        Ok(extension::extension_txout(
            packets.iter().map(|(t, p)| (*t, p.as_slice())),
        ))
    }

    /// An asset packet that moves the assets of proof input `k + 1` to output `k`.
    fn asset_packet(&self) -> Result<Option<packet::Packet>, Error> {
        let mut groups: Vec<packet::AssetGroup> = Vec::new();

        for (k, vtxo) in self.vtxos.iter().enumerate() {
            let input_index = u16::try_from(k + 1).map_err(|_| Error::ad_hoc("too many VTXOs"))?;
            let output_index = u16::try_from(k).map_err(|_| Error::ad_hoc("too many VTXOs"))?;

            for asset in vtxo.assets.iter() {
                let input = packet::AssetInput {
                    intent_txid: None,
                    input_index,
                    amount: asset.amount,
                };
                let output = packet::AssetOutput {
                    output_index,
                    amount: asset.amount,
                };

                match groups
                    .iter_mut()
                    .find(|g| g.asset_id == Some(asset.asset_id))
                {
                    Some(group) => {
                        group.inputs.push(input);
                        group.outputs.push(output);
                    }
                    None => groups.push(packet::AssetGroup {
                        asset_id: Some(asset.asset_id),
                        control_asset: None,
                        metadata: None,
                        inputs: vec![input],
                        outputs: vec![output],
                    }),
                }
            }
        }

        if groups.is_empty() {
            return Ok(None);
        }

        groups.sort_by_key(|g| {
            let id = g.asset_id.expect("set above");
            (
                *bitcoin::hashes::Hash::as_byte_array(&id.txid),
                id.group_index,
            )
        });

        Ok(Some(packet::Packet { groups }))
    }
}

/// The proofs of a renewal.
#[derive(Debug, Clone)]
pub struct RenewalIntents {
    pub register: Intent,
    /// Withdraws `register` while no batch holds it.
    pub delete: Intent,
}

fn check_vtxo(signer_pks: &[XOnlyPublicKey], vtxo: &CovenantVtxo) -> Result<(), Error> {
    let (leaf, control_block) = &vtxo.leaf;

    // The proof spends the VTXO through this leaf, so a leaf of another taptree fails at arkd
    // unclearly.
    let secp = Secp256k1::verification_only();
    let output_key = match vtxo.script_pubkey.as_bytes() {
        [0x51, 0x20, key @ ..] => XOnlyPublicKey::from_slice(key).map_err(Error::ad_hoc)?,
        _ => return Err(Error::ad_hoc("VTXO script is not a taproot output")),
    };
    if !control_block.verify_taproot_commitment(&secp, output_key, leaf) {
        return Err(Error::ad_hoc("renewal leaf is not in the VTXO's taptree"));
    }
    if !vtxo.tapscripts.contains(leaf) {
        return Err(Error::ad_hoc(
            "renewal leaf is not among the VTXO's tapscripts",
        ));
    }

    // arkd accepts no CSV leaf as a forfeit path.
    if leaf
        .instructions()
        .any(|i| matches!(i, Ok(Instruction::Op(op)) if op == OP_CSV))
    {
        return Err(Error::ad_hoc("renewal leaf has a CSV timelock"));
    }

    if vtxo.other_arkade_script_hashes.len() > MAX_ARKADE_TWEAKS {
        return Err(Error::ad_hoc(format!(
            "at most {MAX_ARKADE_TWEAKS} other Arkade Scripts can be revealed"
        )));
    }

    let tweaked = signer_pks
        .iter()
        .map(|pk| compute_arkade_script_public_key(pk, &vtxo.arkade_script))
        .collect::<Result<Vec<_>, _>>()
        .map_err(Error::ad_hoc)
        .context("failed to tweak the signer key")?;

    let mut names_tweaked_key = false;
    for key in leaf_keys(leaf) {
        if tweaked.contains(&key) {
            names_tweaked_key = true;
        } else if !signer_pks.contains(&key) && !vtxo.extra_signer_keys.contains(&key) {
            // No owner signs a renewal.
            return Err(Error::ad_hoc(format!(
                "renewal leaf needs a signature for {key}, which is neither the operator's nor \
                 an extra signer key"
            )));
        }
    }

    // Without it, arkd would not run the covenant nor sign for it.
    if !names_tweaked_key {
        return Err(Error::ad_hoc(format!(
            "renewal leaf names no operator key tweaked by its Arkade Script (hash {})",
            bitcoin::hex::DisplayHex::to_lower_hex_string(
                &arkade_script_hash(&vtxo.arkade_script)[..]
            )
        )));
    }

    Ok(())
}

/// Every key `leaf` checks a signature for: a 32-byte push directly followed by `OP_CHECKSIG`,
/// `OP_CHECKSIGVERIFY` or `OP_CHECKSIGADD`. Any other 32-byte push is data, such as the hash of a
/// condition, even when it happens to be a valid x-coordinate.
fn leaf_keys(leaf: &ScriptBuf) -> Vec<XOnlyPublicKey> {
    let instructions = leaf
        .instructions()
        .filter_map(Result::ok)
        .collect::<Vec<_>>();

    instructions
        .windows(2)
        .filter_map(|w| match (&w[0], &w[1]) {
            (Instruction::PushBytes(bytes), Instruction::Op(op))
                if bytes.len() == 32
                    && [OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD].contains(op) =>
            {
                XOnlyPublicKey::from_slice(bytes.as_bytes()).ok()
            }
            _ => None,
        })
        .collect()
}

/// Reveal on `input` the Arkade Script `hashes` that tweak the signer key in the leaves it does not
/// spend, so that arkd accepts its taptree. Does nothing if `hashes` is empty.
pub fn reveal_arkade_tweaks(input: &mut psbt::Input, hashes: &[[u8; 32]]) {
    if hashes.is_empty() {
        return;
    }

    input.unknown.insert(
        psbt::raw::Key {
            type_value: 222,
            key: ARKADE_TWEAK_KEY.to_vec(),
        },
        hashes.concat(),
    );
}

/// A leaf whose only key is the signer key `signer_pk` tweaked by `arkade_script`:
/// `<OPERATOR_KEY:fn> OP_CHECKSIG`.
pub fn operator_covenant_leaf(
    signer_pk: &XOnlyPublicKey,
    arkade_script: &ScriptBuf,
) -> Result<ScriptBuf, Error> {
    let key = compute_arkade_script_public_key(signer_pk, arkade_script)
        .map_err(Error::ad_hoc)
        .context("failed to tweak the signer key")?;

    Ok(ScriptBuf::builder()
        .push_x_only_key(&key)
        .push_opcode(OP_CHECKSIG)
        .into_script())
}

#[cfg(test)]
mod tests;
