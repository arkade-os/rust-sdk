use crate::anchor_output;
use crate::contract::SpendSelection;
use crate::script::extract_checksig_pubkeys;
use crate::server;
use crate::Error;
use crate::ErrorContext;
use crate::VTXO_CONDITION_KEY;
use crate::VTXO_INPUT_INDEX;
use bitcoin::absolute::LockTime;
use bitcoin::consensus::Decodable;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::key::Secp256k1;
use bitcoin::psbt;
use bitcoin::secp256k1;
use bitcoin::secp256k1::schnorr;
use bitcoin::sighash::Prevouts;
use bitcoin::sighash::SighashCache;
use bitcoin::taproot;
use bitcoin::transaction;
use bitcoin::Address;
use bitcoin::Amount;
use bitcoin::OutPoint;
use bitcoin::Psbt;
use bitcoin::ScriptBuf;
use bitcoin::Sequence;
use bitcoin::TapLeafHash;
use bitcoin::TapSighashType;
use bitcoin::Transaction;
use bitcoin::TxIn;
use bitcoin::TxOut;
use bitcoin::Txid;
use bitcoin::VarInt;
use bitcoin::Weight;
use bitcoin::Witness;
use bitcoin::XOnlyPublicKey;
use std::collections::HashMap;
use std::collections::HashSet;

/// A UTXO that could have become a VTXO with the help of the Ark server, but is now unilaterally
/// spendable by the original owner.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OnChainInput {
    /// The sequence needed by the selected spend path.
    sequence: Sequence,
    /// The script pubkey of the UTXO.
    script_pubkey: ScriptBuf,
    /// The selected spend path.
    spend_info: (ScriptBuf, taproot::ControlBlock),
    /// The amount of coins locked in the UTXO.
    amount: Amount,
    /// The location of this UTXO in the blockchain.
    outpoint: OutPoint,
}

impl OnChainInput {
    pub fn new(
        sequence: Sequence,
        script_pubkey: ScriptBuf,
        spend_info: (ScriptBuf, taproot::ControlBlock),
        amount: Amount,
        outpoint: OutPoint,
    ) -> Self {
        Self {
            sequence,
            script_pubkey,
            spend_info,
            amount,
            outpoint,
        }
    }

    pub fn new_with_spend_selection(
        default_sequence: Sequence,
        script_pubkey: ScriptBuf,
        spend_selection: SpendSelection,
        amount: Amount,
        outpoint: OutPoint,
    ) -> Self {
        Self::new(
            spend_selection.sequence.unwrap_or(default_sequence),
            script_pubkey,
            spend_selection.spend_info(),
            amount,
            outpoint,
        )
    }

    pub fn previous_output(&self) -> TxOut {
        TxOut {
            value: self.amount,
            script_pubkey: self.script_pubkey.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VtxoInput {
    outpoint: OutPoint,
    sequence: Sequence,
    witness_utxo: TxOut,
    /// Where the VTXO would end up on the blockchain if it were to become a UTXO.
    spend_info: (ScriptBuf, taproot::ControlBlock),
}

impl VtxoInput {
    pub fn new(
        outpoint: OutPoint,
        sequence: Sequence,
        witness_utxo: TxOut,
        spend_info: (ScriptBuf, taproot::ControlBlock),
    ) -> Self {
        Self {
            outpoint,
            sequence,
            witness_utxo,
            spend_info,
        }
    }

    pub fn new_with_spend_selection(
        outpoint: OutPoint,
        default_sequence: Sequence,
        witness_utxo: TxOut,
        spend_selection: SpendSelection,
    ) -> Self {
        Self::new(
            outpoint,
            spend_selection.sequence.unwrap_or(default_sequence),
            witness_utxo,
            spend_selection.spend_info(),
        )
    }

    pub fn previous_output(&self) -> TxOut {
        self.witness_utxo.clone()
    }
}

/// Build a transaction that spends boarding outputs and VTXOs to an _on-chain_ `to_address`. Any
/// coins left over after covering the `to_amount` are sent to an on-chain change address.
///
/// All these outputs are spent unilaterally i.e. without the collaboration of the Ark server.
///
/// To be able to spend a boarding output, we must wait for the exit delay to pass.
///
/// To be able to spend a VTXO, the VTXO itself must be published on-chain, and then we must wait
/// for the exit delay to pass.
pub fn create_unilateral_exit_transaction<S>(
    to_address: Address,
    to_amount: Amount,
    change_address: Address,
    fee: Amount,
    onchain_inputs: &[OnChainInput],
    vtxo_inputs: &[VtxoInput],
    sign_fn: S,
) -> Result<Transaction, Error>
where
    S: Fn(
        &mut psbt::Input,
        secp256k1::Message,
    ) -> Result<Vec<(schnorr::Signature, XOnlyPublicKey)>, Error>,
{
    if onchain_inputs.is_empty() && vtxo_inputs.is_empty() {
        return Err(Error::transaction(
            "cannot create transaction without inputs",
        ));
    }

    let secp = Secp256k1::new();

    let mut output = vec![TxOut {
        value: to_amount,
        script_pubkey: to_address.script_pubkey(),
    }];

    let total_amount: Amount = onchain_inputs
        .iter()
        .map(|o| o.amount)
        .chain(vtxo_inputs.iter().map(|v| v.witness_utxo.value))
        .sum();

    let change_amount = total_amount
        .checked_sub(to_amount)
        .and_then(|remainder| remainder.checked_sub(fee))
        .ok_or_else(|| {
            Error::transaction(format!(
                "cannot cover to_amount ({to_amount}) and fee ({fee}) with total input amount \
                 ({total_amount})"
            ))
        })?;

    // Change below the dust limit would make the transaction non-standard, so it goes to the fee
    // instead.
    let change_script_pubkey = change_address.script_pubkey();
    if change_amount >= change_script_pubkey.minimal_non_dust() {
        output.push(TxOut {
            value: change_amount,
            script_pubkey: change_script_pubkey,
        });
    }

    let input = {
        let onchain_inputs = onchain_inputs.iter().map(|o| TxIn {
            previous_output: o.outpoint,
            sequence: o.sequence,
            ..Default::default()
        });

        let vtxo_inputs = vtxo_inputs.iter().map(|v| TxIn {
            previous_output: v.outpoint,
            sequence: v.sequence,
            ..Default::default()
        });

        onchain_inputs.chain(vtxo_inputs).collect::<Vec<_>>()
    };

    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input,
        output,
    })
    .map_err(Error::transaction)?;

    // Add a `witness_utxo` for every transaction input.
    for (i, input) in psbt.inputs.iter_mut().enumerate() {
        let outpoint = psbt.unsigned_tx.input[i].previous_output;

        for onchain_input in onchain_inputs {
            if onchain_input.outpoint == outpoint {
                input.witness_utxo = Some(TxOut {
                    value: onchain_input.amount,
                    script_pubkey: onchain_input.script_pubkey.clone(),
                });

                let (script, cb) = onchain_input.spend_info.clone();
                let leaf_version = cb.leaf_version;
                input.tap_scripts.insert(cb, (script, leaf_version));
            }
        }

        for vtxo_input in vtxo_inputs.iter() {
            if vtxo_input.outpoint == outpoint {
                input.witness_utxo = Some(TxOut {
                    value: vtxo_input.witness_utxo.value,
                    script_pubkey: vtxo_input.witness_utxo.script_pubkey.clone(),
                });

                let (script, cb) = vtxo_input.spend_info.clone();
                let leaf_version = cb.leaf_version;
                input.tap_scripts.insert(cb, (script, leaf_version));
            }
        }
    }

    // Collect all `witness_utxo` entries.
    let prevouts = psbt
        .inputs
        .iter()
        .filter_map(|i| i.witness_utxo.clone())
        .collect::<Vec<_>>();

    // Sign each input.
    for (i, input) in psbt.inputs.iter_mut().enumerate() {
        // The leaf stays in `tap_scripts`, so that `sign_fn` can find it.
        let (exit_control_block, (exit_script, leaf_version)) = input
            .tap_scripts
            .first_key_value()
            .map(|(control_block, leaf)| (control_block.clone(), leaf.clone()))
            .ok_or_else(|| Error::ad_hoc(format!("no exit script found for input {i}")))?;

        let leaf_hash = TapLeafHash::from_script(&exit_script, leaf_version);

        let tap_sighash = SighashCache::new(&psbt.unsigned_tx)
            .taproot_script_spend_signature_hash(
                i,
                &Prevouts::All(&prevouts),
                leaf_hash,
                TapSighashType::Default,
            )
            .map_err(Error::crypto)?;

        let msg = secp256k1::Message::from_digest(tap_sighash.to_raw_hash().to_byte_array());

        let sigs = sign_fn(input, msg)?;

        let mut witness = Vec::new();
        for (sig, pk) in sigs.iter() {
            secp.verify_schnorr(sig, &msg, pk)
                .map_err(Error::crypto)
                .with_context(|| format!("failed to verify own signature for input {i}"))?;

            witness.push(&sig[..]);
        }

        witness.push(exit_script.as_bytes());

        let control_block = exit_control_block.serialize();
        witness.push(control_block.as_slice());

        let witness = Witness::from_slice(&witness);

        input.final_script_witness = Some(witness);
    }

    let tx = psbt.clone().extract_tx().map_err(Error::transaction)?;

    tracing::debug!(
        ?onchain_inputs,
        ?vtxo_inputs,
        raw_tx = %bitcoin::consensus::serialize(&tx).as_hex(),
        "Built transaction sending inputs to on-chain address"
    );

    Ok(tx)
}

/// An unrolled contract output, spent on-chain through the leaf its contract picked.
#[derive(Debug, Clone)]
pub struct ContractExitInput {
    outpoint: OutPoint,
    witness_utxo: TxOut,
    selection: SpendSelection,
}

impl ContractExitInput {
    pub fn new(outpoint: OutPoint, witness_utxo: TxOut, selection: SpendSelection) -> Self {
        Self {
            outpoint,
            witness_utxo,
            selection,
        }
    }

    pub fn previous_output(&self) -> TxOut {
        self.witness_utxo.clone()
    }
}

/// Build and sign a transaction that drains unrolled contract outputs to `to_address`, paying
/// `fee`.
///
/// Each input is spent through its [`SpendSelection`]: the leaf's CSV goes into the input's
/// sequence and its CLTV into the transaction's locktime. The witness is laid out for leaves of
/// the form `<condition> <pk_1> CHECKSIGVERIFY ... <pk_n> CHECKSIG`: the signatures go in reverse
/// key order and the condition witness (such as a preimage) on top, where the script reads it
/// first. `sign_fn` must return a signature for every key in the leaf.
pub fn create_contract_exit_transaction<S>(
    to_address: Address,
    fee: Amount,
    inputs: &[ContractExitInput],
    sign_fn: S,
) -> Result<Transaction, Error>
where
    S: Fn(
        &mut psbt::Input,
        secp256k1::Message,
    ) -> Result<Vec<(schnorr::Signature, XOnlyPublicKey)>, Error>,
{
    if inputs.is_empty() {
        return Err(Error::transaction(
            "cannot create transaction without inputs",
        ));
    }

    let total: Amount = inputs.iter().map(|i| i.witness_utxo.value).sum();
    let to_amount = total.checked_sub(fee).ok_or_else(|| {
        Error::transaction(format!(
            "fee ({fee}) exceeds the total input amount ({total})"
        ))
    })?;
    let dust = to_address.script_pubkey().minimal_non_dust();
    if to_amount < dust {
        return Err(Error::transaction(format!(
            "output amount {to_amount} after a fee of {fee} is below dust ({dust})"
        )));
    }

    let mut lock_time = LockTime::ZERO;
    for locktime in inputs.iter().filter_map(|i| i.selection.locktime) {
        if locktime == LockTime::ZERO {
            continue;
        }
        if lock_time != LockTime::ZERO && !lock_time.is_same_unit(locktime) {
            return Err(Error::transaction("inputs mix height and time locktimes"));
        }
        if lock_time == LockTime::ZERO || locktime.to_consensus_u32() > lock_time.to_consensus_u32()
        {
            lock_time = locktime;
        }
    }

    let input = inputs
        .iter()
        .map(|i| {
            let default_sequence = if lock_time == LockTime::ZERO {
                Sequence::MAX
            } else {
                Sequence::ENABLE_LOCKTIME_NO_RBF
            };
            TxIn {
                previous_output: i.outpoint,
                sequence: i.selection.resolved_sequence(default_sequence),
                ..Default::default()
            }
        })
        .collect();

    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: transaction::Version::TWO,
        lock_time,
        input,
        output: vec![TxOut {
            value: to_amount,
            script_pubkey: to_address.script_pubkey(),
        }],
    })
    .map_err(Error::transaction)?;

    let prevouts = inputs
        .iter()
        .map(|i| i.witness_utxo.clone())
        .collect::<Vec<_>>();

    let secp = Secp256k1::new();
    for (i, (psbt_input, input)) in psbt.inputs.iter_mut().zip(inputs).enumerate() {
        let (script, control_block) = input.selection.spend_info();

        psbt_input.witness_utxo = Some(input.witness_utxo.clone());
        psbt_input.tap_scripts.insert(
            control_block.clone(),
            (script.clone(), control_block.leaf_version),
        );

        let leaf_hash = TapLeafHash::from_script(&script, control_block.leaf_version);
        let sighash = SighashCache::new(&psbt.unsigned_tx)
            .taproot_script_spend_signature_hash(
                i,
                &Prevouts::All(&prevouts),
                leaf_hash,
                TapSighashType::Default,
            )
            .map_err(Error::crypto)?;
        let msg = secp256k1::Message::from_digest(sighash.to_raw_hash().to_byte_array());

        let sigs = sign_fn(psbt_input, msg)?;

        let mut witness = Witness::new();
        for pk in extract_checksig_pubkeys(&script).iter().rev() {
            let (sig, _) = sigs
                .iter()
                .find(|(_, signer)| signer == pk)
                .ok_or_else(|| {
                    Error::ad_hoc(format!("missing signature from {pk} for input {i}"))
                })?;
            secp.verify_schnorr(sig, &msg, pk)
                .map_err(Error::crypto)
                .with_context(|| format!("invalid signature from {pk} for input {i}"))?;
            witness.push(sig.serialize());
        }
        for item in &input.selection.extra_witness {
            witness.push(item);
        }
        witness.push(script.as_bytes());
        witness.push(control_block.serialize());

        psbt_input.final_script_witness = Some(witness);
    }

    let tx = psbt.extract_tx().map_err(Error::transaction)?;

    tracing::debug!(
        ?inputs,
        raw_tx = %bitcoin::consensus::serialize(&tx).as_hex(),
        "Built transaction draining contract outputs on-chain"
    );

    Ok(tx)
}

/// Build a topologically sorted unilateral exit branch of TXIDs for a VTXO from a
/// [`server::VtxoChains`].
///
/// The returned branch contains every virtual transaction in the ancestor sub-DAG exactly once,
/// ordered so every transaction appears after its virtual parents. This avoids enumerating every
/// distinct root-to-leaf path, which can be exponential when a VTXO has many merged ancestors.
pub fn build_unilateral_exit_tree_txids(
    vtxo_chains: &server::VtxoChains,
    // The TXID of the VTXO we want to commit on-chain.
    ark_txid: Txid,
) -> Result<Vec<Vec<Txid>>, Error> {
    let chain_map = vtxo_chains
        .inner
        .iter()
        .map(|vtxo_chain| (vtxo_chain.txid, vtxo_chain))
        .collect::<HashMap<_, _>>();

    fn visit_virtual_ancestors(
        current_txid: Txid,
        chain_map: &HashMap<Txid, &server::VtxoChain>,
        visiting: &mut HashSet<Txid>,
        visited: &mut HashSet<Txid>,
        sorted: &mut Vec<Txid>,
    ) -> Result<bool, Error> {
        if visited.contains(&current_txid) {
            return Ok(true);
        }

        if !visiting.insert(current_txid) {
            return Err(Error::ad_hoc("chain traversal led to cycle"));
        }

        let chain = chain_map.get(&current_txid).ok_or_else(|| {
            Error::ad_hoc(format!("could not find VtxoChain for TXID: {current_txid}"))
        })?;

        if chain.spends.is_empty() {
            return Err(Error::ad_hoc(format!(
                "dead end reached at TXID {current_txid} with no commitment transaction"
            )));
        }

        let mut reached_commitment = false;
        for &parent_txid in &chain.spends {
            let parent_chain = chain_map.get(&parent_txid).ok_or_else(|| {
                Error::ad_hoc(format!(
                    "could not find VtxoChain for parent TXID: {parent_txid}",
                ))
            })?;

            match parent_chain.tx_type {
                server::ChainedTxType::Commitment => {
                    reached_commitment = true;
                }
                server::ChainedTxType::Ark
                | server::ChainedTxType::Checkpoint
                | server::ChainedTxType::Tree => {
                    reached_commitment |=
                        visit_virtual_ancestors(parent_txid, chain_map, visiting, visited, sorted)?;
                }
                server::ChainedTxType::Unspecified => {
                    tracing::warn!(
                        txid = %parent_txid,
                        "Found unspecified TX type when walking up virtual TX tree. \
                         Treating it like a virtual TX"
                    );

                    reached_commitment |=
                        visit_virtual_ancestors(parent_txid, chain_map, visiting, visited, sorted)?;
                }
            }
        }

        visiting.remove(&current_txid);
        visited.insert(current_txid);
        sorted.push(current_txid);

        Ok(reached_commitment)
    }

    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();
    let mut sorted = Vec::new();

    if !visit_virtual_ancestors(
        ark_txid,
        &chain_map,
        &mut visiting,
        &mut visited,
        &mut sorted,
    )? {
        return Err(Error::ad_hoc(format!(
            "no path found from Ark TX {ark_txid} to commitment transaction",
        )));
    }

    Ok(vec![sorted])
}

/// The full path from a commitment transaction to a VTXO. The entire path must be published
/// on-chain to execute a unilateral exit with this VTXO.
///
/// A branch may contain both batch-tree internal node transactions, which spend their parent via
/// key path, and VTXO spend transactions, which spend a confirmed or pre-confirmed VTXO via script
/// path. We use the word "tree" because a VTXO may come from more than one path, e.g. if its
/// corresponding Ark transaction has more than one input.
pub struct UnilateralExitTree {
    /// The commitment transactions from which this VTXO comes from.
    ///
    /// A pre-confirmed VTXO can have ancestors from more than one batch, hence the list.
    commitment_txids: Vec<Txid>,
    /// The chains of virtual transactions that lead to a VTXO.
    ///
    /// Virtual TXs in a branch are ordered by distance to the root commitment transaction, with
    /// virtual TXs closest to it appearing first.
    inner: Vec<Vec<Psbt>>,
}

impl UnilateralExitTree {
    pub fn new(commitment_txids: Vec<Txid>, virtual_tx_tree: Vec<Vec<Psbt>>) -> Self {
        Self {
            commitment_txids,
            inner: virtual_tx_tree,
        }
    }

    pub fn inner(&self) -> &Vec<Vec<Psbt>> {
        &self.inner
    }

    pub fn commitment_txids(&self) -> &[Txid] {
        &self.commitment_txids
    }
}

/// Finalize a virtual transaction input using only the authorization data already present in the
/// PSBT input.
///
/// This is intended for historical virtual transactions in a unilateral-exit branch. The caller
/// provides the `witness_utxo` for the input being finalized, and this function materializes either
/// the taproot key-spend witness used by batch-tree internal nodes or a satisfiable taproot
/// script-spend witness used when spending VTXOs.
pub fn finalize_virtual_tx_input(
    mut psbt: Psbt,
    input_index: usize,
    witness_utxo: TxOut,
) -> Result<Transaction, Error> {
    let input = psbt
        .inputs
        .get_mut(input_index)
        .ok_or_else(|| Error::transaction(format!("missing PSBT input {input_index}")))?;

    input.witness_utxo = Some(witness_utxo);

    let txid = psbt.unsigned_tx.compute_txid();

    if let Some(tap_key_sig) = input.tap_key_sig {
        tracing::debug!(%txid, "Finalizing batch-tree internal node key spend");

        input.final_script_witness = Some(Witness::p2tr_key_spend(&tap_key_sig));
    } else {
        tracing::debug!(%txid, "Finalizing VTXO script spend");

        input.final_script_witness = Some(finalize_taproot_script_spend_witness(input)?);
    }

    psbt.extract_tx().map_err(Error::transaction)
}

/// Build the final witness for a taproot script-spend input from its PSBT data.
///
/// The selected tapleaf is the first tap script for which signatures are available for every
/// `CHECKSIG`/`CHECKSIGVERIFY` pubkey in the script. Signatures are pushed in reverse script order.
/// Extra condition witness elements, such as VHTLC preimages, are read from the
/// `VTXO_CONDITION_KEY` unknown input field and pushed after signatures.
///
/// Condition witness elements are therefore placed at the top of the initial script stack. This
/// requires condition-checking opcodes, such as `OP_HASH160` or `OP_SIZE`, to appear before any
/// `CHECKSIG`/`CHECKSIGVERIFY` opcode in the tapleaf script.
pub fn finalize_taproot_script_spend_witness(input: &psbt::Input) -> Result<Witness, Error> {
    for (control_block, (script, leaf_version)) in input.tap_scripts.iter() {
        let leaf_hash = TapLeafHash::from_script(script, *leaf_version);
        let pubkeys = extract_checksig_pubkeys(script);

        if pubkeys.is_empty() {
            continue;
        }

        let signatures = pubkeys
            .iter()
            .map(|pk| {
                input
                    .tap_script_sigs
                    .get(&(*pk, leaf_hash))
                    .map(|sig| sig.to_vec())
            })
            .collect::<Option<Vec<_>>>();

        let Some(signatures) = signatures else {
            continue;
        };

        let mut witness = Witness::new();

        for signature in signatures.into_iter().rev() {
            witness.push(signature);
        }

        for element in condition_witness_elements(input)? {
            witness.push(element);
        }

        witness.push(script.as_bytes());
        witness.push(control_block.serialize());

        return Ok(witness);
    }

    Err(Error::transaction(
        "no satisfiable taproot script-spend leaf found in PSBT input",
    ))
}

fn condition_witness_elements(input: &psbt::Input) -> Result<Vec<Vec<u8>>, Error> {
    let condition_key = psbt::raw::Key {
        type_value: 222,
        key: VTXO_CONDITION_KEY.to_vec(),
    };

    let Some(condition_data) = input.unknown.get(&condition_key) else {
        return Ok(Vec::new());
    };

    let mut cursor = std::io::Cursor::new(condition_data);
    let element_count = VarInt::consensus_decode(&mut cursor)
        .map_err(|e| Error::transaction(format!("failed to decode condition count: {e}")))?
        .0;

    let count_end = usize::try_from(cursor.position())
        .map_err(|_| Error::transaction("condition cursor position overflow"))?;
    let remaining_after_count = condition_data.len().saturating_sub(count_end);
    let element_count = usize::try_from(element_count)
        .map_err(|_| Error::transaction("condition witness element count overflow"))?;

    // Each element needs at least a compact-size length byte, even when the element itself is
    // empty.
    if element_count > remaining_after_count {
        return Err(Error::transaction(format!(
            "condition witness element count {element_count} exceeds remaining buffer size {remaining_after_count}"
        )));
    }

    let mut elements = Vec::with_capacity(element_count);
    for _ in 0..element_count {
        let element_len = VarInt::consensus_decode(&mut cursor)
            .map_err(|e| Error::transaction(format!("failed to decode condition length: {e}")))?
            .0;
        let element_len = usize::try_from(element_len)
            .map_err(|_| Error::transaction("condition witness element length overflow"))?;
        let start = usize::try_from(cursor.position())
            .map_err(|_| Error::transaction("condition cursor position overflow"))?;
        let end = start
            .checked_add(element_len)
            .ok_or_else(|| Error::transaction("condition witness element end overflow"))?;

        if condition_data.len() < end {
            return Err(Error::transaction(format!(
                "condition witness element too short: expected {element_len} bytes, got {}",
                condition_data.len().saturating_sub(start)
            )));
        }

        elements.push(condition_data[start..end].to_vec());
        cursor.set_position(end as u64);
    }

    Ok(elements)
}

/// Finalize all virtual transactions needed to commit a VTXO on-chain.
pub fn finalize_unilateral_exit_tree(
    unilateral_exit_tree: &UnilateralExitTree,
    commitment_txs: &[Transaction],
) -> Result<Vec<Vec<Transaction>>, Error> {
    let mut finalized_virtual_tx_branches = Vec::new();
    for unilateral_exit_branch in unilateral_exit_tree.inner.iter() {
        let mut finalized_unilateral_exit_branch = Vec::new();
        for virtual_tx in unilateral_exit_branch.iter() {
            let psbt = virtual_tx.clone();

            let virtual_tx_previous_output =
                psbt.unsigned_tx.input[VTXO_INPUT_INDEX].previous_output;

            let witness_utxo = {
                unilateral_exit_branch
                    .iter()
                    .map(|p| &p.unsigned_tx)
                    .chain(commitment_txs.iter())
                    .find_map(|other_psbt| {
                        (other_psbt.compute_txid() == virtual_tx_previous_output.txid).then_some(
                            other_psbt.output[virtual_tx_previous_output.vout as usize].clone(),
                        )
                    })
            }
            .ok_or_else(|| {
                Error::ad_hoc(format!(
                    "no witness UTXO found for virtual TX outpoint {virtual_tx_previous_output}"
                ))
            })?;

            let tx = finalize_virtual_tx_input(psbt, VTXO_INPUT_INDEX, witness_utxo)?;

            finalized_unilateral_exit_branch.push(tx);
        }
        finalized_virtual_tx_branches.push(finalized_unilateral_exit_branch);
    }

    Ok(finalized_virtual_tx_branches)
}

#[deprecated(note = "use finalize_unilateral_exit_tree")]
pub fn sign_unilateral_exit_tree(
    unilateral_exit_tree: &UnilateralExitTree,
    commitment_txs: &[Transaction],
) -> Result<Vec<Vec<Transaction>>, Error> {
    finalize_unilateral_exit_tree(unilateral_exit_tree, commitment_txs)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedUtxo {
    pub outpoint: OutPoint,
    pub amount: Amount,
    pub address: Address,
}

#[derive(Debug, Clone)]
pub struct UtxoCoinSelection {
    pub selected_utxos: Vec<SelectedUtxo>,
    pub total_selected: Amount,
    /// What is left of `total_selected` after the requested amount.
    ///
    /// Informational: [`build_anchor_tx`] computes the change itself.
    pub change_amount: Amount,
}

/// The weight of a fee bump without the coins that pay for it: the transaction's own fields (42),
/// the anchor input with its empty witness (165), and a P2TR output (172).
const ANCHOR_TX_BASE_WEIGHT: Weight = Weight::from_wu(42 + 165 + P2TR_OUTPUT_WEIGHT.to_wu());

const P2TR_OUTPUT_WEIGHT: Weight = Weight::from_wu(43 * 4);

/// Nodes don't relay a version 3 child above this size.
const MAX_ANCHOR_TX_VSIZE: u64 = 1_000;

/// The weight of a P2TR key spend, with an explicit sighash type.
const P2TR_KEY_SPEND_INPUT_WEIGHT: Weight = Weight::from_wu(41 * 4 + 67);

/// The most that spending `utxo` with a single key adds to a transaction.
fn key_spend_input_weight(utxo: &SelectedUtxo) -> Weight {
    let script_pubkey = utxo.address.script_pubkey();
    if script_pubkey.is_p2pkh() {
        // The witness is empty, but still counted next to segwit inputs.
        Weight::from_wu(148 * 4 + 1)
    } else if script_pubkey.is_p2sh() {
        // P2SH-P2WPKH
        Weight::from_wu(64 * 4 + 108)
    } else if script_pubkey.is_p2wpkh() {
        Weight::from_wu(41 * 4 + 108)
    } else {
        P2TR_KEY_SPEND_INPUT_WEIGHT
    }
}

/// Build an anchor transaction by spending a 0-value P2A output and adding another output to cover
/// the transaction fees.
///
/// `select_coins_fn` gets the amount to cover. It is called again with a higher amount if the coins
/// it returned don't also cover the fee for spending them.
pub fn build_anchor_tx<F>(
    bumpable_tx: &Transaction,
    change_address: Address,
    fee_rate: f64,
    mut select_coins_fn: F,
) -> Result<Psbt, Error>
where
    F: FnMut(Amount) -> Result<UtxoCoinSelection, Error>,
{
    let anchor = find_anchor_outpoint(bumpable_tx)?;

    let parent_vsize = bumpable_tx.weight().to_vbytes_ceil();
    let fee_for = |coins_weight: Weight| {
        let package_vsize = (ANCHOR_TX_BASE_WEIGHT + coins_weight).to_vbytes_ceil() + parent_vsize;
        Amount::from_sat((package_vsize as f64 * fee_rate).ceil() as u64)
    };

    // The fee depends on the selected coins and coin selection depends on the fee. Start with the
    // fee for one coin, and select again if the coins don't cover the fee for spending them. The
    // fee grows every time, so this ends when the wallet runs out of coins at the latest.
    let mut fee = fee_for(P2TR_KEY_SPEND_INPUT_WEIGHT);
    let (selected_utxos, coins_weight, change_amount) = loop {
        let UtxoCoinSelection {
            selected_utxos,
            total_selected,
            ..
        } = select_coins_fn(fee)?;

        if total_selected < fee {
            return Err(Error::coin_select(format!(
                "insufficient coins selected to cover {fee} fee"
            )));
        }

        let coins_weight = selected_utxos.iter().map(key_spend_input_weight).sum();
        let needed_fee = fee_for(coins_weight);
        if let Some(change_amount) = total_selected.checked_sub(needed_fee) {
            break (selected_utxos, coins_weight, change_amount);
        }
        fee = needed_fee;
    };

    // Build inputs and outputs.
    let mut inputs = vec![anchor];
    let mut sequences = vec![Sequence::MAX];

    for utxo in selected_utxos.iter() {
        inputs.push(utxo.outpoint);
        sequences.push(Sequence::MAX);
    }

    // Nodes don't relay change below the dust limit. A transaction needs at least one output, so
    // replace it with an empty OP_RETURN and leave the remainder to the fee.
    let change_script_pubkey = change_address.script_pubkey();
    let output = if change_amount >= change_script_pubkey.minimal_non_dust() {
        TxOut {
            value: change_amount,
            script_pubkey: change_script_pubkey,
        }
    } else {
        TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return([]),
        }
    };

    let weight = ANCHOR_TX_BASE_WEIGHT - P2TR_OUTPUT_WEIGHT + output.weight() + coins_weight;
    let vsize = weight.to_vbytes_ceil();
    if vsize > MAX_ANCHOR_TX_VSIZE {
        return Err(Error::coin_select(format!(
            "a fee bump with {} coins is too large to relay: {vsize} of at most \
             {MAX_ANCHOR_TX_VSIZE} vbytes",
            selected_utxos.len()
        )));
    }

    // Create PSBT.
    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: transaction::Version::non_standard(3),
        lock_time: LockTime::ZERO,
        input: inputs
            .iter()
            .zip(sequences.iter())
            .map(|(outpoint, sequence)| TxIn {
                previous_output: *outpoint,
                script_sig: ScriptBuf::new(),
                sequence: *sequence,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![output],
    })
    .map_err(|e| Error::transaction(format!("Failed to create PSBT: {e}")))?;

    // Set witness UTXO for anchor input (first input). The anchor input does not need signing,
    // hence the empty witness.
    psbt.inputs[0].witness_utxo = Some(anchor_output());
    psbt.inputs[0].final_script_witness = Some(Witness::new());

    // Set witness UTXO for the additional inputs (probably just one).
    for i in 1..psbt.inputs.len() {
        if let Some(utxo) = selected_utxos.get(i - 1) {
            psbt.inputs[i].witness_utxo = Some(TxOut {
                value: utxo.amount,
                script_pubkey: utxo.address.script_pubkey(),
            });
        }
    }

    Ok(psbt)
}

fn find_anchor_outpoint(tx: &Transaction) -> Result<OutPoint, Error> {
    let anchor_output_template = anchor_output();

    for (index, output) in tx.output.iter().enumerate() {
        if output == &anchor_output_template {
            return Ok(OutPoint {
                txid: tx.compute_txid(),
                vout: index as u32,
            });
        }
    }

    Err(Error::transaction("anchor output not found in transaction"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn txid(n: u8) -> Txid {
        Txid::from_byte_array([n; 32])
    }

    fn chain(
        txid: Txid,
        tx_type: server::ChainedTxType,
        spends: impl Into<Vec<Txid>>,
    ) -> server::VtxoChain {
        server::VtxoChain {
            txid,
            tx_type,
            spends: spends.into(),
            expires_at: 0,
        }
    }

    fn exit_branch(chains: Vec<server::VtxoChain>, ark_txid: Txid) -> Vec<Txid> {
        build_unilateral_exit_tree_txids(&server::VtxoChains { inner: chains }, ark_txid)
            .expect("valid unilateral exit branch")
            .pop()
            .expect("one topological branch")
    }

    #[test]
    fn exit_signer_finds_leaf_in_tap_scripts() {
        let secp = Secp256k1::new();
        let kp = secp256k1::Keypair::from_seckey_slice(&secp, &[1; 32]).unwrap();
        let (pk, _) = kp.x_only_public_key();
        let sequence = Sequence::from_height(144);
        let script = crate::script::csv_sig_script(sequence, pk);
        let spend_info = taproot::TaprootBuilder::new()
            .add_leaf(0, script.clone())
            .unwrap()
            .finalize(&secp, pk)
            .unwrap();
        let control_block = spend_info
            .control_block(&(script.clone(), taproot::LeafVersion::TapScript))
            .unwrap();
        let script_pubkey = ScriptBuf::new_p2tr_tweaked(spend_info.output_key());
        let address = Address::from_script(&script_pubkey, bitcoin::Network::Regtest).unwrap();
        let input = VtxoInput::new(
            OutPoint::new(txid(1), 0),
            sequence,
            TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey,
            },
            (script.clone(), control_block),
        );

        let tx = create_unilateral_exit_transaction(
            address.clone(),
            Amount::from_sat(9_000),
            address,
            Amount::ZERO,
            &[],
            &[input],
            |input, msg| {
                assert_eq!(input.witness_script, None);
                assert_eq!(crate::script::spend_script(input)?, &script);
                Ok(vec![(secp.sign_schnorr_no_aux_rand(&msg, &kp), pk)])
            },
        )
        .unwrap();

        assert_eq!(tx.input[0].witness.len(), 3);
    }

    /// A single 10 000 sat VTXO input spendable by `kp` through a CSV leaf, and an address for
    /// the outputs.
    fn exit_input(
        secp: &Secp256k1<secp256k1::All>,
        kp: &secp256k1::Keypair,
    ) -> (VtxoInput, Address) {
        let (pk, _) = kp.x_only_public_key();
        let sequence = Sequence::from_height(144);
        let script = crate::script::csv_sig_script(sequence, pk);
        let spend_info = taproot::TaprootBuilder::new()
            .add_leaf(0, script.clone())
            .unwrap()
            .finalize(secp, pk)
            .unwrap();
        let control_block = spend_info
            .control_block(&(script.clone(), taproot::LeafVersion::TapScript))
            .unwrap();
        let script_pubkey = ScriptBuf::new_p2tr_tweaked(spend_info.output_key());
        let address = Address::from_script(&script_pubkey, bitcoin::Network::Regtest).unwrap();
        let input = VtxoInput::new(
            OutPoint::new(txid(1), 0),
            sequence,
            TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey,
            },
            (script, control_block),
        );

        (input, address)
    }

    #[test]
    fn exit_transaction_pays_the_fee() {
        let secp = Secp256k1::new();
        let kp = secp256k1::Keypair::from_seckey_slice(&secp, &[1; 32]).unwrap();
        let (pk, _) = kp.x_only_public_key();
        let (input, address) = exit_input(&secp, &kp);
        let sign =
            |_: &mut psbt::Input, msg| Ok(vec![(secp.sign_schnorr_no_aux_rand(&msg, &kp), pk)]);

        let tx = create_unilateral_exit_transaction(
            address.clone(),
            Amount::from_sat(6_000),
            address.clone(),
            Amount::from_sat(500),
            &[],
            std::slice::from_ref(&input),
            sign,
        )
        .unwrap();

        let outputs: Amount = tx.output.iter().map(|o| o.value).sum();
        assert_eq!(tx.output.len(), 2);
        assert_eq!(tx.output[1].value, Amount::from_sat(3_500));
        assert_eq!(Amount::from_sat(10_000) - outputs, Amount::from_sat(500));

        // Change below dust goes to the fee instead of making the transaction non-standard.
        let tx = create_unilateral_exit_transaction(
            address.clone(),
            Amount::from_sat(9_400),
            address.clone(),
            Amount::from_sat(500),
            &[],
            std::slice::from_ref(&input),
            sign,
        )
        .unwrap();

        assert_eq!(tx.output.len(), 1);
        assert_eq!(tx.output[0].value, Amount::from_sat(9_400));

        // The inputs must cover the amount and the fee.
        let err = create_unilateral_exit_transaction(
            address.clone(),
            Amount::from_sat(9_600),
            address,
            Amount::from_sat(500),
            &[],
            &[input],
            sign,
        );
        assert!(err.is_err());
    }

    #[test]
    fn condition_witness_elements_decode_encoded_witness() {
        let elements = vec![
            b"preimage".to_vec(),
            Vec::new(),
            vec![0; 253],
            vec![1, 2, 3, 4],
        ];
        let mut input = psbt::Input::default();

        input.unknown.insert(
            psbt::raw::Key {
                type_value: 222,
                key: VTXO_CONDITION_KEY.to_vec(),
            },
            crate::intent::encode_witness(&elements),
        );

        assert_eq!(condition_witness_elements(&input).unwrap(), elements);
    }

    #[test]
    fn unilateral_exit_txids_for_linear_chain_are_parent_first() {
        let commitment = txid(1);
        let tree = txid(2);
        let ark = txid(3);

        let branch = exit_branch(
            vec![
                chain(commitment, server::ChainedTxType::Commitment, []),
                chain(tree, server::ChainedTxType::Tree, [commitment]),
                chain(ark, server::ChainedTxType::Ark, [tree]),
            ],
            ark,
        );

        assert_eq!(branch, vec![tree, ark]);
    }

    #[test]
    fn unilateral_exit_txids_deduplicate_merged_ancestor_dag() {
        let commitment = txid(1);
        let left = txid(2);
        let right = txid(3);
        let merge = txid(4);
        let ark = txid(5);

        let branch = exit_branch(
            vec![
                chain(commitment, server::ChainedTxType::Commitment, []),
                chain(left, server::ChainedTxType::Tree, [commitment]),
                chain(right, server::ChainedTxType::Tree, [commitment]),
                chain(merge, server::ChainedTxType::Checkpoint, [left, right]),
                chain(ark, server::ChainedTxType::Ark, [merge]),
            ],
            ark,
        );

        assert_eq!(branch, vec![left, right, merge, ark]);
    }

    #[test]
    fn unilateral_exit_txids_avoid_exponential_path_enumeration() {
        let commitment = txid(1);
        let a1 = txid(2);
        let b1 = txid(3);
        let m1 = txid(4);
        let a2 = txid(5);
        let b2 = txid(6);
        let m2 = txid(7);
        let ark = txid(8);

        let branch = exit_branch(
            vec![
                chain(commitment, server::ChainedTxType::Commitment, []),
                chain(a1, server::ChainedTxType::Tree, [commitment]),
                chain(b1, server::ChainedTxType::Tree, [commitment]),
                chain(m1, server::ChainedTxType::Checkpoint, [a1, b1]),
                chain(a2, server::ChainedTxType::Tree, [m1]),
                chain(b2, server::ChainedTxType::Tree, [m1]),
                chain(m2, server::ChainedTxType::Checkpoint, [a2, b2]),
                chain(ark, server::ChainedTxType::Ark, [m2]),
            ],
            ark,
        );

        assert_eq!(branch, vec![a1, b1, m1, a2, b2, m2, ark]);
    }

    #[test]
    fn unilateral_exit_txids_reject_cycles() {
        let a = txid(1);
        let b = txid(2);

        let err = build_unilateral_exit_tree_txids(
            &server::VtxoChains {
                inner: vec![
                    chain(a, server::ChainedTxType::Ark, [b]),
                    chain(b, server::ChainedTxType::Checkpoint, [a]),
                ],
            },
            a,
        )
        .expect_err("cycle should be rejected");

        assert!(err.to_string().contains("cycle"));
    }

    /// The only output of a fee bump whose selected coins exceed the fee by `excess`.
    fn anchor_tx_output(change_address: &Address, excess: Amount) -> TxOut {
        let parent = Transaction {
            version: transaction::Version::non_standard(3),
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![anchor_output()],
        };

        let psbt = build_anchor_tx(&parent, change_address.clone(), 2.0, |fee| {
            Ok(UtxoCoinSelection {
                selected_utxos: vec![SelectedUtxo {
                    outpoint: OutPoint::new(txid(2), 0),
                    amount: fee + excess,
                    address: change_address.clone(),
                }],
                total_selected: fee + excess,
                change_amount: excess,
            })
        })
        .unwrap();

        let [output] = psbt.unsigned_tx.output.as_slice() else {
            panic!("expected one output");
        };
        output.clone()
    }

    #[test]
    fn anchor_tx_has_no_dust_change() {
        let secp = Secp256k1::new();
        let kp = secp256k1::Keypair::from_seckey_slice(&secp, &[1; 32]).unwrap();
        let (pk, _) = kp.x_only_public_key();
        let address = Address::p2tr(&secp, pk, None, bitcoin::Network::Regtest);
        let dust_limit = address.script_pubkey().minimal_non_dust();

        for excess in [Amount::ZERO, dust_limit - Amount::ONE_SAT] {
            let output = anchor_tx_output(&address, excess);
            assert_eq!(output.value, Amount::ZERO);
            assert_eq!(output.script_pubkey, ScriptBuf::new_op_return([]));
        }

        for excess in [dust_limit, Amount::from_sat(10_000)] {
            let output = anchor_tx_output(&address, excess);
            assert_eq!(output.value, excess);
            assert_eq!(output.script_pubkey, address.script_pubkey());
        }
    }

    #[test]
    fn anchor_tx_pays_for_every_selected_coin() {
        const FEE_RATE: f64 = 2.0;
        // Worth more than it costs to spend, but it takes several to pay for the package.
        const COIN: Amount = Amount::from_sat(400);

        let secp = Secp256k1::new();
        let kp = secp256k1::Keypair::from_seckey_slice(&secp, &[1; 32]).unwrap();
        let (pk, _) = kp.x_only_public_key();
        let address = Address::p2tr(&secp, pk, None, bitcoin::Network::Regtest);
        let parent = Transaction {
            version: transaction::Version::non_standard(3),
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: std::iter::repeat_n(
                TxOut {
                    value: Amount::from_sat(10_000),
                    script_pubkey: address.script_pubkey(),
                },
                12,
            )
            .chain([anchor_output()])
            .collect(),
        };

        // Selects like the BDK wallet: one coin after the other until they reach the target.
        let build = |wallet_coins: u64| {
            build_anchor_tx(&parent, address.clone(), FEE_RATE, |target| {
                let count = target.to_sat().div_ceil(COIN.to_sat());
                if count > wallet_coins {
                    return Err(Error::coin_select("insufficient funds"));
                }
                Ok(UtxoCoinSelection {
                    selected_utxos: (0..count)
                        .map(|vout| SelectedUtxo {
                            outpoint: OutPoint::new(txid(2), vout as u32),
                            amount: COIN,
                            address: address.clone(),
                        })
                        .collect(),
                    total_selected: COIN * count,
                    change_amount: COIN * count - target,
                })
            })
        };

        let mut tx = build(10).unwrap().unsigned_tx;
        let coins = tx.input.len() - 1;

        for input in tx.input.iter_mut().skip(1) {
            input.witness = Witness::from_slice(&[[0; 64]]);
        }
        let paid = COIN * coins as u64 - tx.output[0].value;
        let package_vsize = tx.vsize() + parent.vsize();
        assert!(
            paid.to_sat() as f64 >= package_vsize as f64 * FEE_RATE,
            "{paid} for {package_vsize} vbytes"
        );

        let err = build(coins as u64 - 1).unwrap_err();
        assert!(err.to_string().contains("insufficient funds"), "{err}");
    }

    #[test]
    fn anchor_tx_refuses_more_coins_than_nodes_relay() {
        let secp = Secp256k1::new();
        let kp = secp256k1::Keypair::from_seckey_slice(&secp, &[1; 32]).unwrap();
        let (pk, _) = kp.x_only_public_key();
        let address = Address::p2tr(&secp, pk, None, bitcoin::Network::Regtest);
        let parent = Transaction {
            version: transaction::Version::non_standard(3),
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![anchor_output()],
        };
        let build = |coins: u32| {
            build_anchor_tx(&parent, address.clone(), 1.0, |target| {
                let amount = Amount::from_sat(1_000);
                let total_selected = amount * u64::from(coins);
                Ok(UtxoCoinSelection {
                    selected_utxos: (0..coins)
                        .map(|vout| SelectedUtxo {
                            outpoint: OutPoint::new(txid(2), vout),
                            amount,
                            address: address.clone(),
                        })
                        .collect(),
                    total_selected,
                    change_amount: total_selected - target,
                })
            })
        };

        let mut tx = build(15).unwrap().unsigned_tx;
        for input in tx.input.iter_mut().skip(1) {
            input.witness = Witness::from_slice(&[[0; 65]]);
        }
        assert!(tx.vsize() as u64 <= MAX_ANCHOR_TX_VSIZE);

        let err = build(16).unwrap_err();
        assert!(err.to_string().contains("too large to relay"), "{err}");
    }
}
