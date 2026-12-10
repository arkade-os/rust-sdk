//! Checks on the batch the Ark server asks us to sign.
//!
//! Before we sign the VTXO tree, forfeit our VTXOs or sign our boarding inputs into a commitment
//! transaction, we must know that the batch actually pays us. These functions check that:
//!
//! - the VTXO tree is rooted in the batch output of the commitment transaction, holds exactly its
//!   amount, every output in it is locked to the cosigners of the node that spends it (with the
//!   operator's sweep path), and every node ends with an anchor output;
//! - the connector tree is rooted in the connector output of the commitment transaction;
//! - every output our intent asked for is in the VTXO tree leaves (offchain) or in the commitment
//!   transaction (onchain), and the leaves keep the assets our intent assigns to those outputs.

use crate::asset::packet::find_asset_packet;
use crate::asset::packet::DecodedAssetGroup;
use crate::asset::packet::DecodedAssetInput;
use crate::batch::extract_cosigner_pks_from_vtxo_psbt;
use crate::conversions::from_musig_xonly;
use crate::conversions::to_musig_pk;
use crate::intent::Intent;
use crate::tree_tx_output_script::TreeTxOutputScript;
use crate::Error;
use crate::TxGraph;
use bitcoin::key::Secp256k1;
use bitcoin::secp256k1::All;
use bitcoin::Amount;
use bitcoin::OutPoint;
use bitcoin::Psbt;
use bitcoin::ScriptBuf;
use bitcoin::Sequence;
use bitcoin::TxOut;
use bitcoin::XOnlyPublicKey;
use musig::musig;
use std::collections::HashMap;
use std::collections::HashSet;

/// The index of the commitment transaction output that the VTXO tree spends.
pub const BATCH_OUTPUT_VTXO_INDEX: u32 = 0;

/// The index of the commitment transaction output that the connector tree spends.
pub const BATCH_OUTPUT_CONNECTORS_INDEX: u32 = 1;

/// Check that the VTXO tree is a valid tree for the commitment transaction `commitment_tx`.
///
/// - The tree is coherent (see [`TxGraph::validate`]).
/// - Its root spends output [`BATCH_OUTPUT_VTXO_INDEX`] of the commitment transaction, and its
///   outputs add up to that output's amount.
/// - The batch output and every output spent by another node of the tree pay the aggregate key of
///   the spending node's cosigners, tweaked with the operator's sweep leaf.
/// - Every node ends with the P2A anchor output, which a unilateral exit needs to bump its fee.
///
/// `batch_expiry` and `server_pk` describe the sweep leaf, exactly as they do when signing the tree
/// in [`crate::batch::sign_batch_tree_tx`].
pub fn validate_vtxo_tx_graph(
    graph: &TxGraph,
    commitment_tx: &Psbt,
    batch_expiry: Sequence,
    server_pk: XOnlyPublicKey,
) -> Result<(), Error> {
    let commitment_tx = &commitment_tx.unsigned_tx;

    let batch_output = commitment_tx
        .output
        .get(BATCH_OUTPUT_VTXO_INDEX as usize)
        .ok_or_else(|| Error::ad_hoc("commitment transaction has no batch output"))?;

    graph.validate()?;

    let root = &graph.root().unsigned_tx;

    let expected_input = OutPoint::new(commitment_tx.compute_txid(), BATCH_OUTPUT_VTXO_INDEX);
    if root.input[0].previous_output != expected_input {
        return Err(Error::ad_hoc(format!(
            "VTXO tree root spends {}, expected batch output {expected_input}",
            root.input[0].previous_output
        )));
    }

    let root_sum = sum_outputs(&root.output)?;
    if root_sum != batch_output.value {
        return Err(Error::ad_hoc(format!(
            "VTXO tree root outputs add up to {root_sum}, but the batch output holds {}",
            batch_output.value
        )));
    }

    let secp = Secp256k1::new();
    let sweep_script = TreeTxOutputScript::new(batch_expiry, server_pk);

    // The root is no node's child, so the edge check below never covers the batch output.
    let expected = cosigners_output_script(&secp, &sweep_script, graph.root())?;
    if batch_output.script_pubkey != expected {
        return Err(Error::ad_hoc(
            "batch output is not locked to the VTXO tree root's cosigners",
        ));
    }

    validate_anchors(graph)?;

    validate_edges(&secp, &sweep_script, graph)
}

/// Check that the connector tree is rooted in output [`BATCH_OUTPUT_CONNECTORS_INDEX`] of the
/// commitment transaction `commitment_tx`, does not spend more than that output holds, and is
/// coherent (see [`TxGraph::validate`]).
pub fn validate_connectors_tx_graph(graph: &TxGraph, commitment_tx: &Psbt) -> Result<(), Error> {
    let commitment_tx = &commitment_tx.unsigned_tx;

    let connector_output = commitment_tx
        .output
        .get(BATCH_OUTPUT_CONNECTORS_INDEX as usize)
        .ok_or_else(|| Error::ad_hoc("commitment transaction has no connector output"))?;

    graph.validate()?;

    let root = &graph.root().unsigned_tx;

    let expected_input = OutPoint::new(commitment_tx.compute_txid(), BATCH_OUTPUT_CONNECTORS_INDEX);
    if root.input[0].previous_output != expected_input {
        return Err(Error::ad_hoc(format!(
            "connector tree root spends {}, expected connector output {expected_input}",
            root.input[0].previous_output
        )));
    }

    // Less is fine: the root may pay a fee.
    let root_sum = sum_outputs(&root.output)?;
    if root_sum > connector_output.value {
        return Err(Error::ad_hoc(format!(
            "connector tree root outputs add up to {root_sum}, but the connector output holds only {}",
            connector_output.value
        )));
    }

    Ok(())
}

/// Check that every output `intent` asks for is in the batch: an offchain output in one of the VTXO
/// tree `leaves`, an onchain output in the commitment transaction `commitment_tx`.
///
/// Each output of the batch accounts for at most one output of the intent. Outputs that pay
/// nothing (no amount, or an `OP_RETURN` such as an asset packet) are not checked.
///
/// If the intent carries an asset packet, the leaf that pays each output the packet assigns assets
/// to must carry an asset packet that assigns the same assets, in the same amounts, to that output
/// (see [`validate_asset_allocations`]).
///
/// The leaves prove nothing unless the tree they come from was checked with
/// [`validate_vtxo_tx_graph`] against the same `commitment_tx`.
pub fn validate_batch_outputs(
    commitment_tx: &Psbt,
    leaves: &[&Psbt],
    intent: &Intent,
) -> Result<(), Error> {
    let onchain_indexes = intent.onchain_output_indexes();

    let mut used_onchain = HashSet::new();
    let mut used_leaf = HashSet::new();
    // Where each offchain output of the intent landed: (leaf index, output index in that leaf).
    let mut placements = HashMap::new();

    for (index, output) in intent.proof.unsigned_tx.output.iter().enumerate() {
        // Nothing to pay: a zero-value output, or an `OP_RETURN` such as the asset packet (which is
        // unspendable even with a value).
        if output.value == Amount::ZERO || output.script_pubkey.is_op_return() {
            continue;
        }

        if onchain_indexes.contains(&index) {
            let found = commitment_tx
                .unsigned_tx
                .output
                .iter()
                .enumerate()
                .find(|(i, o)| !used_onchain.contains(i) && *o == output)
                .map(|(i, _)| i);

            match found {
                Some(i) => {
                    used_onchain.insert(i);
                }
                None => {
                    return Err(Error::ad_hoc(format!(
                        "onchain output {index} of the intent ({} to {}) \
                         is not in the commitment transaction",
                        output.value, output.script_pubkey
                    )));
                }
            }
        } else {
            let found = leaves.iter().enumerate().find_map(|(leaf_index, leaf)| {
                leaf.unsigned_tx
                    .output
                    .iter()
                    .enumerate()
                    .find(|(i, o)| !used_leaf.contains(&(leaf_index, *i)) && *o == output)
                    .map(|(i, _)| (leaf_index, i))
            });

            match found {
                Some(key) => {
                    used_leaf.insert(key);
                    placements.insert(index, key);
                }
                None => {
                    return Err(Error::ad_hoc(format!(
                        "offchain output {index} of the intent ({} to {}) \
                         is not in the VTXO tree",
                        output.value, output.script_pubkey
                    )));
                }
            }
        }
    }

    validate_asset_allocations(leaves, intent, &placements)
}

/// Check that the batch keeps the asset allocations of the intent's asset packet.
///
/// arkd copies the intent's asset packet into the leaf that pays the intent, keeping its asset IDs,
/// output indexes and amounts, and replacing the inputs of each group with a reference to the
/// intent. An output index is then read against the leaf: it must be where the intent output it
/// named landed (`placements`).
fn validate_asset_allocations(
    leaves: &[&Psbt],
    intent: &Intent,
    placements: &HashMap<usize, (usize, usize)>,
) -> Result<(), Error> {
    let Some(intent_groups) = find_asset_packet(&intent.proof.unsigned_tx)? else {
        return Ok(());
    };

    let intent_txid = intent.proof.unsigned_tx.compute_txid();
    let mut leaf_packets: HashMap<usize, Vec<DecodedAssetGroup>> = HashMap::new();

    for group in intent_groups {
        let asset_id = group
            .asset_id
            .ok_or_else(|| Error::ad_hoc("intent asset packet issues a new asset"))?;

        for expected in group.outputs {
            let intent_output = expected.output_index as usize;
            let (leaf_index, leaf_output) = *placements.get(&intent_output).ok_or_else(|| {
                Error::ad_hoc(format!(
                    "asset {asset_id} goes to output {intent_output} of the intent, \
                         which is not an offchain output paid by the VTXO tree"
                ))
            })?;

            let leaf_groups = match leaf_packets.entry(leaf_index) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let groups =
                        find_asset_packet(&leaves[leaf_index].unsigned_tx)?.ok_or_else(|| {
                            Error::ad_hoc(format!(
                                "VTXO tree leaf paying output {intent_output} of the intent \
                                 carries no asset packet"
                            ))
                        })?;
                    // One group per asset: with two, a check of the first would say nothing
                    // about what the second assigns.
                    let mut seen = HashSet::new();
                    for id in groups.iter().filter_map(|g| g.asset_id) {
                        if !seen.insert(id) {
                            return Err(Error::ad_hoc(format!(
                                "VTXO tree leaf asset packet lists asset {id} twice"
                            )));
                        }
                    }
                    entry.insert(groups)
                }
            };

            let leaf_group = leaf_groups
                .iter()
                .find(|g| g.asset_id == Some(asset_id))
                .ok_or_else(|| {
                    Error::ad_hoc(format!(
                        "asset {asset_id} is missing from the VTXO tree leaf asset packet"
                    ))
                })?;

            // arkd builds each leaf packet from a single intent, replacing every group's inputs
            // with one input naming that intent's proof txid. Any input naming another intent (or
            // none at all) means the asset was not carried over from ours. The input's index
            // points at the leaf's own input, so only the txid tells us where the asset came from.
            let from_intent = !leaf_group.inputs.is_empty()
                && leaf_group.inputs.iter().all(|input| {
                    matches!(input, DecodedAssetInput::Intent { txid, .. } if *txid == intent_txid)
                });
            if !from_intent {
                return Err(Error::ad_hoc(format!(
                    "asset {asset_id} in the VTXO tree leaf is not taken from our intent"
                )));
            }

            let amount = leaf_group
                .outputs
                .iter()
                .find(|o| o.output_index as usize == leaf_output)
                .map(|o| o.amount);
            if amount != Some(expected.amount) {
                let assigned = amount.map_or_else(|| "none".to_string(), |a| a.to_string());
                return Err(Error::ad_hoc(format!(
                    "VTXO tree leaf assigns {assigned} of asset {asset_id} to output \
                     {leaf_output}, expected {}",
                    expected.amount
                )));
            }
        }
    }

    Ok(())
}

/// Every node of the VTXO tree must end with the P2A anchor output: without it, we could not bump
/// the node's fee to publish it in a unilateral exit.
///
/// Only one: a second zero-value anchor would make the node carry two dust outputs, which standard
/// relay policy rejects.
fn validate_anchors(graph: &TxGraph) -> Result<(), Error> {
    let tx = &graph.root().unsigned_tx;
    let anchor = crate::anchor_output();

    if tx.output.last() != Some(&anchor) {
        return Err(Error::ad_hoc(format!(
            "VTXO tree node {} does not end with an anchor output",
            tx.compute_txid()
        )));
    }

    let anchors = tx
        .output
        .iter()
        .filter(|o| o.script_pubkey == anchor.script_pubkey)
        .count();
    if anchors != 1 {
        return Err(Error::ad_hoc(format!(
            "VTXO tree node {} has {anchors} anchor outputs, expected 1",
            tx.compute_txid()
        )));
    }

    for (_, child) in graph.children() {
        validate_anchors(child)?;
    }

    Ok(())
}

fn validate_edges(
    secp: &Secp256k1<All>,
    sweep_script: &TreeTxOutputScript,
    graph: &TxGraph,
) -> Result<(), Error> {
    for (output_index, child) in graph.children() {
        // `TxGraph::validate` guarantees that the output exists.
        let parent_output = graph
            .root()
            .unsigned_tx
            .output
            .get(output_index as usize)
            .ok_or_else(|| Error::ad_hoc(format!("parent output {output_index} not found")))?;

        let expected = cosigners_output_script(secp, sweep_script, child.root())?;
        if parent_output.script_pubkey != expected {
            return Err(Error::ad_hoc(format!(
                "output {output_index} of VTXO tree node {} is not locked to \
                 the cosigners of the node that spends it",
                graph.root().unsigned_tx.compute_txid()
            )));
        }

        validate_edges(secp, sweep_script, child)?;
    }

    Ok(())
}

/// The script of the output that `tx` spends, as its cosigners and the operator agreed it: the
/// aggregate key of the cosigners, tweaked with the operator's sweep leaf.
fn cosigners_output_script(
    secp: &Secp256k1<All>,
    sweep_script: &TreeTxOutputScript,
    tx: &Psbt,
) -> Result<ScriptBuf, Error> {
    let mut cosigner_pks = extract_cosigner_pks_from_vtxo_psbt(tx)?;
    if cosigner_pks.is_empty() {
        return Err(Error::ad_hoc(format!(
            "VTXO tree node {} has no cosigner public keys",
            tx.unsigned_tx.compute_txid()
        )));
    }

    // Same order as when signing, see `sign_batch_tree_tx`.
    cosigner_pks.sort_by_key(|k| k.serialize());

    let cosigner_pks = cosigner_pks
        .into_iter()
        .map(to_musig_pk)
        .collect::<Vec<_>>();
    let key_agg_cache = musig::KeyAggCache::new(&cosigner_pks.iter().collect::<Vec<_>>());
    let agg_pk = from_musig_xonly(key_agg_cache.agg_pk());

    let spend_info = sweep_script.sweep_spend_leaf(secp, agg_pk);

    Ok(ScriptBuf::new_p2tr_tweaked(spend_info.output_key()))
}

fn sum_outputs(outputs: &[TxOut]) -> Result<Amount, Error> {
    outputs
        .iter()
        .try_fold(Amount::ZERO, |acc, o| acc.checked_add(o.value))
        .ok_or_else(|| Error::ad_hoc("output amounts overflow"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intent::IntentMessage;
    use crate::TxGraphChunk;
    use crate::VTXO_COSIGNER_PSBT_KEY;
    use crate::VTXO_INPUT_INDEX;
    use bitcoin::absolute::LockTime;
    use bitcoin::key::Keypair;
    use bitcoin::psbt;
    use bitcoin::secp256k1::PublicKey;
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::transaction::Version;
    use bitcoin::Transaction;
    use bitcoin::TxIn;
    use bitcoin::Txid;
    use std::collections::HashMap;

    const EXPIRY: Sequence = Sequence(144);

    fn pk(i: u8) -> PublicKey {
        let secp = Secp256k1::new();
        Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[i; 32]).unwrap()).public_key()
    }

    fn server_pk() -> XOnlyPublicKey {
        pk(100).x_only_public_key().0
    }

    fn vtxo_script(i: u8) -> ScriptBuf {
        ScriptBuf::new_p2tr(&Secp256k1::new(), pk(i).x_only_public_key().0, None)
    }

    fn anchor() -> TxOut {
        crate::anchor_output()
    }

    fn node(previous_output: OutPoint, outputs: Vec<TxOut>, cosigners: &[PublicKey]) -> Psbt {
        let tx = Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output,
                sequence: Sequence::MAX,
                ..Default::default()
            }],
            output: outputs,
        };

        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        for (i, cosigner) in cosigners.iter().enumerate() {
            let mut key = VTXO_COSIGNER_PSBT_KEY.to_vec();
            key.push(i as u8);
            psbt.inputs[VTXO_INPUT_INDEX].unknown.insert(
                psbt::raw::Key {
                    type_value: 222,
                    key,
                },
                bitcoin::PublicKey::new(*cosigner).to_bytes(),
            );
        }

        psbt
    }

    /// The script an output spent by a node with `cosigners` must have.
    fn locked_to(cosigners: &[PublicKey], server_pk: XOnlyPublicKey) -> ScriptBuf {
        let dummy = node(OutPoint::null(), vec![], cosigners);
        cosigners_output_script(
            &Secp256k1::new(),
            &TreeTxOutputScript::new(EXPIRY, server_pk),
            &dummy,
        )
        .unwrap()
    }

    fn commitment(batch_output: TxOut) -> Psbt {
        let connector_output = TxOut {
            value: Amount::from_sat(330),
            script_pubkey: vtxo_script(50),
        };
        let tx = Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![batch_output, connector_output],
        };

        Psbt::from_unsigned_tx(tx).unwrap()
    }

    fn chunk(tx: Psbt, children: &[(u32, Txid)]) -> TxGraphChunk {
        TxGraphChunk {
            txid: None,
            tx,
            children: children.iter().copied().collect::<HashMap<_, _>>(),
        }
    }

    fn txid(psbt: &Psbt) -> Txid {
        psbt.unsigned_tx.compute_txid()
    }

    struct Batch {
        commitment: Psbt,
        root: Psbt,
        left: Psbt,
        right: Psbt,
    }

    impl Batch {
        fn graph(&self) -> TxGraph {
            TxGraph::new(vec![
                chunk(
                    self.root.clone(),
                    &[(0, txid(&self.left)), (1, txid(&self.right))],
                ),
                chunk(self.left.clone(), &[]),
                chunk(self.right.clone(), &[]),
            ])
            .unwrap()
        }

        fn validate(&self) -> Result<(), Error> {
            validate_vtxo_tx_graph(&self.graph(), &self.commitment, EXPIRY, server_pk())
        }
    }

    /// A commitment transaction whose batch output holds a root with two leaves: `left` pays
    /// 1_000 sats to `vtxo_script(1)`, `right` pays 2_000 sats to `vtxo_script(2)`.
    fn batch() -> Batch {
        let (a, b, c) = (pk(1), pk(2), pk(3));
        let server_pk = server_pk();

        let all = [a, b, c];
        let left_cosigners = [a, c];
        let right_cosigners = [b, c];

        let commitment = commitment(TxOut {
            value: Amount::from_sat(3_000),
            script_pubkey: locked_to(&all, server_pk),
        });

        let root = node(
            OutPoint::new(txid(&commitment), BATCH_OUTPUT_VTXO_INDEX),
            vec![
                TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: locked_to(&left_cosigners, server_pk),
                },
                TxOut {
                    value: Amount::from_sat(2_000),
                    script_pubkey: locked_to(&right_cosigners, server_pk),
                },
                anchor(),
            ],
            &all,
        );

        let left = node(
            OutPoint::new(txid(&root), 0),
            vec![
                TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: vtxo_script(1),
                },
                anchor(),
            ],
            &left_cosigners,
        );

        let right = node(
            OutPoint::new(txid(&root), 1),
            vec![
                TxOut {
                    value: Amount::from_sat(2_000),
                    script_pubkey: vtxo_script(2),
                },
                anchor(),
            ],
            &right_cosigners,
        );

        Batch {
            commitment,
            root,
            left,
            right,
        }
    }

    fn intent(outputs: Vec<TxOut>, onchain_output_indexes: Vec<usize>) -> Intent {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: outputs,
        };

        Intent::new(
            Psbt::from_unsigned_tx(tx).unwrap(),
            IntentMessage::Register {
                onchain_output_indexes,
                valid_at: 0,
                expire_at: 0,
                own_cosigner_pks: vec![],
            },
        )
    }

    #[test]
    fn accepts_valid_vtxo_tree() {
        batch().validate().unwrap();
    }

    #[test]
    fn rejects_root_not_spending_batch_output() {
        let mut batch = batch();
        batch.root.unsigned_tx.input[0].previous_output =
            OutPoint::new(txid(&batch.commitment), BATCH_OUTPUT_CONNECTORS_INDEX);
        // Re-attach the children to the modified root.
        batch.left.unsigned_tx.input[0].previous_output = OutPoint::new(txid(&batch.root), 0);
        batch.right.unsigned_tx.input[0].previous_output = OutPoint::new(txid(&batch.root), 1);

        let error = batch.validate().unwrap_err().to_string();

        assert!(error.contains("VTXO tree root spends"), "{error}");
    }

    #[test]
    fn rejects_root_amount_not_matching_batch_output() {
        let mut batch = batch();
        batch.commitment.unsigned_tx.output[0].value = Amount::from_sat(3_001);
        // Re-attach the tree to the modified commitment transaction.
        batch.root.unsigned_tx.input[0].previous_output =
            OutPoint::new(txid(&batch.commitment), BATCH_OUTPUT_VTXO_INDEX);
        batch.left.unsigned_tx.input[0].previous_output = OutPoint::new(txid(&batch.root), 0);
        batch.right.unsigned_tx.input[0].previous_output = OutPoint::new(txid(&batch.root), 1);

        let error = batch.validate().unwrap_err().to_string();

        assert!(error.contains("add up to"), "{error}");
    }

    #[test]
    fn rejects_batch_output_not_locked_to_root_cosigners() {
        let mut batch = batch();
        batch.commitment.unsigned_tx.output[0].script_pubkey = locked_to(&[pk(1)], server_pk());
        batch.root.unsigned_tx.input[0].previous_output =
            OutPoint::new(txid(&batch.commitment), BATCH_OUTPUT_VTXO_INDEX);
        batch.left.unsigned_tx.input[0].previous_output = OutPoint::new(txid(&batch.root), 0);
        batch.right.unsigned_tx.input[0].previous_output = OutPoint::new(txid(&batch.root), 1);

        let error = batch.validate().unwrap_err().to_string();

        assert!(error.contains("batch output is not locked"), "{error}");
    }

    #[test]
    fn rejects_tree_with_another_sweep_key() {
        let batch = batch();

        let error = validate_vtxo_tx_graph(
            &batch.graph(),
            &batch.commitment,
            EXPIRY,
            pk(101).x_only_public_key().0,
        )
        .unwrap_err()
        .to_string();

        assert!(error.contains("batch output is not locked"), "{error}");
    }

    #[test]
    fn rejects_child_output_not_locked_to_its_cosigners() {
        let mut batch = batch();
        // The left leaf claims cosigners the root output was not locked to.
        let (key, value) = batch.left.inputs[0].unknown.pop_first().unwrap();
        let _ = value;
        batch.left.inputs[0]
            .unknown
            .insert(key, bitcoin::PublicKey::new(pk(9)).to_bytes());

        let error = batch.validate().unwrap_err().to_string();

        assert!(error.contains("is not locked to the cosigners"), "{error}");
    }

    #[test]
    fn rejects_node_without_cosigners() {
        let mut batch = batch();
        batch.left.inputs[0].unknown.clear();

        let error = batch.validate().unwrap_err().to_string();

        assert!(error.contains("no cosigner public keys"), "{error}");
    }

    #[test]
    fn rejects_child_amount_not_matching_parent_output() {
        let mut batch = batch();
        batch.left.unsigned_tx.output[0].value = Amount::from_sat(999);

        let error = batch.validate().unwrap_err().to_string();

        assert!(error.contains("add up to"), "{error}");
    }

    #[test]
    fn rejects_child_not_spending_parent_output() {
        let mut batch = batch();
        batch.left.unsigned_tx.input[0].previous_output = OutPoint::new(txid(&batch.root), 1);

        let error = batch.validate().unwrap_err().to_string();

        assert!(error.contains("expected parent output"), "{error}");
    }

    #[test]
    fn rejects_node_without_anchor() {
        let mut batch = batch();
        // The anchor holds no sats, so the leaf still adds up to the root output.
        batch.right.unsigned_tx.output.pop();

        let error = batch.validate().unwrap_err().to_string();

        assert!(
            error.contains("does not end with an anchor output"),
            "{error}"
        );
    }

    #[test]
    fn accepts_connector_tree_on_connector_output() {
        let batch = batch();
        let connector = node(
            OutPoint::new(txid(&batch.commitment), BATCH_OUTPUT_CONNECTORS_INDEX),
            vec![anchor()],
            &[],
        );
        let graph = TxGraph::new(vec![chunk(connector, &[])]).unwrap();

        validate_connectors_tx_graph(&graph, &batch.commitment).unwrap();
    }

    #[test]
    fn rejects_node_with_two_anchors() {
        let mut batch = batch();
        // A second zero-value anchor changes neither the payment nor the leaf's total.
        batch.right.unsigned_tx.output.insert(1, anchor());

        let error = batch.validate().unwrap_err().to_string();

        assert!(error.contains("has 2 anchor outputs"), "{error}");
    }

    #[test]
    fn rejects_connector_root_spending_more_than_connector_output() {
        let batch = batch();
        // The connector output holds 330 sats.
        let connector = node(
            OutPoint::new(txid(&batch.commitment), BATCH_OUTPUT_CONNECTORS_INDEX),
            vec![txout(331, vtxo_script(50)), anchor()],
            &[],
        );
        let graph = TxGraph::new(vec![chunk(connector, &[])]).unwrap();

        let error = validate_connectors_tx_graph(&graph, &batch.commitment)
            .unwrap_err()
            .to_string();

        assert!(error.contains("holds only 0.00000330 BTC"), "{error}");
    }

    #[test]
    fn accepts_connector_root_paying_a_fee() {
        let batch = batch();
        let connector = node(
            OutPoint::new(txid(&batch.commitment), BATCH_OUTPUT_CONNECTORS_INDEX),
            vec![txout(300, vtxo_script(50)), anchor()],
            &[],
        );
        let graph = TxGraph::new(vec![chunk(connector, &[])]).unwrap();

        validate_connectors_tx_graph(&graph, &batch.commitment).unwrap();
    }

    #[test]
    fn rejects_connector_tree_on_other_output() {
        let batch = batch();
        let connector = node(
            OutPoint::new(txid(&batch.commitment), BATCH_OUTPUT_VTXO_INDEX),
            vec![anchor()],
            &[],
        );
        let graph = TxGraph::new(vec![chunk(connector, &[])]).unwrap();

        let error = validate_connectors_tx_graph(&graph, &batch.commitment)
            .unwrap_err()
            .to_string();

        assert!(error.contains("connector tree root spends"), "{error}");
    }

    fn txout(sats: u64, script: ScriptBuf) -> TxOut {
        TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: script,
        }
    }

    #[test]
    fn accepts_intent_paid_by_batch() {
        let batch = batch();
        let graph = batch.graph();

        let intent = intent(
            vec![
                txout(1_000, vtxo_script(1)),
                txout(0, ScriptBuf::new_op_return([1, 2, 3])),
                txout(330, vtxo_script(50)),
            ],
            vec![2],
        );

        validate_batch_outputs(&batch.commitment, &graph.leaves(), &intent).unwrap();
    }

    #[test]
    fn rejects_offchain_output_missing_from_tree() {
        let batch = batch();
        let graph = batch.graph();

        let intent = intent(vec![txout(1_000, vtxo_script(2))], vec![]);

        let error = validate_batch_outputs(&batch.commitment, &graph.leaves(), &intent)
            .unwrap_err()
            .to_string();

        assert!(error.contains("offchain output 0"), "{error}");
    }

    #[test]
    fn rejects_onchain_output_missing_from_commitment_tx() {
        let batch = batch();
        let graph = batch.graph();

        // Paid in the tree, but asked for onchain.
        let intent = intent(vec![txout(1_000, vtxo_script(1))], vec![0]);

        let error = validate_batch_outputs(&batch.commitment, &graph.leaves(), &intent)
            .unwrap_err()
            .to_string();

        assert!(error.contains("onchain output 0"), "{error}");
    }

    #[test]
    fn one_batch_output_pays_one_intent_output() {
        let batch = batch();
        let graph = batch.graph();

        let intent = intent(
            vec![txout(1_000, vtxo_script(1)), txout(1_000, vtxo_script(1))],
            vec![],
        );

        let error = validate_batch_outputs(&batch.commitment, &graph.leaves(), &intent)
            .unwrap_err()
            .to_string();

        assert!(error.contains("offchain output 1"), "{error}");
    }

    fn asset_id() -> crate::asset::AssetId {
        crate::asset::AssetId {
            txid: "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
                .parse()
                .unwrap(),
            group_index: 0,
        }
    }

    /// The asset packet our intent signs: 500 units of [`asset_id`] to output `vout`.
    fn intent_packet(vout: u16) -> TxOut {
        use crate::asset::packet::AssetGroup;
        use crate::asset::packet::AssetInput;
        use crate::asset::packet::AssetOutput;
        use crate::asset::packet::Packet;

        Packet {
            groups: vec![AssetGroup {
                asset_id: Some(asset_id()),
                control_asset: None,
                metadata: None,
                inputs: vec![AssetInput {
                    input_index: 1,
                    amount: 500,
                }],
                outputs: vec![AssetOutput {
                    output_index: vout,
                    amount: 500,
                }],
            }],
        }
        .to_txout()
    }

    /// The asset packet arkd writes in a leaf: [`asset_id`] taken from the intent `from`, with
    /// `outputs` as (output index, amount).
    fn leaf_packet(from: Txid, outputs: &[(u16, u64)]) -> TxOut {
        leaf_packet_of(&[leaf_group(Some(from), outputs)])
    }

    /// One encoded leaf group for [`asset_id`]: taken from the intent `from` (no inputs at all if
    /// `None`), with `outputs` as (output index, amount).
    fn leaf_group(from: Option<Txid>, outputs: &[(u16, u64)]) -> Vec<u8> {
        use crate::extension::encode_uvarint;
        use bitcoin::hashes::Hash;

        let reversed = |txid: Txid| {
            let mut bytes = txid.to_byte_array();
            bytes.reverse();
            bytes
        };

        let asset_id = asset_id();
        let mut group = vec![0x01];
        group.extend_from_slice(&reversed(asset_id.txid));
        group.extend_from_slice(&asset_id.group_index.to_le_bytes());
        match from {
            Some(from) => {
                group.extend_from_slice(&[0x01, 0x02]);
                group.extend_from_slice(&reversed(from));
                group.extend_from_slice(&[0x00, 0x00, 0x00]);
            }
            None => group.push(0x00),
        }
        encode_uvarint(&mut group, outputs.len() as u64);
        for (vout, amount) in outputs {
            group.push(0x01);
            group.extend_from_slice(&vout.to_le_bytes());
            encode_uvarint(&mut group, *amount);
        }

        group
    }

    fn leaf_packet_of(groups: &[Vec<u8>]) -> TxOut {
        let mut payload = vec![groups.len() as u8];
        for group in groups {
            payload.extend_from_slice(group);
        }

        crate::extension::packet_txout(0x00, &payload)
    }

    fn leaf(outputs: Vec<TxOut>) -> Psbt {
        node(OutPoint::null(), outputs, &[])
    }

    /// An intent paying 1_000 sats to `vtxo_script(1)` with 500 units of [`asset_id`].
    fn asset_intent() -> Intent {
        intent(vec![txout(1_000, vtxo_script(1)), intent_packet(0)], vec![])
    }

    fn validate_leaf(intent: &Intent, leaf: &Psbt) -> Result<(), Error> {
        validate_batch_outputs(&batch().commitment, &[leaf], intent)
    }

    #[test]
    fn accepts_leaf_keeping_intent_assets() {
        let intent = asset_intent();
        let from = intent.proof.unsigned_tx.compute_txid();

        let leaf = leaf(vec![
            txout(1_000, vtxo_script(1)),
            leaf_packet(from, &[(0, 500)]),
            anchor(),
        ]);

        validate_leaf(&intent, &leaf).unwrap();
    }

    #[test]
    fn rejects_leaf_without_asset_packet() {
        let intent = asset_intent();

        let leaf = leaf(vec![txout(1_000, vtxo_script(1)), anchor()]);

        let error = validate_leaf(&intent, &leaf).unwrap_err().to_string();

        assert!(error.contains("carries no asset packet"), "{error}");
    }

    #[test]
    fn rejects_leaf_assigning_less_of_the_asset() {
        let intent = asset_intent();
        let from = intent.proof.unsigned_tx.compute_txid();

        let leaf = leaf(vec![
            txout(1_000, vtxo_script(1)),
            leaf_packet(from, &[(0, 499)]),
            anchor(),
        ]);

        let error = validate_leaf(&intent, &leaf).unwrap_err().to_string();

        assert!(error.contains("expected 500"), "{error}");
    }

    #[test]
    fn rejects_leaf_assigning_the_asset_to_another_output() {
        let intent = asset_intent();
        let from = intent.proof.unsigned_tx.compute_txid();

        let leaf = leaf(vec![
            txout(1_000, vtxo_script(1)),
            txout(330, vtxo_script(9)),
            leaf_packet(from, &[(1, 500)]),
            anchor(),
        ]);

        let error = validate_leaf(&intent, &leaf).unwrap_err().to_string();

        assert!(error.contains("to output 0, expected 500"), "{error}");
    }

    #[test]
    fn rejects_leaf_asset_taken_from_another_intent() {
        let other = intent(vec![txout(2_000, vtxo_script(2))], vec![]);
        let from = other.proof.unsigned_tx.compute_txid();
        let intent = asset_intent();

        let leaf = leaf(vec![
            txout(1_000, vtxo_script(1)),
            leaf_packet(from, &[(0, 500)]),
            anchor(),
        ]);

        let error = validate_leaf(&intent, &leaf).unwrap_err().to_string();

        assert!(error.contains("not taken from our intent"), "{error}");
    }

    #[test]
    fn rejects_intent_issuing_a_new_asset() {
        use crate::asset::packet::AssetGroup;
        use crate::asset::packet::AssetOutput;
        use crate::asset::packet::Packet;

        let issuance = Packet {
            groups: vec![AssetGroup {
                asset_id: None,
                control_asset: None,
                metadata: None,
                inputs: vec![],
                outputs: vec![AssetOutput {
                    output_index: 0,
                    amount: 500,
                }],
            }],
        }
        .to_txout();
        let intent = intent(vec![txout(1_000, vtxo_script(1)), issuance], vec![]);
        let from = intent.proof.unsigned_tx.compute_txid();

        let leaf = leaf(vec![
            txout(1_000, vtxo_script(1)),
            leaf_packet(from, &[(0, 500)]),
            anchor(),
        ]);

        let error = validate_leaf(&intent, &leaf).unwrap_err().to_string();

        assert!(error.contains("issues a new asset"), "{error}");
    }

    #[test]
    fn rejects_leaf_asset_group_without_inputs() {
        let intent = asset_intent();

        let leaf = leaf(vec![
            txout(1_000, vtxo_script(1)),
            leaf_packet_of(&[leaf_group(None, &[(0, 500)])]),
            anchor(),
        ]);

        let error = validate_leaf(&intent, &leaf).unwrap_err().to_string();

        assert!(error.contains("not taken from our intent"), "{error}");
    }

    #[test]
    fn rejects_leaf_listing_the_asset_twice() {
        let intent = asset_intent();
        let from = intent.proof.unsigned_tx.compute_txid();

        let leaf = leaf(vec![
            txout(1_000, vtxo_script(1)),
            txout(330, vtxo_script(9)),
            leaf_packet_of(&[
                leaf_group(Some(from), &[(0, 500)]),
                leaf_group(Some(from), &[(1, 500)]),
            ]),
            anchor(),
        ]);

        let error = validate_leaf(&intent, &leaf).unwrap_err().to_string();

        assert!(error.contains("lists asset"), "{error}");
    }

    #[test]
    fn rejects_asset_index_shifted_by_onchain_output() {
        // The intent pays onchain first, so the asset goes to its output 1. The leaf holds only
        // the offchain output, at index 0, but its packet still says output 1.
        let mut batch = batch();
        batch
            .commitment
            .unsigned_tx
            .output
            .push(txout(5_000, vtxo_script(7)));
        let intent = intent(
            vec![
                txout(5_000, vtxo_script(7)),
                txout(1_000, vtxo_script(1)),
                intent_packet(1),
            ],
            vec![0],
        );
        let from = intent.proof.unsigned_tx.compute_txid();

        let leaf = leaf(vec![
            txout(1_000, vtxo_script(1)),
            leaf_packet(from, &[(1, 500)]),
            anchor(),
        ]);

        let error = validate_batch_outputs(&batch.commitment, &[&leaf], &intent)
            .unwrap_err()
            .to_string();

        assert!(error.contains("to output 0, expected 500"), "{error}");
    }
}
