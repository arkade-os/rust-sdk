//! The script of the outputs of the batch tree (the VTXO tree): an aggregate key of the cosigners
//! of the transaction spending the output, plus a single script leaf letting the Ark server sweep
//! it after the batch expires.
//!
//! A cosigner uses it to check a batch tree before signing it: every output a tree transaction
//! spends (including the batch output of the commitment transaction, which the root spends) should
//! pay [`TreeTxOutputScript::script_pubkey`] for the aggregate key of that transaction's cosigners
//! (see [`crate::batch::extract_cosigner_pks_from_vtxo_psbt`] and
//! [`crate::batch::aggregate_cosigner_pk`]).

use crate::script::csv_sig_script;
use crate::script::tr_script_pubkey;
use bitcoin::key::Secp256k1;
use bitcoin::secp256k1::All;
use bitcoin::taproot::LeafVersion;
use bitcoin::taproot::TaprootBuilder;
use bitcoin::taproot::TaprootSpendInfo;
use bitcoin::ScriptBuf;
use bitcoin::XOnlyPublicKey;

/// The script of an _internal_ node of the batch-tree. By internal node we mean a non-leaf node.
///
/// This script allows the Ark server to sweep the entire output once the relative timelock
/// `vtxo_tree_expiry` (in blocks or in 512-second units) has passed since the output was included
/// in a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeTxOutputScript {
    script: ScriptBuf,
}

impl TreeTxOutputScript {
    /// The output script for a batch swept by `server` once the relative timelock
    /// `vtxo_tree_expiry` (blocks or time) has passed.
    pub fn new(vtxo_tree_expiry: bitcoin::Sequence, server: XOnlyPublicKey) -> Self {
        let script = csv_sig_script(vtxo_tree_expiry, server);

        Self { script }
    }

    /// The server's sweep leaf: a CSV of the batch expiry, then a signature of the server.
    pub fn sweep_script(&self) -> &ScriptBuf {
        &self.script
    }

    /// The taproot tree of an output with `aggregate_pk` as internal key and the sweep leaf as its
    /// only leaf.
    pub fn sweep_spend_leaf(
        &self,
        secp: &Secp256k1<All>,
        aggregate_pk: XOnlyPublicKey,
    ) -> TaprootSpendInfo {
        TaprootBuilder::new()
            .add_leaf_with_ver(0, self.script.clone(), LeafVersion::TapScript)
            .expect("valid sweep leaf")
            .finalize(secp, aggregate_pk)
            .expect("can be finalized")
    }

    /// The `script_pubkey` of a batch tree output that the cosigners with `aggregate_pk` spend.
    pub fn script_pubkey(&self, secp: &Secp256k1<All>, aggregate_pk: XOnlyPublicKey) -> ScriptBuf {
        tr_script_pubkey(&self.sweep_spend_leaf(secp, aggregate_pk))
    }
}
