use crate::Error;
use crate::VTXO_INPUT_INDEX;
use bitcoin::taproot::Signature;
use bitcoin::Psbt;
use bitcoin::Sequence;
use bitcoin::Txid;
use std::collections::HashMap;
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct TxGraph {
    root: Psbt,
    children: HashMap<u32, TxGraph>,
}

#[derive(Debug, Clone)]
pub struct TxGraphChunk {
    pub txid: Option<Txid>,
    pub tx: Psbt,
    pub children: HashMap<u32, Txid>,
}

impl TxGraph {
    pub fn new(chunks: Vec<TxGraphChunk>) -> Result<Self, Error> {
        if chunks.is_empty() {
            return Err(Error::ad_hoc("empty chunks"));
        }

        // Create a map to store all chunks by their txid for easy lookup.
        let mut chunks_by_txid = HashMap::new();

        for chunk in chunks {
            let txid = chunk.tx.unsigned_tx.compute_txid();
            Self::validate_finality(txid, &chunk.tx)?;

            chunks_by_txid.insert(txid, chunk);
        }

        // Find the root chunks (the ones that aren't referenced as a child).
        let mut root_txids = Vec::new();

        for txid in chunks_by_txid.keys() {
            let mut is_child = false;

            for (other_txid, other_chunk) in &chunks_by_txid {
                if other_txid == txid {
                    // Skip self.
                    continue;
                }

                // Check if the current chunk is a child of the other chunk.
                if other_chunk
                    .children
                    .values()
                    .any(|child_txid| child_txid == txid)
                {
                    is_child = true;
                    break;
                }
            }

            // If the chunk is not a child of any other chunk, it is a root.
            if !is_child {
                root_txids.push(*txid);
            }
        }

        if root_txids.is_empty() {
            return Err(Error::ad_hoc("no root chunk found"));
        }

        if root_txids.len() > 1 {
            return Err(Error::ad_hoc(format!(
                "multiple root chunks found: {root_txids:?}",
            )));
        }

        let mut visited = HashSet::new();
        let graph =
            Self::build_graph(root_txids[0], &chunks_by_txid, &mut visited)?.ok_or_else(|| {
                Error::ad_hoc(format!("chunk not found for root txid: {}", root_txids[0]))
            })?;

        // Verify that the number of chunks is equal to the number of nodes in the graph
        let chunk_count = chunks_by_txid.len();
        let node_count = graph.nb_of_nodes();
        if node_count != chunk_count {
            return Err(Error::ad_hoc(format!(
                "number of chunks ({chunk_count}) is not equal to \
                 the number of nodes in the graph ({node_count})",
            )));
        }

        Ok(graph)
    }

    /// Build the graph rooted at `root_txid`.
    ///
    /// A graph that reaches the same transaction twice (through a cycle or two parents) is rejected
    /// as soon as it does, before it is expanded any further: expanding it would recurse forever on
    /// a cycle and blow up exponentially on shared children.
    fn build_graph(
        root_txid: Txid,
        chunks_by_txid: &HashMap<Txid, TxGraphChunk>,
        visited: &mut HashSet<Txid>,
    ) -> Result<Option<Self>, Error> {
        let root_chunk = match chunks_by_txid.get(&root_txid) {
            Some(root_chunk) => root_chunk,
            None => return Ok(None),
        };

        if !visited.insert(root_txid) {
            return Err(Error::ad_hoc(format!(
                "tx graph reaches transaction {root_txid} more than once"
            )));
        }

        let mut children = HashMap::new();

        for (output_index, child_txid) in &root_chunk.children {
            if let Some(child_graph) = Self::build_graph(*child_txid, chunks_by_txid, visited)? {
                children.insert(*output_index, child_graph);
            }
        }

        Ok(Some(TxGraph {
            root: root_chunk.tx.clone(),
            children,
        }))
    }

    /// Check that the graph is coherent: every node has exactly one input, every child spends the
    /// parent output it hangs from, and the outputs of every child add up to that parent output.
    ///
    /// This says nothing about where the root comes from; see
    /// [`crate::batch_validation::validate_vtxo_tx_graph`] for that.
    pub fn validate(&self) -> Result<(), Error> {
        let tx = &self.root.unsigned_tx;
        let txid = tx.compute_txid();

        if tx.input.len() != 1 {
            return Err(Error::ad_hoc(format!(
                "tx graph node {txid} has {} inputs, expected 1",
                tx.input.len()
            )));
        }

        let nb_of_outputs = tx.output.len();

        // The last output is the anchor, so it can never have a child: hence the `- 1`. A graph can
        // be partial and only list some outputs as children. This bounds the count only; a child
        // claiming the anchor's index is refused by the VTXO tree checks in `batch_validation`,
        // since the anchor is not locked to any cosigners.
        if self.children.len() > nb_of_outputs.saturating_sub(1) {
            return Err(Error::ad_hoc(format!(
                "tx graph node {txid} has {} children, expected at most {}",
                self.children.len(),
                nb_of_outputs.saturating_sub(1)
            )));
        }

        for (output_index, child) in &self.children {
            let parent_output = tx.output.get(*output_index as usize).ok_or_else(|| {
                Error::ad_hoc(format!(
                    "tx graph node {txid} has no output {output_index} \
                     (nb of outputs: {nb_of_outputs})"
                ))
            })?;

            child.validate()?;

            let child_tx = &child.root.unsigned_tx;
            let expected = bitcoin::OutPoint::new(txid, *output_index);
            if child_tx.input[0].previous_output != expected {
                return Err(Error::ad_hoc(format!(
                    "input of tx graph node {} is {}, expected parent output {expected}",
                    child_tx.compute_txid(),
                    child_tx.input[0].previous_output
                )));
            }

            let children_sum = child_tx
                .output
                .iter()
                .try_fold(bitcoin::Amount::ZERO, |acc, o| acc.checked_add(o.value))
                .ok_or_else(|| Error::ad_hoc("tx graph output amounts overflow"))?;

            if children_sum != parent_output.value {
                return Err(Error::ad_hoc(format!(
                    "outputs of tx graph node {} add up to {children_sum}, \
                     but parent output {expected} holds {}",
                    child_tx.compute_txid(),
                    parent_output.value
                )));
            }
        }

        Ok(())
    }

    /// A non-final transaction cannot be broadcast on demand, so a non-final graph would give us an
    /// unroll path that is unusable exactly when we need it.
    fn validate_finality(txid: Txid, tx: &Psbt) -> Result<(), Error> {
        let lock_time = tx.unsigned_tx.lock_time.to_consensus_u32();
        if lock_time != 0 {
            return Err(Error::ad_hoc(format!(
                "non-zero lock time ({lock_time}) in tx graph chunk {txid}",
            )));
        }

        for input in &tx.unsigned_tx.input {
            let sequence = input.sequence;
            if sequence != Sequence::MAX {
                return Err(Error::ad_hoc(format!(
                    "non-final sequence ({sequence:#x}) in tx graph chunk {txid}",
                )));
            }
        }

        Ok(())
    }

    pub fn nb_of_nodes(&self) -> usize {
        let mut nb = 1;
        for child in self.children.values() {
            nb += child.nb_of_nodes();
        }
        nb
    }

    pub fn apply<F>(&mut self, f: F) -> Result<(), Error>
    where
        F: Fn(&mut TxGraph) -> Result<bool, Error> + Copy,
    {
        let should_continue = f(self)?;

        if !should_continue {
            return Ok(());
        }

        for child in self.children.values_mut() {
            child.apply(f)?;
        }

        Ok(())
    }

    pub fn find(&self, txid: &Txid) -> Option<&Self> {
        if self.root.unsigned_tx.compute_txid() == *txid {
            return Some(self);
        }

        for child in self.children.values() {
            if let Some(node) = child.find(txid) {
                return Some(node);
            }
        }

        None
    }

    pub fn as_map(&self) -> HashMap<Txid, &Psbt> {
        fn _as_map<'a>(graph: &'a TxGraph, map: &mut HashMap<Txid, &'a Psbt>) {
            map.insert(graph.root.unsigned_tx.compute_txid(), &graph.root);

            for child in graph.children.values() {
                _as_map(child, map);
            }
        }

        let mut map = HashMap::new();
        _as_map(self, &mut map);

        map
    }

    pub fn set_signature(&mut self, sig: Signature) {
        self.root.inputs[VTXO_INPUT_INDEX].tap_key_sig = Some(sig);
    }

    pub fn root(&self) -> &Psbt {
        &self.root
    }

    /// The children of the root, each with the index of the root output it spends.
    pub fn children(&self) -> impl Iterator<Item = (u32, &TxGraph)> {
        self.children.iter().map(|(index, child)| (*index, child))
    }

    /// Return all leaf nodes (transactions without children) in the graph.
    pub fn leaves(&self) -> Vec<&Psbt> {
        if self.children.is_empty() {
            return vec![&self.root];
        }

        let mut leaves = Vec::new();
        for child in self.children.values() {
            leaves.extend(child.leaves());
        }

        leaves
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::Amount;
    use bitcoin::ScriptBuf;
    use bitcoin::Transaction;
    use bitcoin::TxIn;
    use bitcoin::TxOut;

    fn chunk(value: u64, lock_time: LockTime, sequence: Sequence) -> TxGraphChunk {
        let tx = Transaction {
            version: Version(3),
            lock_time,
            input: vec![TxIn {
                sequence,
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        TxGraphChunk {
            txid: None,
            tx: Psbt::from_unsigned_tx(tx).unwrap(),
            children: HashMap::new(),
        }
    }

    fn final_chunk(value: u64) -> TxGraphChunk {
        chunk(value, LockTime::ZERO, Sequence::MAX)
    }

    fn txid(chunk: &TxGraphChunk) -> Txid {
        chunk.tx.unsigned_tx.compute_txid()
    }

    #[test]
    fn accepts_final_graph() {
        let child = final_chunk(1_000);

        let mut root = final_chunk(2_000);
        root.children.insert(0, txid(&child));

        let graph = TxGraph::new(vec![root, child]).unwrap();

        assert_eq!(graph.nb_of_nodes(), 2);
    }

    #[test]
    fn rejects_non_zero_lock_time() {
        let non_final = chunk(1_000, LockTime::from_consensus(800_000), Sequence::MAX);
        let non_final_txid = txid(&non_final);

        let error = TxGraph::new(vec![non_final]).unwrap_err().to_string();

        assert!(error.contains("lock time"), "{error}");
        assert!(error.contains("800000"), "{error}");
        assert!(error.contains(&non_final_txid.to_string()), "{error}");
    }

    #[test]
    fn rejects_non_final_sequence() {
        let non_final = chunk(1_000, LockTime::ZERO, Sequence::from_height(144));
        let non_final_txid = txid(&non_final);

        let error = TxGraph::new(vec![non_final]).unwrap_err().to_string();

        assert!(error.contains("sequence"), "{error}");
        assert!(error.contains("0x90"), "{error}");
        assert!(error.contains(&non_final_txid.to_string()), "{error}");
    }

    #[test]
    fn rejects_non_final_sequence_in_non_root_chunk() {
        let child = chunk(1_000, LockTime::ZERO, Sequence::ENABLE_RBF_NO_LOCKTIME);
        let child_txid = txid(&child);

        let mut root = final_chunk(2_000);
        root.children.insert(0, child_txid);

        let error = TxGraph::new(vec![root, child]).unwrap_err().to_string();

        assert!(error.contains("sequence"), "{error}");
        assert!(error.contains("0xfffffffd"), "{error}");
        assert!(error.contains(&child_txid.to_string()), "{error}");
    }

    #[test]
    fn rejects_chunk_reached_twice() {
        let shared = final_chunk(1_000);

        let mut root = final_chunk(2_000);
        root.children.insert(0, txid(&shared));
        root.children.insert(1, txid(&shared));

        let error = TxGraph::new(vec![root, shared]).unwrap_err().to_string();

        assert!(error.contains("more than once"), "{error}");
    }

    #[test]
    fn rejects_cycle() {
        let mut a = final_chunk(1_000);
        let mut b = final_chunk(1_001);
        let (a_txid, b_txid) = (txid(&a), txid(&b));
        a.children.insert(0, b_txid);
        b.children.insert(0, a_txid);

        let mut root = final_chunk(2_000);
        root.children.insert(0, a_txid);

        let error = TxGraph::new(vec![root, a, b]).unwrap_err().to_string();

        assert!(error.contains("more than once"), "{error}");
    }
}
