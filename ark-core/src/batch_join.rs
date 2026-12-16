//! Take part in a batch with an intent that is already registered.
//!
//! [`join_batch`] drives the batch protocol from the server's event stream: it confirms the
//! registration, co-signs the VTXO tree and hands over the forfeit transactions and the signed
//! boarding inputs. It needs nothing but a [`BatchServer`], so a wallet, a delegate or a keeper
//! that renews coins it holds no keys for can all use it.
//!
//! Before signing anything it checks that the batch pays the outputs of the intent (see
//! [`crate::batch_validation`]), and it ignores every event that belongs to another batch.

use crate::batch::aggregate_nonces;
use crate::batch::complete_delegate_forfeit_txs;
use crate::batch::create_and_sign_forfeit_txs;
use crate::batch::generate_nonce_tree;
use crate::batch::sign_batch_tree_tx;
use crate::batch::sign_commitment_psbt;
use crate::batch::NonceKps;
use crate::batch::OnChainInput;
use crate::batch_validation::validate_batch_outputs;
use crate::batch_validation::validate_connectors_tx_graph;
use crate::batch_validation::validate_vtxo_tx_graph;
use crate::intent;
use crate::intent::Intent;
use crate::server::BatchTreeEventType;
use crate::server::NoncePks;
use crate::server::PartialSigTree;
use crate::server::StreamEvent;
use crate::Error;
use crate::ErrorContext;
use crate::TxGraph;
use bitcoin::hashes::sha256;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::key::Keypair;
use bitcoin::psbt;
use bitcoin::secp256k1;
use bitcoin::secp256k1::schnorr;
use bitcoin::secp256k1::PublicKey;
use bitcoin::Address;
use bitcoin::Amount;
use bitcoin::Psbt;
use bitcoin::Sequence;
use bitcoin::Txid;
use bitcoin::XOnlyPublicKey;
use futures_core::Stream;
use musig::musig;
use rand::CryptoRng;
use rand::Rng;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;

/// The calls [`join_batch`] makes on the Ark server.
///
/// Implemented by `ark_grpc::Client` and `ark_rest::Client`.
pub trait BatchServer {
    type Error: fmt::Display;

    fn confirm_registration(
        &self,
        intent_id: String,
    ) -> impl Future<Output = Result<(), Self::Error>>;

    fn submit_tree_nonces(
        &self,
        batch_id: &str,
        cosigner_pk: PublicKey,
        nonces: NoncePks,
    ) -> impl Future<Output = Result<(), Self::Error>>;

    fn submit_tree_signatures(
        &self,
        batch_id: &str,
        cosigner_pk: PublicKey,
        signatures: PartialSigTree,
    ) -> impl Future<Output = Result<(), Self::Error>>;

    fn submit_signed_forfeit_txs(
        &self,
        signed_forfeit_txs: Vec<Psbt>,
        signed_commitment_tx: Option<Psbt>,
    ) -> impl Future<Output = Result<(), Self::Error>>;
}

/// The intent calls on the Ark server that go with [`BatchServer`].
///
/// Implemented by `ark_grpc::Client` and `ark_rest::Client`.
pub trait IntentServer {
    type Error: fmt::Display;

    /// Register `intent` and return its ID.
    fn register_intent(&self, intent: Intent) -> impl Future<Output = Result<String, Self::Error>>;

    /// Delete the queued intents spending the inputs of the delete proof `intent`.
    fn delete_intent(&self, intent: Intent) -> impl Future<Output = Result<(), Self::Error>>;
}

/// How the VTXO inputs of the intent are forfeited.
#[derive(Debug, Clone, Copy)]
pub enum Forfeits<'a> {
    /// Build a forfeit transaction for each of these inputs once the connectors are known, and
    /// sign it with the forfeit callback of [`join_batch`].
    ///
    /// Each input's spend info picks the forfeit leaf and its extra witness, if any, is written to
    /// the forfeit as a condition witness. The callback receives the forfeit's VTXO input and can
    /// add more fields to it.
    Sign(&'a [intent::Input]),
    /// Forfeits that were signed before the batch with `SIGHASH_ALL | ANYONECANPAY`, to be
    /// completed with the connectors (see [`crate::batch::complete_delegate_forfeit_txs`]).
    PreSigned(&'a [Psbt]),
}

impl Forfeits<'_> {
    fn is_empty(&self) -> bool {
        match self {
            Forfeits::Sign(inputs) => inputs.is_empty(),
            Forfeits::PreSigned(psbts) => psbts.is_empty(),
        }
    }
}

/// What [`join_batch`] needs to know about the intent and the server.
#[derive(Debug, Clone, Copy)]
pub struct JoinBatch<'a> {
    /// The ID the server gave the intent when it was registered.
    pub intent_id: &'a str,
    /// The registered intent. The batch must pay each of its outputs before we sign anything.
    pub intent: &'a Intent,
    /// The cosigner keys named in the intent message. Each of them co-signs the VTXO tree.
    pub cosigner_kps: &'a [Keypair],
    /// The VTXO inputs of the intent.
    pub forfeits: Forfeits<'a>,
    /// The boarding inputs of the intent, signed in the commitment transaction.
    pub onchain_inputs: &'a [OnChainInput],
    /// The server's forfeit public key, which also locks the sweep leaf of the VTXO tree.
    pub server_forfeit_pk: XOnlyPublicKey,
    /// Where forfeit transactions pay.
    pub server_forfeit_address: &'a Address,
    /// The server's dust limit: VTXOs below it are not forfeited.
    pub dust: Amount,
}

/// Sign the VTXO input of a forfeit transaction: given the input and its sighash, return a
/// signature for each key this signer holds in the forfeit leaf.
pub trait SignForfeitFn:
    FnMut(
    &mut psbt::Input,
    secp256k1::Message,
) -> Result<Vec<(schnorr::Signature, XOnlyPublicKey)>, Error>
{
}

impl<F> SignForfeitFn for F where
    F: FnMut(
        &mut psbt::Input,
        secp256k1::Message,
    ) -> Result<Vec<(schnorr::Signature, XOnlyPublicKey)>, Error>
{
}

/// Sign a boarding input of the commitment transaction with the key `pk`.
pub trait SignBoardingFn:
    Fn(&XOnlyPublicKey, &secp256k1::Message) -> Result<schnorr::Signature, Error>
{
}

impl<F> SignBoardingFn for F where
    F: Fn(&XOnlyPublicKey, &secp256k1::Message) -> Result<schnorr::Signature, Error>
{
}

/// A boarding signer for an intent without boarding inputs.
pub fn no_boarding_inputs(
    _: &XOnlyPublicKey,
    _: &secp256k1::Message,
) -> Result<schnorr::Signature, Error> {
    Err(Error::ad_hoc("no boarding inputs to sign"))
}

/// Take part in the next batch that selects the intent `params.intent_id` and return its
/// commitment TXID.
///
/// `events` is the server's event stream, subscribed to the intent's input outpoints and its
/// cosigner keys. Subscribe before registering the intent: a batch that starts in between would
/// otherwise go unseen.
///
/// Before co-signing the VTXO tree, the tree must be rooted in the commitment transaction and pay
/// every offchain output of the intent, and the commitment transaction every onchain output. An
/// intent without offchain outputs skips tree signing, and its outputs are checked against the
/// commitment transaction before the forfeits are signed.
///
/// Events of other batches are ignored. It fails when our batch fails, when the stream ends or
/// errs, or when the server asks us to sign something we did not agree to. The caller should then
/// delete the intent, which may still be queued.
///
/// The stream is read without a timeout: wrap it to bound the wait.
pub async fn join_batch<S, E, SE, R, F, B>(
    server: &S,
    events: &mut E,
    rng: &mut R,
    params: JoinBatch<'_>,
    mut sign_forfeit: F,
    sign_boarding: B,
) -> Result<Txid, Error>
where
    S: BatchServer,
    E: Stream<Item = Result<StreamEvent, SE>> + Unpin,
    SE: fmt::Display,
    R: Rng + CryptoRng,
    F: SignForfeitFn,
    B: SignBoardingFn,
{
    let mut batch = BatchState::new(params);

    loop {
        let event = match next(events).await {
            Some(Ok(event)) => event,
            Some(Err(e)) => return Err(Error::ad_hoc(format!("batch event stream error: {e}"))),
            None => return Err(Error::ad_hoc("batch event stream ended")),
        };

        match batch.handle(event, rng, &mut sign_forfeit, &sign_boarding)? {
            Next::Continue => {}
            Next::Call(call) => call.send(server).await?,
            Next::Calls(calls) => {
                for call in calls {
                    call.send(server).await?;
                }
            }
            Next::Finalized(txid) => return Ok(txid),
        }
    }
}

async fn next<E, T>(events: &mut E) -> Option<T>
where
    E: Stream<Item = T> + Unpin,
{
    std::future::poll_fn(|cx| Pin::new(&mut *events).poll_next(cx)).await
}

/// A call to the server that the batch protocol asks for.
#[derive(Debug)]
enum Call {
    ConfirmRegistration {
        intent_id: String,
    },
    SubmitTreeNonces {
        batch_id: String,
        cosigner_pk: PublicKey,
        nonces: NoncePks,
    },
    SubmitTreeSignatures {
        batch_id: String,
        cosigner_pk: PublicKey,
        signatures: PartialSigTree,
    },
    SubmitSignedForfeitTxs {
        forfeits: Vec<Psbt>,
        commitment_tx: Option<Psbt>,
    },
}

impl Call {
    async fn send<S>(self, server: &S) -> Result<(), Error>
    where
        S: BatchServer,
    {
        let (what, result) = match self {
            Call::ConfirmRegistration { intent_id } => (
                "failed to confirm intent registration",
                server.confirm_registration(intent_id).await,
            ),
            Call::SubmitTreeNonces {
                batch_id,
                cosigner_pk,
                nonces,
            } => (
                "failed to submit VTXO nonce tree",
                server
                    .submit_tree_nonces(&batch_id, cosigner_pk, nonces)
                    .await,
            ),
            Call::SubmitTreeSignatures {
                batch_id,
                cosigner_pk,
                signatures,
            } => (
                "failed to submit VTXO batch-tree signatures",
                server
                    .submit_tree_signatures(&batch_id, cosigner_pk, signatures)
                    .await,
            ),
            Call::SubmitSignedForfeitTxs {
                forfeits,
                commitment_tx,
            } => (
                "failed to submit signed forfeit transactions",
                server
                    .submit_signed_forfeit_txs(forfeits, commitment_tx)
                    .await,
            ),
        };

        result.map_err(|e| Error::ad_hoc(format!("{what}: {e}")))
    }
}

/// What to do after an event.
#[derive(Debug)]
enum Next {
    Continue,
    Call(Call),
    Calls(Vec<Call>),
    Finalized(Txid),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Waiting for a batch that selects our intent.
    Start,
    /// Our batch started; waiting to co-sign its VTXO tree.
    BatchStarted,
    /// Co-signing the VTXO tree, or skipping it; waiting for the finalization.
    BatchSigningStarted,
    /// Forfeits sent; waiting for the batch to be finalized.
    Finalized,
}

/// The batch protocol, one event at a time.
struct BatchState<'a> {
    params: JoinBatch<'a>,
    intent_id_hash: String,
    /// Whether the intent asks for offchain outputs, and so for a VTXO tree to co-sign.
    has_offchain_outputs: bool,
    step: Step,
    batch_id: Option<String>,
    batch_expiry: Option<Sequence>,
    vtxo_graph_chunks: Option<Vec<crate::TxGraphChunk>>,
    vtxo_graph: Option<TxGraph>,
    connectors_graph_chunks: Option<Vec<crate::TxGraphChunk>>,
    /// The commitment transaction whose VTXO tree we validated and co-signed.
    unsigned_commitment_tx: Option<Psbt>,
    nonce_trees: HashMap<PublicKey, NonceKps>,
    agg_nonces: HashMap<Txid, musig::AggregatedNonce>,
    tree_signed: bool,
    /// The commitment transaction we signed forfeits or boarding inputs for, or would have.
    finalized_commitment_txid: Option<Txid>,
}

impl<'a> BatchState<'a> {
    fn new(params: JoinBatch<'a>) -> Self {
        let intent_id_hash = sha256::Hash::hash(params.intent_id.as_bytes())
            .as_byte_array()
            .to_lower_hex_string();

        let onchain_indexes = params.intent.onchain_output_indexes();
        let has_offchain_outputs = params
            .intent
            .proof
            .unsigned_tx
            .output
            .iter()
            .enumerate()
            .any(|(i, o)| {
                !onchain_indexes.contains(&i)
                    && o.value > Amount::ZERO
                    && !o.script_pubkey.is_op_return()
            });

        Self {
            params,
            intent_id_hash,
            has_offchain_outputs,
            step: Step::Start,
            batch_id: None,
            batch_expiry: None,
            vtxo_graph_chunks: Some(Vec::new()),
            vtxo_graph: None,
            connectors_graph_chunks: Some(Vec::new()),
            unsigned_commitment_tx: None,
            nonce_trees: HashMap::new(),
            agg_nonces: HashMap::new(),
            tree_signed: false,
            finalized_commitment_txid: None,
        }
    }

    /// Whether an event of batch `id` is for another batch than ours, or we have not joined one.
    ///
    /// The server sends some events, e.g. `BatchFinalization`, to every listener, so a client that
    /// missed its own batch failing would otherwise act on the next batch.
    fn is_other_batch(&self, id: &str) -> bool {
        self.batch_id.as_deref() != Some(id)
    }

    fn handle<R, F, B>(
        &mut self,
        event: StreamEvent,
        rng: &mut R,
        sign_forfeit: &mut F,
        sign_boarding: &B,
    ) -> Result<Next, Error>
    where
        R: Rng + CryptoRng,
        F: SignForfeitFn,
        B: SignBoardingFn,
    {
        match event {
            StreamEvent::BatchStarted(e) => {
                if self.step != Step::Start {
                    return Ok(Next::Continue);
                }

                if !e.intent_id_hashes.contains(&self.intent_id_hash) {
                    tracing::debug!(
                        batch_id = e.id,
                        intent_id = self.params.intent_id,
                        "Intent ID not found for batch"
                    );

                    return Ok(Next::Continue);
                }

                tracing::info!(
                    batch_id = e.id,
                    intent_id = self.params.intent_id,
                    "Intent ID found for batch"
                );

                self.batch_id = Some(e.id);
                self.batch_expiry = Some(e.batch_expiry);

                // Without offchain outputs there is no VTXO tree for us to co-sign.
                self.step = match self.has_offchain_outputs {
                    true => Step::BatchStarted,
                    false => Step::BatchSigningStarted,
                };

                Ok(Next::Call(Call::ConfirmRegistration {
                    intent_id: self.params.intent_id.to_string(),
                }))
            }
            StreamEvent::TreeTx(e) => {
                if !matches!(self.step, Step::BatchStarted | Step::BatchSigningStarted)
                    || self.is_other_batch(&e.id)
                {
                    return Ok(Next::Continue);
                }

                let chunks = match e.batch_tree_event_type {
                    BatchTreeEventType::Vtxo => &mut self.vtxo_graph_chunks,
                    BatchTreeEventType::Connector => &mut self.connectors_graph_chunks,
                };

                chunks
                    .as_mut()
                    .ok_or_else(|| {
                        Error::ad_hoc(format!(
                            "received unexpected {:?} batch-tree graph chunk",
                            e.batch_tree_event_type
                        ))
                    })?
                    .push(e.tx_graph_chunk);

                Ok(Next::Continue)
            }
            StreamEvent::TreeSignature(e) => {
                if self.step != Step::BatchSigningStarted || self.is_other_batch(&e.id) {
                    return Ok(Next::Continue);
                }

                match e.batch_tree_event_type {
                    BatchTreeEventType::Vtxo => {
                        let graph = self.vtxo_graph.as_mut().ok_or_else(|| {
                            Error::ad_hoc("received batch-tree signature without transaction graph")
                        })?;

                        graph.apply(|graph| {
                            if graph.root().unsigned_tx.compute_txid() != e.txid {
                                Ok(true)
                            } else {
                                graph.set_signature(e.signature);

                                Ok(false)
                            }
                        })?;

                        Ok(Next::Continue)
                    }
                    BatchTreeEventType::Connector => Err(Error::ad_hoc(
                        "received batch-tree signature for connector tree",
                    )),
                }
            }
            StreamEvent::TreeSigningStarted(e) => {
                if self.step != Step::BatchStarted || self.is_other_batch(&e.id) {
                    return Ok(Next::Continue);
                }

                self.build_vtxo_graph()?;
                let graph = self.vtxo_graph.as_ref().expect("just built");

                let batch_expiry = self
                    .batch_expiry
                    .ok_or_else(|| Error::ad_hoc("missing batch expiry"))?;

                validate_vtxo_tx_graph(
                    graph,
                    &e.unsigned_commitment_tx,
                    batch_expiry,
                    self.params.server_forfeit_pk,
                )
                .context("invalid VTXO tree")?;

                validate_batch_outputs(
                    &e.unsigned_commitment_tx,
                    &graph.leaves(),
                    self.params.intent,
                )
                .context("batch does not pay the outputs of our intent")?;

                tracing::info!(batch_id = e.id, "Batch signing started");

                let mut calls = Vec::with_capacity(self.params.cosigner_kps.len());
                for kp in self.params.cosigner_kps {
                    let cosigner_pk = kp.public_key();

                    if !e.cosigners_pubkeys.contains(&cosigner_pk) {
                        return Err(Error::ad_hoc(format!(
                            "own cosigner PK is not present in cosigner PKs: {cosigner_pk}"
                        )));
                    }

                    let nonce_tree =
                        generate_nonce_tree(rng, graph, cosigner_pk, &e.unsigned_commitment_tx)
                            .context("failed to generate VTXO nonce tree")?;

                    tracing::info!(%cosigner_pk, "Submitting nonce tree for cosigner PK");

                    calls.push(Call::SubmitTreeNonces {
                        batch_id: e.id.clone(),
                        cosigner_pk,
                        nonces: nonce_tree.to_nonce_pks(),
                    });

                    self.nonce_trees.insert(cosigner_pk, nonce_tree);
                }

                self.unsigned_commitment_tx = Some(e.unsigned_commitment_tx);
                self.step = Step::BatchSigningStarted;

                Ok(Next::Calls(calls))
            }
            StreamEvent::TreeNonces(e) => {
                if self.step != Step::BatchSigningStarted
                    || self.is_other_batch(&e.id)
                    || self.tree_signed
                {
                    return Ok(Next::Continue);
                }

                let ours = e.nonces.0.keys().any(|pk| {
                    self.params
                        .cosigner_kps
                        .iter()
                        .any(|kp| kp.x_only_public_key().0 == *pk)
                });
                if !ours {
                    tracing::debug!(
                        batch_id = e.id,
                        txid = %e.txid,
                        "Received irrelevant TreeNonces event"
                    );

                    return Ok(Next::Continue);
                }

                tracing::debug!(batch_id = e.id, txid = %e.txid, "Received TreeNonces event");

                self.agg_nonces.insert(e.txid, aggregate_nonces(e.nonces));

                // The graph is built and validated together in `TreeSigningStarted`. Never build it
                // here: we would sign a tree we did not validate.
                let nb_of_nodes = self
                    .vtxo_graph
                    .as_ref()
                    .ok_or_else(|| {
                        Error::ad_hoc("received batch-tree nonces before a validated VTXO tree")
                    })?
                    .nb_of_nodes();
                if self.agg_nonces.len() < nb_of_nodes {
                    return Ok(Next::Continue);
                }

                let calls = self.sign_vtxo_tree(&e.id)?;
                self.tree_signed = true;

                Ok(Next::Calls(calls))
            }
            StreamEvent::TreeNoncesAggregated(e) => {
                if !self.is_other_batch(&e.id) {
                    tracing::debug!(batch_id = e.id, "Batch combined nonces generated");
                }

                Ok(Next::Continue)
            }
            StreamEvent::BatchFinalization(e) => {
                if self.step != Step::BatchSigningStarted || self.is_other_batch(&e.id) {
                    return Ok(Next::Continue);
                }

                let commitment_txid = e.commitment_tx.unsigned_tx.compute_txid();
                tracing::debug!(%commitment_txid, "Batch finalization started");

                self.check_finalized_commitment_tx(&e.commitment_tx)?;
                self.finalized_commitment_txid = Some(commitment_txid);

                let forfeits = self.forfeits(&e.commitment_tx, sign_forfeit)?;

                let commitment_tx = if self.params.onchain_inputs.is_empty() {
                    None
                } else {
                    let mut commitment_tx = e.commitment_tx;
                    sign_commitment_psbt(
                        sign_boarding,
                        &mut commitment_tx,
                        self.params.onchain_inputs,
                    )?;

                    Some(commitment_tx)
                };

                self.step = Step::Finalized;

                if forfeits.is_empty() && commitment_tx.is_none() {
                    return Ok(Next::Continue);
                }

                Ok(Next::Call(Call::SubmitSignedForfeitTxs {
                    forfeits,
                    commitment_tx,
                }))
            }
            StreamEvent::BatchFinalized(e) => {
                if self.step != Step::Finalized || self.is_other_batch(&e.id) {
                    return Ok(Next::Continue);
                }

                if self.finalized_commitment_txid != Some(e.commitment_txid) {
                    return Err(Error::ad_hoc(format!(
                        "batch finalized with commitment transaction {}, not the checked one",
                        e.commitment_txid
                    )));
                }

                tracing::info!(batch_id = e.id, commitment_txid = %e.commitment_txid, "Batch finalized");

                Ok(Next::Finalized(e.commitment_txid))
            }
            StreamEvent::BatchFailed(e) => {
                if self.is_other_batch(&e.id) {
                    tracing::debug!(batch_id = e.id, reason = e.reason, "Unrelated batch failed");

                    return Ok(Next::Continue);
                }

                Err(Error::ad_hoc(format!(
                    "batch failed {}: {}",
                    e.id, e.reason
                )))
            }
            StreamEvent::Heartbeat | StreamEvent::StreamStarted(_) => Ok(Next::Continue),
        }
    }

    /// Build the VTXO tree from its chunks, unless we already did.
    fn build_vtxo_graph(&mut self) -> Result<(), Error> {
        if self.vtxo_graph.is_none() {
            let chunks = self
                .vtxo_graph_chunks
                .take()
                .ok_or_else(|| Error::ad_hoc("missing VTXO batch-tree graph chunks"))?;

            let graph = TxGraph::new(chunks).context("failed to build VTXO batch-tree graph")?;

            self.vtxo_graph = Some(graph);
        }

        Ok(())
    }

    /// Partially sign every VTXO tree transaction, once for each of our cosigner keys.
    fn sign_vtxo_tree(&mut self, batch_id: &str) -> Result<Vec<Call>, Error> {
        let graph = self
            .vtxo_graph
            .as_ref()
            .ok_or_else(|| Error::ad_hoc("missing VTXO batch-tree graph"))?;
        let commitment_tx = self
            .unsigned_commitment_tx
            .as_ref()
            .ok_or_else(|| Error::ad_hoc("missing commitment TX"))?;
        let batch_expiry = self
            .batch_expiry
            .ok_or_else(|| Error::ad_hoc("missing batch expiry"))?;

        let mut calls = Vec::with_capacity(self.params.cosigner_kps.len());
        for kp in self.params.cosigner_kps {
            let nonce_tree = self
                .nonce_trees
                .get_mut(&kp.public_key())
                .ok_or_else(|| Error::ad_hoc("missing nonce tree during batch protocol"))?;

            let mut signatures = PartialSigTree::default();
            for txid in graph.as_map().keys() {
                let agg_nonce = self.agg_nonces.get(txid).ok_or_else(|| {
                    Error::ad_hoc(format!("missing aggregated nonce PK for TX {txid}"))
                })?;

                let sigs = sign_batch_tree_tx(
                    *txid,
                    batch_expiry,
                    self.params.server_forfeit_pk,
                    kp,
                    *agg_nonce,
                    graph,
                    commitment_tx,
                    nonce_tree,
                )
                .context("failed to sign VTXO batch-tree transactions")?;

                signatures.0.extend(sigs.0);
            }

            calls.push(Call::SubmitTreeSignatures {
                batch_id: batch_id.to_string(),
                cosigner_pk: kp.public_key(),
                signatures,
            });
        }

        Ok(calls)
    }

    /// Check the commitment transaction we are asked to sign forfeits or boarding inputs for.
    ///
    /// If we signed the VTXO tree, it must be the commitment transaction whose tree we validated.
    /// If we did not (an intent without offchain outputs skips tree signing), it must pay every
    /// onchain output of our intent; an offchain output cannot be vouched for without a validated
    /// tree, so it is refused.
    fn check_finalized_commitment_tx(&self, commitment_tx: &Psbt) -> Result<(), Error> {
        let validated = match &self.unsigned_commitment_tx {
            Some(validated) => validated.unsigned_tx.compute_txid(),
            None => {
                return validate_batch_outputs(commitment_tx, &[], self.params.intent)
                    .context("batch does not pay the outputs of our intent");
            }
        };

        let txid = commitment_tx.unsigned_tx.compute_txid();
        if validated != txid {
            return Err(Error::ad_hoc(format!(
                "commitment transaction {txid} is not the validated commitment transaction \
                 {validated}"
            )));
        }

        Ok(())
    }

    fn forfeits<F>(
        &mut self,
        commitment_tx: &Psbt,
        sign_forfeit: &mut F,
    ) -> Result<Vec<Psbt>, Error>
    where
        F: SignForfeitFn,
    {
        if self.params.forfeits.is_empty() {
            return Ok(Vec::new());
        }

        let chunks = self
            .connectors_graph_chunks
            .take()
            .ok_or_else(|| Error::ad_hoc("received batch finalization event without connectors"))?;

        if chunks.is_empty() {
            tracing::debug!("No forfeit transactions");

            return Ok(Vec::new());
        }

        let connectors = TxGraph::new(chunks).context("failed to build connectors graph")?;

        validate_connectors_tx_graph(&connectors, commitment_tx)
            .context("invalid connector tree")?;

        let leaves = connectors.leaves();

        match self.params.forfeits {
            Forfeits::Sign(vtxo_inputs) => create_and_sign_forfeit_txs(
                sign_forfeit,
                vtxo_inputs,
                &leaves,
                self.params.server_forfeit_address,
                self.params.dust,
            ),
            Forfeits::PreSigned(psbts) => complete_delegate_forfeit_txs(psbts, &leaves),
        }
    }
}

#[cfg(test)]
mod tests;
