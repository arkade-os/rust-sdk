use super::*;
use crate::batch_validation::cosigners_output_script;
use crate::batch_validation::BATCH_OUTPUT_VTXO_INDEX;
use crate::intent::IntentMessage;
use crate::server::BatchFailed;
use crate::server::BatchFinalizationEvent;
use crate::server::BatchFinalizedEvent;
use crate::server::BatchStartedEvent;
use crate::server::TreeNoncesEvent;
use crate::server::TreeSigningStartedEvent;
use crate::server::TreeTxEvent;
use crate::server::TreeTxNoncePks;
use crate::tree_tx_output_script::TreeTxOutputScript;
use crate::TxGraphChunk;
use crate::VTXO_COSIGNER_PSBT_KEY;
use crate::VTXO_INPUT_INDEX;
use bitcoin::absolute::LockTime;
use bitcoin::key::Secp256k1;
use bitcoin::secp256k1::SecretKey;
use bitcoin::transaction::Version;
use bitcoin::Network;
use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use bitcoin::Transaction;
use bitcoin::TxIn;
use bitcoin::TxOut;
use rand::rngs::StdRng;
use rand::SeedableRng;
use std::cell::RefCell;

const EXPIRY: Sequence = Sequence(144);
const BATCH: &str = "our-batch";
const OTHER_BATCH: &str = "other-batch";
const INTENT_ID: &str = "our-intent";

fn kp(i: u8) -> Keypair {
    Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[i; 32]).expect("valid key"),
    )
}

fn server_pk() -> XOnlyPublicKey {
    kp(100).x_only_public_key().0
}

fn forfeit_address() -> Address {
    Address::p2tr(&Secp256k1::new(), server_pk(), None, Network::Regtest)
}

fn vtxo_script(i: u8) -> ScriptBuf {
    ScriptBuf::new_p2tr(&Secp256k1::new(), kp(i).x_only_public_key().0, None)
}

fn txid(psbt: &Psbt) -> Txid {
    psbt.unsigned_tx.compute_txid()
}

fn tx(previous_output: OutPoint, outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: Version(3),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output,
            sequence: Sequence::MAX,
            ..Default::default()
        }],
        output: outputs,
    }
}

/// A VTXO tree node spending `previous_output`, co-signed by `cosigner`.
fn node(previous_output: OutPoint, outputs: Vec<TxOut>, cosigner: PublicKey) -> Psbt {
    let mut psbt = Psbt::from_unsigned_tx(tx(previous_output, outputs)).expect("unsigned tx");
    let mut key = VTXO_COSIGNER_PSBT_KEY.to_vec();
    key.push(0);
    psbt.inputs[VTXO_INPUT_INDEX].unknown.insert(
        psbt::raw::Key {
            type_value: 222,
            key,
        },
        bitcoin::PublicKey::new(cosigner).to_bytes(),
    );

    psbt
}

/// A batch whose VTXO tree is a single node co-signed by `cosigner`, paying `amount` to `pays`.
struct Batch {
    commitment: Psbt,
    root: Psbt,
}

fn batch(cosigner: PublicKey, pays: ScriptBuf, amount: Amount) -> Batch {
    let locked = cosigners_output_script(
        &Secp256k1::new(),
        &TreeTxOutputScript::new(EXPIRY, server_pk()),
        &node(OutPoint::null(), vec![], cosigner),
    )
    .expect("output script");

    let commitment = Psbt::from_unsigned_tx(tx(
        OutPoint::null(),
        vec![
            TxOut {
                value: amount,
                script_pubkey: locked,
            },
            TxOut {
                value: Amount::from_sat(330),
                script_pubkey: vtxo_script(50),
            },
        ],
    ))
    .expect("unsigned tx");

    let root = node(
        OutPoint::new(txid(&commitment), BATCH_OUTPUT_VTXO_INDEX),
        vec![
            TxOut {
                value: amount,
                script_pubkey: pays,
            },
            crate::anchor_output(),
        ],
        cosigner,
    );

    Batch { commitment, root }
}

fn intent(outputs: Vec<TxOut>, onchain_output_indexes: Vec<usize>) -> Intent {
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn::default()],
        output: outputs,
    };

    Intent::new(
        Psbt::from_unsigned_tx(tx).expect("unsigned tx"),
        IntentMessage::Register {
            onchain_output_indexes,
            valid_at: 0,
            expire_at: 0,
            own_cosigner_pks: vec![],
        },
    )
}

fn params<'a>(
    intent: &'a Intent,
    cosigner_kps: &'a [Keypair],
    address: &'a Address,
) -> JoinBatch<'a> {
    JoinBatch {
        intent_id: INTENT_ID,
        intent,
        cosigner_kps,
        forfeits: Forfeits::Sign(&[]),
        onchain_inputs: &[],
        server_forfeit_pk: server_pk(),
        server_forfeit_address: address,
        dust: Amount::from_sat(330),
    }
}

fn intent_id_hash() -> String {
    sha256::Hash::hash(INTENT_ID.as_bytes())
        .as_byte_array()
        .to_lower_hex_string()
}

fn batch_started(id: &str, ours: bool) -> StreamEvent {
    StreamEvent::BatchStarted(BatchStartedEvent {
        id: id.to_string(),
        intent_id_hashes: match ours {
            true => vec![intent_id_hash()],
            false => vec!["someone-else".to_string()],
        },
        batch_expiry: EXPIRY,
    })
}

fn tree_tx(id: &str, psbt: Psbt) -> StreamEvent {
    StreamEvent::TreeTx(TreeTxEvent {
        id: id.to_string(),
        topic: vec![],
        batch_tree_event_type: BatchTreeEventType::Vtxo,
        tx_graph_chunk: TxGraphChunk {
            txid: None,
            tx: psbt,
            children: HashMap::new(),
        },
    })
}

fn tree_signing_started(id: &str, cosigner: PublicKey, commitment: &Psbt) -> StreamEvent {
    StreamEvent::TreeSigningStarted(TreeSigningStartedEvent {
        id: id.to_string(),
        cosigners_pubkeys: vec![cosigner],
        unsigned_commitment_tx: commitment.clone(),
    })
}

fn batch_finalization(id: &str, commitment: &Psbt) -> StreamEvent {
    StreamEvent::BatchFinalization(BatchFinalizationEvent {
        id: id.to_string(),
        commitment_tx: commitment.clone(),
    })
}

fn batch_finalized(id: &str, commitment: &Psbt) -> StreamEvent {
    StreamEvent::BatchFinalized(BatchFinalizedEvent {
        id: id.to_string(),
        commitment_txid: txid(commitment),
    })
}

fn batch_failed(id: &str) -> StreamEvent {
    StreamEvent::BatchFailed(BatchFailed {
        id: id.to_string(),
        reason: "nonce timeout".to_string(),
    })
}

fn no_forfeits(
    _: &mut psbt::Input,
    _: secp256k1::Message,
) -> Result<Vec<(schnorr::Signature, XOnlyPublicKey)>, Error> {
    panic!("no forfeit to sign")
}

fn handle(state: &mut BatchState, event: StreamEvent) -> Result<Next, Error> {
    state.handle(
        event,
        &mut StdRng::seed_from_u64(0),
        &mut no_forfeits,
        &no_boarding_inputs,
    )
}

fn assert_continue(next: Result<Next, Error>) {
    match next {
        Ok(Next::Continue) => {}
        other => panic!("expected to wait for the next event, got {other:?}"),
    }
}

#[test]
fn ignores_events_of_other_batches() {
    let cosigner = kp(1);
    let b = batch(
        cosigner.public_key(),
        vtxo_script(1),
        Amount::from_sat(1_000),
    );
    let intent = intent(
        vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: vtxo_script(1),
        }],
        vec![],
    );
    let address = forfeit_address();
    let kps = [cosigner];
    let mut state = BatchState::new(params(&intent, &kps, &address));

    // Before we join a batch, every batch is another batch.
    assert_continue(handle(&mut state, batch_started(OTHER_BATCH, false)));
    assert_continue(handle(&mut state, tree_tx(OTHER_BATCH, b.root.clone())));
    assert_continue(handle(&mut state, batch_failed(OTHER_BATCH)));

    match handle(&mut state, batch_started(BATCH, true)) {
        Ok(Next::Call(Call::ConfirmRegistration { intent_id })) => {
            assert_eq!(intent_id, INTENT_ID)
        }
        other => panic!("expected to confirm the registration, got {other:?}"),
    }

    // Another batch starting, its tree, its signing, its finalization and its failure: none of
    // them is ours.
    assert_continue(handle(&mut state, batch_started(OTHER_BATCH, true)));
    assert_continue(handle(&mut state, tree_tx(OTHER_BATCH, b.root.clone())));
    assert_continue(handle(
        &mut state,
        tree_signing_started(OTHER_BATCH, cosigner.public_key(), &b.commitment),
    ));
    assert_continue(handle(
        &mut state,
        batch_finalization(OTHER_BATCH, &b.commitment),
    ));
    assert_continue(handle(
        &mut state,
        batch_finalized(OTHER_BATCH, &b.commitment),
    ));
    assert_continue(handle(&mut state, batch_failed(OTHER_BATCH)));

    assert!(state.vtxo_graph_chunks.as_ref().is_some_and(Vec::is_empty));
    assert_eq!(state.step, Step::BatchStarted);

    let err = handle(&mut state, batch_failed(BATCH)).unwrap_err();
    assert!(err.to_string().contains("batch failed our-batch"), "{err}");
}

#[test]
fn cosigns_a_tree_that_pays_the_intent() {
    let cosigner = kp(1);
    let b = batch(
        cosigner.public_key(),
        vtxo_script(1),
        Amount::from_sat(1_000),
    );
    let intent = intent(
        vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: vtxo_script(1),
        }],
        vec![],
    );
    let address = forfeit_address();
    let kps = [cosigner];
    let mut state = BatchState::new(params(&intent, &kps, &address));

    handle(&mut state, batch_started(BATCH, true)).unwrap();
    assert_continue(handle(&mut state, tree_tx(BATCH, b.root.clone())));

    let nonces = match handle(
        &mut state,
        tree_signing_started(BATCH, cosigner.public_key(), &b.commitment),
    ) {
        Ok(Next::Calls(calls)) => match calls.as_slice() {
            [Call::SubmitTreeNonces {
                batch_id, nonces, ..
            }] => {
                assert_eq!(batch_id, BATCH);
                nonces.get(&txid(&b.root)).expect("nonce for the root")
            }
            other => panic!("expected our nonces, got {other:?}"),
        },
        other => panic!("expected our nonces, got {other:?}"),
    };

    let nonces_event = |id: &str| {
        StreamEvent::TreeNonces(TreeNoncesEvent {
            id: id.to_string(),
            topic: vec![],
            txid: txid(&b.root),
            nonces: TreeTxNoncePks::new(HashMap::from_iter([(
                cosigner.x_only_public_key().0,
                nonces,
            )])),
        })
    };

    assert_continue(handle(&mut state, nonces_event(OTHER_BATCH)));

    match handle(&mut state, nonces_event(BATCH)) {
        Ok(Next::Calls(calls)) => match calls.as_slice() {
            [Call::SubmitTreeSignatures { signatures, .. }] => {
                assert!(signatures.0.contains_key(&txid(&b.root)))
            }
            other => panic!("expected our signatures, got {other:?}"),
        },
        other => panic!("expected our signatures, got {other:?}"),
    }

    // Nothing to forfeit and no boarding input to sign.
    assert_continue(handle(&mut state, batch_finalization(BATCH, &b.commitment)));

    match handle(&mut state, batch_finalized(BATCH, &b.commitment)) {
        Ok(Next::Finalized(commitment_txid)) => assert_eq!(commitment_txid, txid(&b.commitment)),
        other => panic!("expected the batch to be finalized, got {other:?}"),
    }
}

#[test]
fn refuses_a_tree_that_does_not_pay_the_intent() {
    let cosigner = kp(1);
    // The tree pays someone else.
    let b = batch(
        cosigner.public_key(),
        vtxo_script(2),
        Amount::from_sat(1_000),
    );
    let intent = intent(
        vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: vtxo_script(1),
        }],
        vec![],
    );
    let address = forfeit_address();
    let kps = [cosigner];
    let mut state = BatchState::new(params(&intent, &kps, &address));

    handle(&mut state, batch_started(BATCH, true)).unwrap();
    handle(&mut state, tree_tx(BATCH, b.root)).unwrap();

    let err = handle(
        &mut state,
        tree_signing_started(BATCH, cosigner.public_key(), &b.commitment),
    )
    .unwrap_err();

    assert!(
        err.to_string()
            .contains("does not pay the outputs of our intent"),
        "{err}"
    );
    assert!(state.nonce_trees.is_empty());
}

#[test]
fn refuses_a_tree_that_is_not_rooted_in_the_commitment_tx() {
    let cosigner = kp(1);
    let b = batch(
        cosigner.public_key(),
        vtxo_script(1),
        Amount::from_sat(1_000),
    );
    let other = batch(
        cosigner.public_key(),
        vtxo_script(3),
        Amount::from_sat(2_000),
    );
    let intent = intent(
        vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: vtxo_script(1),
        }],
        vec![],
    );
    let address = forfeit_address();
    let kps = [cosigner];
    let mut state = BatchState::new(params(&intent, &kps, &address));

    handle(&mut state, batch_started(BATCH, true)).unwrap();
    handle(&mut state, tree_tx(BATCH, b.root)).unwrap();

    let err = handle(
        &mut state,
        tree_signing_started(BATCH, cosigner.public_key(), &other.commitment),
    )
    .unwrap_err();

    assert!(err.to_string().contains("invalid VTXO tree"), "{err}");
    assert!(state.nonce_trees.is_empty());
}

#[test]
fn refuses_a_finalization_of_another_commitment_tx_than_the_validated_one() {
    let cosigner = kp(1);
    let b = batch(
        cosigner.public_key(),
        vtxo_script(1),
        Amount::from_sat(1_000),
    );
    let other = batch(
        cosigner.public_key(),
        vtxo_script(3),
        Amount::from_sat(2_000),
    );
    let intent = intent(
        vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: vtxo_script(1),
        }],
        vec![],
    );
    let address = forfeit_address();
    let kps = [cosigner];
    let mut state = BatchState::new(params(&intent, &kps, &address));

    handle(&mut state, batch_started(BATCH, true)).unwrap();
    handle(&mut state, tree_tx(BATCH, b.root.clone())).unwrap();
    handle(
        &mut state,
        tree_signing_started(BATCH, cosigner.public_key(), &b.commitment),
    )
    .unwrap();

    let err = handle(&mut state, batch_finalization(BATCH, &other.commitment)).unwrap_err();

    assert!(
        err.to_string()
            .contains("is not the validated commitment transaction"),
        "{err}"
    );
}

#[test]
fn checks_onchain_outputs_when_tree_signing_is_skipped() {
    let payout = TxOut {
        value: Amount::from_sat(5_000),
        script_pubkey: vtxo_script(7),
    };
    let intent = intent(vec![payout.clone()], vec![0]);
    let address = forfeit_address();
    let mut state = BatchState::new(params(&intent, &[], &address));

    handle(&mut state, batch_started(BATCH, true)).unwrap();
    assert_eq!(state.step, Step::BatchSigningStarted);

    let without_payout = Psbt::from_unsigned_tx(tx(OutPoint::null(), vec![])).unwrap();
    let err = handle(&mut state, batch_finalization(BATCH, &without_payout)).unwrap_err();
    assert!(
        err.to_string()
            .contains("does not pay the outputs of our intent"),
        "{err}"
    );

    let mut state = BatchState::new(params(&intent, &[], &address));
    let with_payout = Psbt::from_unsigned_tx(tx(OutPoint::null(), vec![payout])).unwrap();

    handle(&mut state, batch_started(BATCH, true)).unwrap();
    assert_continue(handle(&mut state, batch_finalization(BATCH, &with_payout)));
    match handle(&mut state, batch_finalized(BATCH, &with_payout)) {
        Ok(Next::Finalized(commitment_txid)) => assert_eq!(commitment_txid, txid(&with_payout)),
        other => panic!("expected the batch to be finalized, got {other:?}"),
    }
}

#[test]
fn refuses_a_completion_of_another_commitment_tx_than_the_finalized_one() {
    let payout = TxOut {
        value: Amount::from_sat(5_000),
        script_pubkey: vtxo_script(7),
    };
    let intent = intent(vec![payout.clone()], vec![0]);
    let address = forfeit_address();
    let mut state = BatchState::new(params(&intent, &[], &address));
    let checked = Psbt::from_unsigned_tx(tx(OutPoint::null(), vec![payout.clone()])).unwrap();
    let other = Psbt::from_unsigned_tx(tx(
        OutPoint::null(),
        vec![
            payout,
            TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: vtxo_script(8),
            },
        ],
    ))
    .unwrap();

    handle(&mut state, batch_started(BATCH, true)).unwrap();
    assert_continue(handle(&mut state, batch_finalization(BATCH, &checked)));

    let err = handle(&mut state, batch_finalized(BATCH, &other)).unwrap_err();
    assert!(err.to_string().contains("not the checked one"), "{err}");
}

/// A server that records the calls it gets.
#[derive(Default)]
struct RecordingServer {
    calls: RefCell<Vec<String>>,
}

impl BatchServer for RecordingServer {
    type Error = String;

    async fn confirm_registration(&self, intent_id: String) -> Result<(), String> {
        self.calls
            .borrow_mut()
            .push(format!("confirm_registration {intent_id}"));
        Ok(())
    }

    async fn submit_tree_nonces(
        &self,
        batch_id: &str,
        _: PublicKey,
        _: NoncePks,
    ) -> Result<(), String> {
        self.calls
            .borrow_mut()
            .push(format!("submit_tree_nonces {batch_id}"));
        Ok(())
    }

    async fn submit_tree_signatures(
        &self,
        batch_id: &str,
        _: PublicKey,
        _: PartialSigTree,
    ) -> Result<(), String> {
        self.calls
            .borrow_mut()
            .push(format!("submit_tree_signatures {batch_id}"));
        Ok(())
    }

    async fn submit_signed_forfeit_txs(
        &self,
        forfeits: Vec<Psbt>,
        commitment_tx: Option<Psbt>,
    ) -> Result<(), String> {
        self.calls.borrow_mut().push(format!(
            "submit_signed_forfeit_txs {} {}",
            forfeits.len(),
            commitment_tx.is_some()
        ));
        Ok(())
    }
}

fn stream(events: Vec<StreamEvent>) -> impl Stream<Item = Result<StreamEvent, String>> + Unpin {
    futures::stream::iter(events.into_iter().map(Ok))
}

#[test]
fn join_batch_fails_with_its_batch_and_not_with_another() {
    let cosigner = kp(1);
    let b = batch(
        cosigner.public_key(),
        vtxo_script(1),
        Amount::from_sat(1_000),
    );
    let intent = intent(
        vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: vtxo_script(1),
        }],
        vec![],
    );
    let address = forfeit_address();
    let kps = [cosigner];
    let server = RecordingServer::default();

    let mut events = stream(vec![
        batch_started(BATCH, true),
        batch_finalization(OTHER_BATCH, &b.commitment),
        batch_failed(OTHER_BATCH),
        batch_failed(BATCH),
    ]);

    let err = futures::executor::block_on(join_batch(
        &server,
        &mut events,
        &mut StdRng::seed_from_u64(0),
        params(&intent, &kps, &address),
        no_forfeits,
        no_boarding_inputs,
    ))
    .unwrap_err();

    assert!(err.to_string().contains("batch failed our-batch"), "{err}");
    assert_eq!(
        server.calls.into_inner(),
        vec![format!("confirm_registration {INTENT_ID}")]
    );
}

#[test]
fn join_batch_fails_when_the_stream_ends() {
    let intent = intent(vec![], vec![]);
    let address = forfeit_address();
    let server = RecordingServer::default();

    let mut events = stream(vec![batch_started(OTHER_BATCH, false)]);

    let err = futures::executor::block_on(join_batch(
        &server,
        &mut events,
        &mut StdRng::seed_from_u64(0),
        params(&intent, &[], &address),
        no_forfeits,
        no_boarding_inputs,
    ))
    .unwrap_err();

    assert!(err.to_string().contains("stream ended"), "{err}");
    assert!(server.calls.into_inner().is_empty());
}
