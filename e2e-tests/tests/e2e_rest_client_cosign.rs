#![allow(clippy::unwrap_used)]

use ark_rest::Client;
use bitcoin::absolute;
use bitcoin::hashes::Hash;
use bitcoin::transaction;
use bitcoin::Amount;
use bitcoin::OutPoint;
use bitcoin::Psbt;
use bitcoin::ScriptBuf;
use bitcoin::Sequence;
use bitcoin::Transaction;
use bitcoin::TxIn;
use bitcoin::TxOut;
use bitcoin::Txid;

mod common;

/// The client recognizes arkd's refusal over REST, so a caller knows that nothing was broadcast.
#[tokio::test]
#[ignore]
async fn e2e_rest_client_recognizes_a_refused_cosign_request() {
    common::init_tracing();

    let client = Client::new("http://localhost:7070".to_string()).unwrap();

    // Spends a transaction that doesn't exist.
    let psbt = Psbt::from_unsigned_tx(Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new_op_return([]),
        }],
    })
    .unwrap();

    let error = client.submit_onchain_tx(&psbt).await.unwrap_err();
    assert!(error.is_cosign_rejected(), "{error:?}");
}
