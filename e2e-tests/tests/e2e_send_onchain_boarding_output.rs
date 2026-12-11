#![allow(clippy::unwrap_used)]

use bitcoin::address::NetworkUnchecked;
use bitcoin::key::Secp256k1;
use bitcoin::relative;
use bitcoin::Amount;
use common::init_tracing;
use common::set_up_client;
use common::Regtest;
use std::str::FromStr;
use std::sync::Arc;

mod common;

#[tokio::test]
#[ignore]
pub async fn send_onchain_boarding_output() {
    init_tracing();

    let regtest = Arc::new(Regtest::new());

    let secp = Secp256k1::new();

    let (alice, _) = set_up_client("alice".to_string(), regtest.clone(), secp.clone()).await;

    // To be able to spend a boarding output it needs to have been confirmed for at least
    // `boarding_exit_delay`.
    match alice
        .server_info()
        .await
        .unwrap()
        .boarding_exit_delay
        .to_relative_lock_time()
        .expect("boarding exit delay should be relative")
    {
        relative::LockTime::Blocks(height) => {
            regtest.set_outpoint_block_height_offset(height.value() as u64);
        }
        relative::LockTime::Time(time) => {
            regtest.set_outpoint_blocktime_offset((time.value() * 512) as u64);
        }
    };

    let alice_boarding_address = alice.get_boarding_address().await.unwrap();

    regtest
        .faucet_fund(&alice_boarding_address, Amount::ONE_BTC)
        .await;

    let (tx, prevouts) = alice
        .create_send_on_chain_transaction(
            bitcoin::Address::<NetworkUnchecked>::from_str(
                "bcrt1q8df4sx3hz63tq44ve3q6tr4qz0q30usk5sntpt",
            )
            .unwrap()
            .assume_checked(),
            Amount::from_btc(0.7).unwrap(),
            FEE_RATE,
        )
        .await
        .unwrap();

    assert_eq!(tx.input.len(), 1);
    assert_eq!(prevouts.len(), 1);

    let fee = prevouts.iter().map(|o| o.value).sum::<Amount>()
        - tx.output.iter().map(|o| o.value).sum::<Amount>();
    assert!(
        fee.to_sat() as f64 >= tx.vsize() as f64 * FEE_RATE,
        "fee {fee} too low for {} vB",
        tx.vsize()
    );

    for (i, prevout) in prevouts.iter().enumerate() {
        let script_pubkey = prevout.script_pubkey.clone();
        let amount = prevout.value;
        let spent_outputs = prevouts
            .iter()
            .map(|o| bitcoinconsensus::Utxo {
                script_pubkey: o.script_pubkey.as_bytes().as_ptr(),
                script_pubkey_len: o.script_pubkey.len() as u32,
                value: o.value.to_sat() as i64,
            })
            .collect::<Vec<_>>();

        bitcoinconsensus::verify(
            script_pubkey.as_bytes(),
            amount.to_sat(),
            bitcoin::consensus::serialize(&tx).as_slice(),
            Some(&spent_outputs),
            i,
        )
        .expect("valid input");
    }
}

/// Fee rate for the on-chain send, in sat/vB.
const FEE_RATE: f64 = 2.0;
