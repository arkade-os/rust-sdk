//! A wallet registers its renewal with an Arkade Executor (`Client::register_executor_renewal`):
//! the executor renews the coins paid to it, and the wallet spends them like any other.
//!
//! Needs the regtest stack's `executor` profile, an executor on `localhost:7280`.

#![allow(clippy::unwrap_used)]

use ark_bdk_wallet::Wallet;
use ark_client::executor::ExecutorRenewalOptions;
use ark_client::vtxo_watcher::VtxoWatcherConfig;
use ark_core::send::SendReceiver;
use ark_core::server::GetVtxosRequestFilter;
use ark_core::server::VirtualTxOutPoint;
use ark_executor::ExecutorClient;
use bitcoin::key::Secp256k1;
use bitcoin::Amount;
use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use common::init_tracing;
use common::set_up_client;
use common::Regtest;
use rand::thread_rng;
use std::sync::Arc;
use std::time::Duration;

mod common;

const EXECUTOR_URL: &str = "http://localhost:7280";

const VTXO_AMOUNT: Amount = Amount::from_sat(100_000);

type Client = ark_client::Client<Regtest, Wallet>;

#[tokio::test]
#[ignore]
pub async fn e2e_executor_renews_wallet_coins() {
    init_tracing();

    let regtest = Arc::new(Regtest::new());
    let secp = Secp256k1::new();
    let mut rng = thread_rng();

    let (alice, _) = set_up_client("alice".to_string(), regtest.clone(), secp.clone()).await;
    let alice = Arc::new(alice);
    let (bob, _) = set_up_client("bob".to_string(), regtest.clone(), secp.clone()).await;

    let executor = Arc::new(ExecutorClient::new(EXECUTOR_URL.to_string()));
    let renewal = alice
        .register_executor_renewal(&executor, ExecutorRenewalOptions::default())
        .await
        .unwrap();
    assert_eq!(
        alice.executor_renewal_contracts().unwrap()[0].0,
        renewal.address
    );
    let script = renewal.address.to_p2tr_script_pubkey();

    let _watcher =
        alice.start_vtxo_watcher_with_executor(executor.clone(), VtxoWatcherConfig::default());

    let boarding_address = bob.get_boarding_address().await.unwrap();
    regtest
        .faucet_fund(&boarding_address, Amount::from_sat(1_000_000))
        .await;
    bob.settle_all(&mut rng).await.unwrap();
    bob.send(vec![SendReceiver::bitcoin(renewal.address, VTXO_AMOUNT)])
        .await
        .unwrap();

    // The wallet sees the coin as its own.
    let coin = wait_for_coin(&alice, &script, None, Duration::from_secs(60)).await;
    assert_eq!(coin.amount, VTXO_AMOUNT);
    assert_eq!(alice.offchain_balance().await.unwrap().total(), VTXO_AMOUNT);

    // The executor renews it; regtest VTXOs expire after 512 seconds.
    let renewed = wait_for_coin(
        &alice,
        &script,
        Some(coin.outpoint),
        Duration::from_secs(600),
    )
    .await;
    assert_eq!(
        renewed.amount, VTXO_AMOUNT,
        "the regtest stack charges no fees"
    );
    assert!(renewed.expires_at > coin.expires_at);

    let details = executor
        .get_delegation(&renewal.address.encode())
        .await
        .unwrap();
    assert!(
        details
            .coins
            .iter()
            .any(|c| c.outpoint == coin.outpoint.to_string()
                && c.status == ark_executor::CoinStatus::Spent),
        "the executor renewed the coin"
    );

    // The wallet spends the renewed coin offchain, through the contract's forfeit leaf.
    let (bob_address, _) = bob.get_offchain_address().await.unwrap();
    let bob_before = bob.offchain_balance().await.unwrap().total();
    alice
        .send(vec![SendReceiver::bitcoin(
            bob_address,
            Amount::from_sat(30_000),
        )])
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(30), async {
        while bob.offchain_balance().await.unwrap().total() != bob_before + Amount::from_sat(30_000)
        {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .unwrap();

    // The wallet can also settle a covered coin itself: its intent reveals the contract's
    // covenant, so that arkd accepts the taptree.
    let second = Amount::from_sat(50_000);
    bob.send(vec![SendReceiver::bitcoin(renewal.address, second)])
        .await
        .unwrap();
    let coin = wait_for_coin(&alice, &script, None, Duration::from_secs(60)).await;
    assert_eq!(coin.amount, second);

    let alice_before = alice.offchain_balance().await.unwrap().total();
    alice.settle_all(&mut rng).await.unwrap().unwrap();
    assert_eq!(
        alice.offchain_balance().await.unwrap().total(),
        alice_before
    );
    assert!(alice
        .list_vtxos_filtered(GetVtxosRequestFilter::Spendable)
        .await
        .unwrap()
        .all_unspent()
        .all(|entry| entry.vtxo().script != script));
}

/// The first spendable coin of the wallet at `script` other than `other_than`.
async fn wait_for_coin(
    client: &Client,
    script: &ScriptBuf,
    other_than: Option<OutPoint>,
    timeout: Duration,
) -> VirtualTxOutPoint {
    tokio::time::timeout(timeout, async {
        loop {
            let list = client
                .list_vtxos_filtered(GetVtxosRequestFilter::Spendable)
                .await
                .unwrap();
            if let Some(coin) = list
                .all_unspent()
                .map(|entry| entry.vtxo())
                .find(|v| &v.script == script && Some(v.outpoint) != other_than)
            {
                return coin.clone();
            }

            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .unwrap()
}
