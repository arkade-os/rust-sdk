#![allow(deprecated)] // exercises the legacy delegator flow
#![allow(clippy::unwrap_used)]

use ark_core::contract::ContractType;
use ark_delegator::DelegatorClient;
use bitcoin::key::Secp256k1;
use bitcoin::Amount;
use common::init_tracing;
use common::set_up_client_with_delegator;
use common::Regtest;
use rand::thread_rng;
use std::sync::Arc;
use std::time::Duration;

mod common;

#[tokio::test]
#[ignore]
async fn fulmine_delegator_smoke() {
    init_tracing();

    let regtest = Arc::new(Regtest::new());
    let secp = Secp256k1::new();

    // Fulmine delegator HTTP API (local regtest stack).
    let delegator = Arc::new(DelegatorClient::new("http://localhost:7002".to_string()));
    let info = delegator.info().await.unwrap();

    let delegator_pk: bitcoin::PublicKey = info.pubkey.parse().unwrap();
    let delegator_pk: bitcoin::XOnlyPublicKey = delegator_pk.into();

    let (client, _) = set_up_client_with_delegator(
        "alice-delegator-smoke".to_string(),
        regtest.clone(),
        secp,
        delegator_pk,
    )
    .await;

    let client = Arc::new(client);

    // Sanity: configured client returns delegated (3-leaf) addresses.
    let (_, next_vtxo) = client.get_offchain_address().await.unwrap();
    assert_eq!(next_vtxo.delegator_pk(), Some(delegator_pk));

    // Start watcher and keep handle alive for the test duration.
    let _watcher = client.start_vtxo_watcher(
        delegator,
        ark_client::vtxo_watcher::VtxoWatcherConfig::default(),
    );

    let boarding_address = client.get_boarding_address().await.unwrap();
    let fund_amount = Amount::from_sat(100_000);
    let _outpoint = regtest.faucet_fund(&boarding_address, fund_amount).await;

    let mut rng = thread_rng();
    client.settle(&mut rng).await.unwrap();

    tokio::time::sleep(Duration::from_secs(5)).await;

    let vtxo_list = client.list_vtxos().await.unwrap();

    tracing::info!(?vtxo_list, "VTXOs after settlement");

    let has_unspent_delegated_vtxo = vtxo_list
        .all_unspent()
        .any(|entry| entry.contract().contract_type == ContractType::delegate_vtxo());

    assert!(
        has_unspent_delegated_vtxo,
        "expected at least one unspent delegated VTXO after settlement"
    );
}
