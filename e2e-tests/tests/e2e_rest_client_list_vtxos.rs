#![allow(clippy::unwrap_used)]

use crate::common::wait_until_balance;
use ark_core::send::SendReceiver;
use ark_core::server::GetVtxosRequest;
use bitcoin::key::Secp256k1;
use bitcoin::Amount;
use common::init_tracing;
use common::set_up_client;
use common::Regtest;
use rand::thread_rng;
use std::collections::BTreeSet;
use std::sync::Arc;

mod common;

/// The REST client lists VTXOs for several scripts or outpoints in one request. arkd only accepts
/// repeated query keys (`scripts=a&scripts=b`); a comma-joined list is refused.
#[tokio::test]
#[ignore]
pub async fn rest_client_lists_vtxos_of_several_scripts_and_outpoints() {
    init_tracing();
    let regtest = Arc::new(Regtest::new());

    let secp = Secp256k1::new();
    let mut rng = thread_rng();

    let (alice, _) = set_up_client("alice".to_string(), regtest.clone(), secp.clone()).await;
    let (bob, _) = set_up_client("bob".to_string(), regtest.clone(), secp).await;

    let fund_amount = Amount::ONE_BTC;
    let boarding_address = alice.get_boarding_address().await.unwrap();
    regtest.faucet_fund(&boarding_address, fund_amount).await;
    alice.settle(&mut rng).await.unwrap();
    wait_until_balance!(&alice, confirmed: fund_amount);

    // Alice and Bob each hold a VTXO at their own offchain address.
    let to_bob = Amount::from_sat(100_000);
    let (bob_address, _) = bob.get_offchain_address().await.unwrap();
    alice
        .send(vec![SendReceiver::bitcoin(bob_address, to_bob)])
        .await
        .unwrap();
    wait_until_balance!(&bob, pre_confirmed: to_bob);
    // Alice's change sits at an address she already used; `get_offchain_address` would hand out a
    // fresh one, so query all of hers.
    let alice_addresses: Vec<_> = alice
        .get_offchain_addresses()
        .await
        .unwrap()
        .into_iter()
        .map(|(a, _)| a)
        .collect();

    let rest = ark_rest::Client::new("http://localhost:7070".to_string()).unwrap();
    rest.get_info().await.unwrap();

    let by_scripts = rest
        .list_vtxos(
            GetVtxosRequest::new_for_addresses(
                alice_addresses.iter().copied().chain([bob_address]),
            )
            .spendable_only()
            .unwrap(),
        )
        .await
        .unwrap();
    let scripts: BTreeSet<_> = by_scripts.vtxos.iter().map(|v| v.script.clone()).collect();
    let alice_scripts: BTreeSet<_> = alice_addresses
        .iter()
        .map(|a| a.to_p2tr_script_pubkey())
        .collect();
    assert!(
        scripts.contains(&bob_address.to_p2tr_script_pubkey()),
        "one request returns Bob's VTXO"
    );
    assert!(
        scripts.iter().any(|s| alice_scripts.contains(s)),
        "the same request returns Alice's change"
    );

    let outpoints: Vec<_> = by_scripts.vtxos.iter().map(|v| v.outpoint).collect();
    assert!(outpoints.len() >= 2);
    let by_outpoints = rest
        .list_vtxos(GetVtxosRequest::new_for_outpoints(&outpoints))
        .await
        .unwrap();
    assert_eq!(
        by_outpoints
            .vtxos
            .iter()
            .map(|v| v.outpoint)
            .collect::<BTreeSet<_>>(),
        outpoints.into_iter().collect::<BTreeSet<_>>(),
        "one request returns every listed outpoint"
    );
}
