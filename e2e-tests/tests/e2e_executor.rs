//! An Arkade Executor renews a `DelegatedVtxo` without its owner (`ark_executor`).
//!
//! Needs the regtest stack's `executor` profile, an executor on `localhost:7280`.

#![allow(clippy::unwrap_used)]

use ark_core::send::SendReceiver;
use ark_core::server::GetVtxosRequest;
use ark_core::server::Info;
use ark_core::server::VirtualTxOutPoint;
use ark_core::VtxoList;
use ark_executor::CoinStatus;
use ark_executor::DelegatedVtxo;
use ark_executor::DelegationParams;
use ark_executor::DelegationStatus;
use ark_executor::ExecutorClient;
use ark_executor::DEFAULT_RENEWAL_TEMPLATE_ID;
use bitcoin::hex::DisplayHex;
use bitcoin::key::Keypair;
use bitcoin::key::Secp256k1;
use bitcoin::Amount;
use bitcoin::OutPoint;
use common::init_tracing;
use common::set_up_client;
use common::Regtest;
use rand::thread_rng;
use std::sync::Arc;
use std::time::Duration;

mod common;

const EXECUTOR_URL: &str = "http://localhost:7280";

const VTXO_AMOUNT: Amount = Amount::from_sat(100_000);

/// Far longer than any regtest VTXO lives, so the covenant lets the executor renew a coin at any
/// time. The executor still schedules the renewal itself, a few minutes before expiry.
const RENEWAL_WINDOW: u32 = 1_000_000_000;

/// Regtest VTXOs expire after 512 seconds.
const RENEWAL_TIMEOUT: Duration = Duration::from_secs(600);

#[tokio::test]
#[ignore]
pub async fn e2e_executor_renews_delegated_vtxo() {
    init_tracing();

    let regtest = Arc::new(Regtest::new());
    let secp = Secp256k1::new();
    let mut rng = thread_rng();

    let mut grpc = ark_grpc::Client::new("http://localhost:7070".to_string());
    grpc.connect().await.unwrap();
    let server_info = grpc.get_info().await.unwrap();

    let executor = ExecutorClient::new(EXECUTOR_URL.to_string());
    let info = executor.info().await.unwrap();
    assert_eq!(
        info.operator_pk().unwrap(),
        server_info.signer_pk.x_only_public_key().0
    );

    let owner_kp = Keypair::new(&secp, &mut rng);
    let params = DelegationParams {
        renewal_window: RENEWAL_WINDOW,
        ..DelegationParams::new(server_info.unilateral_exit_delay, server_info.network)
    };
    let contract = DelegatedVtxo::new(
        info.operator_pk().unwrap(),
        owner_kp.public_key(),
        params,
        server_info.network,
    )
    .unwrap();
    let address = contract.address().encode();

    let delegation = executor
        .register_delegation(DEFAULT_RENEWAL_TEMPLATE_ID, &contract.variables(), None)
        .await
        .unwrap();
    assert_eq!(delegation.status, DelegationStatus::Active);
    assert_eq!(delegation.template_id, DEFAULT_RENEWAL_TEMPLATE_ID);
    assert_eq!(
        delegation.inputs[0].script,
        contract.script_pubkey().as_bytes().to_lower_hex_string(),
        "the executor watches another address"
    );

    let (alice, _) = set_up_client("alice".to_string(), regtest.clone(), secp.clone()).await;
    let boarding_address = alice.get_boarding_address().await.unwrap();
    regtest
        .faucet_fund(&boarding_address, Amount::from_sat(1_000_000))
        .await;
    alice.settle_all(&mut rng).await.unwrap();
    alice
        .send(vec![SendReceiver::bitcoin(contract.address(), VTXO_AMOUNT)])
        .await
        .unwrap();

    let coin = wait_for_vtxo(
        &grpc,
        &contract,
        &server_info,
        None,
        Duration::from_secs(60),
    )
    .await;

    // The executor joins a batch for it on its own, before it expires.
    let renewed = wait_for_vtxo(
        &grpc,
        &contract,
        &server_info,
        Some(coin.outpoint),
        RENEWAL_TIMEOUT,
    )
    .await;
    assert!(renewed.expires_at > coin.expires_at);

    // The regtest stack charges no fees.
    assert_eq!(renewed.amount, VTXO_AMOUNT);
    assert!(!renewed.is_preconfirmed, "the renewed VTXO is a batch leaf");

    let details = executor.get_delegation(&address).await.unwrap();
    let spent = details
        .coins
        .iter()
        .find(|c| c.outpoint == coin.outpoint.to_string())
        .expect("the executor lists the coin it renewed");
    assert_eq!(spent.status, CoinStatus::Spent);
}

#[tokio::test]
#[ignore]
pub async fn e2e_executor_knows_no_unregistered_address() {
    init_tracing();

    let mut grpc = ark_grpc::Client::new("http://localhost:7070".to_string());
    grpc.connect().await.unwrap();
    let server_info = grpc.get_info().await.unwrap();

    let executor = ExecutorClient::new(EXECUTOR_URL.to_string());
    let info = executor.info().await.unwrap();

    let owner_kp = Keypair::new(&Secp256k1::new(), &mut thread_rng());
    let contract = DelegatedVtxo::new(
        info.operator_pk().unwrap(),
        owner_kp.public_key(),
        DelegationParams::new(server_info.unilateral_exit_delay, server_info.network),
        server_info.network,
    )
    .unwrap();

    let error = executor
        .get_delegation(&contract.address().encode())
        .await
        .unwrap_err();

    assert!(matches!(error, ark_executor::Error::NotFound(_)), "{error}");
}

/// The first spendable VTXO of `contract` other than `other_than`.
async fn wait_for_vtxo(
    grpc: &ark_grpc::Client,
    contract: &DelegatedVtxo,
    server_info: &Info,
    other_than: Option<OutPoint>,
    timeout: Duration,
) -> VirtualTxOutPoint {
    tokio::time::timeout(timeout, async {
        loop {
            let response = grpc
                .list_vtxos(GetVtxosRequest::new_for_addresses(std::iter::once(
                    contract.address(),
                )))
                .await
                .unwrap();

            let list = VtxoList::new(server_info.dust, response.vtxos);
            if let Some(coin) = list
                .spendable_offchain()
                .find(|v| Some(v.outpoint) != other_than)
                .cloned()
            {
                return coin;
            }

            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .unwrap()
}
