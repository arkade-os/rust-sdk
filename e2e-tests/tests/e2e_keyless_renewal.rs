//! Keyless renewal of covenant VTXOs (`ark_client::renew`).
//!
//! The covenant is `DelegatedVtxo.renew` (ts-sdk `script/executor/delegated_vtxo.json`): arkd runs
//! it and signs the proof and the forfeit, so the renewal needs no owner key.
//!
//! The fee tests change the operator's fees, so this suite must run with `--test-threads=1`.

#![allow(clippy::unwrap_used)]

use ark_client::renew::renew_covenant_vtxos;
use ark_client::renew::RenewedVtxos;
use ark_core::renew::operator_covenant_leaf;
use ark_core::renew::CovenantVtxo;
use ark_core::renew::Renewal;
use ark_core::script::csv_sig_script;
use ark_core::send::SendReceiver;
use ark_core::server::GetVtxosRequest;
use ark_core::server::Info;
use ark_core::server::VirtualTxOutPoint;
use ark_core::Vtxo;
use ark_core::VtxoList;
use ark_script::opcodes::op;
use bitcoin::key::Keypair;
use bitcoin::key::Secp256k1;
use bitcoin::opcodes::all::*;
use bitcoin::Amount;
use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use bitcoin::Witness;
use bitcoin::XOnlyPublicKey;
use common::init_tracing;
use common::set_up_client;
use common::Regtest;
use fee_admin::fees;
use fee_admin::get_intent_fees;
use fee_admin::set_intent_fees;
use fee_admin::RestoreFees;
use rand::thread_rng;
use std::sync::Arc;
use std::time::Duration;

mod common;
mod fee_admin;

/// Far longer than any VTXO lives, so the renewal window is always open.
const RENEWAL_WINDOW: i64 = 1_000_000_000;

const VTXO_AMOUNT: Amount = Amount::from_sat(100_000);

/// `DelegatedVtxo.renew`: renew within `renewal_window` of expiry, through a `register` intent
/// without onchain outputs, into an output with the same script and assets, paying at most
/// `max_fee`.
fn renew_script(renewal_window: i64, max_fee: i64) -> ScriptBuf {
    ScriptBuf::builder()
        .push_opcode(op::PUSHEXPIRY)
        .push_int(renewal_window)
        .push_opcode(OP_SUB)
        .push_opcode(op::CHECKTIME)
        .push_opcode(OP_VERIFY)
        .push_slice(b"type")
        .push_opcode(op::INSPECTINTENTMESSAGE)
        .push_opcode(OP_VERIFY)
        .push_slice(b"register")
        .push_opcode(OP_EQUALVERIFY)
        .push_slice(b"onchain_output_indexes")
        .push_opcode(op::INSPECTINTENTMESSAGE)
        .push_opcode(OP_VERIFY)
        .push_slice(b"[]")
        .push_opcode(OP_EQUALVERIFY)
        .push_opcode(op::PUSHCURRENTINPUTINDEX)
        .push_int(1)
        .push_opcode(OP_SUB)
        .push_opcode(OP_DUP)
        .push_opcode(op::INSPECTOUTPUTVALUE)
        .push_int(max_fee)
        .push_opcode(OP_ADD)
        .push_opcode(op::PUSHCURRENTINPUTINDEX)
        .push_opcode(op::INSPECTINPUTVALUE)
        .push_opcode(OP_GREATERTHANOREQUAL)
        .push_opcode(OP_VERIFY)
        .push_int(5)
        .push_int(0)
        .push_opcode(op::TUNNEL)
        .into_script()
}

/// A `DelegatedVtxo` of `owner_pk`.
struct DelegatedVtxo {
    vtxo: Vtxo,
    renew_leaf: ScriptBuf,
    arkade_script: ScriptBuf,
    max_fee: Amount,
    cosigner: Option<XOnlyPublicKey>,
}

impl DelegatedVtxo {
    /// A `DelegatedVtxo` whose renew leaf also needs `cosigner`'s signature, if any.
    fn with_cosigner(
        server_info: &Info,
        owner_pk: XOnlyPublicKey,
        max_fee: Amount,
        cosigner: Option<XOnlyPublicKey>,
    ) -> Self {
        let secp = Secp256k1::new();
        let signer_pk = server_info.signer_pk.x_only_public_key().0;

        let arkade_script = renew_script(RENEWAL_WINDOW, max_fee.to_sat() as i64);
        let operator_leaf = operator_covenant_leaf(&signer_pk, &arkade_script).unwrap();
        let renew_leaf = match cosigner {
            None => operator_leaf,
            Some(cosigner) => {
                let mut leaf = ScriptBuf::builder()
                    .push_x_only_key(&cosigner)
                    .push_opcode(OP_CHECKSIGVERIFY)
                    .into_script();
                leaf.extend(operator_leaf.instructions().map(|i| i.unwrap()));
                leaf
            }
        };
        let forfeit_leaf = ScriptBuf::builder()
            .push_x_only_key(&owner_pk)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_x_only_key(&signer_pk)
            .push_opcode(OP_CHECKSIG)
            .into_script();
        let exit_leaf = csv_sig_script(server_info.unilateral_exit_delay, owner_pk);

        let vtxo = Vtxo::new_with_custom_scripts(
            &secp,
            signer_pk,
            owner_pk,
            vec![renew_leaf.clone(), forfeit_leaf, exit_leaf],
            server_info.unilateral_exit_delay,
            server_info.network,
        )
        .unwrap();

        Self {
            vtxo,
            renew_leaf,
            arkade_script,
            max_fee,
            cosigner,
        }
    }

    fn covenant_vtxo(&self, coin: &VirtualTxOutPoint) -> CovenantVtxo {
        CovenantVtxo {
            outpoint: coin.outpoint,
            amount: coin.amount,
            script_pubkey: self.vtxo.script_pubkey(),
            tapscripts: self.vtxo.tapscripts(),
            leaf: (
                self.renew_leaf.clone(),
                self.vtxo.get_spend_info(self.renew_leaf.clone()).unwrap(),
            ),
            arkade_script: self.arkade_script.clone(),
            arkade_witness: Witness::new(),
            condition_witness: vec![],
            other_arkade_script_hashes: vec![],
            extra_signer_keys: self.cosigner.into_iter().collect(),
            assets: coin.assets.clone(),
            is_swept: coin.is_swept,
            created_at: coin.created_at,
            expires_at: coin.expires_at,
            max_fee: self.max_fee,
        }
    }
}

async fn grpc_client() -> ark_grpc::Client {
    let mut client = ark_grpc::Client::new("http://localhost:7070".to_string());
    client.connect().await.unwrap();
    client
}

/// Fund a new `DelegatedVtxo` with `VTXO_AMOUNT` and return it with its coin.
async fn fund_delegated_vtxo(
    max_fee: Amount,
) -> (ark_grpc::Client, Info, DelegatedVtxo, VirtualTxOutPoint) {
    fund_delegated_vtxo_with_cosigner(max_fee, None).await
}

async fn fund_delegated_vtxo_with_cosigner(
    max_fee: Amount,
    cosigner: Option<XOnlyPublicKey>,
) -> (ark_grpc::Client, Info, DelegatedVtxo, VirtualTxOutPoint) {
    let regtest = Arc::new(Regtest::new());
    let secp = Secp256k1::new();
    let mut rng = thread_rng();

    let grpc = grpc_client().await;
    let server_info = grpc.get_info().await.unwrap();

    let (alice, _) = set_up_client("alice".to_string(), regtest.clone(), secp.clone()).await;
    let boarding_address = alice.get_boarding_address().await.unwrap();
    regtest
        .faucet_fund(&boarding_address, Amount::from_sat(1_000_000))
        .await;
    alice.settle_all(&mut rng).await.unwrap();

    let owner_kp = Keypair::new(&secp, &mut rng);
    let delegated = DelegatedVtxo::with_cosigner(
        &server_info,
        owner_kp.x_only_public_key().0,
        max_fee,
        cosigner,
    );

    alice
        .send(vec![SendReceiver::bitcoin(
            delegated.vtxo.to_ark_address(),
            VTXO_AMOUNT,
        )])
        .await
        .unwrap();

    let coin = wait_for_vtxo(&grpc, &delegated.vtxo, &server_info, None).await;

    (grpc, server_info, delegated, coin)
}

/// The first spendable VTXO of `vtxo`'s address other than `other_than`.
async fn wait_for_vtxo(
    grpc: &ark_grpc::Client,
    vtxo: &Vtxo,
    server_info: &Info,
    other_than: Option<OutPoint>,
) -> VirtualTxOutPoint {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let response = grpc
                .list_vtxos(GetVtxosRequest::new_for_addresses(std::iter::once(
                    vtxo.to_ark_address(),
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

async fn renew(
    grpc: &ark_grpc::Client,
    server_info: &Info,
    renewal: &Renewal,
) -> Result<RenewedVtxos, ark_client::Error> {
    let mut events = grpc.get_event_stream(renewal.topics()).await.unwrap();

    tokio::time::timeout(
        Duration::from_secs(120),
        renew_covenant_vtxos(
            grpc,
            &mut events,
            &mut thread_rng(),
            server_info,
            renewal,
            // No leaf names a key besides the operator's.
            |_, _| Ok(vec![]),
        ),
    )
    .await
    .unwrap()
}

fn renewal(server_info: &Info, delegated: &DelegatedVtxo, coin: &VirtualTxOutPoint) -> Renewal {
    Renewal::new(
        &[server_info.signer_pk.x_only_public_key().0],
        vec![delegated.covenant_vtxo(coin)],
        Keypair::new(&Secp256k1::new(), &mut thread_rng()),
    )
    .unwrap()
}

#[tokio::test]
#[ignore]
pub async fn e2e_keyless_covenant_renewal() {
    init_tracing();

    let (grpc, server_info, delegated, coin) = fund_delegated_vtxo(Amount::ZERO).await;

    let renewed = renew(
        &grpc,
        &server_info,
        &renewal(&server_info, &delegated, &coin),
    )
    .await
    .unwrap();

    tracing::info!(commitment_txid = %renewed.commitment_txid, "Renewed covenant VTXO");

    let new_coin = wait_for_vtxo(&grpc, &delegated.vtxo, &server_info, Some(coin.outpoint)).await;

    assert_eq!(renewed.fee, Amount::ZERO);
    assert_eq!(new_coin.amount, VTXO_AMOUNT);
    assert_eq!(new_coin.script, coin.script);
    assert!(new_coin.expires_at >= coin.expires_at);
    assert!(new_coin.commitment_txids.contains(&renewed.commitment_txid));
}

#[tokio::test]
#[ignore]
pub async fn e2e_keyless_renewal_refused_above_max_fee() {
    init_tracing();

    let _restore = RestoreFees(get_intent_fees());
    set_intent_fees(&fees("100.0", "0.0", "0.0", "0.0"));

    let (grpc, server_info, delegated, coin) = fund_delegated_vtxo(Amount::from_sat(99)).await;

    let err = renew(
        &grpc,
        &server_info,
        &renewal(&server_info, &delegated, &coin),
    )
    .await
    .unwrap_err();

    assert!(
        err.to_string().contains("more than the covenants allow"),
        "{err}"
    );

    // Nothing was registered: the coin is still there, unspent.
    let still = wait_for_vtxo(&grpc, &delegated.vtxo, &server_info, None).await;
    assert_eq!(still.outpoint, coin.outpoint);
}

#[tokio::test]
#[ignore]
pub async fn e2e_keyless_renewal_pays_fee_within_max_fee() {
    init_tracing();

    let _restore = RestoreFees(get_intent_fees());
    set_intent_fees(&fees("100.0", "0.0", "0.0", "0.0"));

    let (grpc, server_info, delegated, coin) = fund_delegated_vtxo(Amount::from_sat(1_000)).await;

    let renewed = renew(
        &grpc,
        &server_info,
        &renewal(&server_info, &delegated, &coin),
    )
    .await
    .unwrap();

    let new_coin = wait_for_vtxo(&grpc, &delegated.vtxo, &server_info, Some(coin.outpoint)).await;

    assert_eq!(renewed.fee, Amount::from_sat(100));
    assert_eq!(new_coin.amount, VTXO_AMOUNT - Amount::from_sat(100));
}

/// The operator runs the covenant itself: a renewal paying more than the covenant allows is
/// refused at registration even if the client thinks it may pay it.
#[tokio::test]
#[ignore]
pub async fn e2e_operator_refuses_renewal_that_breaks_the_covenant() {
    init_tracing();

    let _restore = RestoreFees(get_intent_fees());
    set_intent_fees(&fees("100.0", "0.0", "0.0", "0.0"));

    // The covenant lets the renewal pay nothing...
    let (grpc, server_info, delegated, coin) = fund_delegated_vtxo(Amount::ZERO).await;

    // ...but the client is told it may pay up to 1_000 sats.
    let mut vtxo = delegated.covenant_vtxo(&coin);
    vtxo.max_fee = Amount::from_sat(1_000);
    let renewal = Renewal::new(
        &[server_info.signer_pk.x_only_public_key().0],
        vec![vtxo],
        Keypair::new(&Secp256k1::new(), &mut thread_rng()),
    )
    .unwrap();

    let err = renew(&grpc, &server_info, &renewal).await.unwrap_err();
    tracing::info!(%err, "Operator refused the renewal");

    assert!(
        err.to_string().contains("failed to execute arkade script"),
        "{err}"
    );

    let still = wait_for_vtxo(&grpc, &delegated.vtxo, &server_info, None).await;
    assert_eq!(still.outpoint, coin.outpoint);
}

/// A leaf may need a key besides the operator's when the caller signs for it.
#[tokio::test]
#[ignore]
pub async fn e2e_keyless_renewal_with_an_extra_signer() {
    init_tracing();

    let cosigner = Keypair::new(&Secp256k1::new(), &mut thread_rng());
    let cosigner_pk = cosigner.x_only_public_key().0;

    let (grpc, server_info, delegated, coin) =
        fund_delegated_vtxo_with_cosigner(Amount::ZERO, Some(cosigner_pk)).await;

    let renewal = renewal(&server_info, &delegated, &coin);
    let mut events = grpc.get_event_stream(renewal.topics()).await.unwrap();

    let renewed = tokio::time::timeout(
        Duration::from_secs(120),
        renew_covenant_vtxos(
            &grpc,
            &mut events,
            &mut thread_rng(),
            &server_info,
            &renewal,
            |_, msg| {
                let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&msg, &cosigner);
                Ok(vec![(sig, cosigner_pk)])
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();

    let new_coin = wait_for_vtxo(&grpc, &delegated.vtxo, &server_info, Some(coin.outpoint)).await;

    assert_eq!(new_coin.amount, VTXO_AMOUNT);
    assert!(new_coin.commitment_txids.contains(&renewed.commitment_txid));
}
