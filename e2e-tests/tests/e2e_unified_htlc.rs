#![allow(clippy::unwrap_used)]

//! Spending a unified HTLC through the client's contract API, against a live arkd.
//!
//! The unit tests pin the scripts to the TS SDK's. These tests prove that arkd accepts the tree and
//! signs its covenant leaves by itself, without an emulator.

use crate::common::wait_until_balance;
use ark_bdk_wallet::Wallet;
use ark_client::Client;
use ark_client::ContractSpendOptions;
use ark_client::ExternalSigner;
use ark_core::contract::SpendPathKind;
use ark_core::contract::UnifiedHtlcContract;
use ark_core::send::SendReceiver;
use ark_core::server::GetVtxosRequest;
use ark_core::server::VirtualTxOutPoint;
use ark_core::unified_htlc::Rail;
use ark_core::unified_htlc::UnifiedHtlcOptions;
use ark_core::unified_htlc::UnifiedHtlcScript;
use ark_core::ArkAddress;
use ark_core::VtxoList;
use bitcoin::hashes::hash160;
use bitcoin::hashes::ripemd160;
use bitcoin::hashes::Hash;
use bitcoin::key::Keypair;
use bitcoin::key::Secp256k1;
use bitcoin::secp256k1;
use bitcoin::secp256k1::schnorr;
use bitcoin::Amount;
use bitcoin::Sequence;
use bitcoin::Transaction;
use bitcoin::TxOut;
use bitcoin::Txid;
use bitcoin::XOnlyPublicKey;
use common::init_tracing;
use common::set_up_client;
use common::Regtest;
use rand::thread_rng;
use rand::Rng;
use std::sync::Arc;
use std::time::Duration;

mod common;

const HTLC_AMOUNT: Amount = Amount::from_sat(100_000);
const EXIT_FEE: Amount = Amount::from_sat(1_000);

/// Long in the past, so the refunds without the receiver are open the moment the HTLC is funded.
const EXPIRED_REFUND_LOCKTIME: u32 = 1_700_000_000;

/// A refund locktime that stays closed for the lifetime of the test.
fn unexpired_refund_locktime() -> u32 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    u32::try_from(now + 24 * 60 * 60).unwrap()
}

/// The receiver claims with the preimage: bob holds the receiver key, so the handler picks `claim`.
#[tokio::test]
#[ignore]
pub async fn e2e_unified_htlc_claim() {
    init_tracing();

    let f = Fixture::set_up(unexpired_refund_locktime(), Receiver::Bob).await;

    f.send(
        &f.bob,
        f.receiver_payout,
        ContractSpendOptions {
            preimage: Some(f.preimage),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    f.wait_for_payout(f.receiver_payout).await;
}

/// The receiver claims in a batch, whose intent proof must reveal the covenants too.
#[tokio::test]
#[ignore]
pub async fn e2e_unified_htlc_claim_in_batch() {
    init_tracing();

    let f = Fixture::set_up(unexpired_refund_locktime(), Receiver::Bob).await;
    let options = ContractSpendOptions {
        preimage: Some(f.preimage),
        ..Default::default()
    };

    // A covenant leaf can't join a batch.
    let err = f
        .bob
        .settle_contract_vtxos(
            &mut thread_rng(),
            &[f.htlc.outpoint],
            f.receiver_payout,
            ContractSpendOptions {
                path: Some(&SpendPathKind::VhtlcNonInteractiveClaim),
                ..options
            },
        )
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("covenant leaf"), "{err:#}");

    f.bob
        .settle_contract_vtxos(
            &mut thread_rng(),
            &[f.htlc.outpoint],
            f.receiver_payout,
            options,
        )
        .await
        .unwrap();

    f.wait_for_payout(f.receiver_payout).await;
}

/// The sender refunds with the receiver's signature before the locktime.
#[tokio::test]
#[ignore]
pub async fn e2e_unified_htlc_refund() {
    init_tracing();

    let f = Fixture::set_up(unexpired_refund_locktime(), Receiver::External).await;

    f.send(
        &f.carol,
        f.sender_payout,
        ContractSpendOptions {
            cosigner: Some(&f.receiver),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    f.wait_for_payout(f.sender_payout).await;
}

/// The sender refunds alone after the locktime.
#[tokio::test]
#[ignore]
pub async fn e2e_unified_htlc_refund_without_receiver() {
    init_tracing();

    let f = Fixture::set_up(EXPIRED_REFUND_LOCKTIME, Receiver::Bob).await;

    f.send(&f.carol, f.sender_payout, ContractSpendOptions::default())
        .await
        .unwrap();

    f.wait_for_payout(f.sender_payout).await;
}

/// Anyone with the preimage can push the funds to the receiver: arkd runs the covenant, and refuses
/// to sign if they would go anywhere else.
#[tokio::test]
#[ignore]
pub async fn e2e_unified_htlc_non_interactive_claim() {
    init_tracing();

    let f = Fixture::set_up(unexpired_refund_locktime(), Receiver::Bob).await;
    let options = ContractSpendOptions {
        preimage: Some(f.preimage),
        path: Some(&SpendPathKind::VhtlcNonInteractiveClaim),
        ..Default::default()
    };

    // Carol holds no key the leaf needs, nor can they redirect the funds to themselves.
    let err = f
        .send(&f.carol, f.sender_payout, options)
        .await
        .unwrap_err();
    tracing::info!("arkd refused the redirected claim: {err:#}");
    assert!(!f.htlc().await.is_spent);

    f.send(&f.carol, f.receiver_payout, options).await.unwrap();

    f.wait_for_payout(f.receiver_payout).await;
}

/// The receiver hands the funds back to the sender, who does not sign.
#[tokio::test]
#[ignore]
pub async fn e2e_unified_htlc_non_interactive_refund() {
    init_tracing();

    let f = Fixture::set_up(unexpired_refund_locktime(), Receiver::Bob).await;
    let options = ContractSpendOptions {
        path: Some(&SpendPathKind::VhtlcNonInteractiveRefund),
        ..Default::default()
    };

    let err = f
        .send(&f.bob, f.receiver_payout, options)
        .await
        .unwrap_err();
    tracing::info!("arkd refused the redirected refund: {err:#}");
    assert!(!f.htlc().await.is_spent);

    f.send(&f.bob, f.sender_payout, options).await.unwrap();

    f.wait_for_payout(f.sender_payout).await;
}

/// After the locktime anyone can push the funds back to the sender.
#[tokio::test]
#[ignore]
pub async fn e2e_unified_htlc_non_interactive_refund_without_receiver() {
    init_tracing();

    let f = Fixture::set_up(EXPIRED_REFUND_LOCKTIME, Receiver::Bob).await;

    // Bob is the receiver, but the leaf needs no key at all.
    f.send(
        &f.bob,
        f.sender_payout,
        ContractSpendOptions {
            path: Some(&SpendPathKind::VhtlcNonInteractiveRefundWithoutReceiver),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    f.wait_for_payout(f.sender_payout).await;
}

/// The three unilateral leaves, checked against consensus.
///
/// The HTLC's script is funded on-chain directly: an exit from Arkade ends in the same output.
#[tokio::test]
#[ignore]
pub async fn e2e_unified_htlc_unilateral_leaves() {
    init_tracing();

    let f = Fixture::set_up(unexpired_refund_locktime(), Receiver::External).await;
    let address = f.script.onchain_address(bitcoin::Network::Regtest);
    let outpoint = f.regtest.faucet_fund(&address, HTLC_AMOUNT).await;
    // Make the client see the output as old enough for the longest delay.
    f.regtest.set_outpoint_blocktime_offset(24 * 60 * 60);

    for path in [
        SpendPathKind::VhtlcUnilateralClaim,
        SpendPathKind::VhtlcUnilateralRefund,
        SpendPathKind::VhtlcUnilateralRefundWithoutReceiver,
    ] {
        let options = ContractSpendOptions {
            preimage: Some(f.preimage),
            cosigner: Some(&f.receiver),
            path: Some(&path),
            ..Default::default()
        };
        let (tx, prevouts) = f
            .carol
            .create_contract_on_chain_transaction(&[outpoint], address.clone(), EXIT_FEE, options)
            .await
            .unwrap();

        assert_eq!(tx.output[0].value, HTLC_AMOUNT - EXIT_FEE, "{path:?}");
        verify_consensus(&tx, &prevouts);
    }
}

/// Signs with the receiver's keypair, which no wallet holds.
struct KeypairSigner(Keypair);

impl ExternalSigner for KeypairSigner {
    fn public_keys(&self) -> Vec<XOnlyPublicKey> {
        vec![self.0.x_only_public_key().0]
    }

    fn sign(
        &self,
        pk: &XOnlyPublicKey,
        msg: &secp256k1::Message,
    ) -> Result<schnorr::Signature, ark_client::Error> {
        assert_eq!(*pk, self.0.x_only_public_key().0);
        Ok(Secp256k1::new().sign_schnorr_no_aux_rand(msg, &self.0))
    }
}

/// Who holds the HTLC's receiver key.
enum Receiver {
    /// Bob's wallet.
    Bob,
    /// Only [`Fixture::receiver`].
    External,
}

/// A unified HTLC on Arkade funded by alice, with carol as the sender. Both bob and carol track the
/// contract.
struct Fixture {
    regtest: Arc<Regtest>,
    bob: Client<Regtest, Wallet>,
    carol: Client<Regtest, Wallet>,
    grpc_client: ark_grpc::Client,
    dust: Amount,
    script: UnifiedHtlcScript,
    htlc: VirtualTxOutPoint,
    receiver: KeypairSigner,
    preimage: [u8; 32],
    sender_payout: ArkAddress,
    receiver_payout: ArkAddress,
}

impl Fixture {
    async fn set_up(refund_locktime: u32, receiver: Receiver) -> Self {
        let regtest = Arc::new(Regtest::new());
        let secp = Secp256k1::new();
        let mut rng = thread_rng();

        let (alice, _) = set_up_client("alice".to_string(), regtest.clone(), secp.clone()).await;
        let (bob, _) = set_up_client("bob".to_string(), regtest.clone(), secp.clone()).await;
        let (carol, _) = set_up_client("carol".to_string(), regtest.clone(), secp.clone()).await;

        let mut grpc_client = ark_grpc::Client::new("http://localhost:7070".to_string());
        grpc_client.connect().await.unwrap();
        let server_info = grpc_client.get_info().await.unwrap();

        let alice_boarding_address = alice.get_boarding_address().await.unwrap();
        regtest
            .faucet_fund(&alice_boarding_address, Amount::ONE_BTC)
            .await;
        alice.settle_all(&mut rng).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;

        let (sender_payout, sender_vtxo) = carol.get_offchain_address().await.unwrap();
        let (receiver_payout, receiver_vtxo) = bob.get_offchain_address().await.unwrap();

        let receiver_kp = Keypair::new(&secp, &mut rng);
        let receiver_pk = match receiver {
            Receiver::Bob => receiver_vtxo.owner_pk(),
            Receiver::External => receiver_kp.x_only_public_key().0,
        };

        let preimage: [u8; 32] = rng.r#gen();

        // The operator only accepts exit leaves that open no earlier than its own delay.
        let exit_delay = server_info.unilateral_exit_delay;
        let options = UnifiedHtlcOptions {
            rail: Rail::Arkade,
            sender: sender_vtxo.owner_pk(),
            receiver: receiver_pk,
            operator: server_info.signer_pk.x_only_public_key().0,
            preimage_hash: ripemd160::Hash::from_byte_array(
                hash160::Hash::hash(&preimage).to_byte_array(),
            ),
            refund_locktime,
            claim_delay: exit_delay,
            joint_refund_delay: exit_delay,
            // The last leaf to open: one unit later.
            solo_refund_delay: Sequence::from_consensus(exit_delay.to_consensus_u32() + 1),
            receiver_pk_script: receiver_payout.to_p2tr_script_pubkey(),
            sender_pk_script: sender_payout.to_p2tr_script_pubkey(),
            min_claim: HTLC_AMOUNT,
            claim_fee_cap: Amount::ZERO,
        };
        let script = UnifiedHtlcScript::new(options.clone()).unwrap();
        for client in [&bob, &carol] {
            client
                .add_contract(UnifiedHtlcContract {
                    options: options.clone(),
                })
                .unwrap();
        }

        let address = script.ark_address(server_info.network);
        let funding_txid = alice
            .send(vec![SendReceiver::bitcoin(address, HTLC_AMOUNT)])
            .await
            .unwrap();
        tracing::info!(%funding_txid, %address, "funded unified HTLC");
        let htlc = wait_for_vtxo(&grpc_client, address, server_info.dust).await;

        // Neither wallet counts the HTLC as its own balance.
        wait_until_balance!(&bob, pre_confirmed: Amount::ZERO);
        wait_until_balance!(&carol, pre_confirmed: Amount::ZERO);

        Self {
            regtest,
            bob,
            carol,
            grpc_client,
            dust: server_info.dust,
            script,
            htlc,
            receiver: KeypairSigner(receiver_kp),
            preimage,
            sender_payout,
            receiver_payout,
        }
    }

    async fn send(
        &self,
        client: &Client<Regtest, Wallet>,
        to_address: ArkAddress,
        options: ContractSpendOptions<'_>,
    ) -> Result<Txid, ark_client::Error> {
        client
            .send_contract_vtxos(&[self.htlc.outpoint], to_address, options)
            .await
    }

    /// The HTLC as arkd sees it now.
    async fn htlc(&self) -> VirtualTxOutPoint {
        self.grpc_client
            .list_vtxos(GetVtxosRequest::new_for_outpoints(&[self.htlc.outpoint]))
            .await
            .unwrap()
            .vtxos
            .into_iter()
            .find(|vtxo| vtxo.outpoint == self.htlc.outpoint)
            .unwrap()
    }

    /// Wait for the whole HTLC to land on `payout`, and check that it is spent.
    async fn wait_for_payout(&self, payout: ArkAddress) {
        let paid = wait_for_vtxo(&self.grpc_client, payout, self.dust).await;
        assert_eq!(paid.amount, HTLC_AMOUNT);
        assert!(self.htlc().await.is_spent);
    }
}

async fn wait_for_vtxo(
    grpc_client: &ark_grpc::Client,
    address: ArkAddress,
    dust: Amount,
) -> VirtualTxOutPoint {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let response = grpc_client
                .list_vtxos(GetVtxosRequest::new_for_addresses(std::iter::once(address)))
                .await
                .unwrap();

            let list = VtxoList::new(dust, response.vtxos);
            if let Some(vtxo) = list.spendable_offchain().next().cloned() {
                return vtxo;
            }

            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .unwrap()
}

/// Run every input through libbitcoinconsensus, which checks the witness against the leaf,
/// including the CSV against the input's sequence.
fn verify_consensus(tx: &Transaction, prevouts: &[TxOut]) {
    assert_eq!(tx.input.len(), prevouts.len());
    let spent_outputs = prevouts
        .iter()
        .map(|o| bitcoinconsensus::Utxo {
            script_pubkey: o.script_pubkey.as_bytes().as_ptr(),
            script_pubkey_len: o.script_pubkey.len() as u32,
            value: o.value.to_sat() as i64,
        })
        .collect::<Vec<_>>();

    for (i, prevout) in prevouts.iter().enumerate() {
        bitcoinconsensus::verify(
            prevout.script_pubkey.as_bytes(),
            prevout.value.to_sat(),
            bitcoin::consensus::serialize(tx).as_slice(),
            Some(&spent_outputs),
            i,
        )
        .expect("valid input");
    }
}
