#![allow(clippy::unwrap_used)]

//! Spending a unified HTLC locked on Bitcoin together with the operator, against a live arkd.
//!
//! arkd checks the transaction, adds its signature and broadcasts it. So a transaction that shows
//! up on-chain proves that the PSBT is complete, and that Bitcoin accepts the witnesses.

use ark_bdk_wallet::Wallet;
use ark_client::wallet::OnchainWallet;
use ark_client::Blockchain;
use ark_client::Client;
use ark_client::ContractSpendOptions;
use ark_client::CosignFee;
use ark_client::ExternalSigner;
use ark_core::contract::SpendPathKind;
use ark_core::contract::UnifiedHtlcContract;
use ark_core::unified_htlc::Rail;
use ark_core::unified_htlc::UnifiedHtlcOptions;
use bitcoin::address::NetworkUnchecked;
use bitcoin::hashes::hash160;
use bitcoin::hashes::ripemd160;
use bitcoin::hashes::Hash;
use bitcoin::key::Keypair;
use bitcoin::key::Secp256k1;
use bitcoin::secp256k1;
use bitcoin::secp256k1::schnorr;
use bitcoin::Address;
use bitcoin::Amount;
use bitcoin::OutPoint;
use bitcoin::Sequence;
use bitcoin::Transaction;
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
/// Also the most a covenant claim may pay.
const FEE: Amount = Amount::from_sat(1_000);

/// Long in the past, so the refunds without the receiver are open the moment the HTLC is funded.
const EXPIRED_REFUND_LOCKTIME: u32 = 1_700_000_000;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A refund locktime that stays closed for the lifetime of the test.
fn unexpired_refund_locktime() -> u32 {
    u32::try_from(unix_now() + 24 * 60 * 60).unwrap()
}

/// The receiver claims with the preimage and pays the fee out of the HTLC.
#[tokio::test]
#[ignore]
pub async fn e2e_unified_htlc_onchain_claim() {
    init_tracing();

    let f = Fixture::set_up(unexpired_refund_locktime(), Receiver::Bob).await;
    let options = ContractSpendOptions {
        preimage: Some(f.preimage),
        ..Default::default()
    };

    let txid = f
        .bob
        .cosign_contract_on_chain(
            &[f.htlc],
            f.receiver_payout.clone(),
            CosignFee::Deducted(FEE),
            options,
        )
        .await
        .unwrap();
    f.assert_paid(txid, &f.receiver_payout, HTLC_AMOUNT - FEE)
        .await;

    // The operator co-signs an output once, and the client sees that it is spent.
    let err = f
        .bob
        .cosign_contract_on_chain(
            &[f.htlc],
            f.receiver_payout.clone(),
            CosignFee::Deducted(FEE + FEE),
            options,
        )
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("already spent"), "{err:#}");
}

/// The sender refunds with the receiver's signature before the locktime. The sender's wallet pays
/// the fee, so the whole HTLC comes back.
#[tokio::test]
#[ignore]
pub async fn e2e_unified_htlc_onchain_refund() {
    init_tracing();

    let f = Fixture::set_up(unexpired_refund_locktime(), Receiver::External).await;
    f.fund_wallet(&f.carol, &f.carol_wallet).await;

    let txid = f
        .carol
        .cosign_contract_on_chain(
            &[f.htlc],
            f.sender_payout.clone(),
            CosignFee::Wallet(FEE),
            ContractSpendOptions {
                cosigner: Some(&f.receiver),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    f.assert_paid(txid, &f.sender_payout, HTLC_AMOUNT).await;
}

/// The sender refunds alone after the locktime.
#[tokio::test]
#[ignore]
pub async fn e2e_unified_htlc_onchain_refund_without_receiver() {
    init_tracing();

    let f = Fixture::set_up(EXPIRED_REFUND_LOCKTIME, Receiver::Bob).await;

    let txid = f
        .carol
        .cosign_contract_on_chain(
            &[f.htlc],
            f.sender_payout.clone(),
            CosignFee::Deducted(FEE),
            ContractSpendOptions::default(),
        )
        .await
        .unwrap();
    f.assert_paid(txid, &f.sender_payout, HTLC_AMOUNT - FEE)
        .await;
}

/// Anyone with the preimage can push the funds to the receiver, within the covenant's fee cap.
#[tokio::test]
#[ignore]
pub async fn e2e_unified_htlc_onchain_non_interactive_claim() {
    init_tracing();

    let f = Fixture::set_up(unexpired_refund_locktime(), Receiver::Bob).await;
    let htlc = [f.htlc];
    // Carol holds no key the leaf needs.
    let claim = |to: &Address, fee: Amount| {
        f.carol.cosign_contract_on_chain(
            &htlc,
            to.clone(),
            CosignFee::Deducted(fee),
            ContractSpendOptions {
                preimage: Some(f.preimage),
                path: Some(&SpendPathKind::VhtlcNonInteractiveClaim),
                ..Default::default()
            },
        )
    };

    for refused in [
        claim(&f.receiver_payout, FEE + Amount::ONE_SAT).await,
        claim(&f.sender_payout, FEE).await,
    ] {
        assert_refused(&refused.unwrap_err());
    }

    let txid = claim(&f.receiver_payout, FEE).await.unwrap();
    f.assert_paid(txid, &f.receiver_payout, HTLC_AMOUNT - FEE)
        .await;
}

/// The receiver hands the whole HTLC back to the sender, who does not sign. The covenant allows no
/// deduction, so the receiver's wallet pays the fee.
#[tokio::test]
#[ignore]
pub async fn e2e_unified_htlc_onchain_non_interactive_refund() {
    init_tracing();

    let f = Fixture::set_up(unexpired_refund_locktime(), Receiver::Bob).await;
    f.fund_wallet(&f.bob, &f.bob_wallet).await;
    let htlc = [f.htlc];
    let refund = |to: &Address, fee: CosignFee| {
        f.bob.cosign_contract_on_chain(
            &htlc,
            to.clone(),
            fee,
            ContractSpendOptions {
                path: Some(&SpendPathKind::VhtlcNonInteractiveRefund),
                ..Default::default()
            },
        )
    };

    for refused in [
        refund(&f.sender_payout, CosignFee::Deducted(FEE)).await,
        refund(&f.receiver_payout, CosignFee::Wallet(FEE)).await,
    ] {
        assert_refused(&refused.unwrap_err());
    }

    let txid = refund(&f.sender_payout, CosignFee::Wallet(FEE))
        .await
        .unwrap();
    f.assert_paid(txid, &f.sender_payout, HTLC_AMOUNT).await;
}

/// After the locktime anyone can push the whole HTLC back to the sender.
#[tokio::test]
#[ignore]
pub async fn e2e_unified_htlc_onchain_non_interactive_refund_without_receiver() {
    init_tracing();

    let f = Fixture::set_up(EXPIRED_REFUND_LOCKTIME, Receiver::External).await;
    f.fund_wallet(&f.bob, &f.bob_wallet).await;

    // Bob holds no key of this HTLC, only coins for the fee.
    let txid = f
        .bob
        .cosign_contract_on_chain(
            &[f.htlc],
            f.sender_payout.clone(),
            CosignFee::Wallet(FEE),
            ContractSpendOptions {
                path: Some(&SpendPathKind::VhtlcNonInteractiveRefundWithoutReceiver),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    f.assert_paid(txid, &f.sender_payout, HTLC_AMOUNT).await;
}

/// Once the operator has signed, a failure no longer tells whether the transaction is out. Here the
/// refund locktime has passed on the wall clock but not in the chain's median time, so the node
/// refuses the transaction after the operator signed it. The same refund goes through later.
#[tokio::test]
#[ignore]
pub async fn e2e_unified_htlc_onchain_reports_a_possible_broadcast() {
    init_tracing();

    let refund_locktime = u32::try_from(unix_now() + 15).unwrap();
    let f = Fixture::set_up(refund_locktime, Receiver::Bob).await;
    let htlc = [f.htlc];
    let refund = || {
        f.carol.cosign_contract_on_chain(
            &htlc,
            f.sender_payout.clone(),
            CosignFee::Deducted(FEE),
            ContractSpendOptions::default(),
        )
    };

    let err = refund().await.unwrap_err();
    assert!(format!("{err:#}").contains("opens at Unix time"), "{err:#}");
    assert_eq!(err.maybe_broadcast_txid(), None, "{err:#}");

    while unix_now() < u64::from(refund_locktime) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let err = refund().await.unwrap_err();
    let maybe = err
        .maybe_broadcast_txid()
        .unwrap_or_else(|| panic!("the client must report a possible broadcast: {err:#}"));

    let txid = tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            match refund().await {
                Ok(txid) => return txid,
                Err(err) => {
                    tracing::debug!("the refund is still refused: {err:#}");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }
    })
    .await
    .expect("the refund never went through");

    assert_eq!(txid, maybe);
    f.assert_paid(txid, &f.sender_payout, HTLC_AMOUNT - FEE)
        .await;
}

/// The operator refused before signing, so the client must not report a possible broadcast.
fn assert_refused(err: &ark_client::Error) {
    assert!(format!("{err:#}").contains("INVALID_ARK_PSBT"), "{err:#}");
    assert!(
        format!("{err:#}").contains("failed to execute arkade script"),
        "{err:#}"
    );
    assert_eq!(err.maybe_broadcast_txid(), None, "{err:#}");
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

/// A unified HTLC funded on Bitcoin, with carol as the sender. Both bob and carol track the
/// contract.
struct Fixture {
    regtest: Arc<Regtest>,
    bob: Client<Regtest, Wallet>,
    bob_wallet: Arc<Wallet>,
    carol: Client<Regtest, Wallet>,
    carol_wallet: Arc<Wallet>,
    htlc: OutPoint,
    receiver: KeypairSigner,
    preimage: [u8; 32],
    sender_payout: Address,
    receiver_payout: Address,
}

impl Fixture {
    async fn set_up(refund_locktime: u32, receiver: Receiver) -> Self {
        let regtest = Arc::new(Regtest::new());
        let secp = Secp256k1::new();
        let mut rng = thread_rng();

        let (bob, bob_wallet) =
            set_up_client("bob".to_string(), regtest.clone(), secp.clone()).await;
        let (carol, carol_wallet) =
            set_up_client("carol".to_string(), regtest.clone(), secp.clone()).await;
        let server_info = bob.server_info().await.unwrap();

        let (_, sender_vtxo) = carol.get_offchain_address().await.unwrap();
        let (_, receiver_vtxo) = bob.get_offchain_address().await.unwrap();

        let receiver_kp = Keypair::new(&secp, &mut rng);
        let receiver_pk = match receiver {
            Receiver::Bob => receiver_vtxo.owner_pk(),
            Receiver::External => receiver_kp.x_only_public_key().0,
        };

        // Payouts to fresh keys, so that they are easy to tell apart from the wallets' change.
        let mut payout = || {
            let key = Keypair::new(&secp, &mut rng).x_only_public_key().0;
            Address::p2tr(&secp, key, None, server_info.network)
        };
        let sender_payout = payout();
        let receiver_payout = payout();

        let preimage: [u8; 32] = rng.r#gen();

        // The operator only co-signs outputs whose exit leaves open no earlier than this.
        let min_exit_delay = server_info.boarding_exit_delay;
        let contract = UnifiedHtlcContract {
            options: UnifiedHtlcOptions {
                rail: Rail::Bitcoin { min_exit_delay },
                sender: sender_vtxo.owner_pk(),
                receiver: receiver_pk,
                operator: server_info.signer_pk.x_only_public_key().0,
                preimage_hash: ripemd160::Hash::from_byte_array(
                    hash160::Hash::hash(&preimage).to_byte_array(),
                ),
                refund_locktime,
                // The last leaf to open: one unit later.
                claim_delay: Sequence::from_consensus(min_exit_delay.to_consensus_u32() + 1),
                joint_refund_delay: min_exit_delay,
                solo_refund_delay: min_exit_delay,
                receiver_pk_script: receiver_payout.script_pubkey(),
                sender_pk_script: sender_payout.script_pubkey(),
                min_claim: HTLC_AMOUNT - FEE,
                claim_fee_cap: FEE,
            },
        };
        for client in [&bob, &carol] {
            client.add_contract(contract.clone()).unwrap();
        }

        let address = contract
            .address(server_info.network)
            .unwrap()
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .require_network(server_info.network)
            .unwrap();
        let htlc = regtest.faucet_fund(&address, HTLC_AMOUNT).await;
        tracing::info!(%htlc, %address, "funded unified HTLC on Bitcoin");

        Self {
            regtest,
            bob,
            bob_wallet,
            carol,
            carol_wallet,
            htlc,
            receiver: KeypairSigner(receiver_kp),
            preimage,
            sender_payout,
            receiver_payout,
        }
    }

    /// Give `client`'s on-chain wallet coins to pay fees with.
    async fn fund_wallet(&self, client: &Client<Regtest, Wallet>, wallet: &Wallet) {
        let address = client.get_onchain_address().unwrap();
        self.regtest
            .faucet_fund(&address, Amount::from_sat(50_000))
            .await;
        wallet.sync().await.unwrap();
    }

    /// Check that `txid` is on-chain, spends the HTLC and pays exactly `amount` to `payout`.
    async fn assert_paid(&self, txid: Txid, payout: &Address, amount: Amount) {
        let tx = self.wait_for_tx(txid).await;
        assert_eq!(tx.input[0].previous_output, self.htlc);
        assert_eq!(tx.output[0].script_pubkey, payout.script_pubkey());
        assert_eq!(tx.output[0].value, amount);

        self.regtest.mine(1).await;
        tokio::time::timeout(Duration::from_secs(30), async {
            while self
                .regtest
                .get_tx_status(&txid)
                .await
                .unwrap()
                .confirmed_at
                .is_none()
            {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        })
        .await
        .expect("the spend never confirmed");
    }

    async fn wait_for_tx(&self, txid: Txid) -> Transaction {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Some(tx) = self.regtest.find_tx(&txid).await.unwrap() {
                    return tx;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        })
        .await
        .expect("the operator never broadcast the spend")
    }
}
