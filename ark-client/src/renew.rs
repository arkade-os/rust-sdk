//! Keyless renewal of covenant VTXOs, a port of ts-sdk's `renewProgramContractOutputs`.
//!
//! [`renew_covenant_vtxos`] renews the VTXOs of a [`Renewal`] into the next batch. The operator
//! runs each VTXO's covenant and signs the proof and the forfeits, so no owner key is needed.
//! It needs a network client (`ark_grpc::Client` or `ark_rest::Client`), not a wallet.

use crate::Error;
use ark_core::batch_join::join_batch;
use ark_core::batch_join::no_boarding_inputs;
use ark_core::batch_join::BatchServer;
use ark_core::batch_join::Forfeits;
use ark_core::batch_join::IntentServer;
use ark_core::batch_join::JoinBatch;
use ark_core::renew::Renewal;
use ark_core::server;
use ark_core::server::NoncePks;
use ark_core::server::PartialSigTree;
use ark_core::server::StreamEvent;
use bitcoin::psbt;
use bitcoin::secp256k1;
use bitcoin::secp256k1::schnorr;
use bitcoin::secp256k1::PublicKey;
use bitcoin::Amount;
use bitcoin::Psbt;
use bitcoin::Txid;
use bitcoin::XOnlyPublicKey;
use futures::Stream;
use rand::CryptoRng;
use rand::Rng;
use std::fmt;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

/// A completed renewal.
#[derive(Debug, Clone)]
pub struct RenewedVtxos {
    pub commitment_txid: Txid,
    pub intent_id: String,
    /// The fee the renewal paid.
    pub fee: Amount,
}

/// The fee the operator charges for `renewal`, from the fee programs it advertises.
///
/// arkd's `EstimateIntentFee` cannot price a renewal: it runs the covenants against the estimate
/// proof, and a covenant that requires a `register` intent, like `DelegatedVtxo`'s, refuses it.
pub fn renewal_fee(server_info: &server::Info, renewal: &Renewal) -> Result<Amount, Error> {
    let estimator = crate::build_fee_estimator(server_info)?;

    let inputs = renewal
        .vtxos()
        .iter()
        .map(|v| ark_fees::OffchainInput {
            amount: v.amount.to_sat(),
            expiry: Some(v.expires_at),
            birth: Some(v.created_at),
            input_type: match v.is_swept {
                true => ark_fees::VtxoType::Recoverable,
                false => ark_fees::VtxoType::Vtxo,
            },
            weight: 0.0,
        })
        .collect::<Vec<_>>();

    // Priced as if each renewed VTXO kept its whole amount, as ts-sdk does: a lower amount is
    // never charged more by an amount-based program.
    let outputs = renewal
        .vtxos()
        .iter()
        .map(|v| ark_fees::Output {
            amount: v.amount.to_sat(),
            script: v.script_pubkey.to_hex_string(),
        })
        .collect::<Vec<_>>();

    let fee = estimator
        .eval(&inputs, &[], &outputs, &[])
        .map_err(Error::ad_hoc)?;

    Ok(crate::intent_fee::fee_to_amount(fee))
}

/// Renew the VTXOs of `renewal` into the next batch and return its commitment TXID.
///
/// `events` is the server's event stream subscribed to [`Renewal::topics`]. Subscribe before
/// calling this: the intent is registered here, and a batch that started before the subscription
/// would go unseen.
///
/// The safeguards of ts-sdk's `renewProgramContractOutputs`:
///
/// - the fee is priced first, and a fee above the covenants' `max_fee` is refused before anything
///   is registered;
/// - the delete proof is signed up front, and the intent is deleted if the renewal fails before
///   its forfeits are sent: an intent left queued would hold the VTXOs until arkd drops it;
/// - the VTXO tree is validated against the renewed outputs before co-signing it, and events of
///   other batches are ignored (see [`join_batch`]).
///
/// `sign_fn` signs the proof inputs and the forfeits for the VTXOs'
/// [`ark_core::renew::CovenantVtxo::extra_signer_keys`]; it can sign nothing when no leaf names
/// an extra key.
///
/// Dropping the returned future after the intent is registered leaves the intent queued until
/// arkd drops it.
pub async fn renew_covenant_vtxos<S, E, SE, R, F>(
    server: &S,
    events: &mut E,
    rng: &mut R,
    server_info: &server::Info,
    renewal: &Renewal,
    sign_fn: F,
) -> Result<RenewedVtxos, Error>
where
    S: BatchServer + IntentServer,
    E: Stream<Item = Result<StreamEvent, SE>> + Unpin,
    SE: fmt::Display,
    R: Rng + CryptoRng,
    F: Fn(
        &mut psbt::Input,
        secp256k1::Message,
    ) -> Result<Vec<(schnorr::Signature, XOnlyPublicKey)>, ark_core::Error>,
{
    let fee = renewal_fee(server_info, renewal)?;
    if fee > renewal.max_fee() {
        return Err(Error::ad_hoc(format!(
            "the operator charges {fee} to renew, more than the covenants allow ({})",
            renewal.max_fee()
        )));
    }

    let intents = renewal.intents(fee, &sign_fn)?;
    let inputs = renewal.inputs();

    let intent_id = IntentServer::register_intent(server, intents.register.clone())
        .await
        .map_err(|e| Error::ad_hoc(format!("failed to register renewal intent: {e}")))?;

    tracing::debug!(intent_id, %fee, "Registered renewal intent");

    let tracked = Tracked {
        inner: server,
        forfeiting: AtomicBool::new(false),
    };
    let (server_forfeit_pk, _) = server_info.forfeit_pk.x_only_public_key();

    let outcome = join_batch(
        &tracked,
        events,
        rng,
        JoinBatch {
            intent_id: &intent_id,
            intent: &intents.register,
            cosigner_kps: std::slice::from_ref(renewal.cosigner_kp()),
            forfeits: Forfeits::Sign(&inputs),
            onchain_inputs: &[],
            server_forfeit_pk,
            server_forfeit_address: &server_info.forfeit_address,
            dust: server_info.dust,
        },
        // The operator signs for its own keys when it receives the forfeits.
        |input: &mut psbt::Input, msg: secp256k1::Message| sign_fn(input, msg),
        no_boarding_inputs,
    )
    .await;

    match outcome {
        Ok(commitment_txid) => Ok(RenewedVtxos {
            commitment_txid,
            intent_id,
            fee,
        }),
        Err(e) => {
            // Once the forfeits are out the batch may commit without us: the intent is not ours
            // to withdraw any more.
            if !tracked.forfeiting.load(Ordering::SeqCst) {
                if let Err(delete_error) =
                    IntentServer::delete_intent(server, intents.delete.clone()).await
                {
                    tracing::warn!(
                        intent_id,
                        %delete_error,
                        "Failed to delete the intent of a failed renewal; retries fail until arkd \
                         drops it"
                    );
                }
            }

            Err(Error::from(e))
        }
    }
}

/// A [`BatchServer`] that records whether the forfeits were sent.
struct Tracked<'a, S> {
    inner: &'a S,
    forfeiting: AtomicBool,
}

impl<S> BatchServer for Tracked<'_, S>
where
    S: BatchServer,
{
    type Error = S::Error;

    async fn confirm_registration(&self, intent_id: String) -> Result<(), S::Error> {
        self.inner.confirm_registration(intent_id).await
    }

    async fn submit_tree_nonces(
        &self,
        batch_id: &str,
        cosigner_pk: PublicKey,
        nonces: NoncePks,
    ) -> Result<(), S::Error> {
        self.inner
            .submit_tree_nonces(batch_id, cosigner_pk, nonces)
            .await
    }

    async fn submit_tree_signatures(
        &self,
        batch_id: &str,
        cosigner_pk: PublicKey,
        signatures: PartialSigTree,
    ) -> Result<(), S::Error> {
        self.inner
            .submit_tree_signatures(batch_id, cosigner_pk, signatures)
            .await
    }

    async fn submit_signed_forfeit_txs(
        &self,
        signed_forfeit_txs: Vec<Psbt>,
        signed_commitment_tx: Option<Psbt>,
    ) -> Result<(), S::Error> {
        self.forfeiting.store(true, Ordering::SeqCst);
        self.inner
            .submit_signed_forfeit_txs(signed_forfeit_txs, signed_commitment_tx)
            .await
    }
}
