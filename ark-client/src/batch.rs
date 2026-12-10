use crate::contract::AnnotatedVtxo;
use crate::error::ErrorContext as _;
use crate::intent_fee;
use crate::intent_fee::note_fee_params;
use crate::intent_fee::offchain_input_fee_params;
use crate::intent_fee::PricedInputs;
use crate::intent_fee::UneconomicInputs;
use crate::utils::sleep;
use crate::utils::timeout_op;
use crate::wallet::OnchainWallet;
use crate::Blockchain;
use crate::Client;
use crate::Error;
use crate::GetVtxosRequestFilter;
use ark_core::batch;
use ark_core::batch::aggregate_nonces;
use ark_core::batch::complete_delegate_forfeit_txs;
use ark_core::batch::create_and_sign_forfeit_txs;
use ark_core::batch::create_asset_preservation_packet;
use ark_core::batch::generate_nonce_tree;
use ark_core::batch::sign_batch_tree_tx;
use ark_core::batch::sign_commitment_psbt;
use ark_core::batch::Delegate;
use ark_core::batch::NonceKps;
use ark_core::batch_validation::validate_batch_outputs;
use ark_core::batch_validation::validate_connectors_tx_graph;
use ark_core::batch_validation::validate_vtxo_tx_graph;
use ark_core::contract::SpendPathKind;
use ark_core::intent;
use ark_core::script::extract_checksig_pubkeys;
use ark_core::script::spend_script;
use ark_core::server;
use ark_core::server::BatchTreeEventType;
use ark_core::server::PartialSigTree;
use ark_core::server::StreamEvent;
use ark_core::ArkAddress;
use ark_core::ArkNote;
use ark_core::ExplorerUtxo;
use ark_core::TxGraph;
use backon::ExponentialBuilder;
use backon::Retryable;
use bitcoin::hashes::sha256;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::key::Keypair;
use bitcoin::key::Secp256k1;
use bitcoin::psbt;
use bitcoin::secp256k1;
use bitcoin::secp256k1::schnorr;
use bitcoin::secp256k1::PublicKey;
use bitcoin::Address;
use bitcoin::Amount;
use bitcoin::OutPoint;
use bitcoin::Psbt;
use bitcoin::TxOut;
use bitcoin::Txid;
use bitcoin::XOnlyPublicKey;
use futures::StreamExt;
use rand::CryptoRng;
use rand::Rng;
use std::collections::HashMap;
use std::collections::HashSet;

impl<B, W> Client<B, W>
where
    B: Blockchain,
    W: OnchainWallet,
{
    /// Settle _all_ prior VTXOs and boarding outputs into the next batch, generating new confirmed
    /// VTXOs.
    ///
    /// Most callers should prefer [`Self::settle`], which only renews VTXOs that have actually
    /// expired. Settling unexpired VTXOs is rarely necessary.
    pub async fn settle_all<R>(&self, rng: &mut R) -> Result<Option<Txid>, Error>
    where
        R: Rng + CryptoRng + Clone,
    {
        self.settle_at(crate::utils::unix_now()?, rng).await
    }

    pub(crate) async fn settle_at<R>(&self, now: i64, rng: &mut R) -> Result<Option<Txid>, Error>
    where
        R: Rng + CryptoRng + Clone,
    {
        let server_info = self.server_info().await?;

        // Get off-chain address and send all funds to this address, no change output 🦄
        let (to_address, _) = self.get_offchain_address_with_server_info(&server_info)?;

        let mut inputs = self
            .fetch_priced_commitment_transaction_inputs(&server_info, now)
            .await?;
        inputs.retain_economic(UneconomicInputs::Skip)?;

        if inputs.is_empty() {
            tracing::debug!("No inputs to board with");
            return Ok(None);
        }

        let input_fee = inputs.total_fee();
        let total_amount =
            self.settled_output_amount(inputs.net_total(), &to_address, server_info.dust, None)?;
        let (boarding_inputs, vtxo_inputs) = inputs.into_inputs();

        tracing::debug!(
            offchain_adress = %to_address.encode(),
            ?boarding_inputs,
            ?vtxo_inputs,
            %input_fee,
            %total_amount,
            "Attempting to settle outputs"
        );

        let join_next_batch = || async {
            self.join_next_batch(
                &mut rng.clone(),
                &server_info,
                boarding_inputs.clone(),
                vtxo_inputs.clone(),
                BatchOutputType::Board {
                    to_address,
                    to_amount: total_amount,
                },
            )
            .await
        };

        // Joining a batch can fail depending on the timing, so we try a few times.
        let commitment_txid = join_next_batch
            .retry(ExponentialBuilder::default().with_max_times(0))
            .sleep(sleep)
            .when(|err| !err.is_server_info_changed())
            .notify(|err: &Error, dur: std::time::Duration| {
                tracing::warn!("Retrying joining next batch after {dur:?}. Error: {err}",);
            })
            .await
            .context("Failed to join batch")?;

        tracing::info!(%commitment_txid, "Settlement success");

        Ok(Some(commitment_txid))
    }

    /// Settle prior VTXOs that have expired or are recoverable, together with all available
    /// boarding outputs, into the next batch, generating new confirmed VTXOs.
    ///
    /// Healthy (unexpired) VTXOs are left untouched. This is the path callers typically want when
    /// periodically renewing their wallet: healthy VTXOs do not need to be touched, and including
    /// them would only inflate batch fees. Boarding outputs are always included because callers
    /// generally want freshly funded coins to enter the Ark.
    ///
    /// NOTE: sub-dust recoverable VTXOs can only be rescued when their combined value exceeds the
    /// server's dust threshold; otherwise the batch protocol rejects the settlement with a
    /// `cannot settle into sub-dust VTXO` error. When the wallet holds isolated sub-dust amounts,
    /// fall back to [`Self::settle_all`], which can roll them in alongside healthy VTXOs that
    /// act as carrier value.
    pub async fn settle<R>(&self, rng: &mut R) -> Result<Option<Txid>, Error>
    where
        R: Rng + CryptoRng + Clone,
    {
        let server_info = self.server_info().await?;

        let vtxo_list = self
            .list_vtxos_with_server_info(&server_info, Some(GetVtxosRequestFilter::Renewable))
            .await?;
        let vtxo_outpoints: Vec<OutPoint> = vtxo_list
            .recoverable()
            .map(|entry| entry.vtxo().outpoint)
            .collect();

        let (boarding_inputs, _, _) = self
            .fetch_commitment_transaction_inputs(&server_info, crate::utils::unix_now()?)
            .await?;
        let boarding_outpoints: Vec<OutPoint> =
            boarding_inputs.iter().map(|i| i.outpoint()).collect();

        if vtxo_outpoints.is_empty() && boarding_outpoints.is_empty() {
            tracing::debug!("No expired/recoverable VTXOs or boarding outputs to settle");
            return Ok(None);
        }

        tracing::debug!(
            num_vtxos = vtxo_outpoints.len(),
            num_boarding = boarding_outpoints.len(),
            "Attempting to settle expired/recoverable VTXOs and boarding outputs"
        );

        self.settle_vtxos_with_server_info(
            rng,
            &server_info,
            &vtxo_outpoints,
            &boarding_outpoints,
            UneconomicInputs::Skip,
        )
        .await
    }

    /// Settle _all_ prior VTXOs, boarding outputs, and the provided ArkNotes into the next batch.
    ///
    /// ArkNotes are bearer tokens that can be redeemed by revealing their preimage.
    /// This method combines them with regular VTXOs and boarding outputs into a single
    /// settlement transaction.
    pub async fn settle_with_notes<R>(
        &self,
        rng: &mut R,
        notes: Vec<ArkNote>,
    ) -> Result<Option<Txid>, Error>
    where
        R: Rng + CryptoRng + Clone,
    {
        let server_info = self.server_info().await?;

        let (to_address, _) = self.get_offchain_address_with_server_info(&server_info)?;

        let mut inputs = self
            .fetch_priced_commitment_transaction_inputs(&server_info, crate::utils::unix_now()?)
            .await?;
        inputs.retain_economic(UneconomicInputs::Skip)?;

        // Convert arknotes to intent inputs, priced as `note` inputs. The caller named the notes,
        // so one that is not worth its fee is an error rather than silently left out.
        let note_inputs = notes
            .iter()
            .map(|note| Ok((note.to_intent_input()?, note_fee_params(note))))
            .collect::<Result<Vec<_>, Error>>()?;
        let mut notes_priced = self.price_inputs(Vec::new(), note_inputs, None)?;
        notes_priced.retain_economic(UneconomicInputs::Reject)?;
        inputs.vtxos.extend(notes_priced.vtxos);

        if inputs.is_empty() {
            tracing::debug!("No inputs to settle");
            return Ok(None);
        }

        let input_fee = inputs.total_fee();
        let total_amount =
            self.settled_output_amount(inputs.net_total(), &to_address, server_info.dust, None)?;
        let (boarding_inputs, all_vtxo_inputs) = inputs.into_inputs();

        tracing::debug!(
            offchain_address = %to_address.encode(),
            ?boarding_inputs,
            num_vtxo_inputs = all_vtxo_inputs.len(),
            num_notes = notes.len(),
            %input_fee,
            %total_amount,
            "Attempting to settle outputs with notes"
        );

        let join_next_batch = || async {
            self.join_next_batch(
                &mut rng.clone(),
                &server_info,
                boarding_inputs.clone(),
                all_vtxo_inputs.clone(),
                BatchOutputType::Board {
                    to_address,
                    to_amount: total_amount,
                },
            )
            .await
        };

        let commitment_txid = join_next_batch
            .retry(ExponentialBuilder::default().with_max_times(0))
            .sleep(sleep)
            .when(|err| !err.is_server_info_changed())
            .notify(|err: &Error, dur: std::time::Duration| {
                tracing::warn!("Retrying joining next batch after {dur:?}. Error: {err}");
            })
            .await
            .context("Failed to join batch")?;

        tracing::info!(%commitment_txid, num_notes = notes.len(), "Settlement with notes success");

        Ok(Some(commitment_txid))
    }

    /// Settle specific VTXOs and boarding outputs by outpoint into the next batch, generating new
    /// confirmed VTXOs.
    ///
    /// Unlike [`Self::settle`], this method allows the caller to specify exactly which VTXOs and
    /// boarding outputs to settle by providing their outpoints.
    ///
    /// The operator's intent fee is deducted from the settled VTXO. Fails if one of the specified
    /// inputs costs at least as much in fees as it is worth.
    pub async fn settle_vtxos<R>(
        &self,
        rng: &mut R,
        vtxo_outpoints: &[OutPoint],
        boarding_outpoints: &[OutPoint],
    ) -> Result<Option<Txid>, Error>
    where
        R: Rng + CryptoRng + Clone,
    {
        let server_info = self.server_info().await?;
        self.settle_vtxos_with_server_info(
            rng,
            &server_info,
            vtxo_outpoints,
            boarding_outpoints,
            UneconomicInputs::Reject,
        )
        .await
    }

    /// Settle the specified inputs into a single VTXO, net of the operator's intent fee.
    ///
    /// `uneconomic_inputs` decides what happens to an input whose fee meets or exceeds its value.
    pub(crate) async fn settle_vtxos_with_server_info<R>(
        &self,
        rng: &mut R,
        server_info: &server::Info,
        vtxo_outpoints: &[OutPoint],
        boarding_outpoints: &[OutPoint],
        uneconomic_inputs: UneconomicInputs,
    ) -> Result<Option<Txid>, Error>
    where
        R: Rng + CryptoRng + Clone,
    {
        // Get off-chain address and send all funds to this address, no change output.
        let (to_address, _) = self.get_offchain_address_with_server_info(server_info)?;

        let mut inputs = self
            .fetch_priced_commitment_transaction_inputs_for(
                server_info,
                crate::utils::unix_now()?,
                boarding_outpoints,
                vtxo_outpoints,
                uneconomic_inputs,
            )
            .await?;
        inputs.retain_economic(uneconomic_inputs)?;

        if inputs.is_empty() {
            tracing::debug!("No matching inputs to settle");
            return Ok(None);
        }

        let input_fee = inputs.total_fee();
        let total_amount =
            self.settled_output_amount(inputs.net_total(), &to_address, server_info.dust, None)?;
        let (boarding_inputs, vtxo_inputs) = inputs.into_inputs();

        tracing::debug!(
            offchain_address = %to_address.encode(),
            ?boarding_inputs,
            ?vtxo_inputs,
            %input_fee,
            %total_amount,
            "Attempting to settle specific outputs"
        );

        let join_next_batch = || async {
            self.join_next_batch(
                &mut rng.clone(),
                server_info,
                boarding_inputs.clone(),
                vtxo_inputs.clone(),
                BatchOutputType::Board {
                    to_address,
                    to_amount: total_amount,
                },
            )
            .await
        };

        // Joining a batch can fail depending on the timing, so we try a few times.
        let commitment_txid = join_next_batch
            .retry(ExponentialBuilder::default().with_max_times(0))
            .sleep(sleep)
            .when(|err| !err.is_server_info_changed())
            .notify(|err: &Error, dur: std::time::Duration| {
                tracing::warn!("Retrying joining next batch after {dur:?}. Error: {err}",);
            })
            .await
            .context("Failed to join batch")?;

        tracing::info!(%commitment_txid, "Settlement of specific VTXOs success");

        Ok(Some(commitment_txid))
    }

    /// Settle _some_ prior VTXOs and boarding outputs into the next batch, generating UTXOs as
    /// outputs to a new commitment transaction.
    ///
    /// `to_address` receives exactly `to_amount`; the operator's intent fee comes out of the
    /// change VTXO.
    pub async fn collaborative_redeem<R>(
        &self,
        rng: &mut R,
        to_address: Address,
        to_amount: Amount,
    ) -> Result<Txid, Error>
    where
        R: Rng + CryptoRng + Clone,
    {
        let server_info = self.server_info().await?;

        let (change_address, _) = self.get_offchain_address_with_server_info(&server_info)?;

        let mut inputs = self
            .fetch_priced_commitment_transaction_inputs(&server_info, crate::utils::unix_now()?)
            .await?;
        inputs.retain_economic(UneconomicInputs::Skip)?;

        let input_fee = inputs.total_fee();
        let total_amount = inputs.net_total();

        let onchain_fee = self.eval_onchain_output_fee(ark_fees::Output {
            amount: to_amount.to_sat(),
            script: to_address.script_pubkey().to_hex_string(),
        })?;

        // Fees come out of change, not the send amount.
        let change_amount = self.offboard_change_amount(
            total_amount,
            to_amount,
            onchain_fee,
            &change_address,
            server_info.dust,
        )?;
        let (boarding_inputs, vtxo_inputs) = inputs.into_inputs();

        tracing::info!(
            %to_address,
            send_amount = %to_amount,
            %input_fee,
            %onchain_fee,
            change_address = %change_address.encode(),
            %change_amount,
            ?boarding_inputs,
            "Attempting to collaboratively redeem outputs"
        );

        let join_next_batch = || async {
            self.join_next_batch(
                &mut rng.clone(),
                &server_info,
                boarding_inputs.clone(),
                vtxo_inputs.clone(),
                BatchOutputType::OffBoard {
                    to_address: to_address.clone(),
                    to_amount,
                    change_address,
                    change_amount,
                },
            )
            .await
        };

        // Joining a batch can fail depending on the timing, so we try a few times.
        let commitment_txid = join_next_batch
            .retry(ExponentialBuilder::default().with_max_times(3))
            .sleep(sleep)
            .when(|err| !err.is_server_info_changed())
            .notify(|err: &Error, dur: std::time::Duration| {
                tracing::warn!("Retrying joining next batch after {dur:?}. Error: {err}");
            })
            .await
            .context("Failed to join batch")?;

        tracing::info!(%commitment_txid, "Collaborative redeem success");

        Ok(commitment_txid)
    }

    /// Send the whole offchain balance, boarding outputs included, to `to_address` in the next
    /// batch, with no change output.
    ///
    /// Unlike [`Self::collaborative_redeem`], the caller doesn't pick the amount: the client sends
    /// the most the inputs can pay for after the operator's intent fees, which also avoids
    /// leaving change too small to become a VTXO. Returns the commitment txid and the amount sent.
    ///
    /// Fails if a VTXO carries assets: they can't go on-chain, and there is no change VTXO to keep
    /// them in.
    pub async fn offboard_all<R>(
        &self,
        rng: &mut R,
        to_address: Address,
    ) -> Result<(Txid, Amount), Error>
    where
        R: Rng + CryptoRng + Clone,
    {
        let server_info = self.server_info().await?;

        // Unused: the intent has no change output.
        let (change_address, _) = self.get_offchain_address_with_server_info(&server_info)?;

        let mut inputs = self
            .fetch_priced_commitment_transaction_inputs(&server_info, crate::utils::unix_now()?)
            .await?;
        inputs.retain_economic(UneconomicInputs::Skip)?;

        if inputs.is_empty() {
            return Err(Error::coin_select("nothing to offboard"));
        }

        let input_fee = inputs.total_fee();
        let subtotal = inputs.net_total();

        let script = to_address.script_pubkey().to_hex_string();
        let min_amount = server_info.utxo_min_amount.unwrap_or(server_info.dust);
        // One read of the fee programs for the whole bisection.
        let to_amount = self.with_fee_estimator(|estimator| {
            intent_fee::offboard_all_amount(subtotal, min_amount, |amount| {
                estimator
                    .eval_onchain_output(ark_fees::Output {
                        amount: amount.to_sat(),
                        script: script.clone(),
                    })
                    .map(intent_fee::fee_to_amount)
                    .map_err(Error::ad_hoc)
            })
        })?;
        let (boarding_inputs, vtxo_inputs) = inputs.into_inputs();

        // Assets need an offchain output to land in, and this intent has none.
        if let Some(input) = vtxo_inputs.iter().find(|input| !input.assets().is_empty()) {
            return Err(Error::ad_hoc(format!(
                "VTXO {} carries assets, which can't be offboarded: move them to another VTXO \
                 first",
                input.outpoint()
            )));
        }

        tracing::info!(
            %to_address,
            send_amount = %to_amount,
            %input_fee,
            %subtotal,
            ?boarding_inputs,
            "Attempting to offboard all funds"
        );

        let join_next_batch = || async {
            self.join_next_batch(
                &mut rng.clone(),
                &server_info,
                boarding_inputs.clone(),
                vtxo_inputs.clone(),
                BatchOutputType::OffBoard {
                    to_address: to_address.clone(),
                    to_amount,
                    change_address,
                    change_amount: Amount::ZERO,
                },
            )
            .await
        };

        // Joining a batch can fail depending on the timing, so we try a few times.
        let commitment_txid = join_next_batch
            .retry(ExponentialBuilder::default().with_max_times(3))
            .sleep(sleep)
            .when(|err| !err.is_server_info_changed())
            .notify(|err: &Error, dur: std::time::Duration| {
                tracing::warn!("Retrying joining next batch after {dur:?}. Error: {err}");
            })
            .await
            .context("Failed to join batch")?;

        tracing::info!(%commitment_txid, %to_amount, "Offboard of all funds success");

        Ok((commitment_txid, to_amount))
    }

    /// Settle a selection of VTXOs into the next batch, generating UTXOs as
    /// outputs to a new commitment transaction.
    ///
    /// `to_address` receives exactly `to_amount`; the operator's intent fee comes out of the
    /// change VTXO. Fails if a selected VTXO costs at least as much in fees as it is worth.
    pub async fn collaborative_redeem_vtxo_selection<R>(
        &self,
        rng: &mut R,
        input_vtxos: impl Iterator<Item = OutPoint> + Clone,
        to_address: Address,
        to_amount: Amount,
    ) -> Result<Txid, Error>
    where
        R: Rng + CryptoRng + Clone,
    {
        let server_info = self.server_info().await?;

        let (change_address, _) = self.get_offchain_address_with_server_info(&server_info)?;

        let vtxo_inputs = self
            .selected_batch_settleable_vtxo_inputs_with_fee_params(&server_info, input_vtxos)
            .await?;

        if vtxo_inputs.is_empty() {
            return Err(Error::ad_hoc("no matching VTXO outpoints found"));
        }

        let mut inputs = self.price_inputs(Vec::new(), vtxo_inputs, None)?;
        inputs.retain_economic(UneconomicInputs::Reject)?;

        let input_fee = inputs.total_fee();
        let total_input_amount = inputs.net_total();

        let onchain_fee = self.eval_onchain_output_fee(ark_fees::Output {
            amount: to_amount.to_sat(),
            script: to_address.script_pubkey().to_hex_string(),
        })?;

        // Fees come out of change, not the send amount.
        let change_amount = self.offboard_change_amount(
            total_input_amount,
            to_amount,
            onchain_fee,
            &change_address,
            server_info.dust,
        )?;
        let (_, vtxo_inputs) = inputs.into_inputs();

        tracing::info!(
            %to_address,
            send_amount = %to_amount,
            %input_fee,
            %onchain_fee,
            change_address = %change_address.encode(),
            %change_amount,
            "Attempting to collaboratively redeem outputs"
        );

        let join_next_batch = || async {
            self.join_next_batch(
                &mut rng.clone(),
                &server_info,
                Vec::new(),
                vtxo_inputs.clone(),
                BatchOutputType::OffBoard {
                    to_address: to_address.clone(),
                    to_amount,
                    change_address,
                    change_amount,
                },
            )
            .await
        };

        // Joining a batch can fail depending on the timing, so we try a few times.
        let commitment_txid = join_next_batch
            .retry(ExponentialBuilder::default().with_max_times(3))
            .sleep(sleep)
            .when(|err| !err.is_server_info_changed())
            .notify(|err: &Error, dur: std::time::Duration| {
                tracing::warn!("Retrying joining next batch after {dur:?}. Error: {err}");
            })
            .await
            .context("Failed to join batch")?;

        tracing::info!(%commitment_txid, "Collaborative redeem success");

        Ok(commitment_txid)
    }

    pub(crate) async fn selected_batch_settleable_vtxo_inputs(
        &self,
        server_info: &server::Info,
        input_vtxos: impl IntoIterator<Item = OutPoint>,
    ) -> Result<Vec<intent::Input>, Error> {
        let inputs = self
            .selected_batch_settleable_vtxo_inputs_with_fee_params(server_info, input_vtxos)
            .await?;

        Ok(inputs.into_iter().map(|(input, _)| input).collect())
    }

    /// Like [`Self::selected_batch_settleable_vtxo_inputs`], pairing every input with its
    /// intent-fee parameters.
    async fn selected_batch_settleable_vtxo_inputs_with_fee_params(
        &self,
        server_info: &server::Info,
        input_vtxos: impl IntoIterator<Item = OutPoint>,
    ) -> Result<Vec<(intent::Input, ark_fees::OffchainInput)>, Error> {
        let requested: HashSet<OutPoint> = input_vtxos.into_iter().collect();

        let vtxo_list = self
            .list_vtxos_with_server_info(server_info, Some(GetVtxosRequestFilter::Renewable))
            .await
            .context("failed to get VTXO list")?;
        let now = crate::utils::unix_now()?;

        let matching_unspent = vtxo_list
            .all_unspent()
            .filter(|entry| requested.contains(&entry.vtxo().outpoint))
            .collect::<Vec<_>>();

        let settleable = vtxo_list
            .batch_settleable_at(server_info, now)
            .filter(|entry| requested.contains(&entry.vtxo().outpoint))
            .collect::<Vec<_>>();
        let settleable_outpoints = settleable
            .iter()
            .map(|entry| entry.vtxo().outpoint)
            .collect::<HashSet<_>>();

        let blocked = matching_unspent
            .iter()
            .filter(|entry| !settleable_outpoints.contains(&entry.vtxo().outpoint))
            .map(|entry| entry.vtxo().outpoint.to_string())
            .collect::<Vec<_>>();
        if !blocked.is_empty() {
            return Err(Error::ad_hoc(format!(
                "selected VTXO outpoints are not batch-settleable because their signer cutoff has passed: {}",
                blocked.join(", ")
            )));
        }

        settleable
            .into_iter()
            .map(forfeit_intent_input)
            .collect::<Result<Vec<_>, Error>>()
    }

    /// Generate a delegate for settling VTXOs on behalf of the owner.
    ///
    /// The owner pre-signs the intent and forfeit transactions, allowing another party to complete
    /// the settlement at a later time using the provided `delegate_cosigner_pk`.
    ///
    /// # Arguments
    ///
    /// * `delegate_cosigner_pk` - The cosigner public key that the delegate will use
    /// * `select_recoverable_vtxos` - Whether to include recoverable VTXOs
    ///
    /// # Returns
    ///
    /// A [`Delegate`] struct containing all the pre-signed data needed for settlement.
    pub async fn generate_delegate(
        &self,
        delegate_cosigner_pk: PublicKey,
    ) -> Result<Delegate, Error> {
        let server_info = self.server_info().await?;

        // Get off-chain address and send all funds to this address.
        let (to_address, _) = self.get_offchain_address_with_server_info(&server_info)?;

        // Simply collect all VTXOs that can be settled.
        let mut inputs = self
            .fetch_priced_commitment_transaction_inputs(&server_info, crate::utils::unix_now()?)
            .await?;
        inputs.boarding.clear();
        inputs.retain_economic(UneconomicInputs::Skip)?;

        if inputs.is_empty() {
            return Err(Error::ad_hoc("no inputs to settle via delegate"));
        }

        // The intent is valid immediately (see `prepare_delegate_psbts`), so price it now.
        let total_amount =
            self.settled_output_amount(inputs.net_total(), &to_address, server_info.dust, None)?;
        let (_, vtxo_inputs) = inputs.into_inputs();

        let mut outputs = vec![intent::Output::Offchain(TxOut {
            value: total_amount,
            script_pubkey: to_address.to_p2tr_script_pubkey(),
        })];

        if let Some(packet) = create_asset_preservation_packet(&vtxo_inputs, &outputs)? {
            outputs.push(intent::Output::AssetPacket(packet.to_txout()));
        }

        let delegate = batch::prepare_delegate_psbts(
            vtxo_inputs,
            outputs,
            delegate_cosigner_pk,
            &server_info.forfeit_address,
            server_info.dust,
        )?;

        Ok(delegate)
    }

    /// Sign a set of delegate PSBTs, including the intent PSBT and the forfeit PSBTs.
    pub fn sign_delegate_psbts(
        &self,
        intent_psbt: &mut Psbt,
        forfeit_psbts: &mut [Psbt],
    ) -> Result<(), Error> {
        let sign_fn =
            |input: &mut psbt::Input,
             msg: secp256k1::Message|
             -> Result<Vec<(schnorr::Signature, XOnlyPublicKey)>, ark_core::Error> {
                let script = spend_script(input)?;
                let mut res = vec![];
                let pks = extract_checksig_pubkeys(script);
                for pk in pks {
                    if let Ok(keypair) = self.keypair_by_pk(&pk) {
                        let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&msg, &keypair);
                        let pk = keypair.x_only_public_key().0;
                        res.push((sig, pk));
                    }
                }
                Ok(res)
            };

        batch::sign_delegate_psbts(sign_fn, intent_psbt, forfeit_psbts)?;

        Ok(())
    }

    /// Settle a delegate by completing the batch protocol using pre-signed data.
    ///
    /// This method allows Bob to settle Alice's VTXOs using the pre-signed intent and forfeit
    /// transactions from the [`Delegate`] struct.
    ///
    /// # Arguments
    ///
    /// * `rng` - Random number generator for nonce generation
    /// * `delegate` - The delegate struct containing pre-signed data
    /// * `own_cosigner_kp` - Bob's cosigner keypair (must match the delegate_cosigner_pk)
    ///
    /// # Returns
    ///
    /// The commitment transaction ID if successful.
    pub async fn settle_delegate<R>(
        &self,
        rng: &mut R,
        delegate: Delegate,
        own_cosigner_kp: Keypair,
    ) -> Result<Txid, Error>
    where
        R: Rng + CryptoRng,
    {
        // Verify the cosigner key matches
        if own_cosigner_kp.public_key() != delegate.delegate_cosigner_pk {
            return Err(Error::ad_hoc(
                "provided cosigner keypair does not match delegate_cosigner_pk",
            ));
        }

        let server_info = self.server_info().await?;

        // Register the pre-signed intent
        let intent_id = timeout_op(
            self.inner.timeout,
            self.network_client()
                .register_intent(delegate.intent.clone()),
        )
        .await
        .context("failed to register delegated intent")??;

        tracing::debug!(intent_id, "Registered delegated intent");

        let network_client = self.network_client();

        #[derive(Debug, PartialEq, Eq)]
        enum Step {
            Start,
            BatchStarted,
            BatchSigningStarted,
            Finalized,
        }

        impl Step {
            fn next(&self) -> Step {
                match self {
                    Step::Start => Step::BatchStarted,
                    Step::BatchStarted => Step::BatchSigningStarted,
                    Step::BatchSigningStarted => Step::Finalized,
                    Step::Finalized => Step::Finalized,
                }
            }
        }

        let mut step = Step::Start;

        let own_cosigner_kps = [own_cosigner_kp];
        let own_cosigner_pks = own_cosigner_kps
            .iter()
            .map(|k| k.public_key())
            .collect::<Vec<_>>();

        let mut batch_id: Option<String> = None;

        let vtxo_input_outpoints = delegate
            .forfeit_psbts
            .iter()
            .map(|psbt| psbt.unsigned_tx.input[0].previous_output)
            .collect::<Vec<_>>();

        let topics = vtxo_input_outpoints
            .iter()
            .map(ToString::to_string)
            .chain(
                own_cosigner_pks
                    .iter()
                    .map(|pk| pk.serialize().to_lower_hex_string()),
            )
            .collect();

        let mut stream = network_client.get_event_stream(topics).await?;

        let (ark_forfeit_pk, _) = server_info.forfeit_pk.x_only_public_key();

        let mut unsigned_commitment_tx = None;

        let mut vtxo_batch_tree_graph_chunks = Some(Vec::new());
        let mut vtxo_batch_tree_graph: Option<TxGraph> = None;

        let mut connectors_graph_chunks = Some(Vec::new());
        let mut batch_expiry = None;

        let mut agg_nonce_pks = HashMap::new();

        let mut our_nonce_trees: Option<HashMap<Keypair, NonceKps>> = None;

        loop {
            match timeout_op(self.inner.timeout, stream.next())
                .await
                .context("timed out waiting for batch event")?
            {
                Some(Ok(event)) => match event {
                    StreamEvent::BatchStarted(e) => {
                        if step != Step::Start {
                            continue;
                        }

                        let hash = sha256::Hash::hash(intent_id.as_bytes());
                        let hash = hash.as_byte_array().to_vec().to_lower_hex_string();

                        if e.intent_id_hashes.iter().any(|h| h == &hash) {
                            timeout_op(
                                self.inner.timeout,
                                self.network_client()
                                    .confirm_registration(intent_id.clone()),
                            )
                            .await
                            .context("failed to confirm intent registration")??;

                            tracing::info!(batch_id = e.id, intent_id, "Intent ID found for batch");

                            batch_id = Some(e.id);

                            step = Step::BatchStarted;

                            batch_expiry = Some(e.batch_expiry);
                        } else {
                            tracing::debug!(
                                batch_id = e.id,
                                intent_id,
                                "Intent ID not found for batch"
                            );
                        }
                    }
                    StreamEvent::TreeTx(e) => {
                        if step != Step::BatchStarted && step != Step::BatchSigningStarted {
                            continue;
                        }

                        match e.batch_tree_event_type {
                            BatchTreeEventType::Vtxo => {
                                match &mut vtxo_batch_tree_graph_chunks {
                                    Some(vtxo_batch_tree_graph_chunks) => {
                                        tracing::debug!("Got new VTXO batch-tree graph chunk");

                                        vtxo_batch_tree_graph_chunks.push(e.tx_graph_chunk)
                                    }
                                    None => {
                                        return Err(Error::ark_server(
                                            "received unexpected VTXO batch-tree graph chunk",
                                        ));
                                    }
                                };
                            }
                            BatchTreeEventType::Connector => {
                                match connectors_graph_chunks {
                                    Some(ref mut connectors_graph_chunks) => {
                                        tracing::debug!("Got new connectors graph chunk");

                                        connectors_graph_chunks.push(e.tx_graph_chunk)
                                    }
                                    None => {
                                        return Err(Error::ark_server(
                                            "received unexpected connectors graph chunk",
                                        ));
                                    }
                                };
                            }
                        }
                    }
                    StreamEvent::TreeSignature(e) => {
                        if step != Step::BatchSigningStarted {
                            continue;
                        }

                        match e.batch_tree_event_type {
                            BatchTreeEventType::Vtxo => {
                                match vtxo_batch_tree_graph {
                                    Some(ref mut vtxo_batch_tree_graph) => {
                                        vtxo_batch_tree_graph.apply(|graph| {
                                            if graph.root().unsigned_tx.compute_txid() != e.txid {
                                                Ok(true)
                                            } else {
                                                graph.set_signature(e.signature);

                                                Ok(false)
                                            }
                                        })?;
                                    }
                                    None => {
                                        return Err(Error::ark_server(
                                            "received batch-tree signature without transaction graph",
                                        ));
                                    }
                                };
                            }
                            BatchTreeEventType::Connector => {
                                return Err(Error::ark_server(
                                    "received batch-tree signature for connector tree",
                                ));
                            }
                        }
                    }
                    StreamEvent::TreeSigningStarted(e) => {
                        if step != Step::BatchStarted {
                            continue;
                        }

                        let chunks = vtxo_batch_tree_graph_chunks.take().ok_or(Error::ark_server(
                            "received batch-tree signing started event without VTXO batch-tree graph chunks",
                        ))?;
                        vtxo_batch_tree_graph =
                            Some(TxGraph::new(chunks).map_err(Error::from).context(
                                "failed to build VTXO batch-tree graph before generating nonces",
                            )?);

                        validate_batch(
                            vtxo_batch_tree_graph.as_ref().expect("just built"),
                            &e.unsigned_commitment_tx,
                            batch_expiry,
                            ark_forfeit_pk,
                            &delegate.intent,
                        )?;

                        tracing::info!(batch_id = e.id, "Batch signing started");

                        for own_cosigner_pk in own_cosigner_pks.iter() {
                            if !&e.cosigners_pubkeys.iter().any(|p| p == own_cosigner_pk) {
                                return Err(Error::ark_server(format!(
                                    "own cosigner PK is not present in cosigner PKs: {own_cosigner_pk}"
                                )));
                            }
                        }

                        let mut our_nonce_tree_map = HashMap::new();
                        for own_cosigner_kp in own_cosigner_kps {
                            let own_cosigner_pk = own_cosigner_kp.public_key();
                            let nonce_tree = generate_nonce_tree(
                                rng,
                                vtxo_batch_tree_graph
                                    .as_ref()
                                    .expect("VTXO batch-tree graph"),
                                own_cosigner_pk,
                                &e.unsigned_commitment_tx,
                            )
                            .map_err(Error::from)
                            .context("failed to generate VTXO nonce tree")?;

                            tracing::info!(
                                cosigner_pk = %own_cosigner_pk,
                                "Submitting nonce tree for cosigner PK"
                            );

                            network_client
                                .submit_tree_nonces(
                                    &e.id,
                                    own_cosigner_pk,
                                    nonce_tree.to_nonce_pks(),
                                )
                                .await
                                .map_err(Error::ark_server)
                                .context("failed to submit VTXO nonce tree")?;

                            our_nonce_tree_map.insert(own_cosigner_kp, nonce_tree);
                        }

                        unsigned_commitment_tx = Some(e.unsigned_commitment_tx);
                        our_nonce_trees = Some(our_nonce_tree_map);

                        step = step.next();
                    }
                    StreamEvent::TreeNonces(e) => {
                        if step != Step::BatchSigningStarted {
                            continue;
                        }

                        let tree_tx_nonce_pks = e.nonces;

                        let cosigner_pk = match tree_tx_nonce_pks.0.iter().find(|(pk, _)| {
                            own_cosigner_pks
                                .iter()
                                .any(|p| &&p.x_only_public_key().0 == pk)
                        }) {
                            Some((pk, _)) => *pk,
                            None => {
                                tracing::debug!(
                                    batch_id = e.id,
                                    txid = %e.txid,
                                    "Received irrelevant TreeNonces event"
                                );

                                continue;
                            }
                        };

                        tracing::debug!(
                            batch_id = e.id,
                            txid = %e.txid,
                            %cosigner_pk,
                            "Received TreeNonces event"
                        );

                        let agg_nonce_pk = aggregate_nonces(tree_tx_nonce_pks);

                        agg_nonce_pks.insert(e.txid, agg_nonce_pk);

                        // The graph is built and validated together in `TreeSigningStarted`. Never
                        // build it here: we would sign a tree we did not
                        // validate.
                        let vtxo_batch_tree_graph_ref =
                            vtxo_batch_tree_graph.as_ref().ok_or_else(|| {
                                Error::ark_server(
                                    "received batch-tree nonces before a validated VTXO tree",
                                )
                            })?;

                        if agg_nonce_pks.len() == vtxo_batch_tree_graph_ref.nb_of_nodes() {
                            let cosigner_kp = own_cosigner_kps
                                .iter()
                                .find(|kp| kp.public_key().x_only_public_key().0 == cosigner_pk)
                                .ok_or_else(|| {
                                    Error::ad_hoc("no cosigner keypair to sign for own PK")
                                })?;

                            let our_nonce_trees = our_nonce_trees.as_mut().ok_or(
                                Error::ark_server("missing nonce trees during batch protocol"),
                            )?;

                            let our_nonce_tree =
                                our_nonce_trees
                                    .get_mut(cosigner_kp)
                                    .ok_or(Error::ark_server(
                                        "missing nonce tree during batch protocol",
                                    ))?;

                            let unsigned_commitment_tx = unsigned_commitment_tx
                                .as_ref()
                                .ok_or_else(|| Error::ad_hoc("missing commitment TX"))?;

                            let batch_expiry = batch_expiry
                                .ok_or_else(|| Error::ad_hoc("missing batch expiry"))?;

                            let mut partial_sig_tree = PartialSigTree::default();
                            for (txid, _) in vtxo_batch_tree_graph_ref.as_map() {
                                let agg_nonce_pk = agg_nonce_pks.get(&txid).ok_or_else(|| {
                                    Error::ad_hoc(format!(
                                        "missing aggregated nonce PK for TX {txid}"
                                    ))
                                })?;

                                let sigs = sign_batch_tree_tx(
                                    txid,
                                    batch_expiry,
                                    ark_forfeit_pk,
                                    cosigner_kp,
                                    *agg_nonce_pk,
                                    vtxo_batch_tree_graph_ref,
                                    unsigned_commitment_tx,
                                    our_nonce_tree,
                                )
                                .map_err(Error::from)
                                .context("failed to sign VTXO batch-tree transactions")?;

                                partial_sig_tree.0.extend(sigs.0);
                            }

                            network_client
                                .submit_tree_signatures(
                                    &e.id,
                                    cosigner_kp.public_key(),
                                    partial_sig_tree,
                                )
                                .await
                                .map_err(Error::ark_server)
                                .context("failed to submit VTXO batch-tree signatures")?;
                        }
                    }
                    StreamEvent::TreeNoncesAggregated(e) => {
                        tracing::debug!(batch_id = e.id, "Batch combined nonces generated");
                    }
                    StreamEvent::BatchFinalization(e) => {
                        if step != Step::BatchSigningStarted {
                            continue;
                        }

                        tracing::debug!(
                            commitment_txid = %e.commitment_tx.unsigned_tx.compute_txid(),
                            "Batch finalization started (delegate)"
                        );

                        check_finalized_commitment_tx(
                            unsigned_commitment_tx.as_ref(),
                            &e.commitment_tx,
                            &delegate.intent,
                        )?;

                        let chunks = connectors_graph_chunks.take().ok_or(Error::ark_server(
                            "received batch finalization event without connectors",
                        ))?;

                        if chunks.is_empty() {
                            tracing::debug!(batch_id = e.id, "No delegated forfeit transactions");
                        } else {
                            let connectors_graph = TxGraph::new(chunks)
                                .map_err(Error::from)
                                .context(
                                "failed to build connectors graph before completing forfeit TXs",
                            )?;

                            validate_connectors_tx_graph(&connectors_graph, &e.commitment_tx)
                                .map_err(Error::from)
                                .context("invalid connector tree")?;

                            tracing::debug!(
                                batch_id = e.id,
                                "Completing delegated forfeit transactions"
                            );

                            let signed_forfeit_psbts = complete_delegate_forfeit_txs(
                                &delegate.forfeit_psbts,
                                &connectors_graph.leaves(),
                            )?;

                            network_client
                                .submit_signed_forfeit_txs(signed_forfeit_psbts, None)
                                .await?;
                        }

                        step = step.next();
                    }
                    StreamEvent::BatchFinalized(e) => {
                        if step != Step::Finalized {
                            continue;
                        }

                        let commitment_txid = e.commitment_txid;

                        tracing::info!(batch_id = e.id, %commitment_txid, "Delegated batch finalized");

                        return Ok(commitment_txid);
                    }
                    StreamEvent::BatchFailed(ref e) => {
                        if Some(&e.id) == batch_id.as_ref() {
                            return Err(Error::ark_server(format!(
                                "batch failed {}: {}",
                                e.id, e.reason
                            )));
                        }

                        tracing::debug!("Unrelated batch failed: {e:?}");
                    }
                    StreamEvent::Heartbeat => {}
                    StreamEvent::StreamStarted(_) => {}
                },
                Some(Err(e)) => {
                    tracing::error!("Got error from event stream");

                    return Err(Error::ark_server(e));
                }
                None => {
                    return Err(Error::ark_server("dropped batch event stream"));
                }
            }
        }
    }

    /// Get all the [`batch::OnChainInput`]s and [`batch::VtxoInput`]s that can be used to join an
    /// upcoming batch.
    pub(crate) async fn fetch_commitment_transaction_inputs(
        &self,
        server_info: &server::Info,
        now: i64,
    ) -> Result<(Vec<batch::OnChainInput>, Vec<intent::Input>, Amount), Error> {
        let (boarding_inputs, vtxo_inputs, total_amount) = self
            .fetch_commitment_transaction_inputs_with_fee_params(server_info, now)
            .await?;

        Ok((
            boarding_inputs,
            vtxo_inputs.into_iter().map(|(input, _)| input).collect(),
            total_amount,
        ))
    }

    /// The amount of the single VTXO to `to_address` that settles `subtotal` (inputs net of their
    /// own fees), after that output's offchain output fee. See
    /// [`intent_fee::settlement_output_amount`] for how the fee is resolved.
    ///
    /// With `at`, the output fee program sees `now()` as that Unix timestamp.
    pub(crate) fn settled_output_amount(
        &self,
        subtotal: Amount,
        to_address: &ArkAddress,
        dust: Amount,
        at: Option<i64>,
    ) -> Result<Amount, Error> {
        let script = to_address.to_p2tr_script_pubkey().to_hex_string();
        intent_fee::settlement_output_amount(subtotal, dust, |amount| {
            self.eval_offchain_output_fee(
                ark_fees::Output {
                    amount: amount.to_sat(),
                    script: script.clone(),
                },
                at,
            )
        })
    }

    /// The change VTXO left by a collaborative exit paying exactly `to_amount` to the destination.
    ///
    /// `subtotal` is the inputs net of their own fees. The onchain output fee and the change
    /// output's own offchain fee both come out of the change; zero means no change output.
    fn offboard_change_amount(
        &self,
        subtotal: Amount,
        to_amount: Amount,
        onchain_fee: Amount,
        change_address: &ArkAddress,
        dust: Amount,
    ) -> Result<Amount, Error> {
        let left = subtotal
            .checked_sub(to_amount)
            .and_then(|a| a.checked_sub(onchain_fee))
            .ok_or_else(|| {
                Error::coin_select(format!(
                    "insufficient balance: {subtotal} (after input fees) < \
                     {to_amount} (send) + {onchain_fee} (onchain output fee)"
                ))
            })?;

        let script = change_address.to_p2tr_script_pubkey().to_hex_string();
        // One read of the fee programs for the whole bisection.
        self.with_fee_estimator(|estimator| {
            intent_fee::change_after_output_fee(left, dust, |amount| {
                estimator
                    .eval_offchain_output(ark_fees::Output {
                        amount: amount.to_sat(),
                        script: script.clone(),
                    })
                    .map(intent_fee::fee_to_amount)
                    .map_err(Error::ad_hoc)
            })
        })
    }

    /// Like [`Self::fetch_commitment_transaction_inputs`], with every input priced against the
    /// operator's intent-fee programs.
    pub(crate) async fn fetch_priced_commitment_transaction_inputs(
        &self,
        server_info: &server::Info,
        now: i64,
    ) -> Result<PricedInputs, Error> {
        let (boarding_inputs, vtxo_inputs, _) = self
            .fetch_commitment_transaction_inputs_with_fee_params(server_info, now)
            .await?;

        self.price_inputs(boarding_inputs, vtxo_inputs, None)
    }

    /// Like [`Self::fetch_priced_commitment_transaction_inputs`], for the named inputs only.
    ///
    /// Only the named inputs are priced. A named input that isn't settleable (unknown, spent, or
    /// a boarding output that isn't confirmed yet) fails the call under
    /// [`UneconomicInputs::Reject`] and is skipped under [`UneconomicInputs::Skip`].
    pub(crate) async fn fetch_priced_commitment_transaction_inputs_for(
        &self,
        server_info: &server::Info,
        now: i64,
        boarding_outpoints: &[OutPoint],
        vtxo_outpoints: &[OutPoint],
        policy: UneconomicInputs,
    ) -> Result<PricedInputs, Error> {
        let (mut boarding_inputs, mut vtxo_inputs, _) = self
            .fetch_commitment_transaction_inputs_with_fee_params(server_info, now)
            .await?;

        boarding_inputs.retain(|input| boarding_outpoints.contains(&input.outpoint()));
        vtxo_inputs.retain(|(input, _)| vtxo_outpoints.contains(&input.outpoint()));

        let missing =
            boarding_outpoints
                .iter()
                .filter(|outpoint| !boarding_inputs.iter().any(|i| i.outpoint() == **outpoint))
                .chain(vtxo_outpoints.iter().filter(|outpoint| {
                    !vtxo_inputs.iter().any(|(i, _)| i.outpoint() == **outpoint)
                }))
                .collect::<Vec<_>>();
        if let Some(outpoint) = missing.first() {
            match policy {
                UneconomicInputs::Reject => {
                    return Err(Error::coin_select(format!(
                        "input {outpoint} can't be settled: it is unknown, spent, or not \
                         confirmed yet"
                    )));
                }
                UneconomicInputs::Skip => {
                    tracing::debug!(?missing, "Skipping inputs that can't be settled");
                }
            }
        }

        self.price_inputs(boarding_inputs, vtxo_inputs, None)
    }

    /// Like [`Self::fetch_commitment_transaction_inputs`], pairing every VTXO input with its
    /// intent-fee parameters.
    async fn fetch_commitment_transaction_inputs_with_fee_params(
        &self,
        server_info: &server::Info,
        now: i64,
    ) -> Result<
        (
            Vec<batch::OnChainInput>,
            Vec<(intent::Input, ark_fees::OffchainInput)>,
            Amount,
        ),
        Error,
    > {
        let now = u64::try_from(now).map_err(|_| Error::ad_hoc("negative timestamp"))?;

        // Get all known boarding outputs.
        let boarding_outputs = self.boarding_outputs()?;

        let mut boarding_inputs: Vec<batch::OnChainInput> = Vec::new();
        let mut total_amount = Amount::ZERO;

        // To track unique outpoints and prevent duplicates
        let mut seen_outpoints = HashSet::new();

        // Find outpoints for each boarding output.
        for boarding_output in boarding_outputs {
            let outpoints = timeout_op(
                self.inner.timeout,
                self.blockchain().find_outpoints(boarding_output.address()),
            )
            .await
            .context("failed to find outpoints")??;

            for o in outpoints.iter() {
                if let ExplorerUtxo {
                    outpoint,
                    amount,
                    confirmation_blocktime: Some(confirmation_blocktime),
                    confirmations,
                    is_spent: false,
                } = o
                {
                    // Check for duplicate outpoints
                    if seen_outpoints.contains(outpoint) {
                        continue;
                    }

                    // Skip boarding outputs whose server key is past its cooperative-sign
                    // cutoff — the operator won't co-sign the old key's forfeit path.
                    // These must be recovered via unilateral exit (send_on_chain).
                    if server_info
                        .signer_requires_recovery_at(boarding_output.server_pk(), now as i64)
                    {
                        continue;
                    }

                    // Only include confirmed boarding outputs with an _inactive_ exit path.
                    if !boarding_output.can_be_claimed_unilaterally_by_owner(
                        std::time::Duration::from_secs(now),
                        std::time::Duration::from_secs(*confirmation_blocktime),
                        *confirmations,
                    ) {
                        // Mark this outpoint as seen
                        seen_outpoints.insert(*outpoint);

                        let script_pubkey = boarding_output.script_pubkey();
                        let tapscripts = boarding_output.tapscripts();
                        let spend_selection =
                            boarding_output.spend_selection(SpendPathKind::Forfeit)?;

                        boarding_inputs.push(batch::OnChainInput::new_with_spend_selection(
                            boarding_output.exit_delay(),
                            script_pubkey,
                            tapscripts,
                            spend_selection,
                            boarding_output.owner_pk(),
                            *amount,
                            *outpoint,
                        ));
                        total_amount += *amount;
                    }
                }
            }
        }

        let vtxo_list = self
            .list_vtxos_with_server_info(server_info, Some(GetVtxosRequestFilter::Renewable))
            .await?;
        // Reuse the caller-supplied timestamp (not a fresh wall-clock) so the VTXO cutoff filter
        // below is evaluated against the same instant as the boarding filter above, and so a
        // test-injected `now` deterministically controls both.
        let settleable_vtxos: Vec<_> = vtxo_list
            .batch_settleable_at(server_info, now as i64)
            .collect();

        total_amount += settleable_vtxos
            .iter()
            .fold(Amount::ZERO, |acc, entry| acc + entry.vtxo().amount);

        let vtxo_inputs = settleable_vtxos
            .into_iter()
            .map(forfeit_intent_input)
            .collect::<Result<Vec<_>, Error>>()?;

        Ok((boarding_inputs, vtxo_inputs, total_amount))
    }

    /// Prepare an intent for batch registration or fee estimation.
    ///
    /// This creates a signed intent PSBT along with all the data needed to participate
    /// in the batch protocol.
    pub(crate) fn prepare_intent<R>(
        &self,
        rng: &mut R,
        onchain_inputs: Vec<batch::OnChainInput>,
        vtxo_inputs: Vec<intent::Input>,
        output_type: BatchOutputType,
        intent_kind: PrepareIntentKind,
        dust: Amount,
    ) -> Result<PreparedIntent, Error>
    where
        R: Rng + CryptoRng,
    {
        if onchain_inputs.is_empty() && vtxo_inputs.is_empty() {
            return Err(Error::ad_hoc("cannot prepare intent without inputs"));
        }

        // Generate an (ephemeral) cosigner keypair.
        let cosigner_keypair = Keypair::new(self.secp(), rng);

        let vtxo_input_outpoints = vtxo_inputs.iter().map(|i| i.outpoint()).collect::<Vec<_>>();

        let inputs = {
            let boarding_inputs = onchain_inputs.clone().into_iter().map(|o| {
                intent::Input::new(
                    o.outpoint(),
                    o.sequence(),
                    None,
                    TxOut {
                        value: o.amount(),
                        script_pubkey: o.script_pubkey().clone(),
                    },
                    o.tapscripts().to_vec(),
                    o.spend_info().clone(),
                    true,
                    false,
                    Vec::new(),
                )
            });

            boarding_inputs
                .chain(vtxo_inputs.clone())
                .collect::<Vec<_>>()
        };

        let mut outputs = vec![];

        match output_type {
            BatchOutputType::Board {
                to_address,
                to_amount,
            } => {
                if to_amount < dust {
                    return Err(Error::ad_hoc(format!(
                        "cannot settle into sub-dust VTXO: {to_amount} < {dust}"
                    )));
                }

                outputs.push(intent::Output::Offchain(TxOut {
                    value: to_amount,
                    script_pubkey: to_address.to_p2tr_script_pubkey(),
                }));
            }
            BatchOutputType::OffBoard {
                to_address,
                to_amount,
                change_amount,
                ..
            } if change_amount == Amount::ZERO => {
                outputs.push(intent::Output::Onchain(TxOut {
                    value: to_amount,
                    script_pubkey: to_address.script_pubkey(),
                }));
            }
            BatchOutputType::OffBoard {
                to_address,
                to_amount,
                change_address,
                change_amount,
            } => {
                if change_amount < dust {
                    return Err(Error::ad_hoc(format!(
                        "cannot settle with sub-dust change VTXO: {change_amount} < {dust}"
                    )));
                }

                outputs.push(intent::Output::Onchain(TxOut {
                    value: to_amount,
                    script_pubkey: to_address.script_pubkey(),
                }));

                outputs.push(intent::Output::Offchain(TxOut {
                    value: change_amount,
                    script_pubkey: change_address.to_p2tr_script_pubkey(),
                }));
            }
        }

        let cosigner_pk = cosigner_keypair.public_key();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| Error::ad_hoc(e.to_string()))
            .context("failed to compute now timestamp")?;
        let now = now.as_secs();
        let expire_at = now + (2 * 60);

        if let Some(packet) = create_asset_preservation_packet(&inputs, &outputs)? {
            outputs.push(intent::Output::AssetPacket(packet.to_txout()));
        }

        let mut onchain_output_indexes = Vec::new();
        for (i, output) in outputs.iter().enumerate() {
            if matches!(output, intent::Output::Onchain(_)) {
                onchain_output_indexes.push(i);
            }
        }

        let message = match intent_kind {
            PrepareIntentKind::EstimateFee => intent::IntentMessage::EstimateIntentFee {
                onchain_output_indexes,
                valid_at: now,
                expire_at,
                own_cosigner_pks: vec![cosigner_pk],
            },
            PrepareIntentKind::Register => intent::IntentMessage::Register {
                onchain_output_indexes,
                valid_at: now,
                expire_at,
                own_cosigner_pks: vec![cosigner_pk],
            },
        };

        let intent = self.sign_intent(&onchain_inputs, inputs, outputs.clone(), message)?;

        Ok(PreparedIntent {
            intent,
            cosigner_keypair,
            vtxo_input_outpoints,
            outputs,
            onchain_inputs,
            vtxo_inputs,
        })
    }

    /// Build and sign the proof of an intent over `inputs`: every VTXO input is signed by the
    /// keys this client holds for it, every boarding input (`onchain_inputs`) by its owner key.
    fn sign_intent(
        &self,
        onchain_inputs: &[batch::OnChainInput],
        inputs: Vec<intent::Input>,
        outputs: Vec<intent::Output>,
        message: intent::IntentMessage,
    ) -> Result<intent::Intent, Error> {
        let secp = Secp256k1::new();

        let sign_for_vtxo_fn =
            |input: &mut psbt::Input,
             msg: secp256k1::Message|
             -> Result<Vec<(schnorr::Signature, XOnlyPublicKey)>, ark_core::Error> {
                let script = spend_script(input)?;
                let pks = extract_checksig_pubkeys(script);
                let mut res = vec![];
                for pk in pks {
                    if let Ok(keypair) = self.keypair_by_pk(&pk) {
                        let sig = secp.sign_schnorr_no_aux_rand(&msg, &keypair);
                        res.push((sig, keypair.public_key().into()))
                    }
                }
                Ok(res)
            };

        let sign_for_onchain_fn =
            |input: &mut psbt::Input,
             msg: secp256k1::Message|
             -> Result<(schnorr::Signature, XOnlyPublicKey), ark_core::Error> {
                let onchain_input = onchain_inputs
                    .iter()
                    .find(|o| {
                        Some(o.script_pubkey().clone())
                            == input.witness_utxo.clone().map(|w| w.script_pubkey)
                    })
                    .ok_or_else(|| {
                        ark_core::Error::ad_hoc(
                            "could not find signing key for onchain input: {input:?}",
                        )
                    })?;

                let owner_pk = onchain_input.owner_pk();
                let sig = self
                    .sign_for_pk(&owner_pk, &msg)
                    .map_err(|e| ark_core::Error::ad_hoc(e.to_string()))?;

                Ok((sig, owner_pk))
            };

        let intent = intent::make_intent(
            sign_for_vtxo_fn,
            sign_for_onchain_fn,
            inputs,
            outputs,
            message,
        )?;

        Ok(intent)
    }

    /// Delete the intents queued at the Ark server that spend any of `outpoints`, VTXOs of this
    /// wallet.
    ///
    /// An intent that is registered but never joins a batch (the client gave up waiting, or
    /// crashed) stays queued at the server and keeps its inputs locked: every later intent
    /// spending one of them is rejected as a duplicate. Only the owner of an input can register
    /// an intent for it, so any intent holding these inputs is this wallet's own.
    ///
    /// The server matches queued intents by their VTXO inputs only, so an intent holding just
    /// boarding outputs is not found. An abandoned intent is not dropped either: every batch takes
    /// it, gets no confirmation and queues it again. While a batch holds it, it is not queued and
    /// cannot be deleted, so this retries for about one batch period before giving up.
    pub async fn delete_intents(&self, outpoints: &[OutPoint]) -> Result<(), Error> {
        let server_info = self.server_info().await?;
        let (boarding_inputs, vtxo_inputs, _) = self
            .fetch_commitment_transaction_inputs(&server_info, crate::utils::unix_now()?)
            .await?;

        let onchain_inputs: Vec<_> = boarding_inputs
            .into_iter()
            .filter(|input| outpoints.contains(&input.outpoint()))
            .collect();
        let vtxo_inputs: Vec<_> = vtxo_inputs
            .into_iter()
            .filter(|input| outpoints.contains(&input.outpoint()))
            .collect();

        self.delete_intents_for(&onchain_inputs, vtxo_inputs, DELETE_INTENT_ATTEMPTS)
            .await
    }

    /// Delete the intents queued at the Ark server that spend any of these inputs, trying up to
    /// `max_attempts` times while no queued intent matches.
    async fn delete_intents_for(
        &self,
        onchain_inputs: &[batch::OnChainInput],
        vtxo_inputs: Vec<intent::Input>,
        max_attempts: u32,
    ) -> Result<(), Error> {
        // The server matches queued intents by their VTXO inputs only.
        if vtxo_inputs.is_empty() {
            return Err(Error::ad_hoc(
                "no VTXO inputs of this wallet to delete intents for",
            ));
        }

        let inputs = onchain_inputs
            .iter()
            .map(|o| {
                intent::Input::new(
                    o.outpoint(),
                    o.sequence(),
                    None,
                    TxOut {
                        value: o.amount(),
                        script_pubkey: o.script_pubkey().clone(),
                    },
                    o.tapscripts().to_vec(),
                    o.spend_info().clone(),
                    true,
                    false,
                    Vec::new(),
                )
            })
            .chain(vtxo_inputs)
            .collect::<Vec<_>>();

        let now = crate::utils::unix_now()?;
        let now = u64::try_from(now).map_err(|_| Error::ad_hoc("negative timestamp"))?;
        let message = intent::IntentMessage::Delete {
            expire_at: now + (2 * 60),
        };

        let proof = self.sign_intent(onchain_inputs, inputs, Vec::new(), message)?;

        let mut attempt = 1;
        loop {
            let result = timeout_op(
                self.inner.timeout,
                self.network_client().delete_intent(proof.clone()),
            )
            .await
            .context("failed to delete intent")?;
            match result {
                Ok(()) => break,
                // Taken into a running batch; it is queued again once that batch fails.
                Err(e)
                    if e.to_string().contains(NO_MATCHING_INTENT_ERROR)
                        && attempt < max_attempts =>
                {
                    tracing::debug!(attempt, "No queued intent to delete yet; retrying");
                    attempt += 1;
                    sleep(DELETE_INTENT_RETRY_DELAY).await;
                }
                Err(e) => return Err(e.into()),
            }
        }

        Ok(())
    }

    pub(crate) async fn join_next_batch<R>(
        &self,
        rng: &mut R,
        server_info: &server::Info,
        onchain_inputs: Vec<batch::OnChainInput>,
        vtxo_inputs: Vec<intent::Input>,
        output_type: BatchOutputType,
    ) -> Result<Txid, Error>
    where
        R: Rng + CryptoRng,
    {
        let prepared = self.prepare_intent(
            rng,
            onchain_inputs,
            vtxo_inputs,
            output_type,
            PrepareIntentKind::Register,
            server_info.dust,
        )?;

        let PreparedIntent {
            intent,
            cosigner_keypair,
            vtxo_input_outpoints,
            outputs,
            onchain_inputs,
            vtxo_inputs,
        } = prepared;

        let onchain_input_outpoints = onchain_inputs
            .iter()
            .map(|i| i.outpoint())
            .collect::<Vec<_>>();

        let own_cosigner_kps = [cosigner_keypair];
        let own_cosigner_pks = own_cosigner_kps
            .iter()
            .map(|k| k.public_key())
            .collect::<Vec<_>>();

        let secp = Secp256k1::new();

        let mut step = Step::Start;

        // Kept to delete this intent again if the batch does not complete.
        let cleanup_onchain_inputs = onchain_inputs.clone();
        let cleanup_vtxo_inputs = vtxo_inputs.clone();

        let intent_id = match timeout_op(
            self.inner.timeout,
            self.network_client().register_intent(intent.clone()),
        )
        .await
        .context("failed to register intent")?
        {
            Ok(intent_id) => intent_id,
            // An input is held by an intent from an earlier attempt; only this wallet can have
            // registered it. If that intent is still queued, delete it. If a running batch took
            // it, no delete can reach it: arkd v0.9.25+ (#184) never queues it again, and frees
            // its inputs once that batch fails. Either way, retry the registration until it
            // goes through.
            Err(e) if e.to_string().contains(DUPLICATED_INPUT_ERROR) => {
                tracing::warn!(
                    error = %e,
                    "An input of this intent is held by a stale intent; deleting it and retrying"
                );
                let mut attempt = 1;
                loop {
                    match self
                        .delete_intents_for(&cleanup_onchain_inputs, cleanup_vtxo_inputs.clone(), 1)
                        .await
                    {
                        Ok(()) => {}
                        Err(e) if e.to_string().contains(NO_MATCHING_INTENT_ERROR) => {
                            tracing::debug!(
                                attempt,
                                "Stale intent is not queued; a batch holds it"
                            );
                        }
                        Err(e) => {
                            return Err(e)
                                .context("failed to delete the stale intent holding our inputs");
                        }
                    }

                    match timeout_op(
                        self.inner.timeout,
                        self.network_client().register_intent(intent.clone()),
                    )
                    .await
                    .context("failed to register intent")?
                    {
                        Ok(intent_id) => break intent_id,
                        Err(e)
                            if e.to_string().contains(DUPLICATED_INPUT_ERROR)
                                && attempt < DELETE_INTENT_ATTEMPTS =>
                        {
                            attempt += 1;
                            sleep(DELETE_INTENT_RETRY_DELAY).await;
                        }
                        Err(e) => {
                            return Err(Error::from(e))
                                .context("inputs still held by a stale intent");
                        }
                    }
                }
            }
            Err(e) => return Err(e.into()),
        };

        let outcome: Result<Txid, Error> = async {
        tracing::debug!(
            intent_id,
            ?onchain_input_outpoints,
            ?vtxo_input_outpoints,
            ?outputs,
            "Registered intent for batch"
        );

        let network_client = self.network_client();

        let mut batch_id: Option<String> = None;

        let topics = vtxo_input_outpoints
            .iter()
            .map(ToString::to_string)
            .chain(
                own_cosigner_pks
                    .iter()
                    .map(|pk| pk.serialize().to_lower_hex_string()),
            )
            .collect();

        let mut stream = network_client.get_event_stream(topics).await?;

        let (ark_forfeit_pk, _) = server_info.forfeit_pk.x_only_public_key();

        let mut unsigned_commitment_tx = None;

        let mut vtxo_batch_tree_graph_chunks = Some(Vec::new());
        let mut vtxo_batch_tree_graph: Option<TxGraph> = None;

        let mut connectors_graph_chunks = Some(Vec::new());
        let mut batch_expiry = None;

        let mut agg_nonce_pks = HashMap::new();

        let mut our_nonce_trees: Option<HashMap<Keypair, NonceKps>> = None;
        loop {
            match timeout_op(self.inner.timeout, stream.next())
                .await
                .context("timed out waiting for batch event")?
            {
                Some(Ok(event)) => match event {
                    StreamEvent::BatchStarted(e) => {
                        if step != Step::Start {
                            continue;
                        }

                        let hash = sha256::Hash::hash(intent_id.as_bytes());
                        let hash = hash.as_byte_array().to_vec().to_lower_hex_string();

                        if e.intent_id_hashes.iter().any(|h| h == &hash) {
                            timeout_op(
                                self.inner.timeout,
                                self.network_client()
                                    .confirm_registration(intent_id.clone()),
                            )
                            .await
                            .context("failed to confirm intent registration")??;

                            tracing::info!(batch_id = e.id, intent_id, "Intent ID found for batch");

                            batch_id = Some(e.id);

                            // Depending on whether we are generating new VTXOs or not, we continue
                            // with a different step in the state machine.
                            step = match outputs
                                .iter()
                                .any(|o| matches!(o, intent::Output::Offchain(_)))
                            {
                                true => Step::BatchStarted,
                                false => Step::BatchSigningStarted,
                            };

                            batch_expiry = Some(e.batch_expiry);
                        } else {
                            tracing::debug!(
                                batch_id = e.id,
                                intent_id,
                                "Intent ID not found for batch"
                            );
                        }
                    }
                    StreamEvent::TreeTx(e) => {
                        if step != Step::BatchStarted && step != Step::BatchSigningStarted {
                            continue;
                        }

                        match e.batch_tree_event_type {
                            BatchTreeEventType::Vtxo => {
                                match &mut vtxo_batch_tree_graph_chunks {
                                    Some(vtxo_batch_tree_graph_chunks) => {
                                        tracing::debug!("Got new VTXO batch-tree graph chunk");

                                        vtxo_batch_tree_graph_chunks.push(e.tx_graph_chunk)
                                    }
                                    None => {
                                        return Err(Error::ark_server(
                                            "received unexpected VTXO batch-tree graph chunk",
                                        ));
                                    }
                                };
                            }
                            BatchTreeEventType::Connector => {
                                match connectors_graph_chunks {
                                    Some(ref mut connectors_graph_chunks) => {
                                        tracing::debug!("Got new connectors graph chunk");

                                        connectors_graph_chunks.push(e.tx_graph_chunk)
                                    }
                                    None => {
                                        return Err(Error::ark_server(
                                            "received unexpected connectors graph chunk",
                                        ));
                                    }
                                };
                            }
                        }
                    }
                    StreamEvent::TreeSignature(e) => {
                        if step != Step::BatchSigningStarted {
                            continue;
                        }

                        match e.batch_tree_event_type {
                            BatchTreeEventType::Vtxo => {
                                match vtxo_batch_tree_graph {
                                    Some(ref mut vtxo_batch_tree_graph) => {
                                        vtxo_batch_tree_graph.apply(|graph| {
                                            if graph.root().unsigned_tx.compute_txid() != e.txid {
                                                Ok(true)
                                            } else {
                                                graph.set_signature(e.signature);

                                                Ok(false)
                                            }
                                        })?;
                                    }
                                    None => {
                                        return Err(Error::ark_server(
                                            "received batch-tree signature without transaction graph",
                                        ));
                                    }
                                };
                            }
                            BatchTreeEventType::Connector => {
                                return Err(Error::ark_server(
                                    "received batch-tree signature for connector tree",
                                ));
                            }
                        }
                    }
                    StreamEvent::TreeSigningStarted(e) => {
                        if step != Step::BatchStarted {
                            continue;
                        }

                        let chunks = vtxo_batch_tree_graph_chunks.take().ok_or(Error::ark_server(
                            "received batch-tree signing started event without VTXO batch-tree graph chunks",
                        ))?;
                        vtxo_batch_tree_graph =
                            Some(TxGraph::new(chunks).map_err(Error::from).context(
                                "failed to build VTXO batch-tree graph before generating nonces",
                            )?);

                        validate_batch(
                            vtxo_batch_tree_graph.as_ref().expect("just built"),
                            &e.unsigned_commitment_tx,
                            batch_expiry,
                            ark_forfeit_pk,
                            &intent,
                        )?;

                        tracing::info!(batch_id = e.id, "Batch signing started");

                        for own_cosigner_pk in own_cosigner_pks.iter() {
                            if !&e.cosigners_pubkeys.iter().any(|p| p == own_cosigner_pk) {
                                return Err(Error::ark_server(format!(
                                    "own cosigner PK is not present in cosigner PKs: {own_cosigner_pk}"
                                )));
                            }
                        }

                        // We generate and submit a nonce tree for every cosigner key we provide.
                        let mut our_nonce_tree_map = HashMap::new();
                        for own_cosigner_kp in own_cosigner_kps {
                            let own_cosigner_pk = own_cosigner_kp.public_key();
                            let nonce_tree = generate_nonce_tree(
                                rng,
                                vtxo_batch_tree_graph
                                    .as_ref()
                                    .expect("VTXO batch-tree graph"),
                                own_cosigner_pk,
                                &e.unsigned_commitment_tx,
                            )
                            .map_err(Error::from)
                            .context("failed to generate VTXO nonce tree")?;

                            tracing::info!(
                                cosigner_pk = %own_cosigner_pk,
                                "Submitting nonce tree for cosigner PK"
                            );

                            network_client
                                .submit_tree_nonces(
                                    &e.id,
                                    own_cosigner_pk,
                                    nonce_tree.to_nonce_pks(),
                                )
                                .await
                                .map_err(Error::ark_server)
                                .context("failed to submit VTXO nonce tree")?;

                            our_nonce_tree_map.insert(own_cosigner_kp, nonce_tree);
                        }

                        unsigned_commitment_tx = Some(e.unsigned_commitment_tx);
                        our_nonce_trees = Some(our_nonce_tree_map);

                        step = step.next();
                    }
                    StreamEvent::TreeNonces(e) => {
                        if step != Step::BatchSigningStarted {
                            continue;
                        }

                        let tree_tx_nonce_pks = e.nonces;

                        let cosigner_pk = match tree_tx_nonce_pks.0.iter().find(|(pk, _)| {
                            own_cosigner_pks
                                .iter()
                                .any(|p| &&p.x_only_public_key().0 == pk)
                        }) {
                            Some((pk, _)) => *pk,
                            None => {
                                tracing::debug!(
                                    batch_id = e.id,
                                    txid = %e.txid,
                                    "Received irrelevant TreeNonces event"
                                );

                                continue;
                            }
                        };

                        tracing::debug!(
                            batch_id = e.id,
                            txid = %e.txid,
                            %cosigner_pk,
                            "Received TreeNonces event"
                        );

                        let agg_nonce_pk = aggregate_nonces(tree_tx_nonce_pks);

                        agg_nonce_pks.insert(e.txid, agg_nonce_pk);

                        // The graph is built and validated together in `TreeSigningStarted`. Never build it
                        // here: we would sign a tree we did not validate.
                        let vtxo_batch_tree_graph_ref = vtxo_batch_tree_graph.as_ref().ok_or_else(|| {
                            Error::ark_server("received batch-tree nonces before a validated VTXO tree")
                        })?;

                        // Once we collect an aggregated nonce per transaction in our VTXO
                        // batch-tree graph, we can sign and submit our partial signatures.
                        if agg_nonce_pks.len() == vtxo_batch_tree_graph_ref.nb_of_nodes() {
                            let cosigner_kp = own_cosigner_kps
                                .iter()
                                .find(|kp| kp.public_key().x_only_public_key().0 == cosigner_pk)
                                .ok_or_else(|| {
                                    Error::ad_hoc("no cosigner keypair to sign for own PK")
                                })?;

                            let our_nonce_trees = our_nonce_trees.as_mut().ok_or(
                                Error::ark_server("missing nonce trees during batch protocol"),
                            )?;

                            let our_nonce_tree =
                                our_nonce_trees
                                    .get_mut(cosigner_kp)
                                    .ok_or(Error::ark_server(
                                        "missing nonce tree during batch protocol",
                                    ))?;

                            let unsigned_commitment_tx = unsigned_commitment_tx
                                .as_ref()
                                .ok_or_else(|| Error::ad_hoc("missing commitment TX"))?;

                            let batch_expiry = batch_expiry
                                .ok_or_else(|| Error::ad_hoc("missing batch expiry"))?;

                            let mut partial_sig_tree = PartialSigTree::default();
                            for (txid, _) in vtxo_batch_tree_graph_ref.as_map() {
                                let agg_nonce_pk = agg_nonce_pks.get(&txid).ok_or_else(|| {
                                    Error::ad_hoc(format!(
                                        "missing aggregated nonce PK for TX {txid}"
                                    ))
                                })?;

                                let sigs = sign_batch_tree_tx(
                                    txid,
                                    batch_expiry,
                                    ark_forfeit_pk,
                                    cosigner_kp,
                                    *agg_nonce_pk,
                                    vtxo_batch_tree_graph_ref,
                                    unsigned_commitment_tx,
                                    our_nonce_tree,
                                )
                                .map_err(Error::from)
                                .context("failed to sign VTXO batch-tree transactions")?;

                                partial_sig_tree.0.extend(sigs.0);
                            }

                            network_client
                                .submit_tree_signatures(
                                    &e.id,
                                    cosigner_kp.public_key(),
                                    partial_sig_tree,
                                )
                                .await
                                .map_err(Error::ark_server)
                                .context("failed to submit VTXO batch-tree signatures")?;
                        }
                    }
                    StreamEvent::TreeNoncesAggregated(e) => {
                        tracing::debug!(batch_id = e.id, "Batch combined nonces generated");
                    }
                    StreamEvent::BatchFinalization(e) => {
                        if step != Step::BatchSigningStarted {
                            continue;
                        }

                        tracing::debug!(
                            commitment_txid = %e.commitment_tx.unsigned_tx.compute_txid(),
                            "Batch finalization started"
                        );

                        check_finalized_commitment_tx(
                            unsigned_commitment_tx.as_ref(),
                            &e.commitment_tx,
                            &intent,
                        )?;

                        let signed_forfeit_psbts = if !vtxo_inputs.is_empty() {
                            let chunks =
                                connectors_graph_chunks.take().ok_or(Error::ark_server(
                                    "received batch finalization event without connectors",
                                ))?;

                            if chunks.is_empty() {
                                tracing::debug!(batch_id = e.id, "No forfeit transactions");

                                Vec::new()
                            } else {
                                let connectors_graph = TxGraph::new(chunks)
                                    .map_err(Error::from)
                                    .context(
                                    "failed to build connectors graph before signing forfeit TXs",
                                )?;

                                validate_connectors_tx_graph(&connectors_graph, &e.commitment_tx)
                                    .map_err(Error::from)
                                    .context("invalid connector tree")?;

                                tracing::debug!(batch_id = e.id, "Batch finalization started");

                                create_and_sign_forfeit_txs(
                                    |input: &mut psbt::Input, msg: secp256k1::Message| {
                                        let script = spend_script(input)?;
                                        let pks = extract_checksig_pubkeys(script);
                                        let mut res = vec![];
                                        for pk in pks {
                                            if let Ok(keypair) = self.keypair_by_pk(&pk) {
                                                let sig =
                                                    secp.sign_schnorr_no_aux_rand(&msg, &keypair);
                                                res.push((sig, keypair.public_key().into()))
                                            }
                                        }
                                        Ok(res)
                                    },
                                    vtxo_inputs.as_slice(),
                                    &connectors_graph.leaves(),
                                    &server_info.forfeit_address,
                                    server_info.dust,
                                )
                                .map_err(Error::from)?
                            }
                        } else {
                            Vec::new()
                        };

                        let commitment_psbt = if onchain_inputs.is_empty() {
                            None
                        } else {
                            let mut commitment_psbt = e.commitment_tx;

                            let sign_for_pk_fn = |pk: &XOnlyPublicKey,
                                                  msg: &secp256k1::Message|
                             -> Result<
                                schnorr::Signature,
                                ark_core::Error,
                            > {
                                self.sign_for_pk(pk, msg)
                                    .map_err(|e| ark_core::Error::ad_hoc(e.to_string()))
                            };

                            sign_commitment_psbt(
                                sign_for_pk_fn,
                                &mut commitment_psbt,
                                &onchain_inputs,
                            )
                            .map_err(Error::from)?;

                            Some(commitment_psbt)
                        };

                        if !signed_forfeit_psbts.is_empty() || commitment_psbt.is_some() {
                            network_client
                                .submit_signed_forfeit_txs(signed_forfeit_psbts, commitment_psbt)
                                .await?;
                        }

                        step = step.next();
                    }
                    StreamEvent::BatchFinalized(e) => {
                        if step != Step::Finalized {
                            continue;
                        }

                        let commitment_txid = e.commitment_txid;

                        tracing::info!(batch_id = e.id, %commitment_txid, "Batch finalized");

                        return Ok(commitment_txid);
                    }
                    StreamEvent::BatchFailed(ref e) => {
                        if Some(&e.id) == batch_id.as_ref() {
                            return Err(Error::ark_server(format!(
                                "batch failed {}: {}",
                                e.id, e.reason
                            )));
                        }

                        tracing::debug!("Unrelated batch failed: {e:?}");
                    }
                    StreamEvent::Heartbeat => {}
                    StreamEvent::StreamStarted(_) => {}
                },
                Some(Err(e)) => {
                    tracing::error!("Got error from event stream");

                    return Err(Error::ark_server(e));
                }
                None => {
                    return Err(Error::ark_server("dropped batch event stream"));
                }
            }
        }

        }
        .await;

        // A registered intent that did not complete would stay queued at the server and lock
        // its inputs for every later batch. Best effort, in a single attempt so the batch error
        // is not delayed: an intent still held by a running batch is not queued and cannot be
        // deleted now; the next registration spending its inputs deletes it then. The server
        // cannot find an intent by boarding inputs, so there is nothing to try without VTXOs.
        if let Err(e) = &outcome {
            if !cleanup_vtxo_inputs.is_empty() {
                if let Err(delete_error) = self
                    .delete_intents_for(&cleanup_onchain_inputs, cleanup_vtxo_inputs, 1)
                    .await
                {
                    tracing::warn!(
                        intent_id,
                        ?onchain_input_outpoints,
                        ?vtxo_input_outpoints,
                        error = %e,
                        %delete_error,
                        "Did not delete the intent of a failed batch"
                    );
                }
            }
        }

        return outcome;

        #[derive(Debug, PartialEq, Eq)]
        enum Step {
            Start,
            BatchStarted,
            BatchSigningStarted,
            Finalized,
        }

        impl Step {
            fn next(&self) -> Step {
                match self {
                    Step::Start => Step::BatchStarted,
                    Step::BatchStarted => Step::BatchSigningStarted,
                    Step::BatchSigningStarted => Step::Finalized,
                    Step::Finalized => Step::Finalized, // we can't go further
                }
            }
        }
    }
}

/// Build the forfeit-path intent input for a batch-settleable VTXO, paired with its intent-fee
/// parameters.
fn forfeit_intent_input(
    entry: &AnnotatedVtxo,
) -> Result<(intent::Input, ark_fees::OffchainInput), Error> {
    let spend_selection = entry.spend_selection(SpendPathKind::Forfeit)?;

    let input = intent::Input::new_with_spend_selection(
        entry.vtxo().outpoint,
        entry.exit_delay()?,
        TxOut {
            value: entry.vtxo().amount,
            script_pubkey: entry.script_pubkey(),
        },
        entry.tapscripts(),
        spend_selection,
        false,
        entry.vtxo().is_swept,
        entry.vtxo().assets.clone(),
    );

    Ok((input, offchain_input_fee_params(entry.vtxo())))
}

#[derive(Debug, Clone)]
pub(crate) enum PrepareIntentKind {
    Register,
    EstimateFee,
}

/// The Ark server's rejection of an intent whose input another queued intent already holds.
///
/// arkd returns no error code for it, so this matches the text of the error raised by its intent
/// live store (`internal/infrastructure/live-store/{inmemory,redis}/intents.go`).
const DUPLICATED_INPUT_ERROR: &str = "already registered by another intent";

/// The Ark server's answer to a deletion when no queued intent spends the given inputs.
///
/// Matched against the error text of arkd's `DeleteIntentsByProof`
/// (`internal/core/application/service.go`).
const NO_MATCHING_INTENT_ERROR: &str = "no matching intents found";

/// How often to retry a deletion that found no queued intent, and how long to wait between
/// attempts: together a little over one batch period, the longest an intent is out of the queue.
const DELETE_INTENT_ATTEMPTS: u32 = 15;
const DELETE_INTENT_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug, Clone)]
pub(crate) enum BatchOutputType {
    Board {
        to_address: ArkAddress,
        to_amount: Amount,
    },
    OffBoard {
        to_address: Address,
        to_amount: Amount,
        change_address: ArkAddress,
        change_amount: Amount,
    },
}

/// Prepared intent data ready for batch registration.
pub(crate) struct PreparedIntent {
    /// The signed intent.
    pub intent: intent::Intent,
    /// The ephemeral cosigner keypair.
    pub cosigner_keypair: Keypair,
    /// VTXO input outpoints (used for event stream topics).
    pub vtxo_input_outpoints: Vec<OutPoint>,
    /// Intent outputs (used to determine batch protocol steps).
    pub outputs: Vec<intent::Output>,
    /// The original onchain inputs (needed for commitment signing).
    pub onchain_inputs: Vec<batch::OnChainInput>,
    /// The original VTXO inputs (needed for forfeit signing).
    pub vtxo_inputs: Vec<intent::Input>,
}

/// Check the VTXO tree the server asks us to sign before we commit to anything: it must be rooted
/// in the commitment transaction and pay every offchain output of our intent, and the commitment
/// transaction must pay every onchain output of our intent.
fn validate_batch(
    vtxo_tree: &TxGraph,
    unsigned_commitment_tx: &Psbt,
    batch_expiry: Option<bitcoin::Sequence>,
    server_pk: XOnlyPublicKey,
    intent: &intent::Intent,
) -> Result<(), Error> {
    let batch_expiry = batch_expiry.ok_or_else(|| Error::ad_hoc("missing batch expiry"))?;

    validate_vtxo_tx_graph(vtxo_tree, unsigned_commitment_tx, batch_expiry, server_pk)
        .map_err(Error::from)
        .context("invalid VTXO tree")?;

    validate_batch_outputs(unsigned_commitment_tx, &vtxo_tree.leaves(), intent)
        .map_err(Error::from)
        .context("batch does not pay the outputs of our intent")?;

    Ok(())
}

/// Check the commitment transaction we are asked to sign forfeits or boarding inputs for.
///
/// If we signed the VTXO tree, it must be the commitment transaction whose tree we validated. If we
/// did not (an intent without offchain outputs skips tree signing), it must pay every onchain
/// output of our intent; an offchain output cannot be vouched for without a validated tree, so it
/// is refused.
fn check_finalized_commitment_tx(
    validated: Option<&Psbt>,
    commitment_tx: &Psbt,
    intent: &intent::Intent,
) -> Result<(), Error> {
    let validated = match validated {
        Some(validated) => validated.unsigned_tx.compute_txid(),
        None => {
            return validate_batch_outputs(commitment_tx, &[], intent)
                .map_err(Error::from)
                .context("batch does not pay the outputs of our intent");
        }
    };

    let txid = commitment_tx.unsigned_tx.compute_txid();

    if validated != txid {
        return Err(Error::ark_server(format!(
            "commitment transaction {txid} is not the validated commitment transaction {validated}"
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_core::intent::IntentMessage;
    use ark_core::TxGraphChunk;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::ScriptBuf;
    use bitcoin::Sequence;
    use bitcoin::Transaction;
    use bitcoin::TxIn;
    use std::collections::HashMap;

    fn script(byte: u8) -> ScriptBuf {
        ScriptBuf::from_bytes(vec![0x51, 0x20].into_iter().chain([byte; 32]).collect())
    }

    fn txout(sats: u64, byte: u8) -> TxOut {
        TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: script(byte),
        }
    }

    fn psbt(input: OutPoint, outputs: Vec<TxOut>) -> Psbt {
        Psbt::from_unsigned_tx(Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: input,
                ..Default::default()
            }],
            output: outputs,
        })
        .unwrap()
    }

    fn intent(outputs: Vec<TxOut>, onchain_output_indexes: Vec<usize>) -> intent::Intent {
        intent::Intent::new(
            psbt(OutPoint::null(), outputs),
            IntentMessage::Register {
                onchain_output_indexes,
                valid_at: 0,
                expire_at: 0,
                own_cosigner_pks: vec![],
            },
        )
    }

    /// A commitment transaction paying 5_000 sats onchain to `script(7)`.
    fn commitment_tx() -> Psbt {
        psbt(
            OutPoint::null(),
            vec![txout(3_000, 1), txout(330, 2), txout(5_000, 7)],
        )
    }

    #[test]
    fn finalization_without_tree_accepts_onchain_only_intent() {
        let intent = intent(vec![txout(5_000, 7)], vec![0]);

        check_finalized_commitment_tx(None, &commitment_tx(), &intent).unwrap();
    }

    #[test]
    fn finalization_without_tree_rejects_missing_onchain_output() {
        let intent = intent(vec![txout(5_001, 7)], vec![0]);

        let error = check_finalized_commitment_tx(None, &commitment_tx(), &intent)
            .unwrap_err()
            .to_string();

        assert!(error.contains("onchain output 0"), "{error}");
    }

    #[test]
    fn finalization_without_tree_rejects_offchain_output() {
        // Even an offchain output that happens to match a commitment output is refused: without a
        // validated tree, nothing vouches for it.
        let intent = intent(vec![txout(5_000, 7), txout(3_000, 1)], vec![0]);

        let error = check_finalized_commitment_tx(None, &commitment_tx(), &intent)
            .unwrap_err()
            .to_string();

        assert!(error.contains("offchain output 1"), "{error}");
    }

    #[test]
    fn finalization_accepts_validated_commitment_tx() {
        let validated = commitment_tx();
        // Signatures added at finalization do not change the txid.
        let mut finalized = validated.clone();
        finalized.inputs[0].final_script_witness = Some(bitcoin::Witness::from_slice(&[[1u8]]));
        let intent = intent(vec![txout(3_000, 1)], vec![]);

        check_finalized_commitment_tx(Some(&validated), &finalized, &intent).unwrap();
    }

    #[test]
    fn finalization_rejects_other_commitment_tx() {
        let validated = commitment_tx();
        let other = psbt(OutPoint::null(), vec![txout(3_000, 1), txout(330, 2)]);
        let intent = intent(vec![txout(3_000, 1)], vec![]);

        let error = check_finalized_commitment_tx(Some(&validated), &other, &intent)
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("is not the validated commitment transaction"),
            "{error}"
        );
    }

    fn server_pk() -> XOnlyPublicKey {
        let secp = Secp256k1::new();
        Keypair::from_secret_key(&secp, &secp256k1::SecretKey::from_slice(&[1; 32]).unwrap())
            .x_only_public_key()
            .0
    }

    fn single_node_tree(root_input: OutPoint) -> TxGraph {
        let root = psbt(root_input, vec![txout(3_000, 9), ark_core::anchor_output()]);
        TxGraph::new(vec![TxGraphChunk {
            txid: Some(root.unsigned_tx.compute_txid()),
            tx: root,
            children: HashMap::new(),
        }])
        .unwrap()
    }

    #[test]
    fn validate_batch_requires_batch_expiry() {
        let commitment = commitment_tx();
        let tree = single_node_tree(OutPoint::new(commitment.unsigned_tx.compute_txid(), 0));
        let intent = intent(vec![txout(3_000, 9)], vec![]);
        let server_pk = server_pk();

        let error = validate_batch(&tree, &commitment, None, server_pk, &intent)
            .unwrap_err()
            .to_string();

        assert!(error.contains("missing batch expiry"), "{error}");
    }

    #[test]
    fn validate_batch_rejects_tree_not_rooted_in_commitment_tx() {
        let commitment = commitment_tx();
        let tree = single_node_tree(OutPoint::new(commitment.unsigned_tx.compute_txid(), 1));
        let intent = intent(vec![txout(3_000, 9)], vec![]);
        let server_pk = server_pk();

        let error = validate_batch(&tree, &commitment, Some(Sequence(144)), server_pk, &intent)
            .unwrap_err()
            .to_string();

        assert!(error.contains("VTXO tree root spends"), "{error}");
    }
}
