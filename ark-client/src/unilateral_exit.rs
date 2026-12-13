use crate::coin_select::coin_select_for_onchain;
use crate::error::Error;
use crate::error::ErrorContext;
use crate::utils::sleep;
use crate::utils::timeout_op;
use crate::wallet::OnchainWallet;
use crate::Blockchain;
use crate::Client;
use crate::GetVtxosRequestFilter;
use ark_core::build_unilateral_exit_tree_txids;
use ark_core::script::extract_checksig_pubkeys;
use ark_core::script::spend_script;
use ark_core::server::VirtualTxOutPoint;
use ark_core::unilateral_exit;
use ark_core::unilateral_exit::create_unilateral_exit_transaction;
use ark_core::unilateral_exit::finalize_unilateral_exit_tree;
use ark_core::unilateral_exit::UnilateralExitTree;
use backon::ExponentialBuilder;
use backon::Retryable;
use bitcoin::key::Secp256k1;
use bitcoin::psbt;
use bitcoin::Address;
use bitcoin::Amount;
use bitcoin::Transaction;
use bitcoin::TxOut;
use bitcoin::Txid;
use std::collections::HashSet;

/// How many times [`Client::send_on_chain`] rebuilds its transaction to settle on a fee.
const MAX_FEE_ROUNDS: usize = 5;

// TODO: We should not _need_ to connect to the Ark server to perform unilateral exit. Currently we
// do talk to the Ark server for simplicity.
impl<B, W> Client<B, W>
where
    B: Blockchain,
    W: OnchainWallet,
{
    /// Build the unilateral exit transaction tree for all spendable VTXOs.
    ///
    /// ### Returns
    ///
    /// The tree as a `Vec<Vec<Transaction>>`, where each branch represents a path from a
    /// commitment transaction output to a spendable VTXO. Every transaction is finalized, but
    /// requires fee bumping through a P2A output.
    pub async fn build_unilateral_exit_trees(&self) -> Result<Vec<Vec<Transaction>>, Error> {
        // The server's spendable VTXOs are those neither spent, swept nor unrolled. The server
        // knows nothing of signer cutoffs, so VTXOs under a deprecated signer past its cutoff are
        // included and can still be exited.
        let vtxo_list = self
            .list_vtxos_filtered(GetVtxosRequestFilter::Spendable)
            .await
            .context("failed to get spendable VTXOs")?;

        let vtxos = vtxo_list
            .could_exit_unilaterally()
            .map(|contract_vtxo| contract_vtxo.vtxo().clone())
            .collect::<Vec<_>>();

        self.build_exit_branches(&vtxos).await
    }

    /// Build the finalized unilateral exit branches for `vtxos`, whatever their script.
    pub(crate) async fn build_exit_branches(
        &self,
        vtxos: &[VirtualTxOutPoint],
    ) -> Result<Vec<Vec<Transaction>>, Error> {
        let mut unilateral_exit_trees = Vec::new();

        // For each VTXO, generate its unilateral exit tree.
        for virtual_tx_outpoint in vtxos {
            let vtxo_chain_response = timeout_op(
                self.inner.timeout,
                self.network_client().get_vtxo_chain(
                    Some(virtual_tx_outpoint.outpoint),
                    None,
                    None,
                    None,
                ),
            )
            .await
            .context(format!(
                "failed to get VTXO chain for outpoint {}",
                virtual_tx_outpoint.outpoint
            ))??;

            let paths = build_unilateral_exit_tree_txids(
                &vtxo_chain_response.chains,
                virtual_tx_outpoint.outpoint.txid,
            )?;

            // We don't want to fetch transactions more than once.
            let txs = HashSet::<Txid>::from_iter(paths.concat());

            let virtual_txs_response = timeout_op(
                self.inner.timeout,
                self.network_client().get_virtual_txs(
                    txs.iter().map(|tx| tx.to_string()).collect(),
                    None,
                    None,
                ),
            )
            .await
            .context("failed to get virtual TXs")??;

            let paths = paths
                .into_iter()
                .map(|path| {
                    path.into_iter()
                        .map(|txid| {
                            virtual_txs_response
                                .txs
                                .iter()
                                .find(|t| t.unsigned_tx.compute_txid() == txid)
                                .cloned()
                                .ok_or_else(|| {
                                    Error::ad_hoc(format!("no PSBT found for virtual TX {txid}"))
                                })
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .collect::<Result<Vec<_>, _>>()?;

            let unilateral_exit_tree =
                UnilateralExitTree::new(virtual_tx_outpoint.commitment_txids.clone(), paths);

            unilateral_exit_trees.push(unilateral_exit_tree);
        }

        let mut branches: Vec<Vec<Transaction>> = Vec::new();
        for unilateral_exit_tree in unilateral_exit_trees {
            let commitment_txids = unilateral_exit_tree.commitment_txids();

            let mut commitment_txs = Vec::new();
            for commitment_txid in commitment_txids.iter() {
                let commitment_tx = timeout_op(
                    self.inner.timeout,
                    self.blockchain().find_tx(commitment_txid),
                )
                .await??
                .ok_or_else(|| {
                    Error::ad_hoc(format!("could not find commitment TX {commitment_txid}"))
                })?;

                commitment_txs.push(commitment_tx);
            }

            let finalized_unilateral_exit_tree =
                finalize_unilateral_exit_tree(&unilateral_exit_tree, commitment_txs.as_slice())?;
            branches.extend(finalized_unilateral_exit_tree);
        }

        Ok(branches)
    }

    /// Broadcast the next unconfirmed transaction in a branch, skipping transactions that are
    /// already on the blockchain.
    ///
    /// ### Returns
    ///
    /// `Ok(Some(txid))` if a transaction was broadcast, `Ok(None)` if all are confirmed.
    pub async fn broadcast_next_unilateral_exit_node(
        &self,
        branch: &[Transaction],
    ) -> Result<Option<Txid>, Error> {
        let blockchain = &self.blockchain();

        for parent_tx in branch {
            let parent_txid = parent_tx.compute_txid();

            let broadcast = || async {
                let is_not_published = blockchain.find_tx(&parent_txid).await?.is_none();

                if is_not_published {
                    let child_tx = self.bump_tx(parent_tx).await?;
                    let bump_txid = child_tx.compute_txid();

                    tracing::info!(
                        txid = %parent_txid,
                        %bump_txid,
                        "Broadcasting unilateral exit TX"
                    );

                    blockchain
                        .broadcast_package(&[parent_tx, &child_tx])
                        .await?;

                    Ok(Some(parent_txid))
                } else {
                    tracing::debug!(
                        %parent_txid,
                        "Unilateral exit TX already found on the blockchain"
                    );

                    Ok(None)
                }
            };

            let res = broadcast
                .retry(ExponentialBuilder::default().with_max_times(5))
                .sleep(sleep)
                .notify(|err: &Error, dur: std::time::Duration| {
                    tracing::warn!(
                        "Retrying broadcasting VTXO transaction {parent_txid} after {dur:?}. Error: {err}",
                    );
                })
                .await
                .with_context(|| format!("Failed to broadcast VTXO transaction {parent_txid}"))?;

            if let Some(bump_txid) = res {
                tracing::info!(
                    txid = %parent_txid,
                    %bump_txid,
                    "Broadcast VTXO transaction"
                );

                return Ok(Some(parent_txid));
            }
        }

        // All transactions in the branch are already on-chain
        Ok(None)
    }

    /// Spend boarding outputs and VTXOs to an _on-chain_ address.
    ///
    /// All these outputs are spent unilaterally.
    ///
    /// To be able to spend a boarding output, we must wait for the exit delay to pass.
    ///
    /// To be able to spend a VTXO, the VTXO itself must be published on-chain (via something like
    /// `unilateral_off_board`), and then we must wait for the exit delay to pass.
    ///
    /// The transaction pays `fee_rate`, in sat/vB. [`Blockchain::get_fee_rate`] gives the
    /// backend's estimate.
    pub async fn send_on_chain(
        &self,
        to_address: Address,
        to_amount: Amount,
        fee_rate: f64,
    ) -> Result<Txid, Error> {
        let (tx, _) = self
            .create_send_on_chain_transaction_inner(to_address, to_amount, fee_rate)
            .await?;

        let txid = tx.compute_txid();
        tracing::info!(
            %txid,
            "Broadcasting transaction sending Ark outputs onchain"
        );

        timeout_op(self.inner.timeout, self.blockchain().broadcast(&tx))
            .await
            .with_context(|| format!("failed to broadcast transaction {txid}"))??;

        Ok(txid)
    }

    /// Build the on-chain send transaction without broadcasting.
    ///
    /// Primarily useful for testing. Exposed publicly behind the `test-utils` feature.
    #[cfg(feature = "test-utils")]
    pub async fn create_send_on_chain_transaction(
        &self,
        to_address: Address,
        to_amount: Amount,
        fee_rate: f64,
    ) -> Result<(Transaction, Vec<TxOut>), Error> {
        self.create_send_on_chain_transaction_inner(to_address, to_amount, fee_rate)
            .await
    }

    pub(crate) async fn create_send_on_chain_transaction_inner(
        &self,
        to_address: Address,
        to_amount: Amount,
        fee_rate: f64,
    ) -> Result<(Transaction, Vec<TxOut>), Error> {
        // A transaction without a fee doesn't relay, so a zero fee rate is as invalid as a negative
        // one.
        if !fee_rate.is_finite() || fee_rate <= 0.0 {
            return Err(Error::ad_hoc(format!("invalid fee rate {fee_rate} sat/vB")));
        }

        let dust = self.server_info().await?.dust;
        if to_amount < dust {
            return Err(Error::ad_hoc(format!(
                "invalid amount {to_amount}, must be greater than dust: {}",
                dust,
            )));
        }

        let change_address = self.inner.wallet.get_onchain_address()?;

        let sign = move |input: &mut psbt::Input, msg: bitcoin::secp256k1::Message| {
            let script = spend_script(input)?;
            let mut res = vec![];
            let pks = extract_checksig_pubkeys(script);

            for pk in pks {
                if let Ok(keypair) = self.keypair_by_pk(&pk) {
                    let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&msg, &keypair);
                    let pk = keypair.x_only_public_key().0;
                    res.push((sig, pk))
                }
            }

            Ok(res)
        };

        let fee_for =
            |tx: &Transaction| Amount::from_sat((tx.vsize() as f64 * fee_rate).ceil() as u64);

        // The fee depends on the selected inputs and coin selection depends on the fee. Start
        // without a fee, measure the signed transaction and retry with the fee it needs. Schnorr
        // signatures have a fixed size, so this settles within a few rounds.
        let mut fee = Amount::ZERO;
        for _ in 0..MAX_FEE_ROUNDS {
            let target = to_amount.checked_add(fee).ok_or_else(|| {
                Error::ad_hoc(format!("amount {to_amount} plus fee {fee} overflows"))
            })?;
            let (onchain_inputs, vtxo_inputs) = coin_select_for_onchain(self, target).await?;

            let prevouts = onchain_inputs
                .iter()
                .map(unilateral_exit::OnChainInput::previous_output)
                .chain(
                    vtxo_inputs
                        .iter()
                        .map(unilateral_exit::VtxoInput::previous_output),
                )
                .collect::<Vec<_>>();

            let total_in = prevouts.iter().map(|o| o.value).sum::<Amount>();
            let leftover = total_in.checked_sub(to_amount).ok_or_else(|| {
                Error::ad_hoc(format!("selected inputs do not cover amount {to_amount}"))
            })?;

            let build = |fee| {
                create_unilateral_exit_transaction(
                    to_address.clone(),
                    to_amount,
                    change_address.clone(),
                    fee,
                    &onchain_inputs,
                    &vtxo_inputs,
                    sign,
                )
                .map_err(Error::from)
            };
            // What the transaction actually pays. Dropping dust change hands it to the miner, so
            // this can be more than the fee passed to `build`.
            let paid = |tx: &Transaction| {
                let total_out = tx.output.iter().map(|o| o.value).sum::<Amount>();
                total_in.checked_sub(total_out).unwrap_or(Amount::ZERO)
            };

            let tx = build(fee)?;
            let needed_fee = fee_for(&tx);
            if paid(&tx) >= needed_fee {
                return Ok((tx, prevouts));
            }

            // Retry with the same inputs before selecting more. If the leftover can pay for the
            // transaction with change, pay exactly that fee. Otherwise drop the change output: the
            // transaction is smaller, so the leftover may still cover its fee.
            let retry_fee = needed_fee.min(leftover);
            let tx = build(retry_fee)?;
            if paid(&tx) >= fee_for(&tx) {
                return Ok((tx, prevouts));
            }

            // Sized for a transaction with change. If the next one drops its change, this
            // over-selects slightly; the excess returns as change or, if dust, goes to the miner.
            fee = needed_fee;
        }

        Err(Error::ad_hoc(format!(
            "failed to settle on a fee for the on-chain send after {MAX_FEE_ROUNDS} rounds"
        )))
    }
}
