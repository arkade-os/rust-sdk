//! Renewal by an [Arkade Executor](https://github.com/arkade-os/executor).
//!
//! The wallet registers a `DelegatedVtxo` of its own key with an executor
//! ([`Client::register_executor_renewal`]) and hands out the contract's address. The executor
//! renews the coins at that address before they expire, without the wallet: arkd runs the
//! contract's covenant and signs the renewal. The wallet spends them like its other coins, through
//! the contract's `forfeit` leaf.
//!
//! [`Client::start_vtxo_watcher_with_executor`](crate::Client::start_vtxo_watcher_with_executor)
//! keeps the registrations alive and leaves the coins they cover to the executor.
//!
//! This replaces the legacy delegator flow (`ark-delegator`, [`Client::generate_delegate`],
//! [`Client::settle_delegate`]), which needed the wallet to pre-sign every renewal.

use crate::error::ErrorContext;
use crate::key_provider::KeypairIndex;
use crate::wallet::OnchainWallet;
use crate::Blockchain;
use crate::Client;
use crate::Error;
use ark_core::contract::ContractContext;
use ark_core::contract::ContractSpec;
use ark_core::contract::ContractState;
use ark_core::contract::ContractType;
use ark_core::contract::SpendPath;
use ark_core::contract::SpendPathKind;
use ark_core::contract::SpendSelection;
use ark_core::contract::StoredContract;
use ark_core::ArkAddress;
use ark_core::Vtxo;
use ark_executor::DelegatedVtxo;
use ark_executor::Delegation;
use ark_executor::DelegationParams;
use ark_executor::DelegationStatus;
use ark_executor::ExecutorClient;
use ark_executor::DEFAULT_RENEWAL_TEMPLATE_ID;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::PublicKey;
use bitcoin::Amount;
use bitcoin::ScriptBuf;
use bitcoin::Sequence;
use bitcoin::XOnlyPublicKey;
use serde::Deserialize;
use serde::Serialize;

/// The shortest renewal window the wallet registers, as in ts-sdk: an executor needs time to join a
/// batch before the coin expires.
pub const MIN_RENEWAL_WINDOW: u32 = 180;

/// The spend path of the `renew` leaf, which only arkd signs.
pub static RENEW_PATH: std::sync::LazyLock<SpendPathKind> =
    std::sync::LazyLock::new(|| SpendPathKind::Custom("renew".to_string()));

/// The contract type of [`ExecutorRenewalContract`].
pub const EXECUTOR_RENEWAL_CONTRACT_TYPE: &str = "executor_renewal";

/// A `DelegatedVtxo` of the wallet, registered with an executor for renewal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutorRenewalContract {
    /// arkd's signer key, which the contract names.
    pub server: XOnlyPublicKey,
    /// The wallet's key. Compressed, because the executor identifies a delegation by it.
    pub owner: PublicKey,
    pub exit_delay: Sequence,
    pub renewal_window: u32,
    pub max_fee: Amount,
}

impl ExecutorRenewalContract {
    pub fn delegated_vtxo(&self, ctx: &ContractContext) -> Result<DelegatedVtxo, ark_core::Error> {
        DelegatedVtxo::new(self.server, self.owner, self.params(), ctx.network())
            .map_err(|e| ark_core::Error::ad_hoc(format!("invalid DelegatedVtxo: {e}")))
    }

    pub fn vtxo(&self, ctx: &ContractContext) -> Result<Vtxo, ark_core::Error> {
        Ok(self.delegated_vtxo(ctx)?.vtxo().clone())
    }

    pub fn params(&self) -> DelegationParams {
        DelegationParams {
            exit_delay: self.exit_delay,
            renewal_window: self.renewal_window,
            max_fee: self.max_fee,
        }
    }
}

impl ContractSpec for ExecutorRenewalContract {
    const VERSION: u32 = 1;

    fn contract_type() -> ContractType {
        ContractType::from(EXECUTOR_RENEWAL_CONTRACT_TYPE)
    }

    fn script_pubkey(&self, ctx: &ContractContext) -> Result<ScriptBuf, ark_core::Error> {
        Ok(self.delegated_vtxo(ctx)?.script_pubkey())
    }

    /// Every leaf, in taptree order: the wallet's callers list an input's leaves from these paths.
    ///
    /// The wallet spends through `forfeit` and `exit`. `renew` is the executor's, signed by arkd:
    /// no default selection picks it.
    fn spendable_paths(&self, ctx: &ContractContext) -> Result<Vec<SpendPath>, ark_core::Error> {
        let contract = self.delegated_vtxo(ctx)?;
        let vtxo = contract.vtxo();
        let path = |kind, leaf: &ScriptBuf| -> Result<SpendPath, ark_core::Error> {
            Ok(SpendPath::new(
                kind,
                leaf.clone(),
                vtxo.get_spend_info(leaf.clone())?,
            ))
        };

        Ok(vec![
            path(RENEW_PATH.clone(), contract.renew_leaf())?,
            path(SpendPathKind::Forfeit, contract.forfeit_leaf())?,
            path(SpendPathKind::Exit, contract.exit_leaf())?,
        ])
    }

    fn spendable_selections(
        &self,
        ctx: &ContractContext,
    ) -> Result<Vec<SpendSelection>, ark_core::Error> {
        Ok(self
            .spendable_paths(ctx)?
            .into_iter()
            .map(|path| {
                if path.kind == SpendPathKind::Exit {
                    path.select().with_sequence(self.exit_delay)
                } else {
                    path.select()
                }
            })
            .collect())
    }

    fn tapscripts(&self, ctx: &ContractContext) -> Result<Vec<ScriptBuf>, ark_core::Error> {
        Ok(self.delegated_vtxo(ctx)?.tapscripts())
    }

    fn participant_keys(&self) -> Vec<XOnlyPublicKey> {
        vec![self.owner.x_only_public_key().0]
    }
}

pub(crate) fn is_executor_renewal(stored: &StoredContract) -> bool {
    stored.contract_type.as_str() == EXECUTOR_RENEWAL_CONTRACT_TYPE
}

pub(crate) fn decode(stored: &StoredContract) -> Result<ExecutorRenewalContract, Error> {
    serde_json::from_value(stored.data.clone())
        .map_err(|e| Error::ad_hoc(format!("failed to decode executor renewal contract: {e}")))
}

/// Terms of a renewal registration; `None` takes ts-sdk's wallet defaults
/// ([`DelegationParams::new`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct ExecutorRenewalOptions {
    /// How long before a coin expires the executor may renew it, in seconds. At least
    /// [`MIN_RENEWAL_WINDOW`].
    pub renewal_window: Option<u32>,
    /// The most a renewal may pay in fees.
    pub max_fee: Option<Amount>,
}

/// A registered renewal: coins sent to `address` are renewed by the executor.
#[derive(Debug, Clone)]
pub struct ExecutorRenewal {
    pub address: ArkAddress,
    pub contract: ExecutorRenewalContract,
    pub delegation: Delegation,
}

impl<B, W> Client<B, W>
where
    B: Blockchain,
    W: OnchainWallet,
{
    /// Register a `DelegatedVtxo` of the wallet's current receive key with `executor`, and track
    /// it as one of the wallet's contracts.
    ///
    /// Coins sent to the returned address are renewed by the executor before they expire, while
    /// the wallet is offline. Registering the same terms again renews the registration.
    ///
    /// Fails if the executor names another operator key than the server's, does not offer the
    /// default renewal template, or registers another address than the wallet derives.
    pub async fn register_executor_renewal(
        &self,
        executor: &ExecutorClient,
        options: ExecutorRenewalOptions,
    ) -> Result<ExecutorRenewal, Error> {
        let server_info = self.server_info().await?;
        let server = server_info.signer_pk.x_only_public_key().0;

        let info = executor
            .info()
            .await
            .map_err(|e| Error::ad_hoc(e.to_string()))
            .context("failed to get executor info")?;
        let operator = info
            .operator_pk()
            .map_err(|e| Error::ad_hoc(e.to_string()))?;
        if operator != server {
            return Err(Error::ad_hoc(format!(
                "executor names operator key {operator}, the server signs with {server}"
            )));
        }

        let templates = executor
            .list_templates()
            .await
            .map_err(|e| Error::ad_hoc(e.to_string()))
            .context("failed to list executor templates")?;
        if !templates
            .iter()
            .any(|t| t.id == DEFAULT_RENEWAL_TEMPLATE_ID && t.status == "active")
        {
            return Err(Error::ad_hoc(format!(
                "executor does not offer the renewal template {DEFAULT_RENEWAL_TEMPLATE_ID}"
            )));
        }

        let defaults =
            DelegationParams::new(server_info.unilateral_exit_delay, server_info.network);
        let renewal_window = options.renewal_window.unwrap_or(defaults.renewal_window);
        if renewal_window < MIN_RENEWAL_WINDOW {
            return Err(Error::ad_hoc(format!(
                "renewal window of {renewal_window}s is shorter than {MIN_RENEWAL_WINDOW}s"
            )));
        }

        let owner = self.next_keypair(KeypairIndex::LastUnused)?.public_key();
        let contract = ExecutorRenewalContract {
            server,
            owner,
            exit_delay: server_info.unilateral_exit_delay,
            renewal_window,
            max_fee: options.max_fee.unwrap_or(defaults.max_fee),
        };
        let delegated = contract.delegated_vtxo(&ContractContext::new(server_info.network))?;

        let delegation = executor
            .register_delegation(DEFAULT_RENEWAL_TEMPLATE_ID, &delegated.variables(), None)
            .await
            .map_err(|e| Error::ad_hoc(e.to_string()))
            .context("failed to register the renewal with the executor")?;
        check_delegation(&delegation, &delegated)?;

        let key_index = self.derivation_index_for_pk(&owner.x_only_public_key().0);
        {
            let state = self
                .state
                .read()
                .map_err(|_| Error::ad_hoc("client server state lock poisoned"))?;
            state
                .contract_manager
                .lock()
                .map_err(|_| Error::ad_hoc("contract manager lock poisoned"))?
                .insert_or_get(contract.clone(), ContractState::Active, key_index)?;
        }

        tracing::info!(
            address = %delegated.address(),
            delegation = delegation.id,
            "Registered executor renewal"
        );

        Ok(ExecutorRenewal {
            address: delegated.address(),
            contract,
            delegation,
        })
    }

    /// The wallet's active executor renewal contracts and their addresses, newest first.
    pub fn executor_renewal_contracts(
        &self,
    ) -> Result<Vec<(ArkAddress, ExecutorRenewalContract)>, Error> {
        let state = self
            .state
            .read()
            .map_err(|_| Error::ad_hoc("client server state lock poisoned"))?;
        let ctx = ContractContext::new(state.server_info.network);
        let mut rows = state
            .contract_manager
            .lock()
            .map_err(|_| Error::ad_hoc("contract manager lock poisoned"))?
            .list()?
            .into_iter()
            .filter(|stored| stored.state == ContractState::Active && is_executor_renewal(stored))
            .collect::<Vec<_>>();
        rows.sort_by_key(|stored| std::cmp::Reverse(stored.created_at));

        rows.iter()
            .map(|stored| {
                let contract = decode(stored)?;
                Ok((contract.delegated_vtxo(&ctx)?.address(), contract))
            })
            .collect()
    }
}

impl<B, W> Client<B, W> {
    /// The Arkade Script hashes an input spending an output with `script` must reveal: those of
    /// the operator-key covenants in the taptree of one of the wallet's contracts.
    fn arkade_tweaks_for(&self, script: &bitcoin::Script) -> Result<Vec<[u8; 32]>, Error> {
        let state = self
            .state
            .read()
            .map_err(|_| Error::ad_hoc("client server state lock poisoned"))?;
        let ctx = ContractContext::new(state.server_info.network);
        let stored = state
            .contract_manager
            .lock()
            .map_err(|_| Error::ad_hoc("contract manager lock poisoned"))?
            .get_by_script(script)?;

        match stored {
            Some(stored) if is_executor_renewal(&stored) => {
                Ok(decode(&stored)?.delegated_vtxo(&ctx)?.arkade_tweaks())
            }
            _ => Ok(Vec::new()),
        }
    }

    /// Reveal the Arkade Script hashes on the inputs of an Ark transaction: input `i` spends
    /// checkpoint `i`, which spends a VTXO.
    pub(crate) fn reveal_arkade_tweaks_in_ark_tx(
        &self,
        ark_tx: &mut bitcoin::Psbt,
        checkpoint_txs: &[bitcoin::Psbt],
    ) -> Result<(), Error> {
        for (input, checkpoint) in ark_tx.inputs.iter_mut().zip(checkpoint_txs) {
            if let Some(prevout) = checkpoint
                .inputs
                .first()
                .and_then(|i| i.witness_utxo.as_ref())
            {
                let hashes = self.arkade_tweaks_for(&prevout.script_pubkey)?;
                ark_core::renew::reveal_arkade_tweaks(input, &hashes);
            }
        }

        Ok(())
    }

    /// Reveal the Arkade Script hashes on the inputs of an intent proof.
    pub(crate) fn reveal_arkade_tweaks_in_intent(
        &self,
        intent: &mut ark_core::intent::Intent,
    ) -> Result<(), Error> {
        // Input 0 of a proof is the BIP-322 to_spend input.
        for input in intent.proof.inputs.iter_mut().skip(1) {
            if let Some(prevout) = input.witness_utxo.clone() {
                let hashes = self.arkade_tweaks_for(&prevout.script_pubkey)?;
                ark_core::renew::reveal_arkade_tweaks(input, &hashes);
            }
        }

        Ok(())
    }
}

/// The executor must watch the address the wallet derives, or coins sent there are not renewed.
fn check_delegation(delegation: &Delegation, contract: &DelegatedVtxo) -> Result<(), Error> {
    if delegation.status != DelegationStatus::Active {
        return Err(Error::ad_hoc(format!(
            "executor registered the renewal as {:?}",
            delegation.status
        )));
    }

    if delegation.template_id != DEFAULT_RENEWAL_TEMPLATE_ID {
        return Err(Error::ad_hoc(format!(
            "executor registered template {}, not {DEFAULT_RENEWAL_TEMPLATE_ID}",
            delegation.template_id
        )));
    }

    let script = contract.script_pubkey().as_bytes().to_lower_hex_string();
    match delegation.inputs.as_slice() {
        [input] if input.script == script && !input.onchain => Ok(()),
        _ => Err(Error::ad_hoc(format!(
            "executor watches {:?}, not the contract's address {}",
            delegation
                .inputs
                .iter()
                .map(|i| i.address.as_str())
                .collect::<Vec<_>>(),
            contract.address()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::Keypair;
    use bitcoin::secp256k1::Secp256k1;
    use bitcoin::Network;
    use std::collections::BTreeMap;

    fn contract() -> ExecutorRenewalContract {
        let secp = Secp256k1::new();
        let key = |byte| Keypair::from_seckey_slice(&secp, &[byte; 32]).unwrap();
        ExecutorRenewalContract {
            server: key(1).x_only_public_key().0,
            owner: key(2).public_key(),
            exit_delay: Sequence::from_height(144),
            renewal_window: 1_800,
            max_fee: Amount::from_sat(1_000),
        }
    }

    fn delegation(script: String, onchain: bool) -> Delegation {
        serde_json::from_value(serde_json::json!({
            "id": "1",
            "inputs": [{"name": "funds", "script": script, "address": "tark1", "onchain": onchain}],
            "status": "active",
            "templateId": DEFAULT_RENEWAL_TEMPLATE_ID,
            "variables": BTreeMap::<String, String>::new(),
        }))
        .unwrap()
    }

    #[test]
    fn spends_through_the_owner_leaves() {
        let ctx = ContractContext::new(Network::Regtest);
        let contract = contract();
        let delegated = contract.delegated_vtxo(&ctx).unwrap();

        let selections = contract.spendable_selections(&ctx).unwrap();
        let leaves: Vec<_> = selections
            .iter()
            .map(|s| (s.path.kind.clone(), s.path.script.clone()))
            .collect();

        assert_eq!(
            leaves,
            vec![
                (RENEW_PATH.clone(), delegated.renew_leaf().clone()),
                (SpendPathKind::Forfeit, delegated.forfeit_leaf().clone()),
                (SpendPathKind::Exit, delegated.exit_leaf().clone()),
            ]
        );
        // An input lists its leaves from the selections, so they must be the whole taptree.
        assert_eq!(
            leaves.into_iter().map(|(_, leaf)| leaf).collect::<Vec<_>>(),
            delegated.tapscripts()
        );

        let collaborative = contract
            .select_path(&ctx, &ark_core::contract::PathContext::collaborative(0))
            .unwrap();
        assert_eq!(collaborative.path.kind, SpendPathKind::Forfeit);
        assert_eq!(
            contract.script_pubkey(&ctx).unwrap(),
            delegated.script_pubkey()
        );
        assert_eq!(contract.tapscripts(&ctx).unwrap().len(), 3);
    }

    #[test]
    fn refuses_a_delegation_of_another_address() {
        let delegated = contract()
            .delegated_vtxo(&ContractContext::new(Network::Regtest))
            .unwrap();
        let script = delegated.script_pubkey().as_bytes().to_lower_hex_string();

        assert!(check_delegation(&delegation(script.clone(), false), &delegated).is_ok());
        assert!(check_delegation(&delegation(script, true), &delegated).is_err());
        assert!(check_delegation(&delegation("5120aa".to_string(), false), &delegated).is_err());
    }
}
