//! The unified HTLC: one nine-leaf Taproot tree for an Arkade VTXO or a Bitcoin UTXO.
//!
//! This is version 1 (`unified-htlc-v1`) of the `UnifiedHTLC` contract that the TS SDK and the
//! solver derive from the compiled `unified-htlc.ark`. New Lightning and Arkade-to-Bitcoin swaps
//! lock funds in it, instead of in a [`crate::vhtlc`] VHTLC.
//!
//! It has the same nine spending paths as a VHTLC v2 with covenant leaves, but is not compatible
//! with it: the leaf order, the covenants and so the addresses differ. In particular, the covenant
//! leaves name a single key, the operator's signer key tweaked by the covenant's Arkade Script,
//! which arkd (v0.9.27 or later) signs for itself. There is no separate emulator key.

use crate::script::tr_script_pubkey;
use crate::ArkAddress;
use crate::Error;
use crate::ErrorContext;
use crate::UNSPENDABLE_KEY;
use ark_script::arkade_script_hash;
use ark_script::compute_arkade_script_public_key;
use ark_script::op::INSPECTINPUTVALUE;
use ark_script::op::INSPECTINTENTMESSAGE;
use ark_script::op::INSPECTOUTASSETLOOKUP;
use ark_script::op::INSPECTOUTPUTSCRIPTPUBKEY;
use ark_script::op::INSPECTOUTPUTVALUE;
use ark_script::op::PUSHCURRENTINPUTINDEX;
use ark_script::op::TUNNEL;
use bitcoin::absolute;
use bitcoin::hashes::ripemd160;
use bitcoin::hashes::Hash;
use bitcoin::key::Secp256k1;
use bitcoin::opcodes::all::*;
use bitcoin::relative;
use bitcoin::script::Builder;
use bitcoin::taproot::ControlBlock;
use bitcoin::taproot::LeafVersion;
use bitcoin::taproot::TaprootSpendInfo;
use bitcoin::Address;
use bitcoin::Amount;
use bitcoin::Network;
use bitcoin::PublicKey;
use bitcoin::ScriptBuf;
use bitcoin::Sequence;
use bitcoin::XOnlyPublicKey;
use serde::Deserialize;
use serde::Serialize;
use std::str::FromStr;

/// The version ID that a swap quote names for this contract.
pub const UNIFIED_HTLC_V1: &str = "unified-htlc-v1";

/// The compiled contract that [`UnifiedHtlcScript`] reproduces, as the TS SDK and the solver
/// identify it.
///
/// Any change to the contract changes this hash and the address of every lockup, so it needs a new
/// version next to this one, not an edit of it.
pub const UNIFIED_HTLC_V1_CODE_HASH: &str =
    "sha256:7083c06cdf430682c923fd759ef23bb114dd74a74285d84b54d33bd26ea13d1b";

/// The chain an HTLC is funded on, which decides the order its unilateral leaves must open in.
///
/// Both rails share one tree, so this only selects which [`UnifiedHtlcOptions`] are safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rail {
    /// A VTXO. The receiver's solo claim opens first, and a covenant claim pays no fee.
    Arkade,
    /// A UTXO. The sender's solo refund opens first, no earlier than `min_exit_delay`, the
    /// operator's boarding exit delay: before that the operator would refuse to co-sign.
    Bitcoin { min_exit_delay: Sequence },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedHtlcOptions {
    pub rail: Rail,
    pub sender: XOnlyPublicKey,
    pub receiver: XOnlyPublicKey,
    /// The operator's signer key. The covenant leaves name it tweaked.
    pub operator: XOnlyPublicKey,
    /// HASH160 of the 32-byte preimage: RIPEMD160 of a Lightning payment hash.
    pub preimage_hash: ripemd160::Hash,
    /// Absolute locktime (CLTV) of the refunds that don't need the receiver.
    ///
    /// Use a Unix timestamp unless the server counts its delays in blocks (regtest setups): arkd
    /// refuses a block height otherwise. Keep it below 2^31, as arkd can't parse a CLTV that takes
    /// a 5-byte script number.
    pub refund_locktime: u32,
    /// CSV after which the receiver claims alone.
    pub claim_delay: Sequence,
    /// CSV after which the sender and the receiver refund without the operator.
    pub joint_refund_delay: Sequence,
    /// CSV after which the sender refunds alone.
    pub solo_refund_delay: Sequence,
    /// The P2TR script that a covenant claim pays.
    pub receiver_pk_script: ScriptBuf,
    /// The P2TR script that a covenant refund pays, in full.
    pub sender_pk_script: ScriptBuf,
    /// The least a covenant claim pays, whatever the HTLC was funded with.
    #[serde(with = "bitcoin::amount::serde::as_sat")]
    pub min_claim: Amount,
    /// The most a covenant claim may pay in fees out of the HTLC. Zero on [`Rail::Arkade`].
    #[serde(with = "bitcoin::amount::serde::as_sat")]
    pub claim_fee_cap: Amount,
}

impl UnifiedHtlcOptions {
    /// Check the terms as the TS SDK does.
    ///
    /// This refuses delays that would let the wrong party spend alone first, given the rail.
    ///
    /// It doesn't refuse a `refund_locktime` that arkd wouldn't co-sign for (see
    /// [`Self::refund_locktime`]), except a block height on Bitcoin with delays in seconds: an HTLC
    /// already funded with one must still be rebuildable to exit it.
    pub fn validate(&self) -> Result<(), Error> {
        if self.refund_locktime == 0 {
            return Err(Error::ad_hoc("refund_locktime must be positive"));
        }
        if self.min_claim == Amount::ZERO || self.min_claim > Amount::MAX_MONEY {
            return Err(Error::ad_hoc("min_claim must be a positive Bitcoin amount"));
        }
        if self.claim_fee_cap > Amount::MAX_MONEY {
            return Err(Error::ad_hoc("claim_fee_cap must be a Bitcoin amount"));
        }

        let claim = delay("claim_delay", self.claim_delay)?;
        let joint_refund = delay("joint_refund_delay", self.joint_refund_delay)?;
        let solo_refund = delay("solo_refund_delay", self.solo_refund_delay)?;
        if !claim.is_same_unit(joint_refund) || !claim.is_same_unit(solo_refund) {
            return Err(Error::ad_hoc("all relative delays must use the same unit"));
        }

        match self.rail {
            Rail::Arkade => {
                if self.claim_fee_cap != Amount::ZERO {
                    return Err(Error::ad_hoc("claim_fee_cap must be zero on Arkade"));
                }
                if value(claim) >= value(solo_refund) || value(joint_refund) < value(claim) {
                    return Err(Error::ad_hoc("claim_delay must open first on Arkade"));
                }
            }
            Rail::Bitcoin { min_exit_delay } => {
                if value(solo_refund) >= value(claim) || value(joint_refund) < value(solo_refund) {
                    return Err(Error::ad_hoc(
                        "solo_refund_delay must open first on Bitcoin",
                    ));
                }
                let min_exit = delay("min_exit_delay", min_exit_delay)?;
                if !min_exit.is_same_unit(solo_refund) || value(solo_refund) < value(min_exit) {
                    return Err(Error::ad_hoc(
                        "solo_refund_delay must reach min_exit_delay in the same unit",
                    ));
                }
                if matches!(solo_refund, relative::LockTime::Time(_))
                    && absolute::LockTime::from_consensus(self.refund_locktime).is_block_height()
                {
                    return Err(Error::ad_hoc(
                        "refund_locktime must be a timestamp when the delays are in seconds",
                    ));
                }
            }
        }

        Ok(())
    }
}

/// `sequence` as the non-zero relative locktime it encodes, refusing one with stray bits: the leaf
/// would commit to them.
fn delay(name: &str, sequence: Sequence) -> Result<relative::LockTime, Error> {
    sequence
        .to_relative_lock_time()
        .filter(|delay| value(*delay) != 0 && delay.to_sequence() == sequence)
        .ok_or_else(|| Error::ad_hoc(format!("{name} must be a non-zero CSV relative locktime")))
}

/// The number of blocks or of 512-second intervals.
fn value(delay: relative::LockTime) -> u16 {
    match delay {
        relative::LockTime::Blocks(blocks) => blocks.value(),
        relative::LockTime::Time(intervals) => intervals.value(),
    }
}

/// The witness program of a P2TR script, which is what the covenants compare.
fn p2tr_program(name: &str, script: &ScriptBuf) -> Result<[u8; 32], Error> {
    if !script.is_p2tr() {
        return Err(Error::ad_hoc(format!("{name} must be a P2TR script")));
    }
    script.as_bytes()[2..].try_into().map_err(Error::ad_hoc)
}

/// A spending path of a [`UnifiedHtlcScript`], in the order the tree is assembled from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnifiedHtlcPath {
    /// Preimage + tweaked operator key; pays the receiver.
    NonInteractiveClaim,
    /// Receiver + tweaked operator key; pays the sender.
    NonInteractiveRefund,
    /// Tweaked operator key after the refund locktime; pays the sender.
    NonInteractiveRefundWithoutReceiver,
    /// Preimage + receiver + operator.
    Claim,
    /// Sender + receiver + operator.
    Refund,
    /// Sender + operator after the refund locktime.
    RefundWithoutReceiver,
    /// Preimage + receiver after `claim_delay`.
    UnilateralClaim,
    /// Sender + receiver after `joint_refund_delay`.
    UnilateralRefund,
    /// Sender after `solo_refund_delay`.
    UnilateralRefundWithoutReceiver,
}

impl UnifiedHtlcPath {
    pub const ALL: [Self; 9] = [
        Self::NonInteractiveClaim,
        Self::NonInteractiveRefund,
        Self::NonInteractiveRefundWithoutReceiver,
        Self::Claim,
        Self::Refund,
        Self::RefundWithoutReceiver,
        Self::UnilateralClaim,
        Self::UnilateralRefund,
        Self::UnilateralRefundWithoutReceiver,
    ];

    /// The position in [`Self::ALL`].
    const fn index(self) -> usize {
        self as usize
    }

    /// Whether the path needs no operator signature, only the passing of a CSV.
    pub fn is_unilateral(&self) -> bool {
        matches!(
            self,
            Self::UnilateralClaim | Self::UnilateralRefund | Self::UnilateralRefundWithoutReceiver
        )
    }
}

// `UnifiedHtlcPath::index` relies on `ALL` listing the variants as declared.
const _: () = {
    let mut i = 0;
    while i < UnifiedHtlcPath::ALL.len() {
        assert!(UnifiedHtlcPath::ALL[i].index() == i);
        i += 1;
    }
};

/// The scripts of a unified HTLC, derived from its [`UnifiedHtlcOptions`].
#[derive(Debug, Clone)]
pub struct UnifiedHtlcScript {
    options: UnifiedHtlcOptions,
    claim_arkade_script: ScriptBuf,
    refund_arkade_script: ScriptBuf,
    /// In [`UnifiedHtlcPath::ALL`] order.
    tapscripts: [ScriptBuf; 9],
    spend_info: TaprootSpendInfo,
}

impl UnifiedHtlcScript {
    pub fn new(options: UnifiedHtlcOptions) -> Result<Self, Error> {
        options.validate().context("invalid unified HTLC")?;

        let claim_arkade_script = pay_receiver(
            &p2tr_program("receiver_pk_script", &options.receiver_pk_script)?,
            options.min_claim,
            options.claim_fee_cap,
        );
        let refund_arkade_script = pay_sender(&p2tr_program(
            "sender_pk_script",
            &options.sender_pk_script,
        )?);

        let claim_covenant_key =
            compute_arkade_script_public_key(&options.operator, &claim_arkade_script)
                .map_err(Error::ad_hoc)
                .context("failed to tweak the operator key")?;
        let refund_covenant_key =
            compute_arkade_script_public_key(&options.operator, &refund_arkade_script)
                .map_err(Error::ad_hoc)
                .context("failed to tweak the operator key")?;

        let UnifiedHtlcOptions {
            sender,
            receiver,
            operator,
            ..
        } = &options;

        let preimage = || {
            Builder::new()
                .push_opcode(OP_SIZE)
                .push_int(32)
                .push_opcode(OP_EQUALVERIFY)
                .push_opcode(OP_HASH160)
                .push_slice(options.preimage_hash.as_byte_array())
                .push_opcode(OP_EQUAL)
                .push_opcode(OP_VERIFY)
        };
        let cltv = || {
            Builder::new()
                .push_int(i64::from(options.refund_locktime))
                .push_opcode(OP_CLTV)
                .push_opcode(OP_DROP)
        };
        let csv = |builder: Builder, delay: Sequence| {
            builder
                .push_int(i64::from(delay.to_consensus_u32()))
                .push_opcode(OP_CSV)
                .push_opcode(OP_DROP)
        };

        let tapscripts = UnifiedHtlcPath::ALL.map(|path| match path {
            UnifiedHtlcPath::NonInteractiveClaim => checksigs(preimage(), &[&claim_covenant_key]),
            UnifiedHtlcPath::NonInteractiveRefund => {
                checksigs(Builder::new(), &[receiver, &refund_covenant_key])
            }
            UnifiedHtlcPath::NonInteractiveRefundWithoutReceiver => {
                checksigs(cltv(), &[&refund_covenant_key])
            }
            UnifiedHtlcPath::Claim => checksigs(preimage(), &[receiver, operator]),
            UnifiedHtlcPath::Refund => checksigs(Builder::new(), &[sender, receiver, operator]),
            UnifiedHtlcPath::RefundWithoutReceiver => checksigs(cltv(), &[sender, operator]),
            UnifiedHtlcPath::UnilateralClaim => {
                checksigs(csv(preimage(), options.claim_delay), &[receiver])
            }
            UnifiedHtlcPath::UnilateralRefund => checksigs(
                csv(Builder::new(), options.joint_refund_delay),
                &[sender, receiver],
            ),
            UnifiedHtlcPath::UnilateralRefundWithoutReceiver => {
                checksigs(csv(Builder::new(), options.solo_refund_delay), &[sender])
            }
        });

        let internal_key = PublicKey::from_str(UNSPENDABLE_KEY).map_err(Error::ad_hoc)?;
        let spend_info = TaprootSpendInfo::from_node_info(
            &Secp256k1::verification_only(),
            internal_key.into(),
            crate::vtxo::assemble_taproot_tree(&tapscripts)?,
        );

        Ok(Self {
            options,
            claim_arkade_script,
            refund_arkade_script,
            tapscripts,
            spend_info,
        })
    }

    pub fn options(&self) -> &UnifiedHtlcOptions {
        &self.options
    }

    pub fn taproot_spend_info(&self) -> &TaprootSpendInfo {
        &self.spend_info
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        tr_script_pubkey(&self.spend_info)
    }

    /// The address that funds a [`Rail::Arkade`] HTLC.
    pub fn ark_address(&self, network: Network) -> ArkAddress {
        ArkAddress::new(network, self.options.operator, self.spend_info.output_key())
    }

    /// The address that funds a [`Rail::Bitcoin`] HTLC.
    pub fn onchain_address(&self, network: Network) -> Address {
        Address::p2tr_tweaked(self.spend_info.output_key(), network)
    }

    /// Every leaf script, in the order the tree is assembled from.
    pub fn tapscripts(&self) -> &[ScriptBuf] {
        &self.tapscripts
    }

    pub fn tapscript(&self, path: UnifiedHtlcPath) -> &ScriptBuf {
        &self.tapscripts[path.index()]
    }

    /// The leaf script and control block to spend `path`.
    pub fn spend_info(&self, path: UnifiedHtlcPath) -> Result<(ScriptBuf, ControlBlock), Error> {
        let script = self.tapscript(path).clone();
        let control_block = self
            .spend_info
            .control_block(&(script.clone(), LeafVersion::TapScript))
            .ok_or_else(|| Error::ad_hoc(format!("no control block for {path:?}")))?;
        Ok((script, control_block))
    }

    /// The Arkade Script that the operator runs before signing `path`, `None` if `path` is not a
    /// covenant.
    pub fn arkade_script(&self, path: UnifiedHtlcPath) -> Option<&ScriptBuf> {
        match path {
            UnifiedHtlcPath::NonInteractiveClaim => Some(&self.claim_arkade_script),
            UnifiedHtlcPath::NonInteractiveRefund
            | UnifiedHtlcPath::NonInteractiveRefundWithoutReceiver => {
                Some(&self.refund_arkade_script)
            }
            UnifiedHtlcPath::Claim
            | UnifiedHtlcPath::Refund
            | UnifiedHtlcPath::RefundWithoutReceiver
            | UnifiedHtlcPath::UnilateralClaim
            | UnifiedHtlcPath::UnilateralRefund
            | UnifiedHtlcPath::UnilateralRefundWithoutReceiver => None,
        }
    }

    /// The hashes of the Arkade Scripts that a spend of `path` must reveal to the operator, see
    /// [`crate::renew::ARKADE_TWEAK_KEY`].
    ///
    /// These are the covenants other than `path`'s own, which the spend already carries in full.
    /// Empty for a unilateral path, which the operator never sees.
    pub fn arkade_tweaks(&self, path: UnifiedHtlcPath) -> Vec<[u8; 32]> {
        if path.is_unilateral() {
            return Vec::new();
        }
        let own = self.arkade_script(path);
        [&self.claim_arkade_script, &self.refund_arkade_script]
            .into_iter()
            .filter(|script| Some(*script) != own)
            .map(|script| arkade_script_hash(script))
            .collect()
    }
}

/// `prefix <key> CHECKSIGVERIFY ... <key> CHECKSIG`
fn checksigs(prefix: Builder, keys: &[&XOnlyPublicKey]) -> ScriptBuf {
    keys.iter()
        .enumerate()
        .fold(prefix, |builder, (i, key)| {
            builder
                .push_x_only_key(key)
                .push_opcode(if i + 1 == keys.len() {
                    OP_CHECKSIG
                } else {
                    OP_CHECKSIGVERIFY
                })
        })
        .into_script()
}

/// Push the index of the output that the current input must pay.
///
/// That is the input's own index, except in the proof of a batch registration. There, input 0 is
/// the message input, so the HTLC must be input 1 and pays output 0, which must be offchain.
fn payout_index(builder: Builder) -> Builder {
    builder
        .push_opcode(PUSHCURRENTINPUTINDEX)
        .push_slice(b"type")
        .push_opcode(INSPECTINTENTMESSAGE)
        .push_opcode(OP_NIP)
        .push_opcode(OP_IF)
        .push_slice(b"type")
        .push_opcode(INSPECTINTENTMESSAGE)
        .push_opcode(OP_VERIFY)
        .push_slice(b"register")
        .push_opcode(OP_EQUALVERIFY)
        .push_slice(b"onchain_output_indexes.0")
        .push_opcode(INSPECTINTENTMESSAGE)
        .push_opcode(OP_NIP)
        .push_opcode(OP_NOT)
        .push_opcode(OP_VERIFY)
        .push_opcode(OP_DUP)
        .push_int(1)
        .push_opcode(OP_NUMEQUALVERIFY)
        .push_int(0)
        .push_opcode(OP_NIP)
        .push_opcode(OP_ENDIF)
}

/// Verify that the output at the index on the stack pays `program`, keeping the index.
fn verify_payee(builder: Builder, program: &[u8; 32]) -> Builder {
    builder
        .push_opcode(OP_DUP)
        .push_opcode(INSPECTOUTPUTSCRIPTPUBKEY)
        .push_int(1)
        .push_opcode(OP_NUMEQUALVERIFY)
        .push_slice(program)
        .push_opcode(OP_EQUALVERIFY)
}

/// Whether the output at the index on the stack carries the input's assets.
fn tunnel_assets(builder: Builder) -> Builder {
    builder.push_int(4).push_int(0).push_opcode(TUNNEL)
}

/// `payReceiver`: the payout goes to the receiver and is worth at least `min_claim` and at least
/// the input less `claim_fee_cap`.
///
/// The contract also takes a minimum asset amount. It is always zero here, as in the TS SDK, until
/// <https://github.com/arkade-os/compiler/pull/322> settles how it treats an asset group's other
/// outputs. The script still contains the check, so it is part of the address.
///
/// The payout must carry all of the input's assets regardless, see [`tunnel_assets`].
fn pay_receiver(receiver: &[u8; 32], min_claim: Amount, claim_fee_cap: Amount) -> ScriptBuf {
    let min_asset_amount = 0;
    let (asset_txid, asset_group_index) = ([0u8; 32], 0);

    let builder = payout_index(Builder::new().push_int(min_asset_amount));
    let builder = verify_payee(builder, receiver)
        .push_opcode(OP_DUP)
        .push_opcode(INSPECTOUTPUTVALUE)
        .push_int(sats(min_claim))
        .push_opcode(PUSHCURRENTINPUTINDEX)
        .push_opcode(INSPECTINPUTVALUE)
        .push_int(sats(claim_fee_cap))
        .push_opcode(OP_SUB)
        .push_opcode(OP_MAX)
        .push_opcode(OP_GREATERTHANOREQUAL)
        .push_opcode(OP_VERIFY)
        .push_opcode(OP_DUP);
    tunnel_assets(builder)
        .push_opcode(OP_VERIFY)
        .push_opcode(OP_OVER)
        .push_int(0)
        .push_opcode(OP_GREATERTHAN)
        .push_opcode(OP_IF)
        .push_opcode(OP_DUP)
        .push_slice(asset_txid)
        .push_int(asset_group_index)
        .push_opcode(INSPECTOUTASSETLOOKUP)
        .push_opcode(OP_VERIFY)
        .push_int(2)
        .push_opcode(OP_PICK)
        .push_opcode(OP_GREATERTHANOREQUAL)
        .push_opcode(OP_VERIFY)
        .push_opcode(OP_ENDIF)
        .push_opcode(OP_2DROP)
        .push_int(1)
        .into_script()
}

/// `paySender`: the payout goes to the sender and is worth at least the input.
fn pay_sender(sender: &[u8; 32]) -> ScriptBuf {
    let builder = verify_payee(payout_index(Builder::new()), sender)
        .push_opcode(OP_DUP)
        .push_opcode(INSPECTOUTPUTVALUE)
        .push_opcode(PUSHCURRENTINPUTINDEX)
        .push_opcode(INSPECTINPUTVALUE)
        .push_opcode(OP_GREATERTHANOREQUAL)
        .push_opcode(OP_VERIFY);
    tunnel_assets(builder).into_script()
}

/// `amount` as a script number. Lossless: the amounts are validated to be at most 21M BTC.
fn sats(amount: Amount) -> i64 {
    amount.to_sat() as i64
}

#[cfg(test)]
mod tests;
