//! The `DelegatedVtxo` contract, which an executor renews without its owner.
//!
//! Its scripts come from the compiled artifact the executor itself registers
//! (`templates/delegated_vtxo.json`, the same as ts-sdk's `script/executor/delegated_vtxo.json`),
//! so that the addresses this crate derives are the ones the executor watches.

use crate::Error;
use ark_core::renew::CovenantVtxo;
use ark_core::server::VirtualTxOutPoint;
use ark_core::vtxo::Vtxo;
use ark_core::ArkAddress;
use ark_script::opcodes::opcode_from_name;
use ark_script::tweak::compute_arkade_script_public_key;
use bitcoin::opcodes::Opcode;
use bitcoin::script::Builder;
use bitcoin::script::PushBytesBuf;
use bitcoin::secp256k1::PublicKey;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::Amount;
use bitcoin::Network;
use bitcoin::ScriptBuf;
use bitcoin::Sequence;
use bitcoin::Witness;
use bitcoin::XOnlyPublicKey;
use serde::Deserialize;
use std::collections::BTreeMap;

/// The compiled `DelegatedVtxo` artifact.
pub const DELEGATED_VTXO_ARTIFACT: &str = include_str!("../templates/delegated_vtxo.json");

/// The id an executor computes for [`DELEGATED_VTXO_ARTIFACT`].
pub const DELEGATED_VTXO_ARTIFACT_ID: &str =
    "5b5dbca392888e75dd9de2b026afc0eaaac4af5bbc1c7261b700626f2a828f1a";

/// The executor's default renewal template, which spends a `DelegatedVtxo` through its `renew`
/// function. Its id is [`crate::DEFAULT_RENEWAL_TEMPLATE_ID`].
pub const RENEW_TEMPLATE: &str = include_str!("../templates/renew.json");

/// The terms of a `DelegatedVtxo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegationParams {
    /// The delay of the owner's unilateral exit, the operator's `unilateral_exit_delay`.
    pub exit_delay: Sequence,
    /// How long before a coin expires the executor may renew it, in seconds.
    pub renewal_window: u32,
    /// The most a renewal may pay in fees.
    pub max_fee: Amount,
}

impl DelegationParams {
    /// ts-sdk's wallet default: renew in the last 30 minutes.
    pub const DEFAULT_RENEWAL_WINDOW: u32 = 30 * 60;

    /// ts-sdk's wallet default on regtest, where batches expire quickly.
    pub const REGTEST_RENEWAL_WINDOW: u32 = 12 * 60 * 60;

    /// ts-sdk's wallet default.
    pub const DEFAULT_MAX_FEE: Amount = Amount::from_sat(1_000);

    /// ts-sdk's wallet defaults for `network`.
    pub fn new(exit_delay: Sequence, network: Network) -> Self {
        let renewal_window = if network == Network::Regtest {
            Self::REGTEST_RENEWAL_WINDOW
        } else {
            Self::DEFAULT_RENEWAL_WINDOW
        };

        Self {
            exit_delay,
            renewal_window,
            max_fee: Self::DEFAULT_MAX_FEE,
        }
    }
}

/// A `DelegatedVtxo` of one owner.
///
/// Its taptree has three leaves:
///
/// - `renew`: `<OPERATOR_KEY:renew> CHECKSIG`. arkd signs it when the renewal satisfies the
///   covenant: a `register` intent, at most `renewal_window` before expiry, that keeps the coin's
///   script and assets and pays at most `max_fee`.
/// - `forfeit`: `<owner> CHECKSIGVERIFY <operator> CHECKSIG`, for the owner's own spends.
/// - `exit`: `<exit_delay> CSV DROP <owner> CHECKSIG`.
#[derive(Debug, Clone)]
pub struct DelegatedVtxo {
    vtxo: Vtxo,
    owner: PublicKey,
    params: DelegationParams,
    renew_leaf: ScriptBuf,
    forfeit_leaf: ScriptBuf,
    exit_leaf: ScriptBuf,
    renew_arkade_script: ScriptBuf,
}

impl DelegatedVtxo {
    /// `operator_pk` is arkd's signer key, as [`crate::ExecutorInfo::operator_pk`] or
    /// `server::Info::signer_pk` gives it. The owner key is compressed because the executor
    /// identifies a delegation by it.
    pub fn new(
        operator_pk: XOnlyPublicKey,
        owner: PublicKey,
        params: DelegationParams,
        network: Network,
    ) -> Result<Self, Error> {
        let artifact: Artifact = serde_json::from_str(DELEGATED_VTXO_ARTIFACT)
            .map_err(|e| Error::invalid(format!("invalid DelegatedVtxo artifact: {e}")))?;

        let owner_xonly = owner.x_only_public_key().0;
        let args = [
            ("owner", Arg::Key(owner_xonly)),
            (
                "exitDelay",
                Arg::Int(params.exit_delay.to_consensus_u32() as i64),
            ),
            ("renewalWindow", Arg::Int(params.renewal_window as i64)),
            ("maxFee", Arg::Int(params.max_fee.to_sat() as i64)),
        ];
        for input in &artifact.constructor_inputs {
            if !args.iter().any(|(name, _)| *name == input.name) {
                return Err(Error::invalid(format!(
                    "unexpected DelegatedVtxo argument {}",
                    input.name
                )));
            }
        }

        let assembler = Assembler {
            artifact: &artifact,
            args: &args,
            operator_pk,
        };

        let leaf = |function: &str| -> Result<ScriptBuf, Error> {
            let f = artifact.function(function)?;
            let [leaf] = f.leaves.as_slice() else {
                return Err(Error::invalid(format!("{function} must have one leaf")));
            };
            assembler.assemble(&leaf.asm)
        };

        let renew_leaf = leaf("renew")?;
        let forfeit_leaf = leaf("forfeit")?;
        let exit_leaf = leaf("exit")?;
        let renew_arkade_script = assembler.arkade_script("renew")?;

        let secp = Secp256k1::verification_only();
        let vtxo = Vtxo::new_with_custom_scripts(
            &secp,
            operator_pk,
            owner_xonly,
            vec![renew_leaf.clone(), forfeit_leaf.clone(), exit_leaf.clone()],
            params.exit_delay,
            network,
        )?;

        Ok(Self {
            vtxo,
            owner,
            params,
            renew_leaf,
            forfeit_leaf,
            exit_leaf,
            renew_arkade_script,
        })
    }

    pub fn params(&self) -> &DelegationParams {
        &self.params
    }

    pub fn owner(&self) -> PublicKey {
        self.owner
    }

    /// The contract's address. Coins sent to it are renewed by an executor that watches it.
    pub fn address(&self) -> ArkAddress {
        self.vtxo.to_ark_address()
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        self.vtxo.script_pubkey()
    }

    /// The contract's taptree, for spending it through the `forfeit` or `exit` leaf.
    pub fn vtxo(&self) -> &Vtxo {
        &self.vtxo
    }

    pub fn tapscripts(&self) -> Vec<ScriptBuf> {
        self.vtxo.tapscripts()
    }

    pub fn renew_leaf(&self) -> &ScriptBuf {
        &self.renew_leaf
    }

    /// `<owner> CHECKSIGVERIFY <operator> CHECKSIG`: the owner's collaborative spends.
    pub fn forfeit_leaf(&self) -> &ScriptBuf {
        &self.forfeit_leaf
    }

    /// `<exit_delay> CSV DROP <owner> CHECKSIG`: the owner's unilateral exit.
    pub fn exit_leaf(&self) -> &ScriptBuf {
        &self.exit_leaf
    }

    /// The Arkade Script hashes tweaking the operator's key in this taptree. arkd accepts a spend
    /// of the contract only if the spending input reveals them, in its
    /// [`ark_core::renew::ARKADE_TWEAK_KEY`] PSBT field.
    pub fn arkade_tweaks(&self) -> Vec<[u8; 32]> {
        vec![ark_script::tweak::arkade_script_hash(
            &self.renew_arkade_script,
        )]
    }

    /// The covenant of the `renew` leaf, whose hash tweaks the operator's key in it.
    pub fn renew_arkade_script(&self) -> &ScriptBuf {
        &self.renew_arkade_script
    }

    /// The template variables registering this contract with an executor, as
    /// [`crate::ExecutorClient::register_delegation`] takes them: integers are minimal script
    /// numbers, the owner a compressed key, both hex.
    pub fn variables(&self) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("owner".to_string(), self.owner.to_string()),
            (
                "exit_delay".to_string(),
                script_num_hex(self.params.exit_delay.to_consensus_u32() as i64),
            ),
            (
                "renewal_window".to_string(),
                script_num_hex(self.params.renewal_window as i64),
            ),
            (
                "max_fee".to_string(),
                script_num_hex(self.params.max_fee.to_sat() as i64),
            ),
        ])
    }

    /// `coin`, one of this contract's coins, ready to renew it without the owner through
    /// [`ark_core::renew::Renewal`].
    pub fn covenant_vtxo(&self, coin: &VirtualTxOutPoint) -> Result<CovenantVtxo, Error> {
        if coin.script != self.script_pubkey() {
            return Err(Error::invalid(format!(
                "{} is not a coin of this DelegatedVtxo",
                coin.outpoint
            )));
        }

        let control_block = self.vtxo.get_spend_info(self.renew_leaf.clone())?;

        Ok(CovenantVtxo {
            outpoint: coin.outpoint,
            amount: coin.amount,
            script_pubkey: coin.script.clone(),
            tapscripts: self.tapscripts(),
            leaf: (self.renew_leaf.clone(), control_block),
            arkade_script: self.renew_arkade_script.clone(),
            arkade_witness: Witness::new(),
            condition_witness: vec![],
            other_arkade_script_hashes: vec![],
            extra_signer_keys: vec![],
            assets: coin.assets.clone(),
            is_swept: coin.is_swept,
            created_at: coin.created_at,
            expires_at: coin.expires_at,
            max_fee: self.params.max_fee,
        })
    }
}

/// The parts of a compiler artifact this crate reads.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Artifact {
    constructor_inputs: Vec<ConstructorInput>,
    functions: Vec<Function>,
}

#[derive(Deserialize)]
struct ConstructorInput {
    name: String,
}

#[derive(Deserialize)]
struct Function {
    name: String,
    #[serde(default)]
    arkade: Option<ArkadeScript>,
    leaves: Vec<Leaf>,
}

#[derive(Deserialize)]
struct ArkadeScript {
    asm: Vec<String>,
}

#[derive(Deserialize)]
struct Leaf {
    asm: Vec<String>,
}

impl Artifact {
    fn function(&self, name: &str) -> Result<&Function, Error> {
        self.functions
            .iter()
            .find(|f| f.name == name)
            .ok_or_else(|| Error::invalid(format!("artifact has no function {name}")))
    }
}

#[derive(Clone, Copy)]
enum Arg {
    Key(XOnlyPublicKey),
    Int(i64),
}

/// Assembles an artifact's asm with the contract's arguments, as ts-sdk's `instantiate` does.
///
/// A token is an opcode (`OP_CHECKSIG`), a number (`1`), hex data (`0x5b5d`), an argument
/// (`<owner>`), the operator key (`<OPERATOR_KEY>`) or the operator key tweaked by a function's
/// Arkade Script (`<OPERATOR_KEY:renew>`).
struct Assembler<'a> {
    artifact: &'a Artifact,
    args: &'a [(&'a str, Arg)],
    operator_pk: XOnlyPublicKey,
}

impl Assembler<'_> {
    fn arkade_script(&self, function: &str) -> Result<ScriptBuf, Error> {
        let arkade = self
            .artifact
            .function(function)?
            .arkade
            .as_ref()
            .ok_or_else(|| Error::invalid(format!("{function} has no Arkade Script")))?;

        self.assemble(&arkade.asm)
    }

    fn assemble(&self, asm: &[String]) -> Result<ScriptBuf, Error> {
        let mut builder = Builder::new();

        for token in asm {
            builder = if let Some(name) = token.strip_prefix('<').and_then(|t| t.strip_suffix('>'))
            {
                match self.resolve(name)? {
                    Arg::Key(key) => builder.push_x_only_key(&key),
                    Arg::Int(n) => builder.push_int(n),
                }
            } else if let Some(hex) = token.strip_prefix("0x") {
                let bytes: Vec<u8> = bitcoin::hex::FromHex::from_hex(hex)
                    .map_err(|_| Error::invalid(format!("invalid hex token {token}")))?;
                let bytes = PushBytesBuf::try_from(bytes)
                    .map_err(|_| Error::invalid(format!("token too long: {token}")))?;
                builder.push_slice(bytes)
            } else if let Ok(n) = token.parse::<i64>() {
                builder.push_int(n)
            } else {
                builder.push_opcode(Opcode::from(opcode(token)?))
            };
        }

        Ok(builder.into_script())
    }

    fn resolve(&self, name: &str) -> Result<Arg, Error> {
        if name == "OPERATOR_KEY" {
            return Ok(Arg::Key(self.operator_pk));
        }

        if let Some(function) = name.strip_prefix("OPERATOR_KEY:") {
            let script = self.arkade_script(function)?;
            let key = compute_arkade_script_public_key(&self.operator_pk, &script)
                .map_err(|e| Error::invalid(format!("failed to tweak the operator key: {e}")))?;
            return Ok(Arg::Key(key));
        }

        self.args
            .iter()
            .find(|(arg, _)| *arg == name)
            .map(|(_, value)| *value)
            .ok_or_else(|| Error::invalid(format!("unknown artifact placeholder <{name}>")))
    }
}

fn opcode(token: &str) -> Result<u8, Error> {
    // The `bitcoin` crate names these two by their short aliases only.
    let token = match token {
        "OP_CHECKSEQUENCEVERIFY" => "OP_CSV",
        "OP_CHECKLOCKTIMEVERIFY" => "OP_CLTV",
        token => token,
    };

    opcode_from_name(token).ok_or_else(|| Error::invalid(format!("unknown opcode {token}")))
}

/// `n` as a minimal script number, hex; zero is empty.
fn script_num_hex(n: i64) -> String {
    let negative = n < 0;
    let mut abs = n.unsigned_abs();
    let mut bytes = Vec::new();
    while abs > 0 {
        bytes.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if let Some(last) = bytes.last_mut() {
        if *last & 0x80 != 0 {
            bytes.push(if negative { 0x80 } else { 0x00 });
        } else if negative {
            *last |= 0x80;
        }
    }

    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_core::renew::Renewal;
    use bitcoin::secp256k1::Keypair;
    use bitcoin::OutPoint;

    fn key(byte: u8) -> Keypair {
        Keypair::from_seckey_slice(&Secp256k1::new(), &[byte; 32]).unwrap()
    }

    fn coin(script: ScriptBuf) -> VirtualTxOutPoint {
        VirtualTxOutPoint {
            outpoint: OutPoint::null(),
            created_at: 0,
            expires_at: 3_600,
            amount: Amount::from_sat(10_000),
            script,
            is_preconfirmed: false,
            is_swept: false,
            is_unrolled: false,
            is_spent: false,
            spent_by: None,
            commitment_txids: vec![],
            settled_by: None,
            ark_txid: None,
            assets: vec![],
            depth: 0,
        }
    }

    #[test]
    fn renews_its_coins_without_the_owner() {
        let operator = key(1).x_only_public_key().0;
        let params = DelegationParams::new(Sequence::from_height(144), Network::Regtest);
        let contract =
            DelegatedVtxo::new(operator, key(2).public_key(), params, Network::Regtest).unwrap();

        let vtxo = contract
            .covenant_vtxo(&coin(contract.script_pubkey()))
            .unwrap();
        let renewal = Renewal::new(&[operator], vec![vtxo], key(3)).unwrap();

        assert_eq!(renewal.max_fee(), DelegationParams::DEFAULT_MAX_FEE);
        assert!(contract.covenant_vtxo(&coin(ScriptBuf::new())).is_err());
    }

    #[test]
    fn script_numbers() {
        for (n, hex) in [
            (0, ""),
            (1, "01"),
            (127, "7f"),
            (128, "8000"),
            (255, "ff00"),
            (1_000, "e803"),
            (1_800, "0807"),
            (-1, "81"),
            (-128, "8080"),
        ] {
            assert_eq!(script_num_hex(n), hex, "{n}");
        }
    }
}
