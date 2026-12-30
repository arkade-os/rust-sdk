use super::*;
use crate::intent::taptree::TapTree;
use hex::FromHex;

/// Generated with the TS SDK's `UnifiedHTLC.script`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Fixtures {
    code_hash: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vector {
    name: String,
    rail: String,
    sender: XOnlyPublicKey,
    receiver: XOnlyPublicKey,
    operator: XOnlyPublicKey,
    preimage_hash: ripemd160::Hash,
    refund_locktime: u32,
    claim_delay: Delay,
    joint_refund_delay: Delay,
    solo_refund_delay: Delay,
    min_exit_delay: Option<Delay>,
    sender_pk_script: ScriptBuf,
    receiver_pk_script: ScriptBuf,
    min_claim_sat: u64,
    claim_fee_cap_sat: u64,
    pk_script: ScriptBuf,
    tap_tree: String,
    leaves: Vec<Leaf>,
}

#[derive(Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
enum Delay {
    Blocks(u16),
    Seconds(u32),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Leaf {
    name: String,
    script: ScriptBuf,
    arkade_script: Option<ScriptBuf>,
    operator_key_tweaks: Vec<String>,
}

impl Delay {
    fn sequence(&self) -> Sequence {
        match self {
            Delay::Blocks(blocks) => Sequence::from_height(*blocks),
            Delay::Seconds(seconds) => seconds_delay(*seconds),
        }
    }
}

impl Vector {
    fn options(&self) -> UnifiedHtlcOptions {
        let rail = match (self.rail.as_str(), &self.min_exit_delay) {
            ("arkade", None) => Rail::Arkade,
            ("bitcoin", Some(delay)) => Rail::Bitcoin {
                min_exit_delay: delay.sequence(),
            },
            (rail, _) => panic!("unexpected rail {rail}"),
        };
        UnifiedHtlcOptions {
            rail,
            sender: self.sender,
            receiver: self.receiver,
            operator: self.operator,
            preimage_hash: self.preimage_hash,
            refund_locktime: self.refund_locktime,
            claim_delay: self.claim_delay.sequence(),
            joint_refund_delay: self.joint_refund_delay.sequence(),
            solo_refund_delay: self.solo_refund_delay.sequence(),
            receiver_pk_script: self.receiver_pk_script.clone(),
            sender_pk_script: self.sender_pk_script.clone(),
            min_claim: Amount::from_sat(self.min_claim_sat),
            claim_fee_cap: Amount::from_sat(self.claim_fee_cap_sat),
        }
    }
}

fn fixtures() -> Fixtures {
    serde_json::from_str(include_str!("fixtures.json")).unwrap()
}

fn seconds_delay(seconds: u32) -> Sequence {
    Sequence::from_seconds_ceil(seconds).unwrap()
}

fn arkade() -> UnifiedHtlcOptions {
    fixtures().vectors[0].options()
}

fn bitcoin() -> UnifiedHtlcOptions {
    fixtures().vectors[2].options()
}

fn refusal(options: UnifiedHtlcOptions) -> String {
    UnifiedHtlcScript::new(options).unwrap_err().to_string()
}

#[test]
fn matches_the_ts_sdk() {
    let names = [
        "nonInteractiveClaim",
        "nonInteractiveRefund",
        "nonInteractiveRefundWithoutReceiver",
        "claim",
        "refund",
        "refundWithoutReceiver",
        "unilateralClaim",
        "unilateralRefund",
        "unilateralRefundWithoutReceiver",
    ];

    let fixtures = fixtures();
    assert_eq!(fixtures.code_hash, UNIFIED_HTLC_V1_CODE_HASH);
    assert_eq!(fixtures.vectors.len(), 4);

    for vector in &fixtures.vectors {
        let name = &vector.name;
        let script = UnifiedHtlcScript::new(vector.options()).unwrap();

        assert_eq!(vector.leaves.len(), 9, "{name}");
        for ((leaf, leaf_name), path) in vector.leaves.iter().zip(names).zip(UnifiedHtlcPath::ALL) {
            assert_eq!(leaf.name, leaf_name, "{name}");
            assert_eq!(script.tapscript(path), &leaf.script, "{name}: {path:?}");
            assert_eq!(
                script.arkade_script(path),
                leaf.arkade_script.as_ref(),
                "{name}: {path:?}"
            );
            assert_eq!(
                script.arkade_tweaks(path),
                leaf.operator_key_tweaks
                    .iter()
                    .map(|hash| <[u8; 32]>::from_hex(hash).unwrap())
                    .collect::<Vec<_>>(),
                "{name}: {path:?}"
            );
        }

        assert_eq!(script.script_pubkey(), vector.pk_script, "{name}");
        assert_eq!(
            hex::encode(TapTree(script.tapscripts().to_vec()).encode().unwrap()),
            vector.tap_tree,
            "{name}"
        );
    }
}

#[test]
fn every_path_is_committed_to_and_both_addresses_pay_the_script() {
    let secp = Secp256k1::new();
    let script = UnifiedHtlcScript::new(arkade()).unwrap();
    let output_key = script
        .taproot_spend_info()
        .output_key()
        .to_x_only_public_key();

    for path in UnifiedHtlcPath::ALL {
        let (leaf, control_block) = script.spend_info(path).unwrap();
        assert_eq!(&leaf, script.tapscript(path));
        assert!(control_block.verify_taproot_commitment(&secp, output_key, &leaf));
    }

    let network = Network::Regtest;
    assert_eq!(
        script.ark_address(network).to_p2tr_script_pubkey(),
        script.script_pubkey()
    );
    assert_eq!(
        script.onchain_address(network).script_pubkey(),
        script.script_pubkey()
    );
}

#[test]
fn refuses_delays_that_open_in_the_wrong_order() {
    for options in [
        UnifiedHtlcOptions {
            solo_refund_delay: seconds_delay(1024),
            ..arkade()
        },
        UnifiedHtlcOptions {
            joint_refund_delay: seconds_delay(512),
            ..arkade()
        },
    ] {
        let err = refusal(options);
        assert!(err.contains("claim_delay must open first"), "{err}");
    }

    for options in [
        UnifiedHtlcOptions {
            claim_delay: seconds_delay(1024),
            ..bitcoin()
        },
        UnifiedHtlcOptions {
            joint_refund_delay: seconds_delay(512),
            ..bitcoin()
        },
    ] {
        let err = refusal(options);
        assert!(err.contains("solo_refund_delay must open first"), "{err}");
    }

    // Each rail's terms are unsafe on the other.
    refusal(UnifiedHtlcOptions {
        rail: Rail::Arkade,
        claim_fee_cap: Amount::ZERO,
        ..bitcoin()
    });
    refusal(UnifiedHtlcOptions {
        rail: bitcoin().rail,
        ..arkade()
    });
}

#[test]
fn refuses_unusable_delays() {
    let err = refusal(UnifiedHtlcOptions {
        rail: Rail::Bitcoin {
            min_exit_delay: seconds_delay(1536),
        },
        ..bitcoin()
    });
    assert!(err.contains("must reach min_exit_delay"), "{err}");

    let err = refusal(UnifiedHtlcOptions {
        joint_refund_delay: Sequence::from_height(144),
        ..bitcoin()
    });
    assert!(err.contains("same unit"), "{err}");

    // Zero, no relative locktime at all, and one with bits that BIP68 ignores.
    for claim_delay in [
        Sequence::ZERO,
        Sequence::MAX,
        Sequence::from_consensus(seconds_delay(1024).to_consensus_u32() | 1 << 16),
    ] {
        let err = refusal(UnifiedHtlcOptions {
            claim_delay,
            ..arkade()
        });
        assert!(err.contains("claim_delay must be a non-zero CSV"), "{err}");
    }
}

#[test]
fn refuses_unusable_locktimes_amounts_and_scripts() {
    let err = refusal(UnifiedHtlcOptions {
        refund_locktime: 0,
        ..arkade()
    });
    assert!(err.contains("refund_locktime must be positive"), "{err}");

    let err = refusal(UnifiedHtlcOptions {
        refund_locktime: 500,
        ..bitcoin()
    });
    assert!(err.contains("must be a timestamp"), "{err}");

    let err = refusal(UnifiedHtlcOptions {
        min_claim: Amount::ZERO,
        ..arkade()
    });
    assert!(err.contains("min_claim"), "{err}");

    let err = refusal(UnifiedHtlcOptions {
        claim_fee_cap: Amount::ONE_SAT,
        ..arkade()
    });
    assert!(err.contains("must be zero on Arkade"), "{err}");

    let err = refusal(UnifiedHtlcOptions {
        claim_fee_cap: Amount::MAX_MONEY + Amount::ONE_SAT,
        ..bitcoin()
    });
    assert!(err.contains("claim_fee_cap"), "{err}");

    let err = refusal(UnifiedHtlcOptions {
        sender_pk_script: ScriptBuf::new_op_return([]),
        ..arkade()
    });
    assert!(err.contains("sender_pk_script must be a P2TR"), "{err}");

    let err = refusal(UnifiedHtlcOptions {
        receiver_pk_script: ScriptBuf::new_op_return([]),
        ..arkade()
    });
    assert!(err.contains("receiver_pk_script must be a P2TR"), "{err}");
}

#[test]
fn options_survive_a_serde_round_trip() {
    for options in [arkade(), bitcoin()] {
        let json = serde_json::to_value(&options).unwrap();
        assert_eq!(
            serde_json::from_value::<UnifiedHtlcOptions>(json).unwrap(),
            options
        );
    }
}
