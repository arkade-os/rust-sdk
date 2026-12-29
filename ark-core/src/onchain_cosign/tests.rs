use super::*;
use crate::contract::ContractContext;
use crate::contract::ContractSpec;
use crate::contract::PathContext;
use crate::contract::SpendPathKind;
use crate::contract::UnifiedHtlcContract;
use crate::introspector::packet::find_packet;
use crate::renew::ARKADE_TWEAK_KEY;
use crate::unified_htlc::Rail;
use crate::unified_htlc::UnifiedHtlcOptions;
use crate::unified_htlc::UnifiedHtlcPath;
use ark_script::arkade_script_hash;
use bitcoin::hashes::hash160;
use bitcoin::hashes::ripemd160;
use bitcoin::key::Keypair;
use bitcoin::key::Secp256k1;
use bitcoin::key::TapTweak;
use bitcoin::sighash::EcdsaSighashType;
use bitcoin::Network;
use bitcoin::WPubkeyHash;

const PREIMAGE: [u8; 32] = [7; 32];
const REFUND_LOCKTIME: u32 = 1_700_000_000;
const VALUE: Amount = Amount::from_sat(100_000);
const FEE: Amount = Amount::from_sat(1_000);

fn keypair(byte: u8) -> Keypair {
    Keypair::from_seckey_slice(&Secp256k1::new(), &[byte; 32]).unwrap()
}

fn key(byte: u8) -> XOnlyPublicKey {
    keypair(byte).x_only_public_key().0
}

fn p2tr(byte: u8) -> ScriptBuf {
    ScriptBuf::new_p2tr(&Secp256k1::new(), key(byte), None)
}

/// Sender 1, receiver 2, operator 3; pays the receiver at `p2tr(4)` and the sender at `p2tr(5)`.
fn contract() -> UnifiedHtlcContract {
    let units = Sequence::from_512_second_intervals;
    UnifiedHtlcContract {
        options: UnifiedHtlcOptions {
            rail: Rail::Bitcoin {
                min_exit_delay: units(2),
            },
            sender: key(1),
            receiver: key(2),
            operator: key(3),
            preimage_hash: ripemd160::Hash::from_byte_array(
                hash160::Hash::hash(&PREIMAGE).to_byte_array(),
            ),
            refund_locktime: REFUND_LOCKTIME,
            claim_delay: units(3),
            joint_refund_delay: units(2),
            solo_refund_delay: units(2),
            receiver_pk_script: p2tr(4),
            sender_pk_script: p2tr(5),
            min_claim: VALUE - FEE,
            claim_fee_cap: FEE,
        },
    }
}

fn input(vout: u32, path: SpendPathKind) -> CosignInput {
    let contract = contract();
    let ctx = ContractContext::new(Network::Regtest);
    let path_ctx = PathContext::collaborative(u64::from(REFUND_LOCKTIME))
        .with_signers(contract.participant_keys())
        .with_preimage(PREIMAGE)
        .with_path(path);
    CosignInput {
        outpoint: OutPoint {
            vout,
            ..OutPoint::null()
        },
        witness_utxo: TxOut {
            value: VALUE,
            script_pubkey: contract.script_pubkey(&ctx).unwrap(),
        },
        selection: contract.select_path(&ctx, &path_ctx).unwrap(),
        tapscripts: contract.tapscripts(&ctx).unwrap(),
    }
}

fn payout(value: Amount) -> TxOut {
    TxOut {
        value,
        script_pubkey: p2tr(5),
    }
}

fn funding() -> FeeFunding {
    FeeFunding {
        inputs: vec![(
            OutPoint {
                vout: 9,
                ..OutPoint::null()
            },
            TxOut {
                value: Amount::from_sat(5_000),
                script_pubkey: p2tr(6),
            },
        )],
        change: TxOut {
            value: Amount::from_sat(4_000),
            script_pubkey: p2tr(6),
        },
    }
}

#[test]
fn wallet_pays_the_fee_of_a_covenant_refund() {
    let input = input(0, SpendPathKind::VhtlcNonInteractiveRefundWithoutReceiver);
    let psbt = build_cosign_psbt(
        std::slice::from_ref(&input),
        payout(VALUE),
        Some(&funding()),
    )
    .unwrap();
    let tx = &psbt.unsigned_tx;

    assert_eq!(tx.lock_time, LockTime::from_consensus(REFUND_LOCKTIME));
    assert!(tx.input.iter().all(|input| !input.sequence.is_final()));
    assert_eq!(tx.input.len(), 2);

    // The covenant looks for its payout at its own index. The packet names the covenant input.
    assert_eq!(tx.output.len(), 3);
    assert_eq!(tx.output[0], payout(VALUE));
    assert_eq!(tx.output[2], funding().change);
    let packet = find_packet(tx).unwrap().unwrap();
    assert_eq!(packet.entries.len(), 1);
    assert_eq!(packet.entries[0].vin, 0);
    assert_eq!(
        Some(&packet.entries[0].script),
        input.selection.arkade_script.as_ref()
    );

    assert_eq!(psbt.fee().unwrap(), FEE);
}

#[test]
fn covenant_claim_carries_what_the_operator_checks() {
    let input = input(0, SpendPathKind::VhtlcNonInteractiveClaim);
    let psbt = build_cosign_psbt(std::slice::from_ref(&input), payout(VALUE - FEE), None).unwrap();

    let fields = &psbt.inputs[0];
    assert_eq!(
        fields.sighash_type,
        Some(TapSighashType::Default.into()),
        "the operator compares it with the signatures'"
    );
    assert_eq!(fields.tap_scripts.len(), 1);
    assert_eq!(
        fields.unknown[&ark_field(&VTXO_TAPROOT_KEY)],
        TapTree(input.tapscripts).encode().unwrap()
    );
    assert_eq!(
        fields.unknown[&ark_field(&VTXO_CONDITION_KEY)],
        encode_witness(&[PREIMAGE.to_vec()])
    );

    let script = contract().script().unwrap();
    let refund = script
        .arkade_script(UnifiedHtlcPath::NonInteractiveRefund)
        .unwrap();
    assert_eq!(
        fields.unknown[&ark_field(ARKADE_TWEAK_KEY)],
        arkade_script_hash(refund)
    );
}

#[test]
fn signs_the_contract_inputs_only() {
    let inputs = [
        input(0, SpendPathKind::VhtlcRefund),
        input(1, SpendPathKind::VhtlcRefund),
    ];
    let mut psbt = build_cosign_psbt(&inputs, payout(VALUE), Some(&funding())).unwrap();
    assert!(find_packet(&psbt.unsigned_tx).unwrap().is_none());

    let secp = Secp256k1::new();
    sign_cosign_psbt(&mut psbt, inputs.len(), |_, msg| {
        Ok([1, 2]
            .map(|i| (secp.sign_schnorr_no_aux_rand(&msg, &keypair(i)), key(i)))
            .to_vec())
    })
    .unwrap();

    let prevouts = psbt
        .inputs
        .iter()
        .map(|input| input.witness_utxo.clone().unwrap())
        .collect::<Vec<_>>();
    for (i, input) in psbt.inputs[..2].iter().enumerate() {
        assert_eq!(input.tap_script_sigs.len(), 2);
        for ((pk, leaf_hash), sig) in &input.tap_script_sigs {
            let sighash = SighashCache::new(&psbt.unsigned_tx)
                .taproot_script_spend_signature_hash(
                    i,
                    &Prevouts::All(&prevouts),
                    *leaf_hash,
                    TapSighashType::Default,
                )
                .unwrap();
            let msg = secp256k1::Message::from_digest(sighash.to_byte_array());
            secp.verify_schnorr(&sig.signature, &msg, pk).unwrap();
        }
    }
    assert!(psbt.inputs[2].tap_script_sigs.is_empty());
}

#[test]
fn refuses_transactions_the_operator_would_refuse() {
    let refund = || input(0, SpendPathKind::VhtlcNonInteractiveRefund);
    let refusal = |inputs: &[CosignInput], value: Amount| {
        build_cosign_psbt(inputs, payout(value), None)
            .unwrap_err()
            .to_string()
    };

    let err = refusal(&[], VALUE);
    assert!(err.contains("without inputs"), "{err}");

    let err = refusal(&[refund(), input(1, SpendPathKind::VhtlcRefund)], VALUE);
    assert!(err.contains("on its own"), "{err}");

    let err = refusal(&[refund()], VALUE + Amount::ONE_SAT);
    assert!(err.contains("exceed the inputs"), "{err}");

    let err = refusal(&[refund()], Amount::from_sat(100));
    assert!(err.contains("below dust"), "{err}");

    let mut dust_change = funding();
    dust_change.change.value = Amount::from_sat(329);
    let err = build_cosign_psbt(&[refund()], payout(VALUE), Some(&dust_change))
        .unwrap_err()
        .to_string();
    assert!(err.contains("below dust"), "{err}");

    let mut emulated = refund();
    emulated.selection.covenant_signer = CovenantSigner::Emulator;
    let err = refusal(&[emulated], VALUE);
    assert!(err.contains("doesn't sign this covenant"), "{err}");
}

#[test]
fn recovers_signatures_from_finalized_wallet_inputs() {
    let secp = Secp256k1::new();
    let msg = secp256k1::Message::from_digest([1; 32]);
    let finalized = |script_pubkey: ScriptBuf, witness: Vec<Vec<u8>>| psbt::Input {
        witness_utxo: Some(TxOut {
            value: VALUE,
            script_pubkey,
        }),
        final_script_witness: Some(Witness::from_slice(&witness)),
        ..Default::default()
    };

    let taproot_sig = taproot::Signature {
        signature: secp
            .sign_schnorr_no_aux_rand(&msg, &keypair(6).tap_tweak(&secp, None).to_keypair()),
        sighash_type: TapSighashType::Default,
    };
    let mut input = finalized(p2tr(6), vec![taproot_sig.to_vec()]);
    unfinalize_wallet_input(&mut input).unwrap();
    assert_eq!(input.tap_key_sig, Some(taproot_sig));
    assert_eq!(input.final_script_witness, None);
    // Signed but not finalized is what we want already.
    unfinalize_wallet_input(&mut input).unwrap();

    let pk = PublicKey::new(keypair(6).public_key());
    let ecdsa_sig = ecdsa::Signature {
        signature: secp.sign_ecdsa(&msg, &keypair(6).secret_key()),
        sighash_type: EcdsaSighashType::All,
    };
    let p2wpkh = ScriptBuf::new_p2wpkh(&WPubkeyHash::hash(&pk.to_bytes()));
    let mut input = finalized(p2wpkh, vec![ecdsa_sig.to_vec(), pk.to_bytes()]);
    unfinalize_wallet_input(&mut input).unwrap();
    assert_eq!(input.partial_sigs.get(&pk), Some(&ecdsa_sig));

    // A Taproot script path has no place in the key-path signature field.
    let mut input = finalized(p2tr(6), vec![vec![0; 64], vec![0x51], vec![0xc0; 33]]);
    assert!(unfinalize_wallet_input(&mut input).is_err());

    assert!(unfinalize_wallet_input(&mut psbt::Input::default()).is_err());
}

#[test]
fn refuses_a_signature_that_does_not_verify() {
    let input = input(0, SpendPathKind::VhtlcRefund);
    let mut psbt = build_cosign_psbt(&[input], payout(VALUE - FEE), None).unwrap();

    let secp = Secp256k1::new();
    let err = sign_cosign_psbt(&mut psbt, 1, |_, msg| {
        Ok(vec![(
            secp.sign_schnorr_no_aux_rand(&msg, &keypair(1)),
            key(2),
        )])
    })
    .unwrap_err()
    .to_string();
    assert!(err.contains("invalid signature by"), "{err}");
    assert!(psbt.inputs[0].tap_script_sigs.is_empty());
}

#[test]
fn refuses_to_sign_an_ambiguous_spend_leaf() {
    let input = input(0, SpendPathKind::VhtlcRefund);
    let mut psbt = build_cosign_psbt(&[input], payout(VALUE - FEE), None).unwrap();

    let (control_block, leaf) = psbt.inputs[0].tap_scripts.pop_first().unwrap();
    let err = sign_cosign_psbt(&mut psbt, 1, |_, _| Ok(vec![])).unwrap_err();
    assert!(err.to_string().contains("exactly one spend leaf"), "{err}");

    let mut other = control_block.clone();
    other.output_key_parity = match control_block.output_key_parity {
        secp256k1::Parity::Even => secp256k1::Parity::Odd,
        secp256k1::Parity::Odd => secp256k1::Parity::Even,
    };
    psbt.inputs[0]
        .tap_scripts
        .insert(control_block, leaf.clone());
    psbt.inputs[0].tap_scripts.insert(other, leaf);
    let err = sign_cosign_psbt(&mut psbt, 1, |_, _| Ok(vec![])).unwrap_err();
    assert!(err.to_string().contains("exactly one spend leaf"), "{err}");
}
