use super::*;
use crate::introspector::packet::find_packet;
use bitcoin::hashes::Hash;
use bitcoin::key::Secp256k1;
use bitcoin::opcodes::all::OP_CHECKSIG;
use bitcoin::opcodes::all::OP_CHECKSIGVERIFY;
use bitcoin::opcodes::all::OP_DROP;
use bitcoin::opcodes::all::OP_PUSHNUM_1;
use bitcoin::secp256k1::SecretKey;
use bitcoin::taproot::LeafVersion;
use bitcoin::taproot::TaprootBuilder;
use bitcoin::Txid;

fn kp(i: u8) -> Keypair {
    Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[i; 32]).expect("valid key"),
    )
}

fn signer_pk() -> XOnlyPublicKey {
    kp(100).x_only_public_key().0
}

fn arkade_script() -> ScriptBuf {
    ScriptBuf::builder().push_opcode(OP_PUSHNUM_1).into_script()
}

fn checksig(keys: &[XOnlyPublicKey]) -> ScriptBuf {
    let mut builder = ScriptBuf::builder();
    for (i, key) in keys.iter().enumerate() {
        builder = builder
            .push_x_only_key(key)
            .push_opcode(match i + 1 == keys.len() {
                true => OP_CHECKSIG,
                false => OP_CHECKSIGVERIFY,
            });
    }

    builder.into_script()
}

/// A VTXO whose taptree is `leaf` and an owner-only leaf, renewed through `leaf`.
fn vtxo(n: u8, leaf: ScriptBuf) -> CovenantVtxo {
    let secp = Secp256k1::new();
    let owner_leaf = checksig(&[kp(1).x_only_public_key().0]);

    let spend_info = TaprootBuilder::new()
        .add_leaf(1, leaf.clone())
        .unwrap()
        .add_leaf(1, owner_leaf.clone())
        .unwrap()
        .finalize(&secp, kp(50).x_only_public_key().0)
        .unwrap();
    let control_block = spend_info
        .control_block(&(leaf.clone(), LeafVersion::TapScript))
        .unwrap();

    CovenantVtxo {
        outpoint: OutPoint::new(Txid::from_byte_array([n; 32]), 0),
        amount: Amount::from_sat(10_000),
        script_pubkey: ScriptBuf::new_p2tr_tweaked(spend_info.output_key()),
        tapscripts: vec![leaf.clone(), owner_leaf],
        leaf: (leaf, control_block),
        arkade_script: arkade_script(),
        arkade_witness: Witness::new(),
        condition_witness: vec![],
        other_arkade_script_hashes: vec![],
        extra_signer_keys: vec![],
        assets: vec![],
        is_swept: false,
        created_at: 0,
        expires_at: 0,
        max_fee: Amount::ZERO,
    }
}

fn covenant_leaf() -> ScriptBuf {
    operator_covenant_leaf(&signer_pk(), &arkade_script()).unwrap()
}

fn tweaked_key() -> XOnlyPublicKey {
    compute_arkade_script_public_key(&signer_pk(), &arkade_script()).unwrap()
}

fn renewal(vtxos: Vec<CovenantVtxo>) -> Result<Renewal, Error> {
    Renewal::new(&[signer_pk()], vtxos, kp(7))
}

#[allow(clippy::unnecessary_wraps)] // The signer callback's signature.
fn no_signatures(
    _: &mut psbt::Input,
    _: secp256k1::Message,
) -> Result<Vec<(schnorr::Signature, XOnlyPublicKey)>, Error> {
    Ok(vec![])
}

#[test]
fn accepts_an_operator_covenant_leaf() {
    renewal(vec![vtxo(1, covenant_leaf())]).unwrap();
}

#[test]
fn refuses_nothing_to_renew_and_duplicates() {
    assert!(renewal(vec![]).is_err());

    let err = renewal(vec![vtxo(1, covenant_leaf()), vtxo(1, covenant_leaf())]).unwrap_err();
    assert!(err.to_string().contains("listed twice"), "{err}");
}

#[test]
fn refuses_a_leaf_without_the_tweaked_operator_key() {
    // The plain operator key alone: arkd would not run the covenant.
    let err = renewal(vec![vtxo(1, checksig(&[signer_pk()]))]).unwrap_err();
    assert!(
        err.to_string().contains("names no operator key tweaked"),
        "{err:#}"
    );
}

#[test]
fn refuses_a_leaf_that_needs_the_owner_unless_a_signer_covers_it() {
    let owner = kp(1).x_only_public_key().0;
    let leaf = checksig(&[owner, tweaked_key()]);

    let err = renewal(vec![vtxo(1, leaf.clone())]).unwrap_err();
    assert!(err.to_string().contains("needs a signature for"), "{err:#}");

    let mut covered = vtxo(1, leaf);
    covered.extra_signer_keys = vec![owner];
    renewal(vec![covered]).unwrap();
}

#[test]
fn refuses_a_csv_leaf() {
    let leaf = ScriptBuf::builder()
        .push_int(144)
        .push_opcode(OP_CSV)
        .push_opcode(OP_DROP)
        .push_x_only_key(&tweaked_key())
        .push_opcode(OP_CHECKSIG)
        .into_script();

    let err = renewal(vec![vtxo(1, leaf)]).unwrap_err();
    assert!(err.to_string().contains("CSV"), "{err:#}");
}

#[test]
fn refuses_a_leaf_of_another_taptree() {
    let mut other = vtxo(1, covenant_leaf());
    other.script_pubkey = vtxo(2, checksig(&[tweaked_key(), signer_pk()])).script_pubkey;

    let err = renewal(vec![other]).unwrap_err();
    assert!(
        err.to_string().contains("not in the VTXO's taptree"),
        "{err:#}"
    );
}

#[test]
fn takes_the_fee_from_each_vtxo_up_to_its_max_fee() {
    let mut a = vtxo(1, covenant_leaf());
    a.max_fee = Amount::from_sat(30);
    let mut b = vtxo(2, covenant_leaf());
    b.max_fee = Amount::from_sat(100);
    let renewal = renewal(vec![a, b]).unwrap();

    assert_eq!(renewal.max_fee(), Amount::from_sat(130));
    assert_eq!(
        renewal.renewed_amounts(Amount::from_sat(50)).unwrap(),
        vec![Amount::from_sat(9_970), Amount::from_sat(9_980)]
    );

    let err = renewal.renewed_amounts(Amount::from_sat(131)).unwrap_err();
    assert!(
        err.to_string().contains("more than the covenants allow"),
        "{err}"
    );
}

#[test]
fn builds_register_and_delete_proofs() {
    let renewal = renewal(vec![vtxo(1, covenant_leaf()), vtxo(2, covenant_leaf())]).unwrap();
    let intents = renewal.intents(Amount::ZERO, no_signatures).unwrap();

    for intent in [&intents.register, &intents.delete] {
        let tx = &intent.proof.unsigned_tx;

        // The message input, then the VTXOs in order.
        assert_eq!(tx.input.len(), 3);
        assert_eq!(tx.input[1].previous_output, renewal.vtxos()[0].outpoint);
        assert_eq!(tx.input[2].previous_output, renewal.vtxos()[1].outpoint);

        // Output k renews VTXO k, then the extension output.
        assert_eq!(tx.output.len(), 3);
        for (k, vtxo) in renewal.vtxos().iter().enumerate() {
            assert_eq!(tx.output[k].script_pubkey, vtxo.script_pubkey);
            assert_eq!(tx.output[k].value, vtxo.amount);
        }

        let packet = find_packet(tx).unwrap().expect("Arkade Script packet");
        assert_eq!(
            packet.entries.iter().map(|e| e.vin).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert!(packet.entries.iter().all(|e| e.script == arkade_script()));

        // Nothing signed: the operator signs for its key.
        assert!(intent
            .proof
            .inputs
            .iter()
            .all(|i| i.tap_script_sigs.is_empty()));
    }

    match intents.register.message() {
        IntentMessage::Register {
            onchain_output_indexes,
            own_cosigner_pks,
            ..
        } => {
            assert!(onchain_output_indexes.is_empty());
            assert_eq!(own_cosigner_pks, &vec![kp(7).public_key()]);
        }
        other @ (IntentMessage::Delete { .. }
        | IntentMessage::EstimateIntentFee { .. }
        | IntentMessage::GetPendingTx { .. }) => {
            panic!("expected a register message, got {other:?}")
        }
    }
    assert!(matches!(
        intents.delete.message(),
        IntentMessage::Delete { .. }
    ));
}

#[test]
fn reveals_the_other_arkade_scripts() {
    let mut v = vtxo(1, covenant_leaf());
    v.other_arkade_script_hashes = vec![[1; 32], [2; 32]];
    let renewal = renewal(vec![v]).unwrap();

    let intents = renewal.intents(Amount::ZERO, no_signatures).unwrap();
    let field = intents.register.proof.inputs[1]
        .unknown
        .get(&psbt::raw::Key {
            type_value: 222,
            key: ARKADE_TWEAK_KEY.to_vec(),
        })
        .expect("arkadetweak field");

    assert_eq!(field, &[[1; 32], [2; 32]].concat());
}

#[test]
fn needs_a_signature_for_each_extra_key() {
    let owner = kp(1);
    let mut v = vtxo(1, checksig(&[owner.x_only_public_key().0, tweaked_key()]));
    v.extra_signer_keys = vec![owner.x_only_public_key().0];
    let renewal = renewal(vec![v]).unwrap();

    let err = renewal.intents(Amount::ZERO, no_signatures).unwrap_err();
    assert!(err.to_string().contains("no signature for key"), "{err}");

    let intents = renewal
        .intents(Amount::ZERO, |_, msg| {
            let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&msg, &owner);
            Ok(vec![(sig, owner.x_only_public_key().0)])
        })
        .unwrap();
    assert_eq!(intents.register.proof.inputs[1].tap_script_sigs.len(), 1);
}

#[test]
fn moves_each_vtxos_assets_to_its_renewed_output() {
    use crate::asset::packet::Packet;
    use crate::asset::packet::ASSET_PACKET_TYPE;
    use crate::asset::AssetId;
    use crate::extension::find_packet_payload;
    use crate::server::Asset;

    let asset = |id: u8, amount: u64| Asset {
        asset_id: AssetId {
            txid: Txid::from_byte_array([id; 32]),
            group_index: 0,
        },
        amount,
    };

    // VTXO 0 carries asset B, VTXO 1 carries assets A and B, VTXO 2 carries asset A: the groups
    // come out sorted by asset ID, and VTXOs carrying the same asset share its group.
    let mut v0 = vtxo(1, covenant_leaf());
    v0.assets = vec![asset(0xbb, 10)];
    let mut v1 = vtxo(2, covenant_leaf());
    v1.assets = vec![asset(0xaa, 20), asset(0xbb, 30)];
    let mut v2 = vtxo(3, covenant_leaf());
    v2.assets = vec![asset(0xaa, 40)];

    let renewal = renewal(vec![v0, v1, v2]).unwrap();
    let intents = renewal.intents(Amount::ZERO, no_signatures).unwrap();

    for intent in [&intents.register, &intents.delete] {
        let payload = find_packet_payload(&intent.proof.unsigned_tx, ASSET_PACKET_TYPE)
            .unwrap()
            .expect("asset packet");
        let packet = Packet::decode(payload).unwrap();

        // (asset ID byte, [(input index, amount)], [(output index, amount)]): proof input `k + 1`
        // spends VTXO `k`, output `k` renews it.
        let groups = packet
            .groups
            .iter()
            .map(|g| {
                (
                    g.asset_id.expect("existing asset").txid.to_byte_array()[0],
                    g.inputs
                        .iter()
                        .map(|i| (i.intent_txid, i.input_index, i.amount))
                        .collect::<Vec<_>>(),
                    g.outputs
                        .iter()
                        .map(|o| (o.output_index, o.amount))
                        .collect::<Vec<_>>(),
                )
            })
            .collect::<Vec<_>>();

        assert_eq!(
            groups,
            vec![
                (
                    0xaa,
                    vec![(None, 2, 20), (None, 3, 40)],
                    vec![(1, 20), (2, 40)]
                ),
                (
                    0xbb,
                    vec![(None, 1, 10), (None, 2, 30)],
                    vec![(0, 10), (1, 30)]
                ),
            ]
        );
        assert!(packet.groups.iter().all(|g| g.control_asset.is_none()));
    }
}

#[test]
fn a_condition_hash_is_not_a_signer_key() {
    use bitcoin::opcodes::all::OP_EQUAL;
    use bitcoin::opcodes::all::OP_SHA256;
    use bitcoin::opcodes::all::OP_VERIFY;

    // SHA256(00000001), which happens to be a valid x-coordinate.
    let hash = bitcoin::hashes::sha256::Hash::hash(&[0, 0, 0, 1]);
    assert!(XOnlyPublicKey::from_slice(hash.as_byte_array()).is_ok());

    let leaf = ScriptBuf::builder()
        .push_opcode(OP_SHA256)
        .push_slice(hash.as_byte_array())
        .push_opcode(OP_EQUAL)
        .push_opcode(OP_VERIFY)
        .push_x_only_key(&tweaked_key())
        .push_opcode(OP_CHECKSIG)
        .into_script();

    let mut v = vtxo(1, leaf);
    v.condition_witness = vec![vec![0, 0, 0, 1]];

    renewal(vec![v]).unwrap();
}
