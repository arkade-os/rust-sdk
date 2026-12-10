//! `DelegatedVtxo` against vectors from ts-sdk's `instantiate` of the same artifact.

use ark_executor::DelegatedVtxo;
use ark_executor::DelegationParams;
use ark_executor::DEFAULT_RENEWAL_TEMPLATE_ID;
use bitcoin::hex::DisplayHex;
use bitcoin::Amount;
use bitcoin::Network;
use bitcoin::Sequence;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Vectors {
    renewal_template_id: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    owner: String,
    operator: String,
    exit_delay: u32,
    renewal_window: u32,
    max_fee: u64,
    encoded_variables: BTreeMap<String, String>,
    tapscripts: Vec<String>,
    renew_arkade_script: String,
    renew_leaf: String,
    pk_script: String,
}

#[test]
fn delegated_vtxo_matches_ts_sdk() {
    let vectors: Vectors =
        serde_json::from_str(include_str!("golden/delegated_vtxo.json")).unwrap();

    assert_eq!(vectors.renewal_template_id, DEFAULT_RENEWAL_TEMPLATE_ID);

    for case in vectors.cases {
        let operator: bitcoin::secp256k1::PublicKey = case.operator.parse().unwrap();
        let params = DelegationParams {
            exit_delay: Sequence::from_consensus(case.exit_delay),
            renewal_window: case.renewal_window,
            max_fee: Amount::from_sat(case.max_fee),
        };

        let contract = DelegatedVtxo::new(
            operator.x_only_public_key().0,
            case.owner.parse().unwrap(),
            params,
            Network::Regtest,
        )
        .unwrap();

        let tapscripts: Vec<String> = contract
            .tapscripts()
            .iter()
            .map(|s| s.as_bytes().to_lower_hex_string())
            .collect();

        assert_eq!(
            contract.variables(),
            case.encoded_variables,
            "{}",
            case.owner
        );
        assert_eq!(tapscripts, case.tapscripts, "{}", case.owner);
        assert_eq!(
            contract
                .renew_arkade_script()
                .as_bytes()
                .to_lower_hex_string(),
            case.renew_arkade_script,
            "{}",
            case.owner
        );
        assert_eq!(
            contract.renew_leaf().as_bytes().to_lower_hex_string(),
            case.renew_leaf,
            "{}",
            case.owner
        );
        assert_eq!(
            contract.script_pubkey().as_bytes().to_lower_hex_string(),
            case.pk_script,
            "{}",
            case.owner
        );
    }
}
