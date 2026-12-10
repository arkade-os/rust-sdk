//! Read and set the regtest arkd's intent fee programs through its admin API.

#![allow(clippy::unwrap_used, dead_code)]

use serde::Deserialize;
use serde::Serialize;

/// The admin API of the regtest arkd.
const ARKD_ADMIN_URL: &str = "http://localhost:7071";

/// Fee programs, as CEL expressions evaluated by arkd and by the client.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntentFees {
    pub offchain_input_fee: String,
    pub onchain_input_fee: String,
    pub offchain_output_fee: String,
    pub onchain_output_fee: String,
}

#[derive(Deserialize)]
struct GetIntentFeesResponse {
    fees: IntentFees,
}

#[derive(Serialize)]
struct UpdateIntentFeesRequest<'a> {
    fees: &'a IntentFees,
}

pub fn get_intent_fees() -> IntentFees {
    let response = minreq::get(format!("{ARKD_ADMIN_URL}/v1/admin/intentFees"))
        .send()
        .unwrap();
    assert_eq!(response.status_code, 200, "{}", response.as_str().unwrap());
    response.json::<GetIntentFeesResponse>().unwrap().fees
}

pub fn set_intent_fees(fees: &IntentFees) {
    try_set_intent_fees(fees).unwrap();
}

pub fn try_set_intent_fees(fees: &IntentFees) -> Result<(), String> {
    let response = minreq::post(format!("{ARKD_ADMIN_URL}/v1/admin/intentFees"))
        .with_json(&UpdateIntentFeesRequest { fees })
        .map_err(|e| e.to_string())?
        .send()
        .map_err(|e| e.to_string())?;
    if response.status_code != 200 {
        return Err(format!(
            "status {}: {}",
            response.status_code,
            response.as_str().unwrap_or_default()
        ));
    }

    let response = minreq::get(format!("{ARKD_ADMIN_URL}/v1/admin/intentFees"))
        .send()
        .map_err(|e| e.to_string())?;
    let applied = response
        .json::<GetIntentFeesResponse>()
        .map_err(|e| e.to_string())?
        .fees;
    if applied.offchain_input_fee != fees.offchain_input_fee
        || applied.onchain_input_fee != fees.onchain_input_fee
        || applied.offchain_output_fee != fees.offchain_output_fee
        || applied.onchain_output_fee != fees.onchain_output_fee
    {
        return Err("the operator did not apply the fee programs".to_string());
    }

    Ok(())
}

/// Restores the operator's fees when dropped, even if the test panics.
pub struct RestoreFees(pub IntentFees);

impl Drop for RestoreFees {
    #[allow(clippy::print_stderr)]
    fn drop(&mut self) {
        if let Err(e) = try_set_intent_fees(&self.0) {
            // `eprintln!`: tracing may already be torn down. A failed restore leaves the operator
            // charging the test's fees, which breaks every test that runs after this one.
            eprintln!("FAILED TO RESTORE THE OPERATOR'S INTENT FEES: {e}");
            if !std::thread::panicking() {
                panic!("failed to restore the operator's intent fees: {e}");
            }
        }
    }
}

/// Fee programs, in this order.
pub fn fees(
    offchain_input: &str,
    onchain_input: &str,
    offchain_output: &str,
    onchain_output: &str,
) -> IntentFees {
    IntentFees {
        offchain_input_fee: offchain_input.to_string(),
        onchain_input_fee: onchain_input.to_string(),
        offchain_output_fee: offchain_output.to_string(),
        onchain_output_fee: onchain_output.to_string(),
    }
}
