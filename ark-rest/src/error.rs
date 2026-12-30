use crate::conversions::ConversionError;
use ark_core::server::error_name;
use std::error::Error as StdError;
use std::fmt;

type Source = Box<dyn StdError + Send + Sync + 'static>;

pub struct Error {
    inner: ErrorImpl,
}

struct ErrorImpl {
    kind: Kind,
    source: Option<Source>,
}

#[derive(Debug)]
enum Kind {
    Request,
    Conversion,
    ServerInfoChanged,
}

impl Error {
    fn new(kind: Kind) -> Self {
        Self {
            inner: ErrorImpl { kind, source: None },
        }
    }

    pub(crate) fn with(mut self, source: impl Into<Source>) -> Self {
        self.inner.source = Some(source.into());
        self
    }

    pub(crate) fn request(source: impl Into<Source>) -> Self {
        Error::new(Kind::Request).with(source)
    }

    pub(crate) fn conversion(source: impl Into<Source>) -> Self {
        Error::new(Kind::Conversion).with(source)
    }

    pub(crate) fn server_info_changed(source: impl Into<Source>) -> Self {
        Error::new(Kind::ServerInfoChanged).with(source)
    }

    /// Returns `true` if the failed operation triggered a digest-mismatch refresh of the
    /// cached `/info`. The original request was not retried.
    pub fn is_server_info_changed(&self) -> bool {
        matches!(self.inner.kind, Kind::ServerInfoChanged)
    }

    /// Returns `true` if the server rejected the request because the SDK
    /// version is too old.
    pub fn is_version_mismatch(&self) -> bool {
        self.source_contains_any(&["BUILD_VERSION_TOO_OLD"])
    }

    /// Returns `true` if the server rejected the request because the cached
    /// `/info` digest is stale.
    pub(crate) fn is_digest_mismatch(&self) -> bool {
        matches!(self.inner.kind, Kind::Request)
            && self.source_contains_any(&["DIGEST_MISMATCH", "invalid digest header"])
    }

    /// Returns `true` if arkd definitely rejected a `submit_onchain_tx` request before signing or
    /// broadcasting (`INVALID_ARK_PSBT`, `TX_NOT_FOUND`, or `TX_TOO_LARGE`).
    ///
    /// Conservative by design: returns `false` for `INTERNAL_ERROR`, transport or timeout errors,
    /// response-parsing failures, and any unknown error. When this returns `false`, the
    /// transaction may already have been broadcast and the caller should check the chain.
    pub fn is_cosign_rejected(&self) -> bool {
        if !matches!(self.inner.kind, Kind::Request) {
            return false;
        }
        let Some(source) = &self.inner.source else {
            return false;
        };
        let Some(crate::apis::Error::ResponseError(response)) = source.downcast_ref::<
            crate::apis::Error<crate::apis::ark_service_api::ArkServiceSubmitOnchainTxError>,
        >() else {
            return false;
        };

        is_cosign_rejected_response(response.status, &response.content)
    }

    fn source_contains_any(&self, markers: &[&str]) -> bool {
        if let Some(source) = &self.inner.source {
            let display = source.to_string();
            let debug = format!("{source:?}");
            return markers
                .iter()
                .any(|marker| display.contains(marker) || debug.contains(marker));
        }
        false
    }

    fn description(&self) -> &str {
        match &self.inner.kind {
            Kind::Request => "request failed",
            Kind::Conversion => "failed to convert between types",
            Kind::ServerInfoChanged => "Ark server info changed while processing the request. Server info was refreshed, but the failed operation was not retried. Rebuild the request and retry if safe",
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut f = f.debug_tuple("ark_rest::Error");

        f.field(&self.inner.kind);

        if let Some(source) = &self.inner.source {
            f.field(source);
        }

        f.finish()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.description())
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.inner
            .source
            .as_ref()
            .map(|source| &**source as &(dyn StdError + 'static))
    }
}

impl From<ConversionError> for Error {
    fn from(value: ConversionError) -> Self {
        Error::conversion(value)
    }
}

#[derive(serde::Deserialize)]
struct GatewayStatus {
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    details: Option<Vec<GatewayErrorDetail>>,
}

#[derive(serde::Deserialize)]
struct GatewayErrorDetail {
    #[serde(rename = "@type", default)]
    at_type: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

fn is_cosign_rejected_response(status: reqwest::StatusCode, content: &str) -> bool {
    let Ok(parsed) = serde_json::from_str::<GatewayStatus>(content) else {
        return false;
    };

    // Structured `ark.v1.ErrorDetails` is authoritative when present.
    if let Some(name) = parsed
        .details
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find_map(|detail| {
            let is_error_details = detail.at_type.as_deref().is_some_and(|t| {
                t == "type.googleapis.com/ark.v1.ErrorDetails"
                    || t.ends_with("/ark.v1.ErrorDetails")
            });
            is_error_details
                .then_some(detail.name.as_deref())
                .flatten()
                .filter(|name| !name.is_empty())
        })
    {
        return is_cosign_rejected_error(status, name);
    }

    parsed
        .message
        .as_deref()
        .and_then(error_name)
        .is_some_and(|name| is_cosign_rejected_error(status, name))
}

fn is_cosign_rejected_error(status: reqwest::StatusCode, name: &str) -> bool {
    match name {
        "INVALID_ARK_PSBT" | "TX_TOO_LARGE" => status == reqwest::StatusCode::BAD_REQUEST,
        "TX_NOT_FOUND" => status == reqwest::StatusCode::NOT_FOUND,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_version_mismatch_true_when_source_contains_marker() {
        let err = Error::request("BUILD_VERSION_TOO_OLD: upgrade your client");
        assert!(err.is_version_mismatch());
    }

    #[test]
    fn is_version_mismatch_false_for_other_errors() {
        let err = Error::request("connection refused");
        assert!(!err.is_version_mismatch());
    }

    #[test]
    fn is_version_mismatch_false_when_no_source() {
        let err = Error::new(Kind::Request);
        assert!(!err.is_version_mismatch());
    }

    #[test]
    fn is_digest_mismatch_true_when_source_contains_marker() {
        let err = Error::request("DIGEST_MISMATCH: invalid digest header");
        assert!(err.is_digest_mismatch());
    }

    #[test]
    fn is_digest_mismatch_true_when_generated_error_content_contains_marker() {
        let source = crate::apis::Error::<()>::ResponseError(crate::apis::ResponseContent {
            status: reqwest::StatusCode::PRECONDITION_FAILED,
            content: "DIGEST_MISMATCH: invalid digest header".to_string(),
            entity: None,
        });
        let err = Error::request(source);
        assert!(err.is_digest_mismatch());
    }

    #[test]
    fn is_digest_mismatch_false_for_other_errors() {
        let err = Error::request("connection refused");
        assert!(!err.is_digest_mismatch());
    }

    #[test]
    fn is_server_info_changed_true_for_server_info_changed_kind() {
        let err = Error::server_info_changed("DIGEST_MISMATCH");
        assert!(err.is_server_info_changed());
    }

    #[test]
    fn server_info_changed_is_not_classified_as_digest_mismatch() {
        let err = Error::server_info_changed(Error::request("DIGEST_MISMATCH"));
        assert!(err.is_server_info_changed());
        assert!(!err.is_digest_mismatch());
    }

    #[test]
    fn is_server_info_changed_false_for_other_errors() {
        let err = Error::request("DIGEST_MISMATCH");
        assert!(!err.is_server_info_changed());
    }

    fn cosign_response_error(status: reqwest::StatusCode, content: &str) -> Error {
        let entity = serde_json::from_str(content).ok();
        let source = crate::apis::Error::<
            crate::apis::ark_service_api::ArkServiceSubmitOnchainTxError,
        >::ResponseError(crate::apis::ResponseContent {
            status,
            content: content.to_string(),
            entity,
        });
        Error::request(source)
    }

    #[test]
    fn is_cosign_rejected_true_for_definite_rejection_messages() {
        for (status, body) in [
            (
                reqwest::StatusCode::BAD_REQUEST,
                r#"{"code":3,"message":"INVALID_ARK_PSBT (1): tx has no inputs to cosign","details":[]}"#,
            ),
            (
                reqwest::StatusCode::NOT_FOUND,
                r#"{"code":5,"message":"TX_NOT_FOUND (19): failed to get funding tx abc","details":null}"#,
            ),
            (
                reqwest::StatusCode::BAD_REQUEST,
                r#"{"code":3,"message":"TX_TOO_LARGE (46): tx is too heavy"}"#,
            ),
            (
                reqwest::StatusCode::BAD_REQUEST,
                r#"{"code":3,"message":"INVALID_ARK_PSBT: bad psbt"}"#,
            ),
            (
                reqwest::StatusCode::NOT_FOUND,
                r#"{"code":5,"message":"TX_NOT_FOUND"}"#,
            ),
        ] {
            let err = cosign_response_error(status, body);
            assert!(err.is_cosign_rejected(), "expected rejected for {body}");
        }
    }

    #[test]
    fn is_cosign_rejected_true_for_structured_error_details() {
        for (status, detail_code, name) in [
            (reqwest::StatusCode::BAD_REQUEST, 1, "INVALID_ARK_PSBT"),
            (reqwest::StatusCode::NOT_FOUND, 19, "TX_NOT_FOUND"),
            (reqwest::StatusCode::BAD_REQUEST, 46, "TX_TOO_LARGE"),
        ] {
            let body = serde_json::json!({
                "code": detail_code,
                "message": "rejected",
                "details": [{
                    "@type": "type.googleapis.com/ark.v1.ErrorDetails",
                    "code": detail_code,
                    "name": name,
                    "message": format!("{name} ({detail_code}): rejected"),
                    "metadata": {}
                }]
            })
            .to_string();
            let err = cosign_response_error(status, &body);
            assert!(err.is_cosign_rejected(), "expected rejected for {name}");
        }
    }

    #[test]
    fn is_cosign_rejected_false_for_ambiguous_or_transport_errors() {
        for (status, body) in [
            (
                reqwest::StatusCode::INTERNAL_SERVER_ERROR,
                r#"{"code":13,"message":"INTERNAL_ERROR (0): something went wrong, please retry","details":[{"@type":"type.googleapis.com/ark.v1.ErrorDetails","code":0,"name":"INTERNAL_ERROR"}]}"#,
            ),
            // Structured INTERNAL_ERROR must win over a rejection-looking top-level message.
            (
                reqwest::StatusCode::BAD_REQUEST,
                r#"{"code":3,"message":"INVALID_ARK_PSBT (1): misleading","details":[{"@type":"type.googleapis.com/ark.v1.ErrorDetails","code":0,"name":"INTERNAL_ERROR"}]}"#,
            ),
            (
                reqwest::StatusCode::BAD_GATEWAY,
                "<html>502 Bad Gateway</html>",
            ),
            (reqwest::StatusCode::NOT_FOUND, "404 page not found"),
            (
                reqwest::StatusCode::BAD_REQUEST,
                r#"{"code":3,"message":"missing tx"}"#,
            ),
            // Wrong HTTP status code for the error name is treated as ambiguous.
            (
                reqwest::StatusCode::INTERNAL_SERVER_ERROR,
                r#"{"code":13,"message":"INVALID_ARK_PSBT (1): wrapped"}"#,
            ),
            (
                reqwest::StatusCode::BAD_REQUEST,
                r#"{"code":3,"message":"TX_NOT_FOUND (19): wrong status"}"#,
            ),
            (
                reqwest::StatusCode::NOT_FOUND,
                r#"{"code":5,"message":"INVALID_ARK_PSBT (1): wrong status"}"#,
            ),
        ] {
            let err = cosign_response_error(status, body);
            assert!(
                !err.is_cosign_rejected(),
                "expected ambiguous for {status} {body}"
            );
        }

        // Transport, serde, IO, conversion, and non-request errors are ambiguous.
        let io_err = Error::request(crate::apis::Error::<
            crate::apis::ark_service_api::ArkServiceSubmitOnchainTxError,
        >::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out",
        )));
        assert!(!io_err.is_cosign_rejected());

        let serde_err = Error::request(crate::apis::Error::<
            crate::apis::ark_service_api::ArkServiceSubmitOnchainTxError,
        >::Serde(
            serde_json::from_str::<serde_json::Value>("not json").unwrap_err(),
        ));
        assert!(!serde_err.is_cosign_rejected());

        assert!(!Error::request("connection refused").is_cosign_rejected());
        assert!(!Error::conversion("invalid txid").is_cosign_rejected());
        assert!(!Error::new(Kind::Request).is_cosign_rejected());
        assert!(!Error::server_info_changed(cosign_response_error(
            reqwest::StatusCode::BAD_REQUEST,
            r#"{"code":3,"message":"INVALID_ARK_PSBT (1): bad"}"#,
        ))
        .is_cosign_rejected());
    }

    #[test]
    fn is_cosign_rejected_rejects_loose_substrings_and_near_matches() {
        for (status, msg) in [
            (
                reqwest::StatusCode::NOT_FOUND,
                "CHECKPOINT_TX_NOT_FOUND (41): checkpoint missing",
            ),
            (
                reqwest::StatusCode::NOT_FOUND,
                "OFFCHAIN_TX_NOT_FOUND (54): offchain tx missing",
            ),
            (
                reqwest::StatusCode::BAD_REQUEST,
                "INVALID_ARK_PSBT_EXTRA (99): something else",
            ),
            (
                reqwest::StatusCode::BAD_REQUEST,
                "failed while checking INVALID_ARK_PSBT (1): nested",
            ),
            (
                reqwest::StatusCode::BAD_REQUEST,
                "INVALID_ARK_PSBT is mentioned in prose",
            ),
            (
                reqwest::StatusCode::BAD_REQUEST,
                "INVALID_ARK_PSBT (abc): non-numeric code",
            ),
        ] {
            let body = serde_json::json!({ "message": msg }).to_string();
            let err = cosign_response_error(status, &body);
            assert!(!err.is_cosign_rejected(), "must not loosely match {msg:?}");
        }
    }
}
