use crate::generated::ark::v1::ErrorDetails;
use ark_core::server::error_name;
use prost::Message as _;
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
    Connect,
    NotConnected,
    Request,
    Conversion,
    EventStreamDisconnect,
    EventStream,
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

    pub(crate) fn connect(source: impl Into<Source>) -> Self {
        Error::new(Kind::Connect).with(source)
    }

    pub(crate) fn not_connected() -> Self {
        Error::new(Kind::NotConnected)
    }

    pub(crate) fn request(source: impl Into<Source>) -> Self {
        Error::new(Kind::Request).with(source)
    }

    pub(crate) fn conversion(source: impl Into<Source>) -> Self {
        Error::new(Kind::Conversion).with(source)
    }

    pub(crate) fn event_stream_disconnect() -> Self {
        Error::new(Kind::EventStreamDisconnect)
    }

    pub(crate) fn event_stream(source: impl Into<Source>) -> Self {
        Error::new(Kind::EventStream).with(source)
    }

    pub(crate) fn server_info_changed(source: impl Into<Source>) -> Self {
        Error::new(Kind::ServerInfoChanged).with(source)
    }

    pub fn is_server_info_changed(&self) -> bool {
        matches!(self.inner.kind, Kind::ServerInfoChanged)
    }

    /// Returns `true` if the server rejected the request because the SDK
    /// version is too old.
    pub fn is_version_mismatch(&self) -> bool {
        if let Some(source) = &self.inner.source {
            if let Some(status) = source.downcast_ref::<tonic::Status>() {
                return status.code() == tonic::Code::FailedPrecondition
                    && status.message().contains("BUILD_VERSION_TOO_OLD");
            }
        }
        false
    }

    /// Returns `true` if the server rejected the request because the cached
    /// `/info` digest is stale.
    pub(crate) fn is_digest_mismatch(&self) -> bool {
        if let Some(source) = &self.inner.source {
            if let Some(status) = source.downcast_ref::<tonic::Status>() {
                return status.code() == tonic::Code::FailedPrecondition
                    && (status.message().contains("DIGEST_MISMATCH")
                        || status.message().contains("invalid digest header"));
            }
        }
        false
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
        let Some(status) = source.downcast_ref::<tonic::Status>() else {
            return false;
        };

        is_cosign_rejected_status(status)
    }

    fn description(&self) -> &str {
        match &self.inner.kind {
            Kind::Connect => "failed to connect to Ark server",
            Kind::NotConnected => "no connection to Ark server",
            Kind::Request => "request failed",
            Kind::Conversion => "failed to convert between types",
            Kind::EventStreamDisconnect => "got disconnected from event stream",
            Kind::EventStream => "error via event stream",
            Kind::ServerInfoChanged => "Ark server info changed while processing the request. Server info was refreshed, but the failed operation was not retried. Rebuild the request and retry if safe",
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut f = f.debug_tuple("ark_grpc::Error");

        f.field(&self.inner.kind);

        if let Some(source) = &self.inner.source {
            f.field(source);
        }

        f.finish()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.description())?;
        if let Some(source) = self.source() {
            f.write_str(&source.to_string())?;
        }

        Ok(())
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

// Wire representation of `google.rpc.Status` / `google.protobuf.Any` carried in
// `grpc-status-details-bin` (`tonic::Status::details()`).
#[derive(prost::Message)]
struct RpcStatus {
    #[prost(int32, tag = "1")]
    code: i32,
    #[prost(string, tag = "2")]
    message: String,
    #[prost(message, repeated, tag = "3")]
    details: Vec<ProtoAny>,
}

#[derive(prost::Message)]
struct ProtoAny {
    #[prost(string, tag = "1")]
    type_url: String,
    #[prost(bytes = "vec", tag = "2")]
    value: Vec<u8>,
}

fn is_cosign_rejected_status(status: &tonic::Status) -> bool {
    // Structured `ark.v1.ErrorDetails` is authoritative when present.
    if let Some(name) = structured_error_name(status.details()) {
        return is_cosign_rejected_error(status.code(), &name);
    }

    error_name(status.message()).is_some_and(|name| is_cosign_rejected_error(status.code(), name))
}

fn structured_error_name(details_bytes: &[u8]) -> Option<String> {
    if details_bytes.is_empty() {
        return None;
    }
    let rpc_status = RpcStatus::decode(details_bytes).ok()?;
    rpc_status.details.into_iter().find_map(|any| {
        let is_error_details = any.type_url == "type.googleapis.com/ark.v1.ErrorDetails"
            || any.type_url.ends_with("/ark.v1.ErrorDetails");
        if !is_error_details {
            return None;
        }
        let details = ErrorDetails::decode(any.value.as_slice()).ok()?;
        (!details.name.is_empty()).then_some(details.name)
    })
}

fn is_cosign_rejected_error(code: tonic::Code, name: &str) -> bool {
    match name {
        "INVALID_ARK_PSBT" | "TX_TOO_LARGE" => code == tonic::Code::InvalidArgument,
        "TX_NOT_FOUND" => code == tonic::Code::NotFound,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_version_mismatch_true_for_matching_status() {
        let status = tonic::Status::failed_precondition("BUILD_VERSION_TOO_OLD");
        let err = Error::request(status);
        assert!(err.is_version_mismatch());
    }

    #[test]
    fn is_version_mismatch_false_for_other_failed_precondition() {
        let status = tonic::Status::failed_precondition("something else");
        let err = Error::request(status);
        assert!(!err.is_version_mismatch());
    }

    #[test]
    fn is_version_mismatch_false_for_other_code() {
        let status = tonic::Status::internal("BUILD_VERSION_TOO_OLD");
        let err = Error::request(status);
        assert!(!err.is_version_mismatch());
    }

    #[test]
    fn is_version_mismatch_false_for_non_tonic_error() {
        let err = Error::request("some string error");
        assert!(!err.is_version_mismatch());
    }

    #[test]
    fn is_version_mismatch_false_when_no_source() {
        let err = Error::not_connected();
        assert!(!err.is_version_mismatch());
    }

    #[test]
    fn is_digest_mismatch_true_for_matching_status() {
        let status = tonic::Status::failed_precondition("invalid digest header");
        let err = Error::request(status);
        assert!(err.is_digest_mismatch());
    }

    #[test]
    fn is_digest_mismatch_true_for_error_code_in_message() {
        let status = tonic::Status::failed_precondition("DIGEST_MISMATCH");
        let err = Error::request(status);
        assert!(err.is_digest_mismatch());
    }

    #[test]
    fn is_digest_mismatch_false_for_other_failed_precondition() {
        let status = tonic::Status::failed_precondition("something else");
        let err = Error::request(status);
        assert!(!err.is_digest_mismatch());
    }

    fn status_with_error_details(
        code: tonic::Code,
        message: &str,
        detail_code: i32,
        detail_name: &str,
    ) -> tonic::Status {
        let detail = ErrorDetails {
            code: detail_code,
            name: detail_name.to_string(),
            message: message.to_string(),
            metadata: Default::default(),
        };
        let rpc_status = RpcStatus {
            code: code as i32,
            message: message.to_string(),
            details: vec![ProtoAny {
                type_url: "type.googleapis.com/ark.v1.ErrorDetails".to_string(),
                value: detail.encode_to_vec(),
            }],
        };
        tonic::Status::with_details(code, message, rpc_status.encode_to_vec().into())
    }

    #[test]
    fn is_cosign_rejected_true_for_definite_rejection_messages() {
        for (code, msg) in [
            (
                tonic::Code::InvalidArgument,
                "INVALID_ARK_PSBT (1): tx has no inputs to cosign",
            ),
            (
                tonic::Code::NotFound,
                "TX_NOT_FOUND (19): failed to get funding tx abc",
            ),
            (
                tonic::Code::InvalidArgument,
                "TX_TOO_LARGE (46): tx is too heavy",
            ),
            (tonic::Code::InvalidArgument, "INVALID_ARK_PSBT: bad psbt"),
            (tonic::Code::NotFound, "TX_NOT_FOUND"),
        ] {
            let err = Error::request(tonic::Status::new(code, msg));
            assert!(err.is_cosign_rejected(), "expected rejected for {msg:?}");
        }
    }

    #[test]
    fn is_cosign_rejected_true_for_structured_error_details() {
        for (code, detail_code, name) in [
            (tonic::Code::InvalidArgument, 1, "INVALID_ARK_PSBT"),
            (tonic::Code::NotFound, 19, "TX_NOT_FOUND"),
            (tonic::Code::InvalidArgument, 46, "TX_TOO_LARGE"),
        ] {
            // Even if the top-level message is generic, structured ErrorDetails classifies it.
            let status = status_with_error_details(code, "rejected", detail_code, name);
            let err = Error::request(status);
            assert!(err.is_cosign_rejected(), "expected rejected for {name}");
        }
    }

    #[test]
    fn is_cosign_rejected_false_for_ambiguous_or_internal_errors() {
        for status in [
            tonic::Status::internal("INTERNAL_ERROR (0): something went wrong, please retry"),
            status_with_error_details(
                tonic::Code::Internal,
                "INTERNAL_ERROR (0): something went wrong, please retry",
                0,
                "INTERNAL_ERROR",
            ),
            // Structured INTERNAL_ERROR must win even if the text starts with a rejection token.
            status_with_error_details(
                tonic::Code::InvalidArgument,
                "INVALID_ARK_PSBT (1): misleading text",
                0,
                "INTERNAL_ERROR",
            ),
            tonic::Status::deadline_exceeded("deadline exceeded"),
            tonic::Status::unavailable("transport error"),
            tonic::Status::cancelled("cancelled"),
            tonic::Status::unknown("unknown error"),
            tonic::Status::invalid_argument("missing tx"),
            // Wrong gRPC status code for the error name is treated as ambiguous.
            tonic::Status::internal("INVALID_ARK_PSBT (1): wrapped in internal"),
            tonic::Status::invalid_argument("TX_NOT_FOUND (19): wrong status code"),
            tonic::Status::not_found("INVALID_ARK_PSBT (1): wrong status code"),
        ] {
            let err = Error::request(status.clone());
            assert!(
                !err.is_cosign_rejected(),
                "expected ambiguous for {status:?}"
            );
        }

        // Transport/client-side/non-request errors are ambiguous.
        assert!(!Error::not_connected().is_cosign_rejected());
        assert!(!Error::connect("connection refused").is_cosign_rejected());
        assert!(!Error::conversion("invalid txid").is_cosign_rejected());
        assert!(!Error::request("transport error").is_cosign_rejected());
        assert!(!Error::server_info_changed(tonic::Status::invalid_argument(
            "INVALID_ARK_PSBT (1): wrapped",
        ))
        .is_cosign_rejected());
    }

    #[test]
    fn is_cosign_rejected_rejects_loose_substrings_and_near_matches() {
        for (code, msg) in [
            (
                tonic::Code::NotFound,
                "CHECKPOINT_TX_NOT_FOUND (41): checkpoint missing",
            ),
            (
                tonic::Code::NotFound,
                "OFFCHAIN_TX_NOT_FOUND (54): offchain tx missing",
            ),
            (
                tonic::Code::InvalidArgument,
                "INVALID_ARK_PSBT_EXTRA (99): something else",
            ),
            (
                tonic::Code::InvalidArgument,
                "failed while checking INVALID_ARK_PSBT (1): nested",
            ),
            (
                tonic::Code::InvalidArgument,
                "INVALID_ARK_PSBT is mentioned in prose",
            ),
            (
                tonic::Code::InvalidArgument,
                "INVALID_ARK_PSBT (abc): non-numeric code",
            ),
        ] {
            let err = Error::request(tonic::Status::new(code, msg));
            assert!(!err.is_cosign_rejected(), "must not loosely match {msg:?}");
        }
    }
}
