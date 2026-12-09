#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    /// The executor has no such delegation, artifact or template.
    #[error("not found: {0}")]
    NotFound(String),
    #[error("executor returned error (status {status}): {body}")]
    Server { status: u16, body: String },
    #[error("invalid data: {0}")]
    Invalid(String),
    #[error(transparent)]
    Core(#[from] ark_core::Error),
}

impl Error {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }

    /// A non-2xx response. A 404 is [`Error::NotFound`] only when the executor itself answered
    /// it, with a gateway error body, and not a proxy in front of it.
    pub(crate) fn from_response(status: u16, body: String) -> Self {
        #[derive(serde::Deserialize)]
        struct GatewayError {
            message: String,
        }

        if status == 404 {
            if let Ok(error) = serde_json::from_str::<GatewayError>(&body) {
                return Self::NotFound(error.message);
            }
        }

        Self::Server { status, body }
    }
}
