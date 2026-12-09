//! Client for an [Arkade Executor](https://github.com/arkade-os/executor), a service that renews
//! and boards a wallet's coins while the wallet is offline.
//!
//! A wallet sends its coins to a contract an executor can spend on its own, such as
//! [`DelegatedVtxo`], and registers the contract's variables with the executor once
//! (`POST /v1/delegation`). The executor then renews each coin before it expires: arkd runs the
//! contract's covenant and signs the renewal, so the wallet pre-signs nothing.
//!
//! Mirrors ts-sdk's `RestExecutorProvider` (`src/providers/executor.ts`).
//!
//! ```no_run
//! use ark_executor::DelegatedVtxo;
//! use ark_executor::DelegationParams;
//! use ark_executor::ExecutorClient;
//! use ark_executor::DEFAULT_RENEWAL_TEMPLATE_ID;
//! # async fn example(
//! #     owner: bitcoin::secp256k1::PublicKey,
//! #     server_info: ark_core::server::Info,
//! # ) -> Result<(), ark_executor::Error> {
//! let executor = ExecutorClient::new("http://localhost:7280".to_string());
//! let info = executor.info().await?;
//!
//! let network = server_info.network;
//! let params = DelegationParams::new(server_info.unilateral_exit_delay, network);
//! let contract = DelegatedVtxo::new(info.operator_pk()?, owner, params, network)?;
//!
//! // Coins sent to the contract's address are renewed from now on.
//! executor
//!     .register_delegation(DEFAULT_RENEWAL_TEMPLATE_ID, &contract.variables(), None)
//!     .await?;
//! let address = contract.address();
//! # Ok(())
//! # }
//! ```

mod delegated_vtxo;
mod error;

use bitcoin::secp256k1::PublicKey;
use bitcoin::XOnlyPublicKey;
pub use delegated_vtxo::DelegatedVtxo;
pub use delegated_vtxo::DelegationParams;
pub use delegated_vtxo::DELEGATED_VTXO_ARTIFACT;
pub use delegated_vtxo::DELEGATED_VTXO_ARTIFACT_ID;
pub use delegated_vtxo::RENEW_TEMPLATE;
pub use error::Error;
use serde::de;
use serde::Deserialize;
use serde::Deserializer;
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::Duration;

/// The id an executor computes for its default renewal template, `renew.json`, which spends
/// [`DelegatedVtxo`]. It changes with the template.
pub const DEFAULT_RENEWAL_TEMPLATE_ID: &str =
    "5751418553ab6f12f3996981da51436148c81a366f3b2e94deac7d66f51ce4e2";

/// An executor's keys and version.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutorInfo {
    pub version: String,
    pub network: String,
    /// The key the executor co-signs VTXO trees with, compressed hex.
    pub batch_cosigner_pubkey: String,
    /// arkd's signer key, which the executor's contracts name, compressed hex.
    pub operator_pubkey: String,
    /// The key template secrets are sealed to, if the executor has one.
    #[serde(default)]
    pub sealing_pubkey: Option<String>,
}

impl ExecutorInfo {
    /// arkd's signer key, x-only, as the contracts name it.
    pub fn operator_pk(&self) -> Result<XOnlyPublicKey, Error> {
        if self.operator_pubkey.len() == 64 {
            return self
                .operator_pubkey
                .parse()
                .map_err(|e| Error::invalid(format!("operatorPubkey: {e}")));
        }

        Ok(compressed(&self.operator_pubkey, "operatorPubkey")?
            .x_only_public_key()
            .0)
    }

    pub fn batch_cosigner_pk(&self) -> Result<PublicKey, Error> {
        compressed(&self.batch_cosigner_pubkey, "batchCosignerPubkey")
    }
}

fn compressed(value: &str, what: &str) -> Result<PublicKey, Error> {
    // `PublicKey::from_str` would also take an uncompressed key.
    if value.len() != 66 {
        return Err(Error::invalid(format!("{what} is not a compressed key")));
    }

    value
        .parse()
        .map_err(|e| Error::invalid(format!("{what}: {e}")))
}

/// A template the executor knows.
#[derive(Debug, Clone, Deserialize)]
pub struct ExecutorTemplate {
    pub id: String,
    #[serde(default)]
    pub status: String,
}

/// A template with its document.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutorTemplateDetails {
    pub id: String,
    pub status: String,
    pub document: String,
    #[serde(default)]
    pub artifact_ids: Vec<String>,
    #[serde(default)]
    pub params: Vec<TemplateParam>,
    /// `proof`, `virtual` or `onchain`.
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, deserialize_with = "opt_int64")]
    pub created_at: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TemplateParam {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
}

/// A compiler artifact the executor knows.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutorArtifact {
    pub id: String,
    pub document: String,
    #[serde(default, deserialize_with = "opt_int64")]
    pub created_at: Option<i64>,
}

/// An input of a delegation: a contract address the executor watches.
#[derive(Debug, Clone, Deserialize)]
pub struct DelegationInput {
    pub name: String,
    /// The protobuf gateway omits `false`.
    #[serde(default)]
    pub onchain: bool,
    /// The input's script, hex.
    pub script: String,
    pub address: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DelegationStatus {
    Active,
    Cancelled,
    Expired,
    Done,
}

/// An instance of a template.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Delegation {
    #[serde(deserialize_with = "int64")]
    pub id: i64,
    #[serde(default)]
    pub inputs: Vec<DelegationInput>,
    pub status: DelegationStatus,
    pub template_id: String,
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
    /// UNIX seconds.
    #[serde(default, deserialize_with = "opt_int64")]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CoinStatus {
    Present,
    Spent,
}

/// A coin of a delegation.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DelegatedCoin {
    pub outpoint: String,
    #[serde(deserialize_with = "int64")]
    pub amount: i64,
    pub status: CoinStatus,
    #[serde(default, deserialize_with = "opt_int64")]
    pub expires_at: Option<i64>,
    /// When the executor plans to renew it, UNIX seconds.
    #[serde(default, deserialize_with = "opt_int64")]
    pub due: Option<i64>,
    #[serde(default)]
    pub spent_by: Option<String>,
}

/// A delegation and the coins the executor sees at its addresses.
#[derive(Debug, Clone, Deserialize)]
pub struct DelegationDetails {
    pub delegation: Delegation,
    #[serde(default)]
    pub coins: Vec<DelegatedCoin>,
}

/// Client for an executor's public REST API.
#[derive(Debug, Clone)]
pub struct ExecutorClient {
    base_url: String,
    http: reqwest::Client,
}

impl ExecutorClient {
    pub fn new(base_url: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("failed to build HTTP client");

        Self::with_http_client(base_url, http)
    }

    pub fn with_http_client(base_url: String, http: reqwest::Client) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            http,
        }
    }

    /// `GET /v1/info`.
    pub async fn info(&self) -> Result<ExecutorInfo, Error> {
        let info: ExecutorInfo = self.get("/v1/info").await?;

        // Fail here rather than on first use.
        info.operator_pk()?;
        info.batch_cosigner_pk()?;
        if let Some(sealing) = info.sealing_pubkey.as_deref().filter(|s| !s.is_empty()) {
            compressed(sealing, "sealingPubkey")?;
        }

        Ok(info)
    }

    /// `GET /v1/templates`.
    pub async fn list_templates(&self) -> Result<Vec<ExecutorTemplate>, Error> {
        #[derive(Deserialize)]
        struct Response {
            // The protobuf gateway omits empty repeated fields.
            #[serde(default)]
            templates: Vec<ExecutorTemplate>,
        }

        Ok(self.get::<Response>("/v1/templates").await?.templates)
    }

    /// `POST /v1/delegation`: watch the addresses of `template_id` instantiated with `variables`
    /// (see [`DelegatedVtxo::variables`]), until `expires_at` (UNIX seconds) if given.
    pub async fn register_delegation(
        &self,
        template_id: &str,
        variables: &BTreeMap<String, String>,
        expires_at: Option<i64>,
    ) -> Result<Delegation, Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Request<'a> {
            template_id: &'a str,
            variables: &'a BTreeMap<String, String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            expires_at: Option<i64>,
        }

        #[derive(Deserialize)]
        struct Response {
            delegation: Delegation,
        }

        let response: Response = self
            .post(
                "/v1/delegation",
                &Request {
                    template_id,
                    variables,
                    expires_at,
                },
            )
            .await?;

        Ok(response.delegation)
    }

    /// `GET /v1/delegation?address=`: the delegation watching `address` and its coins.
    ///
    /// Fails with [`Error::NotFound`] if the executor watches no such address.
    pub async fn get_delegation(&self, address: &str) -> Result<DelegationDetails, Error> {
        let mut url = reqwest::Url::parse(&format!("{}/v1/delegation", self.base_url))
            .map_err(|e| Error::invalid(format!("invalid executor URL: {e}")))?;
        url.query_pairs_mut().append_pair("address", address);

        self.send(self.http.get(url)).await
    }

    /// `POST /v1/artifact`. Executors take it on their admin port only, unless run with a public
    /// registry.
    pub async fn register_artifact(&self, document: &str) -> Result<ExecutorArtifact, Error> {
        #[derive(Deserialize)]
        struct Response {
            artifact: ExecutorArtifact,
        }

        Ok(self
            .post::<Response, _>("/v1/artifact", &Document { document })
            .await?
            .artifact)
    }

    /// `GET /v1/artifact/{id}`.
    pub async fn get_artifact(&self, id: &str) -> Result<ExecutorArtifact, Error> {
        #[derive(Deserialize)]
        struct Response {
            artifact: ExecutorArtifact,
        }

        Ok(self
            .get::<Response>(&format!("/v1/artifact/{}", path_segment(id)))
            .await?
            .artifact)
    }

    /// `POST /v1/template`. Needs the template's artifacts registered first; see
    /// [`ExecutorClient::register_artifact`] about the port.
    pub async fn register_template(
        &self,
        document: &str,
    ) -> Result<ExecutorTemplateDetails, Error> {
        #[derive(Deserialize)]
        struct Response {
            template: ExecutorTemplateDetails,
        }

        Ok(self
            .post::<Response, _>("/v1/template", &Document { document })
            .await?
            .template)
    }

    /// `GET /v1/template/{id}`.
    pub async fn get_template(&self, id: &str) -> Result<ExecutorTemplateDetails, Error> {
        #[derive(Deserialize)]
        struct Response {
            template: ExecutorTemplateDetails,
        }

        Ok(self
            .get::<Response>(&format!("/v1/template/{}", path_segment(id)))
            .await?
            .template)
    }

    async fn get<T>(&self, path: &str) -> Result<T, Error>
    where
        T: de::DeserializeOwned,
    {
        self.send(self.http.get(format!("{}{path}", self.base_url)))
            .await
    }

    async fn post<T, B>(&self, path: &str, body: &B) -> Result<T, Error>
    where
        T: de::DeserializeOwned,
        B: Serialize,
    {
        self.send(
            self.http
                .post(format!("{}{path}", self.base_url))
                .json(body),
        )
        .await
    }

    async fn send<T>(&self, request: reqwest::RequestBuilder) -> Result<T, Error>
    where
        T: de::DeserializeOwned,
    {
        let response = request.send().await?;
        let status = response.status().as_u16();
        let body = response.text().await?;

        if !(200..300).contains(&status) {
            return Err(Error::from_response(status, body));
        }

        serde_json::from_str(&body)
            .map_err(|e| Error::invalid(format!("unexpected executor response: {e}: {body}")))
    }
}

#[derive(Serialize)]
struct Document<'a> {
    document: &'a str,
}

/// Ids are hex, but a path segment must never carry a `/` or `?` from a caller.
fn path_segment(id: &str) -> String {
    id.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect()
}

/// int64 and uint64 fields are strings over the protobuf JSON gateway.
fn int64<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Int {
        Number(i64),
        String(String),
    }

    match Int::deserialize(deserializer)? {
        Int::Number(n) => Ok(n),
        Int::String(s) => s.parse().map_err(de::Error::custom),
    }
}

/// An optional int64; the gateway omits zero values.
fn opt_int64<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    int64(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_delegation_with_gateway_int64_strings() {
        let json = r#"{
            "delegation": {
                "id": "42",
                "inputs": [{"name": "funds", "script": "5120aa", "address": "tark1..."}],
                "status": "active",
                "templateId": "5751418553ab6f12f3996981da51436148c81a366f3b2e94deac7d66f51ce4e2",
                "variables": {"owner": "02aa", "max_fee": "e803"},
                "expiresAt": "1767225600"
            },
            "coins": [
                {"outpoint": "aa:0", "amount": "1000", "status": "present", "due": "17"},
                {"outpoint": "bb:1", "amount": 5, "status": "spent", "spentBy": "cc"}
            ]
        }"#;

        let details: DelegationDetails = serde_json::from_str(json).unwrap();

        assert_eq!(details.delegation.id, 42);
        assert_eq!(details.delegation.status, DelegationStatus::Active);
        assert_eq!(details.delegation.expires_at, Some(1_767_225_600));
        assert!(!details.delegation.inputs[0].onchain);
        assert_eq!(details.coins[0].amount, 1_000);
        assert_eq!(details.coins[0].due, Some(17));
        assert_eq!(details.coins[0].expires_at, None);
        assert_eq!(details.coins[1].status, CoinStatus::Spent);
        assert_eq!(details.coins[1].spent_by.as_deref(), Some("cc"));
    }

    #[test]
    fn checks_the_info_keys() {
        let info = ExecutorInfo {
            version: "v0.0.8".to_string(),
            network: "regtest".to_string(),
            batch_cosigner_pubkey:
                "02e35799157be4b37565bb5afe4d04e6a0fa0a4b6a4f4e48b0d904685d253cdbdb".to_string(),
            operator_pubkey: "e35799157be4b37565bb5afe4d04e6a0fa0a4b6a4f4e48b0d904685d253cdbdb"
                .to_string(),
            sealing_pubkey: None,
        };

        assert_eq!(
            info.operator_pk().unwrap(),
            info.batch_cosigner_pk().unwrap().x_only_public_key().0
        );

        // The cosigner key signs the tree as a compressed key.
        let info = ExecutorInfo {
            batch_cosigner_pubkey: info.operator_pubkey.clone(),
            ..info
        };
        assert!(info.batch_cosigner_pk().is_err());
    }

    #[test]
    fn not_found_only_from_the_executor() {
        let executor_404 = Error::from_response(404, r#"{"code":5,"message":"not found"}"#.into());
        let proxy_404 = Error::from_response(404, "<html>404</html>".into());

        assert!(matches!(executor_404, Error::NotFound(_)));
        assert!(matches!(proxy_404, Error::Server { .. }));
    }
}
