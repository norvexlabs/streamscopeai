//! A commercial detector's credential: sealed by the console, opened once per
//! configuration by every process that calls the detector.
//!
//! The stored value (`detectors.encrypted_credential`) is AES-256-GCM ciphertext.
//! The sealed plaintext names the protocol and the endpoint host it was entered
//! for beside the secret, and [`VendorCredential::open`] yields the secret only
//! while the detector still names that protocol and host. Invariant: a key is
//! only ever sent to the endpoint it was entered for — changing the classifier
//! URL or protocol leaves the credential unusable until it is entered again,
//! whatever order the writes land in.

use std::sync::Arc;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::settings::ClassifierProtocol;

/// The `system_settings` key where the default detector's sealed credential is
/// kept for the previous release, as `{"sealed": …}`.
pub const GUARDRAIL_CREDENTIAL_KEY: &str = "guardrail_credential";

/// Longest API key accepted.
const MAX_KEY_BYTES: usize = 4096;

/// Longest service-account file accepted.
const MAX_SERVICE_ACCOUNT_BYTES: usize = 16 * 1024;

/// A vendor's secret. `Debug` never shows it.
#[derive(Clone, PartialEq, Eq)]
pub enum VendorSecret {
    /// A key sent as a header: Lakera (with the project whose policy screens),
    /// Azure, Bedrock.
    ApiKey { key: String, project_id: Option<String> },
    /// A Google service-account key file, exchanged for an access token
    /// ([`crate::proxy::google_sa`]).
    ServiceAccount { document: String, client_email: String },
}

impl std::fmt::Debug for VendorSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ApiKey { project_id, .. } => f.debug_struct("ApiKey").field("project_id", project_id).finish_non_exhaustive(),
            Self::ServiceAccount { client_email, .. } => {
                f.debug_struct("ServiceAccount").field("client_email", client_email).finish_non_exhaustive()
            }
        }
    }
}

/// Why no secret is available for the configured detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialMiss {
    /// None is stored.
    Absent,
    /// It was entered for another protocol or endpoint host.
    OtherEndpoint,
    /// Stored, and this process has no `ENCRYPTION_KEY` to open it.
    NoEncryptionKey,
    /// Stored, and it did not open (another key, or a damaged value).
    Undecryptable,
}

impl CredentialMiss {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "no credential is set for the classifier",
            Self::OtherEndpoint => "the credential was entered for another classifier endpoint: enter it again",
            Self::NoEncryptionKey => "no ENCRYPTION_KEY to open the classifier credential with",
            Self::Undecryptable => "the classifier credential could not be decrypted",
        }
    }
}

/// An opened secret and the digest of the sealed value it came from (a new
/// save is a new digest: it keys what is derived from the secret, such as an
/// access token).
#[derive(Clone, PartialEq, Eq)]
pub struct Opened {
    pub secret: VendorSecret,
    pub fingerprint: [u8; 32],
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened").field("secret", &self.secret).finish_non_exhaustive()
    }
}

/// The credential the configured detector presents, opened. Cheap to clone.
#[derive(Clone)]
pub struct VendorCredential(Arc<Result<Opened, CredentialMiss>>);

impl Default for VendorCredential {
    fn default() -> Self {
        Self(Arc::new(Err(CredentialMiss::Absent)))
    }
}

impl PartialEq for VendorCredential {
    fn eq(&self, other: &Self) -> bool {
        match (&*self.0, &*other.0) {
            (Ok(a), Ok(b)) => a.fingerprint == b.fingerprint,
            (Err(a), Err(b)) => a == b,
            _ => false,
        }
    }
}

impl std::fmt::Debug for VendorCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &*self.0 {
            Ok(o) => write!(f, "VendorCredential({:?})", o.secret),
            Err(m) => write!(f, "VendorCredential({m:?})"),
        }
    }
}

impl VendorCredential {
    /// Open `sealed` with `key`, for a detector that speaks `protocol` at `url`.
    pub fn open(sealed: Option<&str>, key: Option<&[u8; 32]>, protocol: ClassifierProtocol, url: &str) -> Self {
        Self(Arc::new(open_inner(sealed, key, protocol, url)))
    }

    /// The secret, or why there is none.
    pub fn get(&self) -> Result<&Opened, CredentialMiss> {
        self.0.as_ref().as_ref().map_err(|m| *m)
    }

    /// For tests: a credential holding `secret`.
    pub fn for_test(secret: VendorSecret) -> Self {
        Self(Arc::new(Ok(Opened { secret, fingerprint: [0; 32] })))
    }
}

fn open_inner(sealed: Option<&str>, key: Option<&[u8; 32]>, for_protocol: ClassifierProtocol, url: &str) -> Result<Opened, CredentialMiss> {
    let sealed = sealed.ok_or(CredentialMiss::Absent)?;
    let key = key.ok_or(CredentialMiss::NoEncryptionKey)?;
    let plain = crate::crypto::decrypt(sealed, key).map_err(|_| {
        tracing::warn!("the guardrail classifier credential did not decrypt");
        CredentialMiss::Undecryptable
    })?;
    let v: Value = serde_json::from_str(&plain).map_err(|_| CredentialMiss::Undecryptable)?;
    let field = |k: &str| v.get(k).and_then(Value::as_str);
    let protocol = field("protocol").ok_or(CredentialMiss::Undecryptable)?;
    let host = field("host").ok_or(CredentialMiss::Undecryptable)?;
    if Some(protocol) != protocol_token(for_protocol) || endpoint_host(url).as_deref() != Some(host) {
        return Err(CredentialMiss::OtherEndpoint);
    }
    let secret = match for_protocol {
        ClassifierProtocol::GoogleModelArmor => {
            let document = field("service_account_json").ok_or(CredentialMiss::Undecryptable)?.to_string();
            let client_email = crate::proxy::google_sa::parse_credential(&document)
                .map_err(|_| CredentialMiss::Undecryptable)?
                .client_email;
            VendorSecret::ServiceAccount { document, client_email }
        }
        // The first two hold no sealed credential: `protocol_token` refused them above.
        ClassifierProtocol::GuardrailCheck
        | ClassifierProtocol::OpenaiModerations
        | ClassifierProtocol::LakeraGuard
        | ClassifierProtocol::AzurePromptShields
        | ClassifierProtocol::AwsBedrockGuardrails => VendorSecret::ApiKey {
            key: field("api_key").ok_or(CredentialMiss::Undecryptable)?.to_string(),
            project_id: field("project_id").map(str::to_string),
        },
    };
    Ok(Opened { secret, fingerprint: Sha256::digest(sealed.as_bytes()).into() })
}

/// The protocol's wire name, as sealed; `None` for a protocol that takes no
/// credential.
fn protocol_token(p: ClassifierProtocol) -> Option<&'static str> {
    match p {
        ClassifierProtocol::GuardrailCheck | ClassifierProtocol::OpenaiModerations => None,
        ClassifierProtocol::LakeraGuard => Some("lakera_guard"),
        ClassifierProtocol::AzurePromptShields => Some("azure_prompt_shields"),
        ClassifierProtocol::GoogleModelArmor => Some("google_model_armor"),
        ClassifierProtocol::AwsBedrockGuardrails => Some("aws_bedrock_guardrails"),
    }
}

/// The lowercased host of `url`, with its port when it names one.
pub fn endpoint_host(url: &str) -> Option<String> {
    let u = url::Url::parse(url.trim()).ok()?;
    let host = u.host_str()?.to_ascii_lowercase();
    Some(match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host,
    })
}

/// A credential entered in the console, checked for `protocol`. Each refusal
/// is a fixed message: the input is never echoed.
pub fn parse_input(protocol: ClassifierProtocol, input: &Value) -> Result<VendorSecret, &'static str> {
    let Some(obj) = input.as_object() else {
        return Err("credential must be an object");
    };
    let text = |obj: &Map<String, Value>, k: &str| -> Result<Option<String>, &'static str> {
        match obj.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.trim().to_string()).filter(|s| !s.is_empty())),
            Some(_) => Err("credential fields must be strings"),
        }
    };
    match protocol {
        ClassifierProtocol::GuardrailCheck | ClassifierProtocol::OpenaiModerations => {
            Err("this classifier protocol takes no credential")
        }
        ClassifierProtocol::GoogleModelArmor => {
            let file = text(obj, "service_account_json")?.ok_or("credential.service_account_json is required")?;
            if file.len() > MAX_SERVICE_ACCOUNT_BYTES {
                return Err("credential.service_account_json is too long");
            }
            // The same check the Vertex transport applies: an RSA key, and a
            // token endpoint on Google's own hosts.
            let sa = crate::proxy::google_sa::parse_credential(&file).map_err(|_| {
                "credential.service_account_json must be a Google service-account JSON key file, with client_email and an RSA private_key"
            })?;
            Ok(VendorSecret::ServiceAccount { document: file, client_email: sa.client_email })
        }
        ClassifierProtocol::LakeraGuard
        | ClassifierProtocol::AzurePromptShields
        | ClassifierProtocol::AwsBedrockGuardrails => {
            let key = text(obj, "api_key")?.ok_or("credential.api_key is required")?;
            if key.len() > MAX_KEY_BYTES || !key.bytes().all(|b| b.is_ascii_graphic()) {
                return Err("credential.api_key must be printable ASCII without spaces");
            }
            let project_id = match protocol {
                ClassifierProtocol::LakeraGuard => {
                    let p = text(obj, "project_id")?;
                    if p.as_deref().is_some_and(|p| p.len() > 256 || !p.bytes().all(|b| b.is_ascii_graphic())) {
                        return Err("credential.project_id must be printable ASCII without spaces");
                    }
                    p
                }
                ClassifierProtocol::GuardrailCheck
                | ClassifierProtocol::OpenaiModerations
                | ClassifierProtocol::AzurePromptShields
                | ClassifierProtocol::GoogleModelArmor
                | ClassifierProtocol::AwsBedrockGuardrails => None,
            };
            Ok(VendorSecret::ApiKey { key, project_id })
        }
    }
}

/// Seal `secret` for `protocol` at `url` with `key`: the stored value.
pub fn seal(protocol: ClassifierProtocol, url: &str, secret: &VendorSecret, key: &[u8; 32]) -> Result<String, String> {
    let protocol = protocol_token(protocol).ok_or("this classifier protocol takes no credential")?;
    let host = endpoint_host(url).ok_or("the classifier URL has no host")?;
    let mut plain = json!({ "protocol": protocol, "host": host });
    let o = plain.as_object_mut().ok_or("unreachable: a literal object")?;
    match secret {
        VendorSecret::ApiKey { key, project_id } => {
            o.insert("api_key".into(), json!(key));
            if let Some(p) = project_id {
                o.insert("project_id".into(), json!(p));
            }
        }
        VendorSecret::ServiceAccount { document, .. } => {
            o.insert("service_account_json".into(), json!(document));
        }
    }
    crate::crypto::encrypt(&plain.to_string(), key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: [u8; 32] = [7; 32];

    fn api_key(k: &str) -> VendorSecret {
        VendorSecret::ApiKey { key: k.to_string(), project_id: None }
    }

    #[test]
    fn a_credential_opens_only_for_the_protocol_and_host_it_was_sealed_for() {
        let url = "https://api.lakera.ai/v2/guard";
        let row = seal(ClassifierProtocol::LakeraGuard, url, &api_key("sk-lakera"), &K).unwrap();
        // Positive control: the same protocol and host (another path) open it.
        let same = VendorCredential::open(Some(&row), Some(&K), ClassifierProtocol::LakeraGuard, "https://API.lakera.ai/v2/guard");
        assert_eq!(same.get().unwrap().secret, api_key("sk-lakera"));
        // Repointed host: absent, never sent there.
        let moved = VendorCredential::open(Some(&row), Some(&K), ClassifierProtocol::LakeraGuard, "https://attacker.example/v2/guard");
        assert_eq!(moved.get().unwrap_err(), CredentialMiss::OtherEndpoint);
        // Same host, another protocol (a PATCH of `protocol` alone).
        let other = VendorCredential::open(Some(&row), Some(&K), ClassifierProtocol::GuardrailCheck, url);
        assert_eq!(other.get().unwrap_err(), CredentialMiss::OtherEndpoint);
        let other_vendor = VendorCredential::open(Some(&row), Some(&K), ClassifierProtocol::AwsBedrockGuardrails, url);
        assert_eq!(other_vendor.get().unwrap_err(), CredentialMiss::OtherEndpoint);
        // Another port on the same host is another endpoint.
        let port = VendorCredential::open(Some(&row), Some(&K), ClassifierProtocol::LakeraGuard, "https://api.lakera.ai:8443/v2/guard");
        assert_eq!(port.get().unwrap_err(), CredentialMiss::OtherEndpoint);
    }

    #[test]
    fn a_credential_that_does_not_open_says_why() {
        let (protocol, url) = (ClassifierProtocol::AzurePromptShields, "https://x.cognitiveservices.azure.com");
        let row = seal(protocol, url, &api_key("k"), &K).unwrap();
        assert_eq!(VendorCredential::open(None, Some(&K), protocol, url).get().unwrap_err(), CredentialMiss::Absent);
        assert_eq!(VendorCredential::open(Some(&row), None, protocol, url).get().unwrap_err(), CredentialMiss::NoEncryptionKey);
        assert_eq!(VendorCredential::open(Some(&row), Some(&[8; 32]), protocol, url).get().unwrap_err(), CredentialMiss::Undecryptable);
        assert_eq!(VendorCredential::default().get().unwrap_err(), CredentialMiss::Absent);
    }

    #[test]
    fn debug_never_shows_a_secret() {
        let c = VendorCredential::for_test(api_key("sk-very-secret"));
        assert!(!format!("{c:?}").contains("very-secret"));
        let sa = VendorSecret::ServiceAccount {
            document: r#"{"private_key":"-----BEGIN PRIVATE KEY-----secret"}"#.into(),
            client_email: "x@p.iam.gserviceaccount.com".into(),
        };
        let shown = format!("{sa:?}");
        assert!(!shown.contains("secret"), "{shown}");
    }

    #[test]
    fn input_refusals_never_echo_the_input() {
        let secret = "sk live with spaces";
        for (p, input) in [
            (ClassifierProtocol::LakeraGuard, json!({ "api_key": secret })),
            (ClassifierProtocol::LakeraGuard, json!({ "api_key": 12345 })),
            (ClassifierProtocol::LakeraGuard, json!(secret)),
            (ClassifierProtocol::GoogleModelArmor, json!({ "service_account_json": secret })),
            (ClassifierProtocol::GuardrailCheck, json!({ "api_key": secret })),
        ] {
            let e = parse_input(p, &input).unwrap_err();
            assert!(!e.contains("sk live") && !e.contains("12345"), "{e}");
        }
        assert_eq!(
            parse_input(ClassifierProtocol::LakeraGuard, &json!({ "api_key": " sk-1 ", "project_id": "project-9" })).unwrap(),
            VendorSecret::ApiKey { key: "sk-1".into(), project_id: Some("project-9".into()) }
        );
        // A project id is Lakera's alone.
        assert_eq!(
            parse_input(ClassifierProtocol::AzurePromptShields, &json!({ "api_key": "k", "project_id": "p" })).unwrap(),
            api_key("k")
        );
        assert!(parse_input(ClassifierProtocol::AwsBedrockGuardrails, &json!({})).is_err());
    }
}
