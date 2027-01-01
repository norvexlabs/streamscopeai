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

use crate::secret_store::credential::{Credential, Grants};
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
    /// It stays in a secret store, which gives none that can be used now.
    Store,
}

impl CredentialMiss {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "no credential is set for the classifier",
            Self::OtherEndpoint => "the credential was entered for another classifier endpoint: enter it again",
            Self::NoEncryptionKey => "no ENCRYPTION_KEY to open the classifier credential with",
            Self::Undecryptable => "the classifier credential could not be decrypted",
            Self::Store => "the secret store does not give the classifier's credential now",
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

/// The credential the configured detector presents. Cheap to clone.
#[derive(Clone)]
pub struct VendorCredential(Arc<Inner>);

enum Inner {
    Held(Result<Opened, CredentialMiss>),
    /// It stays in a secret store: what it is now is read at each use.
    Stored {
        protocol: ClassifierProtocol,
        project_id: Option<String>,
        reference: String,
        credential: Credential,
        sealed: [u8; 32],
    },
}

impl Default for VendorCredential {
    fn default() -> Self {
        Self(Arc::new(Inner::Held(Err(CredentialMiss::Absent))))
    }
}

impl PartialEq for VendorCredential {
    fn eq(&self, other: &Self) -> bool {
        match (self.get(), other.get()) {
            (Ok(a), Ok(b)) => a.fingerprint == b.fingerprint,
            (Err(a), Err(b)) => a == b,
            _ => false,
        }
    }
}

impl std::fmt::Debug for VendorCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.get() {
            Ok(o) => write!(f, "VendorCredential({:?})", o.secret),
            Err(m) => write!(f, "VendorCredential({m:?})"),
        }
    }
}

impl VendorCredential {
    /// Open `sealed` with `key`, for a detector that speaks `protocol` at `url`. What
    /// is sealed can name a secret of a store that `grants` cover.
    pub fn open(sealed: Option<&str>, key: Option<&crate::crypto::Ring>, protocol: ClassifierProtocol, url: &str, grants: &Grants) -> Self {
        Self(Arc::new(open_inner(sealed, key, protocol, url, grants).unwrap_or_else(|miss| Inner::Held(Err(miss)))))
    }

    /// The secret now, or why there is none.
    pub fn get(&self) -> Result<Opened, CredentialMiss> {
        match &*self.0 {
            Inner::Held(held) => held.clone(),
            Inner::Stored { protocol, project_id, credential, sealed, .. } => {
                let text = credential.open().map_err(|_| CredentialMiss::Store)?;
                // A new value in the store is a new secret, like a new save.
                let fingerprint = Sha256::new().chain_update(sealed).chain_update(text.as_bytes()).finalize().into();
                let secret = secret(*protocol, &text, project_id.clone()).ok_or(CredentialMiss::Store)?;
                Ok(Opened { secret, fingerprint })
            }
        }
    }

    /// The secret of a store that is stored in place of a value, and the project
    /// entered beside it.
    pub fn reference(&self) -> Option<(&str, Option<&str>)> {
        match &*self.0 {
            Inner::Held(_) => None,
            Inner::Stored { reference, project_id, .. } => Some((reference, project_id.as_deref())),
        }
    }

    /// Wait, a short time at most, for a secret of a store that was never read.
    pub async fn ready(&self) {
        if let Some(credential) = self.stored() {
            // What it gives, or why it gives nothing, is what `get` answers next.
            let _ = credential.get().await;
        }
    }

    /// The secret of a store behind it, if it is one.
    pub fn stored(&self) -> Option<&Credential> {
        if let Inner::Stored { credential, .. } = &*self.0 { Some(credential) } else { None }
    }

    /// Read a secret of a store again now, for an administrator who tries the detector.
    pub async fn fresh(&self) {
        if let Inner::Stored { credential, .. } = &*self.0 {
            // What it gives, or why it gives nothing, is what `get` answers next.
            let _ = credential.fresh().await;
        }
    }

    /// The vendor refused what [`Self::get`] gave: one of a secret store is read again,
    /// for the texts after this one.
    pub fn refused(&self) {
        if let Inner::Stored { credential, .. } = &*self.0
            && let Some(secret) = credential.secret()
        {
            secret.ask();
        }
    }

    /// For tests: a credential holding `secret`.
    pub fn for_test(secret: VendorSecret) -> Self {
        Self(Arc::new(Inner::Held(Ok(Opened { secret, fingerprint: [0; 32] }))))
    }
}

/// The secret that `text` is for this protocol: a key, or a service account's document.
fn secret(protocol: ClassifierProtocol, text: &str, project_id: Option<String>) -> Option<VendorSecret> {
    Some(match protocol {
        ClassifierProtocol::GoogleModelArmor => {
            let client_email = crate::proxy::google_sa::parse_credential(text).ok()?.client_email;
            VendorSecret::ServiceAccount { document: text.to_string(), client_email }
        }
        // The first two take no credential: `protocol_token` refuses them.
        ClassifierProtocol::GuardrailCheck
        | ClassifierProtocol::OpenaiModerations
        | ClassifierProtocol::LakeraGuard
        | ClassifierProtocol::AzurePromptShields
        | ClassifierProtocol::AwsBedrockGuardrails => VendorSecret::ApiKey { key: text.to_string(), project_id },
    })
}

/// The field, of an input and of the sealed document, that holds the secret itself.
fn secret_field(protocol: ClassifierProtocol) -> &'static str {
    if protocol == ClassifierProtocol::GoogleModelArmor { "service_account_json" } else { "api_key" }
}

/// The text given for the secret in a credential entered in the console.
pub fn given_secret(protocol: ClassifierProtocol, input: &Value) -> Option<&str> {
    input.get(secret_field(protocol)).and_then(Value::as_str).map(str::trim)
}

/// [`seal`] for a secret that stays in its store: `input` with `reference` for the
/// secret. The rest of it is checked as [`parse_input`] does.
pub fn seal_reference(
    protocol: ClassifierProtocol,
    url: &str,
    input: &Value,
    reference: &crate::secret_store::reference::SecretRef,
    key: &crate::crypto::Ring,
) -> Result<String, &'static str> {
    let project_id = if protocol == ClassifierProtocol::GoogleModelArmor {
        None
    } else {
        let mut rest = input.clone();
        rest[secret_field(protocol)] = json!("x");
        match parse_input(protocol, &rest)? {
            VendorSecret::ApiKey { project_id, .. } => project_id,
            VendorSecret::ServiceAccount { .. } => None,
        }
    };
    let name = protocol_token(protocol).ok_or("this classifier protocol takes no credential")?;
    let host = endpoint_host(url).ok_or("the classifier URL has no host")?;
    let mut plain = json!({ "protocol": name, "host": host, REFERENCE_FIELD: reference.to_string() });
    if let Some(project_id) = project_id {
        plain["project_id"] = json!(project_id);
    }
    key.seal(&plain.to_string()).map_err(|_| "the credential could not be sealed")
}

/// Where the sealed document names a secret of a store, in place of the secret.
pub const REFERENCE_FIELD: &str = "secret_ref";

fn open_inner(
    sealed: Option<&str>,
    key: Option<&crate::crypto::Ring>,
    protocol: ClassifierProtocol,
    url: &str,
    grants: &Grants,
) -> Result<Inner, CredentialMiss> {
    let sealed = sealed.ok_or(CredentialMiss::Absent)?;
    let key = key.ok_or(CredentialMiss::NoEncryptionKey)?;
    let plain = key.open(sealed).map_err(|_| {
        tracing::warn!("the guardrail classifier credential did not decrypt");
        CredentialMiss::Undecryptable
    })?;
    let v: Value = serde_json::from_str(&plain).map_err(|_| CredentialMiss::Undecryptable)?;
    let field = |k: &str| v.get(k).and_then(Value::as_str);
    let named = field("protocol").ok_or(CredentialMiss::Undecryptable)?;
    let host = field("host").ok_or(CredentialMiss::Undecryptable)?;
    if Some(named) != protocol_token(protocol) || endpoint_host(url).as_deref() != Some(host) {
        return Err(CredentialMiss::OtherEndpoint);
    }
    let project_id = field("project_id").map(str::to_string);
    let fingerprint = Sha256::digest(sealed.as_bytes()).into();
    if let Some(reference) = field(REFERENCE_FIELD) {
        let credential = match Credential::of(reference, grants) {
            // The field holds a reference and nothing else.
            Credential::Sealed(_) => return Err(CredentialMiss::Undecryptable),
            credential => credential,
        };
        return Ok(Inner::Stored { protocol, project_id, reference: reference.to_string(), credential, sealed: fingerprint });
    }
    let text = field(secret_field(protocol));
    let secret = text.and_then(|text| secret(protocol, text, project_id)).ok_or(CredentialMiss::Undecryptable)?;
    Ok(Inner::Held(Ok(Opened { secret, fingerprint })))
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
pub fn seal(protocol: ClassifierProtocol, url: &str, secret: &VendorSecret, key: &crate::crypto::Ring) -> Result<String, String> {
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
    key.seal(&plain.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: crate::crypto::Ring = crate::crypto::Ring::for_test([7; 32]);

    fn api_key(k: &str) -> VendorSecret {
        VendorSecret::ApiKey { key: k.to_string(), project_id: None }
    }

    /// The previous release looks for the secret under its own name and finds none, so it
    /// never sends the reference as a key.
    #[test]
    fn a_reference_is_sealed_under_a_name_of_its_own() {
        let url = "https://api.lakera.ai/v2/guard";
        let reference = crate::secret_store::reference::SecretRef::parse("secret://main/acme/lakera#key").unwrap();
        let input = json!({ "api_key": reference.to_string(), "project_id": "p-1" });
        assert_eq!(given_secret(ClassifierProtocol::LakeraGuard, &input), Some("secret://main/acme/lakera#key"));
        let row = seal_reference(ClassifierProtocol::LakeraGuard, url, &input, &reference, &K).unwrap();
        let plain: Value = serde_json::from_str(&K.open(&row).unwrap()).unwrap();
        assert_eq!((plain.get("api_key"), &plain["secret_ref"]), (None, &json!("secret://main/acme/lakera#key")));

        let open = |url: &str| VendorCredential::open(Some(&row), Some(&K), ClassifierProtocol::LakeraGuard, url, &Grants::default());
        assert_eq!(open(url).reference(), Some(("secret://main/acme/lakera#key", Some("p-1"))));
        assert_eq!(open(url).get().unwrap_err(), CredentialMiss::Store, "no grant");
        assert_eq!(open("https://other.example/v2/guard").get().unwrap_err(), CredentialMiss::OtherEndpoint);

        let bad = json!({ "api_key": reference.to_string(), "project_id": "a b" });
        assert!(seal_reference(ClassifierProtocol::LakeraGuard, url, &bad, &reference, &K).is_err());
    }

    #[test]
    fn a_credential_opens_only_for_the_protocol_and_host_it_was_sealed_for() {
        let url = "https://api.lakera.ai/v2/guard";
        let row = seal(ClassifierProtocol::LakeraGuard, url, &api_key("sk-lakera"), &K).unwrap();
        // Positive control: the same protocol and host (another path) open it.
        let same = VendorCredential::open(Some(&row), Some(&K), ClassifierProtocol::LakeraGuard, "https://API.lakera.ai/v2/guard", &Grants::default());
        assert_eq!(same.get().unwrap().secret, api_key("sk-lakera"));
        // Repointed host: absent, never sent there.
        let moved = VendorCredential::open(Some(&row), Some(&K), ClassifierProtocol::LakeraGuard, "https://attacker.example/v2/guard", &Grants::default());
        assert_eq!(moved.get().unwrap_err(), CredentialMiss::OtherEndpoint);
        // Same host, another protocol (a PATCH of `protocol` alone).
        let other = VendorCredential::open(Some(&row), Some(&K), ClassifierProtocol::GuardrailCheck, url, &Grants::default());
        assert_eq!(other.get().unwrap_err(), CredentialMiss::OtherEndpoint);
        let other_vendor = VendorCredential::open(Some(&row), Some(&K), ClassifierProtocol::AwsBedrockGuardrails, url, &Grants::default());
        assert_eq!(other_vendor.get().unwrap_err(), CredentialMiss::OtherEndpoint);
        // Another port on the same host is another endpoint.
        let port = VendorCredential::open(Some(&row), Some(&K), ClassifierProtocol::LakeraGuard, "https://api.lakera.ai:8443/v2/guard", &Grants::default());
        assert_eq!(port.get().unwrap_err(), CredentialMiss::OtherEndpoint);
    }

    #[test]
    fn a_credential_that_does_not_open_says_why() {
        let (protocol, url) = (ClassifierProtocol::AzurePromptShields, "https://x.cognitiveservices.azure.com");
        let row = seal(protocol, url, &api_key("k"), &K).unwrap();
        assert_eq!(VendorCredential::open(None, Some(&K), protocol, url, &Grants::default()).get().unwrap_err(), CredentialMiss::Absent);
        assert_eq!(VendorCredential::open(Some(&row), None, protocol, url, &Grants::default()).get().unwrap_err(), CredentialMiss::NoEncryptionKey);
        assert_eq!(VendorCredential::open(Some(&row), Some(&crate::crypto::Ring::for_test([8; 32])), protocol, url, &Grants::default()).get().unwrap_err(), CredentialMiss::Undecryptable);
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
