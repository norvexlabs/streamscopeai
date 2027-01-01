//! The certificates a developer's own shell names, for a run that inherits them.

use std::path::PathBuf;

use crate::sandbox;

/// The certificates the developer's own environment names, which the agent
/// inherits by name: a tool that may not read them trusts no server at all.
/// One of `set`, the run's own values, takes the place of theirs.
pub(super) fn own_trust_files(set: &[(String, String)], inherited: &dyn Fn(&str) -> Option<String>) -> Vec<PathBuf> {
    sandbox::CA_BUNDLE_VARS
        .iter()
        .chain(&["SSL_CERT_DIR"])
        .filter(|k| !set.iter().any(|(name, _)| name == *k))
        .filter_map(|k| inherited(k))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p.exists())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_certificates_the_shell_names_are_readable_unless_the_run_names_its_own() {
        let file = std::env::temp_dir().join(format!("ssai-own-ca-{}.pem", std::process::id()));
        std::fs::write(&file, "x").unwrap();
        let shell = |k: &str| match k {
            "SSL_CERT_FILE" => Some(file.to_string_lossy().into_owned()),
            "CURL_CA_BUNDLE" => Some("relative.pem".into()),
            "NODE_EXTRA_CA_CERTS" => Some("/nowhere/ca.pem".into()),
            _ => None,
        };
        let none = own_trust_files(&[("SSL_CERT_FILE".into(), "/run/own.pem".into())], &shell);
        let theirs = own_trust_files(&[], &shell);
        std::fs::remove_file(&file).unwrap();
        assert_eq!((theirs, none), (vec![file.clone()], vec![]));
    }
}
