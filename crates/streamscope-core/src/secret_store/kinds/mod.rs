//! The kinds of store. Adding one is a module here, its line in [`make`], and its
//! test, which passes the same list of cases as every other ([`conformance`]).

mod akeyless;
mod aws;
mod aws_parameter_store;
mod aws_secrets_manager;
mod aws_sign;
mod azure;
mod cloud;
mod file;
mod conjur;
mod cyberark_ccp;
mod delinea_dsv;
mod delinea_secret_server;
mod doppler;
mod google;
mod infisical;
mod onepassword;
mod vault;

#[cfg(test)]
mod conformance;

use serde::Deserialize;

use super::declared::{Made, Settings};

/// The store of `kind` with these settings.
pub fn make(kind: &str, settings: &Settings) -> Result<Made, String> {
    match kind {
        "vault" | "openbao" => vault::make(settings),
        "file" => file::make(settings),
        "aws_secrets_manager" => aws_secrets_manager::make(settings),
        "aws_parameter_store" => aws_parameter_store::make(settings),
        "akeyless" => akeyless::make(settings),
        "delinea_dsv" => delinea_dsv::make(settings),
        "delinea_secret_server" => delinea_secret_server::make(settings),
        "conjur" => conjur::make(settings),
        "cyberark_ccp" => cyberark_ccp::make(settings),
        "infisical" => infisical::make(settings),
        "onepassword" => onepassword::make(settings),
        "doppler" => doppler::make(settings),
        "google" => google::make(settings),
        "azure" => azure::make(settings),
        _ => Err(format!("this version knows no kind `{kind}`")),
    }
}

/// An address an operator writes: http or https, a host, no user, query or fragment.
/// It keeps its path, without a slash at the end.
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct Address(url::Url);

impl TryFrom<String> for Address {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let bad = || format!("`{text}` is not an address like https://store.example.com");
        let url = url::Url::parse(&text).map_err(|_| bad())?;
        let plain = url.username().is_empty() && url.password().is_none() && url.query().is_none() && url.fragment().is_none();
        if matches!(url.scheme(), "http" | "https") && url.host_str().is_some() && plain { Ok(Self(url)) } else { Err(bad()) }
    }
}

impl Address {
    /// `segments` after the address's own path. Each is one segment of the URL
    /// whatever it holds: a `/` in it is written `%2F`.
    pub(crate) fn join<'a>(&self, segments: impl IntoIterator<Item = &'a str>) -> url::Url {
        let mut url = self.0.clone();
        // An http(s) URL always has a path to add to.
        if let Ok(mut path) = url.path_segments_mut() {
            path.pop_if_empty().extend(segments);
        }
        url
    }
}
