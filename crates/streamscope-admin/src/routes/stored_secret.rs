//! A stored secret stays with the host it was entered for.
//!
//! Secrets are write-only: no one reads one back. An address change that kept
//! the secret would undo that, since whoever may edit the address could send it
//! to a host of their own. Every write that moves the address a stored secret is
//! sent to therefore goes through [`require_reentry`]. The columns holding a
//! secret, each with its address, are listed in `test_schema_shape.py`, which
//! fails on one that is not.

use streamscope_core::mcp::oauth_http::stays_home;

use super::{ApiError, ApiErrorCode};

/// Refuse a new address on a host none of `homes` is on, unless the write brings
/// the secret again (`restated`) or none is stored.
///
/// `homes` are the addresses the secret is already sent to. One that does not
/// parse is no one's home.
pub(crate) fn require_reentry<'a>(
    homes: impl IntoIterator<Item = &'a str>,
    new: &str,
    has_secret: bool,
    restated: bool,
) -> Result<(), ApiError> {
    if !has_secret || restated {
        return Ok(());
    }
    let new = url::Url::parse(new).ok();
    let home = new.as_ref().is_some_and(|new| {
        homes.into_iter().filter_map(|h| url::Url::parse(h).ok()).any(|h| stays_home(&h, new))
    });
    if home {
        return Ok(());
    }
    Err(ApiError::bad_request(
        "This address is on another host. A stored credential stays with the host it was entered for: \
         enter it again to use it with this address.",
    )
    .code(ApiErrorCode::StoredSecretReentryRequired))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stored_secret_moves_only_when_it_is_entered_again() {
        let homes = ["https://a.example/v1", "http://gpu-1:8000"];
        let check = |new: &str, has: bool, again: bool| require_reentry(homes, new, has, again).is_ok();
        for new in ["https://a.example/v2", "http://gpu-1:8000/v1"] {
            assert!(check(new, true, false), "{new}");
        }
        for new in ["https://b.example/v1", "http://a.example/v1", "http://gpu-1:9000", "http://gpu-2:8000", "", "not a url"] {
            assert!(!check(new, true, false), "{new}");
            assert!(check(new, true, true), "{new}: entered again");
            assert!(check(new, false, false), "{new}: nothing stored");
        }
    }
}
