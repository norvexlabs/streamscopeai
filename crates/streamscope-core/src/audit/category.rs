//! Why a request failed, as its audit row says it, and what kind of failure
//! that is.
//!
//! The ONE list. Every writer of a row names its category from
//! [`ErrorCategory`], the dashboards' split and the audit filter are generated
//! from [`ErrorCategory::kind`], the end-of-request metrics read
//! [`Reason`](crate::proxy::outcome::Reason) from it, and the console's labels
//! are typed by it through the API's schema. A category added here does not
//! compile until it has a kind, a reason and a label.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

// `$name` is a `tt`: a `literal` reaches the derives wrapped, and the schema's
// would print the Rust name instead.
macro_rules! categories {
    ($($kind:ident, $of_kind:ident { $($(#[$doc:meta])* $variant:ident = $name:tt,)* })*) => {
        /// Why a request failed. The names are stored: append-only.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
        pub enum ErrorCategory {
            $($($(#[$doc])* #[serde(rename = $name)] $variant,)*)*
        }

        impl ErrorCategory {
            pub const ALL: &'static [Self] = &[$($(Self::$variant,)*)*];

            /// The stored spelling.
            pub const fn as_str(self) -> &'static str {
                match self { $($(Self::$variant => $name,)*)* }
            }

            /// The inverse of [`Self::as_str`].
            pub fn parse(name: &str) -> Option<Self> {
                match name { $($($name => Some(Self::$variant),)*)* _ => None }
            }

            /// Whose doing the failure is.
            pub const fn kind(self) -> FailureKind {
                match self { $($(Self::$variant => FailureKind::$kind,)*)* }
            }
        }

        $(
            /// The categories of one [`FailureKind`], for the API's schema: the
            /// console's own table is typed by them, so a category that moves to
            /// another kind stops its build.
            #[derive(Debug, Clone, Copy, Serialize, ToSchema)]
            pub enum $of_kind { $(#[serde(rename = $name)] $variant,)* }
        )*
    };
}

/// Whose doing a failure is, told by its category alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// The client closed the connection: a user who stopped the answer, or a
    /// client that gave up waiting.
    Stopped,
    /// The gateway refused it: a limit, a budget, no capacity, the credential
    /// or a policy.
    Refused,
    /// The request itself could not be served: malformed, or for something that
    /// does not exist.
    Invalid,
    /// A tool answered that its own work failed.
    Tool,
    /// The provider, a server or the gateway failed it.
    Failed,
}

categories! {
    Stopped, StoppedCategory {
        ClientDisconnect = "client_disconnect",
        Cancelled = "cancelled",
    }
    Refused, RefusedCategory {
        Auth = "auth",
        RateLimit = "rate_limit",
        BudgetExceeded = "budget_exceeded",
        /// No capacity at the server's pool, or no room for the request's body.
        Capacity = "capacity",
        Policy = "policy",
        EgressRefused = "egress_refused",
        PolicyBlocked = "policy_blocked",
        SsrfRefused = "ssrf_refused",
        SchemeRefused = "scheme_refused",
        UrlFilterDenied = "url_filter_denied",
        MaxUsesExceeded = "max_uses_exceeded",
        FetchMemoryBusy = "fetch_memory_busy",
        FetchMemoryExceeded = "fetch_memory_exceeded",
    }
    Invalid, InvalidCategory {
        BadRequest = "bad_request",
        ModelNotFound = "model_not_found",
        InvalidArguments = "invalid_arguments",
        InvalidUrl = "invalid_url",
    }
    Tool, ToolCategory {
        ToolError = "tool_error",
        /// A page the web tools cannot give the model: too large, of a type that is
        /// not text, or behind a check for robots.
        Oversized = "oversized",
        UnsupportedContentType = "unsupported_content_type",
        BotChallenge = "bot_challenge",
    }
    Failed, FailedCategory {
        Upstream = "upstream",
        UpstreamTruncated = "upstream_truncated",
        UpstreamError = "upstream_error",
        /// The provider's own limit, met by a web search.
        RateLimited = "rate_limited",
        TransportError = "transport_error",
        Timeout = "timeout",
        StreamError = "stream_error",
        RpcError = "rpc_error",
        InterceptFailed = "intercept_failed",
        GuardrailUnavailable = "guardrail_unavailable",
        ConfigMissing = "config_missing",
        ConfigInvalid = "config_invalid",
        Internal = "internal",
        InternalError = "internal_error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_one_category_and_reads_back() {
        let mut names: Vec<_> = ErrorCategory::ALL.iter().map(|c| c.as_str()).collect();
        for c in ErrorCategory::ALL {
            assert_eq!(ErrorCategory::parse(c.as_str()), Some(*c));
            assert_eq!(serde_json::to_value(c).unwrap(), c.as_str(), "stored and sent alike");
            assert!(c.as_str().bytes().all(|b| b.is_ascii_lowercase() || b == b'_'), "spliced into SQL as it is");
        }
        let schema = serde_json::to_value(<ErrorCategory as utoipa::PartialSchema>::schema()).unwrap();
        assert_eq!(schema["enum"], serde_json::json!(names), "the console is typed by the stored names");
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), ErrorCategory::ALL.len());
        assert_eq!(ErrorCategory::parse("_any"), None);
    }
}
