// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The grammar of an `oauth:` registration's consent binding. The grant itself (consent, the
//! token exchange, refresh and revocation) is core's custody (`CONNECT`, IF 12.12); the plane keeps only
//! the check that the strings an operator wrote are ones core can bind.

/// Exact strings approved during consent. Callback and token response processing must use the
/// same values, including trailing slashes; URL normalization does not establish equivalence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizationBinding {
    /// Authorization server issuer.
    pub issuer: String,
    /// Upstream resource indicator; not an arbitrary URL supplied by the callback.
    pub resource: String,
    /// Registered redirect URI.
    pub redirect_uri: String,
    /// Client identifier at the upstream authorization server.
    pub client_id: String,
}

pub(crate) fn valid_binding(binding: &AuthorizationBinding) -> bool {
    fn secure_url(value: &str, redirect: bool) -> bool {
        let Ok(url) = url::Url::parse(value) else {
            return false;
        };
        url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && (url.scheme() == "https"
                || (redirect
                    && url.scheme() == "http"
                    && matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"))))
    }
    !binding.client_id.is_empty()
        && secure_url(&binding.issuer, false)
        && url::Url::parse(&binding.issuer).is_ok_and(|url| url.query().is_none())
        && secure_url(&binding.resource, false)
        && secure_url(&binding.redirect_uri, true)
}

/// RFC 6749 scope-token, with no whitespace, quote, backslash or non-ASCII byte.
pub(crate) fn valid_scope(scope: &str) -> bool {
    !scope.is_empty()
        && scope
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
}
