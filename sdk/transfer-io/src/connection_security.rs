//! One common, per-connection security policy for storage HTTP transports.
//!
//! These are generic redirect permissions, not permission to replay writes,
//! bypass signed-URL / OAuth requirements, or broaden a provider's protocol
//! endpoint rules. Clients must keep automatic redirects disabled unless the
//! request's method, body, credentials and redirect provenance are controlled.
use reqwest::{
    header::{HeaderMap, HeaderName, AUTHORIZATION, COOKIE},
    Url,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

pub const CONNECTION_SECURITY_OPTION_KEYS: [&str; 4] = [
    "ignore_tls_certificate_errors",
    "follow_redirects",
    "allow_cross_domain_redirects",
    "allow_credential_forwarding",
];

/// Legacy storage configs validate TLS, follow only anonymous same-origin
/// generic redirects, and require explicit opt-in for the other relaxations.
/// For SSH/SFTP, the certificate-error option denotes explicit acceptance of
/// a changed remote host-key fingerprint; redirect options do not apply.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectionSecurity {
    pub ignore_tls_certificate_errors: bool,
    pub follow_redirects: bool,
    pub allow_cross_domain_redirects: bool,
    pub allow_credential_forwarding: bool,
}

impl Default for ConnectionSecurity {
    fn default() -> Self {
        Self {
            ignore_tls_certificate_errors: false,
            follow_redirects: true,
            allow_cross_domain_redirects: false,
            allow_credential_forwarding: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidConnectionSecurityOption {
    pub key: &'static str,
}
impl fmt::Display for InvalidConnectionSecurityOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never include a malformed configuration value in an error/log.
        write!(
            f,
            "invalid connection security option '{}' (expected true or false)",
            self.key
        )
    }
}
impl std::error::Error for InvalidConnectionSecurityOption {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RedirectDecision {
    Stop,
    FollowAnonymous,
    FollowWithCredentials,
}

impl RedirectDecision {
    /// Build a fresh redirect header map; do not clone the initial request.
    ///
    /// Callers explicitly name ordinary representation headers and any
    /// provider-specific ordinary credential headers. Unclassified headers
    /// are omitted. Authorization and Cookie are intrinsically credentials,
    /// as are values explicitly marked sensitive. Proxy authorization,
    /// routing/framing headers, signature-bearing URLs, bodies and provider
    /// signing are outside this helper. A redirect loop must pass only the
    /// immediately preceding request's map (never its saved original).
    pub fn headers_for_redirect(
        self,
        current: &HeaderMap,
        public_headers: &[HeaderName],
        credential_headers: &[HeaderName],
    ) -> Option<HeaderMap> {
        use RedirectDecision::*;
        if self == Stop {
            return None;
        }
        let mut result = HeaderMap::new();
        for (name, value) in current.iter() {
            if matches!(
                name.as_str(),
                "proxy-authorization"
                    | "proxy-connection"
                    | "host"
                    | "referer"
                    | "origin"
                    | "connection"
                    | "content-length"
                    | "transfer-encoding"
                    | "upgrade"
                    | "keep-alive"
                    | "te"
                    | "trailer"
            ) {
                continue;
            }
            let is_credential_name = name == AUTHORIZATION
                || name == COOKIE
                || name.as_str() == "cookie2"
                || credential_headers.contains(name);
            let keep = if is_credential_name {
                self == FollowWithCredentials
            } else {
                // An unexpected or sensitive value may not be smuggled into
                // the anonymous map by a public-header declaration.
                !value.is_sensitive() && public_headers.contains(name)
            };
            if keep {
                result.append(name.clone(), value.clone());
            }
        }
        Some(result)
    }
}

impl ConnectionSecurity {
    /// Existing storage configs use one options map containing string values.
    /// Accept only canonical booleans, not numbers, aliases or malformed input.
    pub fn from_options(
        options: &BTreeMap<String, String>,
    ) -> Result<Self, InvalidConnectionSecurityOption> {
        Self::from_lookup(|key| options.get(key).map(String::as_str))
    }

    /// Same parser for an SDK config trait without copying its options map.
    pub fn from_lookup<'a>(
        mut lookup: impl FnMut(&str) -> Option<&'a str>,
    ) -> Result<Self, InvalidConnectionSecurityOption> {
        let mut flag = |key: &'static str, default| match lookup(key) {
            None => Ok(default),
            Some("false") => Ok(false),
            Some("true") => Ok(true),
            Some(_) => Err(InvalidConnectionSecurityOption { key }),
        };
        let [tls, redirects, domains, credentials] = CONNECTION_SECURITY_OPTION_KEYS;
        let default = Self::default();
        Ok(Self {
            ignore_tls_certificate_errors: flag(tls, default.ignore_tls_certificate_errors)?,
            follow_redirects: flag(redirects, default.follow_redirects)?,
            allow_cross_domain_redirects: flag(domains, default.allow_cross_domain_redirects)?,
            allow_credential_forwarding: flag(credentials, default.allow_credential_forwarding)?,
        })
    }

    /// Save all four explicit choices using the same option names and encoding.
    pub fn write_options(self, options: &mut BTreeMap<String, String>) {
        let flags = [
            self.ignore_tls_certificate_errors,
            self.follow_redirects,
            self.allow_cross_domain_redirects,
            self.allow_credential_forwarding,
        ];
        for (key, enabled) in CONNECTION_SECURITY_OPTION_KEYS.into_iter().zip(flags) {
            options.insert(key.into(), enabled.to_string());
        }
    }

    /// Decide one *generic* redirect hop after a caller has safely resolved its
    /// Location URL. Callers must still bound hop counts, verify their protocol
    /// permits the method/body to be repeated, never re-sign a foreign endpoint,
    /// and select an appropriately scoped client. HTTPS downgrade and URL
    /// userinfo cannot be enabled by these options.
    ///
    /// FollowAnonymous = rebuild using only known non-secret headers; remove
    /// Authorization, Cookie, provider-specific credentials and other sensitive
    /// request data. A later hop cannot reattach credentials from an earlier
    /// request. FollowWithCredentials permits the *current* request's ordinary
    /// credentials only, not proxy authorization, foreign signing, userinfo,
    /// or new credential lookup. The caller must never blindly clone headers,
    /// query secrets or a login/unknown-commit body to another endpoint.
    ///
    /// An origin is scheme, normalized URL host and effective port; changing
    /// any component is an external-domain hop. An explicit credential opt-in
    /// does not impose any extra domain allowlist. External-domain credentials
    /// require an HTTPS target; same-origin HTTP remains possible when the
    /// original endpoint itself was explicitly HTTP.
    pub fn redirect_decision(self, from: &Url, to: &Url) -> RedirectDecision {
        use RedirectDecision::*;
        let web_url = |url: &Url| {
            matches!(url.scheme(), "http" | "https")
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
        };
        if !self.follow_redirects
            || !web_url(from)
            || !web_url(to)
            || (from.scheme() == "https" && to.scheme() != "https")
        {
            return Stop;
        }
        let same_origin = from.origin() == to.origin();
        if !same_origin && !self.allow_cross_domain_redirects {
            return Stop;
        }
        if self.allow_credential_forwarding && (same_origin || to.scheme() == "https") {
            FollowWithCredentials
        } else {
            FollowAnonymous
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_security_options_roundtrip_and_reject_invalid() {
        let mut options = BTreeMap::from([("unrelated".into(), "preserve".into())]);
        let default = ConnectionSecurity::default();
        assert!(default.follow_redirects);
        assert!(
            !default.ignore_tls_certificate_errors
                && !default.allow_cross_domain_redirects
                && !default.allow_credential_forwarding
        );
        assert_eq!(ConnectionSecurity::from_options(&options).unwrap(), default);
        options.insert("follow_redirects".into(), "false".into());
        assert_eq!(
            ConnectionSecurity::from_options(&options).unwrap(),
            ConnectionSecurity {
                follow_redirects: false,
                ..default
            }
        );
        for bits in 0..16 {
            let expected = ConnectionSecurity {
                ignore_tls_certificate_errors: bits & 1 != 0,
                follow_redirects: bits & 2 != 0,
                allow_cross_domain_redirects: bits & 4 != 0,
                allow_credential_forwarding: bits & 8 != 0,
            };
            expected.write_options(&mut options);
            assert_eq!(
                ConnectionSecurity::from_options(&options).unwrap(),
                expected
            );
            assert_eq!(options["unrelated"], "preserve");
        }
        for key in CONNECTION_SECURITY_OPTION_KEYS {
            for bad in ["", "1", "TRUE", "yes", " true ", "dummy-secret"] {
                options.insert(key.into(), bad.into());
                let error = ConnectionSecurity::from_options(&options).unwrap_err();
                assert_eq!(error.key, key);
                if bad == "dummy-secret" {
                    assert!(!error.to_string().contains(bad));
                }
            }
            options.insert(key.into(), "false".into());
        }
    }

    #[test]
    fn redirect_permissions_are_independent_and_default_anonymous() {
        use RedirectDecision::*;
        let source = Url::parse("https://origin.invalid/path").unwrap();
        let local = Url::parse("https://ORIGIN.invalid:443/next").unwrap();
        let external = Url::parse("https://different.invalid/next").unwrap();
        let changed_port = Url::parse("https://origin.invalid:8443/next").unwrap();
        let subdomain = Url::parse("https://other.origin.invalid/x").unwrap();
        let default = ConnectionSecurity::default();
        assert_eq!(default.redirect_decision(&source, &local), FollowAnonymous);
        for target in [&external, &changed_port, &subdomain] {
            assert_eq!(default.redirect_decision(&source, target), Stop);
        }
        for bits in 0..16 {
            let p = ConnectionSecurity {
                ignore_tls_certificate_errors: bits & 1 != 0,
                follow_redirects: bits & 2 != 0,
                allow_cross_domain_redirects: bits & 4 != 0,
                allow_credential_forwarding: bits & 8 != 0,
            };
            let same_origin = if !p.follow_redirects {
                Stop
            } else if p.allow_credential_forwarding {
                FollowWithCredentials
            } else {
                FollowAnonymous
            };
            let different_origin = if !p.allow_cross_domain_redirects {
                Stop
            } else {
                same_origin
            };
            assert_eq!(p.redirect_decision(&source, &local), same_origin);
            for target in [&external, &changed_port, &subdomain] {
                assert_eq!(p.redirect_decision(&source, target), different_origin);
            }
        }
    }

    #[test]
    fn redirect_headers_drop_credentials_and_never_revive_anonymous_hops() {
        use reqwest::header::{HeaderValue, ACCEPT, HOST, PROXY_AUTHORIZATION, REFERER};
        use RedirectDecision::*;
        let custom = HeaderName::from_static("x-fixture-token");
        let unknown = HeaderName::from_static("x-fixture-unclassified");
        let marked = HeaderName::from_static("x-fixture-sensitive");
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/octet-stream"));
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer dummy-only"));
        headers.append(COOKIE, HeaderValue::from_static("session=dummy-only"));
        headers.append(COOKIE, HeaderValue::from_static("other=dummy-only"));
        headers.insert(custom.clone(), HeaderValue::from_static("dummy-only"));
        headers.insert(unknown.clone(), HeaderValue::from_static("dummy-only"));
        let mut sensitive = HeaderValue::from_static("dummy-only");
        sensitive.set_sensitive(true);
        headers.insert(marked.clone(), sensitive);
        headers.insert(HOST, HeaderValue::from_static("origin.invalid"));
        headers.insert(PROXY_AUTHORIZATION, HeaderValue::from_static("dummy-only"));
        headers.insert(
            REFERER,
            HeaderValue::from_static("https://origin.invalid/?dummy-only"),
        );
        let public = [
            ACCEPT,
            AUTHORIZATION,
            COOKIE,
            custom.clone(),
            marked.clone(),
            HOST,
            PROXY_AUTHORIZATION,
            REFERER,
        ];
        let credentials = [custom.clone(), PROXY_AUTHORIZATION, HOST, REFERER];
        assert!(Stop
            .headers_for_redirect(&headers, &public, &credentials)
            .is_none());
        let anonymous = FollowAnonymous
            .headers_for_redirect(&headers, &public, &credentials)
            .unwrap();
        assert_eq!(anonymous.len(), 1);
        assert!(anonymous.contains_key(ACCEPT));
        let opted_in = FollowWithCredentials
            .headers_for_redirect(&headers, &public, &credentials)
            .unwrap();
        assert_eq!(opted_in.get_all(COOKIE).iter().count(), 2);
        assert!(opted_in.contains_key(AUTHORIZATION) && opted_in.contains_key(&custom));
        for forbidden in [&unknown, &marked, &HOST, &PROXY_AUTHORIZATION, &REFERER] {
            assert!(!opted_in.contains_key(forbidden));
        }
        assert_eq!(opted_in.len(), 5);
        let after_anonymous = FollowWithCredentials
            .headers_for_redirect(&anonymous, &public, &credentials)
            .unwrap();
        assert_eq!(after_anonymous.len(), 1);
        assert!(after_anonymous.contains_key(ACCEPT));
    }

    #[test]
    fn redirect_relaxations_do_not_allow_downgrade_or_url_credentials() {
        use RedirectDecision::*;
        let enabled = ConnectionSecurity {
            ignore_tls_certificate_errors: true,
            follow_redirects: true,
            allow_cross_domain_redirects: true,
            allow_credential_forwarding: true,
        };
        let source = Url::parse("https://origin.invalid/path").unwrap();
        for forbidden in [
            "http://origin.invalid/",
            "http://different.invalid/",
            "https://dummy:dummy@different.invalid/",
            "https://:dummy@different.invalid/",
            "file:///local/path",
            "ftp://different.invalid/",
        ] {
            assert_eq!(
                enabled.redirect_decision(&source, &Url::parse(forbidden).unwrap()),
                Stop
            );
        }
        let userinfo = Url::parse("https://dummy@origin.invalid/").unwrap();
        assert_eq!(enabled.redirect_decision(&userinfo, &source), Stop);
        let plain = Url::parse("http://origin.invalid/").unwrap();
        let same_plain = Url::parse("http://origin.invalid/next").unwrap();
        let different_plain = Url::parse("http://different.invalid/next").unwrap();
        assert_eq!(
            enabled.redirect_decision(&plain, &same_plain),
            FollowWithCredentials
        );
        assert_eq!(
            enabled.redirect_decision(&plain, &different_plain),
            FollowAnonymous
        );
        assert_eq!(
            enabled.redirect_decision(&plain, &source),
            FollowWithCredentials
        );
    }
}
