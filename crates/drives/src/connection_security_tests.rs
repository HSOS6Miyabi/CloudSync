//! Real owned-loopback test contract for the provider adapters. Enabled only
//! by explicit ignored test invocation; never changes the machine trust store.
use cloudsync_transfer_io::connection_security::ConnectionSecurity;
use serde_json::Value;
use std::{fs, path::PathBuf};
use reqwest::{Certificate, Url};

pub(crate) const DUMMY_TOKEN: &str = "OWNED-CONNECTION-TEST-DUMMY";
pub(crate) const DUMMY_COOKIE: &str = "owned_test=synthetic";

pub(crate) struct OwnedFixture {
    pub(crate) origin: String,
    ca: PathBuf,
    events: PathBuf,
}

impl OwnedFixture {
    pub(crate) fn from_environment() -> Self {
        let origin = std::env::var("CLOUDSYNC_DRIVES_TLS_ORIGIN").expect("owned TLS fixture origin");
        let url = Url::parse(&origin).expect("valid loopback origin");
        assert!(url.scheme() == "https" && url.host_str() == Some("127.0.0.1")
            && url.port().is_some() && url.path() == "/" && url.query().is_none()
            && url.fragment().is_none() && url.username().is_empty() && url.password().is_none());
        Self {
            origin: origin.trim_end_matches('/').to_owned(),
            ca: std::env::var_os("CLOUDSYNC_DRIVES_TLS_CA").expect("owned TLS CA").into(),
            events: std::env::var_os("CLOUDSYNC_DRIVES_TLS_EVENTS").expect("owned TLS events").into(),
        }
    }

    pub(crate) fn certificate(&self) -> Certificate {
        Certificate::from_pem(&fs::read(&self.ca).expect("fixture CA file")).expect("fixture CA")
    }

    fn records(&self) -> Vec<Value> {
        match fs::read_to_string(&self.events) {
            Ok(s) => s.lines().map(|line| serde_json::from_str(line).expect("fixture receipt")).collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => panic!("read owned fixture events: {e}"),
        }
    }

    pub(crate) fn checked_case(
        &self, label: &str, expected_success: bool,
        expected: &[(&str, &str, bool, bool)], run: impl FnOnce() -> bool,
    ) {
        let initial = self.records().len();
        assert_eq!(run(), expected_success, "unexpected outcome: {label}");
        let records = self.records();
        assert_eq!(records.len() - initial, expected.len(), "request count: {label}");
        for (record, (origin, path, auth, cookie)) in records[initial..].iter().zip(expected.iter().copied()) {
            assert_eq!(record["origin"].as_str(), Some(origin), "origin: {label}");
            assert_eq!(record["path"].as_str(), Some(path), "path: {label}");
            for (header, present) in [("Authorization", auth), ("Cookie", cookie)] {
                assert_eq!(record["credentials"][header]["present"].as_bool(), Some(present), "{header} presence: {label}");
                assert_eq!(record["credentials"][header]["dummy_match"].as_bool(), Some(present), "{header} marker: {label}");
            }
        }
    }

    /// Exercise the actual driver send/retry path for each read and write.
    /// Both endpoints have the same independently generated test CA; the
    /// explicitly untrusted attempt must fail without an HTTP request.
    pub(crate) fn generic_matrix(
        &self,
        mut run: impl FnMut(ConnectionSecurity, bool, bool, &str) -> bool,
    ) {
        let safe = ConnectionSecurity::default();
        self.checked_case("strict untrusted TLS", false, &[], || run(safe, false, false, "/target"));
        let ignore = ConnectionSecurity { ignore_tls_certificate_errors: true, ..safe };
        self.checked_case("explicit ignore TLS", true, &[("a", "/target", true, true)],
            || run(ignore, false, false, "/target"));
        for bits in 0..8 {
            let follow = bits & 1 != 0;
            let cross = bits & 2 != 0;
            let forward = bits & 4 != 0;
            let policy = ConnectionSecurity {
                follow_redirects: follow,
                allow_cross_domain_redirects: cross,
                allow_credential_forwarding: forward,
                ..safe
            };
            let mut same = vec![("a", "/same", true, true)];
            if follow { same.push(("a", "/target", forward, forward)); }
            self.checked_case(&format!("same {bits}"), follow, &same,
                || run(policy, true, false, "/same"));
            let mut other = vec![("a", "/cross", true, true)];
            if follow && cross { other.push(("b", "/target", forward, forward)); }
            self.checked_case(&format!("cross {bits}"), follow && cross, &other,
                || run(policy, true, false, "/cross"));
            let mut chain = vec![("a", "/chain", true, true)];
            if follow && cross {
                chain.push(("b", "/back", forward, forward));
                chain.push(("a", "/target", forward, forward));
            }
            self.checked_case(&format!("chain {bits}"), follow && cross, &chain,
                || run(policy, true, false, "/chain"));
        }
        let all = ConnectionSecurity {
            allow_cross_domain_redirects: true,
            allow_credential_forwarding: true,
            ..safe
        };
        for path in ["/downgrade", "/userinfo", "/unknown-write"] {
            self.checked_case(path, false, &[("a", path, true, true)],
                || run(all, true, path == "/unknown-write", path));
        }
        // Redirected 401/404/429 must not rebuild an original credentialed
        // request, refresh the account, or be accepted as missing-item proof.
        for (start, target) in [
            ("/redirect-401", "/unauthorized"),
            ("/redirect-404", "/missing"),
            ("/redirect-429", "/throttled"),
        ] {
            self.checked_case(start, false, &[("a", start, true, true), ("a", target, false, false)],
                || run(safe, true, false, start));
        }
    }
}
