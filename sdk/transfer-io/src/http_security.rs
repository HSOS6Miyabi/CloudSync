//! Explicit per-hop HTTP transport policy shared by the two reqwest versions.
//! Callers use clients without default credentials, cookie storage, automatic
//! redirects or retries. Provider-owned signed and mutation routes may impose
//! stricter redirect rules; this API does not authorize replay or re-signing.
use crate::connection_security::{ConnectionSecurity, RedirectDecision};
use reqwest::{
    header::{HeaderMap, HeaderName, LOCATION},
    Method, Request, Response, Url,
};

pub const MAX_REDIRECT_HOPS: usize = 10;

/// The ordinary representation headers known to be portable across a read hop.
/// Unknown and credential headers are handled by the shared typed policy.
fn public_headers() -> [HeaderName; 12] {
    use reqwest::header::*;
    [
        ACCEPT,
        ACCEPT_ENCODING,
        ACCEPT_LANGUAGE,
        USER_AGENT,
        RANGE,
        IF_MATCH,
        IF_NONE_MATCH,
        IF_MODIFIED_SINCE,
        IF_UNMODIFIED_SINCE,
        IF_RANGE,
        CONTENT_TYPE,
        HeaderName::from_static("depth"),
    ]
}

pub fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

pub struct RedirectHop {
    pub url: Url,
    pub headers: HeaderMap,
}

/// Compute a new ordinary read hop, never copying the original request URL,
/// method/body or headers. The caller controls whether the read is replayable.
/// Use only the current attempt's header map and response's single Location.
pub fn redirect_hop(
    policy: ConnectionSecurity,
    current_url: &Url,
    current_headers: &HeaderMap,
    response_headers: &HeaderMap,
    credential_headers: &[HeaderName],
    completed_hops: usize,
) -> Option<RedirectHop> {
    if completed_hops >= MAX_REDIRECT_HOPS {
        return None;
    }
    let mut locations = response_headers.get_all(LOCATION).iter();
    let location = locations.next()?.to_str().ok()?;
    if locations.next().is_some() || location.trim() != location
        || location.is_empty() || location.starts_with('#')
    {
        return None;
    }
    let mut target = current_url.join(location).ok()?;
    target.set_fragment(None);
    if &target == current_url || target.query().is_some() && !location.contains('?') {
        // Never inherit an implicit query (possibly containing a credential)
        // or issue a fragment-only request to exactly the same URL.
        return None;
    }
    let decision = policy.redirect_decision(current_url, &target);
    if decision == RedirectDecision::Stop {
        return None;
    }
    let headers = decision.headers_for_redirect(
        current_headers,
        &public_headers(),
        credential_headers,
    )?;
    Some(RedirectHop { url: target, headers })
}

/// Apply the shared rules at construction, not on a global mutable client.
/// Credentials must be on explicit requests: adding a default auth header or
/// a cookie jar to this builder would bypass per-hop credential stripping.
pub fn reqwest12_builder(policy: ConnectionSecurity) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .retry(reqwest::retry::never())
        .danger_accept_invalid_certs(policy.ignore_tls_certificate_errors)
}

/// Execute an ordinary read exactly once per permitted hop. A denied
/// redirect is returned to the caller as the original 3xx, not a success.
/// Nonread or body-bearing requests are sent once and never redirected.
/// This function is not a provider signed-URL handoff or commit retry path.
pub async fn send_read12(
    client: &reqwest::Client,
    request: Request,
    policy: ConnectionSecurity,
    credential_headers: &[HeaderName],
) -> Result<Response, reqwest::Error> {
    send_read12_with_redirect_observation(client, request, policy, credential_headers)
        .await
        .map(|(response, _)| response)
}

/// The boolean means a recognized 3xx was observed (even if policy declined
/// it). Callers must never refresh auth or restart the original credentialed
/// request after an anonymous hop; errors also must not cause such replay.
pub async fn send_read12_with_redirect_observation(
    client: &reqwest::Client,
    request: Request,
    policy: ConnectionSecurity,
    credential_headers: &[HeaderName],
) -> Result<(Response, bool), reqwest::Error> {
    let mut observed = false;
    let reply = send_read12_observed(client,request,policy,credential_headers,&mut observed).await?;
    Ok((reply,observed))
}

/// Observe redirects even when the next hop fails at the transport. A caller
/// may qualify its original first-hop retry policy using this bit but must
/// never restart a credentialed request after any recognized redirect.
pub async fn send_read12_observed(
    client: &reqwest::Client,
    mut request: Request,
    policy: ConnectionSecurity,
    credential_headers: &[HeaderName],
    observed: &mut bool,
) -> Result<Response, reqwest::Error> {
    let read = matches!(request.method().as_str(), "GET" | "HEAD" | "OPTIONS")
        && request.body().is_none_or(|body| body.as_bytes().is_some_and(|b| b.is_empty()));
    let mut completed_hops = 0;
    loop {
        let current = request.url().clone();
        let current_headers = read.then(|| request.headers().clone());
        let method = request.method().clone();
        let version = request.version();
        let timeout = request.timeout().copied();
        let response = client.execute(request).await?;
        let status = response.status().as_u16();
        if !is_redirect_status(status) {
            return Ok(response);
        }
        *observed = true;
        // 303 changes the semantics of a non-GET/HEAD request. Do not
        // transform OPTIONS into GET or replay any ambiguous request body.
        if !read || (status == 303 && method == Method::OPTIONS) {
            return Ok(response);
        }
        let Some(hop) = redirect_hop(
            policy,
            &current,
            current_headers.as_ref().expect("read has headers"),
            response.headers(),
            credential_headers,
            completed_hops,
        ) else {
            return Ok(response);
        };
        drop(response);
        let mut next = client.request(method, hop.url).version(version).headers(hop.headers);
        if let Some(timeout) = timeout {
            next = next.timeout(timeout);
        }
        request = next.build()?;
        completed_hops += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{AUTHORIZATION, COOKIE, HeaderValue};

    #[test]
    fn ordinary_read_hop_keeps_current_not_initial_credentials() {
        let mut current = HeaderMap::new();
        current.insert(AUTHORIZATION, "Bearer owned-dummy".parse().unwrap());
        current.insert(COOKIE, "a=owned-dummy".parse().unwrap());
        let custom = HeaderName::from_static("x-owned-test-credential");
        current.insert(custom.clone(), HeaderValue::from_static("dummy"));
        current.insert(reqwest::header::RANGE, HeaderValue::from_static("bytes=1-2"));
        let a = Url::parse("https://alpha.invalid:999/a?q=secret").unwrap();
        let cross = ConnectionSecurity {
            allow_cross_domain_redirects: true, ..ConnectionSecurity::default()
        };
        let mut resp = HeaderMap::new();
        resp.insert(LOCATION, HeaderValue::from_static("https://beta.invalid/b"));
        let hop = redirect_hop(cross, &a, &current, &resp, std::slice::from_ref(&custom), 0).unwrap();
        assert_eq!(hop.headers.len(), 1);
        assert!(hop.url.query().is_none());
        resp.insert(LOCATION, HeaderValue::from_static("https://alpha.invalid:999/target"));
        let opt_in = ConnectionSecurity { allow_credential_forwarding: true, ..cross };
        let next = redirect_hop(opt_in, &hop.url, &hop.headers, &resp, &[custom], 1).unwrap();
        assert_eq!(next.headers.len(), 1, "must not revive original credentials");
    }

    #[test]
    fn no_ambiguous_or_over_budget_location() {
        let a = Url::parse("https://alpha.invalid/source").unwrap();
        let policy = ConnectionSecurity::default();
        let current = HeaderMap::new();
        let mut resp = HeaderMap::new();
        resp.insert(LOCATION, HeaderValue::from_static("/target"));
        assert!(redirect_hop(policy, &a, &current, &resp, &[], MAX_REDIRECT_HOPS).is_none());
        resp.append(LOCATION, HeaderValue::from_static("/second"));
        assert!(redirect_hop(policy, &a, &current, &resp, &[], 0).is_none());
    }
}
