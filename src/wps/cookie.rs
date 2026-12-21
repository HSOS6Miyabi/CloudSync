//! Cookie header parsing and rotation for WPS sessions.
//!
//! WPS does not return session credentials in the refresh response body. They
//! arrive as a set of `Set-Cookie` headers, sometimes with path-scoped names and
//! deletions (`rtk_s` is sent as an empty value with `Max-Age=0`). The native
//! client keeps a cookie jar; CloudSync stores the flattened cookie header in
//! the workspace state. These helpers implement that jar's merge semantics
//! without logging values.

pub fn pairs(header: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for item in header.split(';') {
        let Some((name, value)) = item.trim().split_once('=') else { continue };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let value = value.trim();
        if let Some(existing) = out.iter_mut().find(|(key, _)| key == name) {
            existing.1 = value.to_owned();
        } else {
            out.push((name.to_owned(), value.to_owned()));
        }
    }
    out
}

pub fn value(header: &str, name: &str) -> Option<String> {
    pairs(header).into_iter().find(|(key, _)| key == name).map(|(_, value)| value)
}

fn set_cookie_directive<'a>(tail: &'a str, name: &str) -> Option<&'a str> {
    tail.split(';').find_map(|part| {
        let (key, value) = part.trim().split_once('=')?;
        key.trim().eq_ignore_ascii_case(name).then_some(value.trim())
    })
}

/// Merge WPS `Set-Cookie` response headers into a flattened cookie header.
///
/// Returns the possibly rewritten header and whether any stored value changed.
/// Attribute-only differences and identical values do not rewrite the cookie,
/// avoiding needless state writes on servers that resend stable TTL cookies.
/// A `Max-Age` of zero (or a negative/expired value), or an empty value with a
/// deletion directive, removes the cookie.
pub fn merge_set_cookies(existing: &str, headers: &[String]) -> (String, bool) {
    let mut current = pairs(existing);
    let mut changed = false;
    for raw in headers {
        let Some((head, tail)) = raw.split_once(';') else {
            // A bare name=value has no attributes; treat it like a normal
            // update unless empty.
            let Some((name, value)) = raw.trim().split_once('=') else { continue };
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            changed |= upsert(&mut current, name, value.trim());
            continue;
        };
        let Some((name, value)) = head.trim().split_once('=') else { continue };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let value = value.trim();
        let max_age = set_cookie_directive(tail, "max-age").and_then(|v| v.parse::<i64>().ok());
        let expired = tail.split(';').any(|part| {
            let Some((key, val)) = part.trim().split_once('=') else { return false };
            key.trim().eq_ignore_ascii_case("expires")
                && val.trim().eq_ignore_ascii_case("Thu, 01 Jan 1970 00:00:00 GMT")
        });
        let delete = !value.is_empty() && max_age.is_some_and(|n| n <= 0)
            || value.is_empty() && (max_age.is_some_and(|n| n <= 0) || expired)
            || value.is_empty() && max_age.is_none() && tail.to_ascii_lowercase().contains("max-age=0");
        if delete {
            if let Some(index) = current.iter().position(|(key, _)| key == name) {
                current.remove(index);
                changed = true;
            }
            continue;
        }
        if value.is_empty() && max_age.is_none() {
            // Some successful responses use an empty cookie value only to
            // delete it. An unconditional empty value without attributes is
            // ambiguous; removing avoids sending an unusable credential.
            if let Some(index) = current.iter().position(|(key, _)| key == name) {
                current.remove(index);
                changed = true;
            }
            continue;
        }
        changed |= upsert(&mut current, name, value);
    }
    if !changed {
        return (existing.to_owned(), false);
    }
    let header = current
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; ");
    (header, true)
}

fn upsert(current: &mut Vec<(String, String)>, name: &str, value: &str) -> bool {
    if let Some(entry) = current.iter_mut().find(|(key, _)| key == name) {
        if entry.1 == value {
            return false;
        }
        entry.1 = value.to_owned();
        return true;
    }
    current.push((name.to_owned(), value.to_owned()));
    true
}

/// Renewal timing advertised by the cookie values, in seconds. WPS writes TTL
/// values (not absolute timestamps); `nexp` is preferred, then `exp`.
pub fn advertised_ttl_secs(header: &str) -> Option<u64> {
    for name in ["nexp", "exp"] {
        if let Some(seconds) = value(header, name).and_then(|v| v.trim().parse::<u64>().ok()) {
            if seconds > 0 {
                return Some(seconds);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attribute_only_responses_do_not_rewrite_header() {
        let original = "wps_sid=abc; exp=64800; nexp=64800";
        let (merged, changed) = merge_set_cookies(
            original,
            &[
                "exp=64800; Path=/; Domain=wps.cn; Max-Age=64800; Secure; HttpOnly".into(),
                "nexp=64800; Path=/; Domain=wps.cn; Max-Age=64800; Secure".into(),
            ],
        );
        assert!(!changed);
        assert_eq!(merged, original);
    }

    #[test]
    fn rotation_addition_and_deletion_are_applied() {
        let original = "wps_sid=abc; kso_sid=old; cv=oldcv; rtk=oldrtk; rtk_s=legacy; nexp=64800";
        let headers = vec![
            "wps_sid=abc; Path=/; Domain=wps.cn; Max-Age=31536000; HttpOnly".to_string(),
            "kso_sid=new; Path=/; Domain=wps.cn; Max-Age=31536000; HttpOnly".to_string(),
            "cv=newcv; Path=/; Domain=wps.cn; Max-Age=31536000".to_string(),
            "rtk=newrtk; Path=/passport/secure; Domain=wps.cn; Max-Age=31536000; HttpOnly".to_string(),
            "itk=newitk; Path=/passport; Domain=account.wps.cn; Max-Age=31536000; HttpOnly".to_string(),
            "rtk_p=newrtkp; Path=/passport/secure; Domain=account.wps.cn; Max-Age=31536000; HttpOnly".to_string(),
            "rtk_s=; Path=/; Domain=wps.cn; Max-Age=0".to_string(),
            "nexp=129600; Path=/; Domain=wps.cn; Max-Age=129600".to_string(),
        ];
        let (merged, changed) = merge_set_cookies(original, &headers);
        assert!(changed);
        assert_eq!(value(&merged, "wps_sid").as_deref(), Some("abc"));
        assert_eq!(value(&merged, "kso_sid").as_deref(), Some("new"));
        assert_eq!(value(&merged, "cv").as_deref(), Some("newcv"));
        assert_eq!(value(&merged, "rtk").as_deref(), Some("newrtk"));
        assert_eq!(value(&merged, "itk").as_deref(), Some("newitk"));
        assert_eq!(value(&merged, "rtk_p").as_deref(), Some("newrtkp"));
        assert!(value(&merged, "rtk_s").is_none());
        assert_eq!(advertised_ttl_secs(&merged), Some(129600));
        // Stable identities stay at original order/prefix.
        assert!(merged.starts_with("wps_sid=abc; kso_sid=new; cv=newcv; rtk=newrtk;"));
    }

    #[test]
    fn malformed_entries_are_ignored_and_ttl_comes_from_values() {
        let (merged, changed) = merge_set_cookies("a=1", &["bad".into(), "=x; Path=/".into(), "b=2; Max-Age=-1".into()]);
        assert!(!changed);
        assert_eq!(merged, "a=1");
        assert_eq!(advertised_ttl_secs("exp=64800; nexp=129600"), Some(129600));
        assert_eq!(advertised_ttl_secs("exp=bad; nexp=0"), None);
    }
}
