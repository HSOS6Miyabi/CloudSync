//! Header evidence for an already-authorized byte response. The caller owns
//! HTTP status, version/ETag, credential routing, response framing and body
//! verification; these borrowed comparisons do not admit an object.
use anyhow::{ensure,Result};
use reqwest::header::{self,HeaderMap,HeaderName};

/// Existing strict single-value text-header contract. The diagnostic is
/// fixed by the caller; no header value (which can be a signed URL) is logged.
#[inline]
#[doc(hidden)]
pub fn single_header_text<'a>(headers:&'a HeaderMap,name:HeaderName,duplicate:&'static str)->Result<Option<&'a str>>{
    let mut values=headers.get_all(name).iter();
    let value=values.next().map(|v|v.to_str()).transpose()?;
    ensure!(values.next().is_none(),duplicate);
    Ok(value)
}
/// Expected None means ordinary full body with no Content-Range field.
/// Some requires precisely one literal ASCII interval with exact total.
#[inline]
#[doc(hidden)]
pub fn raw_content_range_matches(headers:&HeaderMap,expected:Option<&str>)->bool{
    let mut ranges=headers.get_all(header::CONTENT_RANGE).iter();
    match expected{
        Some(want)=>ranges.next().is_some_and(|v|v==want)&&ranges.next().is_none(),
        None=>ranges.next().is_none(),
    }
}
/// Existing generic/Drive policy: absent or every value exactly identity.
/// OneDrive's stricter single case-insensitive value uses single_header_text
/// and retains that distinct acceptance; neither may accept transformed bytes.
#[inline]
#[doc(hidden)]
pub fn raw_identity_encoding(headers:&HeaderMap)->bool{
    headers.get_all(header::CONTENT_ENCODING).iter().all(|v|v=="identity")
}
/// Optional explicit length for the generic parallel range reader. Repeated,
/// malformed or incorrect declarations fail. The full-body adapter can retain
/// its own response-derived framing evidence; do not substitute this for EOF.
#[inline]
pub(crate) fn raw_optional_content_length(headers:&HeaderMap,expected:u64)->bool{
    let mut lengths=headers.get_all(header::CONTENT_LENGTH).iter();
    match lengths.next(){
        None=>true,
        Some(v)=>v.to_str().ok().and_then(|s|s.parse::<u64>().ok())==Some(expected)&&lengths.next().is_none(),
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use reqwest::header::HeaderValue;
    #[test]
    fn raw_range_requires_absence_or_one_exact_interval(){
        let mut h=HeaderMap::new();
        assert!(raw_content_range_matches(&h,None));assert!(!raw_content_range_matches(&h,Some("bytes 2-4/6")));
        h.append(header::CONTENT_RANGE,HeaderValue::from_static("bytes 2-4/6"));
        assert!(!raw_content_range_matches(&h,None));assert!(raw_content_range_matches(&h,Some("bytes 2-4/6")));
        assert!(!raw_content_range_matches(&h,Some("bytes 2-4/7")));
        h.append(header::CONTENT_RANGE,HeaderValue::from_static("bytes 2-4/6"));
        assert!(!raw_content_range_matches(&h,Some("bytes 2-4/6")));
    }
    #[test]
    fn raw_encoding_retains_both_legacy_contracts(){
        let mut h=HeaderMap::new();assert!(raw_identity_encoding(&h));
        h.append(header::CONTENT_ENCODING,HeaderValue::from_static("identity"));assert!(raw_identity_encoding(&h));
        h.append(header::CONTENT_ENCODING,HeaderValue::from_static("identity"));assert!(raw_identity_encoding(&h));
        assert_eq!(single_header_text(&h,header::CONTENT_ENCODING,"duplicate header").unwrap_err().to_string(),"duplicate header");
        h.insert(header::CONTENT_ENCODING,HeaderValue::from_static("IDENTITY"));assert!(!raw_identity_encoding(&h));
        assert!(single_header_text(&h,header::CONTENT_ENCODING,"duplicate header").unwrap().unwrap().eq_ignore_ascii_case("identity"));
        h.insert(header::CONTENT_ENCODING,HeaderValue::from_static("gzip"));assert!(!raw_identity_encoding(&h));
    }
    #[test]
    fn raw_length_is_optional_but_never_ambiguous(){
        let mut h=HeaderMap::new();assert!(raw_optional_content_length(&h,3));
        h.append(header::CONTENT_LENGTH,HeaderValue::from_static("3"));assert!(raw_optional_content_length(&h,3));assert!(!raw_optional_content_length(&h,4));
        h.append(header::CONTENT_LENGTH,HeaderValue::from_static("3"));assert!(!raw_optional_content_length(&h,3));
        h.insert(header::CONTENT_LENGTH,HeaderValue::from_static("3, 3"));assert!(!raw_optional_content_length(&h,3));
    }
}
