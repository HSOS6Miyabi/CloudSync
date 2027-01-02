//! RFC 4331 properties on exactly one configured WebDAV collection.
use super::EmptyCollection;
use anyhow::{anyhow, bail, ensure, Context, Result};
use reqwest013::{Method, Url};
use xml::reader::{ParserConfig2, XmlEvent};

const MAX_XML: usize = 128 * 1024;
const BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:quota-used-bytes/><D:quota-available-bytes/></D:prop></D:propfind>"#;

fn transport(e: reqwest013::Error) -> anyhow::Error {
    if e.is_timeout() {
        anyhow!("quota-timeout")
    } else {
        anyhow!("quota-connection-failed")
    }
}

impl EmptyCollection {
    pub(in crate::remote_store) async fn quota(&self) -> Result<Option<(u64, u64)>> {
        let mut url = self.base.clone();
        if !url.path().ends_with('/') {
            url.path_segments_mut()
                .map_err(|_| anyhow!("quota-config-invalid"))?
                .push("");
        }
        let mut response = self
            .request(Method::from_bytes(b"PROPFIND").unwrap(), url.clone())
            .await
            .map_err(|_| anyhow!("quota-connection-failed"))?
            .header("Depth", "0")
            .header("Content-Type", "application/xml; charset=utf-8")
            .body(BODY)
            .send()
            .await
            .map_err(transport)?;
        // Do not call observe(): its ordinary CLI event would corrupt the JSON reply.
        ensure!(
            self.plan.preview_response_version_ok(response.version()),
            "quota-connection-failed"
        );
        match response.status().as_u16() {
            207 => {}
            401 | 403 => bail!("quota-access-denied"),
            405 | 501 => return Ok(None),
            408 | 504 => bail!("quota-timeout"),
            _ => bail!("quota-connection-failed"),
        }
        ensure!(
            response.content_length().unwrap_or(0) <= MAX_XML as u64,
            "quota-invalid"
        );
        let mut xml = Vec::new();
        while let Some(part) = response.chunk().await.map_err(transport)? {
            ensure!(part.len() <= MAX_XML - xml.len(), "quota-invalid");
            xml.extend_from_slice(&part);
        }
        parse(&xml, &url)
    }
}

fn parse(bytes: &[u8], url: &Url) -> Result<Option<(u64, u64)>> {
    let source = std::str::from_utf8(bytes).map_err(|_| anyhow!("quota-invalid"))?;
    ensure!(!source.contains("<!DOCTYPE"), "quota-invalid");
    let parser = ParserConfig2::new()
        .max_attributes(64)
        .max_name_length(1024)
        .max_attribute_length(8192)
        .max_data_length(MAX_XML)
        .create_reader(bytes);
    let mut path = Vec::<String>::new();
    let mut text = String::new();
    let (mut response, mut href) = (false, false);
    let mut status = None;
    let mut props: [Option<String>; 2] = [None, None];
    let mut values: [Option<u64>; 2] = [None, None];
    let mut unsupported = false;
    for event in parser {
        match event.map_err(|_| anyhow!("quota-invalid"))? {
            XmlEvent::StartElement { name, .. } => {
                ensure!(path.len() < 24, "quota-invalid");
                let key = if name.namespace.as_deref() == Some("DAV:") {
                    name.local_name
                } else {
                    String::new()
                };
                if path.is_empty() {
                    ensure!(key == "multistatus", "quota-invalid");
                }
                if path.len() == 1 && key == "response" {
                    ensure!(!response, "quota-invalid");
                    response = true;
                }
                if path.len() == 2 && path[1] == "response" && key == "propstat" {
                    status = None;
                    props = [None, None];
                }
                if path.last().is_some_and(|s| {
                    matches!(
                        s.as_str(),
                        "quota-used-bytes" | "quota-available-bytes" | "href" | "status"
                    )
                }) {
                    bail!("quota-invalid");
                }
                text.clear();
                path.push(key);
            }
            XmlEvent::Characters(s) | XmlEvent::CData(s) => text.push_str(&s),
            XmlEvent::EndElement { .. } => {
                let key = path.pop().context("quota-invalid")?;
                if path.get(1).is_none_or(|k| k != "response") {
                    continue;
                }
                let t = text.trim();
                match (path.len(), key.as_str()) {
                    (2, "href") => {
                        let target = url.join(t).map_err(|_| anyhow!("quota-invalid"))?;
                        ensure!(
                            !href
                                && !t.is_empty()
                                && target.origin() == url.origin()
                                && target.query().is_none()
                                && target.fragment().is_none()
                                && target.path().trim_end_matches('/')
                                    == url.path().trim_end_matches('/'),
                            "quota-invalid"
                        );
                        href = true;
                    }
                    (3, "status") if path[2] == "propstat" => {
                        let mut pieces = t.split_ascii_whitespace();
                        ensure!(
                            pieces.next().is_some_and(|s| s.starts_with("HTTP/"))
                                && status.is_none(),
                            "quota-invalid"
                        );
                        status = Some(
                            pieces
                                .next()
                                .and_then(|s| s.parse::<u16>().ok())
                                .context("quota-invalid")?,
                        );
                    }
                    (4, "quota-used-bytes" | "quota-available-bytes")
                        if path[2] == "propstat" && path[3] == "prop" =>
                    {
                        let i = usize::from(key == "quota-available-bytes");
                        ensure!(props[i].replace(t.to_owned()).is_none(), "quota-invalid");
                    }
                    (2, "propstat") if props.iter().any(Option::is_some) => match status {
                        Some(200) => {
                            for (v, p) in values.iter_mut().zip(&props) {
                                if let Some(raw) = p {
                                    ensure!(
                                        raw.bytes().all(|b| b.is_ascii_digit()),
                                        "quota-invalid"
                                    );
                                    let number =
                                        raw.parse::<u64>().map_err(|_| anyhow!("quota-invalid"))?;
                                    ensure!(v.replace(number).is_none(), "quota-invalid");
                                }
                            }
                        }
                        Some(401 | 403) => bail!("quota-access-denied"),
                        Some(404 | 405 | 501) => unsupported = true,
                        _ => bail!("quota-invalid"),
                    },
                    _ => {}
                }
            }
            _ => {}
        }
    }
    ensure!(response && href, "quota-invalid");
    match values {
        [Some(used), Some(free)] => {
            ensure!(
                !unsupported && used.checked_add(free).is_some(),
                "quota-invalid"
            );
            Ok(Some((used, free)))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn webdav_quota_only_accepts_exact_collection_and_successful_dav_properties() {
        let url = Url::parse("https://example.test/dav/files/").unwrap();
        let reply = r#"<multistatus xmlns="DAV:"><response><href>/dav/files/</href><propstat><prop><quota-used-bytes>12</quota-used-bytes><quota-available-bytes>0</quota-available-bytes></prop><status>HTTP/1.1 200 OK</status></propstat></response></multistatus>"#;
        let check = |s: &str| parse(s.as_bytes(), &url);
        assert_eq!(check(reply).unwrap(), Some((12, 0)));
        assert_eq!(
            check(&reply.replace("200 OK", "404 Not Found")).unwrap(),
            None
        );
        for bad in [
            reply.replace("200 OK", "403 Forbidden"),
            reply.replace("12", "12.5"),
            reply.replace("files/", "other/"),
            reply.replace("DAV:", "other:"),
            reply.replace("12", "18446744073709551616"),
        ] {
            assert!(check(&bad).is_err());
        }
    }
}
