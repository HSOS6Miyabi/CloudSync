//! Drive's change log is scoped to a user or a shared drive, not a folder.
//! Use it only to wake up reconciliation. In particular, a removal can also
//! indicate loss of access and cannot authorize a local delete.
use super::{
    http::{json, send, Client},
    Scope,
};
use anyhow::{bail, ensure, Result};
use reqwest::{blocking::RequestBuilder, Method};
use serde::{de::IgnoredAny, Deserialize};
use std::collections::HashSet;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Start {
    start_page_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    #[serde(default)]
    changes: Vec<IgnoredAny>,
    next_page_token: Option<String>,
    new_start_page_token: Option<String>,
}

fn check_token(token: &str) -> Result<()> {
    ensure!(
        !token.is_empty() && token.len() <= 4096 && token.bytes().all(|b| b.is_ascii_graphic()),
        "invalid Google Drive change token"
    );
    Ok(())
}

fn read_pages(token: &str, mut fetch: impl FnMut(&str) -> Result<Page>) -> Result<(bool, String)> {
    let mut cursor = token.to_owned();
    let mut seen = HashSet::new();
    let mut changed = false;
    // Bound even a feed that keeps returning distinct non-terminal tokens.
    for _ in 0..1024 {
        check_token(&cursor)?;
        ensure!(
            seen.insert(cursor.clone()),
            "Google Drive change pagination loop"
        );
        let page = fetch(&cursor)?;
        changed |= !page.changes.is_empty();
        match (page.next_page_token, page.new_start_page_token) {
            (Some(next), None) => cursor = next,
            (None, Some(start)) => {
                check_token(&start)?;
                // An idle poll may return the same start token.
                return Ok((changed, start));
            }
            _ => bail!("invalid Google Drive change pagination"),
        }
    }
    bail!("Google Drive change page limit exceeded")
}

impl Client {
    fn change_request(&self, scope: &Scope, route: &str) -> Result<RequestBuilder> {
        let mut request = self
            .request(Method::GET, route)?
            .query(&[("supportsAllDrives", "true")]);
        if let Some(id) = &scope.drive_id {
            request = request.query(&[("driveId", id)]);
        }
        Ok(request)
    }

    pub(super) fn start_token(&self, scope: &Scope) -> Result<String> {
        let request = self
            .change_request(scope, "/drive/v3/changes/startPageToken")?
            .query(&[("fields", "startPageToken")]);
        let start: Start = json(send(request)?)?;
        check_token(&start.start_page_token)?;
        Ok(start.start_page_token)
    }

    pub(super) fn changed(&self, scope: &Scope, token: &str) -> Result<(bool, String)> {
        read_pages(token, |cursor| {
            let request = self.change_request(scope, "/drive/v3/changes")?.query(&[
                ("pageToken", cursor),
                ("pageSize", "1000"),
                ("spaces", "drive"),
                ("includeRemoved", "true"),
                (
                    "includeItemsFromAllDrives",
                    if scope.drive_id.is_some() {
                        "true"
                    } else {
                        "false"
                    },
                ),
                ("fields", "nextPageToken,newStartPageToken,changes(kind)"),
            ]);
            json(send(request)?)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn change_wakeup_survives_empty_pages_and_idle_cursor() {
        let result = read_pages("a", |cursor| {
            Ok(serde_json::from_str(match cursor {
                "a" => r#"{"nextPageToken":"b"}"#,
                "b" => r#"{"changes":[{"kind":"drive#change"}],"nextPageToken":"c"}"#,
                "c" => r#"{"changes":[],"newStartPageToken":"d"}"#,
                _ => unreachable!(),
            })?)
        })
        .unwrap();
        assert_eq!(result, (true, "d".into()));
        let idle = read_pages("d", |_| {
            Ok(serde_json::from_str(r#"{"newStartPageToken":"d"}"#)?)
        });
        assert_eq!(idle.unwrap(), (false, "d".into()));
    }

    #[test]
    fn malformed_change_feed_cannot_advance_cursor() {
        for page in [
            r#"{"changes":[]}"#,
            r#"{"nextPageToken":"b","newStartPageToken":"c"}"#,
            r#"{"nextPageToken":"a"}"#,
            r#"{"newStartPageToken":""}"#,
        ] {
            assert!(read_pages("a", |_| Ok(serde_json::from_str(page)?)).is_err());
        }
        assert!(read_pages("bad\n", |_| unreachable!()).is_err());
    }

    #[test]
    fn change_requests_use_shared_drive_id_and_never_the_folder_id() {
        let client = Client::for_test("http://127.0.0.1:1");
        let scope = Scope {
            root_id: "folder".into(),
            drive_id: Some("shared".into()),
        };
        for route in ["/drive/v3/changes/startPageToken", "/drive/v3/changes"] {
            let request = client
                .change_request(&scope, route)
                .unwrap()
                .build()
                .unwrap();
            assert_eq!(
                request.url().query(),
                Some("supportsAllDrives=true&driveId=shared")
            );
        }
    }
}
