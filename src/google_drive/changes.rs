//! Native Drive v3 Changes API (`changes.getStartPageToken` and `changes.list`).
//! Drive's change log is scoped to a user or a shared drive, never a subfolder.
//! Consumers filter changes to the bound folder scope and fall back fail-closed
//! to a full tree scan on structural ambiguity or token expiry. A `removed`
//! flag can indicate loss of access and never authorizes local deletion alone.
use super::{
    http::{json, Client, RetryPolicy},
    listing::FIELDS,
    Scope,
};
use anyhow::{bail, ensure, Result};
use reqwest::{blocking::RequestBuilder, Method};
use serde::{de::IgnoredAny, Deserialize};
use serde_json::Value;
use std::collections::HashSet;

const MAX_CHANGE_PAGES: usize = 1024;
const MAX_CHANGES_PER_BATCH: usize = 100_000;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Start {
    start_page_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WakeupPage {
    #[serde(default)]
    changes: Vec<IgnoredAny>,
    next_page_token: Option<String>,
    new_start_page_token: Option<String>,
}

/// Structured Drive v3 change entry. `file` is kept as raw JSON until the
/// consumer determines whether the item is within the bound folder scope, so
/// unrelated Drive objects outside `root_id` never break deserialization.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Change {
    #[serde(default)]
    pub(super) change_type: Option<String>,
    #[serde(default)]
    pub(super) file_id: Option<String>,
    #[serde(default)]
    pub(super) removed: bool,
    #[serde(default)]
    pub(super) file: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangePage {
    #[serde(default)]
    changes: Vec<Change>,
    next_page_token: Option<String>,
    new_start_page_token: Option<String>,
}

pub(super) struct ChangeBatch {
    pub(super) changes: Vec<Change>,
    pub(super) new_start_page_token: String,
}

pub(super) fn check_token(token: &str) -> Result<()> {
    ensure!(
        !token.is_empty() && token.len() <= 4096 && token.bytes().all(|b| b.is_ascii_graphic()),
        "invalid Google Drive change token"
    );
    Ok(())
}

fn read_pages(
    token: &str,
    mut fetch: impl FnMut(&str) -> Result<WakeupPage>,
) -> Result<(bool, String)> {
    let mut cursor = token.to_owned();
    let mut seen = HashSet::new();
    let mut changed = false;
    // Bound even a feed that keeps returning distinct non-terminal tokens.
    for _ in 0..MAX_CHANGE_PAGES {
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

fn read_change_pages(
    token: &str,
    mut fetch: impl FnMut(&str) -> Result<ChangePage>,
) -> Result<ChangeBatch> {
    let mut cursor = token.to_owned();
    let mut seen = HashSet::new();
    let mut changes = Vec::new();
    for _ in 0..MAX_CHANGE_PAGES {
        check_token(&cursor)?;
        ensure!(
            seen.insert(cursor.clone()),
            "Google Drive change pagination loop"
        );
        let page = fetch(&cursor)?;
        ensure!(
            changes.len().saturating_add(page.changes.len()) <= MAX_CHANGES_PER_BATCH,
            "Google Drive change batch size limit exceeded"
        );
        changes.extend(page.changes);
        match (page.next_page_token, page.new_start_page_token) {
            (Some(next), None) => cursor = next,
            (None, Some(start)) => {
                check_token(&start)?;
                return Ok(ChangeBatch {
                    changes,
                    new_start_page_token: start,
                });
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
        let response = self.send_with_retry(RetryPolicy::Read, || {
            Ok(self
                .change_request(scope, "/drive/v3/changes/startPageToken")?
                .query(&[("fields", "startPageToken")]))
        })?;
        let start: Start = json(response)?;
        check_token(&start.start_page_token)?;
        Ok(start.start_page_token)
    }

    pub(super) fn changed(&self, scope: &Scope, token: &str) -> Result<(bool, String)> {
        read_pages(token, |cursor| {
            let response = self.send_with_retry(RetryPolicy::Read, || {
                Ok(self.change_request(scope, "/drive/v3/changes")?.query(&[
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
                ]))
            })?;
            json(response)
        })
    }

    pub(super) fn list_changes(&self, scope: &Scope, token: &str) -> Result<ChangeBatch> {
        let fields = format!(
            "nextPageToken,newStartPageToken,changes(changeType,fileId,removed,driveId,file({FIELDS}))"
        );
        read_change_pages(token, |cursor| {
            let response = self.send_with_retry(RetryPolicy::Read, || {
                Ok(self.change_request(scope, "/drive/v3/changes")?.query(&[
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
                    ("fields", fields.as_str()),
                ]))
            })?;
            json(response)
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
    fn structured_change_pages_collect_records_and_terminal_cursor() {
        let batch = read_change_pages("1", |cursor| {
            Ok(serde_json::from_str(match cursor {
                "1" => {
                    r#"{"changes":[{"changeType":"file","fileId":"f1","removed":false,"file":{"id":"f1"}}],"nextPageToken":"2"}"#
                }
                "2" => {
                    r#"{"changes":[{"changeType":"file","fileId":"f2","removed":true}],"newStartPageToken":"3"}"#
                }
                _ => unreachable!(),
            })?)
        })
        .unwrap();
        assert_eq!(batch.new_start_page_token, "3");
        assert_eq!(batch.changes.len(), 2);
        assert_eq!(batch.changes[0].file_id.as_deref(), Some("f1"));
        assert!(!batch.changes[0].removed);
        assert_eq!(batch.changes[1].file_id.as_deref(), Some("f2"));
        assert!(batch.changes[1].removed);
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
            assert!(read_change_pages("a", |_| Ok(serde_json::from_str(page)?)).is_err());
        }
        assert!(read_pages("bad\n", |_| unreachable!()).is_err());
        assert!(read_change_pages("bad\n", |_| unreachable!()).is_err());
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
