//! Native Drive mutations. Only creates use generated IDs. An edit, move or
//! trash always targets the previously observed object, never a name lookup.
use super::{
    http::{json, send, Client},
    listing::{validate_metadata, FIELDS},
    valid_id, Item, FOLDER,
};
use anyhow::{ensure, Context, Result};
use reqwest::{
    blocking::{Body, RequestBuilder},
    header::{CONTENT_TYPE, IF_MATCH},
    Method,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{Cursor, Read, Seek},
};

const WRITE_QUERY: [(&str, &str); 2] = [("supportsAllDrives", "true"), ("fields", FIELDS)];

fn check_target(id: &str, parent: &str, name: &str) -> Result<()> {
    ensure!(
        valid_id(id) && id != "root" && valid_id(parent) && parent != id,
        "invalid Google Drive mutation target"
    );
    ensure!(
        !name.contains('/') && crate::model::valid_path(name),
        "invalid Google Drive child name"
    );
    Ok(())
}

fn verify_location(item: &Item, id: &str, parent: &str, name: &str) -> Result<()> {
    ensure!(
        item.id == id && item.name == name && item.parents == [parent] && !item.trashed,
        "Google Drive object identity or location changed"
    );
    Ok(())
}

fn verify_revision(result: &Item, previous: Option<&Item>) -> Result<()> {
    validate_metadata(result)?;
    if let Some(old) = previous {
        ensure!(
            result.drive_id == old.drive_id
                && result.version.parse::<u64>()? > old.version.parse::<u64>()?,
            "Google Drive did not confirm a new revision in the same drive"
        );
    }
    Ok(())
}

fn verify_metadata_change(result: &Item, old: &Item) -> Result<()> {
    verify_revision(result, Some(old))?;
    ensure!(
        result.id == old.id
            && result.mime_type == old.mime_type
            && result.size == old.size
            && result.sha256_checksum == old.sha256_checksum
            && result.md5_checksum == old.md5_checksum,
        "Google Drive object or content changed during metadata update"
    );
    Ok(())
}

// reqwest's form helper writes multipart/form-data. Drive instead needs
// multipart/related with JSON first, followed by the unencoded file bytes.
fn multipart(mut source: File, size: u64, metadata: &Value, mime: &str) -> Result<(String, Body)> {
    ensure!(
        !mime.is_empty() && mime.bytes().all(|b| b == b' ' || b.is_ascii_graphic()),
        "invalid Google Drive media type"
    );
    ensure!(
        source.metadata()?.len() == size,
        "upload source size changed"
    );
    source.rewind()?;
    let boundary = uuid::Uuid::new_v4().simple().to_string();
    let prefix = format!(
        "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n\
         --{boundary}\r\nContent-Type: {mime}\r\n\r\n"
    );
    let suffix = format!("\r\n--{boundary}--\r\n");
    let length = size
        .checked_add((prefix.len() + suffix.len()) as u64)
        .context("Google Drive upload too large")?;
    let reader = Cursor::new(prefix)
        .chain(source.take(size))
        .chain(Cursor::new(suffix));
    Ok((
        format!("multipart/related; boundary={boundary}"),
        Body::sized(reader, length),
    ))
}

impl Client {
    pub(super) fn generate_id(&self) -> Result<String> {
        #[derive(Deserialize)]
        struct Generated {
            ids: Vec<String>,
        }
        let request = self
            .request(Method::GET, "/drive/v3/files/generateIds")?
            .query(&[("count", "1"), ("space", "drive")]);
        let Generated { mut ids } = json(send(request)?)?;
        let id = ids.pop().context("missing generated Google Drive ID")?;
        ensure!(
            ids.is_empty() && valid_id(&id) && id != "root",
            "invalid generated Google Drive ID"
        );
        Ok(id)
    }

    pub(super) fn create_folder(&self, id: &str, parent: &str, name: &str) -> Result<Item> {
        check_target(id, parent, name)?;
        let request = self
            .request(Method::POST, "/drive/v3/files")?
            .query(&WRITE_QUERY)
            .json(&json!({"id": id, "name": name, "parents": [parent], "mimeType": FOLDER}));
        let folder = json(send(request)?)?;
        verify_location(&folder, id, parent, name)?;
        verify_revision(&folder, None)?;
        ensure!(folder.folder(), "Google Drive did not create a folder");
        Ok(folder)
    }

    // v3's version is a revision counter, not an HTTP validator. The fresh
    // read cannot guarantee atomic exclusion against another Drive writer.
    fn checked_patch(&self, item: &Item, prefix: &str) -> Result<RequestBuilder> {
        ensure!(
            item.parents.len() == 1 && !item.trashed && !item.unsupported(),
            "unsupported Google Drive mutation"
        );
        check_target(&item.id, &item.parents[0], &item.name)?;
        validate_metadata(item)?;
        let current = self.get(&item.id)?;
        ensure!(
            item.same(&current),
            "Google Drive object changed before update"
        );
        let mut request = self
            .request(
                Method::PATCH,
                &format!("{prefix}/drive/v3/files/{}", item.id),
            )?
            .query(&WRITE_QUERY);
        if let Some(etag) = current.etag {
            request = request.header(IF_MATCH, etag);
        }
        Ok(request)
    }

    pub(super) fn upload(
        &self,
        id: &str,
        parent: &str,
        name: &str,
        existing: Option<&Item>,
        source: File,
        size: u64,
    ) -> Result<Item> {
        check_target(id, parent, name)?;
        let (metadata, mime) = if let Some(item) = existing {
            verify_location(item, id, parent, name)?;
            ensure!(
                !item.folder() && !item.unsupported(),
                "not a Google Drive binary file"
            );
            (json!({}), item.mime_type.as_str())
        } else {
            (
                json!({"id": id, "name": name, "parents": [parent]}),
                "application/octet-stream",
            )
        };
        let (content_type, body) = multipart(source, size, &metadata, mime)?;
        let request = match existing {
            Some(item) => self.checked_patch(item, "/upload")?,
            None => self
                .request(Method::POST, "/upload/drive/v3/files")?
                .query(&WRITE_QUERY),
        }
        .query(&[("uploadType", "multipart")])
        .header(CONTENT_TYPE, content_type)
        .body(body);
        let uploaded = json(send(request)?)?;
        verify_location(&uploaded, id, parent, name)?;
        verify_revision(&uploaded, existing)?;
        ensure!(
            !uploaded.folder()
                && !uploaded.unsupported()
                && uploaded
                    .size
                    .as_deref()
                    .context("Google Drive upload size missing")?
                    .parse::<u64>()?
                    == size,
            "Google Drive did not confirm uploaded binary size"
        );
        Ok(uploaded)
    }

    pub(super) fn move_item(&self, item: &Item, parent: &str, name: &str) -> Result<Item> {
        check_target(&item.id, parent, name)?;
        let mut request = self.checked_patch(item, "")?;
        if item.parents[0] != parent {
            request = request.query(&[("addParents", parent), ("removeParents", &item.parents[0])]);
        }
        let moved = json(send(request.json(&json!({"name": name})))?)?;
        verify_location(&moved, &item.id, parent, name)?;
        verify_metadata_change(&moved, item)?;
        Ok(moved)
    }

    pub(super) fn trash(&self, item: &Item) -> Result<()> {
        ensure!(!item.folder(), "refusing recursive Google Drive trash");
        let request = self
            .checked_patch(item, "")?
            .json(&json!({"trashed": true}));
        let trashed: Item = json(send(request)?)?;
        ensure!(trashed.trashed, "Google Drive trash not confirmed");
        verify_metadata_change(&trashed, item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn related_body_streams_exact_bytes_from_start() -> Result<()> {
        for data in [b"".as_slice(), b"\0\xff\r\n"] {
            let mut file = tempfile::tempfile()?;
            file.write_all(data)?;
            let metadata = json!({"name":"文.txt"});
            let (content_type, mut body) =
                multipart(file, data.len() as u64, &metadata, "text/plain")?;
            let boundary = content_type
                .strip_prefix("multipart/related; boundary=")
                .unwrap();
            assert!(body.as_bytes().is_none());
            let expected = [
                format!("--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n--{boundary}\r\nContent-Type: text/plain\r\n\r\n").into_bytes(),
                data.to_vec(),
                format!("\r\n--{boundary}--\r\n").into_bytes(),
            ].concat();
            assert_eq!(body.buffer()?, expected);
        }
        Ok(())
    }

    #[test]
    fn refuses_changed_size_and_malformed_media_header() -> Result<()> {
        assert!(multipart(tempfile::tempfile()?, 1, &json!({}), "image/png").is_err());
        assert!(multipart(tempfile::tempfile()?, 0, &json!({}), "image/png\r\nX: y").is_err());
        Ok(())
    }

    #[test]
    fn metadata_patch_requires_new_version_and_unchanged_content() -> Result<()> {
        let original: Item = serde_json::from_value(json!({
            "id":"one", "name":"old", "parents":["rootFolder"], "version":"9",
            "trashed": false, "mimeType":"text/plain", "size":"123",
            "md5Checksum":"a".repeat(32)
        }))?;
        let mut moved = original.clone();
        moved.name = "new".into();
        assert!(verify_metadata_change(&moved, &original).is_err());
        moved.version = "11".into();
        verify_metadata_change(&moved, &original)?;
        moved.md5_checksum = Some("b".repeat(32));
        assert!(verify_metadata_change(&moved, &original).is_err());
        Ok(())
    }
}
