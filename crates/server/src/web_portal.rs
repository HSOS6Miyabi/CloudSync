use super::{blocking, Api, Server};
use cloudsync_base::model::{valid_path, Entry};
use anyhow::{ensure, Result};
use axum::{extract::{Query, State}, response::{IntoResponse, Response}};
use rusqlite::{Connection, OptionalExtension};
use serde::Deserialize;

const PAGE_SIZE: usize = 200;
#[derive(Deserialize, Default)]
pub(super) struct PortalQuery {
    #[serde(default)] path: String,
    #[serde(default)] after: String,
    #[serde(default)] epoch: String,
    seq: Option<u64>,
}

fn children(db: &Connection, parent: &str, after: &str, limit: usize) -> Result<(Vec<(String, Entry)>, Option<String>)> {
    ensure!(parent.is_empty() || valid_path(parent), "invalid folder path");
    ensure!(after.is_empty() || valid_path(after) && !after.contains('/'), "invalid folder cursor");
    ensure!((1..=PAGE_SIZE).contains(&limit), "invalid page size");
    let prefix = if parent.is_empty() { String::new() } else { format!("{parent}/") };
    let upper = format!("{parent}0");
    let mut cursor = if after.is_empty() { prefix.clone() } else { format!("{prefix}{after}\0") };
    let sql = if parent.is_empty() {
        "SELECT path,entry FROM entries WHERE path>=?1 ORDER BY path LIMIT 1"
    } else {
        "SELECT path,entry FROM entries WHERE path>=?1 AND path<?2 ORDER BY path LIMIT 1"
    };
    let mut query = db.prepare_cached(sql)?;
    let mut entries = Vec::with_capacity(limit + 1);
    while entries.len() <= limit {
        let row = |row: &rusqlite::Row<'_>| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?));
        let next = if parent.is_empty() {
            query.query_row([&cursor], row).optional()?
        } else {
            query.query_row([&cursor, &upper], row).optional()?
        };
        let Some((path, raw)) = next else { break };
        let name = path.strip_prefix(&prefix).ok_or_else(|| anyhow::anyhow!("entry outside folder"))?;
        if let Some((child, _)) = name.split_once('/') {
            // Seek beyond this subtree without reading its descendants. Sibling
            // names before the slash, such as a.txt alongside a/, remain visible.
            cursor = format!("{prefix}{child}0");
            continue;
        }
        ensure!(!name.is_empty(), "invalid indexed folder entry");
        let entry: Entry = serde_json::from_str(&raw)?;
        entries.push((path.clone(), entry));
        cursor = format!("{path}\0");
    }
    let next = if entries.len() > limit {
        entries.pop();
        entries.last().map(|(path, _)| path[prefix.len()..].to_owned())
    } else { None };
    Ok((entries, next))
}
fn html(value: &str) -> String {
    value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}
pub(super) fn component(value: &str) -> String {
    percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
}

pub(super) async fn portal(State(server): State<Server>, Query(query): Query<PortalQuery>) -> Api<Response> {
    let body = blocking(move || {
        ensure!(query.path.is_empty() || valid_path(&query.path), "invalid folder path");
        if !query.path.is_empty() {
            ensure!(server.w.inspect(&query.path, None, false)?.kind == "dir", "not a directory");
        }
        let (epoch, seq, entries, next) = server.read_index(|db| {
            let epoch = db.epoch()?;
            let seq = db.seq()?;
            if !query.after.is_empty() || query.seq.is_some() || !query.epoch.is_empty() {
                ensure!(query.epoch == epoch && query.seq == Some(seq), "folder changed; refresh its first page");
            }
            let (entries, next) = children(&db.db, &query.path, &query.after, PAGE_SIZE)?;
            Ok((epoch, seq, entries, next))
        })?;
        let prefix = if query.path.is_empty() { String::new() } else { format!("{}/", query.path) };
        let mut body = String::from(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>CloudSync files</title><style>body{font:15px system-ui;background:#f5f7fa;color:#1f2937;margin:0}main{max-width:950px;margin:40px auto;background:white;border:1px solid #dbe0e8;border-radius:14px;padding:26px}h1{font-size:24px;color:#176dc0}a{color:#155da5;text-decoration:none}a:hover{text-decoration:underline}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:13px;border-bottom:1px solid #edf0f5;overflow-wrap:anywhere}td:last-child{text-align:right;color:#667085}nav{display:flex;justify-content:space-between;gap:16px;margin-top:20px}small{color:#667085}@media(max-width:650px){main{margin:12px;padding:16px}th,td{padding:10px}}@media(prefers-color-scheme:dark){body{background:#14171b;color:#edf0f5}main{background:#20242a;border-color:#3c444d}a{color:#77b8ff}h1{color:#77b8ff}th,td{border-color:#3c444d}}</style></head><body><main><h1>CloudSync</h1><h2>My files</h2>"#);
        body.push_str(&format!("<p><a href=\"?\">Files</a> / {}</p>", html(&query.path)));
        if !query.path.is_empty() {
            let parent = query.path.rsplit_once('/').map_or("", |(parent, _)| parent);
            body.push_str(&format!("<p><a href=\"?path={}\">Parent folder</a></p>", component(parent)));
        }
        body.push_str("<table><thead><tr><th>Name</th><th>Type</th><th>Size</th></tr></thead><tbody>");
        for (path, entry) in &entries {
            let name = &path[prefix.len()..];
            let (link, kind, size) = if entry.kind == "dir" {
                (format!("?path={}", component(path)), "Folder", String::new())
            } else {
                (format!("dav/{}", path.split('/').map(component).collect::<Vec<_>>().join("/")), "File", format!("{} B", entry.size))
            };
            body.push_str(&format!("<tr><td><a href=\"{}\">{}</a></td><td>{kind}</td><td>{size}</td></tr>", html(&link), html(name)));
        }
        if entries.is_empty() { body.push_str("<tr><td colspan=\"3\">This folder is empty.</td></tr>"); }
        body.push_str("</tbody></table><nav aria-label=\"Folder pages\">");
        body.push_str(&format!("<a href=\"?path={}\">Refresh folder</a>", component(&query.path)));
        if let Some(after) = next {
            body.push_str(&format!("<a rel=\"next\" href=\"?path={}&amp;after={}&amp;epoch={}&amp;seq={seq}\">Next page</a>", component(&query.path), component(&after), component(&epoch)));
        }
        body.push_str("</nav></main></body></html>");
        Ok(body)
    }).await?;
    Ok(([("cache-control", "no-store"), ("content-security-policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"), ("referrer-policy", "no-referrer")], axum::response::Html(body)).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn database() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE entries(path TEXT PRIMARY KEY,entry TEXT NOT NULL)").unwrap();
        db
    }
    fn insert(db: &Connection, path: &str) {
        db.execute("INSERT INTO entries VALUES(?1,?2)", [path, &serde_json::to_string(&Entry::directory()).unwrap()]).unwrap();
    }
    #[test]
    fn pagination_skips_descendants_and_keeps_prefix_siblings() {
        let db = database();
        for path in ["a", "a.txt", "a0", "b", "z", "目录", "folder/a", "folder/a.txt", "folder/a0", "folder/b"] { insert(&db, path); }
        let transaction = db.unchecked_transaction().unwrap();
        for index in 0..10_000 { insert(&transaction, &format!("a/child-{index:05}")); insert(&transaction, &format!("folder/a/child-{index:05}")); }
        transaction.commit().unwrap();
        for (parent, expected) in [("", vec!["a", "a.txt", "a0", "b", "z", "目录"]), ("folder", vec!["folder/a", "folder/a.txt", "folder/a0", "folder/b"])] {
            let mut after = String::new();
            let mut found = Vec::new();
            loop {
                let (entries, next) = children(&db, parent, &after, 2).unwrap();
                assert!(entries.len() <= 2);
                found.extend(entries.into_iter().map(|(path, _)| path));
                match next { Some(next) => after = next, None => break }
            }
            assert_eq!(found, expected);
        }
        assert!(children(&db, "../outside", "", 2).is_err());
        assert!(children(&db, "", "a/child", 2).is_err());
        assert!(children(&db, "", "", PAGE_SIZE + 1).is_err());
    }
    #[test]
    fn names_and_links_are_escaped() {
        assert_eq!(html("a&<b>\"'"), "a&amp;&lt;b&gt;&quot;&#39;");
        assert_eq!(component("a&b/目录"), "a%26b%2F%E7%9B%AE%E5%BD%95");
    }
    #[test]
    fn http_pages_authentication_and_snapshot_cursors() {
        use std::{fs, sync::mpsc, thread};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        for index in 0..205 { fs::write(root.join(format!("f{index:03}.txt")), b"data").unwrap(); }
        let server = Server::open(&root, &temp.path().join("state"), "portal-test-token".into()).unwrap();
        let app = server.router();
        let (send, receive) = mpsc::channel();
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let worker = thread::spawn(move || tokio::runtime::Runtime::new().unwrap().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            send.send(format!("http://{}", listener.local_addr().unwrap())).unwrap();
            axum::serve(listener, app).with_graceful_shutdown(async { let _ = shutdown.await; }).await.unwrap();
        }));
        let url = receive.recv().unwrap();
        let http = reqwest::blocking::Client::new();
        assert_eq!(http.get(&url).send().unwrap().status().as_u16(), 401);
        let request = |query: &str| http.get(format!("{url}/{query}")).bearer_auth("portal-test-token").send().unwrap();
        let first = request("").error_for_status().unwrap().text().unwrap();
        assert_eq!(first.matches("<tr><td>").count(), 200);
        assert!(first.contains("f199.txt") && !first.contains("f200.txt"));
        let cursor = first.split("rel=\"next\" href=\"").nth(1).unwrap().split('"').next().unwrap().replace("&amp;", "&");
        let second = request(&cursor).error_for_status().unwrap().text().unwrap();
        assert_eq!(second.matches("<tr><td>").count(), 5);
        assert!(second.contains("f204.txt") && !second.contains("Next page"));
        fs::write(root.join("f205.txt"), b"new").unwrap();
        server.refresh(true).unwrap();
        assert_eq!(request(&cursor).status().as_u16(), 409);
        assert_eq!(request("?path=..%2Foutside").status().as_u16(), 409);
        assert!(request("").status().is_success());
        stop.send(()).unwrap();
        worker.join().unwrap();
    }

}
