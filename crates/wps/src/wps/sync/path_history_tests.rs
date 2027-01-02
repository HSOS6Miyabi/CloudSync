use super::*;
use protocol_digest::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn owned_loopback_history_uses_verified_workspace_path_and_never_overwrites() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let config = Config {
        processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "wps".into(),
        options: BTreeMap::from([(
            "transform_rules".into(),
            r#"[{"kind":"directory","path":"Root/Vault","patch":{"compress":"gzip"}}]"#.into(),
        )]),
        credentials: BTreeMap::new(),
    };
    let plain = b"historical fixture bytes".repeat(37);
    for (relative, name, compressed) in [
        ("Root/Vault/source.txt", "outside.bin", true),
        ("Root/public.txt", "outside.gz", false),
    ] {
        let mut stored = Vec::new();
        if compressed {
            wps365_sdk::transform::gzip_compress(plain.as_slice(), &mut stored, 3)?;
        } else {
            stored.extend_from_slice(&plain);
        }
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let client = WpsClient::from_owned_transformed_fixture(&listener, &config)?;
        let output = dir.join(name);
        let target = HistoryCopyTarget::prepare(&output, HistoryCopyReserve::default())?;
        // The pathless CLI cannot silently infer a codec or disclose stored bytes.
        assert!(target.download(&client, 100, 200, 77).is_err());
        assert!(!output.try_exists()?);
        let list = serde_json::json!({"result":"ok","histories":[{
            "groupid":100,"fileid":200,"id":77,"fver":2,"fname":"old-name.bin",
            "fsize":stored.len(),"fsha": ::hex::encode(Sha1::digest(&stored))
        }]}).to_string().into_bytes();
        let ticket = serde_json::json!({"result":"ok","fileinfo":{
            "url":format!("http://{addr}/storage/exact-77")
        }}).to_string().into_bytes();
        let server = cloudsync_transfer_io::runtime()?.spawn(async move {
            tokio::time::timeout(Duration::from_secs(15), async move {
                let listener = tokio::net::TcpListener::from_std(listener)?;
                for (route, body, authenticated) in [
                    ("/api/v3/files/200/histories?groupid=100&offset=0&count=50",list,true),
                    ("/api/v3/files/200/histories/77/download?groupid=100",ticket,true),
                    ("/storage/exact-77",stored,false),
                ] {
                    let (mut socket, peer) = listener.accept().await?;
                    ensure!(peer.ip().is_loopback(),"fixture received nonlocal peer");
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        ensure!(request.len()<8192,"oversized fixture request");
                        request.push(socket.read_u8().await?);
                    }
                    let headers = std::str::from_utf8(&request)?;
                    assert_eq!(headers.lines().next().unwrap(),format!("GET {route} HTTP/1.1"));
                    assert_eq!(headers.lines().any(|s|s.to_ascii_lowercase().starts_with("cookie:")),authenticated);
                    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len());
                    socket.write_all(head.as_bytes()).await?;
                    socket.write_all(&body).await?;
                    socket.shutdown().await?;
                }
                Ok::<_,anyhow::Error>(())
            }).await?
        });
        let downloaded = target.download_for_path(&client, 100, 200, 77, relative);
        cloudsync_transfer_io::wait(server)??;
        assert_eq!(downloaded?.id,77);
        assert!(target.download_for_path(&client,100,200,77,relative).is_err());
        assert_eq!(fs::read(&output)?,plain);
    }
    Ok(())
}
