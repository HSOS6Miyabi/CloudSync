//! Native notification WebSocket upgrades use the same per-hop security
//! contract as ordinary HTTP reads. Each permitted hop builds a new upgrade
//! handshake, not a replay of an old WebSocket request/key or mutation.
use anyhow::{ensure, Context, Result};
use cloudsync_transfer_io::{
    connection_security::ConnectionSecurity,
    http_security::{is_redirect_status, redirect_hop},
};
use reqwest::{
    header::{HeaderMap, HeaderValue, AUTHORIZATION, LOCATION},
    Url,
};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::WebPkiSupportedAlgorithms,
    pki_types::{CertificateDer, ServerName, UnixTime},
    DigitallySignedStruct, SignatureScheme,
};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    tungstenite::{client::IntoClientRequest, Error as WebSocketError},
    Connector, MaybeTlsStream, WebSocketStream,
};

type NativeSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// This explicit certificate-error opt-in waives the certificate chain/name
/// decision only. A real parseable leaf and proof of its handshake signing
/// key are still required; this is never a plaintext fallback or a dummy TLS
/// verifier that accepts forged handshake signatures.
#[derive(Debug)]
struct RelaxedCertificateVerification(WebPkiSupportedAlgorithms);
impl ServerCertVerifier for RelaxedCertificateVerification {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let _ = rustls::server::ParsedCertificate::try_from(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, certificate, signature, &self.0)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, certificate, signature, &self.0)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

fn connector(policy: ConnectionSecurity) -> Result<Option<Connector>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    if !policy.ignore_tls_certificate_errors {
        // Match tokio-tungstenite's webpki trust roots and strict verifier, but
        // select the provider locally: the workspace enables multiple providers.
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        return Ok(Some(Connector::Rustls(Arc::new(config))));
    }
    let verifier = RelaxedCertificateVerification(provider.signature_verification_algorithms);
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(Some(Connector::Rustls(Arc::new(config))))
}

fn websocket_uri(http: &Url) -> Result<Url> {
    let mut ws = http.clone();
    let scheme = match ws.scheme() {
        "http" => "ws",
        "https" => "wss",
        _ => anyhow::bail!("invalid Native WebSocket endpoint"),
    };
    ws.set_scheme(scheme)
        .map_err(|_| anyhow::anyhow!("invalid Native WebSocket endpoint"))?;
    Ok(ws)
}

/// WebSocket peers may issue either HTTP/S or WS/S Location values. Map the
/// latter to their HTTP origin strictly for the *shared* hop decision, then
/// reconstruct an ordinary WebSocket upgrade on the approved target.
fn redirect_location(headers: &HeaderMap) -> Option<HeaderMap> {
    let mut locations = headers.get_all(LOCATION).iter();
    let location = locations.next()?.to_str().ok()?;
    if locations.next().is_some() || location.trim() != location || location.is_empty() {
        return None;
    }
    let mut only_location = HeaderMap::new();
    if let Ok(mut absolute) = Url::parse(location) {
        let mapped = match absolute.scheme() {
            "ws" => Some("http"),
            "wss" => Some("https"),
            _ => None,
        };
        if let Some(mapped) = mapped {
            absolute.set_scheme(mapped).ok()?;
            only_location.insert(LOCATION, HeaderValue::from_str(absolute.as_str()).ok()?);
            return Some(only_location);
        }
    }
    only_location.insert(LOCATION, HeaderValue::from_str(location).ok()?);
    Some(only_location)
}

pub(super) async fn connect(
    endpoint: &str,
    token: &str,
    policy: ConnectionSecurity,
) -> Result<NativeSocket> {
    let mut current = Url::parse(&format!("{}/v1/ws", endpoint.trim_end_matches('/')))?;
    ensure!(
        matches!(current.scheme(), "http" | "https")
            && current.has_host()
            && current.username().is_empty()
            && current.password().is_none()
            && current.query().is_none()
            && current.fragment().is_none(),
        "invalid Native WebSocket endpoint"
    );
    let tls = connector(policy)?;
    let mut headers = HeaderMap::new();
    let mut auth = HeaderValue::from_str(&format!("Bearer {token}"))
        .context("invalid Native WebSocket credential")?;
    auth.set_sensitive(true);
    headers.insert(AUTHORIZATION, auth);
    let mut hops = 0;
    loop {
        let ws = websocket_uri(&current)?;
        let mut request = ws.as_str().into_client_request()?;
        // Only the current hop's allowed application headers. The upgrade
        // builder generates a new Host, Sec-WebSocket-Key and protocol fields.
        request.headers_mut().extend(headers.clone());
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            tokio_tungstenite::connect_async_tls_with_config(request, None, false, tls.clone()),
        )
        .await
        .context("Native WebSocket handshake timed out")?;
        match result {
            Ok((socket, _)) => return Ok(socket),
            Err(WebSocketError::Http(response))
                if is_redirect_status(response.status().as_u16()) =>
            {
                let location = redirect_location(response.headers())
                    .context("invalid Native WebSocket redirect")?;
                let hop = redirect_hop(policy, &current, &headers, &location, &[], hops)
                    .context("Native WebSocket redirect not admitted")?;
                current = hop.url;
                headers = hop.headers;
                hops += 1;
            }
            // Avoid echoing the peer's response, URL or credentials in errors.
            Err(_) => anyhow::bail!("Native WebSocket handshake failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        net::{TcpListener, TcpStream as StdTcpStream},
        thread,
        time::Instant,
    };
    use tokio_tungstenite::tungstenite::{
        accept_hdr,
        handshake::server::{ErrorResponse, Request, Response},
    };

    fn accept(listener: &TcpListener) -> StdTcpStream {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    return stream;
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("owned Native WebSocket accept: {e}"),
            }
        }
    }

    fn observed_auth(request: &Request) -> bool {
        request
            .headers()
            .get(AUTHORIZATION)
            .is_some_and(|v| v == "Bearer dummy-native-ws")
    }

    fn plain_fixture(
        redirects: Vec<Option<String>>,
    ) -> Result<(String, thread::JoinHandle<Vec<bool>>)> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let join = thread::spawn(move || {
            let mut captured = Vec::new();
            for location in redirects {
                let stream = accept(&listener);
                let mut got_auth = false;
                let response = accept_hdr(stream, |request: &Request, response: Response| {
                    got_auth = observed_auth(request);
                    if let Some(location) = location.as_deref() {
                        let mut redirect = ErrorResponse::new(None);
                        *redirect.status_mut() = reqwest::StatusCode::FOUND;
                        redirect
                            .headers_mut()
                            .insert(LOCATION, HeaderValue::from_str(location).unwrap());
                        Err(redirect)
                    } else {
                        Ok(response)
                    }
                });
                assert_eq!(response.is_ok(), location.is_none());
                captured.push(got_auth);
            }
            captured
        });
        Ok((endpoint, join))
    }

    #[test]
    fn native_websocket_rebuilds_upgrade_and_obeys_current_hop_credentials() -> Result<()> {
        let default = ConnectionSecurity::default();
        for forward in [false, true] {
            let policy = ConnectionSecurity {
                allow_credential_forwarding: forward,
                ..default
            };
            let (url, join) = plain_fixture(vec![Some("/next".into()), None])?;
            let socket = cloudsync_transfer_io::wait(connect(&url, "dummy-native-ws", policy))?;
            drop(socket);
            assert_eq!(join.join().unwrap(), vec![true, forward]);
        }
        let (url, join) = plain_fixture(vec![Some("/must-not-follow".into())])?;
        assert!(cloudsync_transfer_io::wait(connect(
            &url,
            "dummy-native-ws",
            ConnectionSecurity {
                follow_redirects: false,
                ..default
            }
        ))
        .is_err());
        assert_eq!(join.join().unwrap(), vec![true]);

        let denied = TcpListener::bind(("127.0.0.1", 0))?;
        denied.set_nonblocking(true)?;
        let location = format!("ws://{}/external", denied.local_addr()?);
        let (url, join) = plain_fixture(vec![Some(location)])?;
        assert!(cloudsync_transfer_io::wait(connect(&url, "dummy-native-ws", default)).is_err());
        assert_eq!(join.join().unwrap(), vec![true]);
        assert!(denied.accept().is_err());

        // Explicit external hop allows a fresh WS upgrade, but auth is not
        // carried even with forwarding enabled when the target is plaintext.
        let (target, target_join) = plain_fixture(vec![None])?;
        let location = target.replacen("http:", "ws:", 1) + "/external";
        let (url, join) = plain_fixture(vec![Some(location)])?;
        let allowed = ConnectionSecurity {
            allow_cross_domain_redirects: true,
            allow_credential_forwarding: true,
            ..default
        };
        drop(cloudsync_transfer_io::wait(connect(
            &url,
            "dummy-native-ws",
            allowed,
        ))?);
        assert_eq!(join.join().unwrap(), vec![true]);
        assert_eq!(target_join.join().unwrap(), vec![false]);
        Ok(())
    }

    // SYNTHETIC test-only .invalid leaf/key, not accepted by ordinary system
    // roots, never used for a real server or identity. No system trust changes.
    const CERT_B64: &str = "MIIDPzCCAiegAwIBAgIUDNRdOpc1S23ITEONq5aXjODXDucwDQYJKoZIhvcNAQELBQAwLjEsMCoGA1UEAwwjY2xvdWRzeW5jLW5hdGl2ZS13cy1maXh0dXJlLmludmFsaWQwHhcNMjAwMTAxMDAwMDAwWhcNNDAwMTAxMDAwMDAwWjAuMSwwKgYDVQQDDCNjbG91ZHN5bmMtbmF0aXZlLXdzLWZpeHR1cmUuaW52YWxpZDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALeLvC94Y0anctaE+T098SDyGGsziPVyGYyLVazkfn4hajIssq1+usA2YGERqI6kCTjuBL96mtav77RAJ82gX4CwWO7Hk1e4qi8b+N+e4oQasLgr19zojNb8HDI0OHBvLARQK8fMrDgdUKMsvx1cQmKKQ7McxjNezI99H/l3+h+24Y9x9srg6QaVAaNC8+V/nRrkW7xlm/fMeApJq+npDzoceS/mPXm2hCC1BUD3dCwmWxRTD1+1d1VkUYHq+/KlOb33vvba/ghhFZRvmiD2w9xK3uQRAblRHwYU9/j7eFlj6/B8s/FHXh3LABmUKgerVANTfuwNV1S5hrWg7tuaALMCAwEAAaNVMFMwDAYDVR0TAQH/BAIwADAuBgNVHREEJzAlgiNjbG91ZHN5bmMtbmF0aXZlLXdzLWZpeHR1cmUuaW52YWxpZDATBgNVHSUEDDAKBggrBgEFBQcDATANBgkqhkiG9w0BAQsFAAOCAQEAMPIyvVLLW//CGVW5Ty5QiOIK2lEktbbQA78y+4zEXCz+QtaT4LOccMv6lJMKfDxvAevrfk20MaFa/Xm6vIGpVr+TmCRVYmvify0f7Bqr5f7QSdjV31hc4MRr7voejrmEsa+wO7oCyogTORQi5O7scTfEyMCP4nBsu16qSBPk3hplH0l4/ZZkMShqid8hUDRu4civKzmkd2vLjO5JCfcu0z1uu3qYpQs/8kLP2HGx2360h7XRSKkxm2h8SXeNjrF6yk9BwEw8fGSXhm1U48AcJofYIEwz0ORd8dorkwyR/UYFvWpptBbo1pYd01BnxSgk3x7BSkE1Lbptq8PcCdhiwA==";
    const PRIVATE_KEY_B64: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC3i7wveGNGp3LWhPk9PfEg8hhrM4j1chmMi1Ws5H5+IWoyLLKtfrrANmBhEaiOpAk47gS/eprWr++0QCfNoF+AsFjux5NXuKovG/jfnuKEGrC4K9fc6IzW/BwyNDhwbywEUCvHzKw4HVCjLL8dXEJiikOzHMYzXsyPfR/5d/oftuGPcfbK4OkGlQGjQvPlf50a5Fu8ZZv3zHgKSavp6Q86HHkv5j15toQgtQVA93QsJlsUUw9ftXdVZFGB6vvypTm997722v4IYRWUb5og9sPcSt7kEQG5UR8GFPf4+3hZY+vwfLPxR14dywAZlCoHq1QDU37sDVdUuYa1oO7bmgCzAgMBAAECggEABmH2llQCZ8eU577SB/4qb3HbxYaSQa7JEqkZvpxnha1Vyw7g28Wnat25Nkbt7J/prjAgvCPgVIzjsgn1GGJ2T7xSK2OHTSqfyGmZmvUkfWGMOatUo1r24tb7iAdm2woSpse+7gDBEGZ8kmAQ+U1nBZQ3THg4sDqgtHCudvdkHEwpsONDbH71mdSaX6lDcAeWdjulrk+HM4GDcmVle//ffxGVeKAOUMwOqnL72d1zqbF4FdUIusSPx+VHNSL7WnbVAP44zlNPcgfhW380OlhhQBG9HlpRmRfDJhzXtrfOMbnGiA7BjHjVNVTHdZyZPYrQTa+UrM8qzdBRHX+kwb0dmQKBgQDe528cKo8aIe9eyXiuIc+2Pg0XVfbONLqKxVxdKb9FYm03+djwBh9JHFjWc3hXPwSLtHDfrAwSGTMzykPu5tDHKYSFjYBO4Szh8K/gChc7MWMVU8P3vRVWOlLg1zNK9A6X6ZiOFlfogJX3NrZnGYd2RBCp1+EvQsVqy/QhkcyGbQKBgQDSzEyB6aDD6I4/ojpBID6BcubHRO9dNBskqHgMbnWOM6x/h+Gc4qSoe1tc3/844VKWDWuAtsYz3vOMNBfGc/Bde0NILXgj8CAp0xbQRNw1mvSvJ+Wzceo0pZEiTU7CLGKqpu3aO0WKQ658p4ytApP9JLVBi7WUW72jEQSAv6avnwKBgD0WvlvAyjFGRZz7qEhI2e0/OkU/+QDwcINhrXuW2mXAoOAraCn385EM5Mf5I2z9x1gmXpzeQPygzWiPMWkC9wruNPSJIDX9/lf5p6nF+jHtyhLpPxbhSjy0hUw7jkIneuxlR7sBIpyEyRTUeM7urzJZWxvBH2Tdbs9jEAg3Ng9NAoGAejkIlz7N/ylk6RJ38nDurQHhO2MF4qWmo0+nI5YcRRJDD0LLFrr2u9WieKxMAD/tMaGgVmYjb8nyrrU5n9BzatBgh4YNpdDB5V5GWQXEJLSu8KwSbEQ9hr8E8r2eT8mKf+X//Uvmmy95CT/guiPHiLxy+Ak4hEfZIaZpVPlKfYMCgYEAo4EsOOrBDIAyh1jacxhdsFT73kIhEAy6IfkHtAU7DKLLmr3KOdwPSt148ZLumMboJ//XK0Ktui1ETuCZXrGF09WTxgSyDAQhJJwuKe0twemk5zBNtjGzfGXI2rTiuP6C++b0h3k8z7hSNVUon1BNW5y/UjDLk6UJM+fot/JPorg=";

    fn tls_fixture(location: Option<String>) -> Result<(String, thread::JoinHandle<(bool, bool)>)> {
        use base64::Engine as _;
        let cert = base64::engine::general_purpose::STANDARD.decode(CERT_B64)?;
        let key = base64::engine::general_purpose::STANDARD.decode(PRIVATE_KEY_B64)?;
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(key),
        );
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert)], key)?;
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let url = format!("https://{}", listener.local_addr()?);
        let join = thread::spawn(move || {
            let tcp = accept(&listener);
            let conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            let stream = rustls::StreamOwned::new(conn, tcp);
            let mut got_auth = false;
            let upgraded = accept_hdr(stream, |request: &Request, response: Response| {
                got_auth = observed_auth(request);
                if let Some(location) = location.as_deref() {
                    let mut redirect = ErrorResponse::new(None);
                    *redirect.status_mut() = reqwest::StatusCode::FOUND;
                    redirect
                        .headers_mut()
                        .insert(LOCATION, HeaderValue::from_str(location).unwrap());
                    Err(redirect)
                } else {
                    Ok(response)
                }
            })
            .is_ok();
            (upgraded, got_auth)
        });
        Ok((url, join))
    }

    #[test]
    fn native_websocket_cross_origin_tls_forwarding_is_explicit_and_no_downgrade() -> Result<()> {
        let default = ConnectionSecurity::default();
        for forwarding in [false, true] {
            let (target, target_join) = tls_fixture(None)?;
            let location = target.replacen("https:", "wss:", 1) + "/next";
            let (url, origin_join) = plain_fixture(vec![Some(location)])?;
            let policy = ConnectionSecurity {
                ignore_tls_certificate_errors: true,
                allow_cross_domain_redirects: true,
                allow_credential_forwarding: forwarding,
                ..default
            };
            drop(cloudsync_transfer_io::wait(connect(
                &url,
                "dummy-native-ws",
                policy,
            ))?);
            assert_eq!(origin_join.join().unwrap(), vec![true]);
            assert_eq!(target_join.join().unwrap(), (true, forwarding));
        }
        let denied = TcpListener::bind(("127.0.0.1", 0))?;
        denied.set_nonblocking(true)?;
        let location = format!("ws://{}/downgrade", denied.local_addr()?);
        let (url, origin_join) = tls_fixture(Some(location))?;
        let all = ConnectionSecurity {
            ignore_tls_certificate_errors: true,
            allow_cross_domain_redirects: true,
            allow_credential_forwarding: true,
            ..default
        };
        assert!(cloudsync_transfer_io::wait(connect(&url, "dummy-native-ws", all)).is_err());
        assert_eq!(origin_join.join().unwrap(), (false, true));
        assert!(denied.accept().is_err());
        Ok(())
    }

    #[test]
    fn native_websocket_tls_opt_in_allows_owned_bad_chain_and_hostname_only() -> Result<()> {
        let default = ConnectionSecurity::default();
        for relaxed in [false, true, false] {
            let (url, server) = tls_fixture(None)?;
            let policy = ConnectionSecurity {
                ignore_tls_certificate_errors: relaxed,
                ..default
            };
            let client = cloudsync_transfer_io::wait(connect(&url, "dummy-native-ws", policy));
            assert_eq!(client.is_ok(), relaxed);
            drop(client);
            assert_eq!(server.join().unwrap(), (relaxed, relaxed));
        }
        // A malformed leaf does not become an accepted handshake certificate.
        let verifier = RelaxedCertificateVerification(
            rustls::crypto::ring::default_provider().signature_verification_algorithms,
        );
        let name = ServerName::try_from("fixture.invalid").unwrap();
        assert!(verifier
            .verify_server_cert(
                &CertificateDer::from(b"not DER".to_vec()),
                &[],
                &name,
                &[],
                UnixTime::now()
            )
            .is_err());
        Ok(())
    }
}
