//! Single-owner FTP/FTPS control sessions on Tokio. Body visitors yield
//! at each chunk. Deadlines apply to idle reads/writes, not the whole file.
use super::Ftp;
use anyhow::Result;
use cloudsync_transfer_io::wait;
use std::{
    future::Future,
    io::{self, Read, Write},
    time::{Duration, Instant},
};
use suppaftp::{
    tokio::{
        AsyncDataStream, AsyncNativeTlsConnector, AsyncNativeTlsFtpStream, AsyncNativeTlsStream,
    },
    FtpError, FtpResult,
};
use tokio::net::TcpStream;

fn deadline<T>(f: impl Future<Output = T>) -> io::Result<T> {
    wait(async { tokio::time::timeout(Duration::from_secs(120), f).await })
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "FTP operation timed out"))
}

fn command<T>(f: impl Future<Output = FtpResult<T>>) -> FtpResult<T> {
    deadline(f).map_err(FtpError::ConnectionError)?
}

use cloudsync_transfer_io::dial;

pub(super) struct Data(AsyncDataStream<AsyncNativeTlsStream>);
impl Read for Data {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        deadline(tokio::io::AsyncReadExt::read(&mut self.0, buf))?
    }
}
impl Write for Data {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        deadline(tokio::io::AsyncWriteExt::write(&mut self.0, data))?
    }
    fn flush(&mut self) -> io::Result<()> {
        deadline(tokio::io::AsyncWriteExt::flush(&mut self.0))?
    }
}

pub(super) struct NativeControl(AsyncNativeTlsFtpStream);
impl NativeControl {
    pub(super) fn connect(config: &Ftp) -> Result<Self> {
        let addresses = wait(tokio::net::lookup_host((config.host.as_str(), config.port)))?;
        let start = Instant::now();
        let tcp = Ftp::connect_tcp_with_budget(
            addresses,
            Duration::from_secs(15),
            || start.elapsed(),
            dial,
        )?;
        let mode = Ftp::passive_mode(tcp.peer_addr()?);
        // Connect fallback is over. Never switch peers after login has begun.
        let mut c = command(AsyncNativeTlsFtpStream::connect_with_stream(tcp))?;
        if config.tls {
            // Keep the existing explicit roots and TLS 1.2 data-channel
            // compatibility policy for servers that reset STOR under 1.3.
            let mut builder = suppaftp::native_tls::TlsConnector::builder();
            for ca in &config.ca {
                builder.add_root_certificate(ca.clone());
            }
            builder.max_protocol_version(Some(suppaftp::native_tls::Protocol::Tlsv12));
            // The shared per-connection opt-in covers trust-chain and host
            // certificate errors, on this FTPS connector only. Control and
            // protected data channels use it; no cleartext fallback is added.
            if config.security.ignore_tls_certificate_errors {
                builder.danger_accept_invalid_certs(true);
                builder.danger_accept_invalid_hostnames(true);
            }
            let tls = suppaftp::async_native_tls::TlsConnector::from(builder);
            c = command(c.into_secure(AsyncNativeTlsConnector::from(tls), &config.host))?;
        }
        command(c.login(&config.user, &config.password))?;
        command(c.cwd(&config.root))?;
        c.set_mode(mode);
        command(c.transfer_type(suppaftp::types::FileType::Binary))?;
        c.set_passive_nat_workaround(true);
        Ok(Self(c.passive_stream_builder(|addr| {
            Box::pin(async move {
                tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(addr))
                    .await
                    .map_err(|_| FtpError::ConnectionError(io::ErrorKind::TimedOut.into()))?
                    .map_err(FtpError::ConnectionError)
            })
        })))
    }
    pub(super) fn size(&mut self, path: &str) -> FtpResult<usize> {
        command(self.0.size(path))
    }
    pub(super) fn rename(&mut self, from: &str, to: &str) -> FtpResult<()> {
        command(self.0.rename(from, to))
    }
    pub(super) fn rm(&mut self, path: &str) -> FtpResult<()> {
        command(self.0.rm(path))
    }
    pub(super) fn mkdir(&mut self, path: &str) -> FtpResult<()> {
        command(self.0.mkdir(path))
    }
    pub(super) fn rmdir(&mut self, path: &str) -> FtpResult<()> {
        command(self.0.rmdir(path))
    }
    pub(super) fn resume_transfer(&mut self, offset: usize) -> FtpResult<()> {
        command(self.0.resume_transfer(offset))
    }
    pub(super) fn list(&mut self, path: Option<&str>) -> FtpResult<Vec<String>> {
        command(self.0.list(path))
    }
    pub(super) fn mlsd(&mut self, path: Option<&str>) -> FtpResult<Vec<String>> {
        command(self.0.mlsd(path))
    }
    pub(super) fn finalize_retr_stream(&mut self, s: Data) -> FtpResult<()> {
        command(self.0.finalize_retr_stream(s.0))
    }
    pub(super) fn finalize_put_stream(&mut self, s: Data) -> FtpResult<()> {
        command(self.0.finalize_put_stream(s.0))
    }
    pub(super) fn retr_as_stream(&mut self, path: &str) -> FtpResult<Data> {
        command(self.0.retr_as_stream(path)).map(Data)
    }
    pub(super) fn put_with_stream(&mut self, path: &str) -> FtpResult<Data> {
        command(self.0.put_with_stream(path)).map(Data)
    }
    pub(super) fn put_file(
        &mut self,
        path: &str,
        source: &mut impl Read,
        mut progress: Option<&mut cloudsync_base::transfer::FileProgress>,
    ) -> Result<u64> {
        let mut stream = self.put_with_stream(path)?;
        // Each STOR starts at zero. FileProgress keeps the high-water
        // mark across attempts, including a lost final reply.
        let mut sent = 0u64;
        let mut buf = vec![0; 64 * 1024];
        loop {
            let n = match source.read(&mut buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n])?;
            sent += n as u64;
            if let Some(meter) = progress.as_deref_mut() {
                meter.position(sent);
            }
        }
        self.finalize_put_stream(stream)?;
        Ok(sent)
    }
}
