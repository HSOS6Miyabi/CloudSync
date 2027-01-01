//! Asynchronous HTTP for code which still uses a borrowed Read/Write visitor.
//! Network polls, including bounded response reads, yield the current job.
use super::wait;
use bytes::{Buf, Bytes};
use reqwest::{Client, Error, Request, RequestBuilder};
use std::io::{self, Read};

pub trait RequestIo {
    fn send_io(self) -> Result<Response, Error>;
}

impl RequestIo for RequestBuilder {
    fn send_io(self) -> Result<Response, Error> {
        wait(async { self.send().await.map(Response::from) })
    }
}

pub fn execute(client: &Client, request: Request) -> Result<Response, Error> {
    wait(async { client.execute(request).await.map(Response::from) })
}

// Select either the Read adapter or a consuming bytes/json/text accessor.
// Read stores a partially consumed HTTP chunk in remainder; the consuming
// accessors historically delegate directly to inner and do not prepend it.
// Do not interleave these modes when validating a body or digest.
#[derive(Debug)]
pub struct Response {
    inner: reqwest::Response,
    remainder: Bytes,
}

impl From<reqwest::Response> for Response {
    fn from(inner: reqwest::Response) -> Self {
        Self {
            inner,
            remainder: Bytes::new(),
        }
    }
}

impl std::ops::Deref for Response {
    type Target = reqwest::Response;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl Response {
    pub fn error_for_status(self) -> Result<Self, Error> {
        self.inner.error_for_status_ref()?;
        Ok(self)
    }
    pub fn bytes(self) -> Result<Bytes, Error> {
        wait(self.inner.bytes())
    }
    pub fn json<T: serde::de::DeserializeOwned>(self) -> Result<T, Error> {
        wait(self.inner.json())
    }
    pub fn text(self) -> Result<String, Error> {
        wait(self.inner.text())
    }
}

impl Read for Response {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.remainder.is_empty() {
            let Some(bytes) =
                wait(self.inner.chunk()).map_err(|e| io::Error::other(e.without_url()))?
            else {
                return Ok(0);
            };
            // Retain the rest of a transport chunk instead of throwing away
            // bytes when a synchronous visitor asks for a smaller buffer.
            self.remainder = bytes;
        }
        let n = out.len().min(self.remainder.len());
        self.remainder.copy_to_slice(&mut out[..n]);
        Ok(n)
    }
}
