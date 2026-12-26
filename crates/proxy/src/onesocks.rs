//! OneSocks (`type: onesocks` / `os`): a plain-TCP stream whose first block in
//! both directions is
//!
//! ```text
//! 01 || P:u8 || random_padding[P] || H[16] || 0x10 || IV[16] || ciphertext
//! ```
//!
//! with `H = MD5(password || "_onesocks")`, `K` the MD5 chain over the raw
//! password bytes and plaintext `SOCKS_ADDR(destination) || payload`. Each
//! direction announces its own IV in band and keeps one continuous AES-CTR
//! counter that is never reset between writes.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession, Stream,
};
use concord_config::proxy::{OneSocksOpts, ProxyDef, TlsOpts};
use md5::{Digest, Md5};
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::addr_codec::SOCKS;
use crate::aesctr::AesCtr;
use crate::ctx::{BuildCtx, BuildError};
use crate::link::simple_link;
use crate::node::Link;

const PROTOCOL_SALT: &str = "_onesocks";
const IV_SIZE: usize = 16;
const HEADER_HMAC_SIZE: usize = 16;
const FRAME_MAGIC: u8 = 0x01;

fn cipher_key_size(name: &str) -> io::Result<usize> {
    let name = name.trim().to_ascii_uppercase();
    match name.as_str() {
        "" | "AES-128-CTR" => Ok(16),
        "AES-192-CTR" => Ok(24),
        "AES-256-CTR" => Ok(32),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("onesocks: unsupported cipher {other}"),
        )),
    }
}

/// D0 = empty, Di = MD5(D(i-1) || seed), truncated to `key_size` bytes.
fn kdf(seed: &[u8], key_size: usize) -> Vec<u8> {
    let mut key: Vec<u8> = Vec::with_capacity(key_size + 16);
    let mut previous: Vec<u8> = Vec::new();
    while key.len() < key_size {
        let mut hasher = Md5::new();
        hasher.update(&previous);
        hasher.update(seed);
        previous = hasher.finalize().to_vec();
        key.extend_from_slice(&previous);
    }
    key.truncate(key_size);
    key
}

fn password_hmac(password: &str) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(password.as_bytes());
    hasher.update(PROTOCOL_SALT.as_bytes());
    hasher.finalize().into()
}

#[derive(Clone, Copy, Default)]
struct PaddingRange {
    min: usize,
    max: usize,
}

impl PaddingRange {
    fn parse(spec: &str) -> io::Result<Self> {
        let spec = spec.trim();
        if spec.is_empty() {
            return Ok(PaddingRange::default());
        }
        let Some((lower, upper)) = spec.split_once('-') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "onesocks: padding must look like xx-xx",
            ));
        };
        let lower: i64 = lower.trim().parse().map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("onesocks: padding minimum: {err}"),
            )
        })?;
        let upper: i64 = upper.trim().parse().map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("onesocks: padding maximum: {err}"),
            )
        })?;
        if lower < 0 || upper > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("onesocks: padding bounds out of range: {spec}"),
            ));
        }
        if upper - lower <= 0 {
            return Ok(PaddingRange::default());
        }
        Ok(PaddingRange {
            min: lower as usize,
            max: upper as usize,
        })
    }

    fn pick(self) -> io::Result<usize> {
        if self.max <= self.min {
            return Ok(0);
        }
        let raw: u32 = rand::rng().random();
        let span = (self.max - self.min) as u32;
        Ok(self.min + (raw % span) as usize)
    }
}

fn build_header(hmac: &[u8; 16], padding: usize, iv: &[u8; IV_SIZE]) -> io::Result<Vec<u8>> {
    let padding_len = u8::try_from(padding).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "onesocks: invalid padding length",
        )
    })?;
    let mut header = Vec::with_capacity(2 + padding + HEADER_HMAC_SIZE + 1 + IV_SIZE);
    header.push(FRAME_MAGIC);
    header.push(padding_len);
    if padding > 0 {
        let mut random_padding = vec![0u8; padding];
        rand::rng().fill(random_padding.as_mut_slice());
        header.extend_from_slice(&random_padding);
    }
    header.extend_from_slice(hmac);
    header.push(IV_SIZE as u8);
    header.extend_from_slice(iv);
    Ok(header)
}

struct OneSocks {
    info: OutboundInfo,
    link: Link,
    key: Vec<u8>,
    hmac: [u8; 16],
    padding: PaddingRange,
}

#[async_trait]
impl Outbound for OneSocks {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let mut address = Vec::new();
        SOCKS.write(dst, &mut address)?;
        let mut iv = [0u8; IV_SIZE];
        rand::rng().fill(&mut iv);
        let mut encrypt = AesCtr::new(&self.key, &iv)?;
        let padding = self.padding.pick()?;
        let header = build_header(&self.hmac, padding, &iv)?;
        encrypt.apply(&mut address);
        let mut request = header;
        request.extend_from_slice(&address);
        let stream = self.link.open(cx).await?;
        // The reference client writes the request block at dial time; reading
        // must not be the first side to act or server-first protocols deadlock.
        let conn =
            OneSocksConn::start(stream, self.key.clone(), self.hmac, encrypt, &request).await?;
        Ok(Box::new(conn))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::Error::other("onesocks: UDP is not implemented"))
    }
}

/// The OneSocks stream: the request block and destination address are written
/// eagerly at dial time, writes continue on the outbound CTR stream, and the
/// server block is read lazily on the first Read.
struct OneSocksConn<S> {
    inner: S,
    key: Vec<u8>,
    hmac: [u8; 16],
    encrypt: AesCtr,
    decrypt: Option<AesCtr>,
    read_done: bool,
    head: [u8; 2],
    head_got: usize,
    rest: Vec<u8>,
    rest_need: usize,
    rest_got: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<S: AsyncWrite + Unpin> OneSocksConn<S> {
    async fn start(
        mut inner: S,
        key: Vec<u8>,
        hmac: [u8; 16],
        encrypt: AesCtr,
        request: &[u8],
    ) -> io::Result<Self> {
        inner.write_all(request).await?;
        inner.flush().await?;
        Ok(OneSocksConn {
            inner,
            key,
            hmac,
            encrypt,
            decrypt: None,
            read_done: false,
            head: [0u8; 2],
            head_got: 0,
            rest: Vec::new(),
            rest_need: 0,
            rest_got: 0,
            write_buf: Vec::new(),
            write_pos: 0,
        })
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let pending = self.write_buf.get(self.write_pos..).unwrap_or_default();
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> OneSocksConn<S> {
    fn poll_read_block(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.read_done {
                return Poll::Ready(Ok(()));
            }
            if self.head_got < 2 {
                let mut read = ReadBuf::new(self.head.get_mut(self.head_got..).unwrap_or_default());
                ready!(Pin::new(&mut self.inner).poll_read(cx, &mut read))?;
                let n = read.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                self.head_got += n;
                if self.head_got < 2 {
                    continue;
                }
                if self.head[0] != FRAME_MAGIC {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "onesocks: unexpected response magic",
                    )));
                }
                let padding = usize::from(self.head[1]);
                self.rest_need = padding + HEADER_HMAC_SIZE + 1 + IV_SIZE;
                self.rest = vec![0u8; self.rest_need];
                self.rest_got = 0;
            }
            if self.rest_got < self.rest_need {
                let mut read = ReadBuf::new(self.rest.get_mut(self.rest_got..).unwrap_or_default());
                ready!(Pin::new(&mut self.inner).poll_read(cx, &mut read))?;
                let n = read.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                self.rest_got += n;
                if self.rest_got < self.rest_need {
                    continue;
                }
            }
            let padding = self.rest_need - HEADER_HMAC_SIZE - 1 - IV_SIZE;
            let hmac_at = self
                .rest
                .get(padding..padding + HEADER_HMAC_SIZE)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "onesocks: short header")
                })?;
            if hmac_at != self.hmac {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "onesocks: response hmac mismatch",
                )));
            }
            let marker = self
                .rest
                .get(padding + HEADER_HMAC_SIZE)
                .copied()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "onesocks: short header")
                })?;
            if usize::from(marker) != IV_SIZE {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "onesocks: unexpected response iv length",
                )));
            }
            let iv_start = padding + HEADER_HMAC_SIZE + 1;
            let iv_slice = self.rest.get(iv_start..iv_start + IV_SIZE).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "onesocks: short header")
            })?;
            let mut iv = [0u8; IV_SIZE];
            iv.copy_from_slice(iv_slice);
            match AesCtr::new(&self.key, &iv) {
                Ok(decrypt) => self.decrypt = Some(decrypt),
                Err(err) => return Poll::Ready(Err(err)),
            }
            self.read_done = true;
            return Poll::Ready(Ok(()));
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for OneSocksConn<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_read_block(cx))?;
        let start = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        let filled = buf.filled_mut();
        let n = filled.len();
        if n > start
            && let Some(cipher) = this.decrypt.as_mut()
            && let Some(slice) = filled.get_mut(start..)
        {
            cipher.apply(slice);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for OneSocksConn<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Keep at most one bounded ciphertext chunk while the carrier stalls.
        let n = data.len().min(8192);
        this.write_buf.reserve_exact(n);
        this.write_buf
            .extend_from_slice(data.get(..n).unwrap_or_default());
        this.encrypt.apply(&mut this.write_buf);
        this.write_pos = 0;
        match this.poll_drain(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            _ => Poll::Ready(Ok(n)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for OneSocksConn<S> {
    concord_common::stream_policy!(default: all);
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &OneSocksOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    if opts.password.is_empty() {
        return Err(BuildError::invalid("onesocks: password is required"));
    }
    let key_size =
        cipher_key_size(&opts.cipher).map_err(|err| BuildError::invalid(err.to_string()))?;
    let padding = PaddingRange::parse(&opts.padding_len)
        .map_err(|err| BuildError::invalid(err.to_string()))?;
    let link = simple_link(def, &opts.server, opts.port, &TlsOpts::default(), ctx)?;
    let info = link
        .egress
        .info(OutboundKind::OneSocks, &opts.server, opts.port, false);
    Ok(Arc::new(OneSocks {
        info,
        link,
        key: kdf(opts.password.as_bytes(), key_size),
        hmac: password_hmac(&opts.password),
        padding,
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

    use super::*;

    const PASSWORD: &str = "s3cr3t-password";

    #[test]
    fn kdf_and_hmac_vectors() {
        assert_eq!(
            hex::encode(kdf(PASSWORD.as_bytes(), 16)),
            "c00739644533eff7cd608a3a2f5dc4dd"
        );
        assert_eq!(
            hex::encode(kdf(PASSWORD.as_bytes(), 32)),
            "c00739644533eff7cd608a3a2f5dc4dd3955cd98fc9025f21c48ba5d2a2c9ebe"
        );
        assert_eq!(
            hex::encode(password_hmac(PASSWORD)),
            "bc01d219e20e41de385cb4ffd5746365"
        );
    }

    #[test]
    fn padding_window() {
        for (spec, want) in [
            ("", (0, 0)),
            ("8-64", (8, 64)),
            ("0-1", (0, 1)),
            ("5-5", (0, 0)),
        ] {
            let got = PaddingRange::parse(spec).unwrap();
            assert_eq!((got.min, got.max), want, "{spec}");
        }
        for bad in ["8", "8-", "a-b", "1-2-3", "-5", "1-300"] {
            assert!(PaddingRange::parse(bad).is_err(), "accepted {bad}");
        }
    }

    #[tokio::test]
    async fn request_block_is_sent_at_start() {
        use tokio::io::AsyncReadExt;

        let password = PASSWORD;
        let key = kdf(password.as_bytes(), 16);
        let hmac = password_hmac(password);
        let iv = [7u8; 16];
        let mut encrypt = AesCtr::new(&key, &iv).unwrap();
        let header = build_header(&hmac, 4, &iv).unwrap();
        let mut dst = Vec::new();
        SOCKS
            .write(&Address::new("example.com", 443), &mut dst)
            .unwrap();
        encrypt.apply(&mut dst);
        let mut request = header;
        request.extend_from_slice(&dst);

        let (client, mut server) = tokio::io::duplex(1024);
        let _conn = OneSocksConn::start(client, key, hmac, encrypt, &request)
            .await
            .unwrap();
        let mut seen = vec![0u8; request.len()];
        server.read_exact(&mut seen).await.unwrap();
        assert_eq!(seen, request);
    }

    #[test]
    fn header_layout() {
        let hmac = password_hmac(PASSWORD);
        let iv = [7u8; 16];
        let header = build_header(&hmac, 4, &iv).unwrap();
        assert_eq!(header.len(), 2 + 4 + 16 + 1 + 16);
        assert_eq!(header.get(..2), Some([FRAME_MAGIC, 4].as_slice()));
        assert_eq!(header.get(6..22), Some(hmac.as_slice()));
        assert_eq!(header.get(22), Some(&16));
        assert_eq!(header.get(23..39), Some(iv.as_slice()));
    }

    #[tokio::test]
    async fn bounded_write_under_backpressure() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (tx, mut rx) = tokio::io::duplex(127);
        let enc = AesCtr::new(&[0; 16], &[0; 16]).unwrap();
        let mut stream = OneSocksConn::start(tx, vec![0; 16], [0; 16], enc, &[])
            .await
            .unwrap();
        let data = vec![42u8; 1024 * 1024 + 3];
        let n = stream.write(&data).await.unwrap();
        assert!(n > 0 && n <= 8192);
        assert!(stream.write_buf.capacity() <= 8192);
        let mut wire = vec![0; data.len()];
        let (sent, received) = tokio::join!(
            async {
                stream.write_all(&data[n..]).await?;
                stream.flush().await
            },
            rx.read_exact(&mut wire)
        );
        sent.unwrap();
        received.unwrap();
        assert!(stream.write_buf.capacity() <= 8192);
        AesCtr::new(&[0; 16], &[0; 16]).unwrap().apply(&mut wire);
        assert_eq!(wire, data);
    }
}
