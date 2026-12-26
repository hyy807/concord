//! Heysocks (XStream) first-block builder and stream framing.
//!
//! The outbound opens a plain stream (raw TCP, or the XStream frames inside an
//! XHTTP carrier) and sends:
//!
//! ```text
//! [128 byte fake TCP header]      <- provider-supplied decoy, rest random
//! [16 byte H]                     <- MD5(seed_ascii + Salt)
//! [N byte raw HMAC key]           <- hex-decoded part2 of the password
//! [0x10]                          <- IV length marker (16)
//! [16 byte client IV]
//! [AES-CTR(destination address)]  <- same continuous keystream
//! [AES-CTR(payload) ...]
//! ```
//!
//! The AES key is MD5(seed_ascii) (aes-128-ctr). The server reply mirrors the
//! same header shape with its own fresh IV.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use concord_common::Stream;
use md5::{Digest, Md5};
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::aesctr::AesCtr;

pub(crate) const SALT: &str = "do not hack this protocol please";
pub(crate) const FAKE_HEADER_LENGTH: usize = 128;
pub(crate) const IV_LENGTH: usize = 16;

#[derive(Clone, Debug, Default)]
pub(crate) struct Config {
    pub(crate) seed: String,
    pub(crate) extra_hex: String,
    pub(crate) fake_tcp_hex: String,
}

// Bound input before allocating decoded keys, decoys or handshake buffers.
pub(crate) fn check_field(s: &str) -> io::Result<()> {
    if s.len() > 8192 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "xstream: handshake field exceeds 8 KiB",
        ));
    }
    Ok(())
}

/// Splits `<seed>:<hex>` and validates both halves.
pub(crate) fn parse_password(password: &str) -> io::Result<(String, String)> {
    let Some((seed, extra_hex)) = password.split_once(':') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            r#"xstream: password must be "<seed>:<hex>""#,
        ));
    };
    check_field(seed)?;
    check_field(extra_hex)?;
    let seed = seed.trim().to_string();
    let extra_hex = extra_hex.trim().to_string();
    if seed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "xstream: empty seed",
        ));
    }
    if hex::decode(&extra_hex).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "xstream: password key is not hex",
        ));
    }
    Ok((seed, extra_hex))
}

/// H = MD5(seed + Salt).
pub(crate) fn token_hmac(seed: &str) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(seed.as_bytes());
    hasher.update(SALT.as_bytes());
    hasher.finalize().into()
}

/// The AES-128 key: MD5(seed).
pub(crate) fn key(seed: &str) -> [u8; 16] {
    Md5::digest(seed.as_bytes()).into()
}

/// Assembles the opening flight and returns it with the encryption stream that
/// must be reused for every later write on the same connection (CTR never resets).
/// `address` is already SOCKS5-encoded.
pub(crate) fn build_first_block(
    config: &Config,
    address: &[u8],
) -> io::Result<(Vec<u8>, AesCtr, [u8; 16], usize)> {
    check_field(&config.fake_tcp_hex)?;
    check_field(&config.extra_hex)?;
    let extra_key = hex::decode(&config.extra_hex).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("xstream: decode password key: {err}"),
        )
    })?;
    let iv_offset = FAKE_HEADER_LENGTH + 16 + extra_key.len();
    let handshake_len = iv_offset + 1 + IV_LENGTH;
    let mut handshake = vec![0u8; handshake_len];

    let decoy = hex::decode(&config.fake_tcp_hex).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("xstream: decode fake-net.tcp: {err}"),
        )
    })?;
    let copy_len = decoy.len().min(FAKE_HEADER_LENGTH);
    if let Some(head) = handshake.get_mut(..copy_len)
        && let Some(src) = decoy.get(..copy_len)
    {
        head.copy_from_slice(src);
    }
    if copy_len < FAKE_HEADER_LENGTH
        && let Some(tail) = handshake.get_mut(copy_len..FAKE_HEADER_LENGTH)
    {
        rand::rng().fill(tail);
    }
    if let Some(hmac_at) = handshake.get_mut(FAKE_HEADER_LENGTH..FAKE_HEADER_LENGTH + 16) {
        hmac_at.copy_from_slice(&token_hmac(&config.seed));
    }
    if let Some(extra_at) = handshake.get_mut(FAKE_HEADER_LENGTH + 16..iv_offset) {
        extra_at.copy_from_slice(&extra_key);
    }
    if let Some(marker) = handshake.get_mut(iv_offset) {
        *marker = IV_LENGTH as u8;
    }
    let mut iv = [0u8; IV_LENGTH];
    rand::rng().fill(&mut iv);
    if let Some(iv_at) = handshake.get_mut(iv_offset + 1..iv_offset + 1 + IV_LENGTH) {
        iv_at.copy_from_slice(&iv);
    }

    let aes_key = key(&config.seed);
    let mut encrypt = AesCtr::new(&aes_key, &iv)?;
    let mut encrypted_address = address.to_vec();
    encrypt.apply(&mut encrypted_address);
    let mut first_block = handshake;
    first_block.extend_from_slice(&encrypted_address);
    Ok((first_block, encrypt, aes_key, iv_offset))
}

#[derive(Clone, Copy)]
enum Handshake {
    Base { got: usize },
    Marker { shift: usize },
    Iv { have: usize },
    Done,
}

/// Wraps the raw stream of the xhttp transport. Writes ride the continuous
/// AES-CTR keystream opened by the first block; the first Read lazily consumes
/// the server's header so neither side ever blocks waiting on the other.
pub(crate) struct XStreamConn<S> {
    inner: S,
    encrypt: AesCtr,
    decrypt: Option<AesCtr>,
    key: [u8; 16],
    iv_offset: usize,
    handshake: Handshake,
    server_iv: [u8; IV_LENGTH],
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<S> XStreamConn<S> {
    pub(crate) fn new(inner: S, encrypt: AesCtr, key: [u8; 16], iv_offset: usize) -> Self {
        XStreamConn {
            inner,
            encrypt,
            decrypt: None,
            key,
            iv_offset,
            handshake: Handshake::Base { got: 0 },
            server_iv: [0; IV_LENGTH],
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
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

impl<S: AsyncRead + Unpin> XStreamConn<S> {
    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.handshake {
                Handshake::Base { mut got } => {
                    let mut buf = [0u8; 512];
                    let need = self.iv_offset.saturating_sub(got);
                    let take = need.min(buf.len());
                    let mut read = ReadBuf::new(buf.get_mut(..take).unwrap_or_default());
                    ready!(Pin::new(&mut self.inner).poll_read(cx, &mut read))?;
                    let n = read.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    got += n;
                    self.handshake = if got >= self.iv_offset {
                        Handshake::Marker { shift: 0 }
                    } else {
                        Handshake::Base { got }
                    };
                }
                Handshake::Marker { mut shift } => {
                    let mut byte = [0u8; 1];
                    let mut read = ReadBuf::new(&mut byte);
                    ready!(Pin::new(&mut self.inner).poll_read(cx, &mut read))?;
                    if read.filled().is_empty() {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    let marker = byte[0];
                    self.handshake = Handshake::Marker { shift: shift + 1 };
                    if marker == IV_LENGTH as u8 {
                        self.handshake = Handshake::Iv { have: 0 };
                    } else {
                        shift += 1;
                        if shift > 10 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "xstream: IV offset padding too large",
                            )));
                        }
                    }
                }
                Handshake::Iv { mut have } => {
                    let mut read = ReadBuf::new(self.server_iv.get_mut(have..).unwrap_or_default());
                    ready!(Pin::new(&mut self.inner).poll_read(cx, &mut read))?;
                    let n = read.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    have += n;
                    self.handshake = Handshake::Iv { have };
                    if have >= IV_LENGTH {
                        let iv = self.server_iv;
                        match AesCtr::new(&self.key, &iv) {
                            Ok(decrypt) => self.decrypt = Some(decrypt),
                            Err(err) => return Poll::Ready(Err(err)),
                        }
                        self.handshake = Handshake::Done;
                    }
                }
                Handshake::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for XStreamConn<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_handshake(cx))?;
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

impl<S: AsyncWrite + Unpin> AsyncWrite for XStreamConn<S> {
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

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for XStreamConn<S> {
    concord_common::stream_policy!(default: all);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

    use super::*;

    #[tokio::test]
    async fn fragmented_handshake_and_padding_limit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for padding in [0, 10, 11] {
            let (tx, mut peer) = tokio::io::duplex(1);
            let mut conn =
                XStreamConn::new(tx, AesCtr::new(&[0; 16], &[0; 16]).unwrap(), [0; 16], 145);
            let mut packet = vec![0; 145 + padding];
            packet.push(16);
            packet.extend_from_slice(&[1; 16]);
            let mut body = *b"hello";
            AesCtr::new(&[0; 16], &[1; 16]).unwrap().apply(&mut body);
            packet.extend_from_slice(&body);
            let send = tokio::spawn(async move { peer.write_all(&packet).await });
            let mut out = [0; 5];
            let result = conn.read_exact(&mut out).await;
            drop(conn);
            let sent = send.await.unwrap();
            if padding > 10 {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            } else {
                sent.unwrap();
                result.unwrap();
                assert_eq!(&out, b"hello");
            }
        }
    }

    #[test]
    fn token_and_key_vectors() {
        let seed = "0011223344556677889900aabbccddee";
        assert_eq!(
            hex::encode(token_hmac(seed)),
            "1ce911cc17e945f643d97714de79134c"
        );
        assert_eq!(hex::encode(key(seed)), "421650a8b4f04e7d0a0438df62933aef");
    }

    #[test]
    fn oversized_handshake_material_is_rejected() {
        assert!(parse_password(&format!("seed:{}", "aa".repeat(4097))).is_err());
        let config = Config {
            fake_tcp_hex: "aa".repeat(4097),
            ..Config::default()
        };
        assert!(build_first_block(&config, &[]).is_err());
    }

    #[test]
    fn parse_password_contract() {
        assert!(parse_password("seed:aabb").is_ok());
        assert!(parse_password("seed").is_err());
        assert!(parse_password(":aabb").is_err());
        assert!(parse_password("seed:zz").is_err());
    }

    #[test]
    fn first_block_layout_and_round_trip() {
        let config = Config {
            seed: "0011223344556677889900aabbccddee".into(),
            extra_hex: "aabbccddeeff00112233445566778899".into(),
            fake_tcp_hex: "16030100f0010000".into(),
        };
        let address = vec![1, 2, 3, 4, 0x01, 0xbb];
        let (block, mut encrypt, key, iv_offset) = build_first_block(&config, &address).unwrap();
        assert_eq!(iv_offset, 128 + 16 + 16);
        assert_eq!(block.len(), iv_offset + 1 + 16 + address.len());
        assert_eq!(block.get(..4), Some(b"\x16\x03\x01\x00".as_slice()));
        assert_eq!(
            block.get(128..144),
            Some(token_hmac(&config.seed).as_slice())
        );
        assert_eq!(block.get(iv_offset), Some(&0x10));
        // The peer decrypts the address with a fresh CTR using the announced IV.
        let mut iv = [0u8; 16];
        iv.copy_from_slice(block.get(iv_offset + 1..iv_offset + 17).unwrap());
        let mut peer = AesCtr::new(&key, &iv).unwrap();
        let mut cipher_address = block.get(iv_offset + 17..).unwrap().to_vec();
        peer.apply(&mut cipher_address);
        assert_eq!(cipher_address, address);
        // The client's own keystream continues across blocks.
        let mut chunk = b"hello".to_vec();
        let mut expected = chunk.clone();
        peer.apply(&mut expected);
        encrypt.apply(&mut chunk);
        assert_eq!(chunk, expected);
    }

    #[tokio::test]
    async fn stalled_streams() {
        use tokio::io::AsyncWriteExt;
        let data = vec![42u8; 1024 * 1024];
        let mut streams = Vec::new();
        let mut retained = 0;
        for _ in 0..64 {
            let (tx, rx) = tokio::io::duplex(127);
            let mut conn =
                XStreamConn::new(tx, AesCtr::new(&[0; 16], &[0; 16]).unwrap(), [0; 16], 145);
            let n = conn.write(&data).await.unwrap();
            assert!(n > 0);
            retained += conn.write_buf.capacity();
            streams.push((conn, rx));
        }
        assert!(retained <= 512 * 1024);
        assert_eq!(streams.len(), 64);
    }

    #[tokio::test]
    async fn bounded_write_under_backpressure() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (tx, mut rx) = tokio::io::duplex(127);
        let enc = AesCtr::new(&[0; 16], &[0; 16]).unwrap();
        let mut stream = XStreamConn::new(tx, enc, [0; 16], 0);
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
