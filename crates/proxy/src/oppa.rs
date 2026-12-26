//! Oppa / sslhop: TLS, then a raw 32-byte password followed by a SOCKS5
//! destination (command 0x01), plus a separate UDP-over-TLS channel:
//!
//! ```text
//! TCP:         AUTH_RAW32 || 0x01 || SOCKS_ADDR(destination)
//! UDP channel: AUTH_RAW32 || 0x02
//! UDP frame:   BODY_LEN_BE16 || SOCKS_ADDR(channel) || SOCKS_ADDR(destination) || payload
//! ```
//!
//! AUTH_RAW32 is the raw UTF-8 password, exactly 32 bytes: no hashing, no hex
//! decoding, no length or version prefix.

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketBuf, PacketSession,
    Stream, Tasks,
};
use concord_config::proxy::{OppaOpts, ProxyDef, TlsOpts};
use tokio::io::AsyncWriteExt;

use crate::addr_codec::{MAX_ADDR_LEN, SOCKS};
use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::{Decoded, Decoder, Encoder, StreamSession};
use crate::node::Link;
use crate::tlsmap::{TlsSpec, connector};

const PASSWORD_SIZE: usize = 32;
const MAX_UDP_BODY: usize = 2048;
const COMMAND_TCP: u8 = 0x01;
const COMMAND_UDP: u8 = 0x02;

struct Oppa {
    info: OutboundInfo,
    link: Link,
    tls: concord_tls::TlsConnector,
    sni_fallback: String,
    password: String,
    tasks: Tasks,
}

impl Oppa {
    fn check_password(&self) -> io::Result<()> {
        if self.password.len() != PASSWORD_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "oppa: password must be exactly 32 bytes (UTF-8)",
            ));
        }
        Ok(())
    }

    async fn open_tls(&self, cx: &DialCx<'_>) -> io::Result<BoxStream> {
        let raw = self.link.open(cx).await?;
        let tls = self.tls.connect(raw, &self.sni_fallback).await?;
        Ok(Box::new(tls))
    }
}

#[async_trait]
impl Outbound for Oppa {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        self.check_password()?;
        let mut head = Vec::with_capacity(PASSWORD_SIZE + 1 + MAX_ADDR_LEN);
        head.extend_from_slice(self.password.as_bytes());
        head.push(COMMAND_TCP);
        SOCKS.write(dst, &mut head)?;
        let mut stream = self.open_tls(cx).await?;
        stream.write_all(&head).await?;
        stream.flush().await?;
        Ok(stream)
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        self.check_password()?;
        let raw = self.link.open(cx).await?;
        let local = raw
            .tcp()
            .and_then(|tcp| tcp.local_addr().ok())
            .ok_or_else(|| io::Error::other("oppa: no local socket address for the UDP channel"))?;
        let tls = self.tls.connect(raw, &self.sni_fallback).await?;
        let mut stream: BoxStream = Box::new(tls);
        let mut head = Vec::with_capacity(PASSWORD_SIZE + 1);
        head.extend_from_slice(self.password.as_bytes());
        head.push(COMMAND_UDP);
        stream.write_all(&head).await?;
        stream.flush().await?;

        let mut channel = Vec::new();
        SOCKS.write(&Address::Socket(local), &mut channel)?;
        Ok(Arc::new(StreamSession::new(
            stream,
            OppaEncoder { channel },
            OppaDecoder,
            hint.clone(),
            &self.tasks,
        )))
    }
}

struct OppaEncoder {
    channel: Vec<u8>,
}

impl Encoder for OppaEncoder {
    fn headroom(&self) -> usize {
        2 + self.channel.len() + MAX_ADDR_LEN
    }

    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
        let addr_len = SOCKS.len(dst);
        let body_len = self.channel.len() + addr_len + pkt.len();
        if body_len > MAX_UDP_BODY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "oppa: UDP frame body exceeds limit",
            ));
        }
        let len = u16::try_from(body_len).map_err(|_| io::Error::other("datagram too long"))?;
        let head = pkt.prepend(2 + self.channel.len() + addr_len);
        let (len_at, rest) = head.split_at_mut(2);
        len_at.copy_from_slice(&len.to_be_bytes());
        let (chan_at, addr_at) = rest.split_at_mut(self.channel.len());
        chan_at.copy_from_slice(&self.channel);
        SOCKS.write_into(dst, addr_at)?;
        Ok(())
    }
}

struct OppaDecoder;

impl Decoder for OppaDecoder {
    fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded> {
        let Some(&[hi, lo]) = input.get(..2) else {
            return Ok(Decoded::NeedMore);
        };
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        if len == 0 || len > MAX_UDP_BODY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oppa: UDP frame body exceeds limit",
            ));
        }
        let Some(body) = input.get(2..2 + len) else {
            return Ok(Decoded::NeedMore);
        };
        let Some((_channel, used)) = SOCKS.parse(body)? else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oppa: invalid UDP channel address",
            ));
        };
        let rest = body
            .get(used..)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "oppa: short UDP frame"))?;
        let Some((destination, dest_used)) = SOCKS.parse(rest)? else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oppa: invalid UDP destination address",
            ));
        };
        Ok(Decoded::Packet {
            addr: Some(destination),
            payload: 2 + used + dest_used..2 + len,
            consumed: 2 + len,
        })
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &OppaOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    if opts.password.len() != PASSWORD_SIZE {
        return Err(BuildError::invalid(
            "oppa: password must be exactly 32 bytes (UTF-8)",
        ));
    }
    // Vendor compatible mode: the reference clients send no SNI, no ALPN and
    // accept any certificate unless the node asks otherwise.
    let tls = TlsOpts {
        enabled: true,
        server_name: opts.sni.clone(),
        alpn: opts.alpn.clone(),
        alpn_set: true,
        skip_cert_verify: !opts.verify_cert,
        ..TlsOpts::default()
    };
    let sni_fallback = if opts.sni.is_empty() {
        opts.server.clone()
    } else {
        opts.sni.clone()
    };
    let spec = TlsSpec {
        sni: sni_fallback.clone(),
        alpn: tls.alpn.clone(),
    };
    let connector = connector(&tls, spec, ctx, true)?;
    let link = Link::plain(def, &opts.server, opts.port, &ctx.tasks);
    let info = link
        .egress
        .info(OutboundKind::Oppa, &opts.server, opts.port, def.common.udp);
    Ok(Arc::new(Oppa {
        info,
        link,
        tls: connector,
        sni_fallback,
        password: opts.password.clone(),
        tasks: ctx.tasks.clone(),
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

    use super::*;

    #[test]
    fn udp_frame_round_trip_and_limit() {
        let channel = vec![1, 1, 2, 3, 4, 0x12, 0x34];
        let encoder = OppaEncoder {
            channel: channel.clone(),
        };
        let dst = Address::new("1.2.3.4", 53);
        let mut pkt = PacketBuf::with_headroom(encoder.headroom());
        pkt.extend_from_slice(b"dns-query");
        encoder.encode(&mut pkt, &dst).unwrap();
        let mut frame = pkt.as_slice().to_vec();
        let body_len = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
        assert_eq!(body_len, frame.len() - 2);
        let Decoded::Packet {
            addr,
            payload,
            consumed,
        } = OppaDecoder.decode(&mut frame).unwrap()
        else {
            panic!("expected a packet");
        };
        assert_eq!(addr, Some(dst));
        assert_eq!(frame.get(payload).unwrap_or_default(), b"dns-query");
        assert_eq!(consumed, frame.len());

        let mut big = PacketBuf::with_headroom(encoder.headroom());
        big.extend_from_slice(&vec![0u8; MAX_UDP_BODY]);
        assert!(
            encoder
                .encode(&mut big, &Address::new("1.2.3.4", 1))
                .is_err()
        );
    }
}
