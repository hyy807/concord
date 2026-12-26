use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, ready};

use concord_common::layered::{HeadRead, ReadLayer};
use concord_common::{Address, BoxRead, BoxWrite, Stream};
use concord_tls::{TlsConn, TlsRead, TlsWrite};
use concord_transport::Outgoing;
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::vision_io::{VisionRead, VisionWrite};
use crate::addr_codec::VMESS;
use crate::lazy::HeadFirst;

pub(crate) const FLOW_VISION: &str = "xtls-rprx-vision";
pub(crate) const CMD_TCP: u8 = 1;
pub(crate) const CMD_UDP: u8 = 2;
pub(crate) const CMD_MUX: u8 = 3;

pub(crate) fn request_header(
    user: &[u8; 16],
    flow: Option<&str>,
    command: u8,
    dst: &Address,
) -> io::Result<Vec<u8>> {
    let mut addons = Vec::new();
    if let Some(flow) = flow {
        addons.push(0x0a);
        addons.push(u8::try_from(flow.len()).map_err(|_| io::Error::other("flow too long"))?);
        addons.extend_from_slice(flow.as_bytes());
    }
    let mut out = Vec::with_capacity(32 + addons.len());
    out.push(0);
    out.extend_from_slice(user);
    out.push(u8::try_from(addons.len()).map_err(|_| io::Error::other("addons too long"))?);
    out.extend_from_slice(&addons);
    out.push(command);
    if command != CMD_MUX {
        VMESS.write(dst, &mut out)?;
    }
    Ok(out)
}

/// The vendor X365 request framing:
/// `"X365" | version(1) | cmd | uuid(16) | port(2) | [addrType | addr] | payload`,
/// where `addrType | addr` uses VLESS/VMess address types (IPv4 1, domain 2
/// with its length prefix, IPv6 3), not the SOCKS5 layout. `X365_VARIANT` keeps
/// the reference implementation's experimental bit switches (1: force the UDP
/// command, 2: little-endian port, 4: ASCII uuid).
pub(crate) fn x365_request_header(
    user: &[u8; 16],
    command: u8,
    dst: &Address,
) -> io::Result<Vec<u8>> {
    let variant: u32 = std::env::var("X365_VARIANT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let mux = command == CMD_MUX;
    let command = if command == CMD_TCP && variant & 1 == 0 {
        CMD_TCP
    } else {
        CMD_UDP
    };
    let mut out = Vec::with_capacity(5 + 16 + 2 + 1 + 257);
    out.extend_from_slice(b"X365");
    out.push(1);
    out.push(command);
    if variant & 4 != 0 {
        out.extend_from_slice(uuid_text(user).as_bytes());
    } else {
        out.extend_from_slice(user);
    }
    let port = dst.port();
    if variant & 2 != 0 {
        out.extend_from_slice(&port.to_le_bytes());
    } else {
        out.extend_from_slice(&port.to_be_bytes());
    }
    if !mux {
        // Go writes `dst.AddrType` and `dst.Addr` where the type comes from
        // `vless.Atyp*` (1/2/3), i.e. the VMess/VLESS encoding without its
        // leading port. `VMESS.write` yields `[port][atyp][addr]`.
        let mut wire = Vec::new();
        VMESS.write(dst, &mut wire)?;
        out.extend_from_slice(wire.get(2..).unwrap_or_default());
    }
    Ok(out)
}

fn uuid_text(user: &[u8; 16]) -> String {
    let mut text = String::with_capacity(36);
    for (index, byte) in user.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

enum Response {
    Head { buf: [u8; 2], have: usize },
    Skip(usize),
    Done,
}

/// Reads and drops the `[version][addons length][addons]` that a VLESS server
/// sends before the first payload byte.
pub(crate) struct ResponseHead {
    state: Response,
}

impl ResponseHead {
    /// A server's request header was read before the stream was wrapped.
    #[cfg(feature = "server")]
    fn passed() -> Self {
        ResponseHead {
            state: Response::Done,
        }
    }
}

pub(crate) fn response_skip<S>(inner: S) -> HeadRead<S, ResponseHead> {
    HeadRead::new(
        inner,
        ResponseHead {
            state: Response::Head {
                buf: [0; 2],
                have: 0,
            },
        },
    )
}

/// Reads and validates the 5-byte `"X365" | status` response head.
pub(crate) struct X365ResponseHead {
    buf: [u8; 5],
    have: usize,
    done: bool,
}

pub(crate) fn response_skip_x365<S>(inner: S) -> HeadRead<S, X365ResponseHead> {
    HeadRead::new(
        inner,
        X365ResponseHead {
            buf: [0; 5],
            have: 0,
            done: false,
        },
    )
}

impl ReadLayer for X365ResponseHead {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        inner: &mut R,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.done {
                return Pin::new(&mut *inner).poll_read(cx, out);
            }
            let mut read = ReadBuf::new(self.buf.get_mut(self.have..).unwrap_or_default());
            ready!(Pin::new(&mut *inner).poll_read(cx, &mut read))?;
            let n = read.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.have += n;
            if self.have == 5 {
                if self.buf.get(..4) != Some(b"X365".as_slice()) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "x365: bad magic",
                    )));
                }
                if let Some(&status) = self.buf.get(4)
                    && status != 0
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("x365: server status 0x{status:02x}"),
                    )));
                }
                self.done = true;
            }
        }
    }
}

impl ReadLayer for ResponseHead {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        inner: &mut R,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match &mut self.state {
                Response::Head { buf, have } => {
                    let tail = buf.get_mut(*have..).unwrap_or_default();
                    let mut read = ReadBuf::new(tail);
                    ready!(Pin::new(&mut *inner).poll_read(cx, &mut read))?;
                    let n = read.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    *have += n;
                    if *have == 2 {
                        let [version, addons] = *buf;
                        if version != 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected response version",
                            )));
                        }
                        self.state = if addons == 0 {
                            Response::Done
                        } else {
                            Response::Skip(usize::from(addons))
                        };
                    }
                }
                Response::Skip(left) => {
                    let mut scratch = [0u8; 256];
                    let take = (*left).min(scratch.len());
                    let mut read = ReadBuf::new(scratch.get_mut(..take).unwrap_or_default());
                    ready!(Pin::new(&mut *inner).poll_read(cx, &mut read))?;
                    let n = read.filled().len();
                    if n == 0 || n >= *left {
                        self.state = Response::Done;
                    } else {
                        *left -= n;
                    }
                }
                Response::Done => return Pin::new(&mut *inner).poll_read(cx, out),
            }
        }
    }
}

const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
const SERVER_HANDSHAKE: [u8; 3] = [0x16, 0x03, 0x03];
const CLIENT_HANDSHAKE: [u8; 2] = [0x16, 0x03];
const APPLICATION_DATA: [u8; 3] = [0x17, 0x03, 0x03];
const PADDING_HEADER: usize = 16 + 1 + 2 + 2;
const BUFFER_LIMIT: usize = 8192 - PADDING_HEADER;
const COMMAND_CONTINUE: u8 = 0;
const COMMAND_END: u8 = 1;
const COMMAND_DIRECT: u8 = 2;

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

fn be16(data: &[u8], at: usize) -> Option<u16> {
    let pair = data.get(at..at + 2)?;
    Some(u16::from_be_bytes([*pair.first()?, *pair.get(1)?]))
}

/// sing-vmess's TLS sniffing on the first few packets (`vless/vision.go:254-276`), which decides
/// whether the inner connection is TLS 1.3 and may go direct.
#[derive(Clone, Copy)]
struct Filter {
    packets_to_filter: i32,
    is_tls: bool,
    is_tls12_or_above: bool,
    enable_xtls: bool,
    cipher: u16,
    remaining_server_hello: u16,
}

impl Filter {
    fn new() -> Self {
        Filter {
            packets_to_filter: 8,
            is_tls: false,
            is_tls12_or_above: false,
            enable_xtls: false,
            cipher: 0,
            remaining_server_hello: 0,
        }
    }

    fn run(&mut self, buffer: &[u8]) {
        if self.packets_to_filter <= 0 {
            return;
        }
        let len = buffer.len();
        self.packets_to_filter -= 1;
        let mut index = find(buffer, &SERVER_HANDSHAKE);
        if let Some(at) = index {
            if len > at + 5 && buffer.starts_with(&SERVER_HANDSHAKE) {
                self.is_tls = true;
                if buffer.get(5) == Some(&2) {
                    self.remaining_server_hello = be16(buffer, at + 3).unwrap_or(0).wrapping_add(5);
                    self.is_tls12_or_above = true;
                    if len - at >= 79 && self.remaining_server_hello >= 79 {
                        let session_id_len = usize::from(buffer.get(at + 43).copied().unwrap_or(0));
                        let cipher_offset = at + 43 + session_id_len + 1;
                        if cipher_offset + 2 <= len {
                            self.cipher = be16(buffer, cipher_offset).unwrap_or(0);
                        }
                    }
                }
            }
        } else if let Some(at) = find(buffer, &CLIENT_HANDSHAKE) {
            index = Some(at);
            if len > at + 5 && buffer.get(at + 5) == Some(&1) {
                self.is_tls = true;
            }
        }
        if self.remaining_server_hello > 0 {
            let mut end = usize::from(self.remaining_server_hello);
            let start = index.unwrap_or(0);
            if start + end > len {
                end = len;
                self.remaining_server_hello -=
                    u16::try_from(end.saturating_sub(start)).unwrap_or(0);
            } else {
                self.remaining_server_hello -= u16::try_from(end).unwrap_or(0);
                end += start;
            }
            let window = buffer.get(start..end).unwrap_or_default();
            if find(window, &TLS13_SUPPORTED_VERSIONS).is_some() {
                if matches!(self.cipher, 0x1301..=0x1304) {
                    self.enable_xtls = true;
                }
                self.packets_to_filter = 0;
            } else if self.remaining_server_hello == 0 {
                self.packets_to_filter = 0;
            }
        }
    }
}

fn apply_padding(
    out: &mut Vec<u8>,
    content: &[u8],
    command: u8,
    user: &mut Option<[u8; 16]>,
    padding_tls: bool,
) {
    let content_len = content.len();
    let mut rng = rand::rng();
    let padding = if content_len < 900 {
        if padding_tls {
            rng.random_range(0..500usize) + 900 - content_len
        } else {
            rng.random_range(0..256usize)
        }
    } else {
        0
    };
    if let Some(id) = user.take() {
        out.extend_from_slice(&id);
    }
    out.push(command);
    out.extend_from_slice(&u16::try_from(content_len).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(&u16::try_from(padding).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(content);
    out.resize(out.len() + padding, 0);
}

fn reshape(data: &[u8]) -> Vec<Range<usize>> {
    let mut pieces = Vec::new();
    if data.len() < BUFFER_LIMIT {
        pieces.push(0..data.len());
        return pieces;
    }
    let mut offset = 0;
    while data.len() - offset >= BUFFER_LIMIT {
        let rest = data.get(offset..).unwrap_or_default();
        let cut = rfind(rest, &APPLICATION_DATA)
            .filter(|cut| (21..=BUFFER_LIMIT).contains(cut))
            .unwrap_or(8192 / 2);
        pieces.push(offset..offset + cut);
        offset += cut;
    }
    pieces.push(offset..data.len());
    pieces
}

fn lock(filter: &Mutex<Filter>) -> MutexGuard<'_, Filter> {
    concord_common::sync::lock(filter)
}

/// VLESS `xtls-rprx-vision` over a concrete TLS connection: padded frames
/// while the inner handshake runs, then the raw socket once the inner
/// connection is TLS 1.3 application data. Each direction switches to the raw
/// socket on its own; they share only the filter, which both run on the first
/// packets.
pub(crate) struct Vision<R = TlsRead, W = TlsWrite> {
    reader: VisionReader<R>,
    writer: VisionWriter<W>,
}

struct VisionReader<R> {
    io: HeadRead<R, ResponseHead>,
    user: [u8; 16],
    filter: Arc<Mutex<Filter>>,
    read_process: bool,
    first_header: bool,
    last_command: u8,
    header: [u8; PADDING_HEADER],
    header_have: usize,
    remaining_content: usize,
    remaining_padding: usize,
    plain: Vec<u8>,
    plain_pos: usize,
    direct_read: bool,
}

enum WritePhase {
    Filtering,
    Passthrough,
    /// `raw_out` must wait until the TLS connection has flushed `tls_out`.
    AwaitingTlsFlush,
    Direct,
}

struct VisionWriter<W> {
    io: HeadFirst<W>,
    filter: Arc<Mutex<Filter>>,
    phase: WritePhase,
    user_once: Option<[u8; 16]>,
    tls_out: Outgoing,
    raw_out: Outgoing,
}

impl Vision {
    pub(crate) fn new(tls: TlsConn, header: Vec<u8>, user: [u8; 16]) -> io::Result<Self> {
        let (read, write) = halves(tls)?;
        Ok(Self::from_halves(read, write, header, user))
    }

    /// The server's side, past the request header it read: its writes start with
    /// `response`, and the user's UUID opens the padding both ways, as sing-vmess wraps the
    /// server's side (`vless/service.go:76-79`).
    #[cfg(feature = "server")]
    pub(crate) fn serve(tls: TlsConn, response: Vec<u8>, user: [u8; 16]) -> io::Result<Self> {
        let (read, write) = halves(tls)?;
        Ok(Self::over(
            HeadRead::new(read, ResponseHead::passed()),
            HeadFirst::new(write, response),
            user,
        ))
    }

    #[cfg(feature = "server")]
    pub(crate) fn serve_encrypted(
        encrypted: super::encryption::Encrypted,
        response: Vec<u8>,
        user: [u8; 16],
    ) -> Vision<super::encryption::EncryptedRead, super::encryption::EncryptedWrite> {
        let (read, write) = encrypted.into_halves();
        Vision::over(
            HeadRead::new(read, ResponseHead::passed()),
            HeadFirst::new(write, response),
            user,
        )
    }
}

fn halves(tls: TlsConn) -> io::Result<(TlsRead, TlsWrite)> {
    if !tls.is_tls13() {
        return Err(io::Error::other(
            "XTLS Vision based on TLS 1.3 outer connection",
        ));
    }
    tls.into_halves()
        .map_err(|_| io::Error::other("XTLS Vision needs the TLS record layer"))
}

impl<R, W> Vision<R, W> {
    pub(super) fn from_halves(read: R, write: W, header: Vec<u8>, user: [u8; 16]) -> Self {
        Self::over(response_skip(read), HeadFirst::new(write, header), user)
    }

    fn over(read: HeadRead<R, ResponseHead>, write: HeadFirst<W>, user: [u8; 16]) -> Self {
        let filter = Arc::new(Mutex::new(Filter::new()));
        Vision {
            reader: VisionReader {
                io: read,
                user,
                filter: filter.clone(),
                read_process: true,
                first_header: true,
                last_command: COMMAND_CONTINUE,
                header: [0; PADDING_HEADER],
                header_have: 0,
                remaining_content: 0,
                remaining_padding: 0,
                plain: Vec::new(),
                plain_pos: 0,
                direct_read: false,
            },
            writer: VisionWriter {
                io: write,
                filter,
                phase: WritePhase::Filtering,
                user_once: Some(user),
                tls_out: Outgoing::new(),
                raw_out: Outgoing::new(),
            },
        }
    }
}

impl<R: VisionRead> VisionReader<R> {
    fn tls(&mut self) -> &mut R {
        self.io.get_mut()
    }

    fn switch_to_direct_read(&mut self) -> io::Result<()> {
        let mut plain = std::mem::take(&mut self.plain);
        plain.drain(..self.plain_pos);
        self.plain_pos = 0;
        let tls = self.tls();
        if tls.has_pending_plaintext() {
            tls.drain_plaintext(&mut plain);
        }
        let boundary = tls.at_record_boundary();
        self.plain = plain;
        if !boundary {
            return Err(io::Error::other("vision: direct read inside a TLS record"));
        }
        self.read_process = false;
        self.direct_read = true;
        Ok(())
    }
}

impl<W: VisionWrite> VisionWriter<W> {
    fn stage_filtered(&mut self, data: &[u8]) {
        if data.is_empty() {
            let user_once = &mut self.user_once;
            self.tls_out.queue_with(|out| {
                apply_padding(out, &[], COMMAND_CONTINUE, user_once, true);
            });
            return;
        }
        let filter = {
            let mut shared = lock(&self.filter);
            shared.run(data);
            *shared
        };
        for piece in reshape(data) {
            let content = data.get(piece).unwrap_or_default();
            if !matches!(self.phase, WritePhase::Filtering) {
                let target = if matches!(self.phase, WritePhase::Passthrough) {
                    &mut self.tls_out
                } else {
                    &mut self.raw_out
                };
                target.queue_raw(content);
                continue;
            }
            let application_data =
                filter.is_tls && content.len() > 6 && content.starts_with(&APPLICATION_DATA);
            let (command, next) = if application_data && filter.enable_xtls {
                (COMMAND_DIRECT, WritePhase::AwaitingTlsFlush)
            } else if application_data
                || (!filter.is_tls12_or_above && filter.packets_to_filter <= 1)
            {
                (COMMAND_END, WritePhase::Passthrough)
            } else {
                (COMMAND_CONTINUE, WritePhase::Filtering)
            };
            self.phase = next;
            let user_once = &mut self.user_once;
            let is_tls = filter.is_tls;
            self.tls_out.queue_with(|out| {
                apply_padding(out, content, command, user_once, is_tls);
            });
        }
    }

    /// Where bytes outside the padding frames go.
    fn output(&mut self) -> Pin<&mut (dyn AsyncWrite + Unpin + '_)> {
        if let WritePhase::Direct = self.phase {
            Pin::new(self.io.get_mut().raw_write())
        } else {
            Pin::new(&mut self.io)
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.tls_out.poll_drain(&mut self.io, cx))?;
        if let WritePhase::AwaitingTlsFlush = self.phase {
            match ready!(Pin::new(&mut self.io).poll_flush(cx)) {
                Ok(()) => self.phase = WritePhase::Direct,
                Err(err) => return Poll::Ready(Err(self.tls_out.fail(err))),
            }
        }
        let raw = self.io.get_mut().raw_write();
        ready!(self.raw_out.poll_drain(&mut *raw, cx))?;
        Poll::Ready(Ok(()))
    }
}

impl<R: VisionRead> AsyncRead for VisionReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_pos < this.plain.len() {
                let data = this.plain.get(this.plain_pos..).unwrap_or_default();
                let take = data.len().min(out.remaining());
                out.put_slice(data.get(..take).unwrap_or_default());
                this.plain_pos += take;
                if this.plain_pos == this.plain.len() {
                    this.plain.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.direct_read {
                let raw = this.tls().raw_read();
                return Pin::new(&mut *raw).poll_read(cx, out);
            }
            if this.remaining_content > 0 {
                let limit = this.remaining_content.min(out.remaining());
                if limit == 0 {
                    return Poll::Ready(Ok(()));
                }
                let mut sub = ReadBuf::new(out.initialize_unfilled_to(limit));
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut sub))?;
                let n = sub.filled().len();
                lock(&this.filter).run(sub.filled());
                out.advance(n);
                this.remaining_content -= n;
                return Poll::Ready(Ok(()));
            }
            if this.remaining_padding > 0 {
                let mut scratch = [0u8; 512];
                let take = this.remaining_padding.min(scratch.len());
                let mut read = ReadBuf::new(scratch.get_mut(..take).unwrap_or_default());
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut read))?;
                let n = read.filled().len();
                if n == 0 {
                    return Poll::Ready(Ok(()));
                }
                this.remaining_padding -= n;
                continue;
            }
            if this.read_process {
                match this.last_command {
                    COMMAND_CONTINUE => {
                        let need = if this.first_header {
                            PADDING_HEADER
                        } else {
                            PADDING_HEADER - 16
                        };
                        let tail = this
                            .header
                            .get_mut(this.header_have..need)
                            .unwrap_or_default();
                        let mut read = ReadBuf::new(tail);
                        ready!(Pin::new(&mut this.io).poll_read(cx, &mut read))?;
                        let n = read.filled().len();
                        if n == 0 {
                            if this.header_have == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        this.header_have += n;
                        if this.header_have < need {
                            continue;
                        }
                        this.header_have = 0;
                        let mut head = this.header.get(..need).unwrap_or_default();
                        if this.first_header {
                            this.first_header = false;
                            if head.get(..16) != Some(&this.user[..]) {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "XTLS Vision server responded unknown UUID",
                                )));
                            }
                            head = head.get(16..).unwrap_or_default();
                        }
                        this.last_command = head.first().copied().unwrap_or(COMMAND_END);
                        this.remaining_content = usize::from(be16(head, 1).unwrap_or(0));
                        this.remaining_padding = usize::from(be16(head, 3).unwrap_or(0));
                    }
                    COMMAND_END => this.read_process = false,
                    COMMAND_DIRECT => this.switch_to_direct_read()?,
                    other => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("XTLS Vision read unknown command: {other}"),
                        )));
                    }
                }
                continue;
            }
            return Pin::new(&mut this.io).poll_read(cx, out);
        }
    }
}

impl<W: VisionWrite> AsyncWrite for VisionWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        if let WritePhase::Filtering = this.phase {
            this.stage_filtered(data);
            if let Poll::Ready(Err(err)) = this.drain(cx) {
                this.tls_out.defer_error(err);
            }
            return Poll::Ready(Ok(data.len()));
        }
        this.output().poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        if matches!(this.phase, WritePhase::Filtering) && this.user_once.is_some() {
            this.stage_filtered(&[]);
            ready!(this.drain(cx))?;
        }
        this.output().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        this.output().poll_shutdown(cx)
    }
}

impl<R: VisionRead, W: VisionWrite> AsyncRead for Vision<R, W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, out)
    }
}

impl<R: VisionRead, W: VisionWrite> AsyncWrite for Vision<R, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

impl<R: VisionRead, W: VisionWrite> Stream for Vision<R, W> {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let Vision { reader, writer } = *self;
        (Box::new(reader), Box::new(writer))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[derive(Default)]
    struct Sent {
        sliced: Vec<u8>,
        owned: Vec<Vec<u8>>,
    }

    /// A transport that records whether bytes reached it as slices or as owned buffers.
    struct Transport(Arc<Mutex<Sent>>);

    impl AsyncRead for Transport {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Transport {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            concord_common::sync::lock(&self.0)
                .sliced
                .extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Stream for Transport {
        fn poll_write_buffer(
            &mut self,
            _: &mut Context<'_>,
            buffer: &mut concord_common::stream_buffer::StreamBuffer,
        ) -> Poll<io::Result<usize>> {
            let n = buffer.len();
            concord_common::sync::lock(&self.0)
                .owned
                .push(buffer.take_owned().as_slice().to_vec());
            Poll::Ready(Ok(n))
        }
    }

    /// The stack `Vless::connect` builds over its transport.
    #[tokio::test]
    async fn an_owned_write_reaches_the_transport_once_the_header_is_out() {
        let sent = Arc::new(Mutex::new(Sent::default()));
        let mut stream = crate::lazy::Kick::new(response_skip(HeadFirst::new(
            Transport(sent.clone()),
            b"HDR".to_vec(),
        )));
        stream.write_all(b"first").await.unwrap();
        stream.flush().await.unwrap();
        let options = concord_common::stream_buffer::ReadBufferOptions::for_copy(
            Default::default(),
            stream.write_requirements(),
        )
        .unwrap();
        let mut buffer = options.take();
        buffer.spare_mut()[..4].copy_from_slice(b"next");
        buffer.advance(4).unwrap();
        let n = std::future::poll_fn(|cx| stream.poll_write_buffer(cx, &mut buffer))
            .await
            .unwrap();
        assert_eq!(n, 4);
        let sent = concord_common::sync::lock(&sent);
        assert_eq!(sent.sliced, b"HDRfirst");
        assert_eq!(sent.owned, [b"next".to_vec()]);
    }

    #[tokio::test]
    async fn the_response_skip_splits_without_sharing_state() {
        let (near, mut far) = tokio::io::duplex(64);
        let skip: concord_common::BoxStream = Box::new(response_skip(near));
        let (mut read, mut write) = skip.into_split();
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            read.read_to_end(&mut got).await.unwrap();
            got
        });
        far.write_all(&[0, 2, 9, 9, b'h', b'i']).await.unwrap();
        write.write_all(b"out").await.unwrap();
        write.shutdown().await.unwrap();
        let mut sent = [0u8; 3];
        far.read_exact(&mut sent).await.unwrap();
        assert_eq!(&sent, b"out");
        far.shutdown().await.unwrap();
        assert_eq!(reader.await.unwrap(), b"hi");
    }

    #[test]
    fn the_request_header_carries_flow_and_destination() {
        let user = [7u8; 16];
        let head = request_header(
            &user,
            Some(FLOW_VISION),
            CMD_TCP,
            &Address::new("1.2.3.4", 80),
        )
        .unwrap();
        assert_eq!(head[0], 0);
        assert_eq!(&head[1..17], &user);
        assert_eq!(head[17], 18);
        assert_eq!(&head[18..20], &[0x0a, 16]);
        assert_eq!(&head[20..36], FLOW_VISION.as_bytes());
        assert_eq!(&head[36..], &[1, 0, 80, 1, 1, 2, 3, 4]);
    }

    #[test]
    fn a_mux_header_has_no_address() {
        let head = request_header(&[0; 16], None, CMD_MUX, &Address::new("1.2.3.4", 80)).unwrap();
        assert_eq!(head.len(), 1 + 16 + 1 + 1);
    }

    #[test]
    fn padded_frames_hold_the_content() {
        let mut out = Vec::new();
        let mut user = Some([9u8; 16]);
        apply_padding(&mut out, b"hello", COMMAND_CONTINUE, &mut user, true);
        assert_eq!(&out[..16], &[9u8; 16]);
        assert_eq!(out[16], COMMAND_CONTINUE);
        assert_eq!(u16::from_be_bytes([out[17], out[18]]), 5);
        let padding = usize::from(u16::from_be_bytes([out[19], out[20]]));
        assert!((900 - 5..900 - 5 + 500).contains(&padding));
        assert_eq!(&out[21..26], b"hello");
        assert_eq!(out.len(), 26 + padding);
        assert!(user.is_none());
    }

    #[test]
    fn large_writes_are_cut_at_application_data_records() {
        let mut data = vec![0u8; 9000];
        data[5000..5003].copy_from_slice(&APPLICATION_DATA);
        let pieces = reshape(&data);
        assert_eq!(pieces[0], 0..5000);
        assert_eq!(pieces.last().map(|r| r.end), Some(9000));
    }

    #[test]
    fn the_filter_recognises_a_tls13_server_hello() {
        let mut hello = vec![0x16, 0x03, 0x03, 0x00, 0x7a, 0x02];
        hello.resize(5 + 0x7a, 0);
        hello[43] = 0;
        hello[44] = 0x13;
        hello[45] = 0x01;
        let at = hello.len() - 10;
        hello[at..at + 6].copy_from_slice(&TLS13_SUPPORTED_VERSIONS);
        let mut filter = Filter::new();
        filter.run(&hello);
        assert!(filter.is_tls && filter.is_tls12_or_above);
        assert!(filter.enable_xtls);
    }

    struct Wire {
        tls: Vec<u8>,
        raw: Vec<u8>,
        flush_blocked: bool,
    }

    impl AsyncWrite for Wire {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.tls.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.flush_blocked {
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl VisionWrite for Wire {
        fn raw_write(&mut self) -> &mut (dyn AsyncWrite + Send + Unpin) {
            &mut self.raw
        }
    }

    /// A writer over a fresh `Wire` whose filter has finished with these verdicts.
    fn filtered_writer(flush_blocked: bool, is_tls: bool, enable_xtls: bool) -> VisionWriter<Wire> {
        let wire = Wire {
            tls: Vec::new(),
            raw: Vec::new(),
            flush_blocked,
        };
        let vision = Vision::over(
            response_skip(tokio::io::empty()),
            HeadFirst::new(wire, Vec::new()),
            [1; 16],
        );
        {
            let mut filter = lock(&vision.writer.filter);
            filter.is_tls = is_tls;
            filter.is_tls12_or_above = is_tls;
            filter.enable_xtls = enable_xtls;
            filter.packets_to_filter = 0;
        }
        vision.writer
    }

    #[test]
    fn the_raw_suffix_waits_for_the_tls_flush() {
        let mut writer = filtered_writer(true, true, true);
        let writer = &mut writer;
        let mut cx = Context::from_waker(std::task::Waker::noop());
        // Two records in one write, cut at the second's header.
        let mut data = vec![0u8; 9000];
        data[..3].copy_from_slice(&APPLICATION_DATA);
        data[5000..5003].copy_from_slice(&APPLICATION_DATA);

        assert!(matches!(
            Pin::new(&mut *writer).poll_write(&mut cx, &data),
            Poll::Ready(Ok(9000))
        ));
        assert!(Pin::new(&mut *writer).poll_flush(&mut cx).is_pending());
        let tls = &writer.io.get_mut().tls;
        assert_eq!(tls[16], COMMAND_DIRECT);
        assert_eq!(&tls[21..5021], &data[..5000]);
        let framed = tls.len();
        assert!(writer.io.get_mut().raw.is_empty());

        writer.io.get_mut().flush_blocked = false;
        assert!(matches!(
            Pin::new(&mut *writer).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(writer.io.get_mut().tls.len(), framed);
        assert_eq!(writer.io.get_mut().raw, &data[5000..]);
    }

    #[test]
    fn a_padding_end_without_xtls_leaves_the_rest_on_tls_unframed() {
        // An application record without XTLS, then a spent filter budget on a non-TLS stream.
        for application in [true, false] {
            let mut writer = filtered_writer(false, application, false);
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let mut data = vec![0u8; 9000];
            let first = if application {
                data[..3].copy_from_slice(&APPLICATION_DATA);
                data[5000..5003].copy_from_slice(&APPLICATION_DATA);
                5000
            } else {
                4096
            };

            assert!(matches!(
                Pin::new(&mut writer).poll_write(&mut cx, &data),
                Poll::Ready(Ok(9000))
            ));
            assert!(matches!(
                Pin::new(&mut writer).poll_write(&mut cx, b"next"),
                Poll::Ready(Ok(4))
            ));
            let wire = writer.io.get_mut();
            assert_eq!(wire.tls[16], COMMAND_END);
            assert_eq!(usize::from(be16(&wire.tls, 17).unwrap()), first);
            let framed = 21 + first + usize::from(be16(&wire.tls, 19).unwrap());
            assert_eq!(wire.tls[framed..], [&data[first..], b"next"].concat());
            assert!(wire.raw.is_empty());
        }
    }

    #[test]
    fn vision_writer_cancelled_write_with_same_length_replacement_delivers_both_frames() {
        struct GateWrite {
            budget: usize,
            written: Vec<u8>,
        }

        impl AsyncWrite for GateWrite {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.budget == 0 {
                    return Poll::Pending;
                }
                let take = buf.len().min(self.budget);
                self.written.extend_from_slice(&buf[..take]);
                self.budget -= take;
                Poll::Ready(Ok(take))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl VisionWrite for GateWrite {
            fn raw_write(&mut self) -> &mut (dyn AsyncWrite + Send + Unpin) {
                self
            }
        }

        let user = [0x5Au8; 16];
        let mut writer = VisionWriter {
            io: HeadFirst::new(
                GateWrite {
                    budget: 10,
                    written: Vec::new(),
                },
                Vec::new(),
            ),
            filter: Arc::new(Mutex::new(Filter::new())),
            phase: WritePhase::Filtering,
            user_once: Some(user),
            tls_out: Outgoing::new(),
            raw_out: Outgoing::new(),
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());

        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, b"AAAA"),
            Poll::Ready(Ok(4))
        ));
        assert!(
            Pin::new(&mut writer)
                .poll_write(&mut cx, b"BBBB")
                .is_pending()
        );
        writer.io.get_mut().budget = usize::MAX;
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, b"BBBB"),
            Poll::Ready(Ok(4))
        ));
        assert!(matches!(
            Pin::new(&mut writer).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));

        // Decode Vision padding frames from wire and verify both AAAA and BBBB arrived in order.
        let wire = &writer.io.get_mut().written;
        assert_eq!(&wire[..16], &user);
        let mut cursor = 16;
        let mut payloads = Vec::new();
        while cursor + 5 <= wire.len() {
            let cmd = wire[cursor];
            let content_len = usize::from(u16::from_be_bytes([wire[cursor + 1], wire[cursor + 2]]));
            let pad_len = usize::from(u16::from_be_bytes([wire[cursor + 3], wire[cursor + 4]]));
            cursor += 5;
            payloads.push(wire[cursor..cursor + content_len].to_vec());
            cursor += content_len + pad_len;
            if cmd != COMMAND_CONTINUE {
                break;
            }
        }
        assert_eq!(payloads, vec![b"AAAA".to_vec(), b"BBBB".to_vec()]);
    }
}

#[cfg(test)]
mod x365_tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

    use super::*;

    #[test]
    fn x365_header_uses_vless_address_types() {
        let user = [0xab; 16];
        let domain = Address::new("example.com", 443);
        let header = x365_request_header(&user, CMD_TCP, &domain).unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(b"X365");
        expected.extend_from_slice(&[1, CMD_TCP]);
        expected.extend_from_slice(&user);
        expected.extend_from_slice(&443u16.to_be_bytes());
        expected.push(2);
        expected.push(11);
        expected.extend_from_slice(b"example.com");
        assert_eq!(header, expected);

        let v4 = x365_request_header(&user, CMD_TCP, &Address::new("1.2.3.4", 80)).unwrap();
        assert_eq!(v4.get(24), Some(&1));
        assert_eq!(v4.get(25..29), Some([1, 2, 3, 4].as_slice()));
        assert_eq!(v4.len(), 29);

        let v6 = x365_request_header(&user, CMD_TCP, &Address::new("::1", 443)).unwrap();
        assert_eq!(v6.get(24), Some(&3));
        assert_eq!(v6.len(), 25 + 16);
    }

    #[test]
    fn x365_mux_skips_address() {
        let user = [0x11; 16];
        let header = x365_request_header(&user, CMD_MUX, &Address::new("example.com", 53)).unwrap();
        assert_eq!(header.len(), 4 + 1 + 1 + 16 + 2);
        assert_eq!(header.get(4), Some(&1));
        assert_eq!(header.get(5), Some(&CMD_UDP));
    }

    #[tokio::test]
    async fn response_head_checks_magic_and_status() {
        use tokio::io::AsyncReadExt;

        let (mut writer, reader) = tokio::io::duplex(32);
        let mut stream = response_skip_x365(reader);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            writer.write_all(b"X365\x00\xaa").await.unwrap();
        });
        let mut out = [0u8; 1];
        stream.read_exact(&mut out).await.unwrap();
        assert_eq!(out, [0xaa]);

        let (mut writer, reader) = tokio::io::duplex(32);
        let mut stream = response_skip_x365(reader);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            writer.write_all(b"X365\x01").await.unwrap();
        });
        assert!(stream.read_exact(&mut out).await.is_err());
    }
}
