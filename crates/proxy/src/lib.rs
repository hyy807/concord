#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

pub(crate) use concord_common::addr_codec;
mod aesctr;
mod anytls;
mod build;
pub mod builtin;
#[cfg(test)]
mod capabilities;
mod ctx;
mod dgram;
mod direct;
mod dns;
mod easytier;
mod gost_relay;
mod heysocks;
mod http;
mod hysteria;
mod hysteria2;
mod lazy;
mod lightxtreme;
mod link;
mod masque;
mod mieru;
mod naive;
mod node;
mod onesocks;
mod openvpn;
mod oppa;
mod quic;
mod reject;
mod rematch;
#[cfg(feature = "server")]
pub mod server;
mod session_slot;
mod shadowquic;
mod smux;
mod snell;
mod socks5;
mod ss;
mod ssh;
mod ssr;
pub mod stack;
mod tlsmap;
mod trojan;
mod tuic;
mod uot;
mod util;
mod v2ray;
mod vless;
mod vmess;
mod wireguard;
mod xstream;

#[cfg(test)]
mod testing;

pub use build::build_outbound;
pub use ctx::{BuildCtx, BuildError, Clock};
