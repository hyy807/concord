//! Options for the private protocols ported from FlClash's mihomo fork.

use indexmap::IndexMap;

use super::types::XhttpDownload;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnyTlsTransport {
    /// Only "xhttp" is implemented.
    pub kind: String,
    pub path: String,
    pub host: String,
    pub mode: String,
    pub headers: IndexMap<String, String>,
    pub obfs_key: String,
    pub download: Option<Box<XhttpDownload>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeysocksOpts {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub skip_cert_verify: bool,
    pub fake_net_tcp: String,
    pub fake_net_udp: String,
    pub network: String,
    pub servername: String,
    pub cipher: String,
    pub padding_len: String,
    pub alpn: Vec<String>,
    pub sni: String,
    pub client_fingerprint: String,
    pub xhttp_host: String,
    pub xhttp_path: String,
    pub xhttp_mode: String,
    /// `xhttp-opts` was present, even empty.
    pub has_xhttp: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OneSocksOpts {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub cipher: String,
    pub padding_len: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OppaOpts {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: String,
    pub verify_cert: bool,
    pub alpn: Vec<String>,
}
