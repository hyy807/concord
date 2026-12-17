//! Heysocks is the `type: heysocks` (formerly `xhttp`) provider outbound in its
//! raw-XStream form: a decoy header, an MD5 token, a hex HMAC key and one
//! continuous AES-CTR keystream in each direction. Despite the name it does not
//! speak Xray's XHTTP unless the node selects the xhttp carrier.

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession,
};
use concord_config::proxy::{HeysocksOpts, ProxyDef, TlsOpts, Transport, XhttpOpts};
use tokio::io::AsyncWriteExt;

use crate::addr_codec::SOCKS;
use crate::ctx::{BuildCtx, BuildError};
use crate::link::{Flavor, LinkSpec, build_link, simple_link};
use crate::node::Link;
use crate::xstream::{self, Config, XStreamConn};

struct Heysocks {
    info: OutboundInfo,
    link: Link,
    config: Config,
}

impl Heysocks {
    async fn open(&self, cx: &DialCx<'_>) -> io::Result<BoxStream> {
        self.link.open(cx).await
    }
}

#[async_trait]
impl Outbound for Heysocks {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let mut address = Vec::new();
        SOCKS.write(dst, &mut address)?;
        let (first_block, encrypt, key, iv_offset) = xstream::build_first_block(&self.config, &address)?;
        let mut stream = self.open(cx).await?;
        stream.write_all(&first_block).await?;
        stream.flush().await?;
        Ok(Box::new(XStreamConn::new(stream, encrypt, key, iv_offset)))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::Error::other("heysocks: UDP is not implemented"))
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &HeysocksOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let (seed, extra_hex) = xstream::parse_password(&opts.password)
        .map_err(|err| BuildError::invalid(err.to_string()))?;
    if hex::decode(&opts.fake_net_tcp).is_err() {
        return Err(BuildError::invalid(
            "xstream: decode fake-net.tcp: invalid hex",
        ));
    }
    let config = Config {
        seed,
        extra_hex,
        fake_tcp_hex: opts.fake_net_tcp.clone(),
    };
    // The vendor ships some nodes as XStream over an HTTP/2 request: TLS is
    // terminated by the carrier, the XStream header block is the request body
    // and the reply rides the response body. Without xhttp-opts the outbound
    // keeps the legacy raw-TCP form.
    let link = if opts.network == "xhttp" || opts.has_xhttp {
        let mut sni = opts.servername.clone();
        if sni.is_empty() {
            sni = opts.sni.clone();
        }
        let mut tls = TlsOpts {
            enabled: true,
            server_name: sni.clone(),
            alpn: if opts.alpn.is_empty() {
                vec!["h2".to_string()]
            } else {
                opts.alpn.clone()
            },
            skip_cert_verify: true,
            client_fingerprint: opts.client_fingerprint.clone(),
            ..TlsOpts::default()
        };
        tls.alpn_set = true;
        let mut xhttp = XhttpOpts {
            host: opts.xhttp_host.clone(),
            path: opts.xhttp_path.clone(),
            mode: opts.xhttp_mode.clone(),
            ..XhttpOpts::default()
        };
        if xhttp.host.is_empty() {
            xhttp.host = sni;
        }
        let transport = Transport::Xhttp(Box::new(xhttp));
        build_link(
            LinkSpec {
                def,
                server: &opts.server,
                port: opts.port,
                tls: &tls,
                transport: &transport,
                flavor: Flavor::Vless,
            },
            ctx,
        )?
    } else {
        simple_link(def, &opts.server, opts.port, &TlsOpts::default(), ctx)?
    };
    let egress_info = link.egress.info(
        OutboundKind::Heysocks,
        &opts.server,
        opts.port,
        false,
    );
    Ok(Arc::new(Heysocks {
        info: egress_info,
        link,
        config,
    }))
}

