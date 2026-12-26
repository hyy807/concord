use super::*;

pub(super) fn parse_heysocks(f: &mut Fields<'_>) -> R<HeysocksOpts> {
    let (server, port) = server_port(f)?;
    let password = f.req_string("password")?;
    let mut fake_net_tcp = f.string("fake-net-tcp")?;
    let mut fake_net_udp = String::new();
    if let Some(mut n) = f.sub("fake-net")? {
        let tcp = n.string("tcp")?;
        fake_net_udp = n.string("udp")?;
        if !tcp.is_empty() {
            fake_net_tcp = tcp;
        }
    }
    let mut xhttp_host = String::new();
    let mut xhttp_path = String::new();
    let mut xhttp_mode = String::new();
    let mut has_xhttp = false;
    if let Some(mut x) = f.sub("xhttp-opts")? {
        has_xhttp = true;
        xhttp_host = x.string("host")?;
        xhttp_path = x.string("path")?;
        xhttp_mode = x.string("mode")?;
    }
    Ok(HeysocksOpts {
        skip_cert_verify: f.boolean("skip-cert-verify")?,
        server,
        port,
        password,
        fake_net_tcp,
        fake_net_udp,
        network: f.string("network")?,
        servername: f.string("servername")?,
        cipher: f.string("cipher")?,
        padding_len: f.string("padding-len")?,
        alpn: f.strings("alpn")?,
        sni: f.string("sni")?,
        client_fingerprint: f.string("client-fingerprint")?,
        xhttp_host,
        xhttp_path,
        xhttp_mode,
        has_xhttp,
    })
}

pub(super) fn parse_onesocks(f: &mut Fields<'_>) -> R<OneSocksOpts> {
    let (server, port) = server_port(f)?;
    Ok(OneSocksOpts {
        server,
        port,
        password: f.req_string("password")?,
        cipher: f.string("cipher")?,
        padding_len: f.string("padding-len")?,
    })
}

pub(super) fn parse_oppa(f: &mut Fields<'_>) -> R<OppaOpts> {
    let (server, port) = server_port(f)?;
    let password = f.req_string("password")?;
    // Matches the reference client's fixed-length check at build time.
    Ok(OppaOpts {
        server,
        port,
        password,
        sni: f.string("sni")?,
        verify_cert: f.boolean("verify-cert")?,
        alpn: f.strings("alpn")?,
    })
}
