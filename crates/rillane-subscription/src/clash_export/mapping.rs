//! Split from clash_export.rs (>2000-line redline batch 2026-12-05); items
//! moved verbatim, no behavior or API change (mod.rs glob re-exports keep
//! paths).

use super::*;
/// Single egress → Clash proxy Mapping; Direct returns None (built-in DIRECT, not produced)
pub(crate) fn proxy_mapping(
    name: &str,
    spec: &EgressConfig,
    report: &mut ClashExportReport,
) -> Option<Mapping> {
    let mut m = Mapping::new();
    ins(&mut m, "name", name);
    match spec {
        EgressConfig::Reject => {
            report.skipped.push(format!(
                "egress {name}: reject has no Clash counterpart, skipped"
            ));
            None
        }
        EgressConfig::Direct => None,
        EgressConfig::Socks5 {
            server,
            port,
            username,
            password,
        } => {
            ins(&mut m, "type", "socks5");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            if let Some(u) = username {
                ins(&mut m, "username", u);
            }
            if let Some(p) = password {
                ins(&mut m, "password", p);
            }
            Some(m)
        }
        EgressConfig::Http {
            server,
            port,
            username,
            password,
            tls,
            skip_cert_verify,
            sni,
            tls_fingerprint,
        } => {
            ins(&mut m, "type", if *tls { "https" } else { "http" });
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            if let Some(u) = username {
                ins(&mut m, "username", u);
            }
            if let Some(p) = password {
                ins(&mut m, "password", p);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            degrade(
                report,
                name,
                sni.is_some(),
                "http.sni has no Clash counterpart",
            );
            degrade(
                report,
                name,
                tls_fingerprint.is_some(),
                "http.tls_fingerprint has no Clash counterpart",
            );
            Some(m)
        }
        EgressConfig::Shadowsocks {
            server,
            port,
            method,
            password,
            plugin,
            plugin_opts,
        } => {
            ins(&mut m, "type", "ss");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "cipher", method);
            ins(&mut m, "password", password);
            // The SIP003 plugin face has no Clash-equivalent expression (the Clash-side
            // plugin-opts is a map; semantic conversion deferred to a later batch):
            // plugin fields degraded, not exported
            degrade(
                report,
                name,
                plugin.is_some() || plugin_opts.is_some(),
                "shadowsocks.plugin/plugin_opts has no Clash counterpart",
            );
            Some(m)
        }
        EgressConfig::ShadowsocksShadowTls {
            server,
            port,
            method,
            password,
            shadow_tls,
        } => {
            // mihomo same shape: shadow-tls is an SS plugin (TCP face); carrier params
            // go through plugin-opts (host/password/version/skip-cert-verify)
            ins(&mut m, "type", "ss");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "cipher", method);
            ins(&mut m, "password", password);
            ins(&mut m, "plugin", "shadow-tls");
            let mut opts = Mapping::new();
            ins(&mut opts, "host", &shadow_tls.host);
            ins(&mut opts, "password", &shadow_tls.password);
            ins(&mut opts, "version", shadow_tls.version.unwrap_or(2) as u64);
            if shadow_tls.skip_cert_verify {
                ins(&mut opts, "skip-cert-verify", true);
            }
            ins(&mut m, "plugin-opts", opts);
            Some(m)
        }
        EgressConfig::Vmess {
            server,
            port,
            uuid,
            alter_id,
            security,
            network,
            path,
            host,
            grpc_service_name,
            grpc_reuse,
            tls,
            skip_cert_verify,
            sni,
            alpn,
            tls_fingerprint,
        } => {
            ins(&mut m, "type", "vmess");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "uuid", uuid);
            ins(&mut m, "alterId", *alter_id as u64);
            ins(&mut m, "cipher", security);
            if *tls {
                ins(&mut m, "tls", true);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            if let Some(s) = sni {
                ins(&mut m, "servername", s);
            }
            if let Some(a) = alpn {
                ins(&mut m, "alpn", a.clone());
            }
            ws_opts(&mut m, network, path.as_deref(), host.as_deref());
            h2_opts(&mut m, network, path.as_deref(), host.as_deref());
            httpupgrade_opts(&mut m, network, path.as_deref(), host.as_deref());
            grpc_opts(
                &mut m,
                network,
                grpc_service_name.as_deref(),
                grpc_reuse.as_ref(),
            );
            degrade(
                report,
                name,
                tls_fingerprint.is_some(),
                "vmess.tls_fingerprint has no Clash counterpart",
            );
            Some(m)
        }
        EgressConfig::Vless {
            server,
            port,
            uuid,
            flow,
            reality,
            network,
            path,
            host,
            grpc_service_name,
            grpc_reuse,
            xhttp_mode,
            packet_encoding,
            tls,
            skip_cert_verify,
            sni,
            alpn,
            tls_fingerprint,
        } => {
            ins(&mut m, "type", "vless");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "uuid", uuid);
            if let Some(f) = flow {
                ins(&mut m, "flow", f);
            }
            // G1-6: REALITY options exported as reality-opts (Clash keys); config not lost
            if let Some(r) = reality {
                let mut ropts = Mapping::new();
                ins(&mut ropts, "public-key", r.public_key.as_str());
                if let Some(sid) = &r.short_id {
                    ins(&mut ropts, "short-id", sid.as_str());
                }
                ins(&mut m, "reality-opts", ropts);
            }
            if *tls {
                ins(&mut m, "tls", true);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            if let Some(s) = sni {
                ins(&mut m, "servername", s);
            }
            if let Some(a) = alpn {
                ins(&mut m, "alpn", a.clone());
            }
            ws_opts(&mut m, network, path.as_deref(), host.as_deref());
            h2_opts(&mut m, network, path.as_deref(), host.as_deref());
            httpupgrade_opts(&mut m, network, path.as_deref(), host.as_deref());
            grpc_opts(
                &mut m,
                network,
                grpc_service_name.as_deref(),
                grpc_reuse.as_ref(),
            );
            // RIL-129: XHTTP options exported as xhttp-opts (mihomo keys); the network
            // key + mode/path/host not lost (lets mihomo read back the carrier and its params)
            if network == "xhttp" {
                ins(&mut m, "network", "xhttp");
                let mut xopts = Mapping::new();
                if let Some(mode) = xhttp_mode {
                    ins(&mut xopts, "mode", mode.as_str());
                }
                if let Some(p) = path {
                    ins(&mut xopts, "path", p.as_str());
                }
                if let Some(h) = host {
                    if !h.is_empty() {
                        ins(&mut xopts, "host", h.clone());
                    }
                }
                ins(&mut m, "xhttp-opts", xopts);
            }
            // RIL-130: UDP packet encoding exported as packet-encoding (mihomo keys);
            // default raw (None) writes no key — the Clash default is the raw encoding
            if let Some(enc) = packet_encoding {
                ins(&mut m, "packet-encoding", enc.as_str());
            }
            degrade(
                report,
                name,
                tls_fingerprint.is_some(),
                "vless.tls_fingerprint has no Clash counterpart",
            );
            Some(m)
        }
        EgressConfig::Trojan {
            server,
            port,
            password,
            network,
            path,
            host,
            grpc_service_name,
            grpc_reuse,
            tls: _,
            skip_cert_verify,
            sni,
            alpn,
            tls_fingerprint,
        } => {
            // rillane trojan defaults to tls=true; Clash trojan is always TLS, tls field not exported
            ins(&mut m, "type", "trojan");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "password", password);
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            if let Some(s) = sni {
                ins(&mut m, "sni", s);
            }
            if let Some(a) = alpn {
                ins(&mut m, "alpn", a.clone());
            }
            ws_opts(&mut m, network, path.as_deref(), host.as_deref());
            grpc_opts(
                &mut m,
                network,
                grpc_service_name.as_deref(),
                grpc_reuse.as_ref(),
            );
            degrade(
                report,
                name,
                tls_fingerprint.is_some(),
                "trojan.tls_fingerprint has no Clash counterpart",
            );
            Some(m)
        }
        EgressConfig::Anytls {
            server,
            port,
            password,
            sni,
            skip_cert_verify,
        } => {
            ins(&mut m, "type", "anytls");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "password", password);
            if let Some(s) = sni {
                ins(&mut m, "sni", s);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            Some(m)
        }
        EgressConfig::Hysteria {
            server,
            port,
            password,
            protocol,
            up_mbps,
            down_mbps,
            auth,
            auth_str,
            obfs,
            obfs_param,
            server_name,
            skip_cert_verify,
            alpn,
        } => {
            ins(&mut m, "type", "hysteria");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "protocol", protocol);
            // Auth-face keys map one-to-one to IR fields: only an explicit auth_str/auth
            // writes auth-str (the import side reads back the same field); pure-password
            // nodes write the password key — no longer collapsed into auth-str (otherwise
            // re-import copies password into auth_str and the round trip stops being
            // field-for-field identical)
            if let Some(a) = auth_str.clone().or_else(|| auth.clone()) {
                ins(&mut m, "auth-str", a);
            } else {
                ins(&mut m, "password", password);
            }
            if let Some(u) = up_mbps {
                ins(&mut m, "up", *u as u64);
            }
            if let Some(d) = down_mbps {
                ins(&mut m, "down", *d as u64);
            }
            if let Some(o) = obfs {
                ins(&mut m, "obfs", o);
            }
            if let Some(op) = obfs_param {
                ins(&mut m, "obfs-param", op);
            }
            if let Some(s) = server_name {
                ins(&mut m, "sni", s);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            if let Some(a) = alpn {
                ins(&mut m, "alpn", a.clone());
            }
            Some(m)
        }
        EgressConfig::Hysteria2 {
            server,
            port,
            password,
            mport,
            obfs,
            obfs_param,
            server_name,
            skip_cert_verify,
            alpn,
        } => {
            ins(&mut m, "type", "hysteria2");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "password", password);
            if let Some(mp) = mport {
                ins(&mut m, "ports", mp);
            }
            if let Some(o) = obfs {
                ins(&mut m, "obfs", o);
            }
            if let Some(op) = obfs_param {
                ins(&mut m, "obfs-password", op);
            }
            if let Some(s) = server_name {
                ins(&mut m, "sni", s);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            if let Some(a) = alpn {
                ins(&mut m, "alpn", a.clone());
            }
            Some(m)
        }
        EgressConfig::Tuic {
            server,
            port,
            uuid,
            password,
            congestion_controller,
            server_name,
            skip_cert_verify,
            alpn,
        } => {
            ins(&mut m, "type", "tuic");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "uuid", uuid);
            ins(&mut m, "password", password);
            if let Some(cc) = congestion_controller {
                ins(&mut m, "congestion-controller", cc);
            }
            if let Some(s) = server_name {
                ins(&mut m, "sni", s);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            if let Some(a) = alpn {
                ins(&mut m, "alpn", a.clone());
            }
            Some(m)
        }
        EgressConfig::Snell { server, port, psk } => {
            // Snell v4 (RIL-111): version explicitly written as 4 (this repo only ships
            // v4; the clash schema also accepts v3 — hardcode to avoid default drift)
            ins(&mut m, "type", "snell");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "psk", psk);
            ins(&mut m, "version", 4);
            Some(m)
        }
        EgressConfig::ShadowQuic {
            server,
            port,
            username,
            password,
            server_name,
            alpn,
            congestion_controller,
            zero_rtt,
            udp_over_stream,
        } => {
            // ShadowQUIC (RIL-118): key shape follows the mihomo schema (kebab canonical
            // keys; mihomo reads both spellings of congestion-controller, the canonical
            // form is written).
            // zero-rtt only written when explicitly true (mihomo default false, same
            // policy — writing false by default would add noise for older parsers that
            // lack the key); udp-over-stream only written when explicitly true (the UDP
            // face is not shipped; explicit true records user intent, absent by default);
            // sni falls back to server by default, the fallback value writes no key
            // (equivalent default);
            // alpn defaults to [h3], no key written (same as the mihomo default policy)
            ins(&mut m, "type", "shadowquic");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "username", username);
            ins(&mut m, "password", password);
            if let Some(s) = server_name {
                ins(&mut m, "sni", s);
            }
            if let Some(a) = alpn {
                ins(&mut m, "alpn", a.clone());
            }
            if let Some(cc) = congestion_controller {
                ins(&mut m, "congestion-controller", cc);
            }
            if zero_rtt.unwrap_or(false) {
                ins(&mut m, "zero-rtt", true);
            }
            if udp_over_stream.unwrap_or(false) {
                ins(&mut m, "udp-over-stream", true);
            }
            Some(m)
        }
        EgressConfig::Mieru {
            server,
            port,
            username,
            password,
        } => {
            // Mieru (RIL-116): key shape follows the mihomo mieru schema. transport is
            // written explicitly as "tcp" (this repo only ships the TCP carrier — writing
            // the default-shaped key leaves an explicit record);
            // multiplexing writes no key (this repo ships the same shape as the official
            // MULTIPLEXING_OFF default, the reuse face is not shipped, absent equals
            // default); udp writes no key (the UDP carrier is not shipped)
            ins(&mut m, "type", "mieru");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "username", username);
            ins(&mut m, "password", password);
            ins(&mut m, "transport", "tcp");
            Some(m)
        }
        EgressConfig::Shadowsocksr {
            server,
            port,
            method,
            password,
            protocol,
            obfs,
            obfs_param,
            protocol_param,
        } => {
            // SSR (RIL-115): key shape follows the mihomo ssr schema (cipher/protocol/obfs/
            // obfs-param/protocol-param; cipher is the mihomo ssr key name, distinct from
            // the Shadowsocks cipher of the same name whose semantics are the encryption method)
            ins(&mut m, "type", "ssr");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "cipher", method);
            ins(&mut m, "password", password);
            ins(&mut m, "protocol", protocol);
            ins(&mut m, "obfs", obfs);
            if let Some(o) = obfs_param {
                ins(&mut m, "obfs-param", o);
            }
            if let Some(p) = protocol_param {
                ins(&mut m, "protocol-param", p);
            }
            Some(m)
        }
        EgressConfig::TrustTunnel {
            server,
            port,
            username,
            password,
            sni,
            skip_cert_verify,
            tls_fingerprint,
        } => {
            // TrustTunnel (RIL-119): key shape follows the mihomo trusttunnel schema.
            // quic writes no key (default false, same shape — the H3/QUIC carrier is not
            // shipped); udp writes no key (the UDP face ships per routing needs; a
            // node-level udp toggle is not an IR field);
            // the three reuse keys/health-check write no key (single connection per flow =
            // the mihomo reuse-off default, same shape); name-cert-verify writes no key
            // (this repo always true = default)
            ins(&mut m, "type", "trusttunnel");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "username", username);
            ins(&mut m, "password", password);
            if let Some(s) = sni {
                ins(&mut m, "sni", s);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            if let Some(fp) = tls_fingerprint {
                ins(&mut m, "client-fingerprint", fp);
            }
            Some(m)
        }
        EgressConfig::Ssh {
            server,
            port,
            username,
            password,
            private_key,
            private_key_passphrase,
            host_key,
        } => {
            // SSH-2 (RIL-113): the auth face writes exactly one present value (password or
            // private-key + private-key-passphrase); host_key is always written with the
            // `SHA256:` prefix (same shape as the mihomo schema)
            ins(&mut m, "type", "ssh");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "username", username);
            if let Some(p) = password {
                ins(&mut m, "password", p);
            }
            if let Some(k) = private_key {
                ins(&mut m, "private-key", k);
            }
            if let Some(pp) = private_key_passphrase {
                ins(&mut m, "private-key-passphrase", pp);
            }
            ins(&mut m, "host-key", format!("SHA256:{host_key}"));
            Some(m)
        }
        EgressConfig::Tor { .. } => {
            // Tor (RIL-114): the mihomo outbound schema has no tor type (sing-box
            // likewise has no tor outbound — both ecosystems consume Tor via a managed
            // tor process/external client), no writable key face, named skip same as Reject
            report.skipped.push(format!(
                "egress {name}: tor has no Clash counterpart, skipped"
            ));
            None
        }
        EgressConfig::Masque { .. } => {
            // MASQUE (RIL-120): mihomo `type: masque` is a key-based client tunnel
            // (CONNECT-IP/L4 proxy — private-key/public-key/ip/ipv6), a different protocol
            // family from this repo's RFC 9298 CONNECT-UDP proxy client face; no writable
            // key face (the same-named key family has opposite semantics), named skip same
            // as Reject (same boundary on the import side, see the rillane-subscription
            // conversion arm)
            report.skipped.push(format!(
                "egress {name}: masque is an RFC 9298 proxy client face, the mihomo same-named key family has opposite semantics, skipped"
            ));
            None
        }
        EgressConfig::OpenConnect { .. } => {
            // OpenConnect (RIL-121): the mihomo outbound schema has no openconnect
            // type (CSTP is Cisco AnyConnect's proprietary protocol; the Clash family has
            // no corresponding outbound face), no writable key face, named skip same as
            // Reject (the import side reports loss for out-of-catalog types under the
            // existing type-level unsupported policy — mihomo has no same-named type to reject)
            report.skipped.push(format!(
                "egress {name}: openconnect is a CSTP layer-3 VPN client face, Clash has no corresponding outbound type, skipped"
            ));
            None
        }
        EgressConfig::OpenVpn { .. } => {
            // OpenVPN (RIL-122): the mihomo outbound schema has no openvpn outbound
            // type (OpenVPN is a system-level VPN protocol; the Clash family builds no
            // outbound face), no writable key face, named skip same as openconnect (the
            // import side reports loss for out-of-catalog types under the existing
            // type-level unsupported policy)
            report.skipped.push(format!(
                "egress {name}: openvpn is a layer-3 VPN client face, Clash has no corresponding outbound type, skipped"
            ));
            None
        }
        EgressConfig::Tailscale { .. } => {
            // Tailscale (RIL-123): the mihomo outbound schema has no tailscale outbound
            // type (system-level mesh VPN; the Clash family builds no outbound face), no
            // writable key face, named skip same as openvpn (the import side reports loss
            // for out-of-catalog types under the existing type-level unsupported policy)
            report.skipped.push(format!(
                "egress {name}: tailscale is a mesh VPN client face, Clash has no corresponding outbound type, skipped"
            ));
            None
        }
        EgressConfig::Tailcat { .. } => {
            // Tailcat (RIL-127): the mihomo outbound schema has no tailcat outbound
            // type (mesh transport face; the Clash family builds no outbound face), no
            // writable key face, named skip same as tailscale (the import side reports
            // loss for out-of-catalog types under the existing type-level unsupported policy)
            report.skipped.push(format!(
                "egress {name}: tailcat is a mesh transport client face, Clash has no corresponding outbound type, skipped"
            ));
            None
        }
        EgressConfig::Cloudflared { .. } => {
            // Cloudflared (RIL-128): the mihomo outbound schema has no cloudflared
            // outbound type (the Clash family does not model the Cloudflare Tunnel client
            // face), no writable key face, named skip same as tailcat (the import side
            // reports loss for out-of-catalog types under the existing type-level
            // unsupported policy)
            report.skipped.push(format!(
                "egress {name}: cloudflared is a tunnel client face, Clash has no corresponding outbound type, skipped"
            ));
            None
        }
        EgressConfig::Wireguard {
            endpoint,
            private_key,
            public_key,
            address,
            allowed_ips,
            preshared_key,
            persistent_keepalive,
            listen_port,
            mtu,
            dns,
        } => {
            // endpoint "host:port" (host allows IPv6 literals — split at the last colon from the right)
            let (server, port) = endpoint
                .rsplit_once(':')
                .map(|(h, p)| (h.to_string(), p.to_string()))
                .unwrap_or_else(|| (endpoint.clone(), String::new()));
            if port.is_empty() || port.parse::<u16>().is_err() {
                report.skipped.push(format!(
                    "egress {name}: wireguard.endpoint \"{endpoint}\" has a missing or invalid port"
                ));
                return None;
            }
            ins(&mut m, "type", "wireguard");
            ins(&mut m, "server", server);
            ins(&mut m, "port", port.parse::<u64>().unwrap_or(0));
            ins(&mut m, "private-key", private_key);
            ins(&mut m, "public-key", public_key);
            ins(&mut m, "ip", vec![address.clone()]);
            if let Some(a) = allowed_ips {
                ins(&mut m, "allowed-ips", a.clone());
            }
            if let Some(p) = preshared_key {
                ins(&mut m, "preshared-key", p);
            }
            if let Some(k) = persistent_keepalive {
                ins(&mut m, "persistent-keepalive", *k as u64);
            }
            if let Some(p) = listen_port {
                degrade(
                    report,
                    name,
                    true,
                    &format!(
                        "wireguard.listen_port={p} has no Clash counterpart (client picks its own)"
                    ),
                );
            }
            if let Some(mt) = mtu {
                ins(&mut m, "mtu", *mt as u64);
            }
            if let Some(d) = dns {
                ins(&mut m, "dns", d.clone());
            }
            Some(m)
        }
    }
}

/// ws transport face (shared by vmess/vless/trojan): when network=ws and path/host are
/// present, write the `ws-opts` block (Host takes the first value); network=tcp writes
/// no network key (the Clash default is tcp)
pub(crate) fn ws_opts(m: &mut Mapping, network: &str, path: Option<&str>, host: Option<&[String]>) {
    if network != "ws" {
        return;
    }
    ins(m, "network", "ws");
    let mut ws = Mapping::new();
    if let Some(p) = path {
        ins(&mut ws, "path", p);
    }
    if let Some(hosts) = host {
        if let Some(first) = hosts.first() {
            let mut headers = Mapping::new();
            ins(&mut headers, "Host", first);
            ins(&mut ws, "headers", headers);
        }
    }
    ins(m, "ws-opts", ws);
}

/// h2 transport export: `network: h2` + `h2-opts` block (host array + path).
/// trojan has no h2 transport (same policy as Clash); this helper is not called.
pub(crate) fn h2_opts(m: &mut Mapping, network: &str, path: Option<&str>, host: Option<&[String]>) {
    if network != "h2" {
        return;
    }
    ins(m, "network", "h2");
    let mut h = Mapping::new();
    if let Some(p) = path {
        ins(&mut h, "path", p);
    }
    if let Some(hosts) = host {
        if !hosts.is_empty() {
            ins(&mut h, "host", hosts.to_vec());
        }
    }
    ins(m, "h2-opts", h);
}

/// httpupgrade transport export (vmess/vless): `network: httpupgrade` +
/// `httpupgrade-opts` block (path + headers.Host disguise slot — same shape as the
/// import-side ClashHttpUpgradeOpts, i.e. the ws-opts isomorphic policy). trojan has
/// no httpupgrade transport (outside the whitelist); this helper is not called.
pub(crate) fn httpupgrade_opts(
    m: &mut Mapping,
    network: &str,
    path: Option<&str>,
    host: Option<&[String]>,
) {
    if network != "httpupgrade" {
        return;
    }
    ins(m, "network", "httpupgrade");
    let mut h = Mapping::new();
    if let Some(p) = path {
        ins(&mut h, "path", p);
    }
    if let Some(hosts) = host {
        if let Some(first) = hosts.first() {
            let mut headers = Mapping::new();
            ins(&mut headers, "Host", first);
            ins(&mut h, "headers", headers);
        }
    }
    ins(m, "httpupgrade-opts", h);
}

/// gRPC transport export (RIL-130): the `network` key + service name + gun stream-reuse
/// knobs are all written (mihomo keys max-connections/min-streams/max-streams);
/// knobs at default (None) write no key — the Clash default is full reuse on a single
/// connection. The `network` key must be written: the import side defaults to tcp, and
/// omitting it would silently downgrade grpc nodes to tcp (carrier info lost).
pub(crate) fn grpc_opts(
    m: &mut Mapping,
    network: &str,
    service: Option<&str>,
    reuse: Option<&GrpcReuseConfig>,
) {
    if network != "grpc" {
        return;
    }
    ins(m, "network", "grpc");
    let mut g = Mapping::new();
    if let Some(svc) = service {
        ins(&mut g, "grpc-service-name", svc);
    }
    if let Some(r) = reuse {
        if let Some(mc) = r.max_connections {
            ins(&mut g, "max-connections", mc as u64);
        }
        if let Some(ms) = r.min_streams {
            ins(&mut g, "min-streams", ms as u64);
        }
        if let Some(mx) = r.max_streams {
            ins(&mut g, "max-streams", mx as u64);
        }
    }
    ins(m, "grpc-opts", g);
}

pub(crate) fn condition_to_rules(
    cond: &MatchCondition,
    target: &str,
    rules: &mut Vec<String>,
    skipped: &mut Vec<String>,
) {
    match cond {
        MatchCondition::Any { .. } | MatchCondition::Not { .. } => {}
        MatchCondition::DomainSuffix { values } => {
            for v in values {
                rules.push(format!("DOMAIN-SUFFIX,{v},{target}"));
            }
        }
        MatchCondition::DomainKeyword { values } => {
            for v in values {
                rules.push(format!("DOMAIN-KEYWORD,{v},{target}"));
            }
        }
        MatchCondition::DomainFull { values } => {
            for v in values {
                rules.push(format!("DOMAIN,{v},{target}"));
            }
        }
        MatchCondition::DomainRegex { patterns } => {
            for p in patterns {
                // Clash DOMAIN-REGEX rule strings split fields on commas (audit
                // finding 2026-11-04): a legal regex containing commas gets
                // field-split and truncated by the import side after export,
                // losing the round trip. This face produces no corrupted rules;
                // skip the whole entry and log it.
                if p.contains(',') {
                    skipped.push(format!(
                        "DOMAIN-REGEX,{p},{target} (regex contains a comma; Clash rule string field-splitting cannot round-trip)"
                    ));
                } else {
                    rules.push(format!("DOMAIN-REGEX,{p},{target}"));
                }
            }
        }
        MatchCondition::Geoip { country } => {
            rules.push(format!("GEOIP,{country},{target}"));
        }
        MatchCondition::GeoSite { category } => {
            rules.push(format!("GEOSITE,{category},{target}"));
        }
        MatchCondition::Network { cidrs } => {
            for c in cidrs {
                // IPv6 prefixes use IP-CIDR6 (the Clash canonical key); IPv4 uses IP-CIDR
                if c.contains(':') {
                    rules.push(format!("IP-CIDR6,{c},{target}"));
                } else {
                    rules.push(format!("IP-CIDR,{c},{target}"));
                }
            }
        }
        MatchCondition::IpCidr { cidrs } => {
            for c in cidrs {
                if c.contains(':') {
                    rules.push(format!("IP-CIDR6,{c},{target}"));
                } else {
                    rules.push(format!("IP-CIDR,{c},{target}"));
                }
            }
        }
        MatchCondition::Port { values } => {
            for p in values {
                rules.push(format!("DST-PORT,{p},{target}"));
            }
        }
        MatchCondition::Process { values } => {
            for v in values {
                rules.push(format!("PROCESS-NAME,{v},{target}"));
            }
        }
        // RIL-015: process path exported independently (semantics split from PROCESS-NAME)
        MatchCondition::ProcessPath { values } => {
            for v in values {
                rules.push(format!("PROCESS-PATH,{v},{target}"));
            }
        }
        // RIL-014: source port exported independently (semantics split from DST-PORT,
        // round-trip fidelity)
        MatchCondition::SrcPort { values } => {
            for p in values {
                rules.push(format!("SRC-PORT,{p},{target}"));
            }
        }
        // RIL-014: rule-set reference → RULE-SET (the declaration face is exported with
        // the document in the rule-providers block; references stay traceable after the
        // round trip)
        MatchCondition::RuleSetRef { name } => {
            rules.push(format!("RULE-SET,{name},{target}"));
        }
        // RIL-014: Proto exists only inside Clash logical-rule sub-conditions (NETWORK),
        // with no standalone rule form — produce nothing and log the concrete reason
        // (the misleading Any/Not wording would be the caller's fallback; here we give
        // the precise policy)
        MatchCondition::Proto { protocols } => {
            skipped.push(format!(
                "Proto condition ({protocols:?}) exists only inside Clash logical rules and cannot be exported standalone"
            ));
        }
    }
}

/// Group member name: members pointing at direct egresses map to the Clash built-in
/// DIRECT; weights are rillane-side selection semantics and Clash load-balance has no
/// weight face — export is not blocked
pub(crate) fn member_name(member: &GroupMember, direct_names: &[String]) -> String {
    let name = match member {
        GroupMember::Node { name } => name,
        GroupMember::Group { name } => name,
        GroupMember::WeightedNode { name, .. } => name,
        GroupMember::WeightedGroup { name, .. } => name,
        GroupMember::Provider { name } => name,
    };
    if direct_names.iter().any(|d| d == name) {
        "DIRECT".to_string()
    } else {
        name.clone()
    }
}

/// Rule/default-route target name (direct egress → DIRECT)
pub(crate) fn target_name(target: &str, direct_names: &[String]) -> String {
    if direct_names.iter().any(|d| d == target) {
        "DIRECT".to_string()
    } else {
        target.to_string()
    }
}

/// Group strategy → Clash group type (mapping policy in the module notes)
pub(crate) fn group_type(strategy: &Strategy) -> ClashProxyGroupType {
    match strategy {
        Strategy::Fixed => ClashProxyGroupType::Select,
        Strategy::Latency => ClashProxyGroupType::UrlTest,
        // RIL-012: fallback same-semantics round trip
        Strategy::Fallback => ClashProxyGroupType::Fallback,
        Strategy::Random
        | Strategy::Bandwidth
        | Strategy::Weighted
        | Strategy::RoundRobin
        | Strategy::ConsistentHash => ClashProxyGroupType::LoadBalance,
    }
}

/// Probe URL for url-test/fallback (generated for Latency and Fallback; since RIL-012
/// fallback groups also carry probe params, matching the Clash policy)
pub(crate) fn url_test_url(strategy: &Strategy) -> Option<String> {
    match strategy {
        Strategy::Latency | Strategy::Fallback => {
            Some("http://www.gstatic.com/generate_204".to_string())
        }
        _ => None,
    }
}

/// url-test probe interval (seconds). Clash/Mihomo's `interval` unit is seconds — the
/// old implementation wrote 300_000, making the exported config probe every 300000
/// seconds on Mihomo, equivalent to no probing (same-root defect as RIL-092; both the
/// import and export sides are unified to seconds).
pub(crate) fn interval_secs(strategy: &Strategy) -> Option<u64> {
    match strategy {
        Strategy::Latency | Strategy::Fallback => Some(300),
        _ => None,
    }
}

/// load-balance strategy sub-key
pub(crate) fn load_balance_strategy(strategy: &Strategy) -> Option<String> {
    match strategy {
        Strategy::ConsistentHash => Some("consistent-hashing".to_string()),
        Strategy::Random | Strategy::Bandwidth | Strategy::Weighted | Strategy::RoundRobin => {
            Some("round-robin".to_string())
        }
        Strategy::Fixed | Strategy::Latency | Strategy::Fallback => None,
    }
}

/// serde_yaml::Value lacks `From<&String>`: the export face has many borrow bindings,
/// unified here
pub(crate) trait IntoValue {
    fn into_value(self) -> Value;
}
impl IntoValue for Value {
    fn into_value(self) -> Value {
        self
    }
}
impl IntoValue for &str {
    fn into_value(self) -> Value {
        Value::String(self.into())
    }
}
impl IntoValue for &String {
    fn into_value(self) -> Value {
        Value::String(self.clone())
    }
}
impl IntoValue for String {
    fn into_value(self) -> Value {
        Value::String(self)
    }
}
impl IntoValue for bool {
    fn into_value(self) -> Value {
        Value::Bool(self)
    }
}
impl IntoValue for u64 {
    fn into_value(self) -> Value {
        Value::Number(self.into())
    }
}
impl IntoValue for Vec<String> {
    fn into_value(self) -> Value {
        self.into()
    }
}
impl IntoValue for Mapping {
    fn into_value(self) -> Value {
        Value::Mapping(self)
    }
}

/// Small key/value write helper (unified Value wrapping)
pub(crate) fn ins(m: &mut Mapping, key: &str, value: impl IntoValue) {
    m.insert(Value::String(key.to_string()), value.into_value());
}

/// Field degradation log (one entry when the field is present; export not blocked)
pub(crate) fn degrade(report: &mut ClashExportReport, node: &str, present: bool, reason: &str) {
    if present {
        report.skipped.push(format!(
            "egress {node}: {reason} (field degraded, not exported)"
        ));
    }
}
