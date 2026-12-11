//! V2Ray URI parsing: link split, base64 payload decoding, and the
//! per-scheme parsers (vmess/socks5/http/vless/trojan/hysteria2/ss).
//!
//! Split out of `converter.rs` (large-file split batch 2026-12-10);
//! items moved verbatim, no behavior change.

use super::*;

impl SubscriptionConverter {
    /// Parse a V2Ray link
    pub(crate) fn parse_v2ray_link(&self, link: &str) -> Result<ClashProxy> {
        let link = link.trim();
        if link.is_empty() {
            return Err(anyhow!("empty link"));
        }

        if let Some(rest) = link.strip_prefix("vmess://") {
            return self.parse_vmess(rest);
        }
        if link.starts_with("socks5://") || link.starts_with("socks://") {
            return self.parse_socks5(link);
        }
        if link.starts_with("http://") || link.starts_with("https://") {
            return self.parse_http_proxy(link);
        }
        if link.starts_with("vless://") {
            return self.parse_vless(link);
        }
        if link.starts_with("trojan://") {
            return self.parse_trojan(link);
        }
        if link.starts_with("ss://") {
            return self.parse_ss(link);
        }
        if link.starts_with("hysteria2://") || link.starts_with("hy2://") {
            return self.parse_hysteria2(link);
        }

        Err(anyhow!("unsupported protocol"))
    }

    pub(crate) fn expand_v2ray_payload(
        &self,
        content: &str,
        warnings: &mut Vec<String>,
    ) -> Vec<String> {
        let cleaned = content.trim();
        if cleaned.is_empty() {
            return vec![];
        }

        // Many V2Ray subscriptions are a single base64 blob that decodes into newline-separated links.
        if self.looks_like_base64(cleaned) && !cleaned.contains("://") {
            match self.decode_base64_to_string(cleaned) {
                Ok(decoded) => return decoded.lines().map(|s| s.trim().to_string()).collect(),
                Err(e) => warnings.push(format!(
                    "content looks like Base64 but decoding failed: {e}"
                )),
            }
        }

        let mut out = Vec::new();
        for line in cleaned.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }

            // Some providers encode each line as base64.
            if self.looks_like_base64(line) && !line.contains("://") {
                match self.decode_base64_to_string(line) {
                    Ok(decoded) => out.extend(decoded.lines().map(|s| s.trim().to_string())),
                    Err(_) => out.push(line.to_string()),
                }
            } else {
                out.push(line.to_string());
            }
        }

        out
    }

    pub(crate) fn decode_base64_to_string(&self, input: &str) -> Result<String> {
        let bytes = self.decode_base64_bytes(input)?;
        String::from_utf8(bytes).context("Base64 decoded but not valid UTF-8")
    }

    pub(crate) fn decode_base64_bytes(&self, input: &str) -> Result<Vec<u8>> {
        let s = input.trim();
        if s.is_empty() {
            return Err(anyhow!("empty Base64 string"));
        }

        if let Ok(v) = BASE64.decode(s) {
            return Ok(v);
        }
        if let Ok(v) = URL_SAFE.decode(s) {
            return Ok(v);
        }
        if let Ok(v) = STANDARD_NO_PAD.decode(s) {
            return Ok(v);
        }
        if let Ok(v) = URL_SAFE_NO_PAD.decode(s) {
            return Ok(v);
        }

        // Try adding padding if the input looks unpadded.
        let mut padded = s.to_string();
        let rem = padded.len() % 4;
        if rem != 0 {
            padded.extend(std::iter::repeat_n('=', 4 - rem));
            if let Ok(v) = BASE64.decode(&padded) {
                return Ok(v);
            }
            if let Ok(v) = URL_SAFE.decode(&padded) {
                return Ok(v);
            }
        }

        Err(anyhow!("Base64 decode failed"))
    }

    pub(crate) fn parse_vmess(&self, base64_payload: &str) -> Result<ClashProxy> {
        let payload = base64_payload.trim().trim_start_matches("//").trim();
        let decoded = self
            .decode_base64_to_string(payload)
            .context("VMess Base64 decode failed")?;

        let v: serde_json::Value =
            serde_json::from_str(&decoded).context("VMess JSON parse failed")?;
        let get_str = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
        };

        let name = get_str("ps")
            .or_else(|| get_str("remark"))
            .unwrap_or("vmess")
            .to_string();

        let server = get_str("add")
            .or_else(|| get_str("server"))
            .ok_or_else(|| anyhow!("VMess missing server/add"))?
            .to_string();

        let port: u16 = get_str("port")
            .ok_or_else(|| anyhow!("VMess missing port"))?
            .parse()
            .context("invalid VMess port")?;

        let uuid = get_str("id")
            .or_else(|| get_str("uuid"))
            .ok_or_else(|| anyhow!("VMess missing id/uuid"))?
            .to_string();

        let network = get_str("net").map(|s| s.to_string());
        let path = get_str("path").map(|s| s.to_string());
        let host = get_str("host").map(|s| s.to_string());
        let encrypt = get_str("scy")
            .or_else(|| get_str("security"))
            .or_else(|| get_str("cipher"))
            .map(|s| s.to_string());

        let tls_val = get_str("tls").unwrap_or("");
        let tls = !tls_val.is_empty() && tls_val != "none";

        let servername = get_str("sni")
            .or_else(|| get_str("servername"))
            .map(|s| s.to_string());

        let allow_insecure = get_str("allowInsecure")
            .or_else(|| get_str("allowinsecure"))
            .or_else(|| get_str("insecure"))
            .unwrap_or("0");
        let skip_cert_verify = matches!(allow_insecure, "1" | "true" | "True" | "TRUE");

        let alpn = get_str("alpn").map(parse_alpn).unwrap_or_default();

        Ok(ClashProxy {
            name,
            proxy_type: ClashProxyType::Vmess,
            server,
            port,
            uuid: Some(uuid),
            encrypt,
            network,
            path,
            host,
            tls,
            skip_cert_verify,
            alpn,
            servername,
            fingerprint: get_str("fp").map(|s| s.to_string()),
            ..Default::default()
        })
    }

    pub(crate) fn parse_socks5(&self, link: &str) -> Result<ClashProxy> {
        let (base, name) = split_fragment(link);
        let url = Url::parse(base).context("failed to parse SOCKS5 URL")?;
        let server = url
            .host_str()
            .ok_or_else(|| anyhow!("SOCKS5 missing host"))?
            .to_string();
        let port = url.port().unwrap_or(1080);

        let username = (!url.username().is_empty()).then(|| url.username().to_string());
        let password = url.password().map(|s| s.to_string());

        Ok(ClashProxy {
            name: name.unwrap_or_else(|| "socks5".to_string()),
            proxy_type: ClashProxyType::Socks5,
            server,
            port,
            username,
            password,
            ..Default::default()
        })
    }

    pub(crate) fn parse_http_proxy(&self, link: &str) -> Result<ClashProxy> {
        let (base, name) = split_fragment(link);
        let url = Url::parse(base).context("failed to parse HTTP proxy URL")?;
        let server = url
            .host_str()
            .ok_or_else(|| anyhow!("HTTP proxy missing host"))?
            .to_string();
        let scheme = url.scheme();
        let tls = scheme == "https";
        let port = url.port().unwrap_or(if tls { 443 } else { 80 });

        let username = (!url.username().is_empty()).then(|| url.username().to_string());
        let password = url.password().map(|s| s.to_string());

        Ok(ClashProxy {
            name: name.unwrap_or_else(|| if tls { "https" } else { "http" }.to_string()),
            proxy_type: if tls {
                ClashProxyType::Https
            } else {
                ClashProxyType::Http
            },
            server,
            port,
            username,
            password,
            tls,
            ..Default::default()
        })
    }

    pub(crate) fn parse_vless(&self, link: &str) -> Result<ClashProxy> {
        let (base, name) = split_fragment(link);
        let url = Url::parse(base).context("failed to parse VLESS URL")?;
        let server = url
            .host_str()
            .ok_or_else(|| anyhow!("VLESS missing host"))?
            .to_string();
        let port = url.port().unwrap_or(443);
        let uuid = url.username();
        if uuid.is_empty() {
            return Err(anyhow!("VLESS missing uuid"));
        }

        let q = query_map(&url);
        let network = q.get("type").or_else(|| q.get("network")).cloned();
        let path = q.get("path").cloned();
        let host = q.get("host").cloned();

        let security = q
            .get("security")
            .or_else(|| q.get("tls"))
            .map(|s| s.as_str())
            .unwrap_or("");
        let tls =
            !security.is_empty() && security != "none" && security != "0" && security != "false";

        let servername = q
            .get("sni")
            .or_else(|| q.get("peer"))
            .or_else(|| q.get("servername"))
            .cloned();

        let skip_cert_verify = q
            .get("allowInsecure")
            .or_else(|| q.get("allowinsecure"))
            .or_else(|| q.get("insecure"))
            .map(|s| matches!(s.as_str(), "1" | "true" | "True" | "TRUE"))
            .unwrap_or(false);

        let alpn = q.get("alpn").map(|s| parse_alpn(s)).unwrap_or_default();

        // REALITY/flow link params (G1-6): pbk = public-key, sid = short-id,
        // security=reality, flow; captured values stay on the node into
        // EgressConfig::Vless (unsupported facets are rejected by name at dial time,
        // preventing a silent downgrade to plain TLS VLESS — the server would fall
        // back to its disguise site with no error).
        let pbk = q.get("pbk").cloned();
        let sid = q.get("sid").cloned();
        let reality_opts = if security == "reality" || pbk.is_some() {
            let mut m = serde_yaml::Mapping::new();
            if let Some(p) = &pbk {
                m.insert(
                    serde_yaml::Value::String("public-key".to_string()),
                    serde_yaml::Value::String(p.clone()),
                );
            }
            if let Some(s) = &sid {
                m.insert(
                    serde_yaml::Value::String("short-id".to_string()),
                    serde_yaml::Value::String(s.clone()),
                );
            }
            Some(ClashRealityOpts::new(serde_yaml::Value::Mapping(m)))
        } else {
            None
        };
        let flow = q.get("flow").cloned();

        Ok(ClashProxy {
            name: name.unwrap_or_else(|| "vless".to_string()),
            proxy_type: ClashProxyType::Vless,
            server,
            port,
            uuid: Some(uuid.to_string()),
            network,
            path,
            host,
            tls,
            skip_cert_verify,
            alpn,
            servername,
            fingerprint: q.get("fp").cloned(),
            flow,
            reality_opts,
            ..Default::default()
        })
    }

    pub(crate) fn parse_trojan(&self, link: &str) -> Result<ClashProxy> {
        let (base, name) = split_fragment(link);
        let url = Url::parse(base).context("failed to parse Trojan URL")?;
        let server = url
            .host_str()
            .ok_or_else(|| anyhow!("Trojan missing host"))?
            .to_string();
        let port = url.port().unwrap_or(443);

        // trojan://password@host:port
        let password = if !url.username().is_empty() {
            url.username().to_string()
        } else if let Some(p) = url.password() {
            p.to_string()
        } else {
            return Err(anyhow!("Trojan missing password"));
        };

        let q = query_map(&url);
        let network = q.get("type").or_else(|| q.get("network")).cloned();
        let path = q.get("path").cloned();
        let host = q.get("host").cloned();

        let servername = q
            .get("sni")
            .or_else(|| q.get("peer"))
            .or_else(|| q.get("servername"))
            .cloned();

        let skip_cert_verify = q
            .get("allowInsecure")
            .or_else(|| q.get("allowinsecure"))
            .or_else(|| q.get("insecure"))
            .map(|s| matches!(s.as_str(), "1" | "true" | "True" | "TRUE"))
            .unwrap_or(false);

        let alpn = q.get("alpn").map(|s| parse_alpn(s)).unwrap_or_default();

        Ok(ClashProxy {
            name: name.unwrap_or_else(|| "trojan".to_string()),
            proxy_type: ClashProxyType::Trojan,
            server,
            port,
            password: Some(password),
            network,
            path,
            host,
            tls: true,
            skip_cert_verify,
            alpn,
            servername,
            fingerprint: q.get("fp").cloned(),
            ..Default::default()
        })
    }

    pub(crate) fn parse_hysteria2(&self, link: &str) -> Result<ClashProxy> {
        let (base, name) = split_fragment(link);
        let url = Url::parse(base).context("failed to parse Hysteria2 URL")?;
        let server = url
            .host_str()
            .ok_or_else(|| anyhow!("Hysteria2 missing host"))?
            .to_string();
        let port = url.port().unwrap_or(443);

        let q = query_map(&url);
        let password = q
            .get("auth")
            .or_else(|| q.get("password"))
            .cloned()
            .or_else(|| (!url.username().is_empty()).then(|| url.username().to_string()))
            .ok_or_else(|| anyhow!("Hysteria2 missing auth/password"))?;

        let mport = q
            .get("mport")
            .or_else(|| q.get("ports"))
            .or_else(|| q.get("port-range"))
            .or_else(|| q.get("ports-range"))
            .cloned();

        let servername = q
            .get("sni")
            .or_else(|| q.get("peer"))
            .or_else(|| q.get("servername"))
            .cloned();

        let skip_cert_verify = q
            .get("insecure")
            .or_else(|| q.get("allowInsecure"))
            .or_else(|| q.get("allowinsecure"))
            .map(|s| matches!(s.as_str(), "1" | "true" | "True" | "TRUE"))
            .unwrap_or(false);

        let alpn = q.get("alpn").map(|s| parse_alpn(s)).unwrap_or_default();

        Ok(ClashProxy {
            name: name.unwrap_or_else(|| "hysteria2".to_string()),
            proxy_type: ClashProxyType::Hysteria2,
            server,
            port,
            password: Some(password),
            mport,
            obfs: q.get("obfs").cloned(),
            obfs_param: q
                .get("obfs-param")
                .or_else(|| q.get("obfs_param"))
                .or_else(|| q.get("obfs-password"))
                .or_else(|| q.get("obfs_password"))
                .cloned(),
            servername,
            skip_cert_verify,
            alpn,
            ..Default::default()
        })
    }

    pub(crate) fn parse_ss(&self, link: &str) -> Result<ClashProxy> {
        // ss://[userinfo@]host:port[#name]
        // userinfo can be:
        // - method:password (SIP002)
        // - base64(method:password) (SIP002, URL-safe)
        // or the whole payload can be base64(method:password@host:port) (legacy).

        let (without_frag, name_opt) = split_fragment(link);
        let (without_query, _query_opt) = split_query(without_frag);
        let mut rest = without_query
            .strip_prefix("ss://")
            .ok_or_else(|| anyhow!("SS link must start with ss://"))?
            .trim()
            .trim_start_matches("//")
            .trim()
            .to_string();

        if rest.is_empty() {
            return Err(anyhow!("SS link has no content"));
        }

        // If no '@' exists, treat as legacy base64 of "method:pass@host:port".
        if !rest.contains('@') {
            let decoded = self
                .decode_base64_to_string(&rest)
                .context("SS Base64 decode failed")?;
            rest = decoded.trim().to_string();
        }

        let (userinfo, server_part) = rest
            .rsplit_once('@')
            .ok_or_else(|| anyhow!("malformed SS link (missing @ or Base64 decode failed)"))?;

        let (cipher, password) = if userinfo.contains(':') {
            let (c, p) = userinfo
                .split_once(':')
                .ok_or_else(|| anyhow!("malformed SS userinfo"))?;
            (percent_decode(c), percent_decode(p))
        } else {
            let decoded = self
                .decode_base64_to_string(userinfo)
                .context("SS userinfo Base64 decode failed")?;
            let (c, p) = decoded
                .split_once(':')
                .ok_or_else(|| anyhow!("malformed SS userinfo after Base64 decode"))?;
            (c.trim().to_string(), p.trim().to_string())
        };

        let (server, port) =
            parse_host_port(server_part).context("failed to parse SS host:port")?;

        Ok(ClashProxy {
            name: name_opt.unwrap_or_else(|| "ss".to_string()),
            proxy_type: ClashProxyType::Ss,
            server,
            port,
            cipher: Some(cipher),
            password: Some(password),
            ..Default::default()
        })
    }
}
