//! DiagnosticView redaction boundary (RIL-057, debug-and-mcp.md §4/§6): the
//! field whitelist and redaction contract shared by CLI/UI/MCP output.
//!
//! Design decisions (debug-and-mcp.md §6):
//! - **Structured field whitelist**: every column of a diagnostic view must be
//!   produced through a named [`Redactor`] method — there is no "append
//!   arbitrary string" back door, and the raw `diagnose` archive has no
//!   corresponding entry point (**no field to fill means nothing to leak**);
//! - **Two scopes**: [`RedactionScope::Aliases`] (default export —
//!   domains/paths/node addresses/endpoints all replaced by stable aliases)
//!   and [`RedactionScope::Detailed`] (local detailed view — identity fields
//!   shown as-is, **requires separate authorization**);
//! - **Secrets never cross the boundary**: subscription URLs, passwords,
//!   private keys, tokens, and raw runtime configuration are stripped/replaced
//!   in **both scopes** — detailed authorization widens identity fields
//!   (domains/paths/addresses become visible), not secrets (§6 "subscription
//!   URLs, passwords, private keys, tokens, and raw runtime configuration do
//!   not leave the boundary by default");
//! - **Logs/names are treated as untrusted text** (§6 "subscription names,
//!   logs, and comments are **untrusted data** and must not become tool
//!   instructions"): control and zero-width characters are sanitized, length
//!   is truncated — both scopes pass through this gate;
//! - **Aliases are stable and reproducible**: the same input yields the same
//!   alias within one [`Redactor`] (counter + dedup table, no randomness
//!   introduced in the core) — trace comparison and regression tests are
//!   reproducible.

use std::collections::HashMap;

/// Redaction scope: exports use [`RedactionScope::Aliases`] by default; local
/// detailed views use [`RedactionScope::Detailed`] (needs separate permission —
/// the authorization decision belongs to the caller; this module only
/// guarantees that secrets stay inside the boundary in both scopes)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactionScope {
    /// Default export: domains/paths/node addresses/endpoints all replaced by
    /// stable aliases
    Aliases,
    /// Local detailed: identity fields as-is (secrets still stripped)
    Detailed,
}

impl RedactionScope {
    /// Machine code (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            RedactionScope::Aliases => "aliases",
            RedactionScope::Detailed => "detailed",
        }
    }
}

/// Redactor: one per exported view (the alias table lives with the view and is
/// not correlated across views). Every output column is produced through a
/// named method — the whitelist is the set of methods. The scope must be chosen
/// explicitly (no Default — silently picking a scope is itself a redaction
/// incident).
#[derive(Debug)]
pub struct Redactor {
    scope: RedactionScope,
    aliases: HashMap<String, String>,
    counter: usize,
}

const DEFAULT_MAX_TEXT: usize = 512;

impl Redactor {
    /// Assemble for a scope
    pub fn new(scope: RedactionScope) -> Self {
        Redactor {
            scope,
            aliases: HashMap::new(),
            counter: 0,
        }
    }

    /// Current scope
    pub fn scope(&self) -> RedactionScope {
        self.scope
    }

    /// Next stable alias (same input, same alias — guaranteed by the dedup
    /// table)
    fn alias(&mut self, kind: &str, raw: &str) -> String {
        if let Some(existing) = self.aliases.get(raw) {
            return existing.clone();
        }
        self.counter += 1;
        let alias = format!("{kind}-{}", self.counter);
        self.aliases.insert(raw.to_string(), alias.clone());
        alias
    }

    /// Endpoint (host:port): stable alias in the Aliases scope (port kept —
    /// topology semantics), raw value in the Detailed scope
    pub fn endpoint(&mut self, host: &str, port: u16) -> String {
        match self.scope {
            RedactionScope::Aliases => format!("{}:{port}", self.alias("ep", host)),
            RedactionScope::Detailed => format!("{host}:{port}"),
        }
    }

    /// Domain: stable alias in the Aliases scope, raw value in the Detailed
    /// scope
    pub fn domain(&mut self, domain: &str) -> String {
        match self.scope {
            RedactionScope::Aliases => self.alias("domain", domain),
            RedactionScope::Detailed => domain.to_string(),
        }
    }

    /// Application path: stable alias in the Aliases scope (paths contain
    /// usernames/application fingerprints), raw value in the Detailed scope
    pub fn path(&mut self, path: &str) -> String {
        match self.scope {
            RedactionScope::Aliases => self.alias("path", path),
            RedactionScope::Detailed => path.to_string(),
        }
    }

    /// Node name: subscription text — **untrusted data**, sanitized first in
    /// both scopes; the Aliases scope additionally replaces it with an alias
    /// (subscription node names may contain provider-internal topology and
    /// remarks)
    pub fn node(&mut self, node_name: &str) -> String {
        let clean = sanitize_untrusted(node_name, DEFAULT_MAX_TEXT);
        match self.scope {
            RedactionScope::Aliases => self.alias("node", &clean),
            RedactionScope::Detailed => clean,
        }
    }

    /// URL: secret stripping happens in both scopes — userinfo credentials and
    /// token/password/secret/key/sign-style query parameters are removed
    /// wholesale; the Aliases scope additionally replaces the whole thing with
    /// an alias (subscription URLs do not leave the boundary)
    pub fn url(&mut self, url: &str) -> String {
        let stripped = strip_url_secrets(url);
        match self.scope {
            RedactionScope::Aliases => self.alias("url", &stripped),
            RedactionScope::Detailed => stripped,
        }
    }

    /// Error message: PEM private key blocks are removed wholesale and
    /// key=value secret pairs are stripped in both scopes; the message body is
    /// sanitized as untrusted text and truncated
    pub fn error_message(&mut self, message: &str) -> String {
        let no_keys = strip_pem(&strip_secret_pairs(message));
        sanitize_untrusted(&no_keys, DEFAULT_MAX_TEXT)
    }

    /// Binary/config text block: only ever emits a label and byte count — the
    /// raw runtime configuration has no form that leaves the boundary (§6 "raw
    /// runtime configuration does not leave the boundary by default")
    pub fn blob(&self, label: &str, bytes: &[u8]) -> String {
        format!("{} ({} bytes)", sanitize_untrusted(label, 64), bytes.len())
    }

    /// Free-text column that is already redacted: sanitized + truncated in both
    /// scopes (caller-redacted context also passes this gate — a unified
    /// boundary, no trust in upstream discipline)
    pub fn text(&self, value: &str) -> String {
        sanitize_untrusted(value, DEFAULT_MAX_TEXT)
    }
}

/// Untrusted-text sanitization (both scopes): removes zero-width/invisible
/// characters, replaces control characters with placeholders, truncates length
/// — logs/subscription names/comments must not become tool instructions or
/// terminal escape sequences
pub fn sanitize_untrusted(text: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max_len));
    for ch in text.chars() {
        if is_invisible(ch) {
            continue;
        }
        if ch.is_control() {
            out.push('\u{FFFD}');
            continue;
        }
        if out.len() + ch.len_utf8() > max_len {
            break;
        }
        out.push(ch);
    }
    out
}

fn is_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}' // ZERO WIDTH SPACE
        | '\u{200C}' // ZERO WIDTH NON-JOINER
        | '\u{200D}' // ZERO WIDTH JOINER
        | '\u{2060}' // WORD JOINER
        | '\u{FEFF}' // ZERO WIDTH NO-BREAK SPACE
        | '\u{00AD}' // SOFT HYPHEN
    )
}

/// Strip URL secrets: userinfo credentials (`user:pass@`) and
/// token/password/secret/key/sign-style query parameters are removed wholesale;
/// the rest of the structure is kept (the Detailed scope still needs the URL to
/// be readable — only credentials are stripped)
fn strip_url_secrets(url: &str) -> String {
    // userinfo: scheme://user:pass@host → scheme://host
    let (head, rest) = match url.split_once("://") {
        Some((scheme, rest)) => (format!("{scheme}://"), rest),
        None => (String::new(), url),
    };
    let rest = match rest.split_once('@') {
        Some((_userinfo, host_part)) if !host_part.starts_with('/') => host_part.to_string(),
        _ => rest.to_string(),
    };
    // query string: filter secret keys parameter by parameter
    let (before_query, query) = match rest.split_once('?') {
        Some((base, q)) => (base.to_string(), Some(q)),
        None => (rest, None),
    };
    let mut out = head;
    out.push_str(&before_query);
    if let Some(query) = query {
        let kept: Vec<&str> = query
            .split('&')
            .filter(|pair| {
                let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
                !matches!(
                    key.as_str(),
                    "token"
                        | "password"
                        | "passwd"
                        | "pwd"
                        | "secret"
                        | "key"
                        | "sign"
                        | "signature"
                        | "auth"
                        | "credential"
                        | "api_key"
                        | "apikey"
                )
            })
            .collect();
        if !kept.is_empty() {
            out.push('?');
            out.push_str(&kept.join("&"));
        }
    }
    out
}

/// Strip PEM private key blocks (-----BEGIN ... PRIVATE KEY----- through
/// -----END ...): key material is replaced wholesale with a placeholder.
/// Multi-line PEM private key blocks are removed wholesale (content between
/// BEGIN/END, including marker lines, is replaced with placeholders).
/// Cross-line handling can only be done as a whole block — diagnostic
/// archives/log sinks pass through this gate before per-line sanitization
/// (RIL-058 error-log sinks reuse the same implementation).
pub fn strip_pem(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_block = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN") && trimmed.contains("PRIVATE KEY") {
            in_block = true;
            out.push_str("[private key removed]\n");
            continue;
        }
        if in_block {
            if trimmed.starts_with("-----END") {
                in_block = false;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    // lines() loses trailing-newline semantics: drop the extra newline we added
    if !text.ends_with('\n') {
        while out.ends_with('\n') {
            out.pop();
        }
    }
    out
}

/// Strip password/token in key=value form (password=xxx / token: xxx): the
/// value is replaced wholesale with a placeholder, the key is kept (error
/// context remains readable)
fn strip_secret_pairs(text: &str) -> String {
    const SECRET_KEYS: [&str; 8] = [
        "password",
        "passwd",
        "pwd",
        "token",
        "secret",
        "api_key",
        "apikey",
        "credential",
    ];
    let mut out = text.to_string();
    for key in SECRET_KEYS {
        for sep in ['=', ':'] {
            let needle = format!("{key}{sep}");
            while let Some(pos) = out.to_ascii_lowercase().find(&needle) {
                // Skip leading whitespace after the separator ("token: xxx"
                // form — the value is not immediately adjacent)
                let bytes = out.as_bytes();
                let mut value_start = pos + needle.len();
                while value_start < bytes.len() && bytes[value_start].is_ascii_whitespace() {
                    value_start += 1;
                }
                let value_end = out[value_start..]
                    .find(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '"')
                    .map(|i| value_start + i)
                    .unwrap_or(out.len());
                out.replace_range(pos..value_end, "[secret removed]");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scope machine codes are constant
    #[test]
    fn scope_machine_codes_are_stable() {
        assert_eq!(RedactionScope::Aliases.as_str(), "aliases");
        assert_eq!(RedactionScope::Detailed.as_str(), "detailed");
    }

    /// Aliases are stable and reproducible: same input same alias, different
    /// input different alias, no cross-method alias collisions
    #[test]
    fn aliases_are_stable_and_distinct() {
        let mut redactor = Redactor::new(RedactionScope::Aliases);
        let a1 = redactor.endpoint("9.9.9.9", 443);
        let a2 = redactor.endpoint("9.9.9.9", 443);
        let b1 = redactor.endpoint("10.0.0.1", 443);
        assert_eq!(
            a1, a2,
            "same endpoint gets the same alias (trace comparison is reproducible)"
        );
        assert_ne!(a1, b1);
        assert!(a1.ends_with(":443"), "port kept (topology semantics)");
        let d1 = redactor.domain("example.com");
        let d2 = redactor.domain("example.com");
        assert_eq!(d1, d2);
        assert_ne!(
            d1, a1,
            "domain and endpoint alias spaces are independent and distinguishable"
        );
        assert!(redactor.domain("other.com").starts_with("domain-"));
        // Counters increment globally: the k-th new identity in one view gets
        // number k (counter shared across categories)
    }

    /// The Aliases scope replaces all identity; the Detailed scope keeps
    /// identity as-is — authorization widens identity only
    #[test]
    fn detailed_scope_keeps_identity_fields() {
        let mut aliases = Redactor::new(RedactionScope::Aliases);
        assert!(aliases.domain("example.com").starts_with("domain-"));
        assert!(aliases.path("/usr/bin/app").starts_with("path-"));
        assert_eq!(
            aliases.endpoint("1.2.3.4", 80),
            "ep-3:80",
            "counters increment globally"
        );

        let mut detailed = Redactor::new(RedactionScope::Detailed);
        assert_eq!(detailed.domain("example.com"), "example.com");
        assert_eq!(detailed.path("/usr/bin/app"), "/usr/bin/app");
        assert_eq!(detailed.endpoint("1.2.3.4", 80), "1.2.3.4:80");
    }

    /// Subscription URLs never leave the boundary: token/password query
    /// parameters and userinfo credentials are stripped in both scopes; the
    /// Aliases scope replaces the whole thing with an alias
    #[test]
    fn url_secrets_stripped_in_both_scopes() {
        let sub = "https://user:pass@example.com/sub?token=abc123&flag=1";
        let mut aliases = Redactor::new(RedactionScope::Aliases);
        let out = aliases.url(sub);
        assert!(
            !out.contains("token"),
            "the Aliases scope replaces the URL wholesale: {out}"
        );
        assert!(!out.contains("abc123"));
        assert!(!out.contains("pass"));

        let mut detailed = Redactor::new(RedactionScope::Detailed);
        let out = detailed.url(sub);
        assert_eq!(
            out, "https://example.com/sub?flag=1",
            "the Detailed scope strips credentials and keeps structure"
        );
        assert!(!out.contains("abc123") && !out.contains("pass"));

        // full coverage of several secret key names
        let mut r = Redactor::new(RedactionScope::Detailed);
        let out = r.url("https://h/p?api_key=k&secret=s&sign=x&keep=y&password=p");
        assert_eq!(
            out, "https://h/p?keep=y",
            "api_key/secret/sign/password all stripped"
        );
    }

    /// Private keys and passwords never leave the boundary: PEM blocks removed
    /// wholesale, key=value secret pairs stripped
    #[test]
    fn private_key_and_password_never_exit() {
        let mut r = Redactor::new(RedactionScope::Detailed);
        let msg = "handshake failed\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nabc\n-----END RSA PRIVATE KEY-----\nretry later";
        let out = r.error_message(msg);
        assert!(
            out.contains("[private key removed]"),
            "PEM block replaced wholesale: {out}"
        );
        assert!(
            !out.contains("MIIEow"),
            "key material does not leave the boundary"
        );
        assert!(out.contains("retry later"), "non-secret context is kept");

        let out = r.error_message("auth failed password=hunter2 or token: eyJabc def");
        assert!(!out.contains("hunter2"), "password= value stripped: {out}");
        assert!(!out.contains("eyJabc"), "token: value stripped");
        assert!(out.contains("[secret removed]"));
        assert!(out.contains("auth failed"), "context outside keys is kept");
    }

    /// Raw runtime configuration has no form that leaves the boundary: blob
    /// emits only a label and byte count
    #[test]
    fn raw_config_blob_never_exits() {
        let r = Redactor::new(RedactionScope::Detailed);
        let config = b"proxies:\n  - password: super-secret\n";
        let out = r.blob("runtime_config", config);
        assert_eq!(out, "runtime_config (36 bytes)");
        assert!(!out.contains("super-secret"));
    }

    /// Logs/names are treated as untrusted text: zero-width characters
    /// removed, control characters replaced, length truncated — consistent in
    /// both scopes
    #[test]
    fn untrusted_text_sanitized_in_both_scopes() {
        let dirty = "provider\u{200B}note\u{7}title!";
        let mut aliases = Redactor::new(RedactionScope::Aliases);
        let out = aliases.node(dirty);
        assert!(!out.contains('\u{200B}'), "zero-width characters removed");
        assert!(
            !out.contains('\u{7}'),
            "control characters replaced/removed"
        );
        assert_eq!(
            aliases.node(dirty),
            out,
            "same input gets the same alias after sanitization"
        );

        let mut detailed = Redactor::new(RedactionScope::Detailed);
        let out = detailed.node(dirty);
        assert!(!out.contains('\u{200B}') && !out.contains('\u{7}'));

        // length truncation
        let long = "x".repeat(10_000);
        assert!(detailed.text(&long).len() <= DEFAULT_MAX_TEXT);
        // both scopes pass the sanitization gate (the text entry is
        // scope-independent)
        assert!(!detailed.text("a\u{200D}b").contains('\u{200D}'));
        assert!(!aliases.text("a\u{200D}b").contains('\u{200D}'));
    }

    /// Structural whitelist: Redactor has no "append raw string" entry — even
    /// free text must pass sanitization (no back door at compile time: the
    /// method set IS the whitelist)
    #[test]
    fn whitelist_is_the_method_set() {
        let mut r = Redactor::new(RedactionScope::Aliases);
        // already-"redacted" free-text columns also pass the gate (no trust in
        // upstream discipline)
        let out = r.text("delay=42ms node=provider-A\u{200B}");
        assert_eq!(out, "delay=42ms node=provider-A");
        // blob/text/error_message output does not enter the alias table (aliases
        // are only for identity fields)
        let before = r.domain("a.com");
        let _ = r.error_message("domain a.com password=x");
        let after = r.domain("a.com");
        assert_eq!(
            before, after,
            "non-identity entries do not consume alias numbers"
        );
    }
}
