//! GeoIP/GeoSite database integration (G0-2).
//!
//! This module holds the two external databases used by the routing plane:
//! - **GeoIP**: MaxMind DB format (`.mmdb`, GeoLite2/GeoIP2 Country),
//!   lazily loaded via `maxminddb`, queried by target IP for an ISO
//!   3166-1 alpha-2 country code;
//! - **GeoSite**: v2fly format (`.dat`, protobuf), lazily loaded via
//!   `geosite-rs`, queried by domain for a site category (Plain/Domain/
//!   Full/Regex matching semantics).
//!
//! Database file paths come from the config surface (`routing.geoip_db` /
//! `routing.geosite_db`). A missing path means the database is absent: the
//! corresponding conditions never match (same as the original "no database"
//! behavior) and startup is never blocked (lazy load + absent = None). If a
//! file exists but fails to parse, a WARN is logged at first match and the
//! database stays unloaded (fail-open, errors are not silently swallowed —
//! see `load_once`).

use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

/// Lazy-load container for a single GeoIP/GeoSite database.
///
/// `RwLock<Option<Arc<...>>>`: None = not loaded or load failed (after a
/// WARN the slot stays None and `failed` is set, avoiding repeated disk
/// reads / repeated warnings per flow); Some = loaded handle. A load failure
/// warns only once (the `failed` bit); replacing the file later requires a
/// restart (hot reload does not track database mtimes — database files are
/// independent of config hot reload, explicitly out of G0-2 scope).
pub struct GeoDatabases {
    geoip: RwLock<Option<Arc<maxminddb::Reader<Vec<u8>>>>>,
    geosite: RwLock<Option<Arc<GeoSiteDb>>>,
    geoip_path: Option<PathBuf>,
    geosite_path: Option<PathBuf>,
    geoip_failed: RwLock<bool>,
    geosite_failed: RwLock<bool>,
}

/// Decoded GeoSite database (v2fly `.dat`).
///
/// Pre-builds a "site category -> domain entries" index so the matching hot
/// path does no protobuf parsing. Domain entry types keep v2fly semantics:
/// Plain=0 (substring), Regex=1 (regex `is_match`), Domain=2 (root-domain
/// suffix), Full=3 (exact equality). Unknown types skip the whole entry.
pub struct GeoSiteDb {
    /// Category name (the country_code field, e.g. `cn`) -> entry set.
    groups: std::collections::HashMap<String, GeoSiteGroup>,
}

#[derive(Default)]
pub struct GeoSiteGroup {
    pub plains: Vec<String>,
    pub domains: Vec<GeoSiteDomain>,
    pub fulls: Vec<String>,
    pub regexes: Vec<Arc<regex::Regex>>,
}

/// GeoSite Domain entry (pre-lowercased at load time with the `.` + value
/// suffix string cached, so the matching hot path does no per-entry
/// `to_ascii_lowercase` / `format!` allocations).
pub struct GeoSiteDomain {
    pub value: String,
    pub dotted: String,
}

impl GeoDatabases {
    /// Build an empty container (database paths are optional).
    pub fn new(geoip_path: Option<PathBuf>, geosite_path: Option<PathBuf>) -> Self {
        Self {
            geoip: RwLock::new(None),
            geosite: RwLock::new(None),
            geoip_path,
            geosite_path,
            geoip_failed: RwLock::new(false),
            geosite_failed: RwLock::new(false),
        }
    }

    /// Lazy-load the GeoIP mmdb (on first match). Load failure warns once.
    pub fn geoip(&self) -> Option<Arc<maxminddb::Reader<Vec<u8>>>> {
        if let Some(db) = self.geoip.read().expect("geoip lock poisoned").clone() {
            return Some(db);
        }
        if *self.geoip_failed.read().expect("geoip_failed poisoned") {
            return None;
        }
        let Some(path) = &self.geoip_path else {
            return None;
        };
        let loaded = Self::load_mmdb(path);
        let mut slot = self.geoip.write().expect("geoip lock poisoned");
        if let Some(db) = loaded {
            *slot = Some(Arc::new(db));
            return slot.clone();
        }
        *self.geoip_failed.write().expect("geoip_failed poisoned") = true;
        None
    }

    /// Lazy-load the GeoSite `.dat` (on first match). Load failure warns
    /// once.
    pub fn geosite(&self) -> Option<Arc<GeoSiteDb>> {
        if let Some(db) = self.geosite.read().expect("geosite lock poisoned").clone() {
            return Some(db);
        }
        if *self.geosite_failed.read().expect("geosite_failed poisoned") {
            return None;
        }
        let Some(path) = &self.geosite_path else {
            return None;
        };
        let loaded = Self::load_geosite(path);
        let mut slot = self.geosite.write().expect("geosite lock poisoned");
        if let Some(db) = loaded {
            *slot = Some(Arc::new(db));
            return slot.clone();
        }
        *self
            .geosite_failed
            .write()
            .expect("geosite_failed poisoned") = true;
        None
    }

    fn load_mmdb(path: &Path) -> Option<maxminddb::Reader<Vec<u8>>> {
        match maxminddb::Reader::open_readfile(path) {
            Ok(db) => Some(db),
            Err(e) => {
                tracing::warn!(
                    target: "rillane::routing::geo",
                    path = %path.display(),
                    error = %e,
                    "GeoIP mmdb load failed; geoip conditions never match"
                );
                None
            }
        }
    }

    fn load_geosite(path: &Path) -> Option<GeoSiteDb> {
        let buf = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(
                    target: "rillane::routing::geo",
                    path = %path.display(),
                    error = %e,
                    "GeoSite dat read failed; geosite conditions never match"
                );
                return None;
            }
        };
        let list = match geosite_rs::decode_geosite(&buf) {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    target: "rillane::routing::geo",
                    path = %path.display(),
                    error = %e,
                    "GeoSite dat parse failed; geosite conditions never match"
                );
                return None;
            }
        };
        let mut groups = std::collections::HashMap::new();
        for entry in &list.entry {
            let group = groups
                .entry(entry.country_code.to_ascii_lowercase())
                .or_insert_with(GeoSiteGroup::default);
            for domain in &entry.domain {
                match domain.r#type {
                    // v2fly domain entry types: Plain=0 (substring),
                    // Regex=1, Domain=2 (root-domain suffix), Full=3 (exact
                    // equality). Unknown types skip the whole entry.
                    0 => group.plains.push(domain.value.to_ascii_lowercase()),
                    1 => {
                        if let Ok(re) = regex::RegexBuilder::new(&domain.value)
                            .case_insensitive(true)
                            .build()
                        {
                            group.regexes.push(Arc::new(re));
                        }
                    }
                    2 => {
                        let value = domain.value.to_ascii_lowercase();
                        let dotted = format!(".{value}");
                        group.domains.push(GeoSiteDomain { value, dotted });
                    }
                    3 => group.fulls.push(domain.value.to_ascii_lowercase()),
                    _ => {}
                }
            }
        }
        Some(GeoSiteDb { groups })
    }
}

impl GeoSiteDb {
    /// Whether the given site category (case-insensitive) matches the target
    /// host. Unknown category -> false. Matching semantics follow v2fly:
    /// - Plain: substring containment;
    /// - Domain: host equals the entry value or ends with `.` + value (root
    ///   domain and subdomains);
    /// - Full: exact equality;
    /// - Regex: pre-compiled at load time with case-insensitivity enabled;
    ///   invalid regexes skip the whole entry.
    pub fn matches(&self, group: &str, host: &str) -> bool {
        // Category keys are stored lowercased; if the query is already
        // lowercase, look it up directly without allocating, else fall back
        // to a lowercased lookup.
        let g = self
            .groups
            .get(group)
            .or_else(|| self.groups.get(&group.to_ascii_lowercase()));
        let Some(g) = g else {
            return false;
        };
        let host_lower = host.to_ascii_lowercase();
        g.plains.iter().any(|p| host_lower.contains(p))
            || g.domains
                .iter()
                .any(|d| host_lower == d.value || host_lower.ends_with(&d.dotted))
            || g.fulls.iter().any(|f| host_lower == f.as_str())
            || g.regexes.iter().any(|re| re.is_match(&host_lower))
    }
}

/// Look up the ISO country code (uppercase, e.g. `CN`) for an IP in the
/// GeoIP mmdb. Miss / decode failure returns None (geoip conditions never
/// match).
pub fn geoip_country(reader: &maxminddb::Reader<Vec<u8>>, ip: IpAddr) -> Option<String> {
    let result = reader.lookup(ip).ok()?;
    let rec: maxminddb::geoip2::Country = result.decode().ok()??;
    rec.country
        .iso_code
        .map(|s| s.to_ascii_uppercase())
        .or_else(|| {
            rec.registered_country
                .iso_code
                .map(|s| s.to_ascii_uppercase())
        })
}

/// Target host -> queryable IP: literals parse directly; domains are not
/// resolved (the routing plane does no DNS, GeoIP only applies to IP
/// literal targets — same semantics as G0-1 IpCidr).
pub fn host_to_ip(host: &str) -> Option<IpAddr> {
    host.parse::<IpAddr>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rillane-geo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_temp(name: &str, bytes: &[u8]) -> PathBuf {
        let path = temp_dir().join(name);
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(bytes).unwrap();
        path
    }

    fn sample_geosite_dat() -> Vec<u8> {
        use geosite_rs::{domain, Domain, GeoSite, GeoSiteList};
        let list = GeoSiteList {
            entry: vec![GeoSite {
                country_code: "cn".to_string(),
                domain: vec![
                    Domain {
                        r#type: domain::Type::Domain as i32,
                        value: "example.com".to_string(),
                        attribute: vec![],
                    },
                    Domain {
                        r#type: domain::Type::Full as i32,
                        value: "exact.org".to_string(),
                        attribute: vec![],
                    },
                    Domain {
                        r#type: domain::Type::Plain as i32,
                        value: "video".to_string(),
                        attribute: vec![],
                    },
                    Domain {
                        r#type: domain::Type::Regex as i32,
                        value: r"^ad\d+\.".to_string(),
                        attribute: vec![],
                    },
                ],
            }],
        };
        geosite_rs::encode_geosite(list)
    }

    fn sample_mmdb() -> Vec<u8> {
        use maxminddb_writer::{paths::IpAddrWithMask, Database};
        let mut db = Database::default();
        db.metadata.database_type = "GeoLite2-Country".to_string();
        db.metadata.languages = vec!["en".to_string()];
        db.metadata.binary_format_major_version = 2;
        let cn: maxminddb::geoip2::Country = maxminddb::geoip2::Country {
            country: maxminddb::geoip2::country::Country {
                iso_code: Some("CN"),
                ..Default::default()
            },
            ..Default::default()
        };
        let data = db.insert_value(cn).unwrap();
        db.insert_node("1.0.0.0/8".parse::<IpAddrWithMask>().unwrap(), data);
        let mut buf = Vec::new();
        db.write_to(&mut buf).unwrap();
        buf
    }

    #[test]
    fn geosite_matches_v2fly_semantics() {
        let dat = sample_geosite_dat();
        let path = write_temp("sample-geosite.dat", &dat);
        let db = GeoDatabases::new(None, Some(path.clone()));
        let loaded = db.geosite().expect("should load successfully");

        // Domain suffix: root domain and subdomains hit
        assert!(loaded.matches("cn", "example.com"));
        assert!(loaded.matches("cn", "www.example.com"));
        assert!(!loaded.matches("cn", "notexample.com"));
        // Full exact equality, subdomains miss
        assert!(loaded.matches("cn", "exact.org"));
        assert!(!loaded.matches("cn", "sub.exact.org"));
        // Plain substring
        assert!(loaded.matches("cn", "myvideo.net"));
        // Regex
        assert!(loaded.matches("cn", "ad123.example.net"));
        assert!(!loaded.matches("cn", "plain.example.net"));
        // Category comparison is case-insensitive; unknown category misses
        assert!(loaded.matches("CN", "example.com"));
        assert!(!loaded.matches("us", "example.com"));
    }

    #[test]
    fn geosite_matching_is_case_insensitive_across_entry_types() {
        use geosite_rs::{domain, Domain, GeoSite, GeoSiteList};
        let list = GeoSiteList {
            entry: vec![GeoSite {
                country_code: "CN".to_string(),
                domain: vec![
                    Domain {
                        r#type: domain::Type::Plain as i32,
                        value: "VIDEO".to_string(),
                        attribute: vec![],
                    },
                    Domain {
                        r#type: domain::Type::Domain as i32,
                        value: "EXAMPLE.COM".to_string(),
                        attribute: vec![],
                    },
                    Domain {
                        r#type: domain::Type::Full as i32,
                        value: "EXACT.ORG".to_string(),
                        attribute: vec![],
                    },
                    Domain {
                        r#type: domain::Type::Regex as i32,
                        value: r"^AD\d+\.".to_string(),
                        attribute: vec![],
                    },
                ],
            }],
        };
        let path = write_temp(
            "case-insensitive-geosite.dat",
            &geosite_rs::encode_geosite(list),
        );
        let db = GeoDatabases::new(None, Some(path));
        let loaded = db.geosite().expect("should load successfully");
        assert!(loaded.matches("cn", "MyVideo.Net"));
        assert!(loaded.matches("cn", "WWW.Example.Com"));
        assert!(loaded.matches("cn", "Exact.Org"));
        assert!(loaded.matches("cn", "AD123.Example.Net"));
    }

    #[test]
    fn geosite_missing_and_invalid_db_never_match() {
        // Path missing: never matches
        let db = GeoDatabases::new(None, None);
        assert!(db.geosite().is_none());

        // File absent: load fails once, then the cached failure bit means no
        // further disk reads
        let db = GeoDatabases::new(None, Some(temp_dir().join("no-such.dat")));
        assert!(db.geosite().is_none());
        assert!(db.geosite().is_none(), "the failure bit should stay set");

        // Invalid file
        let path = write_temp("bad-geosite.dat", b"not protobuf");
        let db = GeoDatabases::new(None, Some(path));
        assert!(db.geosite().is_none());
    }

    #[test]
    fn geoip_country_lookup() {
        let mmdb = sample_mmdb();
        let path = write_temp("sample-geoip.mmdb", &mmdb);
        let db = GeoDatabases::new(Some(path.clone()), None);
        let reader = db.geoip().expect("should load successfully");
        assert_eq!(
            geoip_country(&reader, "1.2.3.4".parse().unwrap()),
            Some("CN".into())
        );
        assert_eq!(geoip_country(&reader, "8.8.8.8".parse().unwrap()), None);
        // Domains are not resolved
        assert_eq!(host_to_ip("example.com"), None);
        assert_eq!(host_to_ip("1.2.3.4"), Some("1.2.3.4".parse().unwrap()));
    }

    #[test]
    fn geoip_missing_db_never_matches() {
        let db = GeoDatabases::new(None, None);
        assert!(db.geoip().is_none());
        let db = GeoDatabases::new(Some(temp_dir().join("no-such.mmdb")), None);
        assert!(db.geoip().is_none());
    }
}
