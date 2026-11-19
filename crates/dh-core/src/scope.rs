use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use url::{Host, Url};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ScopeError {
    #[error("target is outside the authorized scope: {0}")]
    OutsideScope(String),

    #[error("target resolves to a blocked metadata address: {0}")]
    MetadataIp(IpAddr),

    #[error("target resolves to a private address and private targets are not allowed: {0}")]
    PrivateIp(IpAddr),

    #[error("invalid scope entry: {0}")]
    InvalidEntry(String),

    #[error("invalid URL: {0}")]
    InvalidUrl(String),
}

#[derive(Debug, Clone, Default)]
pub struct Scope {
    pub entries: Vec<ScopeEntry>,
    pub allow_private: bool,
    pub allow_metadata: bool,
}

impl Scope {
    pub fn new(entries: Vec<ScopeEntry>) -> Self {
        Self {
            entries,
            allow_private: false,
            allow_metadata: false,
        }
    }

    pub fn from_strings(entries: &[impl AsRef<str>]) -> Result<Self, ScopeError> {
        let mut parsed = Vec::with_capacity(entries.len());
        for entry in entries {
            parsed.push(ScopeEntry::parse(entry.as_ref())?);
        }
        Ok(Self::new(parsed))
    }

    pub fn with_private(mut self, allow: bool) -> Self {
        self.allow_private = allow;
        self
    }

    pub fn with_metadata(mut self, allow: bool) -> Self {
        self.allow_metadata = allow;
        self
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// True when the URL is allowed by an explicit entry. This does not resolve DNS;
    /// call `check_resolved` with the resolved addresses before connecting.
    pub fn allows_url(&self, url: &Url) -> bool {
        if !matches!(url.scheme(), "http" | "https") {
            return false;
        }
        let Some(host) = url.host_str() else {
            return false;
        };
        let host = normalize_host(host);
        for entry in &self.entries {
            match entry {
                ScopeEntry::Any => return true,
                ScopeEntry::Url(base) => {
                    if base.scheme() != url.scheme() {
                        continue;
                    }
                    let Some(base_host) = base.host_str() else {
                        continue;
                    };
                    if normalize_host(base_host) != host {
                        continue;
                    }
                    if base.port().is_some() && base.port() != url.port() {
                        continue;
                    }
                    if base.path() != "/" && !url.path().starts_with(base.path()) {
                        continue;
                    }
                    return true;
                }
                ScopeEntry::Domain(domain) => {
                    if host_matches_domain(&host, domain) {
                        return true;
                    }
                }
                ScopeEntry::WildcardDomain(domain) => {
                    if host_matches_wildcard(&host, domain) {
                        return true;
                    }
                }
                ScopeEntry::Ip(ip) => {
                    if host.parse::<IpAddr>().ok().as_ref() == Some(ip) {
                        return true;
                    }
                }
                ScopeEntry::Cidr(net) => {
                    if host
                        .parse::<IpAddr>()
                        .ok()
                        .map(|addr| net.contains(&addr))
                        .unwrap_or(false)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub fn allows_host(&self, host: &str) -> bool {
        let host = normalize_host(host);
        for entry in &self.entries {
            let matched = match entry {
                ScopeEntry::Any => true,
                ScopeEntry::Domain(domain) => host_matches_domain(&host, domain),
                ScopeEntry::WildcardDomain(domain) => host_matches_wildcard(&host, domain),
                ScopeEntry::Url(base) => base
                    .host_str()
                    .map(|h| normalize_host(h) == host)
                    .unwrap_or(false),
                ScopeEntry::Ip(ip) => host.parse::<IpAddr>().ok().as_ref() == Some(ip),
                ScopeEntry::Cidr(net) => host
                    .parse::<IpAddr>()
                    .ok()
                    .map(|addr| net.contains(&addr))
                    .unwrap_or(false),
            };
            if matched {
                return true;
            }
        }
        false
    }

    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        self.entries.iter().any(|entry| match entry {
            ScopeEntry::Any => true,
            ScopeEntry::Ip(allowed) => *allowed == ip,
            ScopeEntry::Cidr(net) => net.contains(&ip),
            ScopeEntry::Url(base) => match base.host() {
                Some(Host::Ipv4(v4)) => IpAddr::V4(v4) == ip,
                Some(Host::Ipv6(v6)) => IpAddr::V6(v6) == ip,
                _ => false,
            },
            ScopeEntry::Domain(_) | ScopeEntry::WildcardDomain(_) => false,
        })
    }

    fn explicitly_allows_ip(&self, ip: IpAddr) -> bool {
        self.entries.iter().any(|entry| match entry {
            ScopeEntry::Ip(allowed) => *allowed == ip,
            ScopeEntry::Cidr(net) => net.contains(&ip),
            ScopeEntry::Url(base) => match base.host() {
                Some(Host::Ipv4(v4)) => IpAddr::V4(v4) == ip,
                Some(Host::Ipv6(v6)) => IpAddr::V6(v6) == ip,
                _ => false,
            },
            _ => false,
        })
    }

    /// Full URL check for literal hosts. Domain resolution is checked separately in
    /// `check_resolved` so that DNS rebinding cannot bypass the scope.
    pub fn check_url(&self, url: &Url) -> Result<(), ScopeError> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(ScopeError::InvalidUrl(format!(
                "unsupported scheme: {}",
                url.scheme()
            )));
        }
        let host = url
            .host_str()
            .ok_or_else(|| ScopeError::InvalidUrl("URL has no host".to_string()))?;

        if !self.allows_url(url) {
            return Err(ScopeError::OutsideScope(url.to_string()));
        }

        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            self.check_ip(ip)?;
        }
        Ok(())
    }

    pub fn check_host(&self, host: &str) -> Result<(), ScopeError> {
        if !self.allows_host(host) {
            return Err(ScopeError::OutsideScope(host.to_string()));
        }
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            self.check_ip(ip)?;
        }
        Ok(())
    }

    pub fn check_ip(&self, ip: IpAddr) -> Result<(), ScopeError> {
        let mapped = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            other => other,
        };
        if self.is_metadata(mapped) && !self.allow_metadata {
            return Err(ScopeError::MetadataIp(mapped));
        }
        if self.is_private(mapped) && !self.allow_private && !self.explicitly_allows_ip(mapped) {
            return Err(ScopeError::PrivateIp(mapped));
        }
        if !self.allows_ip(mapped) && !self.allows_ip(ip) {
            return Err(ScopeError::OutsideScope(ip.to_string()));
        }
        Ok(())
    }

    pub fn check_resolved(&self, host: &str, ips: &[IpAddr]) -> Result<(), ScopeError> {
        let host_clean = normalize_host(host);
        let literal = host_clean.parse::<IpAddr>().ok();
        if let Some(ip) = literal {
            self.check_host(&host_clean)?;
            self.check_ip(ip)?;
            return Ok(());
        }
        if !self.allows_host(&host_clean) {
            return Err(ScopeError::OutsideScope(host.to_string()));
        }
        // A domain entry authorizes the hostname, not any particular address.
        // The resolved address still has to clear the metadata/private rules.
        for ip in ips {
            let mapped = match ip {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(*ip),
                other => *other,
            };
            if self.is_metadata(mapped) && !self.allow_metadata {
                return Err(ScopeError::MetadataIp(mapped));
            }
            if self.is_private(mapped) && !self.allow_private && !self.explicitly_allows_ip(mapped)
            {
                return Err(ScopeError::PrivateIp(mapped));
            }
        }
        Ok(())
    }

    /// Best-effort extraction of explicit URLs and IPs from a shell command line.
    pub fn check_command_text(&self, command: &str) -> Result<(), ScopeError> {
        let url_re = Regex::new(r#"(?i)https?://[^\s"'<>|;]+"#).expect("valid url regex");
        for m in url_re.find_iter(command) {
            let url = Url::parse(m.as_str())
                .map_err(|e| ScopeError::InvalidUrl(format!("{}: {e}", m.as_str())))?;
            self.check_url(&url)?;
        }

        let ip_re = Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("valid ip regex");
        for m in ip_re.find_iter(command) {
            if let Ok(ip) = m.as_str().parse::<IpAddr>() {
                if !self.allows_ip(ip) {
                    return Err(ScopeError::OutsideScope(ip.to_string()));
                }
                self.check_ip(ip)?;
            }
        }
        Ok(())
    }

    pub fn is_metadata(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                v4 == Ipv4Addr::new(169, 254, 169, 254)
                    || v4 == Ipv4Addr::new(169, 254, 170, 2)
                    || v4 == Ipv4Addr::new(100, 100, 100, 200)
            }
            IpAddr::V6(v6) => {
                v6 == Ipv6Addr::from_str("fd00:ec2::254").expect("valid ipv6 literal")
            }
        }
    }

    pub fn is_private(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_unspecified()
                    || is_cgnat(v4)
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
                    || v6
                        .to_ipv4_mapped()
                        .map(|v4| v4.is_private() || v4.is_loopback() || v4.is_link_local())
                        .unwrap_or(false)
            }
        }
    }
}

fn is_cgnat(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn host_matches_domain(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

fn host_matches_wildcard(host: &str, domain: &str) -> bool {
    host.ends_with(&format!(".{domain}")) && host != domain
}

#[derive(Debug, Clone)]
pub enum ScopeEntry {
    Any,
    Domain(String),
    WildcardDomain(String),
    Url(Url),
    Ip(IpAddr),
    Cidr(IpNet),
}

impl ScopeEntry {
    pub fn parse(raw: &str) -> Result<Self, ScopeError> {
        let value = raw.trim();
        if value.is_empty() {
            return Err(ScopeError::InvalidEntry("empty scope entry".to_string()));
        }
        if value == "*" {
            return Ok(ScopeEntry::Any);
        }
        if value.contains("://") {
            let url =
                Url::parse(value).map_err(|e| ScopeError::InvalidEntry(format!("{value}: {e}")))?;
            if !matches!(url.scheme(), "http" | "https") {
                return Err(ScopeError::InvalidEntry(format!(
                    "{value}: only http/https URLs are supported"
                )));
            }
            if url.host_str().is_none() {
                return Err(ScopeError::InvalidEntry(format!("{value}: missing host")));
            }
            return Ok(ScopeEntry::Url(url));
        }
        if let Ok(ip) = value.parse::<IpAddr>() {
            return Ok(ScopeEntry::Ip(ip));
        }
        if value.contains('/') {
            if let Ok(net) = value.parse::<IpNet>() {
                return Ok(ScopeEntry::Cidr(net));
            }
        }
        if let Some(domain) = value.strip_prefix("*.") {
            let domain = normalize_host(domain);
            if domain.is_empty() || domain.contains(' ') {
                return Err(ScopeError::InvalidEntry(value.to_string()));
            }
            return Ok(ScopeEntry::WildcardDomain(domain));
        }
        let domain = normalize_host(value);
        if domain.is_empty() || domain.contains(' ') || domain.contains('/') {
            return Err(ScopeError::InvalidEntry(value.to_string()));
        }
        Ok(ScopeEntry::Domain(domain))
    }
}

impl fmt::Display for ScopeEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScopeEntry::Any => f.write_str("*"),
            ScopeEntry::Domain(d) => f.write_str(d),
            ScopeEntry::WildcardDomain(d) => write!(f, "*.{d}"),
            ScopeEntry::Url(u) => write!(f, "{u}"),
            ScopeEntry::Ip(ip) => write!(f, "{ip}"),
            ScopeEntry::Cidr(net) => write!(f, "{net}"),
        }
    }
}

impl Serialize for ScopeEntry {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ScopeEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        ScopeEntry::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl Serialize for Scope {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("Scope", 3)?;
        state.serialize_field("entries", &self.entries)?;
        state.serialize_field("allow_private", &self.allow_private)?;
        state.serialize_field("allow_metadata", &self.allow_metadata)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for Scope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawScope {
            #[serde(default)]
            entries: Vec<ScopeEntry>,
            #[serde(default)]
            allow_private: bool,
            #[serde(default)]
            allow_metadata: bool,
        }
        let raw = RawScope::deserialize(deserializer)?;
        Ok(Scope {
            entries: raw.entries,
            allow_private: raw.allow_private,
            allow_metadata: raw.allow_metadata,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).expect("valid url")
    }

    #[test]
    fn domain_scope_includes_subdomains() {
        let scope = Scope::from_strings(&["example.com"]).unwrap();
        assert!(scope.allows_host("example.com"));
        assert!(scope.allows_host("api.example.com"));
        assert!(!scope.allows_host("evilexample.com"));
        assert!(!scope.allows_host("example.com.evil.tld"));
    }

    #[test]
    fn wildcard_scope_excludes_apex() {
        let scope = Scope::from_strings(&["*.example.com"]).unwrap();
        assert!(scope.allows_host("api.example.com"));
        assert!(!scope.allows_host("example.com"));
    }

    #[test]
    fn url_scope_is_port_and_path_aware() {
        let scope = Scope::from_strings(&["http://127.0.0.1:8088"]).unwrap();
        assert!(scope
            .check_url(&url("http://127.0.0.1:8088/search?q=1"))
            .is_ok());
        assert!(scope
            .check_url(&url("http://127.0.0.1:8089/search"))
            .is_err());
    }

    #[test]
    fn metadata_ip_is_blocked_even_when_allowed_by_any() {
        let scope = Scope::from_strings(&["*"]).unwrap();
        let err = scope
            .check_url(&url("http://169.254.169.254/latest/meta-data"))
            .unwrap_err();
        assert!(matches!(err, ScopeError::MetadataIp(_)));
    }

    #[test]
    fn private_domain_resolution_is_blocked_by_default() {
        let scope = Scope::from_strings(&["internal.example"]).unwrap();
        let err = scope
            .check_resolved("internal.example", &["10.0.0.5".parse().unwrap()])
            .unwrap_err();
        assert!(matches!(err, ScopeError::PrivateIp(_)));
    }

    #[test]
    fn explicit_private_ip_is_allowed() {
        let scope = Scope::from_strings(&["127.0.0.1"]).unwrap();
        assert!(scope
            .check_resolved("127.0.0.1", &["127.0.0.1".parse().unwrap()])
            .is_ok());
    }

    #[test]
    fn public_domain_resolution_is_allowed() {
        let scope = Scope::from_strings(&["example.com"]).unwrap();
        assert!(scope
            .check_resolved("example.com", &["93.184.216.34".parse().unwrap()])
            .is_ok());
    }

    #[test]
    fn command_text_checks_urls_and_ips() {
        let scope = Scope::from_strings(&["https://example.com", "10.0.0.1"]).unwrap();
        assert!(scope
            .check_command_text("curl https://example.com/a -o /tmp/x")
            .is_ok());
        assert!(scope
            .check_command_text("curl http://10.0.0.1:8080/")
            .is_ok());
        assert!(scope
            .check_command_text("curl http://evil.example/")
            .is_err());
    }
}
