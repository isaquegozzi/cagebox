use crate::error::PolicyError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Known multi-label public suffixes that must never be wildcard-allowed (e.g. `*.co.uk`).
const BLOCKED_WILDCARD_SUFFIXES: &[&str] = &[
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.br",
    "org.br",
    "net.br",
    "gov.br",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "co.nz",
    "com.cn",
    "com.mx",
    "com.sg",
    "com.tr",
    "github.io",
    "gitlab.io",
    "pages.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "appspot.com",
    "cloudfront.net",
    "amazonaws.com",
    "azurewebsites.net",
    "storage.googleapis.com",
    "workers.dev",
    "r2.dev",
    "fly.dev",
    "onrender.com",
    "s3.amazonaws.com",
    "googleapis.com",
    "azure.com",
    "blob.core.windows.net",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "localtest.me",
    "nip.io",
    "sslip.io",
    "xip.io",
    "tailscale.net",
];

/// Validated domain allowlist rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainRule {
    /// Exact ASCII lowercase hostname match (e.g. `api.anthropic.com`).
    Exact(String),
    /// Strict subdomain wildcard (e.g. `*.anthropic.com` matches `api.anthropic.com`,
    /// NOT `anthropic.com` and NOT `evil-anthropic.com`).
    WildcardSuffix(String),
}

impl DomainRule {
    /// Parses and strictly validates a domain allowlist entry (fail-closed, rejecting IP literals).
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        Self::parse_with_options(raw, false)
    }

    /// Parses and strictly validates a domain allowlist entry with optional IP-literal support.
    pub fn parse_with_options(raw: &str, allow_ip_literals: bool) -> Result<Self, PolicyError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(PolicyError::InvalidDomain {
                rule: raw.to_string(),
                reason: "empty domain rule".into(),
            });
        }

        if trimmed == "*" || trimmed == "*.*" {
            return Err(PolicyError::InvalidDomain {
                rule: raw.to_string(),
                reason: "bare wildcard '*' is forbidden (fail-closed)".into(),
            });
        }

        if let Some(rest) = trimmed.strip_prefix("*.") {
            let normalized =
                validate_hostname(rest, false).map_err(|reason| PolicyError::InvalidDomain {
                    rule: raw.to_string(),
                    reason,
                })?;
            let labels: Vec<&str> = normalized.split('.').collect();
            if labels.len() < 2 {
                return Err(PolicyError::InvalidDomain {
                    rule: raw.to_string(),
                    reason:
                        "wildcard must cover at least a registrable domain (e.g. *.example.com)"
                            .into(),
                });
            }
            if BLOCKED_WILDCARD_SUFFIXES.contains(&normalized.as_str()) {
                return Err(PolicyError::InvalidDomain {
                    rule: raw.to_string(),
                    reason: format!(
                        "wildcard on public/shared suffix '*.{normalized}' is forbidden"
                    ),
                });
            }
            return Ok(Self::WildcardSuffix(normalized));
        }

        if trimmed.contains('*') {
            return Err(PolicyError::InvalidDomain {
                rule: raw.to_string(),
                reason: "wildcards are only allowed as leading '*.' prefix".into(),
            });
        }

        let normalized = validate_hostname(trimmed, allow_ip_literals).map_err(|reason| {
            PolicyError::InvalidDomain {
                rule: raw.to_string(),
                reason,
            }
        })?;
        Ok(Self::Exact(normalized))
    }

    /// Returns true if the already-normalized lowercase hostname matches this rule.
    pub fn matches(&self, normalized_host: &str) -> bool {
        match self {
            Self::Exact(exact) => normalized_host == exact,
            Self::WildcardSuffix(suffix) => {
                if normalized_host.len() <= suffix.len() + 1 {
                    return false;
                }
                normalized_host.ends_with(suffix)
                    && normalized_host.as_bytes()[normalized_host.len() - suffix.len() - 1] == b'.'
            }
        }
    }
}

/// Parses a full allowlist of domain rules, rejecting any invalid rule fail-closed.
pub fn parse_domain_allowlist(raw_rules: &[String]) -> Result<Vec<DomainRule>, PolicyError> {
    parse_domain_allowlist_with_options(raw_rules, false)
}

/// Parses a full allowlist of domain rules with optional IP-literal support.
pub fn parse_domain_allowlist_with_options(
    raw_rules: &[String],
    allow_ip_literals: bool,
) -> Result<Vec<DomainRule>, PolicyError> {
    raw_rules
        .iter()
        .map(|r| DomainRule::parse_with_options(r, allow_ip_literals))
        .collect()
}

/// Strictly validates an ASCII RFC 1123 hostname (or IP literal if `allow_ip_literals` is true).
///
/// Rejects:
/// - non-ASCII / UTF-8 / control characters / whitespace
/// - `@` (userinfo), `%` (IPv6 zone ID or percent-encoding), `/`, `\`, `:` (unless bracketed IPv6 when allowed)
/// - consecutive dots (`..`), leading dot, trailing dot
/// - IPv4 octal / hex / decimal-integer obfuscations (`0177.0.0.1`, `127.1`, `2130706433`, `0x7f000001`)
///   because RFC 1123 top-level labels cannot be purely numeric or hex-prefixed numeric literals.
pub fn validate_hostname(raw: &str, allow_ip_literals: bool) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 253 {
        return Err("hostname length must be 1..=253 bytes".into());
    }
    if !raw.is_ascii() {
        return Err("non-ASCII characters are forbidden in hostnames".into());
    }
    if raw
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("control or whitespace characters are forbidden".into());
    }
    if raw.contains('@') || raw.contains('%') || raw.contains('/') || raw.contains('\\') {
        return Err("illegal authority character ('@', '%', '/', or '\\') in hostname".into());
    }

    // Check IPv6 bracketed or bare IP literal
    let stripped_brackets = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    if stripped_brackets.parse::<IpAddr>().is_ok() {
        if allow_ip_literals {
            return Ok(stripped_brackets.to_ascii_lowercase());
        }
        return Err("raw IP address literals are forbidden by policy".into());
    }
    if raw.contains(':') || raw.contains('[') || raw.contains(']') {
        return Err("unexpected ':' or bracket in hostname".into());
    }

    if raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
        return Err("leading, trailing, or consecutive dots are forbidden".into());
    }

    let lower = raw.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.is_empty() {
        return Err("empty hostname".into());
    }

    // Reject obfuscated IPv4 literals (decimal integer `2130706433`, hex `0x7f000001`,
    // octal `0177.0.0.1`, short IPv4 `127.1`).
    if labels.iter().all(|l| is_numeric_ipv4_component(l)) {
        return Err("obfuscated numeric/octal/hex IPv4 address is forbidden".into());
    }

    // RFC 1123: TLD (last label) must not be all-digits.
    if let Some(tld) = labels.last()
        && tld.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("all-numeric TLD is forbidden".into());
    }

    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err("hostname label length must be 1..=63".into());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("hostname label must not start or end with '-'".into());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!("invalid character in hostname label '{label}'"));
        }
    }

    Ok(lower)
}

fn is_numeric_ipv4_component(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label.strip_prefix("0x") {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    label.bytes().all(|b| b.is_ascii_digit())
}

/// Comprehensive SSRF / private-network IP blocklist (IPv4 + IPv6 + transition/mapped addresses).
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // 0.0.0.0/8 (this network / unspecified)
    if o[0] == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC 1918)
    if o[0] == 10 {
        return true;
    }
    // 100.64.0.0/10 (CGNAT / RFC 6598)
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if o[0] == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local & cloud IMDS 169.254.169.254)
    if o[0] == 169 && o[1] == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC 1918)
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return true;
    }
    // 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
    if o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2) {
        return true;
    }
    // 192.88.99.0/24 (6to4 relay anycast, RFC 3068)
    if o[0] == 192 && o[1] == 88 && o[2] == 99 {
        return true;
    }
    // 192.168.0.0/16 (RFC 1918)
    if o[0] == 192 && o[1] == 168 {
        return true;
    }
    // 198.18.0.0/15 (benchmarking, RFC 2544)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return true;
    }
    // 198.51.100.0/24 (TEST-NET-2)
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return true;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return true;
    }
    // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved / broadcast 255.255.255.255)
    if o[0] >= 224 {
        return true;
    }
    false
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    let s = v6.segments();

    // :: (unspecified) and ::1 (loopback)
    if v6.is_unspecified() || v6.is_loopback() {
        return true;
    }

    // ::ffff:0:0/96 (IPv4-mapped IPv6) — always inspect embedded IPv4 AND block private/loopback
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }

    // ::ffff:0:0:0/96 (RFC 2765 IPv4-translated, e.g. ::ffff:0:127.0.0.1)
    if s[0..4] == [0, 0, 0, 0] && s[4] == 0xffff && s[5] == 0 {
        return true;
    }

    // ::/96 (deprecated IPv4-compatible IPv6, e.g. ::127.0.0.1)
    if s[0..6] == [0, 0, 0, 0, 0, 0] {
        return true;
    }

    // 64:ff9b::/96 (NAT64 well-known prefix) — check embedded IPv4 (and block if private)
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        let embedded = Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(embedded);
    }

    // 64:ff9b:1::/48 (NAT64 local-use prefix — RFC 8215)
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001 {
        return true;
    }

    // 100::/64 (discard-only, RFC 6666)
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return true;
    }

    // 2001::/23 (IETF protocol assignments: Teredo 2001::/32, benchmarking 2001:2::/48, ORCHID)
    if s[0] == 0x2001 && (s[1] & 0xfe00) == 0 {
        return true;
    }

    // 2001:db8::/32 (documentation)
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return true;
    }

    // 2002::/16 (6to4 tunneling — embeds IPv4 in segments 1..=2, e.g. 2002:7f00:0001::)
    if s[0] == 0x2002 {
        return true;
    }

    // 3fff::/20 (documentation, RFC 9637)
    if s[0] == 0x3fff && (s[1] & 0xf000) == 0 {
        return true;
    }

    // 5f00::/16 (SRv6 SIDs, RFC 9602)
    if s[0] == 0x5f00 {
        return true;
    }

    // fc00::/7 (Unique Local Address)
    if (s[0] & 0xfe00) == 0xfc00 {
        return true;
    }

    // fe80::/10 (Link-local)
    if (s[0] & 0xffc0) == 0xfe80 {
        return true;
    }

    // fec0::/10 (deprecated site-local)
    if (s[0] & 0xffc0) == 0xfec0 {
        return true;
    }

    // ff00::/8 (Multicast)
    if (s[0] & 0xff00) == 0xff00 {
        return true;
    }

    false
}
