//! Target-independent helpers shared by the POSIX-family backends: canonical
//! resolv.conf text, resolved/NM DNS field mappings, and NetworkManager
//! configuration parsing. Pure functions, unit-tested on every platform.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[cfg(all(
    any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"),
    any(
        feature = "resolv-conf",
        feature = "openresolv",
        feature = "debian-resolvconf",
        feature = "test-util"
    )
))]
use crate::error::{Error, Result};
use crate::normalize::{DnsSuffix, NormalizedConfig};

pub(crate) fn build_resolv_conf_content(plan: &NormalizedConfig) -> Vec<u8> {
    let mut text = String::new();
    for ns in &plan.nameservers {
        text.push_str(&format!("nameserver {ns}\n"));
    }
    let search: Vec<&DnsSuffix> = plan
        .search_domains
        .iter()
        .filter(|d| !d.is_root())
        .collect();
    if !search.is_empty() {
        let names: Vec<String> = search.iter().map(|d| d.to_string()).collect();
        text.push_str(&format!("search {}\n", names.join(" ")));
    }
    text.into_bytes()
}

#[cfg(all(
    any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"),
    any(
        feature = "resolv-conf",
        feature = "openresolv",
        feature = "debian-resolvconf",
        feature = "test-util"
    )
))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ResolverFile {
    pub(crate) nameservers: Vec<IpAddr>,
    pub(crate) search: Vec<DnsSuffix>,
    pub(crate) rotate: bool,
}

#[cfg(all(
    any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"),
    any(
        feature = "resolv-conf",
        feature = "openresolv",
        feature = "debian-resolvconf",
        feature = "test-util"
    )
))]
pub(crate) fn parse_resolv_conf_content(bytes: &[u8]) -> Result<ResolverFile> {
    let config = resolv_conf::Config::parse(bytes)
        .map_err(|e| Error::invalid_config(format_args!("unparseable resolv.conf content: {e}")))?;
    let nameservers = config.nameservers.iter().map(IpAddr::from).collect();
    let mut search = Vec::new();
    for domain in config.get_last_search_or_domain() {
        let suffix = DnsSuffix::parse(domain)?;
        if !search.contains(&suffix) {
            search.push(suffix);
        }
    }
    Ok(ResolverFile {
        nameservers,
        search,
        rotate: config.rotate,
    })
}

pub(crate) fn resolved_dns_from_plan(plan: &NormalizedConfig) -> Vec<(i32, Vec<u8>)> {
    plan.nameservers
        .iter()
        .map(|ip| match ip {
            // Linux AF_INET/AF_INET6 are the tuple's first field, not a
            // byte prepended to the address. These are wire constants,
            // independent of the host compiling this shared module.
            IpAddr::V4(v4) => (2, v4.octets().to_vec()),
            IpAddr::V6(v6) => (10, v6.octets().to_vec()),
        })
        .collect()
}

pub(crate) fn resolved_dns_to_nameservers(dns: &[(i32, Vec<u8>)]) -> Vec<IpAddr> {
    dns.iter()
        .filter_map(|(family, bytes)| match (*family, bytes.as_slice()) {
            (2, [a, b, c, d]) => Some(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d))),
            (10, bytes) => {
                let octets: [u8; 16] = bytes.try_into().ok()?;
                Some(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            _ => None,
        })
        .collect()
}

pub(crate) fn resolved_domains_from_plan(plan: &NormalizedConfig) -> Vec<(String, bool)> {
    let mut domains: Vec<(String, bool)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for domain in &plan.search_domains {
        let name = domain.to_string();
        if !seen.contains(&name) {
            seen.push(name.clone());
            domains.push((name, false));
        }
    }
    for domain in &plan.routing_domains {
        let name = domain.to_string();
        if !seen.contains(&name) {
            seen.push(name.clone());
            domains.push((name, true));
        }
    }
    domains
}

pub(crate) fn resolved_domains_to_public(
    domains: &[(String, bool)],
) -> (Vec<DnsSuffix>, Vec<DnsSuffix>) {
    let mut search = Vec::new();
    let mut routing = Vec::new();
    for (name, route_only) in domains {
        let Ok(suffix) = DnsSuffix::parse(name) else {
            continue;
        };
        if !route_only {
            if !search.contains(&suffix) {
                search.push(suffix);
            }
        } else if !routing.contains(&suffix) {
            routing.push(suffix);
        }
    }
    (search, routing)
}

/// Splits NetworkManager `dns-search` entries into `(search, routing)`.
///
/// Entries starting with `~` are routing domains; the wildcard default route
/// is the canonical `~.` (a bare legacy `~` is also accepted as the root).
/// Anything else is a plain search domain.
pub(crate) fn parse_nm_search_entries(entries: &[String]) -> (Vec<DnsSuffix>, Vec<DnsSuffix>) {
    let mut search = Vec::new();
    let mut routing = Vec::new();
    for entry in entries {
        if let Some(rest) = entry.strip_prefix('~') {
            // `~.` is the canonical wildcard; accept a bare `~` as the same
            // root for backward compatibility with older state.
            let name = if rest.is_empty() { "." } else { rest };
            let Ok(suffix) = DnsSuffix::parse(name) else {
                continue;
            };
            if !routing.contains(&suffix) {
                routing.push(suffix);
            }
        } else {
            let Ok(suffix) = DnsSuffix::parse(entry) else {
                continue;
            };
            if !search.contains(&suffix) {
                search.push(suffix);
            }
        }
    }
    (search, routing)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(
        ns: &[&str],
        search: &[&str],
        routing: &[&str],
        default_route: Option<bool>,
    ) -> NormalizedConfig {
        NormalizedConfig {
            nameservers: ns.iter().map(|s| s.parse().unwrap()).collect(),
            search_domains: search
                .iter()
                .map(|s| DnsSuffix::parse(s).unwrap())
                .collect(),
            routing_domains: routing
                .iter()
                .map(|s| DnsSuffix::parse(s).unwrap())
                .collect(),
            default_route,
            ..Default::default()
        }
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"))]
    fn resolv_conf_content_roundtrip() {
        let p = plan(
            &["1.1.1.1", "2606:4700:4700::1111"],
            &["Example.COM", "corp.example"],
            &[],
            None,
        );
        let content = build_resolv_conf_content(&p);
        let text = String::from_utf8(content.clone()).unwrap();
        assert_eq!(
            text,
            "nameserver 1.1.1.1\nnameserver 2606:4700:4700::1111\nsearch example.com corp.example\n"
        );
        let parsed = parse_resolv_conf_content(&content).unwrap();
        assert_eq!(parsed.nameservers, p.nameservers);
        assert_eq!(parsed.search, p.search_domains);
        assert!(!parsed.rotate);
        assert!(
            parse_resolv_conf_content(b"options rotate\n")
                .unwrap()
                .rotate
        );
    }

    #[test]
    fn resolv_conf_content_is_deterministic() {
        let p = plan(&["8.8.8.8"], &["a.example"], &[], None);
        assert_eq!(build_resolv_conf_content(&p), build_resolv_conf_content(&p));
    }

    #[test]
    fn resolved_dns_mapping() {
        let p = plan(&["1.1.1.1", "2606:4700:4700::1111"], &[], &[], None);
        let dns = resolved_dns_from_plan(&p);
        assert_eq!(dns[0], (2, vec![1, 1, 1, 1]));
        assert_eq!(
            dns[1],
            (
                10,
                vec![38, 6, 71, 0, 71, 0, 0, 0, 0, 0, 0, 0, 0, 0, 17, 17]
            )
        );
        let back = resolved_dns_to_nameservers(&dns);
        assert_eq!(back, p.nameservers);
    }

    #[test]
    fn resolved_domains_search_implies_routing() {
        let p = plan(
            &[],
            &["corp.example"],
            &["corp.example", "internal.example"],
            None,
        );
        let domains = resolved_domains_from_plan(&p);
        assert_eq!(
            domains,
            vec![
                ("corp.example".to_string(), false),
                ("internal.example".to_string(), true),
            ]
        );
        let (search, routing) = resolved_domains_to_public(&domains);
        assert_eq!(search, p.search_domains);
        assert_eq!(routing, vec![DnsSuffix::parse("internal.example").unwrap()]);
    }

    #[test]
    fn resolved_root_routing_domain_uses_dot_and_route_only() {
        let p = plan(&[], &[], &["."], None);
        let domains = resolved_domains_from_plan(&p);
        assert_eq!(domains, vec![(".".to_string(), true)]);
        let (search, routing) = resolved_domains_to_public(&domains);
        assert!(search.is_empty());
        assert_eq!(routing, vec![DnsSuffix::root()]);
    }

    #[test]
    fn nm_root_routing_domain_parsing_roundtrip() {
        // Canonical form.
        let (search, routing) =
            parse_nm_search_entries(&["~.".to_string(), "corp.example".to_string()]);
        assert!(search == vec![DnsSuffix::parse("corp.example").unwrap()]);
        assert_eq!(routing, vec![DnsSuffix::root()]);
        // Legacy bare `~` is accepted as the same root.
        let (_, routing) = parse_nm_search_entries(&["~".to_string()]);
        assert_eq!(routing, vec![DnsSuffix::root()]);
    }

    #[test]
    fn nm_routing_matching_semantics_split_search_and_routing() {
        let (search, routing) = parse_nm_search_entries(&[
            "corp.example".to_string(),
            "~internal.example".to_string(),
            "~.".to_string(),
        ]);
        assert_eq!(search, vec![DnsSuffix::parse("corp.example").unwrap()]);
        assert!(routing.contains(&DnsSuffix::root()));
        assert!(routing.contains(&DnsSuffix::parse("internal.example").unwrap()));
        assert!(!routing.contains(&DnsSuffix::parse("corp.example").unwrap()));
    }
}
