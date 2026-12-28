//! Pure translation and resolver-table verification, also tested off macOS.
use crate::normalize::NormalizedConfig;
use crate::{BackendKind, DnsConfig, DnsScope, DnsSuffix, Error, Result};
use std::net::IpAddr;

const KIND: BackendKind = BackendKind::MacosSystemConfiguration;
const DEFAULT_ORDER: u32 = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Supplemental {
    pub servers: Vec<IpAddr>,
    pub domains: Vec<DnsSuffix>,
    pub order: u32,
    pub no_search: bool,
}

/// NoSearch applies to a whole dictionary. A mixed intent therefore needs
/// at most two independently session-owned keys, regardless of suffix count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Policy(pub [Option<Supplemental>; 2]);

impl Policy {
    pub(super) fn new(plan: &NormalizedConfig) -> Result<Self> {
        let order = plan.priority.unwrap_or(DEFAULT_ORDER);
        if plan.nameservers.is_empty() || order == 0 || order > i32::MAX as u32 {
            return Err(Error::invalid_config(
                "synthetic DNS requires servers and a positive signed 32-bit resolver order",
            ));
        }
        if plan.routing_domains.is_empty() && plan.default_route == Some(false) {
            return Err(Error::unsupported(
                KIND,
                "a non-default policy needs at least one routing domain",
            ));
        }
        if plan.is_split_only()
            && plan
                .search_domains
                .iter()
                .any(|s| !plan.routing_domains.contains(s))
        {
            return Err(Error::unsupported(
                KIND,
                "search domains on a split resolver must also be routed to it",
            ));
        }
        if plan
            .search_domains
            .iter()
            .any(|s| s.as_str().ends_with(".in-addr.arpa") || s.as_str().ends_with(".ip6.arpa"))
        {
            return Err(Error::unsupported(
                KIND,
                "configd excludes reverse zones from the supplemental search list",
            ));
        }
        let mut routes = Vec::new();
        if !plan.is_split_only() {
            routes.push(DnsSuffix::root());
        }
        routes.extend(
            plan.routing_domains
                .iter()
                .filter(|d| !d.is_root() && !plan.search_domains.contains(d))
                .cloned(),
        );
        let group = |domains: Vec<DnsSuffix>, no_search| {
            (!domains.is_empty()).then(|| Supplemental {
                servers: plan.nameservers.clone(),
                domains,
                order,
                no_search,
            })
        };
        Ok(Self([
            group(routes, true),
            group(plan.search_domains.clone(), false),
        ]))
    }

    pub(super) fn active(&self, table: &Table) -> bool {
        self.0.iter().flatten().all(|record| {
            record.domains.iter().all(|domain| {
                let Some(selected) = table.selected(domain) else {
                    return false;
                };
                if selected.servers != record.servers
                    || selected.order != Some(record.order)
                    || selected.port != 53
                    || table.entries.iter().any(|r| {
                        r.domain == *domain
                            && r.order.unwrap_or(200_000) == record.order
                            && (r.servers != record.servers || r.port != 53)
                            && !r.servers.is_empty()
                    })
                {
                    return false;
                }
                domain.is_root() || record.no_search != table.search.contains(domain)
            })
        }) && self.0[1].as_ref().is_none_or(|record| {
            table
                .search
                .iter()
                .filter(|d| record.domains.contains(d))
                .eq(record.domains.iter())
        })
    }
}

#[derive(Debug)]
struct Resolver {
    domain: DnsSuffix,
    servers: Vec<IpAddr>,
    order: Option<u32>,
    port: u16,
    search: Vec<DnsSuffix>,
    scoped: bool,
}

#[derive(Debug, Default)]
pub(super) struct Table {
    entries: Vec<Resolver>,
    search: Vec<DnsSuffix>,
}

impl Table {
    /// Parse only the unscoped section of scutil --dns. A link-scoped
    /// resolver with identical servers does not prove global activation.
    pub(super) fn parse(text: &str) -> Result<Self> {
        let mut table = Self::default();
        let invalid = || Error::BackendUnavailable("unrecognized macOS resolver table".into());
        if !text.trim_start().starts_with("DNS configuration") {
            return Err(invalid());
        }
        for line in text.lines().map(str::trim) {
            if line.starts_with("DNS configuration (") {
                break;
            }
            if line.starts_with("resolver #") {
                table.entries.push(Resolver {
                    domain: DnsSuffix::root(),
                    servers: Vec::new(),
                    order: None,
                    port: 53,
                    search: Vec::new(),
                    scoped: false,
                });
                continue;
            }
            let Some(entry) = table.entries.last_mut() else {
                continue;
            };
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "domain" => entry.domain = DnsSuffix::parse(value)?,
                "order" => entry.order = Some(value.parse().map_err(|_| invalid())?),
                "port" => entry.port = value.parse().map_err(|_| invalid())?,
                "flags" if value.contains("Scoped") || value.contains("Service-specific") => {
                    entry.scoped = true
                }
                name if name.starts_with("nameserver[") => {
                    let ip = value
                        .split('%')
                        .next()
                        .ok_or_else(invalid)?
                        .parse()
                        .map_err(|_| invalid())?;
                    entry.servers.push(ip);
                }
                name if name.starts_with("search domain[") => {
                    entry.search.push(DnsSuffix::parse(value)?);
                }
                _ => {}
            }
        }
        table.entries.retain(|r| !r.scoped);
        for entry in &mut table.entries {
            for domain in std::mem::take(&mut entry.search) {
                if !table.search.contains(&domain) {
                    table.search.push(domain);
                }
            }
        }
        if table.entries.is_empty() {
            return Err(invalid());
        }
        Ok(table)
    }

    fn selected(&self, domain: &DnsSuffix) -> Option<&Resolver> {
        self.entries
            .iter()
            .filter(|entry| entry.domain == *domain && !entry.servers.is_empty())
            .min_by_key(|r| r.order.unwrap_or(200_000))
    }

    pub(super) fn global(&self, scope: &DnsScope) -> Result<DnsConfig> {
        let resolver = self.selected(&DnsSuffix::root()).ok_or_else(|| {
            Error::BackendUnavailable("no unscoped default resolver is active".into())
        })?;
        if resolver.port != 53 {
            return Err(Error::unsupported(
                KIND,
                "the selected resolver has a nonstandard port",
            ));
        }
        Ok(DnsConfig::from_parts(
            scope.clone(),
            resolver.servers.clone(),
            self.search.clone(),
            Vec::new(),
            None,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> NormalizedConfig {
        DnsConfig::builder(DnsScope::Global)
            .nameserver("2001:db8::1".parse().unwrap())
            .default_route(true)
            .routing_domain("route.example")
            .search_domain("search.example")
            .build()
            .unwrap()
            .policy
    }

    const DNS: &str = "DNS configuration
resolver #1
  search domain[0] : search.example
  nameserver[0] : 2001:db8::1
  order : 100000
resolver #2
  domain : route.example
  nameserver[0] : 2001:db8::1
  order : 100000
resolver #3
  domain : search.example
  nameserver[0] : 2001:db8::1
  order : 100000
DNS configuration (for scoped queries)
resolver #1
  nameserver[0] : 192.0.2.20
  order : 1";

    #[test]
    fn combines_default_split_and_explicit_search_without_implied_suffixes() {
        let policy = Policy::new(&sample()).unwrap();
        assert_eq!(policy.0[0].as_ref().unwrap().domains[0].as_str(), "");
        let table = Table::parse(DNS).unwrap();
        assert!(policy.active(&table));
        assert_eq!(
            table.global(&DnsScope::Global).unwrap().nameservers(),
            sample().nameservers
        );
        assert!(
            !policy.active(
                &Table::parse(&DNS.replace(
                    "search domain[0] : search.example",
                    "search domain[0] : route.example"
                ))
                .unwrap()
            )
        );
        assert!(!policy.active(&Table::parse(&DNS.replacen("100000", "250000", 1)).unwrap()));
        assert!(
            !policy.active(
                &Table::parse(&DNS.replacen(
                    "domain : route.example",
                    "domain : route.example\n flags : Scoped",
                    1
                ))
                .unwrap()
            )
        );
    }

    #[test]
    fn scoped_and_equal_order_competitors_do_not_prove_activation() {
        let p = Policy::new(&sample()).unwrap();
        let claimed = DNS.replace("DNS configuration (for scoped queries)", "resolver #4\nnameserver[0] : 192.0.2.1\norder : 100000\nDNS configuration (for scoped queries)");
        assert!(!p.active(&Table::parse(&claimed).unwrap()));
        assert!(Table::parse("DNS configuration (for scoped queries)\nresolver #1").is_err());
    }
    #[test]
    fn search_evidence_must_be_unscoped_and_the_port_must_match() {
        let p = Policy::new(&sample()).unwrap();
        let scoped = DNS
            .replace("  search domain[0] : search.example", "")
            .replace(
                "resolver #3",
                "resolver #9\nsearch domain[0] : search.example\nflags : Scoped\nresolver #3",
            );
        assert!(!p.active(&Table::parse(&scoped).unwrap()));
        let nonstandard =
            Table::parse(&DNS.replacen("order : 100000", "order : 100000\n port : 5353", 1))
                .unwrap();
        assert!(!p.active(&nonstandard));
        assert!(nonstandard.global(&DnsScope::Global).is_err());
    }

    #[test]
    fn a_single_searchable_split_domain_needs_only_the_search_key() {
        let input = DnsConfig::builder(DnsScope::Global)
            .nameserver("192.0.2.1".parse().unwrap())
            .routing_domain("corp.test")
            .search_domain("corp.test")
            .build()
            .unwrap();
        let p = Policy::new(&input.policy).unwrap();
        assert!(p.0[0].is_none());
        let searchable = p.0[1].as_ref().unwrap();
        assert!(!searchable.no_search);
        assert_eq!(searchable.domains, input.search_domains());
    }
}
