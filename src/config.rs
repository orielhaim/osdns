use std::ffi::OsString;
use std::net::IpAddr;

use crate::capability::Capabilities;
use crate::error::{Error, Result};
use crate::normalize::{DnsSuffix, NormalizedConfig};

/// The caller's target, resolved afresh when the topology changes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DnsScope {
    /// System-wide DNS configuration.
    Global,
    /// DNS configuration of a specific interface.
    Interface(InterfaceSelector),
}

/// Selects an interface within [`DnsScope::Interface`].
///
/// Use [`InterfaceSelector::Default`] or a name to follow changes via
/// [`crate::Lease::refresh`] or [`crate::ConflictPolicy::Enforce`]. An index
/// pins the original incarnation. Linux resolves lowest-metric unicast
/// defaults in the main table. Windows includes interface metrics. Conflicting
/// routes across address families or equal-cost choices require an explicit
/// interface. On macOS, `Default` uses the same synthetic policy as
/// [`DnsScope::Global`]. Use `Name` for a shared physical service. macOS
/// rejects numeric selectors. Source-record and direct file backends accept
/// only [`DnsScope::Global`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InterfaceSelector {
    /// The backend's notion of the primary/default interface.
    Default,
    /// By OS interface index.
    Index(u32),
    /// By OS interface name.
    Name(OsString),
}

/// Selection policy within the native resolver. Neither option controls network traffic.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Preference {
    /// Prefer the requested upstreams. Other resolvers may still participate.
    #[default]
    Preferred,
    /// Exclude competing inputs from the managed resolver's output.
    /// Unsupported backends must reject this request before writing.
    Exclusive,
}

/// A DNS intent. Routing suffixes do not imply search suffixes.
/// A nonempty routing list selects split DNS unless it includes the root
/// or the caller also requests the default route. Apply independent intents
/// for policies that use different sets of servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsConfig {
    scope: DnsScope,
    pub(crate) policy: NormalizedConfig,
}

impl DnsConfig {
    /// Builds an intent for this system or an interface.
    pub fn builder(scope: DnsScope) -> DnsConfigBuilder {
        DnsConfigBuilder::new(scope)
    }

    #[allow(dead_code)]
    pub(crate) fn from_parts(
        scope: DnsScope,
        nameservers: Vec<IpAddr>,
        search_domains: Vec<DnsSuffix>,
        routing_domains: Vec<DnsSuffix>,
        default_route: Option<bool>,
    ) -> Self {
        Self {
            scope,
            policy: NormalizedConfig {
                nameservers,
                search_domains,
                routing_domains,
                default_route,
                ..Default::default()
            },
        }
    }

    /// The original logical target.
    pub fn scope(&self) -> &DnsScope {
        &self.scope
    }

    /// Upstreams in caller-specified order.
    pub fn nameservers(&self) -> &[IpAddr] {
        &self.policy.nameservers
    }

    /// Suffixes to append during unqualified lookups.
    pub fn search_domains(&self) -> &[DnsSuffix] {
        &self.policy.search_domains
    }

    /// Domains to forward to the upstreams, independently of the search list.
    pub fn routing_domains(&self) -> &[DnsSuffix] {
        &self.policy.routing_domains
    }

    /// Whether unrelated names should stay outside the routing overlay.
    pub fn is_split_only(&self) -> bool {
        self.policy.is_split_only()
    }

    /// Explicit default participation. A split-only policy excludes unrelated
    /// queries on links with a native default-route switch.
    pub fn default_route(&self) -> Option<bool> {
        self.policy.default_route
    }

    /// How the policy competes with other resolver inputs.
    pub fn preference(&self) -> Preference {
        self.policy.preference
    }

    /// Explicit resolver order, lower numbers first.
    pub fn priority(&self) -> Option<u32> {
        self.policy.priority
    }
}

/// Builder for [`DnsConfig`].
///
/// Domains are parsed as [`DnsSuffix`] (IDNA, lowercase,
/// length-checked) when [`DnsConfigBuilder::build`] is called. Nameserver
/// order is preserved with duplicates removed. The builder itself performs no
/// I/O and needs no privileges.
///
/// # Example
///
/// ```
/// # use osdns::{DnsConfig, DnsScope, InterfaceSelector};
/// let config = DnsConfig::builder(DnsScope::Global)
///     .nameserver("1.1.1.1".parse().unwrap())
///     .search_domain("example.com")
///     .build()?;
/// # Ok::<(), osdns::Error>(())
/// ```
#[derive(Debug, Clone)]
pub struct DnsConfigBuilder {
    scope: DnsScope,
    nameservers: Vec<IpAddr>,
    search_domains: Vec<String>,
    routing_domains: Vec<String>,
    default_route: Option<bool>,
    preference: Preference,
    priority: Option<u32>,
}

impl DnsConfigBuilder {
    pub(crate) fn new(scope: DnsScope) -> Self {
        Self {
            scope,
            nameservers: Vec::new(),
            search_domains: Vec::new(),
            routing_domains: Vec::new(),
            default_route: None,
            preference: Preference::Preferred,
            priority: None,
        }
    }

    /// Adds a nameserver. Duplicates are removed at build time, order is preserved.
    /// Unspecified addresses (`0.0.0.0`, `::`) are rejected at build time.
    pub fn nameserver(mut self, ip: IpAddr) -> Self {
        self.nameservers.push(ip);
        self
    }

    /// Adds nameservers. Duplicates are removed, order is preserved.
    pub fn nameservers<I: IntoIterator<Item = IpAddr>>(mut self, ips: I) -> Self {
        self.nameservers.extend(ips);
        self
    }

    /// Adds a search domain (validated on build).
    pub fn search_domain(mut self, domain: impl Into<String>) -> Self {
        self.search_domains.push(domain.into());
        self
    }

    /// Adds search domains (validated on build).
    pub fn search_domains<I, S>(mut self, domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.search_domains
            .extend(domains.into_iter().map(Into::into));
        self
    }

    /// Adds a routing domain (split DNS; validated on build).
    ///
    /// Each entry is parsed as [`DnsSuffix`]; `"."` selects
    /// the root (default-route) domain where the backend supports it.
    pub fn routing_domain(mut self, domain: impl Into<String>) -> Self {
        self.routing_domains.push(domain.into());
        self
    }

    /// Adds routing domains (split DNS; validated on build).
    pub fn routing_domains<I, S>(mut self, domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.routing_domains
            .extend(domains.into_iter().map(Into::into));
        self
    }

    /// Requests participation in default resolution in addition to any routing domains.
    pub fn default_route(mut self, enabled: bool) -> Self {
        self.default_route = Some(enabled);
        self
    }

    /// Requests preferred or exclusive participation in the native resolver.
    pub fn preference(mut self, preference: Preference) -> Self {
        self.preference = preference;
        self
    }

    /// Requests a native resolver order. Lower values have higher priority.
    pub fn priority(mut self, priority: u32) -> Self {
        self.priority = Some(priority);
        self
    }

    /// Canonicalizes and deduplicates addresses and suffixes, preserving order.
    pub fn build(self) -> Result<DnsConfig> {
        fn suffixes(input: Vec<String>) -> Result<Vec<DnsSuffix>> {
            let mut output = Vec::with_capacity(input.len());
            for raw in input {
                let suffix = DnsSuffix::parse(&raw)?;
                if !output.contains(&suffix) {
                    output.push(suffix);
                }
            }
            Ok(output)
        }
        let mut nameservers = Vec::with_capacity(self.nameservers.len());
        for ip in self.nameservers {
            if ip.is_unspecified() {
                return Err(Error::invalid_config(format_args!(
                    "nameserver address {ip} is unspecified"
                )));
            }
            if !nameservers.contains(&ip) {
                nameservers.push(ip);
            }
        }
        let search_domains = suffixes(self.search_domains)?;
        let routing_domains = suffixes(self.routing_domains)?;
        if search_domains.iter().any(DnsSuffix::is_root) {
            return Err(Error::invalid_config("the root is not a search suffix"));
        }
        if self.default_route == Some(false) && routing_domains.iter().any(DnsSuffix::is_root) {
            return Err(Error::invalid_config(
                "the root route conflicts with default_route(false)",
            ));
        }
        if !routing_domains.is_empty() && nameservers.is_empty() {
            return Err(Error::invalid_config(
                "routing domains require at least one nameserver",
            ));
        }
        Ok(DnsConfig {
            scope: self.scope,
            policy: NormalizedConfig {
                nameservers,
                search_domains,
                routing_domains,
                default_route: self.default_route,
                preference: self.preference,
                priority: self.priority,
            },
        })
    }
}

/// Checks host-specific support without allocating a second copy of the intent.
pub(crate) fn validate_against(config: &DnsConfig, caps: &Capabilities) -> Result<()> {
    let unsupported = |reason| Err(Error::unsupported(caps.backend, reason));
    match config.scope() {
        DnsScope::Global if !caps.global_dns => return unsupported("global DNS"),
        DnsScope::Interface(_) if !caps.per_interface_dns => {
            return unsupported("per-interface DNS");
        }
        _ => {}
    }
    if !config.routing_domains().is_empty() && !caps.split_dns.available() {
        return unsupported("split DNS requires a supported, active resolver path");
    }
    if !caps.routing_only.available()
        && config
            .routing_domains()
            .iter()
            .any(|domain| !domain.is_root() && !config.search_domains().contains(domain))
    {
        return unsupported(
            "the native resolver cannot separate routing-only suffixes from search domains",
        );
    }
    if !config.search_domains().is_empty() && !caps.search_domains {
        return unsupported("search domains");
    }
    if config.default_route().is_some() && !caps.default_route {
        return unsupported("explicit default-route semantics");
    }
    if config.preference() == Preference::Exclusive && !caps.exclusive.available() {
        return unsupported("exclusive DNS");
    }
    if config.priority().is_some() && !caps.priority {
        return unsupported("explicit resolver priority");
    }
    Ok(())
}
