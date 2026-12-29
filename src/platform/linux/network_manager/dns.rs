//! DNS is configured independently on the two IP settings of an applied
//! connection. NetworkManager rejects even search entries on disabled stacks.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use zbus::{OwnedVariant, Variant};

use super::Settings;
use crate::normalize::NormalizedConfig;
use crate::platform::text_config::parse_nm_search_entries;
use crate::{BackendKind, DnsConfig, DnsScope, DnsSuffix, Error, Result};

const KIND: BackendKind = BackendKind::NetworkManager;

/// A dns-data list with ports, schemes or TLS names must round-trip verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Servers<A> {
    Plain(Vec<A>),
    Extended(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Family<A> {
    Inactive,
    Active {
        servers: Servers<A>,
        search: Vec<String>,
        ignore_auto: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Fields {
    v4: Family<Ipv4Addr>,
    v6: Family<Ipv6Addr>,
}

fn array<T>(value: Option<&OwnedVariant>) -> zbus::Result<Vec<T>>
where
    Vec<T>: TryFrom<OwnedVariant, Error = zbus::Error>,
{
    value
        .map(|value| value.try_clone()?.try_into())
        .transpose()
        .map(Option::unwrap_or_default)
}

impl<A: FromStr + ToString + Copy + Into<IpAddr>> Family<A> {
    fn read(
        settings: &Settings,
        name: &str,
        legacy: impl FnOnce(Option<&OwnedVariant>) -> zbus::Result<Vec<A>>,
    ) -> zbus::Result<Self> {
        let Some(section) = settings.get(name) else {
            return Ok(Self::Inactive);
        };
        let method = section.get("method").map(<&str>::try_from).transpose()?;
        if matches!(method, Some("disabled" | "ignore")) {
            return Ok(Self::Inactive);
        }
        let servers = if let Some(data) = section.get("dns-data") {
            // Modern data has precedence, even if legacy dns is also present.
            let raw: Vec<String> = data.try_clone()?.try_into()?;
            match raw
                .iter()
                .map(|s| s.parse::<A>())
                .collect::<std::result::Result<_, _>>()
            {
                Ok(plain) => Servers::Plain(plain),
                Err(_) => Servers::Extended(raw),
            }
        } else {
            Servers::Plain(legacy(section.get("dns"))?)
        };
        Ok(Self::Active {
            servers,
            search: array(section.get("dns-search"))?,
            ignore_auto: section
                .get("ignore-auto-dns")
                .map(bool::try_from)
                .transpose()?
                .unwrap_or_default(),
        })
    }

    fn domains(&self) -> &[String] {
        match self {
            Self::Active { search, .. } => search,
            Self::Inactive => &[],
        }
    }

    fn desired(&self, servers: Vec<A>, search: &[String]) -> Result<Self> {
        match self {
            Self::Inactive if !servers.is_empty() => Err(Error::unsupported(
                KIND,
                "the applied connection disables a requested DNS address family",
            )),
            Self::Inactive => Ok(Self::Inactive),
            Self::Active { .. } => Ok(Self::Active {
                servers: Servers::Plain(servers),
                search: search.to_owned(),
                ignore_auto: true,
            }),
        }
    }

    fn write(
        &self,
        settings: &mut Settings,
        name: &str,
        legacy: impl FnOnce(&[A]) -> zbus::Result<OwnedVariant>,
    ) -> zbus::Result<()> {
        let Self::Active {
            servers,
            search,
            ignore_auto,
        } = self
        else {
            return Ok(());
        };
        let section = settings.get_mut(name).ok_or_else(|| {
            zbus::Error::Failure(format!("the applied {name} section disappeared"))
        })?;
        match servers {
            Servers::Plain(addresses) if !section.contains_key("dns-data") => {
                section.insert("dns".into(), legacy(addresses)?);
            }
            _ => {
                let plain;
                let text = match servers {
                    Servers::Extended(values) => values,
                    Servers::Plain(ips) => {
                        plain = ips.iter().map(ToString::to_string).collect::<Vec<_>>();
                        &plain
                    }
                };
                section.remove("dns");
                section.insert("dns-data".into(), Variant::from(text).try_into()?);
            }
        }
        section.insert("dns-search".into(), Variant::from(search).try_into()?);
        section.insert("ignore-auto-dns".into(), (*ignore_auto).into());
        Ok(())
    }

    fn collect(&self, ips: &mut Vec<IpAddr>, entries: &mut Vec<String>) -> Result<()> {
        if let Self::Active {
            servers, search, ..
        } = self
        {
            let Servers::Plain(addresses) = servers else {
                return Err(Error::unsupported(
                    KIND,
                    "NetworkManager DNS entries include transport, port, scope, or other unsupported data",
                ));
            };
            ips.extend(addresses.iter().copied().map(Into::into));
            entries.extend(search.iter().cloned());
        }
        Ok(())
    }
}

impl Fields {
    pub(super) fn read(settings: &Settings) -> zbus::Result<Self> {
        Ok(Self {
            v4: Family::read(settings, "ipv4", |v| {
                Ok(array::<u32>(v)?
                    .into_iter()
                    .map(|n| Ipv4Addr::from(n.to_ne_bytes()))
                    .collect())
            })?,
            v6: Family::read(settings, "ipv6", |v| {
                array::<Vec<u8>>(v)?
                    .into_iter()
                    .map(|bytes| {
                        <[u8; 16]>::try_from(bytes)
                            .map(Ipv6Addr::from)
                            .map_err(|_| zbus::Error::Failure("invalid IPv6 DNS address".into()))
                    })
                    .collect()
            })?,
        })
    }

    /// Applied connection settings, unlike the resolved table, distinguish
    /// configured routes from domains supplied by DHCP or the DNS plugin.
    pub(super) fn routes(&self) -> Result<Vec<DnsSuffix>> {
        let mut routes = Vec::new();
        for raw in self.v4.domains().iter().chain(self.v6.domains()) {
            if let Some(name) = raw.strip_prefix('~') {
                let suffix = DnsSuffix::parse(name)?;
                if !routes.contains(&suffix) {
                    routes.push(suffix);
                }
            }
        }
        Ok(routes)
    }

    pub(super) fn desired(&self, plan: &NormalizedConfig) -> Result<Self> {
        if self.v4 == Family::Inactive && self.v6 == Family::Inactive {
            return Err(Error::unsupported(
                KIND,
                "connection has no managed IP settings",
            ));
        }
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for ip in &plan.nameservers {
            match ip {
                IpAddr::V4(ip) => v4.push(*ip),
                IpAddr::V6(ip) => v6.push(*ip),
            }
        }
        let search: Vec<_> = plan
            .search_domains
            .iter()
            .map(ToString::to_string)
            .chain(
                plan.routing_domains
                    .iter()
                    .filter(|d| !plan.search_domains.contains(d))
                    .map(|domain| format!("~{domain}")),
            )
            .collect();
        Ok(Self {
            v4: self.v4.desired(v4, &search)?,
            v6: self.v6.desired(v6, &search)?,
        })
    }

    pub(super) fn write(&self, settings: &mut Settings) -> zbus::Result<()> {
        self.v4.write(settings, "ipv4", |ips| {
            let addresses = ips
                .iter()
                .map(|ip| u32::from_ne_bytes(ip.octets()))
                .collect::<Vec<_>>();
            Variant::from(addresses).try_into()
        })?;
        self.v6.write(settings, "ipv6", |ips| {
            let addresses = ips
                .iter()
                .map(|ip| ip.octets().to_vec())
                .collect::<Vec<_>>();
            Variant::from(addresses).try_into()
        })
    }

    pub(super) fn public(&self, scope: &DnsScope) -> Result<DnsConfig> {
        let mut ips = Vec::new();
        let mut entries = Vec::new();
        self.v4.collect(&mut ips, &mut entries)?;
        self.v6.collect(&mut ips, &mut entries)?;
        let (search, routing) = parse_nm_search_entries(&entries);
        Ok(DnsConfig::from_parts(
            scope.clone(),
            ips,
            search,
            routing,
            None,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_text(settings: &mut Settings, name: &str, key: &str, value: &str) {
        settings
            .entry(name.into())
            .or_default()
            .insert(key.into(), Variant::from(value).try_into().unwrap());
    }

    #[test]
    fn configured_routes_include_both_families_even_with_extended_servers() {
        let mut settings = Settings::new();
        for (name, domains) in [
            ("ipv4", vec!["~corp.test", "search.test", "~"]),
            ("ipv6", vec!["~CORP.test.", "~v6.test", "~."]),
        ] {
            let section = settings.entry(name.into()).or_default();
            section.insert(
                "dns-search".into(),
                Variant::from(domains).try_into().unwrap(),
            );
            section.insert(
                "dns-data".into(),
                Variant::from(vec!["dns+tls://192.0.2.53"])
                    .try_into()
                    .unwrap(),
            );
        }
        let fields = Fields::read(&settings).unwrap();
        assert_eq!(
            fields.routes().unwrap(),
            ["corp.test", ".", "v6.test"].map(|d| DnsSuffix::parse(d).unwrap())
        );
    }

    #[test]
    fn native_fields_round_trip_without_creating_missing_sections() {
        let mut settings = Settings::new();
        let ipv4 = settings.entry("ipv4".into()).or_default();
        ipv4.insert("dns-priority".into(), OwnedVariant::from(-50i32));
        let original = vec!["dns+tls://192.0.2.53#resolver.example".to_string()];
        ipv4.insert(
            "dns-data".into(),
            Variant::from(&original).try_into().unwrap(),
        );
        ipv4.insert("dns".into(), OwnedVariant::from(false));
        let before = Fields::read(&settings).unwrap();
        assert!(before.public(&DnsScope::Global).is_err());
        let after = before.desired(&NormalizedConfig::default()).unwrap();
        after.write(&mut settings).unwrap();
        assert!(!settings.contains_key("ipv6"));
        assert_eq!(Fields::read(&settings).unwrap(), after);
        before.write(&mut settings).unwrap();
        assert_eq!(Fields::read(&settings).unwrap(), before);
        assert_eq!(
            Vec::<String>::try_from(settings["ipv4"]["dns-data"].try_clone().unwrap()).unwrap(),
            original
        );
        assert_eq!(
            i32::try_from(&settings["ipv4"]["dns-priority"]).unwrap(),
            -50
        );
    }

    #[rstest::rstest]
    #[case("ipv4", "ipv6", "192.0.2.42", "2001:db8::42")]
    #[case("ipv6", "ipv4", "2001:db8::42", "192.0.2.42")]
    fn disabled_stacks_are_neither_written_nor_reported(
        #[case] active: &str,
        #[case] disabled: &str,
        #[case] available: &str,
        #[case] unavailable: &str,
    ) {
        let mut settings = Settings::new();
        set_text(&mut settings, active, "method", "manual");
        set_text(&mut settings, disabled, "method", "disabled");
        let base = Fields::read(&settings).unwrap();
        let policy = |ip: &str| {
            DnsConfig::builder(DnsScope::Global)
                .nameserver(ip.parse().unwrap())
                .routing_domain(".")
                .search_domain("search.example")
                .routing_domain("internal.example")
                .build()
                .unwrap()
        };
        assert!(base.desired(&policy(unavailable).policy).is_err());
        let intent = policy(available);
        let wanted = base.desired(&intent.policy).unwrap();
        wanted.write(&mut settings).unwrap();
        assert_eq!(settings[disabled].len(), 1);
        let read = Fields::read(&settings).unwrap();
        assert_eq!(read, wanted);
        assert_eq!(read.public(&DnsScope::Global).unwrap(), intent);
        assert_eq!(
            Vec::<String>::try_from(settings[active]["dns-search"].try_clone().unwrap()).unwrap(),
            ["search.example", "~.", "~internal.example"]
        );
    }

    #[test]
    fn dual_stack_dns_data_is_authoritative_and_restored_verbatim() {
        let mut settings = Settings::new();
        for (name, servers) in [
            ("ipv4", vec!["192.0.2.53"]),
            (
                "ipv6",
                vec!["2001:db8::53", "dns+tls://[2001:db8::54]#resolver.example"],
            ),
        ] {
            let section = settings.entry(name.into()).or_default();
            section.insert("dns".into(), OwnedVariant::from(false));
            section.insert(
                "dns-data".into(),
                Variant::from(servers).try_into().unwrap(),
            );
        }
        let before = Fields::read(&settings).unwrap();
        let p = DnsConfig::builder(DnsScope::Global)
            .nameserver("192.0.2.42".parse().unwrap())
            .nameserver("2001:db8::42".parse().unwrap())
            .routing_domain(".")
            .build()
            .unwrap();
        let desired = before.desired(&p.policy).unwrap();
        desired.write(&mut settings).unwrap();
        assert_eq!(
            Fields::read(&settings)
                .unwrap()
                .public(&DnsScope::Global)
                .unwrap(),
            p
        );
        before.write(&mut settings).unwrap();
        assert_eq!(Fields::read(&settings).unwrap(), before);
    }
}
