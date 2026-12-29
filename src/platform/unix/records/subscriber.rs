//! Evidence for Openresolv private forwarding. A generated file on its own
//! is insufficient. Require the local DNS path, listener, and live consumer.
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::platform::command::run;
use crate::platform::text_config::parse_resolv_conf_content;
use crate::platform::unix::detect;
use crate::{BackendKind, DnsSuffix, Error, Result};

use super::openresolv::Config;
use super::probe::executable;

type Routes = BTreeMap<DnsSuffix, Vec<IpAddr>>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Resolver {
    Dnsmasq {
        pid: u32,
        upstream: PathBuf,
        strict: bool,
    },
    Unbound {
        control: PathBuf,
    },
}

#[derive(Debug)]
pub(super) struct Subscriber {
    resolver: Resolver,
    generated: PathBuf,
    routes: Routes,
}

fn invalid() -> Error {
    Error::BackendUnavailable("cannot verify a live Openresolv forwarding subscriber".into())
}

fn text(path: &Path) -> Result<String> {
    String::from_utf8(detect::read_config(path)?).map_err(|_| invalid())
}

pub(super) fn probe(conf: &Config, servers: &[IpAddr]) -> Result<Subscriber> {
    if servers.len() != 1 || !servers[0].is_loopback() || conf.overrides() {
        return Err(invalid());
    }
    let (name, generated) = match (conf.get("dnsmasq_conf"), conf.get("unbound_conf")) {
        (Some(file), None) => ("dnsmasq", PathBuf::from(file)),
        (None, Some(file)) => ("unbound", PathBuf::from(file)),
        _ => return Err(invalid()),
    };
    if conf
        .get(name)
        .is_some_and(|v| !matches!(v, "YES" | "yes" | "true" | "1"))
        || !generated.is_absolute()
        || ![
            "/usr/lib/resolvconf",
            "/lib/resolvconf",
            "/usr/libexec/resolvconf",
            "/usr/local/libexec/resolvconf",
            "/libexec/resolvconf",
        ]
        .iter()
        .any(|dir| {
            // Openresolv sources non-executable subscriber scripts too.
            std::fs::metadata(Path::new(dir).join(name))
                .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0)
        })
    {
        return Err(invalid());
    }
    let content = text(&generated)?;
    if !detect::has_openresolv_signature(content.as_bytes()) {
        return Err(invalid());
    }
    let (pid, pid_file) = [
        conf.get(&format!("{name}_pid")).map(PathBuf::from),
        Some(PathBuf::from(format!("/var/run/{name}.pid"))),
        Some(PathBuf::from(format!("/var/run/{name}/{name}.pid"))),
    ]
    .into_iter()
    .flatten()
    .filter(|p| p.is_absolute())
    .find_map(|p| Some((text(&p).ok()?.trim().parse::<u32>().ok()?, p)))
    .ok_or_else(invalid)?;
    let arguments = listener(pid, name, servers[0])?;
    let (resolver, routes) = if name == "dnsmasq" {
        let upstream = PathBuf::from(conf.get("dnsmasq_resolv").ok_or_else(invalid)?);
        if !upstream.is_absolute() {
            return Err(invalid());
        }
        // dnsmasq only reads domain rules at startup. A matching file
        // written later can be stale even with a valid listening process.
        let started = std::fs::metadata(&pid_file)?.modified()?;
        let strict = dnsmasq_inputs(&arguments, &generated, &upstream, started)?;
        let mut routes = dnsmasq_routes(&content)?;
        let bytes = detect::read_config(&upstream)?;
        if !detect::has_openresolv_signature(&bytes) {
            return Err(invalid());
        }
        routes.insert(
            DnsSuffix::root(),
            parse_resolv_conf_content(&bytes)?.nameservers,
        );
        (
            Resolver::Dnsmasq {
                pid,
                upstream,
                strict,
            },
            routes,
        )
    } else {
        let control = [
            "/usr/sbin/unbound-control",
            "/usr/local/sbin/unbound-control",
        ]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| executable(p))
        .ok_or_else(invalid)?;
        let routes = unbound_routes(&content)?;
        // This asks the running resolver, covering includes and asynchronous
        // reloads. Reject control planes pointing at different rules.
        let live = run(BackendKind::Openresolv, &control, &["list_forwards"], None)?;
        if unbound_live(&String::from_utf8(live).map_err(|_| invalid())?)? != routes {
            return Err(invalid());
        }
        (Resolver::Unbound { control }, routes)
    };
    Ok(Subscriber {
        resolver,
        generated,
        routes,
    })
}

impl Subscriber {
    pub(super) fn loaded_after(&self, previous: &Self) -> bool {
        if previous.generated != self.generated {
            return false;
        }
        match (&previous.resolver, &self.resolver) {
            (
                Resolver::Dnsmasq {
                    pid: before,
                    upstream: old,
                    ..
                },
                Resolver::Dnsmasq { pid, upstream, .. },
            ) => {
                // SIGHUP reloads the upstream file only. Changed domain
                // forwarding rules require a fresh process.
                upstream == old
                    && (pid != before
                        || previous
                            .routes
                            .iter()
                            .filter(|(d, _)| !d.is_root())
                            .eq(self.routes.iter().filter(|(d, _)| !d.is_root())))
            }
            (Resolver::Unbound { control: old }, Resolver::Unbound { control }) => old == control,
            _ => false,
        }
    }

    pub(super) fn verified(
        &self,
        previous: Option<&Self>,
        plan: &crate::normalize::NormalizedConfig,
    ) -> bool {
        if previous.is_some_and(|old| !self.loaded_after(old)) {
            return false;
        }
        let default = self.routes.get(&DnsSuffix::root());
        if plan
            .routing_domains
            .iter()
            .filter(|s| !s.is_root())
            .any(|domain| self.routes.get(domain) != Some(&plan.nameservers))
        {
            return false;
        }
        if plan.is_split_only() {
            return default.is_some_and(|servers| {
                !servers.is_empty() && plan.nameservers.iter().all(|ip| !servers.contains(ip))
            });
        }
        default.is_some_and(|servers| {
            *servers == plan.nameservers
                || (plan.preference != crate::Preference::Exclusive
                    && matches!(self.resolver, Resolver::Dnsmasq { strict: true, .. })
                    && servers.starts_with(&plan.nameservers))
        })
    }
}

fn dnsmasq_inputs(
    arguments: &[String],
    generated: &Path,
    upstream: &Path,
    started: std::time::SystemTime,
) -> Result<bool> {
    let mut root = None;
    let mut settings = Vec::new();
    let mut args = arguments.iter().skip(1);
    while let Some(arg) = args.next() {
        let config = match arg.as_str() {
            "-C" | "--conf-file" => Some(args.next().ok_or_else(invalid)?.as_str()),
            other => other
                .strip_prefix("--conf-file=")
                .or_else(|| other.strip_prefix("-C")),
        };
        if let Some(file) = config {
            // dnsmasq reads every -C. Verifying only the last one could
            // overlook a more specific rule supplied by an earlier file.
            if root.replace(Path::new(file)).is_some() {
                return Err(invalid());
            }
        } else if let Some(setting) = arg.strip_prefix("--") {
            // Do not guess at getopt_long abbreviations or bundled -C options.
            if "conf-file".starts_with(setting.split('=').next().unwrap_or_default()) {
                return Err(invalid());
            }
            settings.push(setting.to_owned());
        } else if let Some(flags) = arg.strip_prefix('-')
            && (flags
                .bytes()
                .take_while(u8::is_ascii_alphanumeric)
                .any(|flag| flag == b'C')
                || flags.starts_with(['R', 'S', 'r', '7', 'A']))
        {
            return Err(invalid());
        }
    }
    let root = root.unwrap_or_else(|| Path::new("/etc/dnsmasq.conf"));
    if !root.is_absolute()
        || std::fs::metadata(root)?.modified()? > started
        || std::fs::metadata(generated)?.modified()? > started
    {
        return Err(invalid());
    }
    if root != generated {
        settings.extend(
            text(root)?
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('#'))
                .map(str::to_owned),
        );
    }
    let mut included = root == generated;
    let mut fallback = false;
    let mut strict = false;
    for setting in &settings {
        let (key, value) = setting.split_once('=').unwrap_or((setting, ""));
        match key.trim() {
            "conf-file" if Path::new(value) == generated && !included => included = true,
            "conf-dir" => {
                let (directory, filter) = value.split_once(',').unwrap_or((value, ""));
                let suffix = if filter.is_empty() {
                    ""
                } else {
                    filter
                        .strip_prefix('*')
                        .filter(|s| !s.contains(','))
                        .ok_or_else(invalid)?
                };
                if !Path::new(directory).is_absolute() {
                    return Err(invalid());
                }
                for entry in std::fs::read_dir(directory)? {
                    let entry = entry?;
                    let name = entry.file_name().into_string().map_err(|_| invalid())?;
                    if name.starts_with('.') || name.ends_with('~') || !name.ends_with(suffix) {
                        continue;
                    }
                    // An additional include can install a more specific rule,
                    // change the resolver source, or delegate to another include.
                    if entry.path() != generated || included {
                        return Err(invalid());
                    }
                    included = true;
                }
            }
            "resolv-file" if Path::new(value) == upstream && !fallback => fallback = true,
            "strict-order" => strict = true,
            "no-resolv" | "no-poll" | "resolv-file" | "server" | "servers-file" | "enable-dbus"
            | "enable-ubus" | "conf-script" | "conf-file" | "address" | "local" | "all-servers" => {
                return Err(invalid());
            }
            _ => {}
        }
    }
    if !included || !fallback {
        return Err(invalid());
    }
    Ok(strict)
}

fn dnsmasq_routes(text: &str) -> Result<Routes> {
    let mut routes = Routes::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if line.contains("sent over dbus") {
            return Err(invalid());
        }
        if line.starts_with('#') {
            continue;
        }
        let (name, address) = line
            .strip_prefix("server=/")
            .and_then(|v| v.split_once('/'))
            .ok_or_else(invalid)?;
        let name = DnsSuffix::parse(name)?;
        if name.is_root() {
            return Err(invalid());
        }
        routes
            .entry(name)
            .or_default()
            .push(address.parse().map_err(|_| invalid())?);
    }
    Ok(routes)
}

fn unbound_routes(text: &str) -> Result<Routes> {
    let mut routes = Routes::new();
    let mut zone = None;
    for line in text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        if line == "forward-zone:" {
            zone = None;
        } else if let Some(name) = line.strip_prefix("name:") {
            zone = Some(DnsSuffix::parse(name.trim().trim_matches('"'))?);
        } else if let Some(address) = line.strip_prefix("forward-addr:") {
            let address = address.trim().parse().map_err(|_| invalid())?;
            routes
                .entry(zone.clone().ok_or_else(invalid)?)
                .or_default()
                .push(address);
        } else {
            return Err(invalid());
        }
    }
    Ok(routes)
}

fn unbound_live(text: &str) -> Result<Routes> {
    let mut routes = Routes::new();
    for line in text.lines().filter(|s| !s.is_empty()) {
        let mut words = line.split_whitespace();
        let name = DnsSuffix::parse(words.next().ok_or_else(invalid)?)?;
        if words.next() != Some("IN") || words.next() != Some("forward") {
            return Err(invalid());
        }
        let addresses = words
            .map(|value| value.parse().map_err(|_| invalid()))
            .collect::<Result<Vec<IpAddr>>>()?;
        if addresses.is_empty() || routes.insert(name, addresses).is_some() {
            return Err(invalid());
        }
    }
    Ok(routes)
}

// Require the named, running process to own the system's loopback DNS socket.
// PID files alone can be stale. Restrict other OSes until equivalent live
// listener evidence can be obtained.
#[cfg(target_os = "linux")]
fn listener(pid: u32, name: &str, address: IpAddr) -> Result<Vec<String>> {
    use std::fs;
    let dir = PathBuf::from(format!("/proc/{pid}"));
    if fs::read_link(dir.join("exe"))?
        .file_name()
        .is_none_or(|n| n != name)
        || fs::read_link(dir.join("ns/net"))? != fs::read_link("/proc/thread-self/ns/net")?
    {
        return Err(invalid());
    }
    let inodes = fs::read_dir(dir.join("fd"))?
        .filter_map(|e| fs::read_link(e.ok()?.path()).ok())
        .collect::<std::collections::HashSet<_>>();
    let (family, wanted) = match address {
        IpAddr::V4(ip) => ("", format!("{:08X}", u32::from_ne_bytes(ip.octets()))),
        IpAddr::V6(ip) => (
            "6",
            ip.octets()
                .as_chunks::<4>()
                .0
                .iter()
                .map(|chunk| format!("{:08X}", u32::from_ne_bytes(*chunk)))
                .collect(),
        ),
    };
    for protocol in ["udp", "tcp"] {
        let table = text(&PathBuf::from(format!("/proc/net/{protocol}{family}")))?;
        let mut found = false;
        for line in table.lines().skip(1) {
            let mut fields = line.split_whitespace();
            let Some((host, "0035")) = fields.nth(1).and_then(|field| field.split_once(':')) else {
                continue;
            };
            if host != wanted && !host.bytes().all(|b| b == b'0') {
                continue;
            }
            let state = fields.nth(1).ok_or_else(invalid)?;
            if (protocol == "tcp" && state != "0A") || (protocol == "udp" && state != "07") {
                continue;
            }
            let inode = fields.nth(5).ok_or_else(invalid)?;
            if !inodes.contains(&PathBuf::from(format!("socket:[{inode}]"))) {
                return Err(invalid());
            }
            found = true;
        }
        if !found {
            return Err(invalid());
        }
    }
    Ok(text(&dir.join("cmdline"))?
        .split_terminator('\0')
        .map(str::to_owned)
        .collect())
}

#[cfg(not(target_os = "linux"))]
fn listener(_: u32, _: &str, _: IpAddr) -> Result<Vec<String>> {
    Err(invalid())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dnsmasq_never_verifies_just_the_last_configuration_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("dnsmasq.conf");
        let generated = dir.path().join("forward.conf");
        let upstream = dir.path().join("resolv.conf");
        let extra = dir.path().join("extra.conf");
        std::fs::write(&generated, "# Generated by resolvconf\n").unwrap();
        std::fs::write(&extra, "server=/corp.test/192.0.2.7\n").unwrap();
        std::fs::write(
            &root,
            format!(
                "conf-file={}\nresolv-file={}\nstrict-order\n",
                generated.display(),
                upstream.display()
            ),
        )
        .unwrap();
        let started = std::time::SystemTime::now() + std::time::Duration::from_secs(1);
        let check = |args: &[String]| dnsmasq_inputs(args, &generated, &upstream, started);
        let options = |path: &Path| {
            let path = path.display().to_string();
            [
                vec!["-C".into(), path.clone()],
                vec![format!("-C{path}")],
                vec!["--conf-file".into(), path.clone()],
                vec![format!("--conf-file={path}")],
            ]
        };
        for main in options(&root) {
            assert!(check(&[vec!["dnsmasq".into()], main.clone()].concat()).unwrap());
            for earlier in options(&extra).into_iter().chain([
                vec![format!("-kC{}", extra.display())],
                vec![format!("--conf-fil={}", extra.display())],
            ]) {
                let args = [vec!["dnsmasq".into()], earlier, main.clone()].concat();
                assert!(check(&args).is_err(), "{args:?}");
            }
        }
    }

    #[test]
    fn forwarding_rules_are_exact_and_typed() {
        let rules = dnsmasq_routes(
            "# Generated by resolvconf\nserver=/corp.test/192.0.2.1\nserver=/corp.test/2001:db8::1",
        )
        .unwrap();
        assert_eq!(rules, unbound_routes("forward-zone:\nname: \"corp.test\"\nforward-addr: 192.0.2.1\nforward-addr: 2001:0db8::1").unwrap());
        assert_eq!(
            rules,
            unbound_live("corp.test. IN forward 192.0.2.1 2001:db8::1").unwrap()
        );
        assert!(dnsmasq_routes("# Domain specific servers will be sent over dbus").is_err());
        assert!(dnsmasq_routes("server=/corp.test/192.0.2.1#54").is_err());
        assert!(unbound_routes("forward-first: yes").is_err());
    }
}
