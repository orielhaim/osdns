//! Independent, lease-specific source records. No aggregate bytes are
//! journaled, compared for ownership, or written back on release.
#[cfg(feature = "openresolv")]
mod openresolv;
mod probe;
#[cfg(feature = "openresolv")]
mod subscriber;

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

use super::detect;
use crate::journal::JournalRecord;
use crate::normalize::NormalizedConfig;
#[cfg(not(target_os = "linux"))]
use crate::platform::bsd as host;
use crate::platform::command::run;
#[cfg(target_os = "linux")]
use crate::platform::linux as host;
use crate::platform::text_config::{
    ResolverFile, build_resolv_conf_content, parse_resolv_conf_content,
};
use crate::platform::{
    Backend, MutationAttempt, Plan, PlatformSnapshot, ResourceIdentity, SnapshotData,
};
use crate::{
    BackendKind, Capabilities, ConflictReason, DnsConfig, DnsEvent, DnsScope, Error, InterfaceInfo,
    Ownership, OwnershipIdentity, ResourceBinding, ResourceId, Result, Verification, WatchCallback,
    WatchHandle,
};
use probe::Probe;

pub(crate) fn new(
    kind: BackendKind,
    owner: &str,
    path: Option<PathBuf>,
) -> Result<Arc<dyn Backend>> {
    let probe = Probe::discover(kind, path)?;
    Ok(Arc::new(Records {
        probe,
        owner: owner.to_owned(),
    }))
}

struct Records {
    probe: Probe,
    owner: String,
}

fn key(owner: &str, lease: Uuid) -> String {
    // "tun*" receives Debian's native VPN ordering without guessing how
    // local extglobs expand. Never reuse the same key for a second lease.
    let owner = Uuid::new_v5(&Uuid::NAMESPACE_URL, owner.as_bytes());
    format!("tun0.osdns-{}-{}", owner.simple(), lease.simple())
}

fn resource(kind: BackendKind, owner: &str, lease: Uuid) -> Result<ResourceId> {
    ResourceId::new(format!(
        "{}:{kind}:{}",
        std::env::consts::OS,
        key(owner, lease)
    ))
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Flags {
    metric: Option<u32>,
    private: bool,
    no_search: bool,
    exclusive: bool,
}

impl Flags {
    fn arguments<'a>(&self, key: &'a str, metric: &'a str) -> Vec<&'a str> {
        let mut args = Vec::new();
        if self.metric.is_some() {
            args.extend(["-m", metric]);
        }
        if self.private {
            args.push("-p");
        }
        if self.no_search {
            args.push("-p");
        }
        if self.exclusive {
            args.push("-x");
        }
        args.extend(["-a", key]);
        args
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    content: Vec<u8>,
    flags: Flags,
}

use super::stamp::FileStamp as Stamp;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecordSnapshot {
    // A missing field must never deserialize as proof of absence.
    #[serde(deserialize_with = "required_source")]
    source: Option<(Input, Stamp)>,
}

fn required_source<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<Option<(Input, Stamp)>, D::Error> {
    Option::deserialize(de)
}

impl RecordSnapshot {
    pub(crate) fn validate(
        &self,
        record: &JournalRecord,
        snapshot: &PlatformSnapshot,
        is_before: bool,
    ) -> Result<()> {
        if !matches!(
            record.backend,
            BackendKind::DebianResolvconf | BackendKind::Openresolv
        ) || snapshot.resource != resource(record.backend, &record.owner, record.lease_id)?
            || (is_before && self.source.is_some())
        {
            return Err(Error::JournalCorrupt(
                "invalid resolver source ownership".into(),
            ));
        }
        if let Some((input, stamp)) = &self.source {
            if !stamp.valid()
                || (record.backend == BackendKind::DebianResolvconf
                    && input.flags != Flags::default())
                || (input.flags.no_search && !input.flags.private)
                || (input.flags.private && input.flags.exclusive)
            {
                return Err(Error::JournalCorrupt("invalid source metadata".into()));
            }
            let tag = key(&record.owner, record.lease_id);
            if record.backend == BackendKind::Openresolv
                && !input
                    .content
                    .starts_with(format!("# osdns {tag}\n").as_bytes())
                && !(input.content == format!("# osdns {tag} withdrawing\n").as_bytes()
                    && input.flags
                        == Flags {
                            private: true,
                            ..Flags::default()
                        })
            {
                return Err(Error::JournalCorrupt(
                    "resolver source marker does not name this lease".into(),
                ));
            }
            parse_resolv_conf_content(&input.content)?;
        }
        Ok(())
    }

    fn input(&self) -> Option<&Input> {
        self.source.as_ref().map(|(input, _)| input)
    }
}

fn data(snapshot: &PlatformSnapshot) -> Result<&RecordSnapshot> {
    let SnapshotData::Resolvconf(data) = &snapshot.data else {
        return Err(Error::JournalCorrupt("wrong record snapshot type".into()));
    };
    Ok(data)
}

fn marker(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() && m.nlink() == 1 => Ok(true),
        Ok(_) => Err(Error::UnsafeFilesystem(format!(
            "unsafe native source marker {}",
            path.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

#[cfg(feature = "openresolv")]
fn numbered_marker(root: &Path, name: &str, key: &str) -> Result<Option<String>> {
    let files = match fs::read_dir(root.join(name)) {
        Ok(files) => files,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut found = None;
    for entry in files {
        let entry = entry?;
        let filename = entry.file_name();
        let Some((number, tag)) = filename.to_str().and_then(|s| s.split_once(' ')) else {
            continue;
        };
        if tag == key && (!marker(&entry.path())? || found.replace(number.to_owned()).is_some()) {
            return Err(Error::UnsafeFilesystem(format!(
                "ambiguous {name} marker for {key}"
            )));
        }
    }
    Ok(found)
}

impl Records {
    fn tag<'a>(&self, id: &'a ResourceId) -> Result<&'a str> {
        if let Some((_, tag)) = id.as_str().rsplit_once(':')
            && let Some((_, suffix)) = tag.rsplit_once('-')
            && let Ok(lease) = Uuid::parse_str(suffix)
            && &resource(self.kind(), &self.owner, lease)? == id
        {
            return Ok(tag);
        }
        Err(Error::JournalCorrupt(
            "unrecognized source record key or application".into(),
        ))
    }

    fn flags(&self, tag: &str) -> Result<Flags> {
        let _ = tag;
        #[cfg(feature = "openresolv")]
        if self.kind() == BackendKind::Openresolv {
            let root = self.probe.root();
            if marker(&root.join("deprecated").join(tag))? {
                return Err(Error::BackendUnavailable(
                    "source was deprecated externally".into(),
                ));
            }
            return Ok(Flags {
                metric: numbered_marker(root, "metrics", tag)?
                    .map(|s| s.parse::<u32>())
                    .transpose()
                    .map_err(|_| Error::UnsafeFilesystem("invalid source metric".into()))?,
                private: marker(&root.join("private").join(tag))?,
                no_search: marker(&root.join("nosearch").join(tag))?,
                exclusive: numbered_marker(root, "exclusive", tag)?.is_some(),
            });
        }
        Ok(Flags::default())
    }

    fn observe_record(&self, tag: &str) -> Result<RecordSnapshot> {
        let path = self.probe.keys.join(tag);
        let flags = self.flags(tag)?;
        if !marker(&path)? {
            if flags != Flags::default() {
                return Err(Error::UnsafeFilesystem(format!(
                    "orphaned metadata for {tag}"
                )));
            }
            return Ok(RecordSnapshot { source: None });
        }
        use rustix::fs::{Mode, OFlags, open};
        let file: fs::File = open(
            &path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?
        .into();
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > 1024 * 1024 {
            return Err(Error::UnsafeFilesystem("invalid resolver record".into()));
        }
        let stamp = Stamp::from(&metadata);
        let mut content = Vec::new();
        file.take(1024 * 1024 + 1).read_to_end(&mut content)?;
        if content.len() > 1024 * 1024
            || stamp != Stamp::from(&fs::symlink_metadata(&path)?)
            || self.flags(tag)? != flags
        {
            return Err(Error::BackendUnavailable(
                "source changed during observation".into(),
            ));
        }
        Ok(RecordSnapshot {
            source: Some((Input { content, flags }, stamp)),
        })
    }

    fn effective(&self) -> Result<ResolverFile> {
        self.probe.check()?;
        parse_resolv_conf_content(&detect::read_config(&self.probe.path)?)
    }

    fn input(&self, tag: &str, plan: &NormalizedConfig) -> Input {
        let _ = tag;
        #[cfg(feature = "openresolv")]
        if self.kind() == BackendKind::Openresolv {
            let mut content = format!("# osdns {tag}\n").into_bytes();
            let mut native = plan.clone();
            if plan.is_split_only() {
                native.search_domains.clone_from(&plan.routing_domains);
            }
            content.extend(build_resolv_conf_content(&native));
            return Input {
                content,
                flags: Flags {
                    // A metric, even zero, comes *after* unnumbered inputs
                    // in Openresolv. Let dynamic_order rank our tun key by default.
                    metric: plan.priority,
                    private: plan.is_split_only(),
                    no_search: plan.is_split_only() && plan.search_domains.is_empty(),
                    exclusive: plan.preference == crate::Preference::Exclusive,
                },
            };
        }
        Input {
            content: build_resolv_conf_content(plan),
            flags: Flags::default(),
        }
    }

    fn matches_input(&self, expected: &Input, current: &Input) -> bool {
        if expected == current {
            return true;
        }
        if self.kind() != BackendKind::DebianResolvconf || expected.flags != current.flags {
            return false;
        }
        // Classic normalizes IPv6 text and strips comments. Check every line
        // rather than treating unknown directives as part of our input.
        let Ok(text) = std::str::from_utf8(&current.content) else {
            return false;
        };
        text.lines()
            .all(|l| l.starts_with("nameserver ") || l.starts_with("search "))
            && text.lines().count() == expected.content.split_inclusive(|b| *b == b'\n').count()
            && matches!((parse_resolv_conf_content(&current.content), parse_resolv_conf_content(&expected.content)),
                (Ok(a), Ok(b)) if a == b)
    }

    fn platform(&self, id: &ResourceId, record: RecordSnapshot) -> PlatformSnapshot {
        PlatformSnapshot::new(self.kind(), id.clone(), SnapshotData::Resolvconf(record))
    }

    fn write(&self, tag: &str, input: Option<&Input>, expected: &RecordSnapshot) -> Result<()> {
        match input {
            Some(input) => {
                let metric = input.flags.metric.unwrap_or_default().to_string();
                run(
                    self.kind(),
                    &self.probe.binary,
                    &input.flags.arguments(tag, &metric),
                    Some(&input.content),
                )?;
            }
            None => {
                // Openresolv 3.17.4 leaves nosearch/$key behind on -d.
                // Withdraw with an empty, tagged private input first. This
                // removes the flag through the native CLI without ever
                // publishing a routing-only suffix as a search domain.
                if expected.input().is_some_and(|i| i.flags.no_search) {
                    let marker = format!("# osdns {tag} withdrawing\n");
                    run(
                        self.kind(),
                        &self.probe.binary,
                        &["-p", "-a", tag],
                        Some(marker.as_bytes()),
                    )?;
                    let current = self.observe_record(tag)?;
                    if !current.input().is_some_and(|i| {
                        i.content == marker.as_bytes()
                            && i.flags
                                == Flags {
                                    private: true,
                                    ..Flags::default()
                                }
                    }) {
                        return Err(Error::ExternalModification {
                            resource: self.id_for_tag(tag)?,
                            detail: "private withdrawal no longer owns the record".into(),
                        });
                    }
                }
                run(self.kind(), &self.probe.binary, &["-d", tag], None)?;
            }
        }
        Ok(())
    }

    fn id_for_tag(&self, tag: &str) -> Result<ResourceId> {
        ResourceId::new(format!("{}:{}:{tag}", std::env::consts::OS, self.kind()))
    }

    fn change(
        &self,
        id: &ResourceId,
        expected: &PlatformSnapshot,
        next: Option<Input>,
    ) -> MutationAttempt {
        let preflight = || {
            self.probe.propagation_ready()?;
            let tag = self.tag(id)?;
            if &expected.resource != id
                || expected.backend != self.kind()
                || self.observe_record(tag)? != *data(expected)?
            {
                return Err(Error::ExternalModification {
                    resource: id.clone(),
                    detail: "source identity or native flags changed".into(),
                });
            }
            Ok((tag, data(expected)?))
        };
        let (tag, old) = match preflight() {
            Ok(pair) => pair,
            Err(error) => return MutationAttempt::Rejected { error },
        };
        let result = self.write(tag, next.as_ref(), old);
        let current = match self.observe_record(tag) {
            Ok(observed) => observed,
            Err(error) => {
                return MutationAttempt::Indeterminate {
                    error,
                    produced: None,
                };
            }
        };
        let matches = match (next.as_ref(), current.input()) {
            (Some(expected), Some(actual)) => self.matches_input(expected, actual),
            (None, None) => true,
            _ => false,
        };
        let withdrawing = next.is_none()
            && old.input().is_some_and(|i| i.flags.no_search)
            && current.input().is_some_and(|i| {
                i.content == format!("# osdns {tag} withdrawing\n").as_bytes()
                    && i.flags
                        == Flags {
                            private: true,
                            ..Flags::default()
                        }
            });
        let produced = (matches || withdrawing).then(|| self.platform(id, current));
        match result {
            Ok(()) if matches => MutationAttempt::Performed { produced },
            Ok(()) => MutationAttempt::Indeterminate {
                error: Error::VerificationFailed {
                    resource: id.clone(),
                    detail: "registered source or native flags differ from the request".into(),
                },
                produced,
            },
            Err(error) => MutationAttempt::Indeterminate { error, produced },
        }
    }

    #[cfg(feature = "openresolv")]
    fn subscriber(&self, conf: &openresolv::Config) -> Result<subscriber::Subscriber> {
        subscriber::probe(conf, &self.effective()?.nameservers)
    }

    #[cfg(feature = "openresolv")]
    fn before_write(&self, plan: &NormalizedConfig) -> Result<Option<subscriber::Subscriber>> {
        if self.kind() != BackendKind::Openresolv {
            return Ok(None);
        }
        let conf = openresolv::Config::read()?;
        if conf.overrides() {
            return Err(Error::BackendUnavailable(
                "Openresolv key policy changed".into(),
            ));
        }
        if conf.local_resolver() || !plan.routing_domains.is_empty() || plan.default_route.is_some()
        {
            return self.subscriber(&conf).map(Some);
        }
        Ok(None)
    }

    #[cfg(feature = "openresolv")]
    fn verify_subscriber(
        &self,
        id: &ResourceId,
        conf: &openresolv::Config,
        live: &ResolverFile,
        previous: Option<&subscriber::Subscriber>,
        desired: Option<&NormalizedConfig>,
    ) -> Result<()> {
        use std::time::{Duration, Instant};
        // A native hook may return before the new listener or control plane
        // is ready. Retry only immediately after a known live subscriber changed.
        let deadline = Instant::now() + Duration::from_millis(750);
        loop {
            let loaded =
                subscriber::probe(conf, &live.nameservers).is_ok_and(|current| match desired {
                    Some(plan) => current.verified(previous, plan),
                    None => previous.is_none_or(|old| current.loaded_after(old)),
                });
            if loaded {
                return Ok(());
            }
            if previous.is_none() || Instant::now() >= deadline {
                return Err(Error::ActivationFailed {
                    resource: id.clone(),
                    detail: "local forwarding rules are unavailable, stale, or inconsistent".into(),
                });
            }
            std::thread::sleep(Duration::from_millis(35));
        }
    }

    fn released(
        &self,
        id: &ResourceId,
        #[cfg(feature = "openresolv")] previous: Option<&subscriber::Subscriber>,
    ) -> Result<()> {
        let _ = id;
        self.probe.propagation_ready()?;
        #[cfg(feature = "openresolv")]
        if self.kind() == BackendKind::Openresolv {
            let conf = openresolv::Config::read()?;
            if self.probe.root().join("error").try_exists()? {
                return Err(Error::ActivationFailed {
                    resource: id.clone(),
                    detail: "Openresolv reported a subscriber failure on withdrawal".into(),
                });
            }
            if previous.is_some() || conf.local_resolver() {
                self.verify_subscriber(id, &conf, &self.effective()?, previous, None)?;
            }
        }
        Ok(())
    }

    fn capabilities_now(&self) -> Result<Capabilities> {
        self.probe.check()?;
        #[cfg_attr(not(feature = "openresolv"), allow(unused_mut))]
        let mut caps = self.capabilities();
        #[cfg(feature = "openresolv")]
        if self.kind() == BackendKind::Openresolv {
            let conf = openresolv::Config::read()?;
            let subscriber = conf.local_resolver() && self.subscriber(&conf).is_ok();
            caps.exclusive = crate::Support::Conditional {
                available: !conf.overrides() && (!conf.local_resolver() || subscriber),
                requirement: "Openresolv without key policy overrides",
            };
            caps.split_dns = crate::Support::Conditional {
                available: subscriber,
                requirement: "live local dnsmasq or Unbound with verified Openresolv forwarding",
            };
            caps.routing_only = crate::Support::Conditional {
                available: subscriber && self.probe.no_search,
                requirement: "a verified subscriber and Openresolv private no-search support (-pp)",
            };
            caps.default_route = subscriber;
            caps.priority = true;
            if subscriber {
                caps.verification = Verification::ForwardingRules;
            }
        }
        Ok(caps)
    }

    fn verify(
        &self,
        id: &ResourceId,
        plan: &NormalizedConfig,
        #[cfg(feature = "openresolv")] previous: Option<&subscriber::Subscriber>,
    ) -> Result<Verification> {
        self.probe.propagation_ready()?;
        let live = self.effective()?;
        let failure = |detail: &str| Error::ActivationFailed {
            resource: id.clone(),
            detail: detail.to_owned(),
        };
        if !live.search.starts_with(&plan.search_domains) {
            return Err(failure(
                "the generated search list has different precedence",
            ));
        }
        #[cfg(feature = "openresolv")]
        if self.kind() == BackendKind::Openresolv {
            if self.probe.root().join("error").try_exists()? {
                return Err(failure("Openresolv reported a subscriber failure"));
            }
            let conf = openresolv::Config::read()?;
            if conf.overrides() {
                return Err(failure(
                    "administrator overrides prevent verifying native key policy",
                ));
            }
            if previous.is_some()
                || !plan.routing_domains.is_empty()
                || plan.default_route.is_some()
                || conf.local_resolver()
            {
                self.verify_subscriber(id, &conf, &live, previous, Some(plan))?;
                if plan.is_split_only()
                    && plan.search_domains.is_empty()
                    && plan.routing_domains.iter().any(|d| live.search.contains(d))
                {
                    return Err(failure("a routing-only suffix became a search domain"));
                }
                return Ok(Verification::ForwardingRules);
            }
        }
        // Native interface ordering and administrator head/tail records
        // decide the actual prefix. Membership somewhere in the list is not enough.
        if !live.nameservers.starts_with(&plan.nameservers)
            || ((live.rotate || plan.preference == crate::Preference::Exclusive)
                && live.nameservers != plan.nameservers)
        {
            return Err(failure(
                "registered upstreams did not win native resolver ordering",
            ));
        }
        Ok(Verification::ResolverOrder)
    }
}

impl Backend for Records {
    fn kind(&self) -> BackendKind {
        self.probe.kind
    }

    fn capabilities(&self) -> Capabilities {
        let mut caps = Capabilities::new(self.kind())
            .with_read(true)
            .with_global_dns(true)
            .with_search_domains(true)
            .with_watch(true)
            .with_resource_binding(ResourceBinding::PreflightOnly)
            .with_ownership_identity(OwnershipIdentity::Durable);
        caps.ownership = Ownership::Overlay;
        caps.verification = Verification::ResolverOrder;
        caps
    }

    fn current_capabilities(&self) -> Result<Capabilities> {
        self.capabilities_now()
    }

    fn ownership(&self, _: &ResourceId) -> Ownership {
        Ownership::Overlay
    }

    fn confirm_release(
        &self,
        target: &PlatformSnapshot,
        _: Option<&PlatformSnapshot>,
    ) -> Result<()> {
        if data(target)?.source.is_some() {
            return Ok(());
        }
        let id = &target.resource;
        // The source was already absent on entry. A prior
        // withdrawal may have removed it and then failed a hook, leaving
        // stale resolver output. Normal successful -d never needs this pass.
        self.probe.propagation_ready()?;
        let tag = self.tag(id)?;
        run(self.kind(), &self.probe.binary, &["-u"], None)?;
        if self.observe_record(tag)?.source.is_some() {
            return Err(Error::ExternalModification {
                resource: id.clone(),
                detail: "source reappeared during resolver regeneration".into(),
            });
        }
        self.released(
            id,
            #[cfg(feature = "openresolv")]
            None,
        )
    }

    fn validate_plan(&self, intent: &DnsConfig, caps: &Capabilities) -> Result<()> {
        let _ = caps;
        let plan = &intent.policy;
        self.probe.propagation_ready()?;
        if plan.nameservers.is_empty() || plan.nameservers.len() > 3 {
            return Err(Error::unsupported(
                self.kind(),
                "the native resolver requires one to three upstreams",
            ));
        }
        #[cfg(not(target_os = "linux"))]
        host::validate_resolver_limits(plan)?;
        #[cfg(feature = "openresolv")]
        if self.kind() == BackendKind::Openresolv {
            let conf = openresolv::Config::read()?;
            let unsupported = |message| Err(Error::unsupported(self.kind(), message));
            if conf.overrides() {
                return unsupported("Openresolv has administrator key-policy overrides");
            }
            if conf.local_resolver() && !caps.split_dns.available() {
                return unsupported("local resolver activation cannot be verified");
            }
            if plan.priority.is_some_and(|metric| metric > 9_999_999) {
                return unsupported("Openresolv metrics must fit the native seven-digit order");
            }
            if plan.default_route == Some(false) && !plan.is_split_only() {
                return unsupported("default_route(false) needs private routing domains");
            }
            if plan.is_split_only() && plan.preference == crate::Preference::Exclusive {
                return unsupported("private forwarding cannot exclude the fallback resolver");
            }
            if !plan.routing_domains.is_empty() {
                let domains = plan.routing_domains.iter().filter(|d| !d.is_root());
                let same = domains.clone().eq(plan.search_domains.iter());
                if !(same
                    || (plan.is_split_only()
                        && plan.search_domains.is_empty()
                        && self.probe.no_search))
                {
                    return unsupported(
                        "this Openresolv cannot represent those search and routing suffixes independently",
                    );
                }
                if !same {
                    let live = self.effective()?;
                    if domains.clone().any(|d| live.search.contains(d)) {
                        return unsupported("a routing-only domain is already a search domain");
                    }
                }
            }
            if conf.local_resolver() && plan.nameservers.iter().any(std::net::IpAddr::is_loopback) {
                return unsupported("a local subscriber cannot forward to a loopback upstream");
            }
        }
        Ok(())
    }

    fn plan(&self, _: &DnsConfig, lease: Uuid) -> Result<Plan> {
        resource(self.kind(), &self.owner, lease).map(Plan::single)
    }

    fn snapshot(&self, scope: &DnsScope) -> Result<DnsConfig> {
        if !matches!(scope, DnsScope::Global) {
            return Err(Error::unsupported(self.kind(), "records are system-wide"));
        }
        let live = self.effective()?;
        Ok(DnsConfig::from_parts(
            DnsScope::Global,
            live.nameservers,
            live.search,
            vec![],
            None,
        ))
    }

    fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>> {
        host::list_interfaces()
    }

    fn capture(&self, id: &ResourceId) -> Result<PlatformSnapshot> {
        let tag = self.tag(id)?;
        self.probe.check()?;
        Ok(self.platform(id, self.observe_record(tag)?))
    }

    fn check_vacant(&self, snapshot: &PlatformSnapshot) -> Result<()> {
        if data(snapshot)?.source.is_some() {
            return Err(Error::Conflict {
                resource: snapshot.resource.clone(),
                reason: ConflictReason::ResourceOccupied {
                    detail: "the generated source key already exists".into(),
                },
            });
        }
        Ok(())
    }

    fn may_rebase(&self, snapshot: &PlatformSnapshot) -> bool {
        data(snapshot).is_ok_and(|r| r.source.is_none())
    }

    fn apply_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        plan: &NormalizedConfig,
    ) -> MutationAttempt {
        let id = &identity.resource;
        let tag = match self.tag(id) {
            Ok(tag) => tag,
            Err(error) => return MutationAttempt::Rejected { error },
        };
        #[cfg(feature = "openresolv")]
        let previous = match self.before_write(plan) {
            Ok(subscriber) => subscriber,
            Err(error) => return MutationAttempt::Rejected { error },
        };
        let attempt = self.change(id, expected, Some(self.input(tag, plan)));
        #[cfg(feature = "openresolv")]
        if let MutationAttempt::Performed { produced } = attempt {
            if let Some(previous) = previous
                && let Err(error) = self.verify(id, plan, Some(&previous))
            {
                return MutationAttempt::Indeterminate { error, produced };
            }
            return MutationAttempt::Performed { produced };
        }
        attempt
    }

    fn restore_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        target: &PlatformSnapshot,
    ) -> MutationAttempt {
        let input = match data(target) {
            Ok(record) if target.resource == identity.resource && target.backend == self.kind() => {
                record.input().cloned()
            }
            _ => {
                return MutationAttempt::Rejected {
                    error: Error::JournalCorrupt("invalid source rollback target".into()),
                };
            }
        };
        let withdrawing = input.is_none();
        #[cfg(feature = "openresolv")]
        // A stopped resolver must not block withdrawal of a proven source.
        // Verify propagation separately before clearing the journal.
        let previous = if withdrawing && self.kind() == BackendKind::Openresolv {
            openresolv::Config::read()
                .ok()
                .filter(|conf| conf.local_resolver())
                .and_then(|conf| self.subscriber(&conf).ok())
        } else {
            None
        };
        match self.change(&identity.resource, expected, input) {
            MutationAttempt::Performed { produced } if withdrawing => {
                match self.released(
                    &identity.resource,
                    #[cfg(feature = "openresolv")]
                    previous.as_ref(),
                ) {
                    Ok(()) => MutationAttempt::Performed { produced },
                    Err(error) => MutationAttempt::Indeterminate { error, produced },
                }
            }
            attempt => attempt,
        }
    }

    fn equivalent(&self, a: &PlatformSnapshot, b: &PlatformSnapshot) -> bool {
        a.resource == b.resource
            && matches!((data(a), data(b)), (Ok(a), Ok(b)) if a.input() == b.input())
    }

    fn proves_current(&self, proof: &PlatformSnapshot, current: &PlatformSnapshot) -> bool {
        proof == current
    }

    fn matches_desired(&self, current: &PlatformSnapshot, plan: &NormalizedConfig) -> bool {
        let Ok(tag) = self.tag(&current.resource) else {
            return false;
        };
        data(current)
            .ok()
            .and_then(RecordSnapshot::input)
            .is_some_and(|input| self.matches_input(&self.input(tag, plan), input))
    }

    fn activation(
        &self,
        previous: &PlatformSnapshot,
        plan: &NormalizedConfig,
    ) -> Result<Verification> {
        self.verify(
            &previous.resource,
            plan,
            #[cfg(feature = "openresolv")]
            None,
        )
    }

    fn start_watch(&self, callback: WatchCallback) -> Result<WatchHandle> {
        let root = self.probe.root();
        let mut directories = vec![root.to_owned(), self.probe.keys.clone()];
        let mut monitored = vec![
            self.probe.path.clone(),
            root.join("resolv.conf"),
            root.join("postponed-update"),
            root.join("enable-updates"),
            root.join("error"),
            PathBuf::from("/etc/resolvconf.conf"),
            PathBuf::from("/etc/resolvconf/interface-order"),
        ];
        for name in ["metrics", "private", "exclusive", "nosearch", "deprecated"] {
            let dir = root.join(name);
            if self.kind() == BackendKind::Openresolv {
                directories.push(dir.clone());
            }
            monitored.push(dir);
        }
        #[cfg(feature = "openresolv")]
        if self.kind() == BackendKind::Openresolv {
            let conf = openresolv::Config::read()?;
            for name in [
                "dnsmasq_conf",
                "dnsmasq_resolv",
                "unbound_conf",
                "dnsmasq_pid",
                "unbound_pid",
            ] {
                if let Some(path) = conf.get(name) {
                    monitored.push(PathBuf::from(path));
                }
            }
        }
        directories.extend(
            monitored
                .iter()
                .filter_map(|p| p.parent())
                .filter(|p| p.is_dir())
                .map(Path::to_owned),
        );
        directories.sort();
        directories.dedup();
        let keys = self.probe.keys.clone();
        let aggregate = ResourceId::new(format!(
            "{}:{}:aggregate",
            std::env::consts::OS,
            self.kind()
        ))?;
        let id = aggregate.clone();
        let prefix = format!("{}:{}:", std::env::consts::OS, self.kind());
        let map = Arc::new(move |path: &Path| {
            let file = path.file_name()?.to_str()?;
            if let Some(tag) = file
                .split(' ')
                .next_back()
                .filter(|tag| tag.starts_with("tun0.osdns-"))
            {
                return ResourceId::new(format!("{prefix}{tag}")).ok();
            }
            (path.parent() == Some(keys.as_path()) || monitored.iter().any(|p| p == path))
                .then(|| id.clone())
        });
        super::watch_directories(
            self.kind(),
            &directories,
            map,
            Arc::new(move |event| {
                if event.resource() == Some(&aggregate) {
                    callback(&DnsEvent::EffectiveConfigurationChanged);
                } else {
                    callback(event);
                }
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_keys_are_unique_and_cannot_cross_owners() {
        let id = Uuid::new_v4();
        let tag = key("io.a", id);
        assert!(tag.starts_with("tun0.osdns-"));
        assert_ne!(tag, key("io.b", id));
        assert_ne!(tag, key("io.a", Uuid::new_v4()));
        assert!(
            tag.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        );
    }

    #[test]
    fn classic_never_receives_openresolv_flags() {
        assert_eq!(
            Flags::default().arguments("tun.osdns", "0"),
            ["-a", "tun.osdns"]
        );
        let private = Flags {
            metric: Some(0),
            private: true,
            no_search: true,
            exclusive: false,
        };
        assert_eq!(
            private.arguments("key", "0"),
            ["-m", "0", "-p", "-p", "-a", "key"]
        );
    }
}
