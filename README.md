# osdns

[![badge](https://shieldcn.dev/crates/osdns.svg)](https://crates.io/crates/osdns)
[![badge](https://shieldcn.dev/badge/Read%20the%20Docs-abcde3.svg?variant=ghost&logo=readthedocs)](https://docs.rs/osdns)

[![osdns banner image](https://github.com/orielhaim/osdns/blob/master/docs/banner.png?raw=true)](https://github.com/orielhaim/osdns)

Rust DNS configuration for Linux, macOS, Windows, FreeBSD and NetBSD. Give
`osdns` a resolver policy and hold the returned lease for as long as the
policy should apply. The library tracks what it installed and checks what
still belongs to the lease before releasing it.

**DNS configuration cannot guarantee traffic isolation.** More-specific or
scoped rules, fallback, caches, other VPNs and applications with their own DNS
clients can send queries elsewhere. A VPN that must block such traffic needs
separate routing and firewall controls, including during startup and outages.

## Start here

```toml
[dependencies]
osdns = "0.4"
```

Rust 1.95 or newer is required. The 0.4.0 worktree is unreleased. Use a path
dependency to try it locally. Configuration calls are synchronous. Mutations
usually require elevated privileges and the library never elevates itself.

```rust
use osdns::{ConflictPolicy, DnsConfig, DnsManager, LeaseStatus};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manager = DnsManager::builder()
        .owner("io.example.vpn")
        .conflict_policy(ConflictPolicy::Enforce)
        .build()?;

    let caps = manager.capabilities()?;
    let policy = DnsConfig::builder(caps.default_scope())
        .nameserver("192.0.2.53".parse()?)
        .build()?;
    manager.validate(&policy)?;

    let lease = manager.apply(&policy)?;
    match lease.status() {
        LeaseStatus::Installed(evidence) => println!("Verified {evidence:?}"),
        other => eprintln!("Check the resolver before continuing. {other:?}"),
    }
    // Keep the lease here while the tunnel is in use.
    lease.restore()?;
    Ok(())
}
```

The addresses in the examples are for documentation. Use a reachable DNS
server when testing. Run `cargo run --example basic` without arguments to
inspect the current configuration. See [examples](examples/) for opt-in
mutations and subscription handling.

## Express a policy

- `caps.default_scope()` chooses a system-wide policy where supported. Elsewhere
  it follows the default interface. Use `DnsScope::Interface` with a name to
  follow a specific interface or an index to pin an incarnation. Ambiguous
  default routes require an explicit choice.
- `routing_domain("corp.example")` selects the upstreams for that suffix.
  `search_domain("corp.example")` also requests expansion of short names.
  A nonempty routing list without a root or explicit default is split-only.
  On several native resolvers searchable domains participate in routing too.
- Use `default_route(true)` to combine default and suffix routing on a
  backend with an explicit default switch. A root routing domain `"."` is
  a catch-all on supporting backends. On resolved, omitting the switch keeps
  the link's current default participation except for split-only requests.
- `Preference::Preferred` is the default. `Preference::Exclusive` requires
  support for excluding competing resolver inputs. `priority(n)` requests a
  native numeric order, with lower numbers preferred among numbered inputs.
- One policy has one ordered list of IP addresses. `apply_all(&policies)`
  returns independent leases for different server lists where their resources
  can coexist. If a later installation fails it attempts cleanup in reverse
  order. A batch and a change of targets can both have visible intermediate states.

```rust
use osdns::{DnsConfig, DnsManager, Lease};

fn install_internal(manager: &DnsManager) -> osdns::Result<Lease> {
    let caps = manager.capabilities()?;
    let policy = DnsConfig::builder(caps.default_scope())
        .nameserver("2001:db8::53".parse().unwrap())
        .routing_domain("corp.example")
        .build()?;
    manager.validate(&policy)?;
    manager.apply(&policy)
}
```

Check `caps.split_dns` and `caps.routing_only` separately. A `Support` value
can be `Native`, `Unsupported` or `Conditional { available, requirement }`.
Use `.available()` for the last probe and `manager.validate(&policy)` for the
whole combination. The host can change between validation and installation.

## Choose a backend

Defaults include all native backends for the build target. To build only the
Debian and Openresolv backends on Linux, use

```toml
[dependencies]
osdns = { version = "0.4", default-features = false, features = ["debian-resolvconf", "openresolv"] }
```

| Cargo feature | Target and native resource | Split DNS | Ownership and verification |
| --- | --- | --- | --- |
| `systemd-resolved` | Linux, per-link D-Bus settings | Routing and search domains | Shared link fields, native read-back |
| `network-manager` | Linux, applied connection | With the resolved or dnsmasq plugin | Shared settings, version-guarded Reapply |
| `debian-resolvconf` | Linux, classic source record | Unsupported | Independent record, generated resolver order |
| `openresolv` | Linux and BSD, native source record | Verified local dnsmasq or Unbound on Linux | Independent record, resolver order or forwarding rules |
| `resolv-conf` | Linux and BSD, unmanaged `/etc/resolv.conf` | Unsupported | Shared file, contents and file identity |
| `macos` | SystemConfiguration synthetic services | Supplemental match domains | Session lifetime and unscoped resolver order. Named services use shared fields |
| `windows` | IP Helper adapter fields and NRPT | Namespace rules | Shared per-family fields and independent registry rules, native read-back |

`tracing` enables diagnostic events. `test-util` exposes the in-memory
backend and fault injection. Neither is enabled by default. A Linux build
without both D-Bus backends omits zbus, zruntime and Netlink. Applications
need no external executor. A build with no applicable backend can still use
the policy types.

`DnsManager::builder().backend(BackendSelection::Require(kind))` restricts
selection. `Prefer(kind)` allows autodetection when the preference is unsuitable.
`Auto` follows the active resolver owner. `BackendKind::is_compiled()` only
describes the build. An excluded required backend yields `BackendNotCompiled`.
Unknown managers, managed symlinks and unverified resolvconf implementations
block direct file writes. A manager never silently changes backend underneath a
lease. Rediscover after a lasting change of resolver manager.

### Native constraints

**Linux D-Bus.** When NetworkManager feeds systemd-resolved, automatic
selection prefers NetworkManager because it can republish every managed
link. For an unmanaged tunnel use `Require(BackendKind::SystemdResolved)`
when resolved is the active resolver. Competing IPv4 and IPv6 defaults,
unresolved multipath and missing main-table defaults require a specific link.
A NetworkManager split policy needs a split-capable DNS plugin. When using
resolved, osdns also checks the propagated servers and domains and rejects a
private link that resolved still treats as a DNS default. Native settings can
disappear during a daemon restart. Enforce repairs eligible links after the
event, leaving a window in which the system can select other resolvers.

**Debian classic resolvconf.** Each lease registers a unique `tun0.osdns-…`
source using `-a` and withdraws it using `-d`. The system's `interface-order`,
head and tail inputs decide precedence. osdns leaves them alone and checks the
generated nameserver and search prefixes. Disabled or postponed updates,
conflicting rotation and failed hooks can make registration ineffective.
Debian has no osdns metric, private or exclusive mode.

**Openresolv.** The standard key store and generated resolver signature must
agree with the configured output. The supported range is 3.12 and newer in
the 3.x series, plus the verified FreeBSD base-system 3.9.2 layout. Ambiguous
shell configuration, redirected state and passthrough mode are refused.
A private record requires a verified loopback path, a live subscriber and
matching generated rules. With `-p`, request the same ordered routing and
search suffixes. A verified `-pp` installation also supports routing-only
private records. `-x` excludes other inputs for a default policy. An explicit
`-m` metric may rank below unnumbered records. The library neither installs
nor reconfigures a forwarding daemon. BIND and unverified subscribers do
not advertise split support.

**macOS.** Global and default-interface policies create one or two synthetic
`State:/Network/Service/<UUID>/DNS` keys without choosing a physical uplink.
A temporary key is created exclusively, updated through its owning session and
released by closing that session. An ordinary privileged writer can detach a
key. A surviving foreign key is reported and left intact. Search and
routing-only groups have separate lifetimes. Named physical services accept
servers and search domains. Switching between a session and shared service
settings requires a separate lease. Numeric selectors are unsupported. There is no
`/etc/resolver` fallback or Network Extension entitlement requirement.
Live configd and resolver behavior still needs validation on a disposable Mac.

**Windows.** A split-only policy leaves adapter nameservers intact. Search
lists and ordinary servers are separate IPv4 and IPv6 resources. NRPT rules
are machine-wide and can interact with Group Policy. A disabled adapter
may keep its settings. Recovery retains ambiguous claims for another pass
after the adapter is re-enabled.

**BSD.** Only global policies are supported. Native libc nameserver and
search limits are checked. A process can continue using its cached resolver
configuration after a change.

## Lifetime, observation and recovery

1. Give each application a stable owner ID and keep its state directory across
   restarts. Call `manager.recover_stale()?` at startup and inspect each
   `RecoveryOutcome`. A successful scan may contain busy, foreign, ambiguous,
   failed or conflicting records.
2. `apply` plans the native resources. Inspect `lease.ownership(&resource)` for
   each entry in `lease.resources()`. Session keys require no journal. Persistent
   overlays record evidence for removal. Shared mutations also record the exact
   fields or file that must be restored.
3. `lease.update(&next)` keeps the lease ID. Use `lease.intent()` to read the
   accepted policy. `UpdatePending` and `CleanupPending` mean the replacement
   verified and publication or cleanup needs another attempt. Keep the lease,
   inspect `pending_durability()` and call `refresh()`. An initial installation
   can also retain unpublished evidence. Check it before relying on crash recovery.
4. `lease.status()` separates `Installed(Verification)`, `Conflict`, `Degraded`
   and `Indeterminate`. Installed describes configuration evidence. A
   `manager.snapshot(&scope)` reads public settings, which may be an aggregate
   containing only a loopback address. `ActivationFailed` means the configured
  policy could not be verified on the resolver path. A failed installation
  attempts to undo changes it can still attribute to itself.
5. `lease.restore()` attempts explicit cleanup. A `LeaseFailure` carries the
   error and the remaining lease for retry. Dropping a lease attempts cleanup
   once. `abandon()` gives up durable claims and may leave persistent DNS changes
   in place. Session keys always close. Use `abandon_journal` only after an
   independent decision to leave the current state untouched.

`ConflictPolicy::Cooperative` is the default. It reports contested state and
lets the caller request replanning with `refresh()`. `Enforce` subscribes while
leases are active and can rebase shared settings on stable external changes.
It refuses to take over a foreign source or rule. `observation_health()` and
`pending_reconciliation()` expose interruptions and queued work. A public
`watch` is independent. Keep callbacks short and hand events to another thread.
The subscription stops on drop. Check `is_active()` after an interruption.

Durable state defaults to `/var/lib/osdns` on Linux and BSD,
`/Library/Application Support/osdns` on macOS and `ProgramData\osdns` on
Windows. Custom journal paths do not change machine-wide resource locks.
Insecure storage is rejected. Some native APIs offer only a check followed by
an unconditional write. An identical external rewrite may be indistinguishable
on those APIs. See the capability fields for binding and mutation guarantees.

**Upgrading from 0.3 or earlier** requires resolving existing claims with the
version that wrote them before switching binaries. Stop old agents, release
active leases and run their recovery path. Version 0.4 accepts schema 5 only.
It preserves incompatible journals and refuses to use them as ownership proof.

## Development

Install [cargo-nextest](https://nexte.st/docs/installation/pre-built-binaries/)
0.9.145 or newer. Run `cargo nextest run --workspace --locked` for routine
tests. Append `--all-features` to include optional features. Run
`cargo test --doc --workspace --locked` separately for the rustdoc examples.

Privileged DNS tests require isolated guests or namespaces. See the
[architecture and upstream findings](docs/architecture.md),
[validation and lab guide](docs/validation.md) and [changelog](CHANGELOG.md).

Licensed under either [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE) at
your option.
