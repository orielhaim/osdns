# osdns

[![badge](https://shieldcn.dev/crates/osdns.svg)](https://crates.io/crates/osdns)
[![badge](https://shieldcn.dev/badge/Read%20the%20Docs-abcde3.svg?variant=ghost&logo=readthedocs)](https://docs.rs/osdns)

[![osdns banner image](https://github.com/orielhaim/osdns/blob/master/docs/banner.png?raw=true)](https://github.com/orielhaim/osdns)

Transactional control of operating-system DNS configuration.

`osdns` provides a Rust API for reading, applying, watching, reconciling, and restoring host DNS configuration on Linux, FreeBSD, NetBSD, Windows, and macOS.

It is intended for VPNs, mesh networks, local DNS proxies, tunnels, security agents, and other software that needs to modify the host resolver without taking ownership of unrelated system state.

`osdns` is not a DNS resolver, DNS server, or DNS protocol implementation.

## Principle

DNS configuration is shared mutable state. DHCP clients, NetworkManager, systemd-resolved, VPNs, administrators, MDM software, and other processes may modify it while an application is running.

`osdns` therefore treats DNS changes as owned transactions rather than plain setter calls.

A mutation is:

1. locked per resource;
2. captured;
3. journaled;
4. applied;
5. read back and verified;
6. restored only while ownership can still be established.

If another actor changes the resource, `osdns` does not blindly restore an old snapshot. The exact proof and race guarantees are backend-specific: inspect `Capabilities::ownership_identity`, `mutation_guard`, and `resource_binding`. `BestEffort` ownership may not detect an equivalent rewrite, and `PreflightOnly` binding means the native API leaves a final selector-reuse race after the last identity check.

## Supported platforms

| Platform | Backend                   | DNS                     | Split DNS         | Watching                           |
| -------- | ------------------------- | ----------------------- | ----------------- | ---------------------------------- |
| Linux    | systemd-resolved          | per-link                | routing domains   | D-Bus                              |
| Linux    | NetworkManager            | per-interface           | backend-dependent | D-Bus                              |
| Linux    | Openresolv (`resolvconf`) | global source record    | no                | state-directory events             |
| Linux    | `/etc/resolv.conf`        | global                  | no                | inotify                            |
| FreeBSD  | Openresolv (`resolvconf`) | global source record    | no                | kqueue via `notify`                |
| FreeBSD  | `/etc/resolv.conf`        | global, unmanaged only  | no                | kqueue via `notify`                |
| NetBSD   | Openresolv (`resolvconf`) | global source record    | no                | kqueue via `notify`                |
| NetBSD   | `/etc/resolv.conf`        | global, unmanaged only  | no                | kqueue via `notify`                |
| Windows  | IP Helper                 | per-interface IPv4/IPv6 | NRPT              | IP Helper + registry notifications |
| macOS    | SystemConfiguration       | per-service             | `/etc/resolver`   | SCDynamicStore + FSEvents          |

Backend selection is based on live DNS ownership, not on installed programs. The `BackendKind::Resolvconf` backend is specifically Openresolv's `resolvconf(8)` implementation; it requires Openresolv 3.12 or newer, parses and verifies the Openresolv version and key store before use, and rejects passthrough mode. Classic Debian `resolvconf` is rejected rather than treated as compatible. On BSD, an exact Openresolv signature in `/etc/resolv.conf` is also required before osdns will use the backend. The key store must be identifiable through its standard state directories; custom `state_dir` layouts and complex or ambiguous `resolvconf.conf` shell syntax fail closed because osdns never sources that file.

Openresolv records feed one libc-global resolver. They are not per-interface routes, so `per_interface_dns` and `split_dns` are false. BSD interface enumeration is informational; `DnsScope::Interface` is unsupported. `snapshot(Global)` reports the effective generated libc resolver state, including contributions from all Openresolv records; the owner-tagged source record remains private transaction state. The active libc file must contain the requested values after apply; changes to that file or another Openresolv record are treated as global external changes. FreeBSD and NetBSD libc limits of three nameservers and six search domains are checked before mutation; the search-list limit is 256 characters on FreeBSD and 1024 on NetBSD.

Direct BSD `/etc/resolv.conf` mutation is limited to an unmanaged, single-link regular file. Symlinks, generated files, hard links, file flags, ACLs, and extended attributes are refused rather than stripped or replaced unsafely. Linux direct mutation preserves the captured mode and owner, and refuses hard links and extended attributes it cannot preserve. Neither direct backend provides atomic comparison against concurrent privileged edits.

systemd-resolved preserves custom DNS server ports and TLS names in its native
snapshots. NetworkManager preserves extended `dns-data` entries. If a current
server list cannot be represented as IP addresses alone, `snapshot()` returns
`Error::Unsupported`; transactions can still preserve and restore those native
settings. Older systemd-resolved journals that could have omitted port and TLS
name data are retained when safe recovery cannot be established.

Platform capabilities are exposed at runtime through `DnsManager::capabilities()`.

Existing Windows NRPT rules keep their namespace, owner marker and policy fields
fixed. An update publishes only the server-list registry value, avoiding mixed
old/new fields across a process crash. Registry errors remain indeterminate;
recovery never adopts an unverified Prepared update merely because DNS values
match the desired configuration. This does not promise power-loss durability,
atomic DNS-client activation, or atomic updates across several rules/interfaces.
Concurrent registry writers can still race the preflight check.

On macOS, scoped resolver creation uses exclusive rename so an entry appearing
before publication is preserved. Replacement and deletion of an existing file
still have a final comparison-to-rename/unlink race with another privileged writer.
The backend advertises `Unconditional` mutation and `PreflightOnly` resource binding.

## Usage

```toml
[dependencies]
osdns = "0.3"
```

Create a manager with an application-specific owner identifier:

```rust
use osdns::{DnsManager, DnsScope, InterfaceSelector};

fn main() -> osdns::Result<()> {
    let dns = DnsManager::builder()
        .owner("io.example.agent")
        .build()?;

    let caps = dns.capabilities()?;

    println!("backend: {}", caps.backend);

    let scope = if caps.per_interface_dns {
        DnsScope::Interface(InterfaceSelector::Default)
    } else {
        DnsScope::Global
    };
    let current = dns.snapshot(&scope)?;

    println!("{current:?}");

    Ok(())
}
```

### Apply DNS configuration

```rust
use osdns::{
    DnsConfig,
    DnsManager,
    DnsScope,
    InterfaceSelector,
};

fn main() -> osdns::Result<()> {
    let dns = DnsManager::builder()
        .owner("io.example.agent")
        .build()?;

    let caps = dns.capabilities()?;
    let scope = if caps.per_interface_dns {
        DnsScope::Interface(InterfaceSelector::Default)
    } else {
        DnsScope::Global
    };
    let config = DnsConfig::builder(scope)
    .nameserver("1.1.1.1".parse().unwrap())
    .build()?;

    dns.validate(&config)?;

    let lease = dns.apply(&config)?;

    // The DNS configuration remains owned by this lease.

    lease.restore()?;

    Ok(())
}
```

`apply()` returns a `Lease`. The lease owns every OS resource modified by that operation and holds the corresponding inter-process locks for its lifetime.

`restore()` is explicit and is the preferred way to release a lease.

Dropping a lease performs best-effort restoration, but correctness does not depend on `Drop`.

## Split DNS

Routing domains are part of the platform-neutral configuration model:

```rust
let config = DnsConfig::builder(DnsScope::Interface(
    InterfaceSelector::Default,
))
.nameserver("100.64.0.53".parse()?)
.routing_domain("corp.example")
.routing_domain("internal.example")
.build()?;
```

The exact mechanism depends on the active backend:

- systemd-resolved routing domains on Linux;
- NetworkManager DNS routing where supported;
- NRPT rules on Windows;
- scoped `/etc/resolver/<domain>` resolvers on macOS.

Openresolv's private-key mode is not exposed as split DNS. It requires a separately configured local resolver and does not change the semantics of libc's global resolver.

Unsupported configurations are rejected before mutation.

## Restoring safely

Consider the following sequence:

```text
original:   1.1.1.1
osdns:      127.0.0.1
external:   9.9.9.9
```

A naive DNS manager may restore `1.1.1.1` and destroy the external change.

`osdns` compares the current state with the exact state applied by the lease.

If the current state is no longer ours, restoration fails with `Error::ExternalModification` and does not modify the resource.

```rust
match lease.restore() {
    Ok(()) => {}

    Err(failure) if failure.error.is_external_modification() => {
        // The machine has been changed by another actor.
        //
        // Keep the lease to retry restoration, or abandon our ownership
        // claim and leave the external state untouched.
        failure.lease.abandon()?;
    }

    Err(failure) => return Err(failure.error),
}
```

## Crash recovery

Journal files and resource locks use `private-fs` directory capabilities. Journal
publication and removal request full durability through retained directory handles.
DNS files under system directories use their backend-specific metadata and ownership
rules; they are not private application files.

The transaction order is:

```text
capture
  ↓
write Prepared
  ↓
fsync
  ↓
apply
  ↓
read back
  ↓
verify
  ↓
write Applied
  ↓
fsync
```

A process crash may release an OS lock without removing its journal.

Stale transactions can be inspected and recovered with:

```rust
let outcomes = dns.recover_stale()?;

for outcome in outcomes {
    println!("{outcome:?}");
}
```

Recovery never guesses ownership.

If current state no longer matches either side of a recorded transaction, the resource is reported as an external conflict and left untouched.

Unknown or corrupt journal formats fail closed. Only schema 4 is accepted.
Restore or explicitly abandon old journals using the version that wrote them
before upgrading; incompatible state is retained and never silently ignored.
Recovery processes only the manager's application owner tag. A different tag is
reported as `ForeignOwner`; it is not an operating-system authorization boundary.

If an Applied write fails after verification, the live lease retains its proof
and retries finalization. A crash before finalization may require manual conflict
resolution because recovery cannot use volatile proof.

If an Enforce rebase cannot durably roll back an ambiguous journal publication,
`Lease::pending_durability()` reports the resource. Further mutation waits for the
previous journal record to be durably repaired; successful terminal cleanup can
also resolve it. The reconciler keeps retrying with its normal backoff.

## External changes

Two conflict policies are available.

### Cooperative

The default.

```rust
use osdns::ConflictPolicy;

let dns = DnsManager::builder()
    .owner("io.example.agent")
    .conflict_policy(ConflictPolicy::Cooperative)
    .build()?;
```

External modifications are never automatically overwritten.

### Enforce

For software such as active VPN, mesh, and tunnel agents:

```rust
let dns = DnsManager::builder()
    .owner("io.example.agent")
    .conflict_policy(ConflictPolicy::Enforce)
    .build()?;
```

When an Enforce lease is active, external changes to resources owned by that
lease are reconciled. Public [`watch()`](#watching) subscriptions are optional
observability hooks and are not required for Enforce.

The reconciler:

- waits for stable authoritative state;
- coalesces repeated events;
- distinguishes our own changes from external changes by read-back;
- rebases the lease onto the new external state;
- reapplies the desired overlay transactionally;
- updates the durable journal;
- uses bounded retries and a feedback-loop circuit breaker.

Restoring a rebased lease returns to the new external base, not the state that existed when the original lease was created.

The first active Enforce lease starts internal observation automatically; the
last lease ending stops it.

## Watching

```rust
use std::sync::Arc;

let watch = dns.watch(Arc::new(|event| {
    println!("{event:?}");
}))?;

// ...

watch.stop();
```

Watchers use native platform notifications.

`osdns` does not poll DNS configuration.

Public events are coalesced and checked against authoritative state on a worker.
Only notifications received during or shortly after a verified mutation can be
suppressed. Backends that compare DNS values alone cannot distinguish a concurrent
equivalent rewrite from the mutation's own notification.
`WatchHandle::is_active()` reports interruption, including incomplete D-Bus
recovery. The Linux D-Bus watches retry automatically. Enforce resubscribes
to stopped watches with backoff and rescans active resources.
`observation_health()` and `pending_reconciliation()` expose internal Enforce health.
Transient errors continue scheduled retries rather than abandoning enforcement.

## Updating a lease

A live lease can change its desired configuration without releasing ownership:

```rust
let lease = dns.apply(&first)?;

lease.update(&second)?;

lease.restore()?;
```

An update cannot silently change the set of OS resources owned by the lease.

## Capabilities

Platform behavior is not artificially flattened.

```rust
let caps = dns.capabilities()?;

if caps.split_dns {
    // routing domains are available on this backend
}
```

Available capability fields include:

```text
read
global_dns
per_interface_dns
search_domains
split_dns
default_route
watch
cache_flush
mutation_guard
ownership_identity
resource_binding
```

Applications should use capabilities when behavior depends on a platform-specific facility.

## Privileges

Changing system DNS usually requires elevated privileges.

`osdns` never attempts privilege escalation.

Insufficient permissions are returned as:

```rust
Error::RequiresPrivilege(...)
```

The caller is responsible for running the process with the appropriate OS privileges.

## Runtime

`osdns` has no async runtime dependency.

It does not require Tokio or async-std.

Configuration changes are control-plane operations. Native blocking APIs are used where appropriate; native watcher threads are started for public watch subscriptions and for the internal observation required by active Enforce leases.

Primary backends use native APIs directly. The Openresolv backend invokes its
`resolvconf(8)` utility directly after verifying the implementation, live
ownership, and key store; it never evaluates `/etc/resolvconf.conf` itself.

## Features

The default feature set is empty.

```toml
osdns = { version = "0.3", features = ["tracing"] }
```

### `tracing`

Enables integration with the `tracing` ecosystem.

### `test-util`

Exposes the in-memory backend and fault-injection utilities used to test applications built on `osdns`.

It is intended for tests, not production builds.

## MSRV

The minimum supported Rust version is:

```text
1.95
```

## Safety

Platform FFI is isolated in platform-specific modules.

The crate enables:

```rust
#![deny(unsafe_op_in_unsafe_fn)]
```

Unsafe operations require explicit safety justification.

DNS configuration alone is not a DNS leak-prevention mechanism. Applications that require enforced traffic isolation must separately control routing and firewall policy.

## License

Licensed under either of:

- Apache License, Version 2.0
- MIT License

at your option.
