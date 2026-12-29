# DNS leases in 0.4

Start with the [public API](../README.md). [Validation](validation.md) describes
the actual operating systems tested and the experiments still needed. This
document records why a policy maps to different native resources on each host.

## A policy outlives its current binding

A `DnsConfig` describes a scope, an ordered server list, routing and search
suffixes, default participation, preference and optional numeric priority.
Suffixes are normalized once. The root denotes all names. Search expansion
and suffix routing can overlap. Some resolvers always route search suffixes.
Validation rejects combinations that would silently add search behavior.

The manager selects a single host backend. A compiled backend can still be
unsuitable for the active resolver path. Capabilities describe the latest
environment probe. Planning accounts for the complete request, including the
target's restrictions. A manager whose upstream owner or operating mode has
changed reports the interruption. Reconstruct it to make a new selection.

Each lease has a stable UUID and the accepted intent. Its resource list can
change. A default or named selector can resolve to a new native object. An
explicit index pins the original incarnation. Independent policies can coexist
when their native resources and precedence permit it. `apply_all` rechecks
earlier leases after installing the last one because even two independent
sources can displace one another. Failure triggers reverse-order cleanup.

| Ownership | Native examples | Evidence and release |
| --- | --- | --- |
| Session | Synthetic SystemConfiguration services | Exclusive add and owner-session updates. Close the native session. No persistent transaction. |
| Overlay | resolvconf source, Windows NRPT rule | Unique name, verified absence, tagged contents and native identity. Withdraw the owned record. |
| Shared | D-Bus link, physical Mac service, adapter field, unmanaged file | Capture what can be changed, compare again at mutation, restore only with evidence for that incarnation. |

An intact overlay can lose resolver precedence. A changed DHCP source can
also leave the overlay and its precedence intact. `Lease::status` checks
ownership and activation separately. `Installed` reports the evidence actually
available, from native field read-back through resolver order to forwarding
rules. None of these proves delivery of a query. A synthetic suffix can win
its exact match and still lose to a more-specific rule for a child zone.

## Mutations and crash boundaries

The backend returns a native session or persistent targets. The transaction
code only handles the latter. Resource IDs identify selectors in a machine-wide
lock namespace. An incarnation identifies a particular object at the selector.
Different journal directories still contend on the same resource. The process
registry closes same-process races. Explicit unlock on the acquiring process
also handles a duplicated file description lingering across fork and exec.

1. Lock targets in deterministic order. Re-read stale claims under their lock.
   Observe the identity and relevant state together. Refuse a foreign record
   even when its DNS values match.
2. Publish a prepared journal before a durable mutation. The backend checks
   its native binding again. A rejection, a performed write with evidence and
   an operation with an uncertain outcome need different rollback decisions.
3. Verify the resulting resource and any observable activation. Publish applied
   evidence. If publication fails after verification the live lease can retain
   stronger evidence than the disk journal. Inspect `pending_durability()`.
4. Acquire and verify replacement bindings before retiring old ones when the
   OS allows both to exist. Acquisition of extra locks cannot deadlock two
   leases exchanging targets. A proven replacement at the same selector
   invalidates the old incarnation. Never copy that object's original fields
   onto its successor.
5. If installation and compensation both fail, the previous intent stands.
   The lease keeps unfinished targets, locks and live evidence for retry,
   including a replacement at the same selector. Once native release is
   verified, only journal removal can remain for that target.
   `UpdatePending` and `CleanupPending` mean the new intent was accepted.
   Retry publication or cleanup with `refresh`. A failed explicit restore
   returns the remaining lease. Drop is best effort.

Recovery checks schema, filename, owner, backend, unique claims and the native
identity. It can clear already-released or definitively obsolete claims.
It can compensate verified applied state, including backend-issued evidence
retained after a partial operation. A prepared request or coincidentally
matching desired servers alone never authorizes restoration. Ambiguous and
externally changed resources retain their records. A persistent overlay's
before image is absence. Its release exposes **current** system inputs.

Schema 5 has no automatic migration. Run the previous binary's recovery before
upgrading. Unrecognized journals block writes and are preserved, including
when a new policy would otherwise use only a native session. The library
cannot discover a journal hidden in a different, unconfigured directory.

## Observation and reconciliation

Public observation has its own lifetime. Enforce starts internal observation
for active leases and stops it when the last lease ends. Weak registrations
avoid keeping leases alive. Callbacks signal work and return. Reconciliation
serializes changes to the same lease and remembers events arriving during a
pass. Repeated local write notifications coalesce. A healthy pass reads and
checks without rewriting the resource.

Topology invalidations trigger planning from intent. Proven identity loss can
advance a retry. A contested shared value must stabilize before rebasing.
A foreign overlay is never rebased. Failed passes use bounded backoff and a
cooldown under repeated changes. Interrupted observation requires a new
subscription and resynchronization. An unobservable interval can lose queries
even when recovery succeeds. Cooperative callers can inspect status and
request a fresh plan themselves.

## macOS

[DefGuard's feedback](https://github.com/DefGuard/defguard/issues/3712#issuecomment-8159768290)
identified a VPN hazard in pinning the initial primary service. Broadly
editing services also means tracking changes to other actors' settings, as
illustrated by [wireguard-rs](https://github.com/DefGuard/wireguard-rs/blob/main/src/dns.rs),
[wg-quick](https://github.com/WireGuard/wireguard-tools/blob/master/src/wg-quick/darwin.bash)
and [Mullvad](https://github.com/mullvad/mullvadvpn-app/blob/main/talpid-dns/src/macos.rs).
The [Tailscale daemon](https://github.com/tailscale/tailscale/blob/b3c6c81757947c70eb17104a2c5403dfbf3580a5/net/dns/manager_darwin.go)
and its [tests](https://github.com/tailscale/tailscale/blob/b3c6c81757947c70eb17104a2c5403dfbf3580a5/net/dns/manager_darwin_test.go)
show how a supplemental service avoids choosing a physical link.

Global and default-interface leases create one or two
`State:/Network/Service/<UUID>/DNS` entries. The first carries routing-only
domains, including an empty string for a catch-all. The second carries
searchable suffixes. Both accept IPv4 and IPv6 servers. Apple processes
`SupplementalMatchDomainsNoSearch` for a whole dictionary, hence the two
groups. `SupplementalMatchOrders` supplies one positive signed integer per
match. The default is 100000. IPMonitor can strip ordinary `SearchOrder` and
`SearchDomains` from supplemental-only services lacking active IP protocols.
See [IPMonitor](https://github.com/apple-oss-distributions/configd/blob/585b7f2fca293f4642d21d15c5daf187f63c4796/Plugins/IPMonitor/ip_plugin.c),
[resolver construction](https://github.com/apple-oss-distributions/configd/blob/585b7f2fca293f4642d21d15c5daf187f63c4796/Plugins/IPMonitor/dns-configuration.c)
and the [schema](https://github.com/apple-oss-distributions/configd/blob/585b7f2fca293f4642d21d15c5daf187f63c4796/SystemConfiguration.fproj/SCSchemaDefinitions.h).

One worker confines the Core Foundation handles for a lease. Each group has
its own [session-key store](https://developer.apple.com/documentation/systemconfiguration/kscdynamicstoreusesessionkeys).
`SCDynamicStoreAddTemporaryValue` creates exclusively. Updates use the owning
store. [configd's setter](https://github.com/apple-oss-distributions/configd/blob/585b7f2fca293f4642d21d15c5daf187f63c4796/configd.tproj/_configset.c)
checks the session, but a privileged regular writer can detach the key, even
by publishing an identical dictionary. Never issue a blind remove. Close
the session and inspect survivors through a fresh observer. A surviving
value is left untouched. Missing entries after configd loss can be added
again exclusively under Enforce.

`SetMultiple` offers no dependable per-key success evidence. Install and
verify needed entries, close superseded groups and attempt compensation on
failure. If compensation fails, close newly introduced groups independently.
The worker reports surviving sessions even on error so the lease and watcher
track the same keys. A bounded `scutil --dns`
probe checks the unscoped resolver table, exact suffix, port, addresses,
order, conflicting ties and search behavior. It avoids linking to the
[packed dnsinfo ABI](https://github.com/apple-oss-distributions/configd/blob/585b7f2fca293f4642d21d15c5daf187f63c4796/dnsinfo/dnsinfo.h).
An unrecognized table or unselected resolver fails activation.
See [native coverage and remaining checks](validation.md#macos).

A named physical service uses guarded shared fields and keeps unrelated
dictionary keys. The synthetic path needs neither an `/etc/resolver` file
nor special app packaging. An entitled packet tunnel already owns the
network settings and their lifecycle. It should apply
[`NEDNSSettings`](https://developer.apple.com/documentation/networkextension/nednssettings/matchdomains)
as part of that tunnel transaction. A second owner here would duplicate the
extension's control over activation and teardown.

## Linux links, D-Bus and runtime ownership

Both D-Bus APIs can write the same link. They contend on the same
`linux:link:ifindex:N`. A live sysfs descriptor, boot ID and network namespace
bind the link. Mutations also check the service's namespace and address its
unique bus owner. After a crash, a reused resolved index on the same boot
can be ambiguous. Recovery retains that claim. NetworkManager additionally
checks the bus identity, device path, activation and profile UUID. It reads
the applied settings, merges only the managed fields for enabled families and
uses the returned version with `Reapply`. Native snapshots retain extended
server metadata even when the public policy only represents IP addresses.

[NetworkManager's DNS manager](https://github.com/NetworkManager/NetworkManager/blob/1.54.3/src/core/dns/nm-dns-manager.c)
and its [resolved plugin](https://github.com/NetworkManager/NetworkManager/blob/1.54.3/src/core/dns/nm-dns-systemd-resolved.c)
can republish multiple links and make non-VPN links DNS defaults when there
is no network default. The isolated lab reproduced both outcomes. Automatic
selection prefers the upstream manager in this arrangement. Select resolved
explicitly for an unmanaged tunnel. A delegated split request requires an
active resolved stub path. After Reapply, the backend checks
[resolve1](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html)
for the servers and domains, including default participation for private
links. Updates and release also wait for withdrawn routing domains from
the previous connection settings to disappear. Unrelated inherited and
plugin-generated domains are allowed. NetworkManager's
dnsmasq plugin provides configuration-level evidence only.

A shared request connection is replaced under an async mutex on disconnect.
The subscription owns a separate connection, monitored routing socket and
cancellation signal. It installs match rules before taking the owner snapshot,
merges signals by receive position, rejects stale senders and alternates
between routing and D-Bus events to prevent starvation. Closing the watcher
interrupts waits and releases its subscription. The manager reopens failed
observation and rescans after subscribing. Connection setup and method calls
are bounded. A timed-out write may already have reached the service.

[Published zbus 6.9](https://github.com/z-galaxy/zbus/releases/tag/zbus-6.9.0)
uses zruntime 0.2.5. The synchronous entry, `SharedRuntime::current()`,
timeouts, shared cancellation and zbus must agree on the runtime. Keep one
published generation with only the default runtime and proxy features of
zbus. `ordered-stream` is used directly for ordered signal consumption.
[Upstream main](https://github.com/z-galaxy/zbus/blob/main/Cargo.toml) moved
to [zruntime 0.3](https://github.com/z-galaxy/zruntime/releases/tag/zruntime-0.3.0).
Its local event, channels, locks and owned guards can avoid atomics on one
thread. The request connection and watcher cancellation cross threads here.
A coordinated upgrade should keep those under `zruntime::sync`. Adding a
second runtime or coupling published consumers to git would provide no
corresponding benefit.

### Kernel topology

Use one generation of [packet core 1.0](https://github.com/rust-netlink/netlink-packet-core/releases/tag/v1.0.0),
[packet route 1.0.0-rc3](https://github.com/rust-netlink/netlink-packet-route/releases/tag/v1.0.0-rc3)
and [netlink-sys 1.0.0-rc3](https://github.com/rust-netlink/netlink-sys/releases/tag/v1.0.0-rc3).
Only [link, address and route](https://github.com/rust-netlink/netlink-packet-route/blob/v1.0.0-rc3/Cargo.toml)
are enabled. The monitor hands an owned socket to the async I/O wrapper.
There is no manual raw descriptor transfer or separate Netlink executor.

- Subscribe before collecting links and routes on one socket. Encode
  transactionally into a fresh request buffer. Read entire datagrams,
  validate borrowed frames and inspect route headers before allocating
  attributes for candidate defaults.
- Check kernel origin, local port, sequence, multipart flags and family.
  Require a successful `DONE`, including its status. A success ACK alone is
  insufficient. Report typed extended ACK text, offsets and missing fields.
- Discard the complete candidate on an interrupted dump, concurrent topology
  notification, queue loss, malformed framing or inconsistent link references.
  Retry transient failures on a fresh socket with a bounded deadline.
  Monitoring loss also invalidates the subscription and triggers a rescan.
  See the [kernel's Netlink guide](https://docs.kernel.org/userspace-api/netlink/intro.html).
- Consider usable main-table unicast defaults by family and metric. Require
  one unambiguous link. Destination-dependent policy routing, VRFs and
  multipath across different links require an explicit interface.

## Debian classic and Openresolv

An executable name cannot establish ownership. Match the live resolver path,
trusted native script, version, helper layout and record store. A compatibility
symlink to resolvectl, opaque wrapper, unknown generated file or mismatched
state directory cannot authorize direct editing. Use bounded commands with
absolute paths, a fixed environment, nonblocking input and output pipes, a
size limit and a deadline. Reap the direct child even when a hook leaves
descriptors open in a daemon.

Both record backends register an owner- and lease-specific `tun0.osdns-…`
source with `-a` and withdraw it with `-d`. Only the native program writes
its state. Read back normalized source data, native flags, tag and file
identity. Record the initial absence. Check propagation and verify generated
policy separately. The native command serializes its own update. A privileged
writer can still race the last check and the command. osdns never writes
another input, the ordering file or the aggregate as a substitute. When a
retry finds the key already gone, the original withdrawal may have failed
between removal and the update hooks. Regenerate with the native `-u`
command and check propagation before retiring the journal.

**Debian classic.** The actual [interface-order rules](https://manpages.debian.org/trixie/resolvconf/interface-order.5.en.html)
and [list-records](https://sources.debian.org/src/resolvconf/1.94/bin/list-records/)
control ordering, including extended shell patterns. Let the host perform that
ordering and check the resulting prefixes. Membership lower in a rotated
or truncated list cannot establish preference. Check disabled and postponed
updates and hook failures. The [1.94 command](https://sources.debian.org/src/resolvconf/1.94/bin/resolvconf/)
can accept trailing Openresolv switches without implementing them. A successful
exit from such a call establishes no metric, exclusivity or private routing.
The implementation also recognizes the older classic helper layout.

**Openresolv.** Check the [native modes](https://manpages.debian.org/trixie/openresolv/resolvconf.8.en.html)
and [administrator settings](https://manpages.debian.org/trixie/openresolv/resolvconf.conf.5.en.html).
Reject ambiguous shell inputs and overrides affecting the requested semantics.
An explicit metric is optional. Unnumbered sources can outrank numbered ones.
Exclusive default mode must exclude other upstreams. Searchable private
suffixes use `-p`. Routing-only private suffixes need verified `-pp` support.
Mixed policies the implementation cannot express are rejected. On versions
that can leave no-search markers behind, clear those through a tagged
intermediate registration before withdrawal.

A verified private subscriber currently requires a single loopback server,
the expected hook and generated files, a live process in the same Linux
network namespace and corresponding UDP and TCP listeners. Check every
requested forwarding zone and ensure private upstreams are absent from the
default list. The [dnsmasq hook](https://github.com/NetworkConfiguration/openresolv/blob/master/dnsmasq.in)
needs an identifiable include, upstream path and a reload model that actually
loads changed zones. SIGHUP alone cannot reload those rules. Multiple
command-line `-C` or `--conf-file` options make verification fail because
[dnsmasq](https://dnsmasq.org/docs/dnsmasq-man.html) loads every file. The
[Unbound hook](https://github.com/NetworkConfiguration/openresolv/blob/master/unbound.in)
must agree with `unbound-control list_forwards`. No daemon is installed or
reconfigured by the library. BIND, arbitrary includes, unverified subscribers
and inaccessible process state do not qualify for split support.

## Unmanaged files and BSD

Direct file backends preserve unrelated bytes, validate native limits and
metadata, and refuse unsafe symlinks, hard links and unpreservable metadata.
Replacement is atomic where supported. Preflight and replacement are separate
operations. File evidence includes device, inode, modification time and
change time on Linux and NetBSD. FreeBSD uses generation and birth time in
place of change time. On UFS, [deferred link-count changes](https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/ufs/ffs/ffs_softdep.c)
can advance ctime and file revision after a rename without changing the
resolver data. This caused false ownership conflicts in the guest tests.

Linux uses inotify and rearms missing or replaced paths. FreeBSD and NetBSD
use kqueue for directories and the files currently occupying those names.
A coalesced write and rename reports the write even if the same inode is
back at its original path. A close-on-exec pipe wakes shutdown.
The BSD backends manage global sources
or a global file. FreeBSD Netlink socket support would observe unrelated
link changes while missing file and source replacement, and would leave
NetBSD needing a second mechanism. kqueue directly covers both targets.

## Windows

A named or default selector resolves to an adapter GUID. A numeric
selector pins that GUID even while a lease owns only a machine-wide rule.
Each IP family has separate server and search resources, so adding a search
list to a split policy does not change ordinary servers. Use
[SetInterfaceDnsSettings](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-setinterfacednssettings)
with only the relevant field flags. The documented
[GetInterfaceDnsSettings](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getinterfacednssettings)
read uses zero flags. The backend reads IPv6 overrides through the 64-bit
Tcpip6 interface key. It never uses a registry write as a substitute for
IP Helper on a disabled device.

[GetAdaptersAddresses](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses)
can omit an adapter while its DNS settings remain installed. If the GUID is
absent from enumeration but either stack still has persistent settings,
identity is ambiguous. Retain the claim until access returns. An inaccessible
registry key is an error. Treat a GUID as gone only when enumeration and both
settings stores agree.

An NRPT rule is a machine-wide overlay. Check the rule, application tag and
native key timestamp. Keep the opened key handle for changes and targeted
deletion. Never recursively delete a path that might now contain someone
else's key. Policy precedence and cache behavior can still change effective
resolution. Route, interface and registry notifications invalidate the
relevant plans. Notification registrations outlive their callbacks and are
cancelled outside them. The Windows SDK bindings are generated from the
small filter list in [tools/win32-bindings](../tools/win32-bindings/).
