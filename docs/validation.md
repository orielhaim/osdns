# Validation and resolver lab

The routine suite uses temporary private state, simulated faults and read-only
host queries. Privileged cases require disposable systems. Never set the
mutation gates on a workstation to increase the ordinary test count.

## Routine checks

Install [cargo-nextest](https://nexte.st/docs/installation/pre-built-binaries/)
0.9.145 or newer. The normal development loop is
`cargo nextest run --workspace --locked`. Use version 0.9.148 or newer for
[stress runs with fail-fast disabled](https://github.com/nextest-rs/nextest/releases/tag/cargo-nextest-0.9.148)
so that earlier failures affect the exit code.
[Nextest leaves doctests to rustdoc](https://nexte.st/docs/listing/).
CI runs those separately in each feature mode.

```sh
cargo nextest run --workspace --locked --profile ci
cargo nextest run --workspace --locked --all-features --profile ci-all
cargo nextest run --workspace --locked --no-default-features --profile ci-minimal
cargo test --doc --workspace --locked
cargo test --doc --workspace --locked --all-features
cargo test --doc --workspace --locked --no-default-features
```

[The Nextest profiles](../.config/nextest.toml) keep independent tests
parallel and put native DNS cases in a single-slot group. A mutex inside a
test binary cannot protect a different process. On NetBSD 11 the pkgsrc
0.9.145 runner intermittently failed concurrent launches with `EBADF`.
Use `TOKIO_WORKER_THREADS=1` there for discovery, which runs before the
serial test group takes effect. CI and the BSD lab set it automatically.
No profile automatically retries failures.

CI collects all failures in a run and writes an independent JUnit report
for each profile to `target/nextest/<profile>/junit.xml`. Ignored tests are
listed separately. Timeouts flag stuck workers, and a child holding a
captured output pipe for more than a second fails the test. The lab profile
also prints successful test output so receiver counts and timings survive.
[Mutation testing](https://mutants.rs/nextest.html) uses Nextest's normal
fail-fast behavior.

### Focused checks

```sh
cargo nextest run --workspace --locked --all-features -E 'binary(=transitions)'
cargo nextest run --workspace --locked --all-features --stress-count 5 --no-tests fail \
  -E 'binary(=races) | binary(=transitions) | binary(=watch_storm)'
cargo nextest show-config test-groups --workspace --locked --all-features
```

Use [stress runs](https://nexte.st/docs/features/stress-tests/) for
repeatability and [filtersets](https://nexte.st/docs/filtersets/) to narrow
the cases. Never enable all ignored tests globally. Some are child entry
points that deliberately exit with an active lease. The lab selects each
entry point explicitly and fails when the selection matches nothing.

### Other checks

```sh
cargo fmt --all --check
cargo fmt --manifest-path tools/win32-bindings/Cargo.toml --check
cargo fmt --manifest-path fuzz/Cargo.toml --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo +1.95.0 check --locked --all-features --all-targets
RUSTDOCFLAGS='-D warnings' cargo doc --locked --no-deps --all-features
cargo deny check
cargo check --locked --manifest-path fuzz/Cargo.toml --all-targets
cargo bench --locked --features test-util --bench engine --bench data_structures -- --test
```

On Linux, `bash .github/scripts/linux-features.sh` checks all 32 combinations
of the five Linux backend flags and evaluates their production dependency
graphs. Test targets also include a self dev-dependency with `test-util`.
Use `cargo tree --edges normal,build` to inspect a consumer's graph. See
[Cargo features](https://doc.rust-lang.org/cargo/reference/features.html)
and [dependency resolution](https://doc.rust-lang.org/cargo/reference/resolver.html).

For fuzzing, install cargo-fuzz and a nightly toolchain. Run each of
`platform_parsers`, `journal` and `identifiers` with
`cargo +nightly fuzz run TARGET -- -runs=150000 -max_len=4096`.
The Linux parser harness includes both multicast and multipart Netlink
input. These targets parse data without changing DNS.

## How the resolver tests work

[The test servers](../tests/dns_lab/server.rs) bind distinct addresses on
port 53, answer A and AAAA with per-server values and record the unique
question, time and transport. TCP cases set the truncation bit in the UDP
reply. [The driver](../tests/dns_lab.rs) uses the system resolver through
`ToSocketAddrs`. It checks answers, arrival at the intended receiver and
absence at competing lab receivers. Fresh names reduce cache interference.
Short-name probes separately check search expansion.

During transitions a thread issues another lookup about 12 ms after each
completed lookup. A probe is one lookup. A receiver count is a number of DNS
requests and can include both A and AAAA. The interruption interval starts
at the first failed lookup and ends at the last failed completion in a run.
Recovery extends through the next good completion. Reported maxima are
samples. A timeout can block a probe for much longer than the underlying
outage. The lab requires a correct starting selection and at least three
consecutive successes after the action. Live transitions also require zero
failures and zero unexpected requests. Deliberate disruptions measure both
and require recovery. Separate timestamps or backend generations check for
redundant writes.

### Debian and Openresolv

Run on Linux with Docker, Rust, Nextest, iproute2, util-linux,
GNU tar and unprivileged user namespaces. The runner exports a Debian trixie
image, copies it per case, starts private network, PID and mount namespaces
and chroots into the copy. It stages the Nextest runner and a
[prebuilt archive](https://nexte.st/docs/ci-features/archiving/) inside the
chroot. Only package acquisition needs external networking.

```sh
bash tools/dns-lab/linux.sh
# Optional reduced builds. Pass profiles supported by the selected backends.
bash tools/dns-lab/linux.sh --features resolv-conf direct
bash tools/dns-lab/linux.sh --features debian-resolvconf debian
bash tools/dns-lab/linux.sh --features openresolv openresolv dnsmasq unbound
```

The default profiles are `direct`, `debian`, `openresolv`, `dnsmasq` and
`unbound`. To test the older classic helper layout and newer private
no-search mode, point these variables at trusted local Debian packages.

```sh
export OSDNS_LAB_DEBIAN_DEB=/absolute/path/resolvconf_1.91+nmu1.deb
export OSDNS_LAB_OPENRESOLV_DEB=/absolute/path/openresolv_3.17.4-1.deb
bash tools/dns-lab/linux.sh debian-legacy dnsmasq-modern unbound-modern
```

The tests use actual native commands, hooks and forwarding daemons.
They exercise command discovery, normalized IPv6, extended-glob ordering,
rotation, failed registration and withdrawal hooks, disabled and postponed
updates, foreign and concurrent sources, administrative overrides, stale
includes, subscriber loss, independent owners, search versus no-search,
exclusive default, partial release and abrupt child exit. Replacing the
classic runtime directory simulates loss of `/run` on reboot. DHCP changes
come from the normal source-record protocol.

### Linux D-Bus and routing

Use a disposable Linux runner with the systemd-resolved binary and service
account, dbus-daemon, busctl, NetworkManager, nmcli, iproute2, Nextest, overlayfs
and root permissions for namespaces. An isolated bus, temporary `/run` and
`/var/lib`, an overlay for `/etc` and dummy links keep changes local. The
[CI recipe](../.github/workflows/ci.yml) can unpack NetworkManager privately.

```sh
runner=$(command -v cargo-nextest)
archive="$PWD/target/dbus.tar.zst"
cargo nextest archive --locked --all-features --test backend_matrix --test dns_lab \
  --archive-file "$archive"
for profile in resolved nm resolved-transition nm-transition nm-resolved; do
    sudo bash .github/scripts/linux-dbus-integration.sh "$profile" "$archive" "$runner"
done
```

To test a single service, build the archive with
`--no-default-features --features systemd-resolved` or
`--no-default-features --features network-manager` in place of
`--all-features`. Run only the matching service's profiles.
The combined `nm-resolved` case needs both features.

These exercise profile replacement, bus or daemon loss, renames, cross-backend
lock exclusion, lower-metric route takeover in both directions, loss and
recreation of a link, a change to an IPv6-only default, private forwarding on
an IPv6-only link and a separate IPv4 default. Configuration and receiver
checks run independently.

### Windows

On a Windows 11 host with the [Windows Sandbox CLI](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-cli),
run `.\tools\dns-lab\windows.ps1`. The host builds a Nextest archive.
The runner starts a fresh sandbox without networking, maps the inputs
read-only and maps a private results directory writable. The guest uses the
staged Nextest executable without installing Rust or mounting the checkout. It
creates a KM-TEST adapter, verifies IP Helper and NRPT behavior, exercises
dual-stack resolution, tests abrupt exit and recovers a disabled adapter
after it returns. It checks for leftover rules, journals and adapters before
closing the guest. Logs remain under `target/osdns-windows-*/results/`.
The ordinary Windows CI job runs the narrower native suite on its own
temporary adapter and leaves the runner's uplink alone.

### FreeBSD and NetBSD

Run as root **inside a disposable guest** with Rust, Nextest (package
`nextest` on FreeBSD or `cargo-nextest` on NetBSD) and the system resolvconf.
The runner captures Cargo and Nextest binary metadata before taking DNS
offline. It backs up resolver state, assigns temporary loopback aliases,
exercises native default ordering and changes an unrelated bridge. It also
measures how long libc keeps selecting a previous receiver. Use one command
appropriate to the guest.

```sh
OSDNS_ALLOW_SYSTEM_MUTATION=1 OSDNS_LAB_BACKEND=disposable-freebsd sh tools/dns-lab/bsd.sh
OSDNS_ALLOW_SYSTEM_MUTATION=1 OSDNS_LAB_BACKEND=disposable-netbsd sh tools/dns-lab/bsd.sh
```

### macOS

Use a disposable Mac or macOS guest on Apple hardware with Rust, Nextest, sudo,
port 53 free on the test aliases and controlled DNS. The lab changes the
system's default resolver. It builds before elevation and removes its
loopback aliases on exit. Append `--smoke` to exercise the narrower CI
selection without adding loopback aliases or changing the default resolver.

```sh
OSDNS_ALLOW_SYSTEM_MUTATION=1 OSDNS_LAB_BACKEND=disposable-macos bash tools/dns-lab/macos.sh
```

The smoke suite checks synthetic service updates, watcher shutdown, exclusive
creation and detachment by ordinary writers. It also exercises failed
compensation and process exit with unique suffixes. The broader
[resolver lab](../tests/dns_lab/macos.rs) checks multiple session owners,
catch-all precedence, more-specific routing, search expansion, routing-only
suffixes, updates, IPv6 upstreams and child exit without Rust cleanup.

For physical transitions set `OSDNS_LAB_CONTROL` to the absolute path of
a trusted executable on that **disposable** machine. It runs as root and
receives, in order, `ethernet`, `wifi`, `disconnect-reconnect`, `sleep-wake`
and `restart-configd`. Each action must exercise the real platform, verify
the intended change and return once the requested state is ready. Without
the controller these five actions are skipped. Use a dedicated Mac with
two independently controllable network paths, a working wake mechanism
and out-of-band management. A guest can cover virtual link transitions.
[GitHub-hosted Arm macOS limitations](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
preclude assuming a nested guest or controllable Wi-Fi and Ethernet hardware.

## Observed results for 0.4.0

These are local results. A test counted by the ordinary harness may have a
closed mutation gate. Privileged runs are listed separately. Each ordinary
total includes seven doctests. The Nextest versions were 0.9.148 on Linux,
0.9.154 on Windows and FreeBSD and 0.9.145 on NetBSD.

| Target | Ordinary checks | Separate native runs |
| --- | --- | --- |
| x86-64 Ubuntu 26.04.1, WSL2 kernel 6.18.58.1 | 377 passed for each of default and all features, 306 with defaults disabled | Ten resolver cases in eight Debian profiles, two service lifecycle cases and three D-Bus transition cases |
| Windows x64 | 353 passed for each of default and all features, 290 with defaults disabled | Windows Sandbox, 11 native matrix and backend cases plus two resolver and recovery cases |
| FreeBSD 15.1-RELEASE-p6, Rust 1.99.1 | 326 passed with all features | Ten cases including the native resolver on both a direct file and base Openresolv 3.9.2 |
| NetBSD 11.0, Rust 1.100.1 | 326 passed with all features | Ten cases including the native resolver on both a direct file and base Openresolv 3.16.3 |
| macOS arm64 | Cross-target compilation and Clippy, plus platform-independent policy and table fixtures | No connected Mac was available |

The [hosted macOS run at `08db635`](https://github.com/orielhaim/osdns/actions/runs/52457762444/job/162279429043)
passed nine native checks, including synthetic updates, watcher shutdown and
detachment by changed and identical writes. That run predates the failed
compensation and process-exit smoke tests.

Both BSD guests used private writable QEMU overlays. Both passed Clippy with
all features, no defaults and each native backend alone. Linux and Windows
also passed the Rust 1.95 minimum-version check and documentation checks
with warnings denied. The Linux backend matrix passed all 32 selections.
Each Linux backend also passed native resolver tests when compiled as the
only backend. The single-feature runs used the same profiles, with the
combined delegation test reserved for builds with both D-Bus features.
The two README snippets compiled in a separate consumer crate.

All-target, all-feature Clippy passed on x86-64 Linux, FreeBSD and NetBSD,
arm64 macOS and Android, and x86, x86-64 and arm64 Windows MSVC. Android is
a compile-only target without a native backend. Platform checks included
the macOS-only feature configuration and no-default builds. The three
nightly address-sanitized fuzz targets ran 150000 inputs each
without a reported crash. The trials cover a bounded set of inputs.
Dependency checks found no advisories, banned sources or license failures.
The policy reports multiple transitive versions of `syn`, `windows-link`
and `windows-sys` as warnings.

### What reached the receivers

- **Linux files and subscribers.** An eight-profile run during the rewrite used Debian
  classic 1.91+nmu1 and 1.94, Openresolv 3.13.2 and 3.17.4, dnsmasq and
  Unbound. All 1185 ordinary transition lookups succeeded with zero requests
  at unintended receivers. Source modification times remained stable during
  unrelated changes. Of 122 disruption probes, one timed out for about one
  second during a dnsmasq restart when switching back to private mode. There
  was no unexpected receiver in that run. A previous run saw three missed
  lookups during listener restarts. Hook scheduling matters.
- **systemd-resolved 259.5.** The live route round trip had 17 correct
  probes. Verification of the two target changes took about 18 ms each.
  Deleting and recreating the active interface with an IPv6-only default
  left 14 of 29 lookups unavailable. The first subsequent successful lookup
  completed about 173 ms after the first failure. Restarting the service
  and restarting the bus each produced one roughly one-second timeout.
  There were no wrong lab receivers in these cases.
- **NetworkManager 1.54.3 with resolved.** In five runs with a distinct
  IPv4 default and IPv6 private link, all 145 transition lookups reached
  the expected server. The final repeat added 29 correct probes. The lab
  also checks that a direct resolved lease and a NetworkManager lease
  cannot simultaneously claim the same kernel link.
- **NetworkManager generating the file directly.** Five runs with two
  forced restarts each had 342 probes. Of those, 34 used the fallback
  resolver (68 unexpected A and AAAA requests) and one was unavailable.
  The longest interval to a subsequent correct answer was about 37 ms.
  A final additional run saw nine fallback lookups in 70 probes. The
  complete service and bus replacement operations took about 238 and
  293 ms respectively, including interface recreation. Enforce recovered
  in both cases. It cannot close the fallback window.
- **Windows.** All 30 monitored lookups during NRPT-to-default and
  default-to-NRPT changes succeeded with no unintended requests. Native
  dual-stack, truncation and crash checks passed. A disabled adapter
  disappeared from enumeration with four installed fields. Recovery
  retained all four claims, restored them after re-enabling the adapter
  and left no lab rules, adapter or journals.
- **BSD.** The unrelated-link and native-source changes produced 31 correct
  probes on FreeBSD and 40 on NetBSD. In a separate check after apply and
  release, the FreeBSD process kept using its previous receiver for
  1.38–1.73 seconds, with 54–66 requests there per change. In the NetBSD
  sample the first new answer arrived within 2 ms and no queries hit the
  previous receiver. These samples depend on libc caches and scheduling.

**What remains unverified.** On macOS, failed compensation, process-exit
cleanup, actual query delivery for catch-all and more-specific rules, search
expansion and recovery after configd interruption still need native runs.
The controlled network changes elsewhere used virtual links and native
resolver services. They do not establish real Wi-Fi/Ethernet handoff,
sleep/wake behavior, actual DHCP negotiation, a physical reboot, arbitrary
managed DNS profiles, application-specific DNS clients or firewall policy.
For strict VPN isolation, enforce egress separately across both IP families
and keep protection active throughout setup, transitions and teardown.

## Linux dependency and build measurements

[The downstream measurement script](../tools/measure-linux.py) creates an
independent release consumer per profile. It links manager construction,
capabilities, guarded application and restoration paths without executing
the binary. It copies the input lockfile, resolves the consumer offline,
counts unique normal and build package versions excluding both roots and
builds with `--release --frozen`, stripping enabled and incremental builds
off. Each measurement starts with an empty target directory. Dependencies
were fetched first. Alternate the profile order between rounds.

```sh
cargo fetch --locked --target x86_64-unknown-linux-gnu
python3 tools/measure-linux.py --rounds 3 --jobs 8 --reference /path/to/prior/source
```

The reference is the starting 0.3.1 worktree at `3b2d50c` with its existing
local lockfile. Omit `--reference` to measure the current tree alone. These
runs used Rust and Cargo 1.98.0, x86-64 WSL2 Linux, an Intel Core Ultra 9
285K and eight parallel jobs. Binary sizes are bytes. Wall time is the
median of three clean builds. System load and compiler caches affect time.

| Consumer | Active packages | Stripped bytes | Median build |
| --- | ---: | ---: | ---: |
| 0.3.1 default | 89 | 4,723,016 | 17.09 s |
| 0.4.0 default | 85 | 4,211,728 | 16.04 s |
| `systemd-resolved` | 75 | 3,496,504 | 12.81 s |
| `network-manager` | 75 | 3,679,960 | 13.77 s |
| `debian-resolvconf` | 55 | 1,434,840 | 6.94 s |
| `openresolv` | 55 | 1,536,480 | 6.93 s |
| `resolv-conf` | 62 | 1,373,000 | 6.66 s |
| All three file backends | 62 | 1,602,160 | 6.89 s |

File backends include `debian-resolvconf`, `openresolv` and `resolv-conf`.
There is no zbus, zruntime or Netlink package in that production tree.
The D-Bus builds have one generation of each, including only the link,
address and route families in netlink-packet-route. The default build
includes the native discovery and mutation paths.
These figures are specific to the linked example, profile and toolchain.

### Runtime cost

The [engine benchmark](../benches/engine.rs) uses a fake backend with real
resource locks, journal writes and durable release on the Linux filesystem.
Use the same harness on both trees. The corrected no-op case seeds the
expected state, asserts `lease.is_noop()`, and checks the generation after
the run. The original harness released its setup lease before timing, so it
could measure a fresh mutation instead.

```sh
cargo bench --locked --features test-util --bench engine -- \
  --warm-up-time 1 --measurement-time 3 --sample-size 30 --noplot
```

| Operation | 0.3.1 | 0.4.0 |
| --- | ---: | ---: |
| Snapshot | 106.74 ns | 100.02 ns |
| No-op acquisition and release | 30.24 µs | 30.07 µs |
| Apply, verify and restore | 52.87 µs | 52.25 µs |
| Alternating update | 41.59 µs | 40.30 µs |

Each cell is the median of the Criterion point estimates across three runs
with alternating revision order. The 0.4.0 update estimates ranged from
39.83 to 48.58 µs. These small differences do not establish a general
speedup. Native process startup, D-Bus, resolver reload and network
latencies are outside this benchmark.
