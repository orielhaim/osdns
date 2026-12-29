use super::*;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;

fn isolated() -> String {
    assert_eq!(
        fs::read_to_string("/run/osdns-lab").unwrap().trim(),
        "disposable-netns"
    );
    assert_eq!(
        std::env::var("OSDNS_ALLOW_SYSTEM_MUTATION").as_deref(),
        Ok("1")
    );
    std::env::var("OSDNS_LAB_BACKEND").unwrap()
}

fn manager(owner: &str) -> DnsManager {
    DnsManager::builder()
        .owner(owner)
        .lock_timeout(Duration::from_millis(500))
        .conflict_policy(ConflictPolicy::Enforce)
        .build()
        .unwrap()
}

fn command(program: &str, args: &[&str], input: Option<&str>) {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    assert!(child.wait().unwrap().success(), "{program} {args:?}");
}

fn dhcp(server: &Server) {
    command(
        "resolvconf",
        &["-a", "eth0.dhclient"],
        Some(&format!("nameserver {}\n", server.address)),
    );
}

fn topology() {
    let ip = |line: &str| command("ip", &line.split_whitespace().collect::<Vec<_>>(), None);
    for line in [
        "link add wlan0 type dummy",
        "link set wlan0 up",
        "addr add 10.4.0.1/24 dev wlan0",
        "route add default dev wlan0 metric 10",
        "link add eth0 type dummy",
        "link set eth0 up",
        "addr add 10.5.0.1/24 dev eth0",
        "route add default dev eth0 metric 5",
        "link set wlan0 down",
        "link set wlan0 up",
        "route add default dev wlan0 metric 10",
        "link del eth0",
        "route del default dev wlan0",
        "-6 addr add 2001:db8:2::1/64 dev wlan0 nodad",
        "-6 route add default dev wlan0",
        "addr del 10.4.0.1/24 dev wlan0",
        "link del wlan0",
        "link add wlan0 type dummy",
        "link set wlan0 up",
        "addr add 10.4.0.1/24 dev wlan0",
        "route add default dev wlan0",
        "link del wlan0",
    ] {
        ip(line);
        std::thread::sleep(Duration::from_millis(12));
    }
}

fn key(lease: &osdns::Lease) -> String {
    lease.resources()[0]
        .as_str()
        .rsplit(':')
        .next()
        .unwrap()
        .to_owned()
}

fn source(lease: &osdns::Lease) -> std::path::PathBuf {
    ["interface", "keys", "interfaces"]
        .into_iter()
        .map(|d| {
            std::path::PathBuf::from("/run/resolvconf")
                .join(d)
                .join(key(lease))
        })
        .find(|p| p.is_file())
        .unwrap()
}

#[test]
#[ignore = "requires disposable network and mount namespaces"]
fn native_resolution_and_transitions() {
    let profile = isolated();
    let base = Server::new("192.0.2.53", 1);
    let vpn = Server::new("198.51.100.53", 2);
    let other = Server::new("203.0.113.53", 3);
    let v6 = Server::new("2001:db8::53", 4);
    let manager = manager(OWN);
    let caps = manager.capabilities().unwrap();
    eprintln!("{profile} {caps:?}");
    let classic = profile == "debian";
    let local = profile.starts_with("dnsmasq") || profile.starts_with("unbound");
    let direct = profile == "direct";
    let kind = if classic {
        BackendKind::DebianResolvconf
    } else if direct {
        BackendKind::ResolvConfFile
    } else {
        BackendKind::Openresolv
    };
    assert_eq!(caps.backend, kind);
    assert_eq!(caps.split_dns.available(), local);
    assert!(
        DnsManager::builder()
            .owner(OWN)
            .backend(BackendSelection::Require(kind))
            .build()
            .is_ok()
    );
    if !direct {
        assert!(
            DnsManager::builder()
                .owner(OWN)
                .backend(BackendSelection::Require(BackendKind::ResolvConfFile))
                .build()
                .is_err()
        );
    }
    expect(PUBLIC, &base, &[&vpn, &other], false);
    let searchable = !profile.ends_with("-modern");
    let desired = if local {
        split(&vpn, searchable)
    } else {
        global(&vpn)
    };
    if !local {
        assert!(manager.validate(&split(&vpn, false)).is_err());
    }
    if local && searchable {
        assert!(manager.validate(&split(&vpn, false)).is_err());
    }
    let lease = manager.apply(&desired).unwrap();
    assert!(
        matches!(lease.status(), LeaseStatus::Installed(_)),
        "{:?}",
        lease.status()
    );
    expect(INTERNAL, &vpn, &[&base, &other], false);
    expect(INTERNAL, &vpn, &[&base, &other], true);
    assert_eq!(
        lease.ownership(&lease.resources()[0]),
        Some(if direct {
            osdns::Ownership::Shared
        } else {
            osdns::Ownership::Overlay
        })
    );
    if local {
        expect(PUBLIC, &base, &[&vpn], false);
        assert_eq!(caps.routing_only.available(), !searchable);
        let label = format!("short-{}", Uuid::new_v4().simple());
        let _addresses = (label.as_str(), 0)
            .to_socket_addrs()
            .unwrap()
            .collect::<Vec<_>>();
        assert_eq!(
            !vpn.received(&format!("{label}.{INTERNAL}")).is_empty(),
            searchable
        );
        let live = manager.snapshot(&DnsScope::Global).unwrap();
        assert!(live.nameservers().iter().all(|ip| ip.is_loopback()));
        assert_eq!(
            live.search_domains().iter().any(|d| d.as_str() == INTERNAL),
            searchable
        );
    }
    let tracked = if direct {
        std::path::PathBuf::from("/etc/resolv.conf")
    } else {
        source(&lease)
    };
    let stamp = fs::metadata(&tracked).unwrap().modified().unwrap();
    transition(&vpn, &[&base, &other], INTERNAL, || {
        topology();
        if !direct {
            dhcp(&other);
            std::thread::scope(|scope| {
                for i in 0..3 {
                    scope.spawn(move || {
                        let tag = format!("eth{i}.parallel");
                        command(
                            "resolvconf",
                            &["-a", &tag],
                            Some("nameserver 203.0.113.53\n"),
                        );
                        command("resolvconf", &["-d", &tag], None);
                    });
                }
            });
        }
    });
    assert_eq!(
        fs::metadata(&tracked).unwrap().modified().unwrap(),
        stamp,
        "redundant source write"
    );
    assert!(
        matches!(lease.status(), LeaseStatus::Installed(_)),
        "{:?}",
        lease.status()
    );
    if local {
        expect(PUBLIC, &other, &[&vpn], false);
        let exclusive = DnsConfig::builder(DnsScope::Global)
            .nameserver(vpn.address)
            .preference(Preference::Exclusive)
            .build()
            .unwrap();
        // Some hooks restart the listener when its domain list changes.
        // Both policies send internal names to the same upstream.
        monitor(&vpn, &[&base, &other], INTERNAL, true, || {
            lease.update(&exclusive).unwrap()
        });
        expect(PUBLIC, &vpn, &[&base, &other], false);
        expect(INTERNAL, &vpn, &[&base, &other], false);
        monitor(&vpn, &[&base, &other], INTERNAL, true, || {
            lease.update(&desired).unwrap()
        });
        expect(PUBLIC, &other, &[&vpn], false);
        expect(INTERNAL, &vpn, &[&other], false);
    } else {
        lease.update(&global(&v6)).unwrap();
        expect(PUBLIC, &v6, &[&base, &vpn, &other], false);
    }
    let tag = (!direct).then(|| key(&lease));
    lease.restore().unwrap();
    if let Some(tag) = tag {
        assert!(!tracked.exists());
        for dir in ["private", "nosearch", "metrics", "exclusive"] {
            if let Ok(files) = fs::read_dir(format!("/run/resolvconf/{dir}")) {
                assert!(
                    files
                        .flatten()
                        .all(|f| !f.file_name().to_string_lossy().ends_with(&tag))
                );
            }
        }
    }
    expect(
        INTERNAL,
        if direct { &base } else { &other },
        &[&vpn, &v6],
        false,
    );
    if !direct {
        dhcp(&base);
    }
    assert!(manager.recover_stale().unwrap().is_empty());
    // Crash with each native profile installed, including both private modes.
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "linux::crash_child"])
        .status()
        .unwrap();
    assert_eq!(child.code(), Some(86));
    expect(INTERNAL, &vpn, &[&base], false);
    if local {
        expect(PUBLIC, &base, &[&vpn], false);
    }
    let outcomes = manager.recover_stale().unwrap();
    assert!(
        matches!(&outcomes[..], [osdns::RecoveryOutcome::Restored { .. }]),
        "{outcomes:?}"
    );
    expect(INTERNAL, &base, &[&vpn], false);
    assert!(manager.recover_stale().unwrap().is_empty());

    if direct {
        // Content equality alone must not authorize a restore after the
        // path has been replaced by another writer.
        let lease = manager.apply(&global(&vpn)).unwrap();
        let path = "/etc/resolv.conf";
        let same = fs::read(path).unwrap();
        fs::write("/etc/replacement", &same).unwrap();
        fs::rename("/etc/replacement", path).unwrap();
        assert!(matches!(lease.status(), LeaseStatus::Conflict(_)));
        let failure = lease.restore().unwrap_err();
        assert_eq!(fs::read(path).unwrap(), same);
        failure.lease.abandon().unwrap();
        unknown_command_is_never_run();
    } else if local {
        if !searchable {
            // Independent applications, independent suffixes and keys.
            let second = super::linux::manager("org.osdns.other-lab-client");
            let internal = manager.apply(&desired).unwrap();
            let policy = DnsConfig::builder(DnsScope::Global)
                .nameserver(other.address)
                .routing_domain("second.osdns-lab.example.net")
                .build()
                .unwrap();
            let secondary = second.apply(&policy).unwrap();
            assert_ne!(internal.resources(), secondary.resources());
            expect(INTERNAL, &vpn, &[&base, &other], false);
            expect(
                "second.osdns-lab.example.net",
                &other,
                &[&base, &vpn],
                false,
            );
            internal.restore().unwrap();
            expect(INTERNAL, &base, &[&vpn, &other], false);
            expect(
                "second.osdns-lab.example.net",
                &other,
                &[&base, &vpn],
                false,
            );
            secondary.restore().unwrap();
        }
        let conf = "/etc/resolvconf.conf";
        let original = fs::read_to_string(conf).unwrap();
        fs::write(
            conf,
            format!(
                "{original}
public_keys='*'
"
            ),
        )
        .unwrap();
        let overridden = manager.capabilities().unwrap();
        assert!(!overridden.split_dns.available() && !overridden.exclusive.available());
        assert!(manager.apply(&desired).is_err());
        fs::write(
            conf,
            format!(
                "{original}
resolv_conf_passthrough=YES
"
            ),
        )
        .unwrap();
        assert!(manager.capabilities().is_err());
        assert!(DnsManager::builder().owner(OWN).build().is_err());
        fs::write(conf, original).unwrap();
        let daemon = if profile.starts_with("dnsmasq") {
            "dnsmasq"
        } else {
            "unbound"
        };
        if daemon == "dnsmasq" {
            let competing = "competing.osdns-lab.example.net";
            fs::write(
                "/run/extra.conf",
                format!("server=/{competing}/{}\n", other.address),
            )
            .unwrap();
            command("/restart-dnsmasq", &["--conf-file=/run/extra.conf"], None);
            expect(competing, &other, &[&vpn, &base], false);
            assert!(!manager.capabilities().unwrap().split_dns.available());
            assert!(manager.apply(&desired).is_err());
            command("/restart-dnsmasq", &[], None);
            expect(competing, &base, &[&vpn, &other], false);
            assert!(manager.capabilities().unwrap().split_dns.available());
            let include = "/run/dnsmasq-forward.conf";
            let mut contents = fs::read_to_string(include).unwrap();
            contents.push_str("# changed since daemon startup\n");
            fs::write(include, contents).unwrap();
            assert!(!manager.capabilities().unwrap().split_dns.available());
            assert!(manager.apply(&desired).is_err());
            command("/restart-dnsmasq", &[], None);
            assert!(manager.capabilities().unwrap().split_dns.available());
        }
        let pid = fs::read_to_string(format!("/run/{daemon}.pid")).unwrap();
        command("kill", &["-TERM", pid.trim()], None);
        let deadline = Instant::now() + Duration::from_secs(3);
        while manager.capabilities().unwrap().split_dns.available() {
            assert!(Instant::now() < deadline, "stale subscriber accepted");
            std::thread::sleep(Duration::from_millis(30));
        }
        assert!(manager.apply(&desired).is_err());
        assert!(manager.recover_stale().unwrap().is_empty());
    }
}

fn unknown_command_is_never_run() {
    // 1.91 installs under /sbin on non-merged installations.
    let command = ["/sbin/resolvconf", "/usr/sbin/resolvconf"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
        .unwrap_or("/usr/sbin/resolvconf");
    if std::path::Path::new(command).exists() {
        fs::rename(command, format!("{command}.original")).unwrap();
    }
    fs::write(
        command,
        "#!/bin/sh\ntouch /run/unexpected-probe\necho 'Debian resolvconf 1.94'\n",
    )
    .unwrap();
    fs::set_permissions(command, fs::Permissions::from_mode(0o755)).unwrap();
    let initial = fs::read("/etc/resolv.conf").unwrap();
    assert!(DnsManager::builder().owner(OWN).build().is_err());
    assert!(!std::path::Path::new("/run/unexpected-probe").exists());
    assert_eq!(fs::read("/etc/resolv.conf").unwrap(), initial);
}

#[test]
#[ignore = "requires disposable Debian resolvconf"]
fn classic_failure_and_recovery() {
    assert_eq!(isolated(), "debian");
    let base = Server::new("192.0.2.53", 1);
    let vpn = Server::new("198.51.100.53", 2);
    let manager = manager(OWN);
    let desired = global(&vpn);
    command("resolvconf", &["--disable-updates"], None);
    assert!(manager.apply(&desired).is_err());
    command("resolvconf", &["-u"], None);
    assert!(std::path::Path::new("/run/resolvconf/postponed-update").exists());
    command("resolvconf", &["--enable-updates"], None);
    let order = "/etc/resolvconf/interface-order";
    let original = fs::read(order).unwrap();
    fs::write(order, "@(eth|wlan)*\ntun*\n*\n").unwrap();
    assert!(matches!(
        manager.apply(&desired),
        Err(osdns::Error::ActivationFailed { .. })
    ));
    fs::write(order, &original).unwrap();
    let head = "/etc/resolvconf/resolv.conf.d/head";
    let original_head = fs::read(head).unwrap();
    fs::write(head, "options rotate\n").unwrap();
    assert!(matches!(
        manager.apply(&desired),
        Err(osdns::Error::ActivationFailed { .. })
    ));
    fs::write(head, &original_head).unwrap();
    command("resolvconf", &["-u"], None);
    expect(PUBLIC, &base, &[&vpn], false);
    let hook = "/etc/resolvconf/update.d/zz-fail";
    fs::write(hook, "#!/bin/sh\n[ \"$1\" != -a ]\n").unwrap();
    fs::set_permissions(hook, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(manager.apply(&desired).is_err());
    fs::remove_file(hook).unwrap();
    expect(PUBLIC, &base, &[&vpn], false);

    // A native withdrawal can remove the source and then fail its libc
    // subscriber. A retry must regenerate from current external sources,
    // even when the key already disappeared before process restart.
    let libc = "/etc/resolvconf/update.d/libc";
    let fail_libc = || {
        fs::rename(libc, "/run/saved-libc").unwrap();
        fs::write(libc, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(libc, fs::Permissions::from_mode(0o755)).unwrap();
    };
    for crash in [false, true] {
        let lease = manager.apply(&desired).unwrap();
        let owned = source(&lease);
        fail_libc();
        let failed = lease.restore().unwrap_err();
        assert!(!owned.exists());
        expect(PUBLIC, &vpn, &[&base], false);
        let failed = failed.lease.restore().unwrap_err();
        fs::rename("/run/saved-libc", libc).unwrap();
        if crash {
            failed.lease.debug_release_locks_keep_journal();
            let outcomes = manager.recover_stale().unwrap();
            assert!(
                matches!(
                    &outcomes[..],
                    [osdns::RecoveryOutcome::JournalCleared { .. }]
                ),
                "{outcomes:?}"
            );
        } else {
            failed.lease.restore().unwrap();
        }
        expect(PUBLIC, &base, &[&vpn], false);
        assert!(manager.recover_stale().unwrap().is_empty());
    }

    // Enforce recreates a missing source, then rolls it back when the hook
    // fails. Both the rollback evidence and its target now show absence.
    let lease = manager.apply(&desired).unwrap();
    manager.suspend_enforce_background();
    let owned = source(&lease);
    fs::remove_file(&owned).unwrap();
    fail_libc();
    assert_eq!(
        manager
            .debug_reconcile(lease.resources()[0].as_str())
            .unwrap(),
        osdns::testing::DebugReconcile::Failed
    );
    assert!(!owned.exists());
    assert!(lease.refresh().is_err());
    expect(PUBLIC, &vpn, &[&base], false);
    fs::rename("/run/saved-libc", libc).unwrap();
    lease.refresh().unwrap();
    expect(PUBLIC, &base, &[&vpn], false);
    lease.restore().unwrap();

    let lease = manager.apply(&desired).unwrap();
    let path = source(&lease);
    fs::write(order, "@(eth|wlan)*\ntun*\n*\n").unwrap();
    command("resolvconf", &["-u"], None);
    assert!(matches!(lease.status(), LeaseStatus::Degraded(_)));
    expect(PUBLIC, &base, &[&vpn], false);
    fs::write(order, &original).unwrap();
    command("resolvconf", &["-u"], None);
    let conflicting = "nameserver 203.0.113.53\n";
    command("resolvconf", &["-a", &key(&lease)], Some(conflicting));
    std::thread::sleep(Duration::from_millis(300));
    assert!(matches!(lease.status(), LeaseStatus::Conflict(_)));
    let failure = lease.restore().unwrap_err();
    assert_eq!(fs::read_to_string(&path).unwrap(), conflicting);
    let tag = key(&failure.lease);
    failure.lease.abandon().unwrap();
    command("resolvconf", &["-d", &tag], None);
    // Multiple applications with the same upstream must never borrow
    // ownership from one another.
    let other = super::linux::manager("org.osdns.other-lab-client");
    let lease = manager.apply(&desired).unwrap();
    let second = other.apply(&desired).unwrap();
    assert_ne!(key(&lease), key(&second));
    lease.restore().unwrap();
    expect(PUBLIC, &vpn, &[&base], false);
    second.restore().unwrap();
    expect(PUBLIC, &base, &[&vpn], false);

    // Both sources can register, but distinct preferred defaults cannot
    // simultaneously win the same prefix. Clean up either native order.
    let incompatible = global(&base);
    assert!(manager.apply_all(&[desired.clone(), incompatible]).is_err());
    assert!(manager.recover_stale().unwrap().is_empty());
    expect(PUBLIC, &base, &[&vpn], false);

    // Simulate loss of /run on reboot, then regenerate from current DHCP
    // through the native manager, leaving the durable journal untouched.
    let lease = manager.apply(&desired).unwrap();
    lease.debug_release_locks_keep_journal();
    fs::rename("/run/resolvconf", "/run/previous-boot").unwrap();
    fs::create_dir_all("/run/resolvconf/interface").unwrap();
    command("resolvconf", &["--enable-updates"], None);
    dhcp(&base);
    assert!(matches!(
        &manager.recover_stale().unwrap()[..],
        [osdns::RecoveryOutcome::JournalCleared { .. }]
    ));
    expect(PUBLIC, &base, &[&vpn], false);
    unknown_command_is_never_run();
}

#[cfg(feature = "systemd-resolved")]
#[test]
#[ignore = "private resolved and D-Bus network namespace"]
fn resolved_rebind() {
    use osdns::InterfaceSelector;
    assert_eq!(isolated(), "resolved");
    let vpn = Server::new("198.51.100.53", 2);
    let base = Server::new("192.0.2.53", 1);
    let manager = manager(OWN);
    assert_eq!(
        manager.capabilities().unwrap().backend,
        BackendKind::SystemdResolved
    );
    let logical = DnsScope::Interface(InterfaceSelector::Default);
    let named = |name: &str| DnsScope::Interface(InterfaceSelector::Name(name.into()));
    let original = named("osdns-ci");
    let new = named("osdns-new");
    // Rename a live kernel object, then try to acquire its new name.
    // The name is mutable and the original index remains locked.
    command(
        "ip",
        &["link", "add", "osdns-before", "type", "dummy"],
        None,
    );
    command("ip", &["link", "set", "osdns-before", "up"], None);
    let link = manager
        .interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.name == "osdns-before")
        .unwrap();
    let temporary = |scope| {
        DnsConfig::builder(scope)
            .nameserver(base.address)
            .routing_domain("rename.osdns-lab.example.net")
            .build()
            .unwrap()
    };
    let pinned = manager
        .apply(&temporary(DnsScope::Interface(InterfaceSelector::Index(
            link.index,
        ))))
        .unwrap();
    command("ip", &["link", "set", "osdns-before", "down"], None);
    command(
        "ip",
        &["link", "set", "osdns-before", "name", "osdns-after"],
        None,
    );
    command("ip", &["link", "set", "osdns-after", "up"], None);
    assert!(matches!(
        manager.apply(&temporary(named("osdns-after"))),
        Err(osdns::Error::Conflict {
            reason: osdns::ConflictReason::AlreadyLeasedInProcess,
            ..
        })
    ));
    pinned.restore().unwrap();
    command("ip", &["link", "delete", "osdns-after"], None);
    let baseline = manager.snapshot(&original).unwrap();
    let desired = DnsConfig::builder(logical.clone())
        .nameserver(vpn.address)
        .default_route(true)
        .routing_domain(".")
        .build()
        .unwrap();
    let lease = manager.apply(&desired).unwrap();
    let first = lease.resources()[0].clone();
    let wait = |target: &DnsScope| {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(6);
        loop {
            if manager
                .snapshot(target)
                .is_ok_and(|s| s.nameservers() == [vpn.address])
                && matches!(lease.status(), LeaseStatus::Installed(_))
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "lease {:?}, {:?}, {:?}",
                lease.status(),
                lease.resources(),
                manager.pending_reconciliation()
            );
            std::thread::sleep(Duration::from_millis(15));
        }
        eprintln!("verified target {target:?} after {:?}", start.elapsed());
    };
    wait(&original);
    expect(PUBLIC, &vpn, &[&base], false);
    transition(&vpn, &[&base], PUBLIC, || {
        command(
            "ip",
            &["route", "add", "default", "dev", "osdns-new", "metric", "5"],
            None,
        );
        wait(&new);
        assert_ne!(lease.resources()[0], first);
        assert_eq!(
            manager.snapshot(&original).unwrap().nameservers(),
            baseline.nameservers()
        );
        command(
            "ip",
            &["route", "del", "default", "dev", "osdns-new", "metric", "5"],
            None,
        );
        wait(&original);
    });
    // During a disconnect keep intent and locks. Recreate the device
    // under the same name but a different ifindex and acquire it anew.
    monitor(&vpn, &[&base], PUBLIC, true, || {
        command("ip", &["link", "delete", "osdns-ci"], None);
        std::thread::sleep(Duration::from_millis(120));
        assert!(!matches!(lease.status(), LeaseStatus::Installed(_)));
        command("ip", &["link", "add", "osdns-ci", "type", "dummy"], None);
        command("ip", &["link", "set", "osdns-ci", "up"], None);
        command(
            "ip",
            &["addr", "add", "10.0.0.1/24", "dev", "osdns-ci"],
            None,
        );
        command(
            "ip",
            &[
                "-6",
                "addr",
                "add",
                "2001:db8:1::1/64",
                "dev",
                "osdns-ci",
                "nodad",
            ],
            None,
        );
        command(
            "ip",
            &["-6", "route", "add", "default", "dev", "osdns-ci"],
            None,
        );
        wait(&original);
        assert_ne!(lease.resources()[0], first);
    });
    expect(INTERNAL, &vpn, &[&base], false);
    let control = std::env::var_os("OSDNS_DBUS_TEST_CONTROL").unwrap();
    for action in ["restart-service", "restart-bus"] {
        eprintln!("observing {action}");
        monitor(&vpn, &[&base], PUBLIC, true, || {
            assert!(
                Command::new("bash")
                    .args([control.as_os_str(), action.as_ref()])
                    .status()
                    .unwrap()
                    .success()
            );
            wait(&original);
        });
        expect(PUBLIC, &vpn, &[&base], false);
    }
    lease.restore().unwrap();
    assert!(manager.recover_stale().unwrap().is_empty());
}

#[cfg(all(feature = "network-manager", feature = "systemd-resolved"))]
#[test]
#[ignore = "requires delegated NetworkManager and resolved in a private network namespace"]
fn delegated_dns() {
    assert_eq!(isolated(), "nm-resolved");
    let base = Server::new("192.0.2.53", 1);
    let vpn = Server::new("198.51.100.53", 2);
    let nm = manager(OWN);
    assert_eq!(
        nm.capabilities().unwrap().backend,
        BackendKind::NetworkManager
    );
    let resolved = DnsManager::builder()
        .owner("org.osdns.peer")
        .backend(BackendSelection::Require(BackendKind::SystemdResolved))
        .build()
        .unwrap();
    assert!(nm.capabilities().unwrap().routing_only.available());
    let scope = DnsScope::Interface(osdns::InterfaceSelector::Name("osdns-ci".into()));
    let before = nm.snapshot(&scope).unwrap();
    let policy = DnsConfig::builder(scope.clone())
        .nameserver(vpn.address)
        .routing_domain(".")
        .build()
        .unwrap();
    let mut resource = None;
    for (first, second) in [(&nm, &resolved), (&resolved, &nm)] {
        let lease = first.apply(&policy).unwrap();
        let link = lease.resources().remove(0);
        if let Some(expected) = resource.replace(link.clone()) {
            assert_eq!(link, expected);
        }
        assert!(matches!(
            second.apply(&policy),
            Err(osdns::Error::Conflict { resource: claimed, reason: osdns::ConflictReason::AlreadyLeasedInProcess }) if claimed == link
        ));
        let deadline = Instant::now() + Duration::from_secs(4);
        while !resolved
            .snapshot(&scope)
            .is_ok_and(|c| c.nameservers() == [vpn.address])
        {
            assert!(Instant::now() < deadline, "delegated DNS did not propagate");
            std::thread::sleep(Duration::from_millis(15));
        }
        expect(PUBLIC, &vpn, &[&base], false);
        lease.restore().unwrap();
        while !resolved
            .snapshot(&scope)
            .is_ok_and(|c| c.nameservers() == [base.address])
        {
            assert!(
                Instant::now() < deadline,
                "base DNS did not return on release"
            );
            std::thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(nm.snapshot(&scope).unwrap(), before);
    }
    // Reverse the disabled family on a second, concurrently managed
    // connection. Public names stay with the catch-all on the first link.
    command(
        "ip",
        &[
            "-6",
            "addr",
            "add",
            "2001:db8::53/128",
            "dev",
            "lo",
            "nodad",
        ],
        None,
    );
    let v6 = Server::new("2001:db8::53", 4);
    command(
        "nmcli",
        &[
            "connection",
            "add",
            "type",
            "dummy",
            "ifname",
            "osdns-v6",
            "con-name",
            "osdns-v6",
            "ipv4.method",
            "disabled",
            "ipv6.method",
            "manual",
            "ipv6.addresses",
            "2001:db8:6::10/64",
            "ipv6.never-default",
            "yes",
        ],
        None,
    );
    command("nmcli", &["connection", "up", "osdns-v6"], None);
    let secondary = DnsScope::Interface(osdns::InterfaceSelector::Name("osdns-v6".into()));
    let servers_only = |scope: DnsScope, server: &Server| {
        DnsConfig::builder(scope)
            .nameserver(server.address)
            .build()
            .unwrap()
    };
    for request in [
        servers_only(scope.clone(), &v6),
        servers_only(secondary.clone(), &vpn),
    ] {
        assert!(matches!(
            nm.validate(&request),
            Err(osdns::Error::Unsupported { .. })
        ));
        assert!(nm.apply(&request).is_err());
    }
    let original_secondary = nm.snapshot(&secondary).unwrap();
    let internal = DnsConfig::builder(secondary.clone())
        .nameserver(v6.address)
        .routing_domain(INTERNAL)
        .build()
        .unwrap();
    // Without any default route NM makes every non-VPN link a
    // DNS default, even this never-default connection. Refuse that
    // propagation and verify that the original profile was restored.
    let error = nm.apply(&internal).unwrap_err();
    assert!(
        matches!(error, osdns::Error::ActivationFailed { .. }),
        "{error:?}"
    );
    assert_eq!(nm.snapshot(&secondary).unwrap(), original_secondary);
    assert!(nm.recover_stale().unwrap().is_empty());
    command(
        "nmcli",
        &[
            "connection",
            "modify",
            "osdns-ci",
            "ipv4.gateway",
            "192.0.2.1",
        ],
        None,
    );
    command("nmcli", &["connection", "up", "osdns-ci"], None);
    let default = nm.apply(&policy).unwrap();
    // Reapply keeps the same servers. The old routing suffix must already
    // be gone when update returns, without a test-side propagation delay.
    let extra = DnsConfig::builder(scope.clone())
        .nameserver(vpn.address)
        .routing_domains([".", "withdraw.osdns.test"])
        .build()
        .unwrap();
    default.update(&extra).unwrap();
    default.update(&policy).unwrap();
    assert_eq!(
        resolved.snapshot(&scope).unwrap().routing_domains(),
        policy.routing_domains()
    );
    default.update(&servers_only(scope.clone(), &vpn)).unwrap();
    assert!(
        resolved
            .snapshot(&scope)
            .unwrap()
            .routing_domains()
            .is_empty()
    );
    default.update(&policy).unwrap();
    let mut split = None;
    transition(&vpn, &[&base, &v6], PUBLIC, || {
        split = Some(nm.apply(&internal).unwrap());
    });
    let split = split.unwrap();
    assert_eq!(nm.snapshot(&secondary).unwrap(), internal);
    let deadline = Instant::now() + Duration::from_secs(4);
    while !resolved.snapshot(&secondary).is_ok_and(|c| {
        c.nameservers() == [v6.address] && c.routing_domains() == internal.routing_domains()
    }) {
        assert!(Instant::now() < deadline, "IPv6-only DNS delegation failed");
        std::thread::sleep(Duration::from_millis(20));
    }
    expect(INTERNAL, &v6, &[&vpn, &base], false);
    expect(PUBLIC, &vpn, &[&v6, &base], false);
    assert!(matches!(default.status(), LeaseStatus::Installed(_)));
    assert!(matches!(split.status(), LeaseStatus::Installed(_)));
    // The upstream file still belongs to resolved and the link settings
    // survive, but libc bypasses the stub that routes queries by suffix.
    let select_resolver = |target| command("ln", &["-sfn", target, "/etc/resolv.conf"], None);
    select_resolver("/run/systemd/resolve/resolv.conf");
    assert!(!nm.capabilities().unwrap().split_dns.available());
    assert_eq!(nm.snapshot(&secondary).unwrap(), internal);
    assert!(matches!(split.status(), LeaseStatus::Degraded(_)));
    assert!(matches!(default.status(), LeaseStatus::Degraded(_)));
    select_resolver("/run/systemd/resolve/stub-resolv.conf");
    assert!(matches!(split.status(), LeaseStatus::Installed(_)));
    transition(&vpn, &[&base, &v6], PUBLIC, || split.restore().unwrap());
    assert_eq!(nm.snapshot(&secondary).unwrap(), original_secondary);
    assert!(
        resolved
            .snapshot(&secondary)
            .unwrap()
            .routing_domains()
            .is_empty()
    );
    expect(INTERNAL, &vpn, &[&v6, &base], false);
    default.restore().unwrap();
    assert!(resolved.recover_stale().unwrap().is_empty());
}

#[cfg(feature = "network-manager")]
#[test]
#[ignore = "requires NetworkManager, private bus and disposable dummy link"]
fn nm_rebind() {
    assert_eq!(isolated(), "nm");
    let vpn = Server::new("198.51.100.53", 2);
    let base = Server::new("192.0.2.53", 1);
    let manager = manager(OWN);
    assert_eq!(
        manager.capabilities().unwrap().backend,
        BackendKind::NetworkManager
    );
    let scope = DnsScope::Interface(osdns::InterfaceSelector::Name("osdns-ci".into()));
    let config = DnsConfig::builder(scope.clone())
        .nameserver(vpn.address)
        .build()
        .unwrap();
    let before = manager.snapshot(&scope).unwrap();
    let propagated = |server: &Server| {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(3);
        let mut first = true;
        loop {
            let file = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
            if first {
                eprintln!("NetworkManager initial generated file {file:?}");
                first = false;
            }
            if file
                .lines()
                .find_map(|line| line.strip_prefix("nameserver "))
                == Some(server.address.to_string().as_str())
            {
                eprintln!(
                    "NetworkManager file selected {} after {:?}",
                    server.address,
                    start.elapsed()
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "no propagation for {}, file={file:?}",
                server.address
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    assert_eq!(before.nameservers(), [base.address]);
    propagated(&base);
    expect(PUBLIC, &base, &[&vpn], false);
    let lease = manager.apply(&config).unwrap();
    let id = lease.lease_id();
    propagated(&vpn);
    expect(PUBLIC, &vpn, &[&base], false);
    let control = std::env::var_os("OSDNS_DBUS_TEST_CONTROL").unwrap();
    for action in ["restart-service", "restart-bus"] {
        eprintln!("observing {action}");
        monitor(&vpn, &[&base], PUBLIC, true, || {
            let original_link = fs::read_to_string("/sys/class/net/osdns-ci/ifindex").unwrap();
            let original_resource = lease.resources()[0].clone();
            let started = Instant::now();
            assert!(
                Command::new("bash")
                    .args([control.as_os_str(), action.as_ref()])
                    .status()
                    .unwrap()
                    .success()
            );
            assert_ne!(
                original_link,
                fs::read_to_string("/sys/class/net/osdns-ci/ifindex").unwrap()
            );
            let deadline = Instant::now() + Duration::from_secs(8);
            while !matches!(lease.status(), LeaseStatus::Installed(_))
                || !manager
                    .snapshot(&scope)
                    .is_ok_and(|s| s.nameservers() == [vpn.address])
            {
                assert!(
                    Instant::now() < deadline,
                    "{action}: {:?} {:?} pending={:?}",
                    lease.status(),
                    manager.snapshot(&scope),
                    manager.pending_reconciliation()
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            eprintln!(
                "NetworkManager {action} rebound after {:?}",
                started.elapsed()
            );
            assert_eq!(lease.lease_id(), id);
            assert_eq!(lease.resources().len(), 1);
            assert_ne!(lease.resources()[0], original_resource);
            propagated(&vpn);
        });
        expect(PUBLIC, &vpn, &[&base], false);
    }
    lease.restore().unwrap();
    assert_eq!(manager.snapshot(&scope).unwrap(), before);
    propagated(&base);
    expect(PUBLIC, &base, &[&vpn], false);
    assert!(manager.recover_stale().unwrap().is_empty());
}

#[test]
#[ignore = "subprocess only, abrupt exit with an active configuration"]
fn crash_child() {
    let profile = isolated();
    let manager = manager(OWN);
    let mut policy =
        DnsConfig::builder(DnsScope::Global).nameserver("198.51.100.53".parse().unwrap());
    if profile.starts_with("dnsmasq") || profile.starts_with("unbound") {
        policy = policy.routing_domain(INTERNAL);
        if !profile.ends_with("-modern") {
            policy = policy.search_domain(INTERNAL);
        }
    }
    let _active = manager.apply(&policy.build().unwrap()).unwrap();
    std::process::exit(86);
}
