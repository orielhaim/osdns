use super::*;

fn manager(owner: &str) -> DnsManager {
    assert_eq!(
        std::env::var("OSDNS_LAB_BACKEND").as_deref(),
        Ok("disposable-macos")
    );
    assert_eq!(
        std::env::var("OSDNS_ALLOW_SYSTEM_MUTATION").as_deref(),
        Ok("1")
    );
    DnsManager::builder()
        .owner(owner)
        .backend(BackendSelection::Require(
            BackendKind::MacosSystemConfiguration,
        ))
        .conflict_policy(ConflictPolicy::Enforce)
        .build()
        .unwrap()
}

#[test]
#[ignore = "requires a disposable Mac with controlled addresses and DNS"]
fn synthetic_selection() {
    let daemon = manager(OWN);
    let other = manager("org.osdns.other-lab-client");
    let base = Server::new("192.0.2.53", 1);
    let vpn = Server::new("198.51.100.53", 2);
    let scoped = Server::new("203.0.113.53", 3);
    let v6 = Server::new("2001:db8::53", 4);
    let base_lease = other
        .apply(
            &DnsConfig::builder(DnsScope::Global)
                .nameserver(base.address)
                .priority(150_000)
                .build()
                .unwrap(),
        )
        .unwrap();
    expect(PUBLIC, &base, &[&vpn], false);
    let lease = daemon.apply(&global(&vpn)).unwrap();
    expect(PUBLIC, &vpn, &[&base], false);
    expect(PUBLIC, &vpn, &[&base], true);
    let specific = other.apply(&split(&scoped, false)).unwrap();
    expect(INTERNAL, &scoped, &[&vpn, &base], false);
    expect(PUBLIC, &vpn, &[&base, &scoped], false);
    specific.restore().unwrap();
    lease.update(&split(&vpn, false)).unwrap();
    expect(INTERNAL, &vpn, &[&base], false);
    expect(PUBLIC, &base, &[&vpn], false);
    let combined = DnsConfig::builder(DnsScope::Global)
        .nameserver(vpn.address)
        .routing_domain(INTERNAL)
        .search_domain("search.osdns-lab.example.net")
        .default_route(true)
        .build()
        .unwrap();
    transition(&vpn, &[&base, &scoped], INTERNAL, || {
        lease.update(&combined).unwrap();
    });
    assert_eq!(lease.resources().len(), 2);
    assert!(
        lease
            .resources()
            .iter()
            .all(|id| lease.ownership(id) == Some(osdns::Ownership::Session))
    );
    assert!(matches!(lease.status(), LeaseStatus::Installed(_)));
    let unqualified = format!("short-{}", Uuid::new_v4().simple());
    let _ = (unqualified.as_str(), 0)
        .to_socket_addrs()
        .unwrap()
        .collect::<Vec<_>>();
    assert!(
        !vpn.received(&format!("{unqualified}.search.osdns-lab.example.net"))
            .is_empty()
    );
    assert!(
        vpn.received(&format!("{unqualified}.{INTERNAL}"))
            .is_empty()
    );
    lease.update(&global(&v6)).unwrap();
    assert_eq!(lease.resources().len(), 1);
    expect(PUBLIC, &v6, &[&vpn, &base], false);
    lease.update(&global(&vpn)).unwrap();
    if let Some(control) = std::env::var_os("OSDNS_LAB_CONTROL") {
        let path = std::path::Path::new(&control);
        assert!(path.is_absolute());
        for action in [
            "ethernet",
            "wifi",
            "disconnect-reconnect",
            "sleep-wake",
            "restart-configd",
        ] {
            let disruptive = matches!(
                action,
                "disconnect-reconnect" | "sleep-wake" | "restart-configd"
            );
            monitor(&vpn, &[&base], PUBLIC, disruptive, || {
                assert!(Command::new(path).arg(action).status().unwrap().success());
            });
        }
    }
    lease.restore().unwrap();
    expect(PUBLIC, &base, &[&vpn], false);
    // Exit without Rust destructors and check server-side session teardown.
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "macos::session_exit"])
        .status()
        .unwrap();
    assert_eq!(child.code(), Some(86));
    let deadline = Instant::now() + Duration::from_secs(5);
    while !matches!(base_lease.status(), LeaseStatus::Installed(_)) {
        assert!(
            Instant::now() < deadline,
            "stale synthetic resolver after process exit"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    expect(PUBLIC, &base, &[&vpn], false);
    base_lease.restore().unwrap();
}

#[test]
#[ignore = "child of synthetic_selection"]
fn session_exit() {
    let daemon = manager(OWN);
    let _lease = daemon
        .apply(
            &DnsConfig::builder(DnsScope::Global)
                .nameserver("198.51.100.53".parse().unwrap())
                .build()
                .unwrap(),
        )
        .unwrap();
    std::process::exit(86);
}
