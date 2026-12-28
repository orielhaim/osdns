use super::*;
use osdns::InterfaceSelector;

fn setup() -> (DnsManager, DnsScope) {
    assert_eq!(
        std::env::var("OSDNS_LAB_BACKEND").as_deref(),
        Ok("disposable-windows")
    );
    assert_eq!(
        std::env::var("OSDNS_ALLOW_SYSTEM_MUTATION").as_deref(),
        Ok("1")
    );
    let adapter = std::env::var_os("OSDNS_TEST_INTERFACE").unwrap();
    assert_eq!(adapter, "osdns-ci-loopback");
    let manager = DnsManager::builder()
        .owner(OWN)
        .backend(BackendSelection::Require(BackendKind::WindowsIpHelper))
        .conflict_policy(ConflictPolicy::Enforce)
        .build()
        .unwrap();
    (
        manager,
        DnsScope::Interface(InterfaceSelector::Name(adapter)),
    )
}

fn private(scope: &DnsScope, server: std::net::IpAddr) -> DnsConfig {
    DnsConfig::builder(scope.clone())
        .nameserver(server)
        .routing_domain(INTERNAL)
        .build()
        .unwrap()
}

#[test]
#[ignore = "requires an isolated Windows guest with only the lab adapter"]
fn adapter_and_nrpt_selection() {
    let (manager, scope) = setup();
    let base = Server::new("192.0.2.53", 1);
    let vpn = Server::new("198.51.100.53", 2);
    let other = Server::new("203.0.113.53", 3);
    let ipv6 = Server::new("2001:db8::53", 4);
    let original = manager.snapshot(&scope).unwrap();
    assert_eq!(original.nameservers(), &[base.address]);
    expect(PUBLIC, &base, &[&vpn, &other], false);
    let split = private(&scope, vpn.address);
    let lease = manager.apply(&split).unwrap();
    assert_eq!(manager.snapshot(&scope).unwrap(), original);
    assert!(matches!(lease.status(), LeaseStatus::Installed(_)));
    await_selection(INTERNAL, &vpn, &base);
    expect(INTERNAL, &vpn, &[&base], false);
    expect(INTERNAL, &vpn, &[&base], true);
    expect(PUBLIC, &base, &[&vpn], false);
    lease.update(&private(&scope, other.address)).unwrap();
    await_selection(INTERNAL, &other, &vpn);
    expect(INTERNAL, &other, &[&base, &vpn], false);
    lease.update(&split).unwrap();
    await_selection(INTERNAL, &vpn, &other);
    let default = DnsConfig::builder(scope.clone())
        .nameserver(vpn.address)
        .build()
        .unwrap();
    monitor(&vpn, &[&base, &other], INTERNAL, true, || {
        lease.update(&default).unwrap()
    });
    expect(PUBLIC, &vpn, &[&base], false);
    monitor(&vpn, &[&base, &other], INTERNAL, true, || {
        lease.update(&split).unwrap()
    });
    await_selection(PUBLIC, &base, &vpn);
    expect(INTERNAL, &vpn, &[&base], false);
    lease.update(&private(&scope, ipv6.address)).unwrap();
    await_selection(INTERNAL, &ipv6, &vpn);
    expect(INTERNAL, &ipv6, &[&base, &vpn], false);
    lease.restore().unwrap();
    await_selection(INTERNAL, &base, &ipv6);
    expect(INTERNAL, &base, &[&vpn, &other, &ipv6], false);
    assert_eq!(manager.snapshot(&scope).unwrap(), original);

    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "windows::abrupt_exit"])
        .status()
        .unwrap();
    assert_eq!(child.code(), Some(86));
    await_selection(INTERNAL, &vpn, &base);
    let recovered = manager.recover_stale().unwrap();
    assert!(
        matches!(&recovered[..], [osdns::RecoveryOutcome::Restored { .. }]),
        "{recovered:?}"
    );
    await_selection(INTERNAL, &base, &vpn);
    expect(INTERNAL, &base, &[&vpn, &other, &ipv6], false);
}

#[test]
#[ignore = "child of adapter_and_nrpt_selection"]
fn abrupt_exit() {
    let (manager, scope) = setup();
    let _active = manager
        .apply(&private(&scope, "198.51.100.53".parse().unwrap()))
        .unwrap();
    std::process::exit(86);
}

#[test]
#[ignore = "requires a disposable Windows guest with a lab-only adapter"]
fn offline_adapter_recovery() {
    use std::os::windows::process::CommandExt;

    let (manager, scope) = setup();
    let original = manager.snapshot(&scope).unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "windows::abrupt_adapter_exit"])
        .status()
        .unwrap();
    assert_eq!(child.code(), Some(86));
    assert_ne!(manager.snapshot(&scope).unwrap(), original);

    let toggle = |enable: bool| {
        let action = if enable { "Enable" } else { "Disable" };
        let command = format!(
            "$ErrorActionPreference='Stop'; {action}-NetAdapter -Name osdns-ci-loopback -Confirm:$false"
        );
        let status = Command::new("powershell.exe")
            .creation_flags(0x08000000) // CREATE_NO_WINDOW
            .args(["-NoProfile", "-NonInteractive", "-Command", &command])
            .status()
            .unwrap();
        assert!(status.success(), "{action}-NetAdapter failed");
    };
    toggle(false);
    let offline = manager.recover_stale();
    toggle(true);
    let deadline = Instant::now() + Duration::from_secs(15);
    while manager.snapshot(&scope).is_err() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    let offline = offline.unwrap();
    let online = manager.recover_stale().unwrap();
    eprintln!("disabled adapter recovery {offline:?}, reconnected {online:?}");
    assert!(!offline.is_empty());
    assert!(offline.iter().all(|outcome| matches!(
        outcome,
        osdns::RecoveryOutcome::IdentityMismatch { .. }
            | osdns::RecoveryOutcome::Restored { .. }
            | osdns::RecoveryOutcome::JournalCleared { .. }
    )));
    assert!(online.iter().all(|outcome| matches!(
        outcome,
        osdns::RecoveryOutcome::Restored { .. } | osdns::RecoveryOutcome::JournalCleared { .. }
    )));
    assert_eq!(manager.snapshot(&scope).unwrap(), original);
    assert!(manager.recover_stale().unwrap().is_empty());
}

#[test]
#[ignore = "child of offline_adapter_recovery"]
fn abrupt_adapter_exit() {
    let (manager, scope) = setup();
    let policy = DnsConfig::builder(scope)
        .nameserver("198.51.100.53".parse().unwrap())
        .nameserver("2001:db8::53".parse().unwrap())
        .search_domain(INTERNAL)
        .build()
        .unwrap();
    let _lease = manager.apply(&policy).unwrap();
    std::process::exit(86);
}
