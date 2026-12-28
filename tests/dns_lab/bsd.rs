use super::*;
use std::io::Write;
use std::process::Stdio;

#[test]
#[ignore = "requires an isolated BSD guest provisioned by tools/dns-lab/bsd.sh"]
fn native_resolution_and_withdrawal() {
    let os = std::env::consts::OS;
    assert_eq!(
        std::env::var("OSDNS_LAB_BACKEND").unwrap(),
        format!("disposable-{os}")
    );
    assert_eq!(
        std::env::var("OSDNS_ALLOW_SYSTEM_MUTATION").as_deref(),
        Ok("1")
    );
    let kind = match std::env::var("OSDNS_BSD_PROFILE").unwrap().as_str() {
        "direct" => BackendKind::ResolvConfFile,
        "openresolv" => BackendKind::Openresolv,
        _ => panic!("unknown BSD profile"),
    };
    let base = Server::new("192.0.2.53", 1);
    let vpn = Server::new("198.51.100.53", 2);
    let other = Server::new("203.0.113.53", 3);
    let manager = DnsManager::builder()
        .owner(OWN)
        .backend(BackendSelection::Require(kind))
        .conflict_policy(ConflictPolicy::Enforce)
        .build()
        .unwrap();
    assert_eq!(manager.capabilities().unwrap().backend, kind);
    assert!(manager.validate(&split(&vpn, false)).is_err());
    expect(PUBLIC, &base, &[&vpn, &other], false);
    let lease = manager.apply(&global(&vpn)).unwrap();
    assert!(matches!(lease.status(), LeaseStatus::Installed(_)));
    await_selection(PUBLIC, &vpn, &base);
    expect(INTERNAL, &vpn, &[&base, &other], true);
    let native = std::env::var("OSDNS_BSD_RESOLVCONF").unwrap();
    let dhcp = |server: &Server| {
        let mut child = Command::new(&native)
            .args(["-a", "em0.dhclient"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "nameserver {}", server.address).unwrap();
        assert!(child.wait().unwrap().success());
    };
    transition(&vpn, &[&base, &other], PUBLIC, || {
        if kind == BackendKind::Openresolv {
            dhcp(&other);
        }
        // An unrelated native link appears and disappears. The owned input
        // remains effective throughout both topology events.
        let nic = "bridge127";
        for operation in ["create", "destroy"] {
            assert!(
                Command::new("ifconfig")
                    .args([nic, operation])
                    .status()
                    .unwrap()
                    .success()
            );
        }
    });
    assert!(matches!(lease.status(), LeaseStatus::Installed(_)));
    lease.restore().unwrap();
    let underlying = if kind == BackendKind::Openresolv {
        &other
    } else {
        &base
    };
    await_selection(PUBLIC, underlying, &vpn);
    expect(PUBLIC, underlying, &[&vpn], false);
    if kind == BackendKind::Openresolv {
        dhcp(&base);
    }
    assert!(manager.recover_stale().unwrap().is_empty());
}
