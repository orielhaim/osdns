//! macOS integration tests.
//!
//! Read-only tests run against the real SystemConfiguration store. Tests that
//! mutate DNS state are gated behind `OSDNS_ALLOW_SYSTEM_MUTATION=1` and must
//! only run on disposable machines with administrator privileges.

#![cfg(all(target_os = "macos", feature = "macos"))]
#![cfg(feature = "test-util")]

mod common;

use common::*;
use osdns::{BackendKind, DnsConfig, DnsManager, DnsScope, InterfaceSelector};

fn real_manager(tag: &str) -> Option<(DnsManager, TestDir)> {
    let dir = temp_dir(tag);
    match DnsManager::builder()
        .owner("io.osdns.test")
        .state_dir(&dir)
        .build()
    {
        Ok(manager) => Some((manager, dir)),
        Err(osdns::Error::RequiresPrivilege(_)) => None,
        Err(error) => panic!("unexpected builder error: {error}"),
    }
}

#[test]
fn default_backend_is_system_configuration() {
    let Some((manager, _state_dir)) = real_manager("macos-backend") else {
        return;
    };
    let caps = manager.capabilities().unwrap();
    assert_eq!(caps.backend, BackendKind::MacosSystemConfiguration);
    assert!(caps.read);
    assert!(caps.per_interface_dns);
    assert!(caps.split_dns.available());
    assert!(caps.default_route);
    assert!(caps.watch);
}

#[test]
fn interfaces_listing_is_read_only() {
    let Some((manager, _state_dir)) = real_manager("macos-interfaces") else {
        return;
    };
    let interfaces = manager.interfaces().unwrap();
    assert!(!interfaces.is_empty());
}

#[test]
fn snapshot_of_primary_service_is_read_only() {
    let Some((manager, _state_dir)) = real_manager("macos-snapshot") else {
        return;
    };
    let snapshot = manager.snapshot(&DnsScope::Global).unwrap();
    let _ = snapshot;
    let snapshot = manager
        .snapshot(&DnsScope::Interface(InterfaceSelector::Default))
        .unwrap();
    let _ = snapshot;
}

#[test]
fn root_routing_domain_is_a_native_catch_all() {
    let Some((manager, _state_dir)) = real_manager("macos-root") else {
        return;
    };
    let config = DnsConfig::builder(DnsScope::Interface(InterfaceSelector::Default))
        .nameserver(ip("127.0.0.1"))
        .routing_domain(".")
        .build()
        .unwrap();
    manager.validate(&config).unwrap();
}

#[test]
fn synthetic_services_do_not_mutate_the_primary_service_or_create_resolver_files() {
    if std::env::var("OSDNS_ALLOW_SYSTEM_MUTATION").as_deref() != Ok("1") {
        return;
    }
    let (manager, state) = real_manager("macos-synthetic").unwrap();
    let scope = DnsScope::Global;
    let before = manager.snapshot(&scope).unwrap();
    let suffix = format!("{}.osdns.test", uuid::Uuid::new_v4().simple());
    let path = std::path::PathBuf::from("/etc/resolver").join(&suffix);
    let config = DnsConfig::builder(scope.clone())
        .nameserver(ip("127.0.0.1"))
        .routing_domain(&suffix)
        .build()
        .unwrap();
    let lease = manager.apply(&config).unwrap();
    let id = lease.resources()[0].clone();
    assert!(id.as_str().starts_with("macos:service:"));
    assert!(!path.exists());
    assert!(!state.join("journal").exists());
    let live = manager.snapshot(&scope).unwrap();
    assert_eq!(before.nameservers(), live.nameservers());
    assert!(!live.search_domains().iter().any(|d| d.as_str() == suffix));
    let next = DnsConfig::builder(scope.clone())
        .nameserver(ip("::1"))
        .routing_domain(&suffix)
        .build()
        .unwrap();
    lease.update(&next).unwrap();
    assert_eq!(lease.resources(), [id]);
    assert!(matches!(
        lease.status(),
        osdns::LeaseStatus::Installed(osdns::Verification::ResolverOrder)
    ));
    lease.restore().unwrap();
    assert!(!path.exists());
}

#[test]
fn watchers_start_and_stop_cleanly() {
    let Some((manager, _state_dir)) = real_manager("macos-watch") else {
        return;
    };
    for _ in 0..8 {
        manager.watch(std::sync::Arc::new(|_| {})).unwrap().stop();
    }
}
