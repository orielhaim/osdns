//! Linux integration tests.
//!
//! These run only on Linux and skip gracefully when the corresponding system
//! components (D-Bus, systemd-resolved, NetworkManager, Openresolv) are
//! absent, so they are safe on minimal CI runners.

#![cfg(target_os = "linux")]
#![cfg(feature = "test-util")]

mod common;

use common::*;
#[cfg(feature = "systemd-resolved")]
use osdns::capability::BackendKind;
#[cfg(feature = "resolv-conf")]
use osdns::testing::manager_for_backend;

#[test]
fn detection_selects_a_real_backend_or_reports_honestly() {
    let dir = temp_dir("linux-detect");
    match osdns::DnsManager::builder()
        .owner("io.osdns.test")
        .state_dir(&dir)
        .build()
    {
        Ok(manager) => {
            let caps = manager.capabilities().unwrap();
            assert!(caps.backend.is_real());
            assert!(caps.read);
        }
        Err(osdns::Error::BackendUnavailable(_) | osdns::Error::BackendNotCompiled(_)) => {}
        Err(osdns::Error::RequiresPrivilege(_)) => {}
        Err(error) => panic!("unexpected detection error: {error}"),
    }
}

#[test]
#[cfg(feature = "systemd-resolved")]
fn resolved_backend_roundtrip_when_available() {
    if !resolve1_available() {
        return;
    }
    let dir = temp_dir("linux-resolved");
    let manager = match osdns::DnsManager::builder()
        .owner("io.osdns.test")
        .state_dir(&dir)
        .build()
    {
        Ok(manager) => manager,
        Err(osdns::Error::BackendUnavailable(_)) => return,
        Err(error) => panic!("{error:?}"),
    };
    let caps = manager.capabilities().unwrap();
    if caps.backend != BackendKind::SystemdResolved {
        return;
    }
    let interfaces = manager.interfaces().unwrap();
    let selected = std::env::var_os("OSDNS_TEST_INTERFACE");
    let target = interfaces
        .iter()
        .find(|i| {
            i.is_up
                && selected
                    .as_ref()
                    .map_or_else(|| i.name.to_string_lossy() != "lo", |name| &i.name == name)
        })
        .expect("a non-loopback interface");
    let config = osdns::DnsConfig::builder(osdns::DnsScope::Interface(
        osdns::InterfaceSelector::Name(target.name.clone()),
    ))
    .nameserver(ip("127.0.0.1"))
    .build()
    .unwrap();

    let before = manager
        .snapshot(&osdns::DnsScope::Interface(osdns::InterfaceSelector::Name(
            target.name.clone(),
        )))
        .unwrap();
    // Reading a real adapter is safe without opting into DNS mutations.
    if std::env::var("OSDNS_ALLOW_SYSTEM_MUTATION").as_deref() != Ok("1") {
        return;
    }
    assert_eq!(
        Some(target.name.clone()),
        std::env::var_os("OSDNS_TEST_INTERFACE"),
        "mutations require an explicitly selected disposable adapter"
    );
    let lease = manager.apply(&config).unwrap();
    assert_eq!(
        manager
            .snapshot(&osdns::DnsScope::Interface(osdns::InterfaceSelector::Name(
                target.name.clone()
            )))
            .unwrap()
            .nameservers(),
        &[ip("127.0.0.1")]
    );
    lease.restore().unwrap();
    let after = manager
        .snapshot(&osdns::DnsScope::Interface(osdns::InterfaceSelector::Name(
            target.name.clone(),
        )))
        .unwrap();
    assert_eq!(before.nameservers(), after.nameservers());
}

#[cfg(feature = "systemd-resolved")]
fn resolve1_available() -> bool {
    zbus_system_service("org.freedesktop.resolve1")
}

#[cfg(feature = "systemd-resolved")]
fn zbus_system_service(name: &str) -> bool {
    zruntime::block_on(async {
        let conn = zbus::Connection::system().await?;
        let proxy = zbus::fdo::DBusProxy::new(&conn).await?;
        Ok::<_, zbus::Error>(proxy.name_has_owner(name.try_into()?).await?)
    })
    .unwrap_or(false)
}

#[test]
#[cfg(feature = "resolv-conf")]
fn dhcp_file_replacement_race_is_transitional() {
    if std::env::var("OSDNS_ALLOW_SYSTEM_MUTATION").as_deref() != Ok("1") {
        return;
    }
    let dir = temp_dir("linux-dhcp-race");
    let manager = manager_for_backend(
        "io.osdns.test",
        &dir,
        osdns::BackendKind::ResolvConfFile,
        std::time::Duration::from_secs(30),
    )
    .unwrap();
    if manager.capabilities().unwrap().backend != osdns::BackendKind::ResolvConfFile {
        return;
    }
    if !std::path::Path::new("/etc/resolv.conf").is_file() {
        return;
    }
    let Ok(original) = std::fs::read("/etc/resolv.conf") else {
        return;
    };
    if std::path::Path::new("/etc/resolv.conf").is_symlink() {
        return;
    }
    let config = osdns::DnsConfig::builder(osdns::DnsScope::Global)
        .nameserver(ip("127.0.0.1"))
        .build()
        .unwrap();
    let before = manager.snapshot(&osdns::DnsScope::Global).unwrap();
    let lease = match manager.apply(&config) {
        Ok(lease) => lease,
        Err(osdns::Error::RequiresPrivilege(_)) => return,
        Err(error) => panic!("unexpected apply error: {error}"),
    };

    let resource = lease.resources()[0].clone();
    let (sender, receiver) = std::sync::mpsc::channel();
    let handle = manager
        .watch(std::sync::Arc::new(move |event| {
            sender.send(event.clone()).unwrap();
        }))
        .unwrap();

    // DHCP-style delete/recreate churn around /etc/resolv.conf.
    for _ in 0..5 {
        std::fs::remove_file("/etc/resolv.conf").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write("/etc/resolv.conf", &original).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let event = receiver
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    assert!(matches!(event,
        osdns::DnsEvent::ResourceChanged { resource: changed } |
        osdns::DnsEvent::ResourceRemoved { resource: changed } if changed == resource));
    handle.stop();

    // Another actor restored the original file; teardown must leave it intact.
    assert!(std::path::Path::new("/etc/resolv.conf").is_file());
    assert_eq!(manager.snapshot(&osdns::DnsScope::Global).unwrap(), before);
    lease.restore().unwrap();
    assert_eq!(std::fs::read("/etc/resolv.conf").unwrap(), original);
}
