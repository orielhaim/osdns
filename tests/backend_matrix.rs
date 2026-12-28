//! Real-backend integration matrix: every platform backend is exercised
//! end-to-end (apply → snapshot → restore) in the environment where it is
//! available, behind the `OSDNS_ALLOW_SYSTEM_MUTATION` gate.
//!
//! Availability checks are explicit: a test that cannot run because its
//! backend is missing fails the gate only when the gate is open, so silent
//! skips are visible in CI.

#![cfg(feature = "test-util")]
#![cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "macos",
    target_os = "windows"
))]

mod common;

use common::*;
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"))]
use osdns::Error;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use osdns::InterfaceSelector;
use osdns::testing::manager_for_backend;
use osdns::{BackendKind, DnsConfig, DnsScope};
#[cfg(any(target_os = "freebsd", target_os = "linux", target_os = "netbsd"))]
use std::net::IpAddr;
#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
use std::sync::Arc;
#[cfg(any(target_os = "freebsd", target_os = "linux", target_os = "netbsd"))]
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Duration;
#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
use std::time::Instant;
#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

fn mutation_gate_open() -> bool {
    std::env::var("OSDNS_ALLOW_SYSTEM_MUTATION").as_deref() == Ok("1")
}

fn pinned_manager(
    tag: &str,
    kind: BackendKind,
) -> std::result::Result<(osdns::DnsManager, TestDir), osdns::Error> {
    let dir = temp_dir(tag);
    let manager = manager_for_backend("io.osdns.matrix", &dir, kind, Duration::from_secs(30))?;
    Ok((manager, dir))
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
fn bsd_system_guard() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(target_os = "linux")]
fn linux_resolvconf_guard() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
fn resolvconf_binary() -> PathBuf {
    [
        "/usr/local/sbin/resolvconf",
        "/sbin/resolvconf",
        "/usr/sbin/resolvconf",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| path.is_file())
    .expect("openresolv resolvconf must be installed")
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
fn run_resolvconf(args: &[&str], input: Option<&[u8]>) -> Output {
    let mut command = Command::new(resolvconf_binary());
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if input.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    let mut child = command.spawn().expect("spawn resolvconf");
    if let Some(input) = input {
        child
            .stdin
            .take()
            .expect("resolvconf stdin")
            .write_all(input)
            .expect("write resolvconf stdin");
    }
    let output = child.wait_with_output().expect("wait for resolvconf");
    assert!(
        output.status.success(),
        "resolvconf {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
fn resolvconf_key_exists(tag: &str) -> bool {
    let output = run_resolvconf(&["-i"], None);
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .any(|key| key == tag)
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
fn active_nameserver() -> IpAddr {
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap();
    text.lines()
        .filter_map(|line| line.strip_prefix("nameserver "))
        .filter_map(|address| address.trim().parse::<IpAddr>().ok())
        .find(|address| !address.is_unspecified() && !address.is_loopback())
        .expect("active libc configuration must contain a non-local nameserver")
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
struct ForeignRecord(String);

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
impl ForeignRecord {
    fn register() -> Self {
        let tag = format!("eth17.other-{}", uuid::Uuid::new_v4().simple());
        assert!(!resolvconf_key_exists(&tag));
        run_resolvconf(&["-m", "17", "-a", &tag], Some(b"nameserver 192.0.2.251\n"));
        Self(tag)
    }
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
impl Drop for ForeignRecord {
    fn drop(&mut self) {
        let _ = Command::new(resolvconf_binary())
            .args(["-f", "-d", &self.0])
            .output();
    }
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
fn wait_for_event(receiver: &std::sync::mpsc::Receiver<osdns::DnsEvent>, resource: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let event = receiver.recv_timeout(remaining).expect("watch event");
        let event_resource = match &event {
            osdns::DnsEvent::ResourceChanged { resource }
            | osdns::DnsEvent::ResourceRemoved { resource } => resource,
            _ => continue,
        };
        if event_resource.as_str() == resource {
            return;
        }
    }
    panic!("watch event was not delivered before the deadline");
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
struct BsdResolvFileGuard {
    target: PathBuf,
    backup: PathBuf,
    _directory: tempfile::TempDir,
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
impl BsdResolvFileGuard {
    fn new() -> Self {
        let target = PathBuf::from("/etc/resolv.conf");
        let directory = tempfile::tempdir().unwrap();
        let backup = directory.path().join("resolv.conf");
        let output = Command::new("cp")
            .arg("-p")
            .arg(&target)
            .arg(&backup)
            .output()
            .expect("run cp");
        assert!(output.status.success(), "copy /etc/resolv.conf: {output:?}");
        let output = Command::new("chflags")
            .arg("0")
            .arg(&target)
            .output()
            .expect("clear resolv.conf flags");
        assert!(
            output.status.success(),
            "clear resolv.conf flags: {output:?}"
        );
        Self {
            target,
            backup,
            _directory: directory,
        }
    }

    fn restore(&self) {
        let _ = Command::new("chflags")
            .arg("0")
            .arg(self.target.to_str().unwrap())
            .output();
        let _ = std::fs::remove_file(&self.target);
        let output = Command::new("cp")
            .arg("-p")
            .arg(&self.backup)
            .arg(&self.target)
            .output()
            .expect("run cp");
        assert!(
            output.status.success(),
            "restore /etc/resolv.conf: {output:?}"
        );
    }
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
impl Drop for BsdResolvFileGuard {
    fn drop(&mut self) {
        self.restore();
        let _ = std::fs::remove_file(&self.backup);
    }
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
fn metric_for_tag(tag: &str) -> Option<i64> {
    for directory in ["/var/run/resolvconf/metrics", "/run/resolvconf/metrics"] {
        let Ok(entries) = std::fs::read_dir(directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(metric) = name.strip_suffix(&format!(" {tag}")) {
                return metric.parse().ok();
            }
        }
    }
    None
}

#[test]
fn pinned_manager_retains_its_state_directory() {
    let (manager, state_dir) = pinned_manager("matrix-state-dir", BackendKind::Fake).unwrap();
    assert!(state_dir.is_dir());
    let config = DnsConfig::builder(DnsScope::Global)
        .nameserver(ip("127.0.0.1"))
        .build()
        .unwrap();
    manager.apply(&config).unwrap().restore().unwrap();
}

#[cfg(target_os = "linux")]
fn active_nameserver() -> IpAddr {
    ip("192.0.2.1")
}

#[cfg(target_os = "linux")]
pub(crate) fn up_interface(manager: &osdns::DnsManager) -> Option<osdns::InterfaceInfo> {
    let name = std::env::var_os("OSDNS_TEST_INTERFACE")
        .expect("mutation tests require OSDNS_TEST_INTERFACE naming a disposable adapter");
    manager
        .interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.is_up && i.name == name)
}

#[test]
#[cfg(target_os = "linux")]
fn matrix_systemd_resolved_lifecycle() {
    if !mutation_gate_open() {
        return;
    }
    let (manager, _state_dir) =
        match pinned_manager("matrix-resolved", BackendKind::SystemdResolved) {
            Ok(pair) => pair,
            Err(Error::BackendUnavailable(_)) => {
                panic!("gate is open: systemd-resolved must be available on this VM")
            }
            Err(error) => panic!("unexpected error: {error}"),
        };
    assert_eq!(
        manager.capabilities().unwrap().backend,
        BackendKind::SystemdResolved
    );
    let target = up_interface(&manager).expect("the disposable interface must be up");
    let scope = DnsScope::Interface(InterfaceSelector::Name(target.name.clone()));
    let before = manager.snapshot(&scope).unwrap();
    let config = DnsConfig::builder(scope.clone())
        .nameserver(ip("127.0.0.1"))
        .nameserver(ip("::1"))
        .search_domain("search.test")
        .routing_domain("route.test")
        .routing_domain(".")
        .build()
        .unwrap();

    let mut baseline_handles = 0;
    for cycle in 0..17 {
        let lease = manager
            .apply(&config)
            .expect("systemd-resolved apply must succeed when opted in");
        let actual = manager.snapshot(&scope).unwrap();
        assert_eq!(actual.nameservers(), config.nameservers());
        assert_eq!(actual.search_domains(), config.search_domains());
        assert_eq!(actual.routing_domains(), config.routing_domains());
        lease.restore().unwrap();
        assert_eq!(manager.snapshot(&scope).unwrap(), before);
        let handles = std::fs::read_dir("/proc/self/fd").unwrap().count();
        if cycle == 0 {
            baseline_handles = handles;
        } else {
            assert_eq!(
                handles, baseline_handles,
                "completed leases must release native identity handles"
            );
        }
    }
    let injector = osdns::testing::FaultInjector::new();
    manager.install_fault_injector(injector.clone());
    let resource = format!("linux:link:ifindex:{}", target.index)
        .parse()
        .unwrap();
    for point in [
        osdns::testing::TxPoint::AfterCapture,
        osdns::testing::TxPoint::AfterPrepared,
    ] {
        injector.fail_at(point, "native identity lifetime boundary");
        assert!(manager.apply(&config).is_err());
        injector.clear();
        manager.abandon_journal(&resource).unwrap();
        assert_eq!(manager.snapshot(&scope).unwrap(), before);
        assert_eq!(
            std::fs::read_dir("/proc/self/fd").unwrap().count(),
            baseline_handles
        );
    }
    if let Some(control) = std::env::var_os("OSDNS_DBUS_TEST_CONTROL") {
        let set_dns = |server: &str| {
            assert!(
                std::process::Command::new("resolvectl")
                    .args(["dns", target.name.to_str().unwrap(), server])
                    .status()
                    .unwrap()
                    .success()
            );
        };
        let native_dns = || {
            let output = std::process::Command::new("busctl")
                .args([
                    "get-property",
                    "org.freedesktop.resolve1",
                    &format!("/org/freedesktop/resolve1/link/_3{}", target.index),
                    "org.freedesktop.resolve1.Link",
                    "DNSEx",
                ])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        };
        set_dns("192.0.2.53:8853#resolver.example");
        let advanced = native_dns();
        assert!(advanced.contains("8853 \"resolver.example\""), "{advanced}");
        let lease = manager.apply(&config).unwrap();
        assert_eq!(
            manager.snapshot(&scope).unwrap().nameservers(),
            config.nameservers()
        );
        assert!(matches!(
            manager.recover_stale().unwrap().as_slice(),
            [osdns::RecoveryOutcome::Busy { .. }]
        ));
        lease.restore().unwrap();
        assert_eq!(native_dns(), advanced);
        assert!(matches!(
            manager.snapshot(&scope),
            Err(Error::Unsupported { .. })
        ));
        set_dns("");
        control_dbus(&control, "resolved-use-stub");
        assert!(matches!(
            manager.capabilities(),
            Err(Error::BackendUnavailable(_))
        ));
        assert!(matches!(
            manager.apply(&config),
            Err(Error::BackendUnavailable(_))
        ));
        assert_eq!(manager.snapshot(&scope).unwrap(), before);
        control_dbus(&control, "resolved-use-foreign");
    }
    assert_dbus_watch(&manager, &resource, &scope, |server| {
        let status = std::process::Command::new("resolvectl")
            .args(["dns", target.name.to_str().unwrap(), server])
            .status()
            .unwrap();
        assert!(status.success());
    });
}

#[test]
#[cfg(target_os = "linux")]
fn matrix_network_manager_lifecycle() {
    if !mutation_gate_open() {
        return;
    }
    let (manager, state_dir) = pinned_manager("matrix-nm", BackendKind::NetworkManager).unwrap();
    let target = up_interface(&manager).expect("the disposable interface must be up");
    let iface = target.name.to_str().unwrap();
    let scope = DnsScope::Interface(InterfaceSelector::Name(target.name.clone()));
    let before = manager.snapshot(&scope).unwrap();
    let config = DnsConfig::builder(scope.clone())
        .nameserver(ip("192.0.2.54"))
        .build()
        .unwrap();
    let lease = manager.apply(&config).unwrap();
    std::thread::scope(|threads| {
        for _ in 0..4 {
            threads.spawn(|| {
                assert_eq!(
                    manager.snapshot(&scope).unwrap().nameservers(),
                    config.nameservers()
                );
            });
        }
    });
    let output = std::process::Command::new("nmcli")
        .args(["-g", "IP4.DNS", "device", "show", iface])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        "192.0.2.54"
    );
    let resource = lease.resources()[0].clone();
    lease.restore().unwrap();
    assert_eq!(manager.snapshot(&scope).unwrap(), before);
    if let Some(control) = std::env::var_os("OSDNS_DBUS_TEST_CONTROL") {
        manager
            .apply(&config)
            .unwrap()
            .debug_release_locks_keep_journal();
        let reopened = manager_for_backend(
            "io.osdns.matrix",
            &state_dir,
            BackendKind::NetworkManager,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(matches!(&reopened.recover_stale().unwrap()[..],
            [osdns::RecoveryOutcome::Restored { resource: restored, .. }] if restored == &resource));
        assert_eq!(reopened.snapshot(&scope).unwrap(), before);

        let orphaned = manager.apply(&config).unwrap();
        orphaned.debug_release_locks_keep_journal();
        let journal = std::fs::read_dir(state_dir.join("journal"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let valid = std::fs::read(&journal).unwrap();
        let mut corrupted: serde_json::Value = serde_json::from_slice(&valid).unwrap();
        assert!(
            corrupted["identity"]["data"]["network-manager"]
                .as_object_mut()
                .unwrap()
                .remove("bus_guid")
                .is_some()
        );
        let bytes = serde_json::to_vec(&corrupted).unwrap();
        std::fs::write(&journal, &bytes).unwrap();
        assert!(matches!(
            reopened.recover_stale(),
            Err(osdns::Error::JournalCorrupt(_))
        ));
        assert_eq!(std::fs::read(&journal).unwrap(), bytes);
        assert_eq!(
            reopened.snapshot(&scope).unwrap().nameservers(),
            config.nameservers()
        );
        std::fs::write(&journal, valid).unwrap();
        reopened.abandon_journal(&resource).unwrap();
        control_dbus(&control, "restart-nm-no-dns");
        assert!(matches!(
            manager.capabilities(),
            Err(Error::BackendUnavailable(_))
        ));
        assert!(matches!(
            manager.apply(&config),
            Err(Error::BackendUnavailable(_))
        ));
        assert_eq!(manager.snapshot(&scope).unwrap(), before);
        control_dbus(&control, "restart-nm-default");
        let stale = manager.apply(&config).unwrap();
        control_dbus(&control, "restart-service");
        // The service fixture replaced the kernel link. Restoration of
        // the old lease must leave its replacement untouched.
        assert_ne!(up_interface(&manager).unwrap().index, target.index);
        stale.restore().unwrap();
        assert_eq!(manager.snapshot(&scope).unwrap(), before);
    }
    assert_dbus_watch(&manager, &resource, &scope, |server| {
        let status = std::process::Command::new("nmcli")
            .args(["device", "modify", iface, "ipv4.dns", server])
            .status()
            .unwrap();
        assert!(status.success());
    });
}

#[cfg(target_os = "linux")]
fn assert_dbus_watch(
    manager: &osdns::DnsManager,
    resource: &osdns::ResourceId,
    scope: &DnsScope,
    change: impl Fn(&str),
) {
    let (sender, receiver) = std::sync::mpsc::channel();
    let watch = manager
        .watch(std::sync::Arc::new(move |event| {
            let _ = sender.send((std::time::Instant::now(), event.clone()));
        }))
        .unwrap();
    let changed = || {
        let target = up_interface(manager).expect("fixture recreated its link");
        osdns::DnsEvent::ResourceChanged {
            resource: format!("linux:link:ifindex:{}", target.index)
                .parse()
                .unwrap(),
        }
    };
    let wait = |after, allow_aggregate| {
        let changed = changed();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let (delivered, event) = receiver
                .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                .unwrap();
            // Both daemons can signal only the aggregate DNS property. A
            // restart must still deliver the authoritative per-link rescan.
            if delivered >= after
                && (event == changed
                    || (allow_aggregate && event == osdns::DnsEvent::EffectiveConfigurationChanged))
            {
                break;
            }
        }
    };
    let verify_edit = |server| {
        let started = std::time::Instant::now();
        change(server);
        wait(started, true);
        assert_eq!(
            manager.snapshot(scope).unwrap().nameservers(),
            &[ip(server)]
        );
    };
    verify_edit("192.0.2.55");
    assert!(watch.is_active());
    if let Some(control) = std::env::var_os("OSDNS_DBUS_TEST_CONTROL") {
        while receiver.try_recv().is_ok() {}
        let started = std::time::Instant::now();
        control_dbus(&control, "stop-service");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while watch.is_active() {
            assert!(
                std::time::Instant::now() < deadline,
                "watch stayed healthy with no service owner"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        while let Ok((delivered, event)) = receiver.recv_timeout(Duration::from_millis(250)) {
            assert!(
                delivered < started
                    || !matches!(event, osdns::DnsEvent::ResourceChanged { resource: ref found } if found == resource),
                "a missing owner emitted a spurious resource event"
            );
            assert!(std::time::Instant::now() < deadline);
        }
        assert!(!watch.is_active());
        control_dbus(&control, "start-service");
        wait(started, false);
        assert!(watch.is_active());
        for (action, server) in [
            ("restart-service", "192.0.2.56"),
            ("restart-bus", "192.0.2.57"),
        ] {
            let restarted = std::time::Instant::now();
            control_dbus(&control, action);
            wait(restarted, false);
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while receiver.recv_timeout(Duration::from_millis(120)).is_ok() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "restart events did not settle"
                );
            }
            verify_edit(server);
            verify_edit("192.0.2.58");
            assert!(watch.is_active());
        }
        control_dbus(&control, "stop-bus");
        assert!(manager.snapshot(scope).is_err());
    }
    let stopped = std::time::Instant::now();
    watch.stop();
    assert!(stopped.elapsed() < Duration::from_secs(2));
    while receiver.try_recv().is_ok() {}
    assert_eq!(
        receiver.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Disconnected)
    );
}

#[cfg(target_os = "linux")]
fn control_dbus(control: &std::ffi::OsStr, action: &str) {
    let status = std::process::Command::new("bash")
        .args([control, action.as_ref()])
        .status()
        .unwrap();
    assert!(status.success(), "{action}: {status}");
}

#[test]
#[cfg(target_os = "linux")]
fn matrix_resolvconf_lifecycle() {
    if !mutation_gate_open() {
        return;
    }
    let _guard = linux_resolvconf_guard();
    let (manager, _state_dir) = match pinned_manager("matrix-resolvconf", BackendKind::Openresolv) {
        Ok(pair) => pair,
        Err(Error::BackendUnavailable(_)) => {
            panic!("gate is open: openresolv must be installed on this VM")
        }
        Err(error) => panic!("unexpected error: {error}"),
    };
    let capabilities = manager.capabilities().unwrap();
    assert_eq!(capabilities.backend, BackendKind::Openresolv);
    assert!(!capabilities.per_interface_dns);
    assert!(!capabilities.split_dns.available());
    let scope = DnsScope::Global;
    let config = DnsConfig::builder(scope.clone())
        .nameserver(active_nameserver())
        .build()
        .unwrap();
    let before = manager.snapshot(&scope).unwrap();
    let lease = manager
        .apply(&config)
        .expect("openresolv apply must succeed when opted in");
    assert!(
        manager
            .snapshot(&scope)
            .unwrap()
            .nameservers()
            .contains(&config.nameservers()[0])
    );
    lease.restore().unwrap();
    assert_eq!(manager.snapshot(&scope).unwrap(), before);
}

#[test]
#[cfg(target_os = "linux")]
fn matrix_classic_is_not_openresolv() {
    if std::env::var_os("OSDNS_EXPECT_CLASSIC_RESOLVCONF").is_none() {
        return;
    }
    let state = temp_dir("matrix-classic-resolvconf");
    let error = manager_for_backend(
        "io.osdns.classic-resolvconf",
        &state,
        BackendKind::Openresolv,
        Duration::from_secs(10),
    )
    .unwrap_err();
    match error {
        Error::BackendUnavailable(detail) => assert!(
            detail.contains("openresolv"),
            "classic resolvconf rejection was not explicit: {detail}"
        ),
        error => panic!("unexpected error: {error}"),
    }
}

#[test]
#[cfg(target_os = "linux")]
fn matrix_openresolv_passthrough_is_rejected() {
    if std::env::var_os("OSDNS_EXPECT_OPENRESOLV_PASSTHROUGH").is_none() {
        return;
    }
    let error = osdns::DnsManager::builder()
        .owner("io.osdns.openresolv-passthrough")
        .build()
        .unwrap_err();
    match error {
        Error::BackendUnavailable(detail) => assert!(
            detail.to_lowercase().contains("resolv"),
            "passthrough rejection was not explicit: {detail}"
        ),
        error => panic!("unexpected error: {error}"),
    }
}

#[test]
#[cfg(target_os = "linux")]
fn matrix_direct_resolv_conf_lifecycle() {
    if !mutation_gate_open() {
        return;
    }
    if !std::path::Path::new("/etc/resolv.conf").is_file()
        || std::path::Path::new("/etc/resolv.conf").is_symlink()
    {
        panic!("gate is open: /etc/resolv.conf must be a regular file on this VM");
    }
    let Ok(original) = std::fs::read("/etc/resolv.conf") else {
        return;
    };
    let (manager, _state_dir) = match pinned_manager("matrix-direct", BackendKind::ResolvConfFile) {
        Ok(pair) => pair,
        Err(error) => panic!("unexpected error: {error}"),
    };
    let capabilities = manager.capabilities().unwrap();
    assert_eq!(capabilities.backend, BackendKind::ResolvConfFile);
    assert!(!capabilities.per_interface_dns);
    assert!(!capabilities.split_dns.available());
    let scope = DnsScope::Global;
    let config = DnsConfig::builder(scope.clone())
        .nameserver(ip("127.0.0.1"))
        .build()
        .unwrap();

    let lease = match manager.apply(&config) {
        Ok(lease) => lease,
        Err(error) => panic!("unexpected apply error: {error}"),
    };
    let content = std::fs::read("/etc/resolv.conf").unwrap();
    let text = String::from_utf8_lossy(&content);
    assert!(text.contains("nameserver 127.0.0.1"), "{text}");

    // External write between apply and restore is never overwritten.
    std::fs::write("/etc/resolv.conf", b"nameserver 203.0.113.9\n").unwrap();
    let failure = lease.restore().unwrap_err();
    assert!(failure.error.is_external_modification());
    std::fs::write("/etc/resolv.conf", &original).unwrap();
    failure.lease.restore().unwrap();
    assert_eq!(std::fs::read("/etc/resolv.conf").unwrap(), original);
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
#[test]
fn matrix_bsd_detection_capabilities_and_resolver_limits() {
    if !mutation_gate_open() {
        return;
    }
    let _guard = bsd_system_guard();
    let state = temp_dir("matrix-bsd-detect");
    let manager = osdns::DnsManager::builder()
        .owner("io.osdns.detect")
        .state_dir(&state)
        .build()
        .expect("openresolv must own /etc/resolv.conf in this VM");
    let capabilities = manager.capabilities().unwrap();
    assert_eq!(capabilities.backend, BackendKind::Openresolv);
    assert!(capabilities.read);
    assert!(capabilities.global_dns);
    assert!(!capabilities.per_interface_dns);
    assert!(capabilities.search_domains);
    assert!(!capabilities.split_dns.available());
    assert!(!capabilities.default_route);
    assert!(capabilities.watch);
    assert!(!capabilities.cache_flush);
    assert!(!manager.interfaces().unwrap().is_empty());

    let too_many_servers = DnsConfig::builder(DnsScope::Global)
        .nameservers([
            ip("192.0.2.1"),
            ip("192.0.2.2"),
            ip("192.0.2.3"),
            ip("192.0.2.4"),
        ])
        .build()
        .unwrap();
    assert!(manager.validate(&too_many_servers).is_err());
    let too_many_searches = DnsConfig::builder(DnsScope::Global)
        .nameserver(active_nameserver())
        .search_domains([
            "a.test", "b.test", "c.test", "d.test", "e.test", "f.test", "g.test",
        ])
        .build()
        .unwrap();
    assert!(manager.validate(&too_many_searches).is_err());
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
#[test]
fn matrix_bsd_custom_openresolv_state_is_refused() {
    if std::env::var_os("OSDNS_BSD_CUSTOM_STATE").is_none() {
        return;
    }
    let state = temp_dir("matrix-bsd-custom-state");
    let error = manager_for_backend(
        "io.osdns.custom-state",
        &state,
        BackendKind::Openresolv,
        Duration::from_secs(10),
    )
    .unwrap_err();
    assert!(matches!(error, Error::BackendUnavailable(_)), "{error:?}");
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
#[test]
fn matrix_bsd_openresolv_lifecycle_watch_and_external_modification() {
    if !mutation_gate_open() {
        return;
    }
    let _guard = bsd_system_guard();
    let original_live = std::fs::read("/etc/resolv.conf").unwrap();
    let (manager, _state_dir) = pinned_manager("matrix-bsd-openresolv", BackendKind::Openresolv)
        .expect("construct openresolv backend");
    let scope = DnsScope::Global;
    let config = DnsConfig::builder(scope.clone())
        .nameserver(active_nameserver())
        .search_domain("matrix.test")
        .build()
        .unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    let watch = manager
        .watch(Arc::new(move |event| {
            let _ = sender.send(event.clone());
        }))
        .unwrap();
    let lease = manager.apply(&config).expect("apply openresolv record");
    let resource = lease.resources()[0].clone();
    assert!(
        resource
            .as_str()
            .starts_with(&format!("{}:openresolv:tun0.osdns-", std::env::consts::OS))
    );
    let owned_key = resource.as_str().rsplit(':').next().unwrap();
    let actual = manager.snapshot(&scope).unwrap();
    assert!(actual.nameservers().contains(&config.nameservers()[0]));
    assert!(
        actual
            .search_domains()
            .contains(&config.search_domains()[0])
    );
    run_resolvconf(
        &["-a", owned_key, "-m", "0"],
        Some(b"nameserver 192.0.2.250\n"),
    );
    wait_for_event(&receiver, resource.as_str());
    let failure = lease.restore().unwrap_err();
    assert!(failure.error.is_external_modification());
    run_resolvconf(&["-d", owned_key, "-f"], None);
    failure.lease.restore().unwrap();
    assert!(!resolvconf_key_exists(owned_key));
    assert_eq!(std::fs::read("/etc/resolv.conf").unwrap(), original_live);
    watch.stop();
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
#[test]
fn matrix_bsd_openresolv_preserves_other_keys_and_metrics() {
    if !mutation_gate_open() {
        return;
    }
    let _guard = bsd_system_guard();
    let original_live = std::fs::read("/etc/resolv.conf").unwrap();
    let foreign = ForeignRecord::register();
    assert_eq!(metric_for_tag(&foreign.0), Some(17));
    let (manager, _state_dir) =
        pinned_manager("matrix-bsd-existing", BackendKind::Openresolv).unwrap();
    let active = active_nameserver();
    let config = DnsConfig::builder(DnsScope::Global)
        .nameserver(active)
        .build()
        .unwrap();
    let lease = manager.apply(&config).unwrap();
    lease.restore().unwrap();
    let restored_nameservers = manager
        .snapshot(&DnsScope::Global)
        .unwrap()
        .nameservers()
        .to_vec();
    assert!(restored_nameservers.contains(&ip("192.0.2.251")));
    assert!(restored_nameservers.contains(&active));
    assert_eq!(metric_for_tag(&foreign.0), Some(17));
    let restored_live = std::fs::read("/etc/resolv.conf").unwrap();
    let restored_text = String::from_utf8_lossy(&restored_live);
    for line in String::from_utf8_lossy(&original_live).lines() {
        if !line.trim().is_empty() {
            assert!(restored_text.lines().any(|candidate| candidate == line));
        }
    }
    assert!(
        restored_text
            .lines()
            .any(|line| line == "nameserver 192.0.2.251")
    );
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
#[test]
fn bsd_openresolv_child_process_helper() {
    let Ok(state) = std::env::var("OSDNS_BSD_CHILD_STATE") else {
        return;
    };
    let server = std::env::var("OSDNS_BSD_CHILD_SERVER").unwrap();
    let manager = manager_for_backend(
        "io.osdns.matrix",
        std::path::Path::new(&state),
        BackendKind::Openresolv,
        Duration::from_secs(30),
    )
    .unwrap();
    let config = DnsConfig::builder(DnsScope::Global)
        .nameserver(ip(&server))
        .build()
        .unwrap();
    let lease = manager.apply(&config).unwrap();
    std::fs::write(
        PathBuf::from(state).join("bsd-child-applied"),
        lease.resources()[0].as_str().rsplit(':').next().unwrap(),
    )
    .unwrap();
    std::process::exit(0);
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
#[test]
fn matrix_bsd_openresolv_crash_recovery() {
    if !mutation_gate_open() {
        return;
    }
    let _guard = bsd_system_guard();
    let original_live = std::fs::read("/etc/resolv.conf").unwrap();
    let state = temp_dir("matrix-bsd-recovery");
    let server = active_nameserver().to_string();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "bsd_openresolv_child_process_helper",
            "--test-threads=1",
        ])
        .env("OSDNS_BSD_CHILD_STATE", &state)
        .env("OSDNS_BSD_CHILD_SERVER", &server)
        .spawn()
        .unwrap();
    let ready = state.join("bsd-child-applied");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !ready.exists() && Instant::now() < deadline {
        assert!(
            child.try_wait().unwrap().is_none(),
            "BSD child exited before apply"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(ready.exists(), "BSD child did not finish apply");
    child.wait().unwrap();
    let manager = manager_for_backend(
        "io.osdns.matrix",
        &state,
        BackendKind::Openresolv,
        Duration::from_secs(30),
    )
    .unwrap();
    let outcomes = manager.recover_stale().unwrap();
    assert_eq!(outcomes.len(), 1, "{outcomes:?}");
    assert!(
        matches!(outcomes[0], osdns::RecoveryOutcome::Restored { .. }),
        "{outcomes:?}"
    );
    assert!(!resolvconf_key_exists(
        &std::fs::read_to_string(ready).unwrap()
    ));
    assert_eq!(std::fs::read("/etc/resolv.conf").unwrap(), original_live);
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
#[test]
fn matrix_bsd_direct_resolv_conf_lifecycle_and_metadata() {
    if !mutation_gate_open() {
        return;
    }
    let _guard = bsd_system_guard();
    let file = BsdResolvFileGuard::new();
    let original = std::fs::read(&file.target).unwrap();
    let original_metadata = std::fs::metadata(&file.target).unwrap();
    let (manager, _state_dir) =
        pinned_manager("matrix-bsd-direct", BackendKind::ResolvConfFile).unwrap();
    let config = DnsConfig::builder(DnsScope::Global)
        .nameserver(ip("192.0.2.10"))
        .search_domain("matrix.test")
        .build()
        .unwrap();
    let lease = manager.apply(&config).unwrap();
    assert!(
        lease.resources()[0]
            .as_str()
            .starts_with(&format!("{}:resolv-conf", std::env::consts::OS))
    );
    let applied = std::fs::metadata(&file.target).unwrap();
    use std::os::unix::fs::MetadataExt;
    assert_eq!(applied.uid(), original_metadata.uid());
    assert_eq!(applied.gid(), original_metadata.gid());
    assert_eq!(applied.mode() & 0o7777, original_metadata.mode() & 0o7777);
    assert_eq!(applied.nlink(), 1);
    lease.restore().unwrap();
    assert_eq!(std::fs::read(&file.target).unwrap(), original);
    let restored = std::fs::metadata(&file.target).unwrap();
    assert_eq!(restored.uid(), original_metadata.uid());
    assert_eq!(restored.gid(), original_metadata.gid());
    assert_eq!(restored.mode(), original_metadata.mode());
    assert_eq!(restored.nlink(), original_metadata.nlink());
    assert_eq!(
        restored.modified().unwrap(),
        original_metadata.modified().unwrap()
    );
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
#[test]
fn matrix_bsd_direct_resolv_conf_watch_and_external_modification() {
    if !mutation_gate_open() {
        return;
    }
    let _guard = bsd_system_guard();
    let file = BsdResolvFileGuard::new();
    let (manager, _state_dir) =
        pinned_manager("matrix-bsd-direct-watch", BackendKind::ResolvConfFile).unwrap();
    let config = DnsConfig::builder(DnsScope::Global)
        .nameserver(ip("192.0.2.12"))
        .build()
        .unwrap();
    let lease = manager.apply(&config).unwrap();
    let resource = lease.resources()[0].clone();
    let (sender, receiver) = std::sync::mpsc::channel();
    let watch = manager
        .watch(Arc::new(move |event| {
            let _ = sender.send(event.clone());
        }))
        .unwrap();
    std::fs::write(&file.target, b"nameserver 192.0.2.250\n").unwrap();
    #[cfg(target_os = "freebsd")]
    {
        let output = Command::new("chflags")
            .arg("0")
            .arg(&file.target)
            .output()
            .unwrap();
        assert!(output.status.success(), "clear external flags: {output:?}");
    }
    wait_for_event(&receiver, resource.as_str());
    let failure = lease.restore().unwrap_err();
    assert!(failure.error.is_external_modification());
    failure.lease.abandon().unwrap();
    file.restore();
    watch.stop();
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
#[test]
fn matrix_bsd_direct_resolv_conf_refusals_and_absent_restore() {
    if !mutation_gate_open() {
        return;
    }
    let _guard = bsd_system_guard();
    let file = BsdResolvFileGuard::new();
    let (manager, _state_dir) =
        pinned_manager("matrix-bsd-direct-refuse", BackendKind::ResolvConfFile).unwrap();
    let config = DnsConfig::builder(DnsScope::Global)
        .nameserver(ip("192.0.2.11"))
        .build()
        .unwrap();

    std::fs::remove_file(&file.target).unwrap();
    std::os::unix::fs::symlink(&file.backup, &file.target).unwrap();
    let error = manager.apply(&config).unwrap_err();
    assert!(matches!(error, Error::Unsupported { .. }), "{error:?}");
    std::fs::remove_file(&file.target).unwrap();

    file.restore();
    std::fs::write(&file.target, b"# Generated by custom-manager\n").unwrap();
    let error = manager.apply(&config).unwrap_err();
    assert!(matches!(error, Error::Unsupported { .. }), "{error:?}");

    file.restore();
    let flag = if cfg!(target_os = "netbsd") {
        "uappnd"
    } else {
        "uarch"
    };
    let output = Command::new("chflags")
        .args([flag, file.target.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success(), "chflags {flag} failed: {output:?}");
    let error = manager.apply(&config).unwrap_err();
    assert!(matches!(error, Error::Unsupported { .. }), "{error:?}");
    let output = Command::new("chflags")
        .arg("0")
        .arg(file.target.to_str().unwrap())
        .output()
        .unwrap();
    assert!(output.status.success(), "chflags clear failed: {output:?}");

    file.restore();
    std::fs::remove_file(&file.target).unwrap();
    let lease = manager.apply(&config).unwrap();
    lease.restore().unwrap();
    assert!(!file.target.exists());
    file.restore();
}

#[cfg(target_os = "windows")]
#[rstest::rstest]
#[case(&["127.0.0.1"])]
#[case(&["::1"])]
#[case(&["127.0.0.1", "::1"])]
fn matrix_windows_ip_helper_and_nrpt_lifecycle(#[case] servers: &[&str]) {
    if !mutation_gate_open() {
        return;
    }
    let (manager, _state_dir) = match pinned_manager("matrix-win", BackendKind::WindowsIpHelper) {
        Ok(pair) => pair,
        Err(error) => panic!("unexpected error: {error}"),
    };
    let target = windows_test_interface(&manager);
    let scope = DnsScope::Interface(InterfaceSelector::Name(target.name.clone()));
    let before = manager.snapshot(&scope).unwrap();
    let config = DnsConfig::builder(scope.clone())
        .nameservers(servers.iter().map(|server| ip(server)))
        .search_domain("matrix.test")
        .routing_domain("matrix.test")
        .build()
        .unwrap();

    let lease = match manager.apply(&config) {
        Ok(lease) => lease,
        Err(error) => panic!("unexpected apply error: {error}"),
    };
    // A search policy uses one field on each stack plus an independent
    // NRPT rule. The adapter's default servers must remain unchanged.
    let resources = lease.resources();
    assert_eq!(resources.len(), 3, "{resources:?}");
    assert!(
        resources[0..2]
            .iter()
            .all(|r| r.as_str().ends_with(":search"))
    );
    assert_eq!(
        lease.ownership(&resources[2]),
        Some(osdns::Ownership::Overlay)
    );
    let snapshot = manager.snapshot(&scope).unwrap();
    assert_eq!(snapshot.nameservers(), before.nameservers());
    assert_eq!(snapshot.search_domains(), config.search_domains());
    // Exercise an adapter default without installing a system-wide root
    // rule on the CI machine.
    let adapter = DnsConfig::builder(scope.clone())
        .nameservers(servers.iter().map(|server| ip(server)))
        .build()
        .unwrap();
    lease.update(&adapter).unwrap();
    assert_eq!(
        manager.snapshot(&scope).unwrap().nameservers(),
        adapter.nameservers()
    );
    lease.update(&config).unwrap();
    assert_eq!(manager.snapshot(&scope).unwrap(), snapshot);
    lease.restore().unwrap();
    assert_eq!(manager.snapshot(&scope).unwrap(), before);
}

#[test]
#[cfg(target_os = "macos")]
fn matrix_macos_synthetic_service() {
    if !mutation_gate_open() {
        return;
    }
    let (manager, _state_dir) =
        match pinned_manager("matrix-macos", BackendKind::MacosSystemConfiguration) {
            Ok(pair) => pair,
            Err(error) => panic!("unexpected error: {error}"),
        };
    let scope = DnsScope::Interface(InterfaceSelector::Default);
    let config = DnsConfig::builder(scope.clone())
        .nameserver(ip("127.0.0.1"))
        .routing_domain("matrix.test")
        .build()
        .unwrap();

    let lease = match manager.apply(&config) {
        Ok(lease) => lease,
        Err(error) => panic!("unexpected apply error: {error}"),
    };
    assert_eq!(lease.resources().len(), 1);
    assert!(lease.resources()[0].as_str().starts_with("macos:service:"));
    assert!(matches!(
        lease.status(),
        osdns::LeaseStatus::Installed(osdns::Verification::ResolverOrder)
    ));
    assert!(manager.recover_stale().unwrap().is_empty());
    lease.restore().unwrap();
}
