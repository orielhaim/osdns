//! Isolated OS resolver lab. Run tools/dns-lab/linux.sh, or use the
//! documented disposable macOS setup. No host mutation in ordinary tests.
#![cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "freebsd",
    all(target_os = "windows", feature = "windows")
))]

#[path = "dns_lab/server.rs"]
mod server;
use server::Server;

use std::net::ToSocketAddrs;
use std::process::Command;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use osdns::Preference;
use osdns::{
    BackendKind, BackendSelection, ConflictPolicy, DnsConfig, DnsManager, DnsScope, LeaseStatus,
};
use uuid::Uuid;

const OWN: &str = "org.osdns.resolver-lab";
const INTERNAL: &str = "corp.osdns-lab.example.net";
const PUBLIC: &str = "public.osdns-lab.example.net";

fn unique(suffix: &str, tcp: bool) -> String {
    format!(
        "{}-{}.{suffix}",
        if tcp { "tcp" } else { "udp" },
        Uuid::new_v4().simple()
    )
}

fn lookup(name: &str) -> std::io::Result<Vec<std::net::IpAddr>> {
    // ToSocketAddrs uses the host's getaddrinfo for non-literal names.
    (format!("{name}."), 0)
        .to_socket_addrs()
        .map(|addresses| addresses.map(|a| a.ip()).collect())
}

fn expect(suffix: &str, expected: &Server, others: &[&Server], tcp: bool) {
    let name = unique(suffix, tcp);
    let answers = lookup(&name).unwrap_or_else(|e| panic!("{name} failed: {e}"));
    let queries = expected.received(&name);
    for (i, kind) in [1, 28].into_iter().enumerate() {
        assert!(
            answers.contains(&expected.answer[i]),
            "{name}: {answers:?}, {queries:?}"
        );
        assert!(
            queries.iter().any(|q| q.kind == kind && q.tcp == tcp),
            "missing query {kind} for {name}: {queries:?}"
        );
    }
    for server in others {
        assert!(
            server.received(&name).is_empty(),
            "unexpected query for {name} at {}",
            server.address
        );
    }
}

#[cfg(not(target_os = "windows"))]
fn global(server: &Server) -> DnsConfig {
    DnsConfig::builder(DnsScope::Global)
        .nameserver(server.address)
        .build()
        .unwrap()
}

#[cfg(not(target_os = "windows"))]
fn split(server: &Server, searchable: bool) -> DnsConfig {
    let mut policy = DnsConfig::builder(DnsScope::Global)
        .nameserver(server.address)
        .routing_domain(INTERNAL);
    if searchable {
        policy = policy.search_domain(INTERNAL);
    }
    policy.build().unwrap()
}

#[cfg(not(target_os = "windows"))]
fn transition(expected: &Server, others: &[&Server], suffix: &str, action: impl FnOnce()) {
    monitor(expected, others, suffix, false, action)
}

// Service downtime is a different test from live make-before-break. Record the
// interruption and all fallback traffic, and require clean recovery in both.
fn monitor(
    expected: &Server,
    others: &[&Server],
    suffix: &str,
    disruptive: bool,
    action: impl FnOnce(),
) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let stop = AtomicBool::new(false);
    let mut samples = Vec::new();
    let prefix = format!("probe-{}", Uuid::new_v4().simple());
    let (ready, run) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let prefix = &prefix;
        let stop = &stop;
        let samples = &mut samples;
        scope.spawn(move || {
            while !stop.load(Ordering::Acquire) {
                let name = format!("{prefix}-{}.{suffix}", samples.len());
                let start = Instant::now();
                let answer = lookup(&name);
                let elapsed = start.elapsed();
                let correct = answer
                    .as_ref()
                    .is_ok_and(|addresses| expected.answer.iter().all(|ip| addresses.contains(ip)))
                    && expected.received(&name).iter().any(|q| q.at >= start);
                samples.push((start, elapsed, correct, answer.is_err()));
                if ready.send((start, correct)).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(12));
            }
        });
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert!(
                run.recv_timeout(Duration::from_secs(5)).unwrap().1,
                "bad pre-transition resolver"
            );
            action();
            let finished = Instant::now();
            let deadline = finished + Duration::from_secs(6);
            let mut consecutive = 0;
            while consecutive < 3 || finished.elapsed() < Duration::from_millis(150) {
                let (start, correct) = run
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .unwrap();
                assert!(
                    Instant::now() < deadline,
                    "the native resolver did not recover"
                );
                if start >= finished {
                    consecutive = if correct { consecutive + 1 } else { 0 };
                }
            }
        }));
        stop.store(true, Ordering::Release);
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
    });
    let wrong = others
        .iter()
        .flat_map(|s| s.queries())
        .filter(|q| q.name.starts_with(&prefix))
        .count();
    let mut failed = 0;
    let mut interruption = Duration::ZERO;
    let mut recovery = Duration::ZERO;
    let mut failure_start = None;
    let unavailable = samples.iter().filter(|s| s.3).count();
    for &(start, elapsed, correct, _) in &samples {
        if correct {
            if let Some(failed_at) = failure_start.take() {
                recovery = recovery.max((start + elapsed).duration_since(failed_at));
            }
        } else {
            failed += 1;
            let first = *failure_start.get_or_insert(start);
            interruption = interruption.max((start + elapsed).duration_since(first));
        }
    }
    eprintln!(
        "transition probes={} failed={failed} unavailable={unavailable} unexpected={wrong} interruption={interruption:?} recovery={recovery:?} max_lookup={:?} disruptive={disruptive}",
        samples.len(),
        samples.iter().map(|s| s.1).max().unwrap()
    );
    assert!(samples.len() > 2);
    assert!(failure_start.is_none(), "last lookup still failed");
    if !disruptive {
        assert_eq!((wrong, failed), (0, 0));
    }
}

#[cfg(target_os = "linux")]
#[path = "dns_lab/linux.rs"]
mod linux;

#[cfg(target_os = "macos")]
#[path = "dns_lab/macos.rs"]
mod macos;

#[cfg(any(target_os = "windows", target_os = "freebsd", target_os = "netbsd"))]
fn await_selection(suffix: &str, expected: &Server, previous: &Server) {
    let start = Instant::now();
    let mut previous_queries = 0;
    loop {
        let name = unique(suffix, false);
        let results = lookup(&name);
        previous_queries += previous.received(&name).len();
        if results.is_ok_and(|a| expected.answer.iter().all(|ip| a.contains(ip)))
            && !expected.received(&name).is_empty()
        {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "system resolver did not select {} for {suffix}, queries at prior receiver={previous_queries}",
            expected.address
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    eprintln!(
        "resolver switched after {:?}, old upstream queries={previous_queries}",
        start.elapsed()
    );
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
#[path = "dns_lab/bsd.rs"]
mod bsd;

#[cfg(target_os = "windows")]
#[path = "dns_lab/windows.rs"]
mod windows;
