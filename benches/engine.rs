//! Snapshot, no-op, full installation and update costs. Use the in-memory
//! backend with real locking, journal publication and durable release.

#![cfg(feature = "test-util")]
#![allow(missing_docs)]

use std::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};

use osdns::testing::{FakeDns, manager_for_testing};
use osdns::{DnsConfig, DnsScope, InterfaceSelector};

fn bench_manager(dir: &std::path::Path) -> (osdns::DnsManager, FakeDns) {
    let fake = FakeDns::new();
    let manager = manager_for_testing(
        "io.osdns.bench",
        &dir.join("state"),
        &fake,
        Duration::from_secs(30),
    )
    .unwrap();
    (manager, fake)
}

fn config(ns: &str) -> DnsConfig {
    DnsConfig::builder(DnsScope::Interface(InterfaceSelector::Index(1)))
        .nameserver(ns.parse().unwrap())
        .build()
        .unwrap()
}

fn bench_snapshot(c: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _) = bench_manager(dir.path());
    c.bench_function("snapshot", |b| {
        b.iter(|| {
            let state = manager.snapshot(&DnsScope::Interface(InterfaceSelector::Index(1)));
            black_box(state).unwrap();
        })
    });
}

fn bench_noop_apply(c: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let (manager, fake) = bench_manager(dir.path());
    let config = config("1.1.1.1");
    fake.external_change("fake:interface:1", (&config).into())
        .unwrap();
    let before = fake.generation("fake:interface:1").unwrap();
    c.bench_function("noop_apply", |b| {
        b.iter(|| {
            let lease = manager.apply(black_box(&config)).unwrap();
            assert!(lease.is_noop());
            lease.restore().unwrap();
        })
    });
    assert_eq!(fake.generation("fake:interface:1").unwrap(), before);
}

fn bench_apply_verify_restore(c: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _) = bench_manager(dir.path());
    c.bench_function("apply_verify_restore", |b| {
        b.iter(|| {
            let lease = manager.apply(black_box(&config("1.1.1.1"))).unwrap();
            black_box(&lease);
            lease.restore().unwrap();
        })
    });
}

fn bench_alternating_updates(c: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _) = bench_manager(dir.path());
    let lease = manager.apply(&config("1.1.1.1")).unwrap();
    let mut toggle = false;
    c.bench_function("alternating_update", |b| {
        b.iter(|| {
            toggle = !toggle;
            let next = if toggle { "8.8.8.8" } else { "1.1.1.1" };
            lease.update(black_box(&config(next))).unwrap();
        })
    });
    lease.restore().unwrap();
}

criterion_group!(
    benches,
    bench_snapshot,
    bench_noop_apply,
    bench_apply_verify_restore,
    bench_alternating_updates
);
criterion_main!(benches);
