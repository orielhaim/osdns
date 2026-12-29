//! Topology changes and the point at which a replacement intent takes effect.
#![cfg(feature = "test-util")]

mod common;

use common::*;
use osdns::testing::{FakeOp, FakeState, manager_for_testing_with_policy};
use osdns::{
    ConflictPolicy, DnsConfig, DnsScope, Error, InterfaceSelector, LeaseStatus, RecoveryOutcome,
};
use std::time::{Duration, Instant};

fn follow(selector: InterfaceSelector) -> DnsConfig {
    DnsConfig::builder(DnsScope::Interface(selector))
        .nameserver(ip("192.0.2.53"))
        .build()
        .unwrap()
}

fn wait_until(mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(6);
    while !ready() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for native reconciliation"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn active_default_moves_both_ways_without_rewriting_healthy_resources() {
    let dir = temp_dir("follow-default");
    let fake = FakeDns::new();
    let manager = manager_for_testing_with_policy(
        "route-owner",
        &dir,
        &fake,
        Duration::from_secs(1),
        ConflictPolicy::Enforce,
    )
    .unwrap();
    fake.external_change(IFACE2, state_with("203.0.113.1"))
        .unwrap();
    let config = follow(InterfaceSelector::Default);
    let lease = manager.apply(&config).unwrap();
    let id = lease.lease_id();
    for (index, target, released, base) in [
        (2, IFACE2, IFACE1, FakeState::Empty),
        (1, IFACE1, IFACE2, state_with("203.0.113.1")),
    ] {
        fake.set_default_interface(Some(index)).unwrap();
        wait_until(|| {
            lease.resources() == [resource_id(target)]
                && matches!(lease.status(), LeaseStatus::Installed(_))
        });
        assert_eq!(lease.lease_id(), id);
        assert_eq!(lease.intent(), config);
        assert_eq!(fake.current_state(released).unwrap(), Some(base));
        let generation = fake.generation(target).unwrap();
        for _ in 0..16 {
            fake.set_default_interface(Some(index)).unwrap();
        }
        wait_until(|| manager.pending_reconciliation().is_empty());
        assert_eq!(fake.generation(target).unwrap(), generation);
        assert_eq!(journal_files(&dir).len(), 1);
    }
    lease.restore().unwrap();
    assert_eq!(manager.debug_enforce_refs(), 0);
    assert!(!manager.debug_enforce_watching());
    assert!(manager.pending_reconciliation().is_empty());
    assert!(journal_files(&dir).is_empty());
}

#[test]
fn disconnection_and_busy_new_route_retain_the_old_lease() {
    let f = new_fixture("busy-route");
    let policy = follow(InterfaceSelector::Default);
    let lease = f.manager.apply(&policy).unwrap();
    let occupied = f.manager.apply(&iface_config(2, "203.0.113.44")).unwrap();
    f.fake.set_default_interface(None).unwrap();
    assert!(lease.refresh().is_err());
    assert!(!matches!(lease.status(), LeaseStatus::Installed(_)));
    f.fake.set_default_interface(Some(2)).unwrap();
    assert!(matches!(lease.refresh(), Err(Error::Conflict { .. })));
    assert_eq!(lease.resources(), [resource_id(IFACE1)]);
    assert_eq!(
        f.fake.current_state(IFACE1).unwrap(),
        Some((&policy).into())
    );
    assert_eq!(
        f.fake.current_state(IFACE2).unwrap(),
        Some(state_with("203.0.113.44"))
    );
    occupied.restore().unwrap();
    lease.refresh().unwrap();
    assert_eq!(lease.resources(), [resource_id(IFACE2)]);
    lease.restore().unwrap();
    assert!(journal_files(&f.dir).is_empty());
}

#[test]
fn a_name_follows_recreation_but_an_index_never_adopts_a_reused_selector() {
    let f = new_fixture("selector-reuse");
    let policy = follow(InterfaceSelector::Name("eth0".into()));
    let lease = f.manager.apply(&policy).unwrap();
    f.fake
        .recreate_interface(1, "eth0", state_with("192.0.2.99"));
    lease.refresh().unwrap();
    assert_eq!(
        f.fake.current_state(IFACE1).unwrap(),
        Some((&policy).into())
    );
    lease.restore().unwrap();
    assert_eq!(
        f.fake.current_state(IFACE1).unwrap(),
        Some(state_with("192.0.2.99"))
    );

    let pinned = follow(InterfaceSelector::Index(1));
    let lease = f.manager.apply(&pinned).unwrap();
    f.fake
        .recreate_interface(1, "eth0", state_with("192.0.2.77"));
    assert!(matches!(
        lease.update(&pinned),
        Err(Error::ResourceIdentity { .. })
    ));
    assert!(matches!(
        lease.refresh(),
        Err(Error::ResourceIdentity { .. })
    ));
    assert!(matches!(lease.status(), LeaseStatus::Degraded(_)));
    lease.restore().unwrap();
    assert_eq!(
        f.fake.current_state(IFACE1).unwrap(),
        Some(state_with("192.0.2.77"))
    );
}

#[test]
fn failed_new_target_and_failed_retained_target_roll_back_without_breaking_old_policy() {
    let f = new_multi_fixture("transition-rollback");
    let initial = routing_config(&["old.example"]);
    let next = routing_config(&["new.example"]);
    let lease = f.manager.apply(&initial).unwrap();
    let original = lease.resources();
    for skipped in [0, 1] {
        f.fake
            .inject_backend_failure_after(FakeOp::Apply, skipped, 1, "unavailable target");
        assert!(lease.update(&next).is_err());
        assert_eq!(lease.intent(), initial);
        assert_eq!(lease.resources(), original);
        assert!(matches!(lease.status(), LeaseStatus::Installed(_)));
        assert_eq!(
            f.fake.current_state("fake:resolver:new.example").unwrap(),
            Some(FakeState::Empty)
        );
        assert_eq!(journal_files(&f.dir).len(), original.len());
    }
    lease.restore().unwrap();
}

#[rstest::rstest]
#[case::partial_write(true, false)]
#[case::earlier_verified_write(false, false)]
#[case::unpublished_evidence(false, true)]
fn failed_install_keeps_the_changed_addition_locked_until_refresh(
    #[case] partial: bool,
    #[case] publication_fails: bool,
) {
    let f = new_multi_fixture("install-residue");
    let old = routing_config(&["old.example"]);
    let next = routing_config(&["one.example", "two.example"]);
    let lease = f.manager.apply(&old).unwrap();
    let original = lease.resources();
    let extra = resource_id("fake:resolver:one.example");
    if partial {
        f.fake.inject_partial_apply_failure(1);
    } else {
        f.fake
            .inject_backend_failure_after(FakeOp::Apply, 1, 1, "second addition failed");
    }
    f.fake
        .inject_backend_failure(FakeOp::Restore, 1, "rollback failed");
    if publication_fails {
        f.manager.set_journal_fail_writes_after(2);
    }
    assert!(matches!(
        lease.update(&next),
        Err(Error::TransactionFailed { .. })
    ));
    assert_eq!(lease.intent(), old);
    assert_eq!(
        lease.resources(),
        [original.clone(), vec![extra.clone()]].concat()
    );
    assert_eq!(lease.pending_durability(), std::slice::from_ref(&extra));
    assert_eq!(lease.ownership(&extra), Some(osdns::Ownership::Shared));
    assert!(matches!(lease.status(), LeaseStatus::Degraded(_)));
    assert_eq!(
        f.fake.current_state(extra.as_str()).unwrap(),
        Some((&next).into())
    );
    assert_eq!(
        f.fake.current_state("fake:resolver:two.example").unwrap(),
        Some(FakeState::Empty)
    );
    assert_eq!(journal_files(&f.dir).len(), 3);
    assert!(
        f.manager
            .recover_stale()
            .unwrap()
            .iter()
            .all(|o| matches!(o, RecoveryOutcome::Busy { .. }))
    );
    f.manager.set_journal_fail_writes(false);
    f.fake
        .inject_backend_failure(FakeOp::Restore, 1, "still unavailable");
    assert!(lease.refresh().is_err());
    assert!(lease.resources().contains(&extra));
    lease.refresh().unwrap();
    assert_eq!(lease.resources(), original);
    assert_eq!(
        f.fake.current_state(extra.as_str()).unwrap(),
        Some(FakeState::Empty)
    );
    assert!(matches!(lease.status(), LeaseStatus::Installed(_)));
    lease.update(&next).unwrap();
    lease.restore().unwrap();
    assert!(journal_files(&f.dir).is_empty());
}

#[test]
fn failed_addition_is_retryable_on_release_and_never_overwrites_a_foreign_generation() {
    let f = new_fixture("install-conflict");
    let lease = f.manager.apply(&iface_config(1, "192.0.2.1")).unwrap();
    let next = iface_config(2, "192.0.2.2");
    f.fake.inject_partial_apply_failure(1);
    f.fake
        .inject_backend_failure(FakeOp::Restore, 1, "rollback failed");
    lease.update(&next).unwrap_err();
    f.fake.external_change(IFACE2, (&next).into()).unwrap();
    let foreign = f.fake.generation(IFACE2).unwrap();
    assert!(lease.update(&next).unwrap_err().is_external_modification());
    let failure = lease.restore().unwrap_err();
    assert!(failure.error.is_external_modification());
    assert_eq!(failure.lease.resources(), [resource_id(IFACE2)]);
    assert_eq!(f.fake.generation(IFACE2).unwrap(), foreign);
    assert_eq!(
        f.fake.current_state(IFACE1).unwrap(),
        Some(FakeState::Empty)
    );
    assert!(matches!(
        f.manager.recover_stale().unwrap().as_slice(),
        [RecoveryOutcome::Busy { .. }]
    ));
    f.fake.external_change(IFACE2, FakeState::Empty).unwrap();
    failure.lease.restore().unwrap();
    assert!(journal_files(&f.dir).is_empty());
}

#[test]
fn failed_install_with_only_journal_cleanup_left_does_not_touch_later_writes() {
    let f = new_fixture("install-journal-cleanup");
    let initial = iface_config(1, "192.0.2.1");
    let lease = f.manager.apply(&initial).unwrap();
    f.fake.inject_partial_apply_failure(1);
    f.manager.set_journal_fail_removes(true);
    lease.update(&iface_config(2, "192.0.2.2")).unwrap_err();
    assert_eq!(lease.intent(), initial);
    assert_eq!(lease.pending_durability(), [resource_id(IFACE2)]);
    assert_eq!(
        f.fake.current_state(IFACE2).unwrap(),
        Some(FakeState::Empty)
    );
    f.fake
        .external_change(IFACE2, state_with("203.0.113.91"))
        .unwrap();
    let generation = f.fake.generation(IFACE2).unwrap();
    f.manager.set_journal_fail_removes(false);
    lease.refresh().unwrap();
    assert_eq!(lease.resources(), [resource_id(IFACE1)]);
    assert_eq!(f.fake.generation(IFACE2).unwrap(), generation);
    lease.restore().unwrap();
    assert!(journal_files(&f.dir).is_empty());
}

#[test]
fn failed_retirement_retries_only_the_journal_after_native_release() {
    let f = new_fixture("retire-journal-cleanup");
    let lease = f.manager.apply(&iface_config(1, "192.0.2.1")).unwrap();
    let next = iface_config(2, "192.0.2.2");
    f.manager.set_journal_fail_removes(true);
    assert!(matches!(
        lease.update(&next),
        Err(Error::CleanupPending { .. })
    ));
    assert_eq!(lease.intent(), next);
    assert_eq!(
        f.fake.current_state(IFACE1).unwrap(),
        Some(FakeState::Empty)
    );
    f.fake
        .external_change(IFACE1, state_with("203.0.113.91"))
        .unwrap();
    let generation = f.fake.generation(IFACE1).unwrap();
    f.manager.set_journal_fail_removes(false);
    lease.refresh().unwrap();
    assert_eq!(lease.resources(), [resource_id(IFACE2)]);
    assert_eq!(f.fake.generation(IFACE1).unwrap(), generation);
    lease.restore().unwrap();
    assert!(journal_files(&f.dir).is_empty());
}

#[test]
fn failed_transition_remains_recoverable_after_the_process_exits() {
    let f = new_fixture("install-recovery");
    let lease = f.manager.apply(&iface_config(1, "192.0.2.1")).unwrap();
    f.fake.inject_partial_apply_failure(1);
    f.fake
        .inject_backend_failure(FakeOp::Restore, 1, "rollback unavailable");
    lease.update(&iface_config(2, "192.0.2.2")).unwrap_err();
    let id = lease.lease_id();
    lease.debug_release_locks_keep_journal();
    let recovered = f.manager.recover_stale().unwrap();
    assert_eq!(recovered.len(), 2);
    assert!(recovered.iter().all(|outcome| matches!(outcome,
        RecoveryOutcome::Restored { lease_id, .. } if *lease_id == id)));
    for resource in [IFACE1, IFACE2] {
        assert_eq!(
            f.fake.current_state(resource).unwrap(),
            Some(FakeState::Empty)
        );
    }
    assert!(journal_files(&f.dir).is_empty());
}

#[test]
fn failed_automatic_move_registers_the_partial_target_for_cleanup() {
    use osdns::testing::DebugReconcile;
    let dir = temp_dir("install-replan");
    let fake = FakeDns::new();
    let manager = manager_for_testing_with_policy(
        "route-owner",
        &dir,
        &fake,
        Duration::ZERO,
        ConflictPolicy::Enforce,
    )
    .unwrap();
    let lease = manager.apply(&follow(InterfaceSelector::Default)).unwrap();
    manager.suspend_enforce_background();
    let f = Fixture { manager, fake, dir };
    f.fake.set_default_interface(Some(2)).unwrap();
    f.fake.inject_partial_apply_failure(1);
    f.fake
        .inject_backend_failure(FakeOp::Restore, 1, "rollback failed");
    assert_eq!(
        f.manager.debug_reconcile(IFACE1).unwrap(),
        DebugReconcile::Failed
    );
    assert_eq!(
        lease.resources(),
        [resource_id(IFACE1), resource_id(IFACE2)]
    );
    assert!(f.manager.debug_reconcile_pending(IFACE2).unwrap());
    f.fake.set_default_interface(Some(1)).unwrap();
    assert_eq!(
        f.manager.debug_reconcile(IFACE2).unwrap(),
        DebugReconcile::NotOwned
    );
    assert_eq!(
        f.fake.current_state(IFACE2).unwrap(),
        Some(FakeState::Empty)
    );
    assert_eq!(lease.resources(), [resource_id(IFACE1)]);
    lease.restore().unwrap();
    assert!(journal_files(&f.dir).is_empty());
}

#[rstest::rstest]
#[case::retry(true)]
#[case::release(false)]
fn failed_replacement_retains_volatile_proof_under_the_same_lock(#[case] retry: bool) {
    let f = new_fixture("install-same-id");
    let config = follow(InterfaceSelector::Name("eth0".into()));
    let lease = f.manager.apply(&config).unwrap();
    let replacement = state_with("203.0.113.9");
    f.fake.recreate_interface(1, "eth0", replacement.clone());
    f.fake.inject_partial_apply_failure(1);
    f.fake
        .inject_backend_failure(FakeOp::Restore, 1, "rollback failed");
    f.manager.set_journal_fail_writes_after(1);
    lease.refresh().unwrap_err();
    assert_eq!(lease.resources(), [resource_id(IFACE1)]);
    assert_eq!(lease.pending_durability(), lease.resources());
    assert!(matches!(
        f.manager.recover_stale().unwrap().as_slice(),
        [RecoveryOutcome::Busy { .. }]
    ));
    f.manager.set_journal_fail_writes(false);
    if retry {
        lease.refresh().unwrap();
        assert!(matches!(lease.status(), LeaseStatus::Installed(_)));
    }
    lease.restore().unwrap();
    assert_eq!(f.fake.current_state(IFACE1).unwrap(), Some(replacement));
    assert!(journal_files(&f.dir).is_empty());
}

#[test]
fn cleanup_failure_keeps_both_locks_and_the_new_intent_until_retry() {
    let f = new_fixture("cleanup-retry");
    let policy = iface_config(2, "203.0.113.53");
    let lease = f.manager.apply(&iface_config(1, "192.0.2.53")).unwrap();
    f.fake
        .inject_backend_failure(FakeOp::Restore, 1, "displaced target unavailable");
    assert!(matches!(
        lease.update(&policy),
        Err(Error::CleanupPending { .. })
    ));
    assert_eq!(lease.intent(), policy);
    assert_eq!(
        lease.resources(),
        [resource_id(IFACE2), resource_id(IFACE1)]
    );
    assert!(matches!(lease.status(), LeaseStatus::Degraded(_)));
    assert!(
        f.manager
            .recover_stale()
            .unwrap()
            .iter()
            .all(|o| matches!(o, RecoveryOutcome::Busy { .. }))
    );
    lease.refresh().unwrap();
    assert_eq!(lease.resources(), [resource_id(IFACE2)]);
    assert_eq!(
        f.fake.current_state(IFACE1).unwrap(),
        Some(FakeState::Empty)
    );
    lease.restore().unwrap();
    assert!(journal_files(&f.dir).is_empty());
}

#[test]
fn publication_on_a_completely_new_target_is_also_an_accepted_update() {
    let f = new_fixture("new-target-publication");
    let lease = f.manager.apply(&iface_config(1, "192.0.2.53")).unwrap();
    let next = iface_config(2, "198.51.100.53");
    f.manager.set_journal_fail_writes_after(1);
    assert!(matches!(
        lease.update(&next),
        Err(Error::UpdatePending { .. })
    ));
    assert_eq!(lease.intent(), next);
    assert_eq!(
        lease.resources(),
        [resource_id(IFACE2), resource_id(IFACE1)]
    );
    assert_eq!(lease.pending_durability(), [resource_id(IFACE2)]);
    let verified = f.fake.generation(IFACE2).unwrap();
    f.manager.set_journal_fail_writes(false);
    lease.refresh().unwrap();
    assert_eq!(lease.resources(), [resource_id(IFACE2)]);
    assert_eq!(verified, f.fake.generation(IFACE2).unwrap());
    assert!(lease.pending_durability().is_empty());
    lease.restore().unwrap();
    assert!(journal_files(&f.dir).is_empty());
}

#[test]
fn publication_failure_after_commit_keeps_new_policy_and_all_replacement_evidence() {
    let f = new_multi_fixture("transition-publication");
    let initial = routing_config(&["old.example"]);
    let next = routing_config(&["new.example"]);
    let lease = f.manager.apply(&initial).unwrap();
    // The new target is prepared and committed, then the retained target is
    // prepared. Fail publication only after the last native write verified.
    f.manager.set_journal_fail_writes_after(3);
    assert!(matches!(
        lease.update(&next),
        Err(Error::UpdatePending { .. })
    ));
    assert_eq!(lease.intent(), next);
    assert_eq!(lease.pending_durability(), [resource_id(IFACE1)]);
    assert_eq!(lease.resources().len(), 3);
    let generations =
        [IFACE1, "fake:resolver:new.example"].map(|id| f.fake.generation(id).unwrap());
    f.manager.set_journal_fail_writes(false);
    lease.refresh().unwrap();
    assert_eq!(lease.resources().len(), 2);
    assert!(lease.pending_durability().is_empty());
    assert_eq!(
        generations,
        [IFACE1, "fake:resolver:new.example"].map(|id| f.fake.generation(id).unwrap())
    );
    assert!(matches!(lease.status(), LeaseStatus::Installed(_)));
    lease.restore().unwrap();
}

#[test]
fn failed_batch_releases_only_earlier_policies_from_that_batch() {
    let f = new_fixture("apply-all");
    let occupied = f.manager.apply(&iface_config(2, "203.0.113.3")).unwrap();
    let batch = [iface_config(1, "192.0.2.1"), iface_config(2, "192.0.2.2")];
    assert!(matches!(
        f.manager.apply_all(&batch),
        Err(Error::Conflict { .. })
    ));
    assert_eq!(
        f.fake.current_state(IFACE1).unwrap(),
        Some(FakeState::Empty)
    );
    assert_eq!(
        f.fake.current_state(IFACE2).unwrap(),
        Some(state_with("203.0.113.3"))
    );
    assert_eq!(journal_files(&f.dir).len(), 1);
    occupied.restore().unwrap();
}

#[test]
fn failed_recreation_under_the_same_selector_can_be_retried_or_released() {
    for retry in [false, true] {
        let f = new_fixture("same-selector");
        let config = follow(InterfaceSelector::Name("eth0".into()));
        let lease = f.manager.apply(&config).unwrap();
        let replacement = state_with("203.0.113.9");
        f.fake.recreate_interface(1, "eth0", replacement.clone());
        f.fake
            .inject_backend_failure(FakeOp::Apply, 1, "replacement unavailable");
        assert!(lease.refresh().is_err());
        assert_eq!(
            f.fake.current_state(IFACE1).unwrap(),
            Some(replacement.clone())
        );
        assert!(matches!(lease.status(), LeaseStatus::Degraded(_)));
        if retry {
            lease.refresh().unwrap();
            assert!(matches!(lease.status(), LeaseStatus::Installed(_)));
            assert_eq!(lease.intent(), config);
        }
        lease.restore().unwrap();
        assert_eq!(f.fake.current_state(IFACE1).unwrap(), Some(replacement));
        assert!(journal_files(&f.dir).is_empty());
    }
}
