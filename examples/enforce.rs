//! Keep a policy active while native routes change. Supply a reachable server
//! IP on a disposable host. A public watch subscription is optional.

use osdns::{ConflictPolicy, DnsConfig, DnsManager};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Some(server) = std::env::args().nth(1) else {
        println!("Usage  cargo run --example enforce -- SERVER");
        return Ok(());
    };
    let manager = DnsManager::builder()
        .owner("io.example.agent")
        .conflict_policy(ConflictPolicy::Enforce)
        .build()?;
    let policy = DnsConfig::builder(manager.capabilities()?.default_scope())
        .nameserver(server.parse()?)
        .build()?;

    let lease = manager.apply(&policy)?;
    for _ in 0..5 {
        println!("{:?} on {:?}", lease.status(), lease.resources());
        println!("Observer is {:?}", manager.observation_health());
        std::thread::sleep(Duration::from_secs(1));
    }
    if let Err(failure) = lease.restore() {
        eprintln!("Release needs attention. {}", failure.error);
        // A real agent would keep the lease for an explicit retry.
        return Err(failure.error.into());
    }
    Ok(())
}
