//! Route an internal namespace without adding a search suffix.
//! Supply a reachable server IP and a domain on a disposable host.

use osdns::{DnsConfig, DnsManager};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(server), Some(domain)) = (args.next(), args.next()) else {
        println!("Usage  cargo run --example split_dns -- SERVER DOMAIN");
        return Ok(());
    };
    let manager = DnsManager::builder().owner("io.example.split").build()?;
    let caps = manager.capabilities()?;
    if !caps.routing_only.available() {
        println!(
            "{} cannot provide routing-only DNS here. {:?}",
            caps.backend, caps.routing_only
        );
        return Ok(());
    }
    let policy = DnsConfig::builder(caps.default_scope())
        .nameserver(server.parse()?)
        .routing_domain(domain)
        .build()?;
    manager.validate(&policy)?;
    let lease = manager.apply(&policy)?;
    println!("Split DNS status is {:?}", lease.status());
    lease.restore()?;
    Ok(())
}
