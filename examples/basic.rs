//! Read the current policy. Pass an IP address to briefly install a resolver.
//! Only test DNS mutations on a disposable machine.

use osdns::{DnsConfig, DnsManager};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manager = DnsManager::builder().owner("io.example.basic").build()?;
    let caps = manager.capabilities()?;
    let scope = caps.default_scope();
    let current = manager.snapshot(&scope)?;
    println!("{} uses {:?}", caps.backend, current.nameservers());

    let Some(server) = std::env::args().nth(1) else {
        return Ok(());
    };
    let intent = DnsConfig::builder(scope)
        .nameserver(server.parse()?)
        .build()?;
    let lease = manager.apply(&intent)?;
    for id in lease.resources() {
        println!("{id} has ownership {:?}", lease.ownership(&id));
    }
    println!("Current evidence is {:?}", lease.status());
    lease.restore()?;
    Ok(())
}
