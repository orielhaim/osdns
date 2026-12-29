//! Observe the native resolver for five seconds without modifying it.

use osdns::DnsManager;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

fn main() -> osdns::Result<()> {
    let manager = DnsManager::builder().owner("io.example.watch").build()?;
    let (send, events) = mpsc::sync_channel(32);
    let watch = manager.watch(Arc::new(move |event| {
        // Keep callbacks short and let the application thread handle the work.
        let _ = send.try_send(event.clone());
    }))?;
    let until = Instant::now() + Duration::from_secs(5);
    while let Some(remaining) = until.checked_duration_since(Instant::now()) {
        let Ok(event) = events.recv_timeout(remaining) else {
            break;
        };
        println!("{event:?}");
    }
    watch.stop();
    Ok(())
}
