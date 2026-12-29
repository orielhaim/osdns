pub(crate) mod detect;
#[cfg(feature = "resolv-conf")]
pub(crate) mod direct;
#[cfg(any(
    feature = "openresolv",
    all(target_os = "linux", feature = "debian-resolvconf")
))]
pub(crate) mod records;

#[cfg(any(
    feature = "resolv-conf",
    feature = "openresolv",
    feature = "debian-resolvconf"
))]
pub(crate) type ResourceMapper =
    std::sync::Arc<dyn Fn(&std::path::Path) -> Option<crate::ResourceId> + Send + Sync>;

#[cfg(all(
    any(target_os = "freebsd", target_os = "netbsd"),
    any(feature = "resolv-conf", feature = "openresolv")
))]
pub(crate) use super::bsd::watch::watch_directories;
#[cfg(all(
    target_os = "linux",
    any(
        feature = "resolv-conf",
        feature = "openresolv",
        feature = "debian-resolvconf"
    )
))]
pub(crate) use super::linux::watch::watch_directories;

#[cfg(any(
    feature = "resolv-conf",
    feature = "openresolv",
    all(target_os = "linux", feature = "debian-resolvconf")
))]
mod stamp;

#[cfg(all(
    test,
    any(
        feature = "resolv-conf",
        feature = "openresolv",
        all(target_os = "linux", feature = "debian-resolvconf")
    )
))]
mod tests {
    use crate::{BackendKind, DnsEvent, ResourceId, WatchCallback};
    use std::sync::Arc;

    use super::*;
    use parking_lot::Mutex;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn native_stop_waits_for_an_in_flight_callback() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("watched");
        let resource = ResourceId::new("test:resolv-conf").unwrap();
        let mapper: ResourceMapper = Arc::new(move |_| Some(resource.clone()));
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let release_rx = Mutex::new(release_rx);
        let callback: WatchCallback = Arc::new(move |_| {
            let _ = entered_tx.try_send(());
            let _ = release_rx.lock().recv();
        });
        let handle = watch_directories(
            BackendKind::ResolvConfFile,
            &[directory.path().to_path_buf()],
            mapper,
            callback,
        )
        .unwrap();
        std::fs::write(path, b"changed").unwrap();
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (stopped_tx, stopped_rx) = mpsc::sync_channel(1);
        let stop = std::thread::spawn(move || {
            handle.stop();
            stopped_tx.send(()).unwrap();
        });
        assert!(stopped_rx.recv_timeout(Duration::from_millis(50)).is_err());
        release_tx.send(()).unwrap();
        stopped_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        stop.join().unwrap();
    }

    #[test]
    fn a_replacement_is_watched_for_subsequent_in_place_edits() {
        let parent = tempfile::tempdir().unwrap();
        let records = parent.path().join("keys");
        let target = records.join("record");
        let resource = ResourceId::new("test:keys:record").unwrap();
        let id = resource.clone();
        let mapper: ResourceMapper =
            Arc::new(move |path| (path.file_name()? == "record").then(|| id.clone()));
        let (tx, rx) = mpsc::channel();
        let handle = watch_directories(
            BackendKind::Openresolv,
            &[parent.path().to_owned(), records.clone()],
            mapper,
            Arc::new(move |event| {
                let _ = tx.send(event.clone());
            }),
        )
        .unwrap();
        let wait_for = |removed| {
            let start = std::time::Instant::now();
            loop {
                let left = Duration::from_secs(5).saturating_sub(start.elapsed());
                let event = rx.recv_timeout(left).unwrap();
                if event.resource() == Some(&resource)
                    && matches!(event, DnsEvent::ResourceRemoved { .. }) == removed
                {
                    return;
                }
            }
        };
        std::fs::create_dir(&records).unwrap();
        std::fs::write(&target, "first").unwrap();
        wait_for(false);
        for _ in 0..3 {
            let tmp = records.join("staged");
            std::fs::write(&tmp, "replaced").unwrap();
            std::fs::rename(tmp, &target).unwrap();
            wait_for(false);
            std::fs::write(&target, "edited").unwrap();
            wait_for(false);
            std::fs::remove_file(&target).unwrap();
            wait_for(true);
        }
        assert!(handle.is_active());
        handle.stop();
    }
}
