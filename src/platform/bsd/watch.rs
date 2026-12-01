use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use notify::event::ModifyKind;
use notify::{
    Config, EventKind, EventKindMask, PathOp, RecommendedWatcher, RecursiveMode, WatchPathConfig,
    Watcher,
};
use parking_lot::Mutex;

use crate::capability::BackendKind;
use crate::error::{Error, Result};
use crate::ownership::ResourceId;
use crate::platform::unix::ResourceMapper;
use crate::watch::{DnsEvent, WatchCallback, WatchHandle, WatchWorker};

pub(crate) fn watch_directories(
    kind: BackendKind,
    paths: &[PathBuf],
    initial_resources: Vec<ResourceId>,
    mapper: ResourceMapper,
    callback: WatchCallback,
) -> Result<WatchHandle> {
    let mut roots = Vec::new();
    for path in paths {
        match path.canonicalize() {
            Ok(path) => roots.push(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    roots.sort_unstable();
    roots.dedup();
    if roots.is_empty() {
        return Err(Error::platform(
            kind,
            "cannot create a watcher without an existing path",
        ));
    }

    let mut known: HashSet<_> = initial_resources.into_iter().collect();
    for root in &roots {
        if root.is_file() {
            known.extend(mapper(root));
        } else {
            known.extend(scan_directory(root, &mapper)?);
        }
    }
    let config = WatchPathConfig::new(RecursiveMode::NonRecursive);
    let operations = roots
        .iter()
        .enumerate()
        .map(|(index, root)| {
            PathOp::Watch(root.clone(), config.clone().with_user_data(index as u64))
        })
        .collect();

    let flag = Arc::new(AtomicBool::new(false));
    let handler_flag = Arc::clone(&flag);
    let delivery = Arc::new(Mutex::new(()));
    let handler_delivery = Arc::clone(&delivery);
    let lifetime = WatchWorker(Arc::clone(&flag));
    let mut watcher = RecommendedWatcher::new(
        move |result: notify::Result<notify::Event>| {
            let _lifetime = &lifetime;
            let _delivery = handler_delivery.lock();
            if handler_flag.load(Ordering::Acquire) {
                return;
            }
            let Ok(event) = result else {
                handler_flag.store(true, Ordering::Release);
                for resource in &known {
                    callback(&DnsEvent::ResourceChanged {
                        resource: resource.clone(),
                    });
                }
                return;
            };
            if event.need_rescan() {
                handler_flag.store(true, Ordering::Release);
                return;
            }
            let Some(root) = event
                .user_data()
                .and_then(|index| roots.get(index as usize))
            else {
                handler_flag.store(true, Ordering::Release);
                return;
            };
            let removed = event.kind.is_remove();
            if (removed || matches!(event.kind, EventKind::Modify(ModifyKind::Name(_))))
                && event.paths.contains(root)
            {
                handler_flag.store(true, Ordering::Release);
                return;
            }
            for path in event.paths {
                if &path == root && path.is_dir() {
                    let Ok(resources) = scan_directory(root, &mapper) else {
                        handler_flag.store(true, Ordering::Release);
                        return;
                    };
                    for resource in resources {
                        known.insert(resource.clone());
                        callback(&DnsEvent::ResourceChanged { resource });
                    }
                } else if let Some(resource) = mapper(&path) {
                    known.insert(resource.clone());
                    let event = if removed {
                        DnsEvent::ResourceRemoved { resource }
                    } else {
                        DnsEvent::ResourceChanged { resource }
                    };
                    callback(&event);
                }
            }
        },
        Config::default().with_event_kinds(EventKindMask::CORE | EventKindMask::ACCESS_CLOSE),
    )
    .map_err(|error| {
        Error::platform(kind, format_args!("cannot create notify watcher: {error}"))
    })?;
    watcher.update_paths(operations).map_err(|error| {
        Error::platform(
            kind,
            format_args!("cannot register notify watches: {error}"),
        )
    })?;
    Ok(WatchHandle::new(flag, move || {
        drop(watcher);
        // notify's kqueue worker is detached; drain its in-flight callback.
        let _delivery = delivery.lock();
    }))
}

fn scan_directory(path: &Path, mapper: &ResourceMapper) -> Result<HashSet<ResourceId>> {
    let mut resources = HashSet::new();
    for entry in std::fs::read_dir(path)? {
        resources.extend(mapper(&entry?.path()));
    }
    Ok(resources)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn native_stop_waits_for_an_in_flight_callback() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("watched");
        let resource = ResourceId::new("freebsd:resolv-conf").unwrap();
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
            Vec::new(),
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
}
