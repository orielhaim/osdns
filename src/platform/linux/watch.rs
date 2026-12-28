use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::pipe::{PipeFlags, pipe_with};

use crate::capability::BackendKind;
use crate::error::{Error, Result};
use crate::ownership::ResourceId;
use crate::platform::unix::ResourceMapper;
use crate::watch::{DnsEvent, WatchCallback, WatchHandle};

const EVENT_MASK: WatchMask = WatchMask::CLOSE_WRITE
    .union(WatchMask::ONLYDIR)
    .union(WatchMask::ATTRIB)
    .union(WatchMask::CREATE)
    .union(WatchMask::DELETE)
    .union(WatchMask::MOVED_FROM)
    .union(WatchMask::MOVED_TO)
    .union(WatchMask::DELETE_SELF)
    .union(WatchMask::MOVE_SELF);

pub(crate) fn watch_directories(
    kind: BackendKind,
    directories: &[PathBuf],
    to_resource: ResourceMapper,
    callback: WatchCallback,
) -> Result<WatchHandle> {
    if directories.is_empty() {
        return Err(Error::platform(
            kind,
            "cannot create a watcher without a directory",
        ));
    }
    let (mut inotify, mut watched) = subscribe(kind, directories)?;
    let (cancel_read, cancel_write) =
        pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).map_err(std::io::Error::from)?;

    let flag = Arc::new(AtomicBool::new(false));
    let watch_flag = flag.clone();
    let watched_dirs = directories.to_vec();
    let initial_scan = scan(&watched_dirs, &to_resource)?;
    let worker = thread::Builder::new()
        .name("osdns-inotify-watch".to_string())
        .spawn(move || {
            let _lifetime = crate::watch::WatchWorker(Arc::clone(&watch_flag));
            let mut buffer = [0u8; 4096];
            let mut known = initial_scan;
            loop {
                let mut fds = [
                    PollFd::new(&inotify, PollFlags::IN),
                    PollFd::new(&cancel_read, PollFlags::IN),
                ];
                if let Err(error) = poll(&mut fds, None) {
                    if error == rustix::io::Errno::INTR {
                        continue;
                    }
                    break;
                }
                if !fds[1].revents().is_empty() || watch_flag.load(Ordering::Acquire) {
                    return;
                }
                if fds[0]
                    .revents()
                    .intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL)
                {
                    break;
                }
                let Ok(events) = inotify.read_events(&mut buffer) else {
                    break;
                };
                let mut rebuild = false;
                for event in events {
                    if watch_flag.load(Ordering::Acquire) {
                        return;
                    }
                    if event.mask.intersects(
                        EventMask::IGNORED
                            | EventMask::DELETE_SELF
                            | EventMask::MOVE_SELF
                            | EventMask::Q_OVERFLOW,
                    ) {
                        rebuild = true;
                        break;
                    }
                    let (Some(directory), Some(name)) = (watched.get(&event.wd), event.name) else {
                        continue;
                    };
                    let path = directory.join(name);
                    if event.mask.contains(EventMask::ISDIR) && watched_dirs.contains(&path) {
                        // A native store may only create its marker directories
                        // on first use. Subscribe before rescanning for children.
                        rebuild = true;
                        break;
                    }
                    let Some(resource) = to_resource(&path) else {
                        continue;
                    };
                    let removed = event
                        .mask
                        .intersects(EventMask::DELETE | EventMask::MOVED_FROM);
                    if removed {
                        known.remove(&resource);
                    } else {
                        known.insert(resource.clone());
                    }
                    let event = if removed {
                        DnsEvent::ResourceRemoved { resource }
                    } else {
                        DnsEvent::ResourceChanged { resource }
                    };
                    callback(&event);
                }
                if rebuild {
                    let Ok(fresh) = subscribe(kind, &watched_dirs) else {
                        break;
                    };
                    (inotify, watched) = fresh;
                    let Ok(current) = scan(&watched_dirs, &to_resource) else {
                        break;
                    };
                    for event in resync_events(&known, &current) {
                        if watch_flag.load(Ordering::Acquire) {
                            return;
                        }
                        callback(&event);
                    }
                    known = current;
                    callback(&DnsEvent::EffectiveConfigurationChanged);
                }
            }
            if !watch_flag.swap(true, Ordering::AcqRel) {
                callback(&DnsEvent::EffectiveConfigurationChanged);
            }
        })
        .map_err(|error| Error::Platform {
            backend: kind,
            message: format!("cannot spawn watch thread: {error}"),
        })?;

    Ok(WatchHandle::new(flag, move || {
        drop(cancel_write);
        let _ = worker.join();
    }))
}

fn subscribe(
    kind: BackendKind,
    dirs: &[PathBuf],
) -> Result<(Inotify, HashMap<WatchDescriptor, PathBuf>)> {
    let inotify = Inotify::init().map_err(|error| inotify_error(kind, error))?;
    let mut watched = HashMap::new();
    for dir in dirs {
        match inotify.watches().add(dir, EVENT_MASK) {
            Ok(descriptor) => {
                watched.insert(descriptor, dir.clone());
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && dirs.iter().any(|p| Some(p.as_path()) == dir.parent()) => {}
            Err(error) => return Err(inotify_error(kind, error)),
        }
    }
    Ok((inotify, watched))
}

fn scan(directories: &[PathBuf], mapper: &ResourceMapper) -> Result<HashSet<ResourceId>> {
    let mut resources = HashSet::new();
    for directory in directories {
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let entry = entry?;
            if let Some(resource) = mapper(&entry.path()) {
                resources.insert(resource);
            }
        }
    }
    Ok(resources)
}

fn resync_events(known: &HashSet<ResourceId>, current: &HashSet<ResourceId>) -> Vec<DnsEvent> {
    known
        .union(current)
        .cloned()
        .map(|resource| {
            if current.contains(&resource) {
                DnsEvent::ResourceChanged { resource }
            } else {
                DnsEvent::ResourceRemoved { resource }
            }
        })
        .collect()
}

fn inotify_error(kind: BackendKind, error: std::io::Error) -> Error {
    Error::Platform {
        backend: kind,
        message: format!("inotify error: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overflow_resync_reports_current_and_disappeared_resources() {
        let present = ResourceId::new("linux:test:present").unwrap();
        let removed = ResourceId::new("linux:test:removed").unwrap();
        let known = HashSet::from([present.clone(), removed.clone()]);
        let current = HashSet::from([present.clone()]);
        let events = resync_events(&known, &current);
        assert!(events.contains(&DnsEvent::ResourceChanged { resource: present }));
        assert!(events.contains(&DnsEvent::ResourceRemoved { resource: removed }));
    }
}
