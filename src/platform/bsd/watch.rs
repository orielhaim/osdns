//! kqueue file filters follow vnodes. Keep a parent filter for replacements
//! and attach a fresh filter to each matching file after a directory change.
//! The queue, file descriptors and cancellation pipe belong to one worker.
use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nix::errno::Errno;
use nix::sys::event::{EvFlags, EventFilter, FilterFlag, KEvent, Kqueue};
use rustix::fs::{Mode, OFlags};
use rustix::pipe::{PipeFlags, pipe_with};

use crate::platform::unix::ResourceMapper;
use crate::watch::WatchWorker;
use crate::{BackendKind, DnsEvent, Error, ResourceId, Result, WatchCallback, WatchHandle};

struct Tracked {
    file: File,
    identity: (u64, u64),
    resource: ResourceId,
}

struct Directory {
    path: PathBuf,
    file: Option<File>,
    children: HashMap<PathBuf, Tracked>,
}

fn subscribe(queue: &Kqueue, path: &Path, slot: usize, directory: bool) -> io::Result<File> {
    let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK;
    if directory {
        flags |= OFlags::DIRECTORY;
    }
    let file: File = rustix::fs::open(path, flags, Mode::empty())?.into();
    let event = KEvent::new(
        file.as_raw_fd() as usize,
        EventFilter::EVFILT_VNODE,
        EvFlags::EV_ADD | EvFlags::EV_CLEAR,
        FilterFlag::NOTE_WRITE
            | FilterFlag::NOTE_ATTRIB
            | FilterFlag::NOTE_DELETE
            | FilterFlag::NOTE_RENAME
            | FilterFlag::NOTE_REVOKE,
        0,
        slot as isize,
    );
    queue.kevent(&[event], &mut [], None)?;
    Ok(file)
}

impl Directory {
    fn refresh(
        &mut self,
        queue: &Kqueue,
        slot: usize,
        mapper: &ResourceMapper,
        notify: Option<&WatchCallback>,
    ) -> io::Result<()> {
        if self.file.is_none() {
            match subscribe(queue, &self.path, slot, true) {
                Ok(file) => self.file = Some(file),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        let mut old = std::mem::take(&mut self.children);
        for entry in fs::read_dir(&self.path)? {
            let path = entry?.path();
            let Some(resource) = mapper(&path) else {
                continue;
            };
            let metadata = match fs::metadata(&path) {
                Ok(m) if m.is_file() => m,
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if let Some(tracked) = old.remove(&path)
                && tracked.identity == (metadata.dev(), metadata.ino())
            {
                self.children.insert(path, tracked);
                continue;
            }
            let file = match subscribe(queue, &path, slot, false) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if let Some(send) = notify {
                        send(&DnsEvent::ResourceRemoved { resource });
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            let metadata = file.metadata()?;
            let identity = (metadata.dev(), metadata.ino());
            if let Some(send) = notify {
                send(&DnsEvent::ResourceChanged {
                    resource: resource.clone(),
                });
            }
            self.children.insert(
                path,
                Tracked {
                    file,
                    identity,
                    resource,
                },
            );
        }
        if let Some(send) = notify {
            for tracked in old.into_values() {
                send(&DnsEvent::ResourceRemoved {
                    resource: tracked.resource,
                });
            }
        }
        Ok(())
    }
}

pub(crate) fn watch_directories(
    kind: BackendKind,
    paths: &[PathBuf],
    mapper: ResourceMapper,
    callback: WatchCallback,
) -> Result<WatchHandle> {
    let queue = Kqueue::new().map_err(io::Error::from)?;
    rustix::io::fcntl_setfd(&queue, rustix::io::FdFlags::CLOEXEC).map_err(io::Error::from)?;
    let (read, write) =
        pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).map_err(io::Error::from)?;
    let cancel = KEvent::new(
        read.as_raw_fd() as usize,
        EventFilter::EVFILT_READ,
        EvFlags::EV_ADD,
        FilterFlag::empty(),
        0,
        -1,
    );
    queue
        .kevent(&[cancel], &mut [], None)
        .map_err(io::Error::from)?;

    let mut dirs: Vec<_> = paths
        .iter()
        .map(|path| Directory {
            path: path.clone(),
            file: None,
            children: HashMap::new(),
        })
        .collect();
    for (slot, dir) in dirs.iter_mut().enumerate() {
        dir.refresh(&queue, slot, &mapper, None)?;
    }
    if dirs.is_empty()
        || dirs.iter().any(|d| {
            d.file.is_none() && !paths.iter().any(|p| Some(p.as_path()) == d.path.parent())
        })
    {
        return Err(Error::platform(kind, "missing resolver watch directory"));
    }

    let flag = Arc::new(AtomicBool::new(false));
    let stopped = flag.clone();
    let worker = std::thread::Builder::new()
        .name("osdns-kqueue".into())
        .spawn(move || {
            let _lifetime = WatchWorker(stopped.clone());
            let _read = read;
            let mut events = [cancel; 32];
            'watch: while !stopped.load(Ordering::Acquire) {
                let count = match queue.kevent(&[], &mut events, None) {
                    Ok(n) => n,
                    Err(Errno::EINTR) => continue,
                    Err(_) => break,
                };
                for event in &events[..count] {
                    if stopped.load(Ordering::Acquire) || event.udata() < 0 {
                        return;
                    }
                    if event.flags().contains(EvFlags::EV_ERROR)
                        || event.fflags().contains(FilterFlag::NOTE_REVOKE)
                    {
                        break 'watch;
                    }
                    let slot = event.udata() as usize;
                    let dir = &mut dirs[slot];
                    let flags = event.fflags();
                    let removed =
                        flags.intersects(FilterFlag::NOTE_RENAME | FilterFlag::NOTE_DELETE);
                    if dir
                        .file
                        .as_ref()
                        .is_some_and(|f| f.as_raw_fd() as usize == event.ident())
                    {
                        if removed {
                            break 'watch;
                        }
                    } else {
                        // kqueue can combine a write with a rename. Refresh
                        // alone sees no change if the same vnode moved back.
                        if flags.intersects(FilterFlag::NOTE_WRITE | FilterFlag::NOTE_ATTRIB)
                            && let Some(child) = dir
                                .children
                                .values()
                                .find(|f| f.file.as_raw_fd() as usize == event.ident())
                        {
                            callback(&DnsEvent::ResourceChanged {
                                resource: child.resource.clone(),
                            });
                        }
                        if !removed {
                            continue;
                        }
                    }
                    if dir.refresh(&queue, slot, &mapper, Some(&callback)).is_err() {
                        break 'watch;
                    }
                    // Openresolv creates its marker directories on demand.
                    for (slot, missing) in dirs
                        .iter_mut()
                        .enumerate()
                        .filter(|(_, d)| d.file.is_none())
                    {
                        if missing
                            .refresh(&queue, slot, &mapper, Some(&callback))
                            .is_err()
                        {
                            break 'watch;
                        }
                    }
                }
            }
            if !stopped.swap(true, Ordering::AcqRel) {
                callback(&DnsEvent::EffectiveConfigurationChanged);
            }
        })?;
    Ok(WatchHandle::new(flag, move || {
        drop(write); // EOF wakes kevent, including an in-flight registration.
        let _ = worker.join();
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn a_write_while_renamed_is_reported_when_the_same_vnode_returns() {
        let dir = tempfile::tempdir().unwrap();
        let trigger = dir.path().join("trigger");
        let target = dir.path().join("target");
        let moved = dir.path().join("moved");
        fs::write(&trigger, "start").unwrap();
        fs::write(&target, "old").unwrap();
        let mapper: ResourceMapper = Arc::new(|path| {
            let name = path.file_name()?.to_str()?;
            matches!(name, "trigger" | "target")
                .then(|| ResourceId::new(format!("test:{name}")).unwrap())
        });

        // Hold the kqueue reader in an unrelated callback so the kernel can
        // coalesce rename and write before the next event batch is read.
        let (entered, paused) = mpsc::channel();
        let (resume, wait) = mpsc::channel();
        let wait = parking_lot::Mutex::new(Some(wait));
        let (changed, observed) = mpsc::channel();
        let timeout = Duration::from_secs(5);
        let handle = watch_directories(
            BackendKind::ResolvConfFile,
            &[dir.path().to_owned()],
            mapper,
            Arc::new(move |event| {
                if let DnsEvent::ResourceChanged { resource } = event {
                    if resource.as_str() == "test:trigger" {
                        if let Some(wait) = wait.lock().take() {
                            let _ = entered.send(());
                            let _ = wait.recv_timeout(timeout);
                        }
                    } else {
                        let _ = changed.send(resource.clone());
                    }
                }
            }),
        )
        .unwrap();
        fs::write(&trigger, "pause").unwrap();
        paused.recv_timeout(timeout).unwrap();
        fs::rename(&target, &moved).unwrap();
        fs::write(&moved, "changed").unwrap();
        fs::rename(&moved, &target).unwrap();
        resume.send(()).unwrap();
        assert_eq!(
            observed.recv_timeout(timeout).unwrap().as_str(),
            "test:target"
        );
        assert!(handle.is_active());
        handle.stop();
    }
}
