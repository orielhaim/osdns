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
                    let removed = event
                        .fflags()
                        .intersects(FilterFlag::NOTE_RENAME | FilterFlag::NOTE_DELETE);
                    if dir
                        .file
                        .as_ref()
                        .is_some_and(|f| f.as_raw_fd() as usize == event.ident())
                    {
                        if removed {
                            break 'watch;
                        }
                    } else if !removed {
                        if let Some(child) = dir
                            .children
                            .values()
                            .find(|f| f.file.as_raw_fd() as usize == event.ident())
                        {
                            callback(&DnsEvent::ResourceChanged {
                                resource: child.resource.clone(),
                            });
                        }
                        continue;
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
