//! macOS change watchers.
//!
//! `SCDynamicStore` notifications observe the runtime network state on a
//! dedicated run-loop thread; FSEvents (via `notify`) observe
//! `/etc/resolver` so that external resolver-file changes participate in
//! reconciliation. Events are mapped to resources and forwarded through the
//! manager's suppression and coalescing filter; run loops and watchers are
//! stopped from the cancel closures on another thread, never from inside a
//! callback.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread;

use parking_lot::Mutex;
use system_configuration::core_foundation::array::CFArray;
use system_configuration::core_foundation::runloop::{CFRunLoop, kCFRunLoopCommonModes};
use system_configuration::core_foundation::string::CFString;
use system_configuration::dynamic_store::{
    SCDynamicStore, SCDynamicStoreBuilder, SCDynamicStoreCallBackContext,
};

use crate::error::{Error, Result};
use crate::ownership::ResourceId;
use crate::watch::{DnsEvent, WatchCallback};

struct WatchState {
    callback: WatchCallback,
}

fn sc_callout(_store: SCDynamicStore, changed_keys: CFArray<CFString>, info: &mut WatchState) {
    for key in changed_keys.iter() {
        let key = key.to_string();
        let resource = if let Some(rest) = key.strip_prefix("State:/Network/Service/") {
            rest.strip_suffix("/DNS")
                .and_then(|id| super::MacosBackend::service_resource(id).ok())
        } else if key == "State:/Network/Global/IPv4" {
            ResourceId::new("macos:global").ok()
        } else {
            None
        };
        if let Some(resource) = resource {
            (info.callback)(&DnsEvent::ResourceChanged { resource });
        }
    }
}

// SAFETY: the run loop handle is only used for CFRunLoopStop, which is
// documented as thread-safe, and is stopped exactly once from the cancel
// closure after the watch thread has published it.
struct RunLoopHandle(CFRunLoop);
unsafe impl Send for RunLoopHandle {}

pub(crate) fn start_store_watch(
    flag: Arc<std::sync::atomic::AtomicBool>,
    callback: WatchCallback,
) -> Result<Box<dyn FnOnce() + Send>> {
    let shared: Arc<Mutex<Option<RunLoopHandle>>> = Arc::new(Mutex::new(None));
    let (notify_ready, ready) = mpsc::sync_channel::<std::result::Result<(), String>>(1);

    let thread_flag = flag.clone();
    let shared_for_thread = Arc::clone(&shared);
    let watch = thread::Builder::new()
        .name("osdns-sc-watch".to_string())
        .spawn(move || {
            let _lifetime = crate::watch::WatchWorker(Arc::clone(&thread_flag));
            let state = WatchState { callback };
            let context = SCDynamicStoreCallBackContext {
                callout: sc_callout,
                info: state,
            };
            let Some(store) = SCDynamicStoreBuilder::new("osdns-watch")
                .callback_context(context)
                .build()
            else {
                let _ = notify_ready.send(Err(
                    "cannot open the SystemConfiguration dynamic store".to_string()
                ));
                return;
            };
            let patterns = CFArray::from_CFTypes(&[
                CFString::new("State:/Network/Service/.*[/]DNS"),
                CFString::new("State:/Network/Global/IPv4"),
            ]);
            let keys: CFArray<CFString> = CFArray::from_CFTypes(&[]);
            if !store.set_notification_keys(&keys, &patterns) {
                let _ = notify_ready.send(Err(
                    "cannot subscribe to SystemConfiguration DNS notifications".to_string(),
                ));
                return;
            }
            let Some(source) = store.create_run_loop_source() else {
                let _ = notify_ready.send(Err(
                    "cannot create the SystemConfiguration run-loop source".to_string(),
                ));
                return;
            };
            let run_loop = CFRunLoop::get_current();
            // SAFETY: kCFRunLoopCommonModes is a valid mode for the current
            // run loop.
            run_loop.add_source(&source, unsafe { kCFRunLoopCommonModes });
            *shared_for_thread.lock() = Some(RunLoopHandle(run_loop));
            let _ = notify_ready.send(Ok(()));
            if thread_flag.load(Ordering::Acquire) {
                return;
            }
            CFRunLoop::run_current();
        })
        .map_err(|e| Error::Platform {
            backend: crate::capability::BackendKind::MacosSystemConfiguration,
            message: format!("cannot spawn SC watch thread: {e}"),
        })?;

    match ready.recv() {
        Ok(Ok(())) => {}
        Ok(Err(message)) => {
            flag.store(true, Ordering::Release);
            let _ = watch.join();
            return Err(Error::Platform {
                backend: crate::capability::BackendKind::MacosSystemConfiguration,
                message,
            });
        }
        Err(_) => {
            flag.store(true, Ordering::Release);
            let _ = watch.join();
            return Err(Error::Platform {
                backend: crate::capability::BackendKind::MacosSystemConfiguration,
                message: "SystemConfiguration watch initialization terminated unexpectedly"
                    .to_string(),
            });
        }
    }

    let cancel_shared = Arc::clone(&shared);
    Ok(Box::new(move || {
        flag.store(true, Ordering::Release);
        let handle = cancel_shared.lock().take();
        if let Some(handle) = handle {
            handle.0.stop();
        }
        let _ = watch.join();
    }))
}

const RESOLVER_DIR: &str = "/etc/resolver";

/// Maps an FSEvents path to a scoped resolver resource. Only direct children
/// of `/etc/resolver` map; the file name is the routing domain.
fn resolver_resource_from_path(path: &Path) -> Option<ResourceId> {
    if path.parent()? != Path::new(RESOLVER_DIR) {
        return None;
    }
    let domain = path.file_name()?.to_string_lossy();
    if domain.is_empty() || domain.starts_with('.') {
        return None;
    }
    ResourceId::new(format!("macos:resolver:{domain}")).ok()
}

/// Watch the parent recursively so directory creation, deletion,
/// and recreation never require rearming from inside an FSEvents callback.
pub(crate) fn start_resolver_watch(
    flag: Arc<std::sync::atomic::AtomicBool>,
    callback: WatchCallback,
) -> Result<Box<dyn FnOnce() + Send>> {
    use notify::{Config, EventKind, EventKindMask, RecommendedWatcher, RecursiveMode, Watcher};

    let handler_flag = flag.clone();
    let handler_lifetime = crate::watch::WatchWorker(Arc::clone(&flag));
    let mut watcher = RecommendedWatcher::new(
        move |event: notify::Result<notify::Event>| {
            let _lifetime = &handler_lifetime;
            if handler_flag.load(Ordering::Acquire) {
                return;
            }
            let Ok(event) = event else {
                handler_flag.store(true, Ordering::Release);
                return;
            };
            if event.need_rescan()
                || (matches!(
                    event.kind,
                    EventKind::Create(_)
                        | EventKind::Remove(_)
                        | EventKind::Modify(notify::event::ModifyKind::Name(_))
                ) && event
                    .paths
                    .iter()
                    .any(|path| path == Path::new(RESOLVER_DIR)))
            {
                handler_flag.store(true, Ordering::Release);
                return;
            }
            let removed = event.kind.is_remove();
            for path in event.paths {
                let Some(resource) = resolver_resource_from_path(&path) else {
                    continue;
                };
                let event = if removed {
                    DnsEvent::ResourceRemoved { resource }
                } else {
                    DnsEvent::ResourceChanged { resource }
                };
                callback(&event);
            }
        },
        Config::default().with_event_kinds(EventKindMask::CORE),
    )
    .map_err(|e| Error::Platform {
        backend: crate::capability::BackendKind::MacosSystemConfiguration,
        message: format!("cannot create resolver file watcher: {e}"),
    })?;

    watcher
        .watch(Path::new("/etc"), RecursiveMode::Recursive)
        .map_err(|e| Error::Platform {
            backend: crate::capability::BackendKind::MacosSystemConfiguration,
            message: format!("cannot watch /etc for resolver changes: {e}"),
        })?;

    Ok(Box::new(move || {
        flag.store(true, Ordering::Release);
        drop(watcher);
    }))
}
#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case("/etc/resolver/corp.example", "macos:resolver:corp.example")]
    #[case("/etc/hosts")]
    #[case("/etc/resolver/.hidden")]
    #[case("/etc/resolver")]
    #[case("/etc/resolver/subdir/corp.example")]
    fn resolver_paths_map_to_resources(#[case] path: &str, #[case(opt)] expected: Option<&str>) {
        let resource = resolver_resource_from_path(Path::new(path));
        assert_eq!(resource.as_ref().map(ResourceId::as_str), expected);
    }
}
