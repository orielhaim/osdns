//! Dynamic Store notifications for both IP families, DNS and service changes.
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread;

use system_configuration::core_foundation::array::CFArray;
use system_configuration::core_foundation::runloop::{CFRunLoop, kCFRunLoopCommonModes};
use system_configuration::core_foundation::string::CFString;
use system_configuration::dynamic_store::{
    SCDynamicStore, SCDynamicStoreBuilder, SCDynamicStoreCallBackContext,
};

use crate::error::{Error, Result};
use crate::watch::{DnsEvent, WatchCallback};

struct WatchState {
    callback: WatchCallback,
}

fn sc_callout(_store: SCDynamicStore, changed_keys: CFArray<CFString>, info: &mut WatchState) {
    // configd delivers an empty change set after some reconnects.
    let mut topology = changed_keys.is_empty();
    for key in changed_keys.iter() {
        let key = key.to_string();
        if let Some(id) = key
            .strip_prefix("State:/Network/Service/")
            .and_then(|s| s.strip_suffix("/DNS"))
            && let Ok(resource) = super::MacosBackend::service_resource(id)
        {
            (info.callback)(&DnsEvent::ResourceChanged { resource });
        } else {
            topology = true;
        }
    }
    (info.callback)(&if topology {
        DnsEvent::TopologyChanged
    } else {
        DnsEvent::EffectiveConfigurationChanged
    });
}

pub(crate) fn start_store_watch(
    flag: Arc<std::sync::atomic::AtomicBool>,
    callback: WatchCallback,
) -> Result<Box<dyn FnOnce() + Send>> {
    let (notify_ready, ready) = mpsc::sync_channel::<std::result::Result<CFRunLoop, String>>(1);

    let thread_flag = flag.clone();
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
                CFString::new("^State:/Network/Service/[^/]+/(DNS|IPv4|IPv6)$"),
                CFString::new("^State:/Network/Global/(DNS|IPv4|IPv6)$"),
                CFString::new("^Setup:/Network/Service/[^/]+(/Interface)?$"),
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
            if notify_ready.send(Ok(run_loop.clone())).is_err() {
                return;
            }
            // A stop just before CFRunLoopRun would otherwise be lost.
            while !thread_flag.load(Ordering::Acquire) {
                // SAFETY: the default mode is a process-lifetime CF constant.
                let mode = unsafe { core_foundation::runloop::kCFRunLoopDefaultMode };
                if matches!(
                    CFRunLoop::run_in_mode(mode, std::time::Duration::from_secs(1), true),
                    core_foundation::runloop::CFRunLoopRunResult::Finished
                ) {
                    break;
                }
            }
            // SAFETY: matched with add_source above, while store and source are live.
            run_loop.remove_source(&source, unsafe { kCFRunLoopCommonModes });
        })
        .map_err(|e| Error::Platform {
            backend: crate::capability::BackendKind::MacosSystemConfiguration,
            message: format!("cannot spawn SC watch thread: {e}"),
        })?;

    let run_loop = match ready.recv() {
        Ok(Ok(handle)) => handle,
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
    };

    Ok(Box::new(move || {
        flag.store(true, Ordering::Release);
        run_loop.stop();
        let _ = watch.join();
    }))
}
