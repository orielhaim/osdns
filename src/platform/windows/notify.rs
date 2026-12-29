//! Native interface, route and registry subscriptions.
//!
//! Callbacks only publish into the manager's bounded event sink, and
//! notifications are never cancelled from inside their own callback.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;

use windows_registry::Key;

use crate::capability::BackendKind;
use crate::error::{Error, Result};
use crate::ownership::ResourceId;
use crate::platform::windows::error::{check_status, map_error};
use crate::platform::windows::ffi::{
    self, ADDRESS_FAMILY, AF_UNSPEC, GUID, HANDLE, INFINITE, MIB_IPINTERFACE_ROW,
    MIB_NOTIFICATION_TYPE, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
    REG_NOTIFY_THREAD_AGNOSTIC, WAIT_FAILED, WAIT_OBJECT_0, open_hklm,
};
use crate::watch::DnsEvent;

const NRPT_WATCH_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters";

fn changed_adapter(row: &MIB_IPINTERFACE_ROW) -> Option<uuid::Uuid> {
    let mut guid = GUID::default();
    // SAFETY: Both pointers reference valid objects for the duration of the call.
    let status = unsafe { ffi::ConvertInterfaceLuidToGuid(&row.InterfaceLuid, &mut guid) };
    (status == 0).then(|| super::interface::guid_uuid(&guid))
}

struct IpNotifyContext {
    callback: Arc<dyn Fn(&DnsEvent) + Send + Sync>,
    flag: Arc<std::sync::atomic::AtomicBool>,
}

unsafe extern "system" fn ip_interface_callback(
    caller_context: *mut core::ffi::c_void,
    row: *mut MIB_IPINTERFACE_ROW,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: context came from Box::into_raw and lives until cancel completes
    // on a different thread.
    let context = unsafe { &*caller_context.cast::<IpNotifyContext>() };
    if context.flag.load(Ordering::Acquire) {
        return;
    }
    // A different adapter can become primary without the old one's DNS changing.
    (context.callback)(&DnsEvent::TopologyChanged);
    // SAFETY: a non-null row is valid for the duration of the callback.
    if let Some(row) = unsafe { row.as_ref() }
        && let Some(id) = changed_adapter(row)
    {
        for field in super::AdapterField::for_adapter(id) {
            let family = if field.ipv6 {
                ffi::AF_INET6
            } else {
                ffi::AF_INET
            };
            if row.Family == family as ADDRESS_FAMILY || row.Family == AF_UNSPEC as ADDRESS_FAMILY {
                (context.callback)(&DnsEvent::ResourceChanged {
                    resource: field.resource(),
                });
            }
        }
    }
}

unsafe extern "system" fn route_callback(
    caller_context: *mut core::ffi::c_void,
    _row: ffi::PMIB_IPFORWARD_ROW2,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: As with interface changes, cancellation drains in-flight
    // callbacks before their context is released.
    let context = unsafe { &*caller_context.cast::<IpNotifyContext>() };
    if !context.flag.load(Ordering::Acquire) {
        (context.callback)(&DnsEvent::TopologyChanged);
    }
}

fn create_event() -> Result<OwnedHandle> {
    // SAFETY: unnamed auto-reset event with default security.
    let handle = unsafe { ffi::CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null()) };
    if handle.is_null() {
        return Err(map_error(
            windows_result::Error::from_thread(),
            "CreateEventW",
        ));
    }
    // SAFETY: CreateEventW transferred ownership of a valid kernel handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

struct IpRegistration {
    handle: HANDLE,
    context: *mut IpNotifyContext,
}

// SAFETY: the registration can be cancelled from a different thread. Its
// context is shared with callbacks until cancellation succeeds.
unsafe impl Send for IpRegistration {}

impl Drop for IpRegistration {
    fn drop(&mut self) {
        // SAFETY: the context remains live until successful cancellation.
        unsafe { (*self.context).flag.store(true, Ordering::Release) };
        if unsafe { ffi::CancelMibChangeNotify2(self.handle) } == 0 {
            // SAFETY: successful cancellation drains all callbacks.
            unsafe { drop(Box::from_raw(self.context)) };
        } else {
            osdns_warn!("IP Helper refused cancellation; callback storage must remain allocated");
        }
    }
}

pub(crate) fn start_ip_interface_watch(
    flag: Arc<std::sync::atomic::AtomicBool>,
    callback: Arc<dyn Fn(&DnsEvent) + Send + Sync>,
) -> Result<Box<dyn FnOnce() + Send>> {
    let register = |routes| {
        let context = Box::into_raw(Box::new(IpNotifyContext {
            callback: callback.clone(),
            flag: flag.clone(),
        }));
        let mut handle = std::ptr::null_mut();
        // SAFETY: The initialized context outlives the registration. The row
        // types are specified by the respective generated callback signatures.
        let status = unsafe {
            if routes {
                ffi::NotifyRouteChange2(
                    AF_UNSPEC as ADDRESS_FAMILY,
                    Some(route_callback),
                    context.cast(),
                    0,
                    &mut handle,
                )
            } else {
                ffi::NotifyIpInterfaceChange(
                    AF_UNSPEC as ADDRESS_FAMILY,
                    Some(ip_interface_callback),
                    context.cast(),
                    0,
                    &mut handle,
                )
            }
        };
        let name = if routes {
            "NotifyRouteChange2"
        } else {
            "NotifyIpInterfaceChange"
        };
        if let Err(error) = check_status(status, name) {
            // SAFETY: No registration was created on failure.
            unsafe { drop(Box::from_raw(context)) };
            return Err(error);
        }
        Ok(IpRegistration { handle, context })
    };
    let interfaces = register(false)?;
    let routes = register(true)?;
    Ok(Box::new(move || drop((routes, interfaces))))
}

struct RegistryWatch {
    notify_event: OwnedHandle,
    cancel_event: Arc<OwnedHandle>,
    key: Key,
}

impl RegistryWatch {
    fn wait(&self) -> Result<bool> {
        let handles = [
            self.cancel_event.as_raw_handle(),
            self.notify_event.as_raw_handle(),
        ];
        // SAFETY: both handles are valid event handles owned by this watcher.
        let waited = unsafe { ffi::WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        match waited.wrapping_sub(WAIT_OBJECT_0 as u32) {
            0 => Ok(false),
            1 => Ok(true),
            status if status == WAIT_FAILED => Err(map_error(
                windows_result::Error::from_thread(),
                "WaitForMultipleObjects (NRPT watch)",
            )),
            status => Err(Error::platform(
                BackendKind::WindowsIpHelper,
                format_args!("unexpected NRPT wait result {status:#x}"),
            )),
        }
    }
}

pub(crate) fn start_nrpt_registry_watch(
    flag: Arc<std::sync::atomic::AtomicBool>,
    callback: Arc<dyn Fn(&DnsEvent) + Send + Sync>,
) -> Result<Box<dyn FnOnce() + Send>> {
    let cancel_event = Arc::new(create_event()?);
    let watch = RegistryWatch {
        notify_event: create_event()?,
        cancel_event: Arc::clone(&cancel_event),
        key: windows_registry::LOCAL_MACHINE
            .options()
            .access(ffi::KEY_NOTIFY as u32)
            .wow64_64()
            .open(NRPT_WATCH_KEY)
            .map_err(|error| map_error(error, "RegOpenKey (NRPT watch)"))?,
    };
    rearm_notify(&watch)?;

    let worker_flag = flag.clone();
    let initial = snapshot_nrpt_rule_states()?;
    let worker = thread::Builder::new()
        .name("osdns-nrpt-watch".to_string())
        .spawn(move || {
            let _lifetime = crate::watch::WatchWorker(Arc::clone(&worker_flag));
            let watch = watch;
            let mut seen = initial;
            loop {
                match watch.wait() {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(_error) => {
                        osdns_warn!(error = %_error, "NRPT notification wait failed");
                        break;
                    }
                }
                if worker_flag.load(Ordering::Acquire) {
                    break;
                }
                if let Err(_error) = rearm_notify(&watch) {
                    osdns_warn!(error = %_error, "NRPT notification rearm failed");
                    break;
                }
                let current = match snapshot_nrpt_rule_states() {
                    Ok(current) => current,
                    Err(_error) => {
                        osdns_warn!(error = %_error, "NRPT authoritative observation failed");
                        break;
                    }
                };
                let changed = diff_rule_states(&seen, &current);
                if changed.is_empty() {
                    // A coarse registry clock can coalesce two writes. The
                    // notification still invalidates the aggregate policy.
                    callback(&DnsEvent::EffectiveConfigurationChanged);
                }
                for (key, removed) in changed {
                    publish_rule(&callback, key, removed);
                }
                seen = current;
            }
        })
        .map_err(|error| {
            Error::platform(
                BackendKind::WindowsIpHelper,
                format_args!("cannot spawn registry watch thread: {error}"),
            )
        })?;

    Ok(Box::new(move || {
        flag.store(true, Ordering::Release);
        // SAFETY: both the worker and this closure own the event.
        if let Err(_error) =
            windows_result::BOOL(unsafe { ffi::SetEvent(cancel_event.as_raw_handle()) }).ok()
        {
            osdns_warn!(error = %_error, "NRPT watcher cancellation signal failed");
            return;
        }
        let _ = worker.join();
    }))
}

fn rearm_notify(watch: &RegistryWatch) -> Result<()> {
    // SAFETY: key.as_raw() is valid for the Key's lifetime; event is owned.
    let status = unsafe {
        ffi::RegNotifyChangeKeyValue(
            watch.key.as_raw().cast(),
            1,
            (REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_THREAD_AGNOSTIC)
                as u32,
            watch.notify_event.as_raw_handle(),
            1,
        )
    };
    check_status(status, "RegNotifyChangeKeyValue")
}

fn publish_rule(callback: &Arc<dyn Fn(&DnsEvent) + Send + Sync>, key: &str, removed: bool) {
    let Ok(resource) = ResourceId::new(format!("windows:nrpt:{key}")) else {
        callback(&DnsEvent::EffectiveConfigurationChanged);
        return;
    };
    let event = if removed {
        DnsEvent::ResourceRemoved { resource }
    } else {
        DnsEvent::ResourceChanged { resource }
    };
    callback(&event);
}

type RuleStates = std::collections::BTreeMap<String, u64>;

fn snapshot_nrpt_rule_states() -> Result<RuleStates> {
    let base = match open_hklm(super::nrpt::NRPT_BASE, false) {
        Ok(base) => base,
        Err(error) if super::error::registry_not_found(&error) => return Ok(Default::default()),
        Err(error) => return Err(map_error(error, "NRPT watch snapshot")),
    };
    rule_stamps(&base)
}

// RegEnumKeyExW already returns the last write time. Avoid opening every
// rule and materializing registry values just to detect an invalidation.
fn rule_stamps(key: &Key) -> Result<RuleStates> {
    let mut states = RuleStates::new();
    for index in 0.. {
        // Registry key names are limited to 255 UTF-16 code units.
        let mut name = [0u16; 256];
        let mut len = name.len() as u32;
        let mut stamp = ffi::FILETIME::default();
        // SAFETY: the key is open, the sized UTF-16 buffer lives through the
        // call and the optional FILETIME output points to writable storage.
        let status = unsafe {
            ffi::RegEnumKeyExW(
                key.as_raw().cast(),
                index,
                name.as_mut_ptr(),
                &mut len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut stamp,
            )
        };
        if status == ffi::ERROR_NO_MORE_ITEMS {
            return Ok(states);
        }
        check_status(status, "RegEnumKeyExW (NRPT watch)")?;
        let name = String::from_utf16(&name[..len as usize]).map_err(|_| Error::Platform {
            backend: BackendKind::WindowsIpHelper,
            message: "NRPT key has an invalid UTF-16 name".to_string(),
        })?;
        states.insert(
            name,
            (u64::from(stamp.dwHighDateTime) << 32) | u64::from(stamp.dwLowDateTime),
        );
    }
    unreachable!()
}

fn diff_rule_states<'a, T: PartialEq>(
    previous: &'a std::collections::BTreeMap<String, T>,
    current: &'a std::collections::BTreeMap<String, T>,
) -> Vec<(&'a str, bool)> {
    let mut out = Vec::new();
    for (key, fingerprint) in current {
        if previous.get(key) != Some(fingerprint) {
            out.push((key.as_str(), false));
        }
    }
    for key in previous.keys() {
        if !current.contains_key(key) {
            out.push((key.as_str(), true));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn states(entries: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        entries
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn diff_detects_new_and_removed_keys() {
        let previous = states(&[("rule-a", "v1")]);
        let current = states(&[("rule-b", "v1")]);
        let diff = diff_rule_states(&previous, &current);
        assert!(diff.contains(&("rule-b", false)));
        assert!(diff.contains(&("rule-a", true)));
    }

    #[test]
    fn diff_detects_in_place_value_mutation() {
        let previous = states(&[("rule-a", "servers=1.1.1.1;names=.corp.example")]);
        let current = states(&[("rule-a", "servers=8.8.8.8;names=.corp.example")]);
        let diff = diff_rule_states(&previous, &current);
        assert_eq!(diff, vec![("rule-a", false)]);
    }

    #[test]
    fn diff_ignores_identical_state() {
        let previous = states(&[("rule-a", "v1"), ("rule-b", "v2")]);
        let current = states(&[("rule-a", "v1"), ("rule-b", "v2")]);
        assert!(diff_rule_states(&previous, &current).is_empty());
    }

    #[test]
    fn native_stamps_track_changed_then_restored_values_and_foreign_fields() {
        let path = format!(r"Software\osdns-watch-{}", uuid::Uuid::new_v4());
        let base = windows_registry::CURRENT_USER.create(&path).unwrap();
        let rule = base.create("rule-x").unwrap();
        rule.set_string("Comment", "marker").unwrap();
        let before = rule_stamps(&base).unwrap();
        // Windows can optimize a set to the identical bytes into a no-op.
        // Make a real change before writing the original bytes back.
        std::thread::sleep(std::time::Duration::from_millis(20));
        rule.set_string("Comment", "other").unwrap();
        rule.set_string("Comment", "marker").unwrap();
        let restored = rule_stamps(&base).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        rule.set_string("AdditionalValue", "external").unwrap();
        let extended = rule_stamps(&base).unwrap();
        drop((base, rule));
        windows_registry::CURRENT_USER.remove_tree(&path).unwrap();
        assert_eq!(diff_rule_states(&before, &restored), [("rule-x", false)]);
        assert_eq!(diff_rule_states(&restored, &extended), [("rule-x", false)]);
    }

    #[test]
    fn repeated_ip_watch_start_stop() {
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let callback: Arc<dyn Fn(&DnsEvent) + Send + Sync> = Arc::new(|_| {});
        for _ in 0..8 {
            flag.store(false, Ordering::Release);
            let cancel = start_ip_interface_watch(flag.clone(), callback.clone()).unwrap();
            cancel();
        }
    }

    #[test]
    fn no_callback_after_ip_watch_stop() {
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_cb = hits.clone();
        let callback: Arc<dyn Fn(&DnsEvent) + Send + Sync> = Arc::new(move |_| {
            hits_cb.fetch_add(1, Ordering::SeqCst);
        });
        let cancel = start_ip_interface_watch(flag, callback).unwrap();
        cancel();
        let after = hits.load(Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(hits.load(Ordering::SeqCst), after);
    }

    #[test]
    fn repeated_nrpt_watch_start_stop() {
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let callback: Arc<dyn Fn(&DnsEvent) + Send + Sync> = Arc::new(|_| {});
        for _ in 0..8 {
            flag.store(false, Ordering::Release);
            let cancel = start_nrpt_registry_watch(flag.clone(), callback.clone()).unwrap();
            cancel();
        }
    }
}
