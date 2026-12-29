//! Name Resolution Policy Table (NRPT) rules in the Windows registry.
//!
//! Rules are additive and independently owned: osdns only ever creates,
//! reads, updates, and deletes registry keys whose GUID is derived
//! deterministically from the owner and the namespace set, and whose
//! `Comment` value marks them as osdns-owned. Rules created by other
//! applications, by administrators, or by Group Policy are never touched.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use windows_registry::Key;

use crate::capability::BackendKind;
use crate::error::{ConflictReason, Error, Result};
use crate::ownership::ResourceId;
use crate::platform::windows::error::{map_error, registry_not_found};
use crate::platform::windows::ffi::{self, create_hklm, open_hklm};
use uuid::Uuid;

pub(super) const NRPT_BASE: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const MAX_NAMESPACES_PER_RULE: usize = 50;
const CONFIG_OPTIONS_OVERRIDE: u32 = 0x8;
const MARKER_PREFIX: &str = "osdns owner=";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NrptRule {
    pub(crate) key: String,
    pub(crate) version: u32,
    pub(crate) config_options: u32,
    pub(crate) namespaces: Vec<String>,
    pub(crate) servers: Vec<IpAddr>,
    pub(crate) display_name: String,
    pub(crate) comment: String,
}

pub(crate) fn marker_for(owner: &str) -> String {
    format!("{MARKER_PREFIX}{owner}")
}

const RULE_KEY_NAMESPACE: u128 = 0x6f73_646e_7372_7074_5f6e_7370_0000_0001;

fn rule_key(owner: &str, namespaces: &[String]) -> Uuid {
    let seed_namespace = Uuid::from_u128(RULE_KEY_NAMESPACE);
    let name = format!("osdns-nrpt\x00{owner}\x00{}", namespaces.join("\u{1f}"));
    Uuid::new_v5(&seed_namespace, name.as_bytes())
}

fn open_nrpt_base(write: bool) -> windows_registry::Result<Key> {
    open_hklm(NRPT_BASE, write)
}

fn create_rule_key(key: &str) -> Result<(Key, bool)> {
    let base = create_hklm(NRPT_BASE).map_err(|error| map_error(error, "NRPT open for create"))?;
    create_child_key(&base, key)
}

fn create_child_key(base: &Key, key: &str) -> Result<(Key, bool)> {
    let name = windows_strings::HSTRING::from(key);
    let mut raw = std::ptr::null_mut();
    let mut disposition = 0;
    // SAFETY: base and name are live, outputs are writable; success transfers one HKEY.
    let status = unsafe {
        ffi::RegCreateKeyExW(
            base.as_raw().cast(),
            name.as_ptr(),
            0,
            std::ptr::null(),
            ffi::REG_OPTION_NON_VOLATILE as u32,
            (ffi::KEY_READ | ffi::KEY_WRITE | ffi::KEY_WOW64_64KEY | ffi::DELETE) as u32,
            std::ptr::null_mut(),
            &mut raw,
            &mut disposition,
        )
    };
    super::error::check_status(status, "NRPT create")?;
    // SAFETY: the successful create call transferred the returned handle.
    Ok((
        unsafe { Key::from_raw(raw.cast()) },
        disposition == ffi::REG_CREATED_NEW_KEY as u32,
    ))
}

/// Splits routing domains into NRPT-conformant namespace chunks.
pub(crate) fn namespaces_from_plan(plan: &crate::normalize::NormalizedConfig) -> Vec<Vec<String>> {
    let mut namespaces: Vec<String> = Vec::new();
    if plan.default_route == Some(true) {
        namespaces.push(".".to_string());
    }
    for domain in &plan.routing_domains {
        let entry = if domain.is_root() {
            ".".to_string()
        } else {
            format!(".{}", domain.as_str())
        };
        if !namespaces.contains(&entry) {
            namespaces.push(entry);
        }
    }
    namespaces
        .chunks(MAX_NAMESPACES_PER_RULE)
        .map(|chunk| chunk.to_vec())
        .collect()
}

/// The rules this plan must own, with deterministic registry keys.
pub(crate) fn rules_from_plan(
    plan: &crate::normalize::NormalizedConfig,
    owner: &str,
) -> Vec<NrptRule> {
    namespaces_from_plan(plan)
        .into_iter()
        .map(|chunk| {
            let key = rule_key(owner, &chunk);
            NrptRule {
                key: key.to_string(),
                version: 1,
                config_options: CONFIG_OPTIONS_OVERRIDE,
                namespaces: chunk,
                servers: plan.nameservers.clone(),
                display_name: "osdns".to_string(),
                comment: marker_for(owner),
            }
        })
        .collect()
}

/// The marker and namespace key identify the policy. A registry write stamp
/// catches changes that restore the original bytes when the timestamp advances.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObservedRule {
    pub(crate) rule: NrptRule,
    pub(crate) written: u64,
}

fn shape(key: &Key) -> Result<(u32, u32, u64)> {
    use std::ptr::null_mut;
    let mut subkeys = 0;
    let mut values = 0;
    let mut stamp = ffi::FILETIME::default();
    // SAFETY: The key is open for reading. The three output pointers are
    // distinct writable locals. All unused output pointers are optional.
    let status = unsafe {
        ffi::RegQueryInfoKeyW(
            key.as_raw().cast(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut subkeys,
            null_mut(),
            null_mut(),
            &mut values,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut stamp,
        )
    };
    super::error::check_status(status, "NRPT read key metadata")?;
    Ok((
        subkeys,
        values,
        (u64::from(stamp.dwHighDateTime) << 32) | u64::from(stamp.dwLowDateTime),
    ))
}

fn changed(resource: &ResourceId) -> Error {
    Error::ExternalModification {
        resource: resource.clone(),
        detail: "NRPT values, ownership or write time changed".into(),
    }
}

fn observe(key: &Key, name: &str, owner: &str, resource: &ResourceId) -> Result<ObservedRule> {
    let before = shape(key)?;
    let comment = read_marker(key, resource)?;
    verify_marker(&comment, owner, resource)?;
    if before.0 != 0 || before.1 != 6 {
        return Err(changed(resource));
    }
    let rule = read_rule_values(key, name, comment)?;
    validate_rule(&rule, owner).map_err(|_| changed(resource))?;
    if shape(key)? != before {
        return Err(changed(resource));
    }
    Ok(ObservedRule {
        rule,
        written: before.2,
    })
}

/// All reads, updates and deletion use the same object handle. Never reopen
/// a checked name for deletion or recursively delete a subtree.
pub(super) fn change(
    name: &str,
    owner: &str,
    resource: &ResourceId,
    expected: Option<&ObservedRule>,
    desired: Option<&NrptRule>,
) -> Result<Option<ObservedRule>> {
    if let Some(rule) = desired {
        validate_rule(rule, owner)?;
        if rule.key != name {
            return Err(Error::JournalCorrupt("wrong NRPT target".into()));
        }
    }
    let key = if let Some(expected) = expected {
        let base =
            open_nrpt_base(true).map_err(|error| map_error(error, "NRPT open for change"))?;
        let key = base
            .options()
            .access((ffi::KEY_READ | ffi::KEY_WRITE | ffi::DELETE) as u32)
            .wow64_64()
            .open(name)
            .map_err(|error| {
                if registry_not_found(&error) {
                    changed(resource)
                } else {
                    map_error(error, "NRPT open existing rule")
                }
            })?;
        if observe(&key, name, owner, resource)? != *expected {
            return Err(changed(resource));
        }
        match desired {
            None => {
                delete_key(&key)?;
                return Ok(None);
            }
            Some(rule) => write_rule_values(&key, rule, Some(&expected.rule))?,
        }
        key
    } else {
        let Some(rule) = desired else {
            return Ok(None);
        };
        let (key, created) = create_rule_key(name)?;
        if !created {
            return Err(changed(resource));
        }
        if let Err(primary) = write_rule_values(&key, rule, None) {
            // Even a new key may have been extended by another writer.
            let cleanup = clean_partial(&key, rule, resource);
            return Err(crate::transaction::transaction_error(
                primary,
                cleanup.err().into_iter().collect(),
            ));
        }
        key
    };
    // The write has happened. A conflicting read here is no longer a
    // preflight rejection and must retain recovery evidence.
    let uncertain = |error: Error| Error::IndeterminateMutation {
        backend: BackendKind::WindowsIpHelper,
        message: format!("NRPT rule {name} changed during verification ({error})"),
    };
    let actual = observe(&key, name, owner, resource).map_err(uncertain)?;
    if Some(&actual.rule) != desired {
        return Err(uncertain(changed(resource)));
    }
    Ok(Some(actual))
}

fn clean_partial(key: &Key, rule: &NrptRule, resource: &ResourceId) -> Result<()> {
    let metadata = shape(key)?;
    if metadata.0 != 0 || metadata.1 > 6 {
        return Err(changed(resource));
    }
    // Creation always writes in this order. Require exactly that prefix.
    let count = metadata.1;
    if (count >= 1 && key.get_string("Comment").ok().as_ref() != Some(&rule.comment))
        || (count >= 2 && key.get_u32("Version").ok() != Some(rule.version))
        || (count >= 3 && key.get_multi_string("Name").ok().as_ref() != Some(&rule.namespaces))
        || (count >= 4
            && key.get_string("GenericDNSServers").ok()
                != Some(super::join_addresses(&rule.servers, ';')))
        || (count >= 5 && key.get_string("DisplayName").ok().as_ref() != Some(&rule.display_name))
        || (count == 6 && key.get_u32("ConfigOptions").ok() != Some(rule.config_options))
        || shape(key)? != metadata
    {
        return Err(changed(resource));
    }
    delete_key(key)
}

fn delete_key(key: &Key) -> Result<()> {
    windows_link::link!("ntdll.dll" "system" fn NtDeleteKey(key: ffi::HANDLE) -> ffi::NTSTATUS);
    // SAFETY: this handle refers to the exact verified object and carries DELETE.
    windows_result::NTSTATUS(unsafe { NtDeleteKey(key.as_raw()) })
        .ok()
        .map_err(|error| map_error(error, "NtDeleteKey"))
}

fn write_rule_values(dnskey: &Key, rule: &NrptRule, previous: Option<&NrptRule>) -> Result<()> {
    write_rule_values_with(dnskey, rule, previous, |_| Ok(()))
}

fn write_rule_values_with(
    dnskey: &Key,
    rule: &NrptRule,
    previous: Option<&NrptRule>,
    mut before_write: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    if let Some(before) = previous {
        if before.key != rule.key
            || before.version != rule.version
            || before.config_options != rule.config_options
            || before.namespaces != rule.namespaces
            || before.display_name != rule.display_name
            || before.comment != rule.comment
        {
            return Err(Error::JournalCorrupt(
                "existing NRPT rule changes immutable policy fields".to_string(),
            ));
        }
        if before.servers == rule.servers {
            return Ok(());
        }
        // Only this value can change for a validated existing rule; publish it once.
        before_write("GenericDNSServers")?;
        dnskey
            .set_string(
                "GenericDNSServers",
                super::join_addresses(&rule.servers, ';'),
            )
            .map_err(|e| map_error(e, "NRPT update GenericDNSServers"))?;
        before_write("AfterGenericDNSServers")?;
        return Ok(());
    }
    before_write("Comment")?;
    dnskey
        .set_string("Comment", &rule.comment)
        .map_err(|e| map_error(e, "NRPT set Comment"))?;
    before_write("Version")?;
    dnskey
        .set_u32("Version", rule.version)
        .map_err(|e| map_error(e, "NRPT set Version"))?;
    before_write("Name")?;
    let namespaces: Vec<_> = rule.namespaces.iter().map(String::as_str).collect();
    dnskey
        .set_multi_string("Name", &namespaces)
        .map_err(|e| map_error(e, "NRPT set Name"))?;
    before_write("GenericDNSServers")?;
    dnskey
        .set_string(
            "GenericDNSServers",
            super::join_addresses(&rule.servers, ';'),
        )
        .map_err(|e| map_error(e, "NRPT set GenericDNSServers"))?;
    before_write("DisplayName")?;
    dnskey
        .set_string("DisplayName", &rule.display_name)
        .map_err(|e| map_error(e, "NRPT set DisplayName"))?;
    before_write("ConfigOptions")?;
    dnskey
        .set_u32("ConfigOptions", rule.config_options)
        .map_err(|e| map_error(e, "NRPT set ConfigOptions"))?;
    Ok(())
}

pub(super) fn read(name: &str, owner: &str, resource: &ResourceId) -> Result<Option<ObservedRule>> {
    let key = match open_nrpt_base(false).and_then(|base| base.open(name)) {
        Ok(key) => key,
        Err(error) if registry_not_found(&error) => return Ok(None),
        Err(error) => return Err(map_error(error, "NRPT open rule")),
    };
    observe(&key, name, owner, resource).map(Some)
}

fn read_marker(rule_key: &Key, resource: &ResourceId) -> Result<String> {
    match rule_key.get_string("Comment") {
        Ok(marker) => Ok(marker),
        Err(error) if registry_not_found(&error) => Err(occupied(resource, "<missing>")),
        Err(error) => Err(map_error(error, "NRPT read Comment")),
    }
}

fn verify_marker(marker: &str, owner: &str, resource: &ResourceId) -> Result<()> {
    (marker == marker_for(owner))
        .then_some(())
        .ok_or_else(|| occupied(resource, marker))
}

fn occupied(resource: &ResourceId, marker: &str) -> Error {
    Error::Conflict {
        resource: resource.clone(),
        reason: ConflictReason::ResourceOccupied {
            detail: format!("NRPT rule is not owned by this osdns owner (marker {marker:?})"),
        },
    }
}

fn read_rule_values(rule_key: &Key, key: &str, comment: String) -> Result<NrptRule> {
    let namespaces = rule_key
        .get_multi_string("Name")
        .map_err(|e| map_error(e, "NRPT read Name"))?;
    if namespaces.is_empty() {
        return Err(Error::platform(
            BackendKind::WindowsIpHelper,
            "owned NRPT rule has no namespaces",
        ));
    }
    let raw_servers = rule_key
        .get_string("GenericDNSServers")
        .map_err(|e| map_error(e, "NRPT read GenericDNSServers"))?;
    let servers = raw_servers
        .split([';', ','])
        .map(|entry| entry.trim().parse::<IpAddr>())
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|error| Error::platform(BackendKind::WindowsIpHelper, error))?;
    if servers.is_empty() {
        return Err(Error::platform(
            BackendKind::WindowsIpHelper,
            "owned NRPT rule has no DNS servers",
        ));
    }
    Ok(NrptRule {
        key: key.to_string(),
        version: rule_key
            .get_u32("Version")
            .map_err(|e| map_error(e, "NRPT read Version"))?,
        config_options: rule_key
            .get_u32("ConfigOptions")
            .map_err(|e| map_error(e, "NRPT read ConfigOptions"))?,
        namespaces,
        servers,
        display_name: rule_key
            .get_string("DisplayName")
            .map_err(|e| map_error(e, "NRPT read DisplayName"))?,
        comment,
    })
}

pub(crate) fn validate_rule(rule: &NrptRule, owner: &str) -> Result<()> {
    let valid_namespaces = !rule.namespaces.is_empty()
        && rule.namespaces.len() <= MAX_NAMESPACES_PER_RULE
        && rule.namespaces.iter().all(|namespace| {
            namespace == "."
                || namespace
                    .strip_prefix('.')
                    .and_then(|domain| crate::DnsSuffix::parse(domain).ok())
                    .is_some_and(|domain| !domain.is_root() && namespace == &format!(".{domain}"))
        });
    if !valid_namespaces
        || rule_key(owner, &rule.namespaces)
            .hyphenated()
            .encode_lower(&mut Uuid::encode_buffer())
            != rule.key.as_str()
        || rule.comment != marker_for(owner)
        || rule.servers.is_empty()
        || rule.servers.iter().any(|server| server.is_unspecified())
        || rule.version != 1
        || rule.config_options != CONFIG_OPTIONS_OVERRIDE
        || rule.display_name != "osdns"
    {
        return Err(Error::JournalCorrupt(
            "NRPT rule has invalid policy fields or resource binding".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalize::{DnsSuffix, NormalizedConfig};
    use windows_registry::{CURRENT_USER, Type};

    fn plan(ns: &[&str], routing: &[&str]) -> NormalizedConfig {
        NormalizedConfig {
            nameservers: ns.iter().map(|s| s.parse().unwrap()).collect(),
            search_domains: vec![],
            routing_domains: routing
                .iter()
                .map(|s| DnsSuffix::parse(s).unwrap())
                .collect(),
            default_route: None,
            ..Default::default()
        }
    }

    fn volatile_key(path: &str) -> Key {
        CURRENT_USER
            .options()
            .read()
            .write()
            .create()
            .volatile()
            .open(path)
            .unwrap()
    }

    #[test]
    fn newly_created_unmarked_key_cleanup_uses_object_handle() {
        let path = format!(r"Software\osdns-test-{}", uuid::Uuid::new_v4());
        let base = CURRENT_USER.create(&path).unwrap();
        let (created, is_new) = create_child_key(&base, "original").unwrap();
        assert!(is_new);
        let (_, existing) = create_child_key(&base, "original").unwrap();
        assert!(!existing);
        base.rename("original", "retained").unwrap();
        let replacement = base.create("original").unwrap();
        replacement.set_string("Comment", "foreign").unwrap();
        delete_key(&created).unwrap();
        drop(created);
        assert!(registry_not_found(&base.open("retained").unwrap_err()));
        assert_eq!(replacement.get_string("Comment").unwrap(), "foreign");
        drop(replacement);
        drop(base);
        CURRENT_USER.remove_tree(&path).unwrap();
    }

    #[test]
    fn native_registry_rule_roundtrip() {
        let path = format!(r"Software\osdns-test-{}", uuid::Uuid::new_v4());
        let key = volatile_key(&path);
        let rule =
            rules_from_plan(&plan(&["127.0.0.1", "::1"], &["matrix.test"]), "io.test").remove(0);
        let result = std::panic::catch_unwind(|| {
            write_rule_values(&key, &rule, None).unwrap();
            assert_eq!(
                read_rule_values(&key, &rule.key, marker_for("io.test")).unwrap(),
                rule
            );
        });
        drop(key);
        CURRENT_USER.remove_tree(&path).unwrap();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[rstest::rstest]
    #[case::missing_double_nul("a\0".encode_utf16().flat_map(u16::to_le_bytes).collect())]
    #[case::unpaired_surrogate(vec![0x00, 0xD8, 0x00, 0x00, 0x00, 0x00])]
    fn malformed_multi_sz_is_error_not_absence(#[case] bytes: Vec<u8>) {
        let path = format!(r"Software\osdns-test-{}", uuid::Uuid::new_v4());
        let key = volatile_key(&path);
        key.set_bytes("Name", Type::MultiString, &bytes).unwrap();
        let error = key.get_multi_string("Name").unwrap_err();
        drop(key);
        CURRENT_USER.remove_tree(&path).unwrap();
        assert!(!registry_not_found(&error));
    }

    #[test]
    fn missing_marker_is_rejected_as_occupied() {
        let path = format!(r"Software\osdns-test-{}", uuid::Uuid::new_v4());
        let key = volatile_key(&path);
        let resource = ResourceId::new("windows:nrpt:test").unwrap();
        let error = read_marker(&key, &resource).unwrap_err();
        drop(key);
        CURRENT_USER.remove_tree(&path).unwrap();
        assert!(matches!(
            error,
            Error::Conflict {
                reason: ConflictReason::ResourceOccupied { .. },
                ..
            }
        ));
    }

    #[test]
    fn wrong_owner_marker_is_occupied() {
        let path = format!(r"Software\osdns-test-{}", uuid::Uuid::new_v4());
        let key = volatile_key(&path);
        let rule = rules_from_plan(&plan(&["1.1.1.1"], &["corp.example"]), "io.owner").remove(0);
        write_rule_values(&key, &rule, None).unwrap();
        let resource = ResourceId::new("windows:nrpt:test").unwrap();
        let marker = read_marker(&key, &resource).unwrap();
        let error = verify_marker(&marker, "io.other", &resource).unwrap_err();
        drop(key);
        CURRENT_USER.remove_tree(&path).unwrap();
        assert!(matches!(
            error,
            Error::Conflict {
                reason: ConflictReason::ResourceOccupied { .. },
                ..
            }
        ));
    }

    #[rstest::rstest]
    #[case(None)]
    #[case(Some("GenericDNSServers"))]
    #[case(Some("AfterGenericDNSServers"))]
    fn existing_rule_update_is_one_value_even_when_interrupted(#[case] interruption: Option<&str>) {
        let path = format!(r"Software\osdns-test-{}", uuid::Uuid::new_v4());
        let key = volatile_key(&path);
        let before = rules_from_plan(&plan(&["1.1.1.1"], &["corp.example"]), "io.test").remove(0);
        write_rule_values(&key, &before, None).unwrap();
        let mut rule = before.clone();
        rule.servers = vec!["8.8.8.8".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        let result = write_rule_values_with(&key, &rule, Some(&before), |field| {
            if interruption == Some(field) {
                Err(Error::platform(
                    BackendKind::WindowsIpHelper,
                    "interrupted existing-rule update",
                ))
            } else {
                Ok(())
            }
        });
        assert_eq!(result.is_err(), interruption.is_some());
        let read = read_rule_values(&key, &rule.key, marker_for("io.test")).unwrap();
        assert_eq!(
            read,
            if interruption == Some("GenericDNSServers") {
                before.clone()
            } else {
                rule
            }
        );
        write_rule_values(&key, &before, Some(&read)).unwrap();
        assert_eq!(
            read_rule_values(&key, &before.key, marker_for("io.test")).unwrap(),
            before
        );
        drop(key);
        CURRENT_USER.remove_tree(&path).unwrap();
    }

    #[test]
    fn canonical_snapshot_is_lossless() {
        let path = format!(r"Software\osdns-test-{}", uuid::Uuid::new_v4());
        let key = volatile_key(&path);
        let rule = rules_from_plan(
            &plan(
                &["1.1.1.1", "2606:4700:4700::1111"],
                &["corp.example", "lab.example"],
            ),
            "io.test",
        )
        .remove(0);
        write_rule_values(&key, &rule, None).unwrap();
        let restored = read_rule_values(&key, &rule.key, marker_for("io.test")).unwrap();
        drop(key);
        CURRENT_USER.remove_tree(&path).unwrap();
        assert_eq!(restored, rule);
    }

    #[test]
    fn namespaces_use_leading_dot_form() {
        let p = plan(&["1.1.1.1"], &["corp.example", "."]);
        let chunks = namespaces_from_plan(&p);
        assert_eq!(
            chunks,
            vec![vec![".corp.example".to_string(), ".".to_string()]]
        );
    }

    #[test]
    fn default_route_implies_root_namespace() {
        let mut p = plan(&["1.1.1.1"], &[]);
        p.default_route = Some(true);
        assert_eq!(namespaces_from_plan(&p), vec![vec![".".to_string()]]);
        p.default_route = Some(false);
        assert!(namespaces_from_plan(&p).is_empty());
        p.default_route = None;
        assert!(namespaces_from_plan(&p).is_empty());
    }

    #[test]
    fn rule_keys_are_deterministic_per_owner_and_namespaces() {
        let p = plan(&["1.1.1.1"], &["corp.example"]);
        let first = rules_from_plan(&p, "io.test.a");
        let again = rules_from_plan(&p, "io.test.a");
        assert_eq!(first, again);

        let other_owner = rules_from_plan(&p, "io.test.b");
        assert_ne!(first[0].key, other_owner[0].key);

        let p2 = plan(&["1.1.1.1"], &["other.example"]);
        let different = rules_from_plan(&p2, "io.test.a");
        assert_ne!(first[0].key, different[0].key);
    }

    #[test]
    fn servers_come_from_the_plan() {
        let p = plan(&["1.1.1.1", "8.8.8.8"], &["corp.example"]);
        let rules = rules_from_plan(&p, "io.test");
        assert_eq!(
            rules[0].servers,
            vec![
                "1.1.1.1".parse::<IpAddr>().unwrap(),
                "8.8.8.8".parse::<IpAddr>().unwrap()
            ]
        );
    }

    #[test]
    fn marker_includes_owner() {
        assert_eq!(marker_for("io.tunnet.agent"), "osdns owner=io.tunnet.agent");
    }

    #[test]
    fn foreign_marker_is_rejected_as_occupied() {
        let resource = ResourceId::new("windows:nrpt:test").unwrap();
        let error = verify_marker(&marker_for("io.foreign"), "io.test", &resource).unwrap_err();
        assert!(matches!(
            error,
            Error::Conflict {
                reason: ConflictReason::ResourceOccupied { .. },
                ..
            }
        ));
    }
    #[rstest::rstest]
    #[case("Comment")]
    #[case("Version")]
    #[case("Name")]
    #[case("GenericDNSServers")]
    #[case("DisplayName")]
    #[case("ConfigOptions")]
    fn interrupted_rule_construction_writes_config_options_last(#[case] fail: &str) {
        let path = format!(r"Software\osdns-test-{}", uuid::Uuid::new_v4());
        let key = volatile_key(&path);
        let rule = rules_from_plan(&plan(&["1.1.1.1"], &["corp.example"]), "io.test").remove(0);
        let result = write_rule_values_with(&key, &rule, None, |field| {
            if field == fail {
                Err(Error::platform(
                    BackendKind::WindowsIpHelper,
                    "injected value failure",
                ))
            } else {
                Ok(())
            }
        });
        assert!(result.is_err());
        assert!(registry_not_found(
            &key.get_u32("ConfigOptions").unwrap_err()
        ));
        if fail != "Comment" {
            assert_eq!(key.get_string("Comment").unwrap(), marker_for("io.test"));
        }
        write_rule_values(&key, &rule, None).unwrap();
        assert_eq!(
            read_rule_values(&key, &rule.key, marker_for("io.test")).unwrap(),
            rule
        );
        drop(key);
        CURRENT_USER.remove_tree(&path).unwrap();
    }
    #[test]
    fn foreign_values_and_subkeys_block_cleanup_even_with_an_owner_marker() {
        let path = format!(r"Software\osdns-test-{}", uuid::Uuid::new_v4());
        let base = CURRENT_USER.create(&path).unwrap();
        let rule = rules_from_plan(&plan(&["127.0.0.1"], &["matrix.test"]), "io.test").remove(0);
        let id = ResourceId::new(format!("windows:nrpt:{}", rule.key)).unwrap();
        let (key, created) = create_child_key(&base, &rule.key).unwrap();
        assert!(created);
        write_rule_values(&key, &rule, None).unwrap();
        let before = observe(&key, &rule.key, "io.test", &id).unwrap();
        assert_eq!(before.rule, rule);
        key.set_string("OtherApplication", "preserve").unwrap();
        assert!(observe(&key, &rule.key, "io.test", &id).is_err());
        assert!(clean_partial(&key, &rule, &id).is_err());
        key.remove_value("OtherApplication").unwrap();
        let child = key.create("OtherApplication").unwrap();
        assert!(observe(&key, &rule.key, "io.test", &id).is_err());
        assert!(clean_partial(&key, &rule, &id).is_err());
        drop((child, key, base));
        CURRENT_USER.remove_tree(&path).unwrap();
    }
}
