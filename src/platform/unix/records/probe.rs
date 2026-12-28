//! A command name is not a protocol. Classify the implementation and bind
//! each manager to the exact native program, state layout and resolver path.
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::platform::command::run;
use crate::platform::unix::detect;
use crate::{BackendKind, Error, Result};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Probe {
    pub binary: PathBuf,
    pub keys: PathBuf,
    pub path: PathBuf,
    pub kind: BackendKind,
    pub no_search: bool,
    executable: super::Stamp,
}

pub(super) fn executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| {
        m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0 && m.mode() & 0o111 != 0
    })
}

impl Probe {
    pub(super) fn discover(kind: BackendKind, path: Option<PathBuf>) -> Result<Self> {
        let path = path.unwrap_or_else(|| PathBuf::from(detect::RESOLV_CONF_PATH));
        let failure = || {
            Error::BackendUnavailable(format!(
                "cannot verify {kind} command, record store and active resolver path"
            ))
        };
        #[cfg(target_os = "linux")]
        let paths = ["/sbin", "/usr/sbin", "/usr/local/sbin", "/bin", "/usr/bin"];
        #[cfg(not(target_os = "linux"))]
        let paths = ["/usr/local/sbin", "/sbin", "/usr/sbin", "/bin", "/usr/bin"];
        let binary = paths
            .into_iter()
            .map(|dir| Path::new(dir).join("resolvconf"))
            .find(|p| executable(p))
            .ok_or_else(failure)?
            .canonicalize()?;
        if binary
            .file_name()
            .is_some_and(|s| s == "resolvectl" || s == "systemd-resolve")
        {
            return Err(failure());
        }
        let metadata = fs::metadata(&binary)?;
        let file_id = super::Stamp::from(&metadata);
        // Inspect positively identified native scripts *before* invoking any
        // command. An opaque wrapper named resolvconf may not support probes.
        let script = detect::read_config(&binary)?;
        if !native_script(kind, &script) {
            return Err(failure());
        }
        let version = run(kind, &binary, &["--version"], None).unwrap_or_default();
        let version = String::from_utf8_lossy(&version);
        let version = version.lines().next().unwrap_or_default();
        let (keys, no_search) = match kind {
            #[cfg(all(target_os = "linux", feature = "debian-resolvconf"))]
            BackendKind::DebianResolvconf => {
                // 1.91 uses /lib, 1.94 uses /usr/lib. Early classic versions
                // lack --version. Never recognize an unknown program just
                // because it exited with the unknown-command code.
                if !classic(version)
                    || !["/usr/lib/resolvconf", "/lib/resolvconf"]
                        .iter()
                        .any(|dir| {
                            let dir = Path::new(dir);
                            executable(&dir.join("list-records"))
                                && executable(&dir.join("normalize-resolvconf"))
                        })
                {
                    return Err(failure());
                }
                (PathBuf::from("/run/resolvconf/interface"), false)
            }
            #[cfg(feature = "openresolv")]
            BackendKind::Openresolv => {
                // The FreeBSD 15 base-system variant is independently tested
                // with its native interfaces/ and numbered marker layout.
                let freebsd_base = cfg!(target_os = "freebsd")
                    && binary == Path::new("/sbin/resolvconf")
                    && version == "openresolv 3.9.2";
                if !(open_version(version) || freebsd_base) {
                    return Err(failure());
                }
                let conf = super::openresolv::Config::read()?;
                if conf.output() != path {
                    return Err(failure());
                }
                let keys = locate_keys(&binary, conf.state_dir())?;
                let no_search = script
                    .windows(b"IF_NOSEARCH".len())
                    .any(|s| s == b"IF_NOSEARCH");
                (keys, no_search)
            }
            _ => return Err(failure()),
        };
        let probe = Self {
            binary,
            keys,
            path,
            no_search,
            kind,
            executable: file_id,
        };
        probe.check()?;
        Ok(probe)
    }

    pub(super) fn root(&self) -> &Path {
        self.keys
            .parent()
            .expect("verified absolute record directory")
    }

    pub(super) fn check(&self) -> Result<()> {
        let metadata = fs::metadata(&self.binary)?;
        if super::Stamp::from(&metadata) != self.executable || !executable(&self.binary) {
            return Err(Error::BackendUnavailable(
                "resolvconf executable was replaced".into(),
            ));
        }
        for dir in [self.root(), &self.keys] {
            let meta = fs::symlink_metadata(dir)?;
            if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
                return Err(Error::UnsafeFilesystem(format!(
                    "untrusted resolvconf state directory {}",
                    dir.display()
                )));
            }
        }
        match self.kind {
            #[cfg(all(target_os = "linux", feature = "debian-resolvconf"))]
            BackendKind::DebianResolvconf => {
                if !executable(Path::new("/etc/resolvconf/update.d/libc")) {
                    return Err(Error::BackendUnavailable(
                        "Debian resolvconf libc update hook is unavailable".into(),
                    ));
                }
                if !self.path.is_symlink()
                    || self.path.canonicalize()? != self.root().join("resolv.conf")
                {
                    return Err(Error::BackendUnavailable(
                        "Debian resolvconf does not supply the active resolver file".into(),
                    ));
                }
            }
            #[cfg(feature = "openresolv")]
            BackendKind::Openresolv => {
                let conf = super::openresolv::Config::read()?;
                if conf.output() != self.path
                    || conf.state_dir().canonicalize()? != self.root()
                    || !detect::has_openresolv_signature(&detect::read_config(&self.path)?)
                {
                    return Err(Error::BackendUnavailable(
                        "Openresolv no longer owns the resolver path".into(),
                    ));
                }
            }
            _ => return Err(Error::BackendNotCompiled(self.kind)),
        }
        Ok(())
    }

    pub(super) fn propagation_ready(&self) -> Result<()> {
        self.check()?;
        if self.kind == BackendKind::DebianResolvconf
            && (!self.root().join("enable-updates").try_exists()?
                || self.root().join("postponed-update").try_exists()?)
        {
            return Err(Error::BackendUnavailable(
                "Debian resolvconf updates are disabled or postponed".into(),
            ));
        }
        Ok(())
    }
}

fn native_script(kind: BackendKind, bytes: &[u8]) -> bool {
    let Ok(script) = std::str::from_utf8(bytes) else {
        return false;
    };
    let markers: &[&str] = match kind {
        BackendKind::DebianResolvconf => &[
            "RUN_DIR=/run/resolvconf",
            "--updates-are-enabled",
            "resolvconf/list-records",
            "resolvconf/normalize-resolvconf",
            "postponed-update",
        ],
        BackendKind::Openresolv => &["IF_PRIVATE", "IF_EXCLUSIVE", "IF_METRIC", "resolvconf.conf"],
        _ => return false,
    };
    script.starts_with("#!/bin/sh") && markers.iter().all(|s| script.contains(s))
}

#[cfg(all(target_os = "linux", feature = "debian-resolvconf"))]
fn classic(version: &str) -> bool {
    // Older Debian scripts have no --version. The script, helpers, runtime
    // store and active symlink have independent mandatory checks.
    version.is_empty()
        || version
            .strip_prefix("Debian resolvconf 1.")
            .is_some_and(|tail| tail.as_bytes().first().is_some_and(u8::is_ascii_digit))
}

#[cfg(feature = "openresolv")]
fn open_version(line: &str) -> bool {
    let Some(version) = line.strip_prefix("openresolv ") else {
        return false;
    };
    let mut fields = version.split('.');
    let mut number = || fields.next().and_then(|n| n.parse::<u32>().ok());
    matches!(
        (number(), number(), number()),
        (Some(3), Some(12..), Some(_))
    ) && fields.next().is_none()
}

#[cfg(feature = "openresolv")]
fn locate_keys(binary: &Path, root: &Path) -> Result<PathBuf> {
    use std::collections::BTreeSet;
    let listed = run(BackendKind::Openresolv, binary, &["-i"], None)?;
    let listed = std::str::from_utf8(&listed)
        .map_err(|_| Error::BackendUnavailable("invalid Openresolv key list".into()))?
        .split_whitespace()
        .collect::<BTreeSet<_>>();
    let root = root.canonicalize()?;
    let mut found = None;
    for name in ["keys", "interfaces"] {
        let dir = root.join(name);
        if !dir.is_dir() {
            continue;
        }
        let mut actual = BTreeSet::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                return Err(Error::UnsafeFilesystem(
                    "unexpected Openresolv key type".into(),
                ));
            }
            actual.insert(
                entry
                    .file_name()
                    .into_string()
                    .map_err(|_| Error::UnsafeFilesystem("non-UTF8 key".into()))?,
            );
        }
        if listed.iter().copied().eq(actual.iter().map(String::as_str))
            && found.replace(dir).is_some()
        {
            return Err(Error::BackendUnavailable(
                "ambiguous Openresolv key directory".into(),
            ));
        }
    }
    found.ok_or_else(|| {
        Error::BackendUnavailable("Openresolv key list disagrees with runtime state".into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(target_os = "linux", feature = "debian-resolvconf"))]
    #[test]
    fn classic_identity_is_positive_evidence() {
        for version in ["1.91+nmu1", "1.94"] {
            assert!(classic(&format!("Debian resolvconf {version}")));
        }
        assert!(!classic("openresolv 3.17.4"));
        assert!(!classic("systemd 258"));
        assert!(!native_script(
            BackendKind::DebianResolvconf,
            b"#!/bin/sh\nexit 99"
        ));
    }

    #[cfg(feature = "openresolv")]
    #[test]
    fn versions_are_not_interchangeable() {
        assert!(open_version("openresolv 3.12.0"));
        assert!(open_version("openresolv 3.17.4"));
        for value in [
            "Debian resolvconf 1.94",
            "openresolv 3.11.9",
            "openresolv 3.12",
            "systemd 258",
        ] {
            assert!(!open_version(value));
        }
    }
}
