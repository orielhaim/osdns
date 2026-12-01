//! Machine-wide ProgramData resolution for the global lock namespace.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr::null_mut;

use windows_strings::PCWSTR;

use crate::error::{Error, Result};
use crate::platform::windows::error::check_hresult;
use crate::platform::windows::ffi::{self, FOLDERID_ProgramData, KF_FLAG_DEFAULT, PWSTR};

pub(crate) fn program_data_dir() -> Result<PathBuf> {
    let mut path_ptr = ShellPath(null_mut());
    // SAFETY: known-folder id is static; output is CoTaskMem-owned and freed below.
    let status = unsafe {
        ffi::SHGetKnownFolderPath(
            &FOLDERID_ProgramData,
            KF_FLAG_DEFAULT as u32,
            null_mut(),
            &mut path_ptr.0,
        )
    };
    check_hresult(status, "SHGetKnownFolderPath(ProgramData)").map_err(|error| {
        Error::RequiresPrivilege(format!(
            "cannot resolve the machine ProgramData folder for the global lock namespace: {error}"
        ))
    })?;
    if path_ptr.0.is_null() {
        return Err(Error::RequiresPrivilege(
            "SHGetKnownFolderPath returned a null ProgramData path".to_string(),
        ));
    }
    let path = PCWSTR::from_raw(path_ptr.0);
    // SAFETY: the shell returned a non-null string owned by path_ptr.
    let wide = unsafe { path.as_wide() };
    if wide.is_empty() {
        return Err(Error::RequiresPrivilege(
            "the machine ProgramData folder resolved empty; refusing a per-user lock namespace"
                .to_string(),
        ));
    }
    Ok(OsString::from_wide(wide).into())
}

struct ShellPath(PWSTR);

impl Drop for ShellPath {
    fn drop(&mut self) {
        // SAFETY: the pointer is null or allocated by the shell via CoTaskMemAlloc.
        unsafe { ffi::CoTaskMemFree(self.0.cast()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_data_resolves_non_empty() {
        let path = program_data_dir().unwrap();
        assert!(!path.as_os_str().is_empty());
    }

    #[test]
    fn program_data_ignores_env_overrides() {
        let original_programdata = std::env::var_os("PROGRAMDATA");
        let original_local = std::env::var_os("LOCALAPPDATA");
        // SAFETY: this test owns the process env for its duration and restores it.
        unsafe {
            std::env::set_var("PROGRAMDATA", r"C:\osdns-test-programdata-not-real");
            std::env::set_var("LOCALAPPDATA", r"C:\osdns-test-localappdata-not-real");
        }
        let path = program_data_dir();
        // SAFETY: restore previous values.
        unsafe {
            match original_programdata {
                Some(value) => std::env::set_var("PROGRAMDATA", value),
                None => std::env::remove_var("PROGRAMDATA"),
            }
            match original_local {
                Some(value) => std::env::set_var("LOCALAPPDATA", value),
                None => std::env::remove_var("LOCALAPPDATA"),
            }
        }
        let path = path.unwrap();
        assert!(!path.starts_with(r"C:\osdns-test-programdata-not-real"));
        assert!(!path.starts_with(r"C:\osdns-test-localappdata-not-real"));
    }
}
