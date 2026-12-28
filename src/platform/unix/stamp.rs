//! Durable file identity for direct resolver files and native record stores.
//! A name or coincidentally identical resolver contents are insufficient.
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileStamp {
    device: u64,
    inode: u64,
    modified: (i64, i64),
    // FreeBSD UFS soft updates can advance ctime (and st_filerev) after a
    // rename when handle_workitem_remove applies a deferred link-count delta.
    // The inode generation and birth time remain stable across that operation.
    #[cfg(target_os = "freebsd")]
    generation: u32,
    #[cfg(target_os = "freebsd")]
    birth: (i64, i64),
    #[cfg(not(target_os = "freebsd"))]
    changed: (i64, i64),
}

impl From<&std::fs::Metadata> for FileStamp {
    fn from(m: &std::fs::Metadata) -> Self {
        #[cfg(target_os = "freebsd")]
        use std::os::freebsd::fs::MetadataExt as _;
        Self {
            device: m.dev(),
            inode: m.ino(),
            modified: (m.mtime(), m.mtime_nsec()),
            #[cfg(target_os = "freebsd")]
            generation: m.st_gen(),
            #[cfg(target_os = "freebsd")]
            birth: (m.st_birthtime(), m.st_birthtime_nsec()),
            #[cfg(not(target_os = "freebsd"))]
            changed: (m.ctime(), m.ctime_nsec()),
        }
    }
}

impl FileStamp {
    pub(super) fn valid(&self) -> bool {
        #[cfg(target_os = "freebsd")]
        let other = self.birth;
        #[cfg(not(target_os = "freebsd"))]
        let other = self.changed;
        self.inode != 0
            && [self.modified, other]
                .iter()
                .all(|time| (0..1_000_000_000).contains(&time.1))
    }
}
