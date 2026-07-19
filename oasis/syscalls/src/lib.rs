//! Oasis syscall table & shared ABI types.
//!
//! The real kernel implements these; userspace (including `pkgrs`) links
//! against this crate to get stable numbers & type definitions.

#![no_std]

/// Syscall numbers (subset of Linux, with Oasis additions >= 500).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum Sysno {
    Read         = 0,
    Write        = 1,
    Openat       = 2,
    Close        = 3,
    Mmap         = 9,
    Munmap       = 11,
    Brk          = 12,
    Ioctl        = 16,
    Fstat        = 80,
    Exit         = 60,
    Kill         = 62,
    Fcntl        = 72,
    Mkdirat      = 258,
    Unlinkat     = 263,
    Renameat2    = 316,
    LandlockCreateRuleset = 444,
    LandlockAddRule       = 445,
    LandlockRestrictSelf  = 446,
    /// Oasis-specific: atomically commit an overlayfs mount and return
    /// the new fs-verity root hash (32 bytes into caller buffer).
    PkgrsCommit  = 500,
    /// Seal the current Merkle root of a filesystem to TPM PCR 9.
    PkgrsSeal    = 501,
}

/// `ioctl()` request numbers used by Oasis.
pub mod ioctl {
    pub const FS_IOC_ENABLE_VERITY: u64 = 0x40806664;
    pub const FS_IOC_MEASURE_VERITY: u64 = 0x80306665;
    pub const OVL_IOC_COMMIT: u64       = 0x40206f01;
}

/// File-open flags (subset).
pub mod flags {
    pub const O_RDONLY: u32 = 0;
    pub const O_WRONLY: u32 = 1;
    pub const O_RDWR:   u32 = 2;
    pub const O_CREAT:  u32 = 0o100;
    pub const O_EXCL:   u32 = 0o200;
    pub const O_TRUNC:  u32 = 0o1000;
    pub const O_APPEND: u32 = 0o2000;
    pub const AT_FDCWD: i32 = -100;
}

/// OasisSec MAC labels used by userspace daemons.
pub mod labels {
    pub const INIT_T:      &str = "u:r:init_t";
    pub const PKGRSD_T:    &str = "u:r:pkgrsd_t";
    pub const UNCONFINED_T:&str = "u:r:unconfined_t";
    pub const PASSWD_T:    &str = "u:r:passwd_t";
}
