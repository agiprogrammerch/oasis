//! Oasis kernel – hosted (userspace) skeleton.
//!
//! This is **not** a bare-metal kernel; it is a reference model of the
//! kernel primitives that `pkgrs` relies on:
//!
//! * a minimal VFS with inodes, dentries, and an OverlayFS-like mount that
//!   supports atomic commit (returning a Merkle root hash);
//! * fs-verity style per-file integrity gates;
//! * a process/task model with namespaces & cgroups;
//! * a skeleton LSM ("OasisSec") with MAC hooks;
//! * a stub syscall dispatcher.
//!
//! The same code structure is used in the real x86_64 kernel port; the
//! hosted version lets us unit-test the logic on the build host.

pub mod fs;
pub mod mm;
pub mod proc;
pub mod security;
pub mod net;
pub mod syscall;

pub use fs::{Vfs, Path, OverlayFs, FsVerityError};
pub use proc::{Task, PidNamespace, Cgroup};
pub use security::{OasisSec, Label, Permission};
