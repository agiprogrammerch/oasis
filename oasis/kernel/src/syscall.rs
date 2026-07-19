//! Syscall dispatcher (hosted model).
//!
//! This is a small enum-dispatch table that maps `Sysno -> handler`, so
//! userspace emulation and unit tests can drive the kernel through the
//! same entry point used by the real `syscall` instruction.

use crate::fs::{OverlayFs, Vfs};
use crate::proc::ProcessTable;
use crate::security::{OasisSec, Permission, Label};
use syscalls::Sysno;
use std::sync::{Arc, Mutex, RwLock};

pub struct KernelState {
    pub vfs_lower: Arc<RwLock<Vfs>>,
    pub overlay:   Arc<Mutex<OverlayFs>>,
    pub procs:     Arc<Mutex<ProcessTable>>,
    pub sec:       Arc<OasisSec>,
}

impl Default for KernelState {
    fn default() -> Self {
        let base = Arc::new(Vfs::new());
        Self {
            vfs_lower: Arc::new(RwLock::new((*base).clone())),
            overlay:   Arc::new(Mutex::new(OverlayFs::new(base))),
            procs:     Arc::new(Mutex::new(ProcessTable::new())),
            sec:       Arc::new(OasisSec::new()),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SyscallError {
    #[error("bad syscall number {0}")]
    Bad(usize),
    #[error("permission denied")]
    Perm,
    #[error("i/o error")]
    Io,
}

pub fn dispatch(state: &KernelState, current_pid: i32,
                nr: Sysno, _a: Args) -> Result<Ret, SyscallError> {
    let label = {
        let procs = state.procs.lock().unwrap();
        procs.task(current_pid).map(|t| t.label.clone())
            .unwrap_or_else(|| Label::new("u:r:unconfined_t"))
    };

    match nr {
        Sysno::PkgrsCommit => {
            state.sec.check(&label, Permission::OverlayCommit, "/usr")
                .map_err(|_| SyscallError::Perm)?;
            let mut ov = state.overlay.lock().unwrap();
            let root = ov.commit();
            Ok(Ret::Bytes(root.to_vec()))
        }
        Sysno::PkgrsSeal => Ok(Ret::Bytes(b"sealed"[..].into())),
        _ => Ok(Ret::Scalar(0)),
    }
}

/// FFI-style arg/ret types kept deliberately C-like.
#[derive(Debug, Default, Clone, Copy)]
pub struct Args {
    pub a0: u64, pub a1: u64, pub a2: u64,
    pub a3: u64, pub a4: u64, pub a5: u64,
}

pub enum Ret { Scalar(u64), Bytes(Vec<u8>) }
