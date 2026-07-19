//! Process/task model with namespaces, cgroups and credentials.
//!
//! The host-side model uses `std::thread` PIDs just as identifiers.  The
//! kernel-side (not shown here) uses actual kernel task structs.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI32, Ordering};

use crate::mm::AddressSpace;
use crate::security::Label;

static NEXT_PID: AtomicI32 = AtomicI32::new(1);

pub type Pid = i32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Uid(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Gid(pub u32);

/// POSIX capability set (very reduced).
#[derive(Debug, Clone, Copy, Default)]
pub struct Capabilities {
    pub sys_admin:    bool,
    pub net_admin:    bool,
    pub chown:        bool,
    pub dac_override: bool,
}

#[derive(Debug, Clone)]
pub struct Credentials {
    pub uid:  Uid,
    pub gid:  Gid,
    pub euid: Uid,
    pub egid: Gid,
    pub caps: Capabilities,
}

impl Default for Credentials {
    fn default() -> Self {
        Self {
            uid: Uid(0), gid: Gid(0), euid: Uid(0), egid: Gid(0),
            caps: Capabilities::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Namespace {
    Mount, Pid, Net, Uts, Ipc, User, Cgroup,
}

#[derive(Debug)]
pub struct Task {
    pub pid:        Pid,
    pub ppid:       Pid,
    pub comm:       String,
    pub creds:      Credentials,
    pub label:      Label,
    pub aspace:     AddressSpace,
    pub namespaces: BTreeMap<Namespace, u64>, // ns inode
    pub cgroup:     CgroupId,
    pub state:      TaskState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState { Running, Sleeping, Zombie, Stopped }

#[derive(Debug, Default)]
pub struct PidNamespace {
    pub id:   u64,
    pub tasks: Vec<Pid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct CgroupId(pub u64);

#[derive(Debug, Default)]
pub struct Cgroup {
    pub id:    CgroupId,
    pub parent:Option<CgroupId>,
    pub cpu_shares: u64,
    pub mem_max_bytes: u64,
    pub io_weight: u32,
    pub tasks: Vec<Pid>,
}

#[derive(Debug, Default)]
pub struct ProcessTable {
    next_ns:  u64,
    next_cg:  u64,
    tasks:    BTreeMap<Pid, Task>,
    cgroups:  BTreeMap<CgroupId, Cgroup>,
    pid_namespaces: BTreeMap<u64, PidNamespace>,
}

impl ProcessTable {
    pub fn new() -> Self {
        let mut t = Self::default();
        t.next_ns = 1;
        t.next_cg = 1;
        // root cgroup
        t.cgroups.insert(CgroupId(0), Cgroup {
            id: CgroupId(0), parent: None,
            cpu_shares: 1024, mem_max_bytes: u64::MAX, io_weight: 100,
            tasks: Vec::new(),
        });
        t
    }

    /// Spawn a new task (kernel thread or userspace process).
    pub fn spawn(&mut self, ppid: Pid, comm: impl Into<String>, creds: Credentials,
                 label: Label, cgroup: CgroupId) -> Pid {
        let pid = NEXT_PID.fetch_add(1, Ordering::SeqCst);
        let mut namespaces = BTreeMap::new();
        for ns in [Namespace::Mount, Namespace::Pid, Namespace::Net,
                   Namespace::Uts, Namespace::Ipc, Namespace::User, Namespace::Cgroup] {
            namespaces.insert(ns, 0); // host ns
        }
        let aslr = (pid as u64).wrapping_mul(0x9e3779b97f4a7c15);
        let task = Task {
            pid, ppid, comm: comm.into(), creds, label,
            aspace: AddressSpace::new(aslr),
            namespaces, cgroup,
            state: TaskState::Running,
        };
        self.tasks.insert(pid, task);
        if let Some(cg) = self.cgroups.get_mut(&cgroup) { cg.tasks.push(pid); }
        pid
    }

    /// Create a new (set of) namespaces for sandboxing a package script.
    pub fn unshare(&mut self, pid: Pid, ns: &[Namespace]) {
        let task = self.tasks.get_mut(&pid).expect("no task");
        for n in ns {
            self.next_ns += 1;
            task.namespaces.insert(n.clone(), self.next_ns);
        }
    }

    pub fn create_cgroup(&mut self, parent: CgroupId, cpu_shares: u64,
                         mem_max: u64, io_weight: u32) -> CgroupId {
        let id = CgroupId(self.next_cg);
        self.next_cg += 1;
        self.cgroups.insert(id, Cgroup {
            id, parent: Some(parent), cpu_shares, mem_max_bytes: mem_max,
            io_weight, tasks: Vec::new(),
        });
        id
    }

    pub fn reparent(&mut self, pid: Pid, cgroup: CgroupId) {
        let old = self.tasks[&pid].cgroup;
        if let Some(cg) = self.cgroups.get_mut(&old) {
            cg.tasks.retain(|p| *p != pid);
        }
        self.tasks.get_mut(&pid).unwrap().cgroup = cgroup;
        self.cgroups.get_mut(&cgroup).unwrap().tasks.push(pid);
    }

    pub fn kill(&mut self, pid: Pid) {
        if let Some(t) = self.tasks.get_mut(&pid) { t.state = TaskState::Zombie; }
    }

    pub fn reap(&mut self, pid: Pid) -> Option<Task> { self.tasks.remove(&pid) }
    pub fn task(&self, pid: Pid) -> Option<&Task> { self.tasks.get(&pid) }
    pub fn tasks(&self) -> impl Iterator<Item = &Task> { self.tasks.values() }
}

#[test]
fn cgroup_isolation() {
    let mut pt = ProcessTable::new();
    let sandbox_cg = pt.create_cgroup(CgroupId(0), 100, 64*1024*1024, 50);
    let init_pid = pt.spawn(0, "init", Credentials::default(),
                            Label::new("u:r:init_t"), CgroupId(0));
    let script_pid = pt.spawn(init_pid, "postinst",
                              Credentials { uid: Uid(65534), gid: Gid(65534),
                                            ..Credentials::default() },
                              Label::new("u:r:pkgrsd_script_t"), sandbox_cg);
    assert_eq!(pt.task(script_pid).unwrap().cgroup, sandbox_cg);
    pt.unshare(script_pid, &[Namespace::Mount, Namespace::Pid, Namespace::Net]);
    assert_ne!(pt.task(script_pid).unwrap().namespaces[&Namespace::Net],
               pt.task(init_pid).unwrap().namespaces[&Namespace::Net]);
}
