//! OasisSec — a Linux-Security-Modules-inspired MAC + capability
//! subsystem.  It is not a separate module; hooks are called at every
//! relevant kernel operation and return `allow/deny`.  In this hosted
//! model we represent the policy as an in-memory table of
//! `(subject_label, permission, object_label/path_prefix) -> Allow`.

use std::collections::HashSet;

/// A MAC label of the form `u:<user>:r:<role>:t:<type>:l:<level>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Label(pub String);

impl Label {
    pub fn new(s: &str) -> Self { Label(s.to_string()) }
    pub fn as_str(&self) -> &str { &self.0 }
    pub fn role(&self) -> Option<&str> {
        // Crude "u:<user>:r:<role>:t:<type>" parser.
        let mut it = self.0.split(':');
        while let Some(seg) = it.next() {
            if seg == "r" { return it.next(); }
        }
        None
    }
}

/// Permissions OasisSec can grant or deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Permission {
    FileRead,
    FileWrite,
    FileExec,
    FileUnlink,
    Mount,
    OverlayCommit,   // the OVL_IOC_COMMIT ioctl
    VerityEnable,
    ProcPtrace,
    NetConnect,
    NetListen,
    SetUid,
    CapSysAdmin,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Rule {
    subject: Label,
    perm:    Permission,
    /// Object scope: either a path prefix or a label; in this model
    /// we use a simple "object starts with X" rule.
    object_prefix: String,
}

#[derive(Debug, Default)]
pub struct OasisSec {
    rules: HashSet<Rule>,
}

impl OasisSec {
    pub fn new() -> Self {
        let mut o = Self::default();
        // Default policy.
        o.allow("u:r:init_t",       Permission::FileRead,    "/");
        o.allow("u:r:init_t",       Permission::FileWrite,   "/");
        o.allow("u:r:init_t",       Permission::FileExec,    "/");
        o.allow("u:r:init_t",       Permission::Mount,       "/");
        o.allow("u:r:init_t",       Permission::CapSysAdmin, "/");
        o.allow("u:r:init_t",       Permission::SetUid,      "/");

        // pkgrsd may read everything and write ONLY to /usr, /var/lib/pkgrs,
        // /opt/pkgrs, /var/cache/pkgrs — and may issue overlay commits &
        // enable verity.
        o.allow("u:r:pkgrsd_t",     Permission::FileRead,    "/");
        o.allow("u:r:pkgrsd_t",     Permission::FileWrite,   "/usr/");
        o.allow("u:r:pkgrsd_t",     Permission::FileWrite,   "/var/lib/pkgrs/");
        o.allow("u:r:pkgrsd_t",     Permission::FileWrite,   "/var/cache/pkgrs/");
        o.allow("u:r:pkgrsd_t",     Permission::FileWrite,   "/opt/pkgrs/");
        o.allow("u:r:pkgrsd_t",     Permission::FileExec,    "/usr/");
        o.allow("u:r:pkgrsd_t",     Permission::FileExec,    "/opt/pkgrs/");
        o.allow("u:r:pkgrsd_t",     Permission::OverlayCommit, "/usr");
        o.allow("u:r:pkgrsd_t",     Permission::VerityEnable, "/usr/");
        o.allow("u:r:pkgrsd_t",     Permission::Mount,       "/");

        // Unconfined users can read/write /home and /etc, read /usr, but
        // not commit overlays.
        o.allow("u:r:unconfined_t", Permission::FileRead,    "/");
        o.allow("u:r:unconfined_t", Permission::FileWrite,   "/home/");
        o.allow("u:r:unconfined_t", Permission::FileWrite,   "/tmp/");
        o.allow("u:r:unconfined_t", Permission::FileExec,    "/usr/");
        o.allow("u:r:unconfined_t", Permission::FileExec,    "/home/");
        o.allow("u:r:unconfined_t", Permission::NetConnect,  "");
        o.allow("u:r:unconfined_t", Permission::NetListen,   "");
        o
    }

    pub fn allow(&mut self, subject: &str, perm: Permission, object_prefix: &str) {
        self.rules.insert(Rule {
            subject: Label::new(subject),
            perm,
            object_prefix: object_prefix.to_string(),
        });
    }

    pub fn check(&self, subject: &Label, perm: Permission, object: &str) -> Result<(), Denied> {
        // Allow if any rule matches subject+perm and `object` starts with
        // the rule's object_prefix.
        for r in &self.rules {
            if r.subject == *subject && r.perm == perm
               && object.starts_with(&r.object_prefix) {
                return Ok(());
            }
        }
        Err(Denied { subject: subject.clone(), perm, object: object.to_string() })
    }
}

#[derive(Debug, thiserror::Error)]
#[error("OasisSec denied {subject:?} {perm:?} on {object:?}")]
pub struct Denied {
    pub subject: Label,
    pub perm:    Permission,
    pub object:  String,
}

#[test]
fn pkgrsd_cannot_write_etc() {
    let sec = OasisSec::new();
    assert!(sec.check(&Label::new("u:r:pkgrsd_t"), Permission::FileWrite, "/etc/passwd").is_err());
    assert!(sec.check(&Label::new("u:r:pkgrsd_t"), Permission::FileWrite, "/usr/bin/ls").is_ok());
    assert!(sec.check(&Label::new("u:r:unconfined_t"), Permission::OverlayCommit, "/usr").is_err());
}
