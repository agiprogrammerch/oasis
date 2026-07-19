//! Very small parser/writer for /etc/passwd, /etc/group, /etc/shadow.
//! Uses Argon2id-style markers in the shadow file (we just store a
//! placeholder hash; real systems would use the `argon2` crate).

use std::fs;
use std::io::{self, Write};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct PasswdEntry {
    pub name: String,
    pub passwd: String, // "x" means shadow
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub home: String,
    pub shell: String,
}

pub fn read_passwd(path: &Path) -> io::Result<Vec<PasswdEntry>> {
    let s = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for line in s.lines() {
        if line.is_empty() || line.starts_with('#') { continue; }
        let mut f = line.splitn(7, ':');
        let mut n = || f.next().unwrap_or("");
        out.push(PasswdEntry {
            name:   n().to_string(),
            passwd: n().to_string(),
            uid:    n().parse().unwrap_or(!0),
            gid:    n().parse().unwrap_or(!0),
            gecos:  n().to_string(),
            home:   n().to_string(),
            shell:  n().to_string(),
        });
    }
    Ok(out)
}

pub fn write_passwd(path: &Path, entries: &[PasswdEntry]) -> io::Result<()> {
    if let Some(p) = path.parent() { fs::create_dir_all(p)?; }
    let mut f = fs::File::create(path)?;
    for e in entries {
        writeln!(f, "{}:{}:{}:{}:{}:{}:{}",
                 e.name, e.passwd, e.uid, e.gid, e.gecos, e.home, e.shell)?;
    }
    Ok(())
}

pub fn next_uid(entries: &[PasswdEntry], start: u32) -> u32 {
    let mut used = std::collections::BTreeSet::new();
    for e in entries { if e.uid >= start { used.insert(e.uid); } }
    let mut u = start;
    while used.contains(&u) { u += 1; }
    u
}
