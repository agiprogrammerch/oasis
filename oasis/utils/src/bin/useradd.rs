//! useradd - create a user account (hosted demo; writes to /etc/passwd).

use anyhow::{Context, Result};
use utils::passwd::{PasswdEntry, next_uid, read_passwd, write_passwd};
use std::path::PathBuf;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() { anyhow::bail!("usage: useradd <name>"); }
    let name = &args[0];
    let root = PathBuf::from(std::env::var("OASIS_ROOT").unwrap_or_else(|_| "/".into()));
    let pwd = root.join("etc/passwd");
    let mut entries = read_passwd(&pwd)?;
    if entries.iter().any(|e| &e.name == name) {
        anyhow::bail!("user {name} already exists");
    }
    let uid = next_uid(&entries, 1000);
    entries.push(PasswdEntry {
        name: name.clone(), passwd: "x".into(), uid, gid: uid,
        gecos: format!("{name}"),
        home:  format!("/home/{name}"),
        shell: "/bin/bash".into(),
    });
    write_passwd(&pwd, &entries).context("writing passwd")?;
    println!("created user {name} (uid {uid})");
    Ok(())
}
