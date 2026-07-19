//! Local package database.
//!
//! For simplicity we use a pair of JSON files under `/var/lib/pkgrs/`:
//!   * `status.json`    – installed packages (name -> record)
//!   * `available.json` – full repository index (name -> list of versions)
//!   * `files/<pkg>.json` – owned-file list (hash -> owner for conflict check)
//!   * `history.log`    – append-only transaction log
//!
//! This is intentionally simple; a production system would use SQLite for
//! atomicity, but the JSON files make the model easy to inspect and test.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::format::{Control, Manifest};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledRecord {
    pub control:  Control,
    pub manifest: Manifest,
    pub install_time: i64,
    pub reason:  InstallReason,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum InstallReason {
    /// Explicitly requested by the user.
    Explicit,
    /// Installed as a dependency of another package.
    Auto,
}

#[derive(Debug, Default)]
pub struct PkgDb {
    pub root: PathBuf,
    pub installed: BTreeMap<String, InstalledRecord>, // name -> record
    pub available: BTreeMap<String, Vec<Control>>,    // name -> versions
    /// Reverse mapping: absolute path -> owning package name.
    pub file_owners: BTreeMap<String, String>,
}

impl PkgDb {
    pub fn new() -> Self {
        Self { root: PathBuf::from("/"),
               installed: BTreeMap::new(),
               available: BTreeMap::new(),
               file_owners: BTreeMap::new() }
    }

    pub fn open(root: &Path) -> std::io::Result<Self> {
        let mut db = Self { root: root.to_path_buf(),
                            ..Self::default() };
        let dir = root.join("var/lib/pkgrs");
        fs::create_dir_all(dir.join("files"))?;
        let status_path = dir.join("status.json");
        if status_path.exists() {
            let raw = fs::read(&status_path)?;
            db.installed = serde_json::from_slice(&raw)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            for (name, rec) in &db.installed {
                for e in &rec.manifest.entries {
                    db.file_owners.insert(e.path.clone(), name.clone());
                }
            }
        }
        let avail_path = dir.join("available.json");
        if avail_path.exists() {
            let raw = fs::read(&avail_path)?;
            db.available = serde_json::from_slice(&raw)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        }
        Ok(db)
    }

    pub fn save(&self) -> std::io::Result<()> {
        let dir = self.root.join("var/lib/pkgrs");
        fs::create_dir_all(dir.join("files"))?;
        let tmp = dir.join("status.json.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(&self.installed).unwrap())?;
        fs::rename(&tmp, dir.join("status.json"))?;
        let tmp2 = dir.join("available.json.tmp");
        fs::write(&tmp2, serde_json::to_vec_pretty(&self.available).unwrap())?;
        fs::rename(&tmp2, dir.join("available.json"))?;
        Ok(())
    }

    pub fn add(&mut self, c: Control) {
        self.available.entry(c.package.clone())
            .or_insert_with(Vec::new)
            .push(c);
    }

    pub fn all_packages(&self) -> impl Iterator<Item = &Control> {
        self.available.values().flat_map(|v| v.iter())
    }

    pub fn install(&mut self, control: Control, manifest: Manifest,
                   reason: InstallReason) -> Result<(), String> {
        // Conflict check.
        for e in &manifest.entries {
            if e.conffile { continue; }
            if let Some(owner) = self.file_owners.get(&e.path) {
                if owner != &control.package {
                    return Err(format!("file {} already owned by {}", e.path, owner));
                }
            }
        }
        for e in &manifest.entries {
            self.file_owners.insert(e.path.clone(), control.package.clone());
        }
        let rec = InstalledRecord {
            control, manifest,
            install_time: chrono::Utc::now().timestamp(),
            reason,
        };
        let name = rec.control.package.clone();
        self.installed.insert(name, rec);
        Ok(())
    }

    pub fn uninstall(&mut self, name: &str) -> Result<Vec<String>, String> {
        // Reverse-dependency check.
        for (other, rec) in &self.installed {
            if other == name { continue; }
            for dep in &rec.control.depends {
                if dep.name == name {
                    return Err(format!("cannot remove {name}: required by {other}"));
                }
            }
        }
        let rec = self.installed.remove(name).ok_or_else(|| format!("{name} not installed"))?;
        let mut files = Vec::new();
        for e in &rec.manifest.entries {
            self.file_owners.remove(&e.path);
            files.push(e.path.clone());
        }
        Ok(files)
    }

    /// Append an entry to the transaction log.
    pub fn log_transaction(&self, txid: &str, line: &str) -> std::io::Result<()> {
        use std::io::Write;
        let path = self.root.join("var/lib/pkgrs/history.log");
        if let Some(p) = path.parent() { fs::create_dir_all(p)?; }
        let mut f = fs::OpenOptions::new().create(true).append(true).open(&path)?;
        writeln!(f, "[{now}] {txid} {line}",
                 now = chrono::Utc::now().to_rfc3339())?;
        Ok(())
    }

    /// Compute a deterministic id for a new transaction (sha512 over the
    /// timestamp + monotonic counter).
    pub fn new_txid(&self) -> String {
        let mut h = Sha512::new();
        h.update(b"txid:");
        h.update(chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0).to_le_bytes());
        let d = h.finalize();
        crate::format::hex(&d[..16])
    }
}
