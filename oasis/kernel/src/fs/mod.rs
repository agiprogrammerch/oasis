//! Virtual filesystem: inodes, dentries, OverlayFS with atomic commit,
//! and an fs-verity gate.
//!
//! The design point is simple: a `Vfs` is a tree of inodes. `OverlayFs`
//! wraps a base (lower) read-only tree and a staging (upper) writable
//! tree; `commit()` merges upper into lower **atomically** (from the
//! caller's perspective — here we model it as a single mutable
//! operation) and returns a sha2-512 Merkle root over the resulting
//! tree.  Files can be placed under "verity", after which any write
//! returns [`FsVerityError::Modified`].

use std::collections::BTreeMap;
use std::sync::Arc;

use sha2::{Digest, Sha512};

pub mod path;
pub use path::Path;

/// Unique inode number within one VFS instance.
pub type Ino = u64;

/// File-type bits (subset of what Unix exposes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    Regular,
    Directory,
    Symlink,
}

#[derive(Debug, Clone)]
pub struct Inode {
    pub ino:       Ino,
    pub ft:        FileType,
    pub mode:      u32,
    pub uid:       u32,
    pub gid:       u32,
    pub content:   Vec<u8>,
    pub children:  BTreeMap<String, Ino>,
    pub verity:    bool, // once true, content is frozen
    pub symlink:   Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum FsError {
    #[error("not found")]
    NotFound,
    #[error("not a directory")]
    NotDir,
    #[error("is a directory")]
    IsDir,
    #[error("already exists")]
    Exists,
    #[error("fs-verity: file modified after sealing")]
    Verity(FsVerityError),
}

#[derive(Debug, thiserror::Error)]
pub enum FsVerityError {
    #[error("file changed after verity enabled")]
    Modified,
    #[error("verity already enabled")]
    AlreadyEnabled,
}

/// A simple single-mount VFS tree.
#[derive(Debug, Clone, Default)]
pub struct Vfs {
    inodes: BTreeMap<Ino, Inode>,
    next_ino: Ino,
}

impl Vfs {
    pub fn new() -> Self {
        let mut s = Self { inodes: BTreeMap::new(), next_ino: 1 };
        let root = Inode {
            ino: 1,
            ft: FileType::Directory,
            mode: 0o755,
            uid: 0, gid: 0,
            content: Vec::new(),
            children: BTreeMap::new(),
            verity: false,
            symlink: None,
        };
        s.inodes.insert(1, root);
        s.next_ino = 2;
        s
    }

    pub fn root(&self) -> Ino { 1 }

    fn alloc_ino(&mut self) -> Ino {
        let n = self.next_ino;
        self.next_ino += 1;
        n
    }

    pub fn inode(&self, ino: Ino) -> Option<&Inode> { self.inodes.get(&ino) }
    pub fn inode_mut(&mut self, ino: Ino) -> Option<&mut Inode> { self.inodes.get_mut(&ino) }

    /// Look up `path` starting at `dir`; return the inode.
    pub fn lookup(&self, dir: Ino, path: &Path) -> Result<Ino, FsError> {
        let mut cur = dir;
        for component in path.components() {
            let ino = self.inodes.get(&cur).ok_or(FsError::NotFound)?;
            if ino.ft != FileType::Directory { return Err(FsError::NotDir); }
            cur = *ino.children.get(component).ok_or(FsError::NotFound)?;
        }
        Ok(cur)
    }

    /// Create a regular file; parent must exist.
    pub fn create(&mut self, dir: Ino, name: &str) -> Result<Ino, FsError> {
        // Check parent without holding a mutable ref so we can mutate `self`
        // further down.
        let parent_ok = {
            let parent = self.inodes.get(&dir).ok_or(FsError::NotFound)?;
            if parent.ft != FileType::Directory { return Err(FsError::NotDir); }
            if parent.children.contains_key(name) { return Err(FsError::Exists); }
            true
        };
        let _ = parent_ok;
        let ino = self.alloc_ino();
        // Now register the child in the parent.
        self.inodes.get_mut(&dir).unwrap().children.insert(name.to_string(), ino);
        self.inodes.insert(ino, Inode {
            ino, ft: FileType::Regular, mode: 0o644, uid: 0, gid: 0,
            content: Vec::new(), children: BTreeMap::new(),
            verity: false, symlink: None,
        });
        Ok(ino)
    }

    pub fn mkdir(&mut self, dir: Ino, name: &str, mode: u32) -> Result<Ino, FsError> {
        {
            let parent = self.inodes.get(&dir).ok_or(FsError::NotFound)?;
            if parent.ft != FileType::Directory { return Err(FsError::NotDir); }
            if parent.children.contains_key(name) { return Err(FsError::Exists); }
        }
        let ino = self.alloc_ino();
        self.inodes.get_mut(&dir).unwrap().children.insert(name.to_string(), ino);
        self.inodes.insert(ino, Inode {
            ino, ft: FileType::Directory, mode, uid: 0, gid: 0,
            content: Vec::new(), children: BTreeMap::new(),
            verity: false, symlink: None,
        });
        Ok(ino)
    }

    pub fn write(&mut self, ino: Ino, data: &[u8]) -> Result<(), FsError> {
        let i = self.inodes.get_mut(&ino).ok_or(FsError::NotFound)?;
        if i.ft != FileType::Regular { return Err(FsError::IsDir); }
        if i.verity { return Err(FsError::Verity(FsVerityError::Modified)); }
        i.content.clear();
        i.content.extend_from_slice(data);
        Ok(())
    }

    pub fn read(&self, ino: Ino) -> Result<&[u8], FsError> {
        let i = self.inodes.get(&ino).ok_or(FsError::NotFound)?;
        if i.ft != FileType::Regular { return Err(FsError::IsDir); }
        Ok(&i.content)
    }

    /// Enable fs-verity: freeze a file's content so writes fail.
    pub fn enable_verity(&mut self, ino: Ino) -> Result<[u8; 64], FsVerityError> {
        let i = self.inodes.get_mut(&ino).ok_or(FsVerityError::Modified)?;
        if i.verity { return Err(FsVerityError::AlreadyEnabled); }
        i.verity = true;
        Ok(merkle_file(i))
    }

    /// Recursively compute a Merkle root for the subtree rooted at `ino`,
    /// in deterministic (sorted by name) order.
    pub fn merkle_root(&self, ino: Ino) -> [u8; 64] {
        let mut h = Sha512::new();
        self.merkle_into(ino, &mut h);
        h.finalize().into()
    }

    fn merkle_into(&self, ino: Ino, h: &mut Sha512) {
        let i = &self.inodes[&ino];
        h.update(&(i.ino as u64).to_le_bytes());
        h.update(&(i.mode as u32).to_le_bytes());
        h.update(&(i.uid as u32).to_le_bytes());
        h.update(&(i.gid as u32).to_le_bytes());
        match i.ft {
            FileType::Regular => {
                h.update(b"f:");
                h.update(&i.content);
            }
            FileType::Symlink => {
                h.update(b"l:");
                h.update(i.symlink.as_deref().unwrap_or("").as_bytes());
            }
            FileType::Directory => {
                h.update(b"d:");
                let mut names: Vec<&String> = i.children.keys().collect();
                names.sort();
                for n in names {
                    h.update(n.as_bytes());
                    h.update(&[0u8]);
                    self.merkle_into(i.children[n], h);
                }
            }
        }
    }
}

fn merkle_file(i: &Inode) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(&i.content);
    h.finalize().into()
}

// --- OverlayFS with atomic commit ------------------------------------------

/// An OverlayFS mounts a read-only `lower` and a writable `upper` over a
/// `work` directory.  In this skeleton we model the "view" as a fresh VFS
/// that materializes the merged tree on `commit()`.
pub struct OverlayFs {
    pub lower: Arc<Vfs>,
    pub upper: Vfs,
    committed_generations: Vec<[u8; 64]>,
}

impl OverlayFs {
    pub fn new(lower: Arc<Vfs>) -> Self {
        Self { lower, upper: Vfs::new(), committed_generations: Vec::new() }
    }

    /// Access the writable upper tree (used by the package manager to
    /// stage files).
    pub fn upper_mut(&mut self) -> &mut Vfs { &mut self.upper }

    /// Atomically merge upper into a fresh lower VFS and return the new
    /// Merkle root.  `upper` is reset so subsequent transactions start
    /// clean.  Equivalent to `OVL_IOC_COMMIT` in the real kernel.
    pub fn commit(&mut self) -> [u8; 64] {
        let mut new_lower = (*self.lower).clone();
        merge_into(&mut new_lower, &self.upper, self.lower.root(), self.upper.root());
        let root = new_lower.merkle_root(new_lower.root());
        self.committed_generations.push(root);
        self.lower = Arc::new(new_lower);
        self.upper = Vfs::new();
        root
    }

    pub fn current_root(&self) -> [u8; 64] {
        self.committed_generations.last().copied()
            .unwrap_or_else(|| self.lower.merkle_root(self.lower.root()))
    }

    pub fn generations(&self) -> &[[u8; 64]] { &self.committed_generations }
}

/// Copy every file/dir in `src` into `dst`, overwriting when present.
fn merge_into(dst: &mut Vfs, src: &Vfs, dd: Ino, sd: Ino) {
    let s_children = src.inode(sd).unwrap().children.clone();
    for (name, sino) in s_children {
        let si = src.inode(sino).unwrap();
        match si.ft {
            FileType::Directory => {
                let dino = match dst.inode(dd).unwrap().children.get(&name).copied() {
                    Some(ino) if dst.inode(ino).unwrap().ft == FileType::Directory => ino,
                    _ => {
                        // create missing or replace non-dir
                        dst.mkdir(dd, &name, si.mode).unwrap()
                    }
                };
                merge_into(dst, src, dino, sino);
            }
            FileType::Regular => {
                let dino = if let Some(existing) = dst.inode(dd).unwrap().children.get(&name).copied() {
                    existing
                } else {
                    dst.create(dd, &name).unwrap()
                };
                let _ = dst.write(dino, &si.content);
                let d_mut = dst.inode_mut(dino).unwrap();
                d_mut.mode = si.mode; d_mut.uid = si.uid; d_mut.gid = si.gid;
                // verity is enabled explicitly after commit
            }
            FileType::Symlink => {
                // Simplified: treat symlinks as regular files for the demo.
                let dino = dst.create(dd, &name).unwrap();
                let _ = dst.write(dino, si.symlink.as_deref().unwrap_or("").as_bytes());
            }
        }
    }
}

#[test]
fn commit_produces_stable_merkle() {
    let base = Arc::new(Vfs::new());
    let mut ovl = OverlayFs::new(base);
    let uroot = ovl.upper_mut().root();
    let etc = ovl.upper_mut().mkdir(uroot, "etc", 0o755).unwrap();
    let f = ovl.upper_mut().create(etc, "hosts").unwrap();
    ovl.upper_mut().write(f, b"127.0.0.1 localhost").unwrap();
    let r1 = ovl.commit();
    let r2 = ovl.current_root();
    assert_eq!(r1, r2);
    // A second transaction adds another file; root must differ.
    let uroot = ovl.upper_mut().root();
    let bin = ovl.upper_mut().mkdir(uroot, "usr", 0o755).unwrap();
    let bin = ovl.upper_mut().mkdir(bin, "bin", 0o755).unwrap();
    let ls = ovl.upper_mut().create(bin, "ls").unwrap();
    ovl.upper_mut().write(ls, b"fake-binary-content").unwrap();
    let r3 = ovl.commit();
    assert_ne!(r1, r3);
}

#[test]
fn verity_prevents_modification() {
    let mut v = Vfs::new();
    let r = v.root();
    let f = v.create(r, "a").unwrap();
    v.write(f, b"hello").unwrap();
    v.enable_verity(f).unwrap();
    assert!(v.write(f, b"evil").is_err());
}
