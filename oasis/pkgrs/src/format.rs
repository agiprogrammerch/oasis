//! On-disk package format (`.deb`-derived, ar archive with
//! control.tar.zst, data.tar.zst, manifest.json, signatures.sig).
//!
//! Layout:
//!   !<arch>\n              -- ar(5) magic
//!   debian-binary/         -- contains "2.1\n"
//!   control.tar.zst/       -- control, md5sums (compat)
//!   data.tar.zst/          -- real file tree
//!   manifest.json/         -- per-file sha512 tree
//!   signatures.sig/        -- Ed25519 signatures over manifest.json
//!
//! The ar(5) header uses 60-byte BSD-style entries.  We roll our own
//! minimal ar reader/writer rather than pulling in a C ar parser to
//! keep the TCB small and auditable.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path as FsPath, PathBuf};
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;

/// Header field from `debian/control`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Control {
    pub package:       String,
    pub version:       String,
    pub architecture:  String,
    pub section:       Option<String>,
    pub priority:      Option<String>,
    pub depends:       Vec<Dependency>,
    pub pre_depends:   Vec<Dependency>,
    pub recommends:    Vec<Dependency>,
    pub suggests:      Vec<Dependency>,
    pub conflicts:     Vec<String>,
    pub breaks:        Vec<String>,
    pub provides:      Vec<Provides>,
    pub maintainer:    String,
    pub description:   String,
    pub installed_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Dependency {
    pub name:    String,
    pub op:      Option<RelOp>,
    pub version: Option<String>,
    pub arch:    Option<String>, // e.g. ":amd64"
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum RelOp {
    #[serde(rename = "<<")] Lt,
    #[serde(rename = "<=")] Le,
    #[serde(rename = "=")]  Eq,
    #[serde(rename = ">=")] Ge,
    #[serde(rename = ">>")] Gt,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Provides {
    pub name:    String,
    pub version: Option<String>,
}

/// Entry in the signed manifest (describes a single payload file).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub path:    String, // absolute, e.g. "/usr/bin/ls"
    pub sha512:  String, // hex-encoded sha512
    pub size:    u64,
    pub mode:    u32,
    pub uid:     u32,
    pub gid:     u32,
    pub mtime:   i64,
    pub conffile: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub package:   String,
    pub version:   String,
    pub arch:      String,
    pub entries:   Vec<ManifestEntry>,
    pub payload_digest: String, // sha512 over the whole data.tar.zst
}

impl Manifest {
    /// Compute the canonical, deterministic JSON serialization used for
    /// signing (sorted keys, no whitespace).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("manifest serialization failed")
    }

    pub fn digest(&self) -> [u8; 64] {
        let mut h = Sha512::new();
        h.update(&self.canonical_bytes());
        h.finalize().into()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureBundle {
    /// keyid -> hex(signature).  Policy: ≥1 trusted key must be present.
    pub signatures: BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------
// Ar(5) reading/writing.
// ---------------------------------------------------------------------------

const AR_MAGIC: &[u8] = b"!<arch>\n";

struct ArHeader {
    name: String,
    size: u64,
}

fn write_ar_header<W: Write>(w: &mut W, name: &str, size: u64) -> std::io::Result<()> {
    // ar(5) header: 16 name, 12 mtime, 6 uid, 6 gid, 8 mode, 10 size, 2 magic
    let mut hdr = [b' '; 60];
    let n = name.as_bytes();
    assert!(n.len() <= 16);
    hdr[..n.len()].copy_from_slice(n);
    hdr[16..28].copy_from_slice(b"0           "); // mtime
    hdr[28..34].copy_from_slice(b"0     ");        // uid
    hdr[34..40].copy_from_slice(b"0     ");        // gid
    hdr[40..48].copy_from_slice(b"100644  ");      // mode
    let size_str = format!("{:<10}", size);
    hdr[48..58].copy_from_slice(size_str.as_bytes());
    hdr[58..60].copy_from_slice(b"`\n");
    w.write_all(&hdr)?;
    Ok(())
}

fn read_ar_header<R: Read>(r: &mut R) -> std::io::Result<Option<ArHeader>> {
    let mut hdr = [0u8; 60];
    let n = r.read(&mut hdr)?;
    if n == 0 { return Ok(None); }
    if n != 60 { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData,
                                               "short ar header")); }
    if &hdr[58..60] != b"`\n" {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData,
                                       "bad ar header trailer"));
    }
    let name = std::str::from_utf8(&hdr[..16])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        .trim_end_matches(' ')
        .trim_end_matches('/')
        .to_string();
    let size_str = std::str::from_utf8(&hdr[48..58])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        .trim();
    let size: u64 = size_str.parse().map_err(|e|
        std::io::Error::new(std::io::ErrorKind::InvalidData,
                            format!("bad ar size {size_str}: {e}")))?;
    Ok(Some(ArHeader { name, size }))
}

// ---------------------------------------------------------------------------
// Building a package from a staging directory.
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("io: {0}")] Io(#[from] std::io::Error),
    #[error("json: {0}")] Json(#[from] serde_json::Error),
    #[error("walkdir: {0}")] Walk(#[from] walkdir::Error),
    #[error("crypto: {0}")] Crypto(String),
    #[error("control file missing: {0}")] MissingControl(&'static str),
    #[error("unsupported path")] BadPath,
}
impl From<crate::crypto::CryptoError> for BuildError {
    fn from(e: crate::crypto::CryptoError) -> Self { BuildError::Crypto(e.to_string()) }
}

/// Read `DEBIAN/control` and return the parsed [`Control`].
pub fn parse_control_file(path: &FsPath) -> Result<Control, BuildError> {
    let raw = fs::read_to_string(path.join("DEBIAN/control"))?;
    parse_control(&raw)
}

pub fn parse_control(s: &str) -> Result<Control, BuildError> {
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let mut key = String::new();
    let mut val = String::new();
    for line in s.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            val.push(' ');
            val.push_str(line.trim_start());
        } else {
            if !key.is_empty() { fields.insert(key.to_ascii_lowercase(), val.trim().to_string()); }
            let Some((k, v)) = line.split_once(':') else { continue; };
            key = k.trim().to_string();
            val = v.trim().to_string();
        }
    }
    if !key.is_empty() { fields.insert(key.to_ascii_lowercase(), val.trim().to_string()); }

    let get = |f: &'static str| fields.get(f).cloned().ok_or(BuildError::MissingControl(f));
    let pkg = get("package")?;
    let ver = get("version")?;
    let arch = get("architecture").unwrap_or_else(|_| "amd64".to_string());

    Ok(Control {
        package: pkg,
        version: ver,
        architecture: arch,
        section:       fields.get("section").cloned(),
        priority:      fields.get("priority").cloned(),
        depends:       fields.get("depends").map(|s| parse_deps(&s)).unwrap_or_default(),
        pre_depends:   fields.get("pre-depends").map(|s| parse_deps(&s)).unwrap_or_default(),
        recommends:    fields.get("recommends").map(|s| parse_deps(&s)).unwrap_or_default(),
        suggests:      fields.get("suggests").map(|s| parse_deps(&s)).unwrap_or_default(),
        conflicts:     fields.get("conflicts").map(|s| split_comma(s)).unwrap_or_default(),
        breaks:        fields.get("breaks").map(|s| split_comma(s)).unwrap_or_default(),
        provides:      fields.get("provides").map(|s| parse_provides(&s)).unwrap_or_default(),
        maintainer:    get("maintainer").unwrap_or_else(|_| "unknown".into()),
        description:   get("description").unwrap_or_else(|_| String::new()),
        installed_size: 0,
    })
}

fn split_comma(s: &str) -> Vec<String> {
    s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}

pub fn parse_deps(s: &str) -> Vec<Dependency> {
    let mut out = Vec::new();
    for entry in s.split(',') {
        let entry = entry.trim();
        if entry.is_empty() { continue; }
        let mut arch = None;
        let mut rest = entry;
        if let Some(idx) = entry.find(':') {
            arch = Some(entry[idx+1..].split(' ').next().unwrap().to_string());
            rest = &entry[..idx];
        }
        // Try to find a version clause "(>= 1.0)"
        let mut name = rest.to_string();
        let mut op = None;
        let mut ver = None;
        if let Some(lp) = rest.find('(') {
            name = rest[..lp].trim().to_string();
            if let Some(rp) = rest.find(')') {
                let mut clause = rest[lp+1..rp].trim();
                for o in ["<<", "<=", "=", ">=", ">>"] {
                    if let Some(i) = clause.find(o) {
                        op = Some(match o {
                            "<<" => RelOp::Lt, "<=" => RelOp::Le, "=" => RelOp::Eq,
                            ">=" => RelOp::Ge, ">>" => RelOp::Gt, _ => unreachable!(),
                        });
                        ver = Some(clause[i+o.len()..].trim().to_string());
                        clause = &clause[..i];
                        break;
                    }
                }
                let _ = clause; // unused
            }
        }
        out.push(Dependency { name: name.trim().to_string(), op, version: ver, arch });
    }
    out
}

fn parse_provides(s: &str) -> Vec<Provides> {
    s.split(',')
        .map(|e| e.trim())
        .filter(|e| !e.is_empty())
        .map(|e| {
            if let Some((n, v)) = e.split_once('=') {
                Provides { name: n.trim().to_string(), version: Some(v.trim().to_string()) }
            } else {
                Provides { name: e.to_string(), version: None }
            }
        })
        .collect()
}

/// Walk `srcdir/` (which contains `DEBIAN/` and `usr/`, `etc/`, …) and
/// produce a deterministic .deb at `outpath`.
///
/// Files are added in sorted order; `mtime` is clamped to
/// `SOURCE_DATE_EPOCH` if set.
pub fn build_deb(srcdir: &FsPath, outpath: &FsPath,
                 signer: Option<&crate::crypto::KeyPair>) -> Result<(), BuildError> {
    let control = parse_control_file(srcdir)?;
    let source_date_epoch = std::env::var("SOURCE_DATE_EPOCH")
        .ok().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);

    // 1. Walk data tree -> ManifestEntry list + build data.tar.zst in memory.
    let mut data_tar: Vec<u8> = Vec::new();
    {
        let mut zw = zstd::Encoder::new(&mut data_tar, 19)?;
        let mut tarb = tar::Builder::new(&mut zw);
        let mut entries: Vec<PathBuf> = Vec::new();
        for ent in walkdir::WalkDir::new(srcdir).sort_by(|a,b| a.file_name().cmp(b.file_name())) {
            let ent = ent?;
            let path = ent.path();
            if path.strip_prefix(srcdir).ok().ok_or(BuildError::BadPath)?
                 .components().next().map(|c| c.as_os_str() == "DEBIAN".as_ref()).unwrap_or(false) {
                continue;
            }
            entries.push(path.to_path_buf());
        }
        entries.sort();
        let mut mentries = Vec::new();
        for p in &entries {
            let rel = p.strip_prefix(srcdir).map_err(|_| BuildError::BadPath)?;
            let target = FsPath::new(".").join(rel);
            let meta = fs::symlink_metadata(p)?;
            let mut h = tar::Header::new_gnu();
            h.set_size(meta.len());
            h.set_mode(meta.permissions().mode());
            h.set_uid(0); h.set_gid(0);
            h.set_mtime(source_date_epoch as u64);
            let entry_type = if meta.is_dir() {
                tar::EntryType::Directory
            } else if meta.file_type().is_symlink() {
                tar::EntryType::Symlink
            } else {
                tar::EntryType::Regular
            };
            h.set_entry_type(entry_type);
            h.set_cksum();
            if entry_type == tar::EntryType::Regular {
                let mut f = File::open(p)?;
                tarb.append_data(&mut h, &target, &mut f)?;
            } else if entry_type == tar::EntryType::Directory {
                tarb.append_data(&mut h, &target, std::io::empty())?;
            } else {
                let link = fs::read_link(p)?;
                tarb.append_link(&mut h, &target, &link)?;
            }
            // Record manifest entry for regular files only.
            if entry_type == tar::EntryType::Regular {
                let mut f = File::open(p)?;
                let mut buf = Vec::new();
                f.read_to_end(&mut buf)?;
                let mut h = Sha512::new(); h.update(&buf);
                let digest: [u8;64] = h.finalize().into();
                mentries.push(ManifestEntry {
                    path: "/".to_string() + rel.to_string_lossy().as_ref().trim_start_matches('/'),
                    sha512: hex(&digest),
                    size: meta.len(),
                    mode: meta.permissions().mode(),
                    uid: 0, gid: 0,
                    mtime: source_date_epoch,
                    conffile: rel.starts_with("etc/"),
                });
            }
        }
        tarb.finish()?;
        zw.finish()?;
        let mut ph = Sha512::new(); ph.update(&data_tar);
        let pd: [u8;64] = ph.finalize().into();

        let manifest = Manifest {
            package: control.package.clone(),
            version: control.version.clone(),
            arch: control.architecture.clone(),
            entries: mentries,
            payload_digest: hex(&pd),
        };

        // 2. control.tar.zst
        let mut ctrl_tar: Vec<u8> = Vec::new();
        {
            let mut zw = zstd::Encoder::new(&mut ctrl_tar, 19)?;
            let mut tarb = tar::Builder::new(&mut zw);
            let mut h = tar::Header::new_gnu();
            let ctrl_text = control_to_text(&control);
            h.set_size(ctrl_text.len() as u64);
            h.set_mode(0o644); h.set_mtime(source_date_epoch as u64);
            h.set_cksum();
            tarb.append_data(&mut h, "./control", ctrl_text.as_bytes())?;
            tarb.finish()?;
            zw.finish()?;
        }

        // 3. Write .deb ar archive.
        let mut out = File::create(outpath)?;
        out.write_all(AR_MAGIC)?;
        write_member(&mut out, "debian-binary", b"2.1\n")?;
        write_member(&mut out, "control.tar.zst", &ctrl_tar)?;
        write_member(&mut out, "data.tar.zst", &data_tar)?;
        let manifest_bytes = manifest.canonical_bytes();
        write_member(&mut out, "manifest.json", &manifest_bytes)?;

        if let Some(kp) = signer {
            let sig = crate::crypto::sign_manifest(&manifest, kp)?;
            let sb = SignatureBundle { signatures: sig };
            let sig_bytes = serde_json::to_vec(&sb)?;
            write_member(&mut out, "signatures.sig", &sig_bytes)?;
        }
        out.sync_all()?;
    }
    Ok(())
}

fn write_member<W: Write>(w: &mut W, name: &str, data: &[u8]) -> std::io::Result<()> {
    // Pad to even bytes (ar(5) convention).
    let size = data.len() as u64;
    write_ar_header(w, name, size)?;
    w.write_all(data)?;
    if data.len() % 2 != 0 { w.write_all(b"\n")?; }
    Ok(())
}

/// Convert a Control struct back into Debian control-file text.
pub fn control_to_text(c: &Control) -> String {
    let mut s = String::new();
    s.push_str(&format!("Package: {}\n", c.package));
    s.push_str(&format!("Version: {}\n", c.version));
    s.push_str(&format!("Architecture: {}\n", c.architecture));
    if let Some(p) = &c.section   { s.push_str(&format!("Section: {p}\n")); }
    if let Some(p) = &c.priority  { s.push_str(&format!("Priority: {p}\n")); }
    s.push_str(&format!("Maintainer: {}\n", c.maintainer));
    if !c.depends.is_empty() {
        s.push_str("Depends: ");
        s.push_str(&c.depends.iter().map(dep_to_text).collect::<Vec<_>>().join(", "));
        s.push('\n');
    }
    s.push_str(&format!("Description: {}\n", c.description));
    s
}

fn dep_to_text(d: &Dependency) -> String {
    let mut s = d.name.clone();
    if let Some(a) = &d.arch { s.push_str(":"); s.push_str(a); }
    if let (Some(op), Some(v)) = (d.op, &d.version) {
        s.push_str(&format!(" ({} {})", match op {
            RelOp::Lt => "<<", RelOp::Le => "<=", RelOp::Eq => "=",
            RelOp::Ge => ">=", RelOp::Gt => ">>",
        }, v));
    }
    s
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

// ---------------------------------------------------------------------------
// Reading a .deb
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct DebReader {
    pub control:   Control,
    pub manifest:  Manifest,
    pub signatures: Option<SignatureBundle>,
    members:       BTreeMap<String, Vec<u8>>,
}

impl DebReader {
    pub fn open(path: &FsPath) -> Result<Self, BuildError> {
        let bytes = fs::read(path)?;
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BuildError> {
        if !bytes.starts_with(AR_MAGIC) {
            return Err(BuildError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData, "not an ar archive")));
        }
        let mut cur = &bytes[AR_MAGIC.len()..];
        let mut members = BTreeMap::new();
        while let Some(hdr) = read_ar_header(&mut cur)? {
            let padded = ((hdr.size + 1) & !1) as usize;
            let data = &cur[..hdr.size as usize];
            members.insert(hdr.name.clone(), data.to_vec());
            cur = &cur[padded..];
        }
        let ctrl_tar_z = members.get("control.tar.zst")
            .ok_or_else(|| BuildError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData, "missing control.tar.zst")))?;
        let ctrl_tar = zstd::decode_all(&ctrl_tar_z[..])?;
        let mut archive = tar::Archive::new(&ctrl_tar[..]);
        let mut control_text = String::new();
        for entry in archive.entries()? {
            let mut e = entry?;
            let p = e.path()?.into_owned();
            if p.ends_with("control") {
                e.read_to_string(&mut control_text)?;
            }
        }
        let control = parse_control(&control_text)?;
        let manifest: Manifest = serde_json::from_slice(members.get("manifest.json")
            .ok_or_else(|| BuildError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData, "missing manifest.json")))?)?;
        let signatures: Option<SignatureBundle> = members.get("signatures.sig")
            .map(|b| serde_json::from_slice(b)).transpose()?;
        Ok(Self { control, manifest, signatures, members })
    }

    pub fn data_tar_zst(&self) -> &[u8] {
        self.members.get("data.tar.zst").expect("data.tar.zst must exist")
    }

    /// Unpack data.tar.zst into `root`, honoring Manifest digest per file.
    /// Returns (installed_bytes, file_count).
    pub fn unpack_into(&self, root: &FsPath) -> Result<(u64, usize), BuildError> {
        // First verify payload digest.
        let mut h = Sha512::new();
        h.update(self.data_tar_zst());
        let got: [u8;64] = h.finalize().into();
        if hex(&got) != self.manifest.payload_digest {
            return Err(BuildError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData, "payload digest mismatch")));
        }
        let data = zstd::decode_all(self.data_tar_zst())?;
        let mut ar = tar::Archive::new(&data[..]);
        ar.set_preserve_permissions(true);
        // Unpack into a temp subdir first so we can check each file hash
        // before moving into place.
        let tmp = root.join(".pkgrs-staging");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp)?;
        ar.unpack(&tmp)?;

        // Verify every manifest entry against its on-disk sha512.
        let mut total: u64 = 0; let mut count = 0;
        for e in &self.manifest.entries {
            let rel = e.path.trim_start_matches('/');
            let fp = tmp.join(rel);
            let got = fs::read(&fp)?;
            let mut h = Sha512::new(); h.update(&got);
            let digest: [u8;64] = h.finalize().into();
            if hex(&digest) != e.sha512 {
                return Err(BuildError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("file hash mismatch for {}", e.path))));
            }
            total += e.size;
            count += 1;
        }

        // Move into real root, preserving perms/ownership.
        for e in &self.manifest.entries {
            let rel = e.path.trim_start_matches('/');
            let src = tmp.join(rel);
            let dst = root.join(rel);
            if let Some(parent) = dst.parent() { fs::create_dir_all(parent)?; }
            // Remove existing (atomic replace for files, merge for dirs).
            if dst.exists() { let _ = fs::remove_file(&dst); }
            fs::rename(&src, &dst)?;
            fs::set_permissions(&dst, std::fs::Permissions::from_mode(e.mode))?;
            // uid/gid: nix-style: we just record; actual chown would need root.
        }
        let _ = fs::remove_dir_all(&tmp);
        Ok((total, count))
    }
}

#[test]
fn parse_control_simple() {
    let c = parse_control("Package: hello\nVersion: 1.0\nArchitecture: amd64\n\
        Depends: libc6 (>= 2.31), curl\nMaintainer: x\nDescription: hi\n").unwrap();
    assert_eq!(c.package, "hello");
    assert_eq!(c.depends[0].name, "libc6");
    assert_eq!(c.depends[0].op, Some(RelOp::Ge));
    assert_eq!(c.depends[0].version.as_deref(), Some("2.31"));
    assert_eq!(c.depends[1].name, "curl");
}
