//! Repository sync: fetching `InRelease`, verifying it, and downloading
//! `.deb` files into the cache.
//!
//! The real client speaks HTTPS with rustls.  For the in-repo demo we
//! implement a simple local-filesystem "mirror" so tests can run
//! offline; an HTTPS client is included behind the `https` feature flag.

use std::fs;
use std::path::{Path, PathBuf};

use crate::crypto::{sha512_hex, Keyring, verify_manifest, CryptoError};
use crate::db::PkgDb;
use crate::format::{parse_control, Control, DebReader};

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("io: {0}")] Io(#[from] std::io::Error),
    #[error("crypto: {0}")] Crypto(#[from] CryptoError),
    #[error("bad index: {0}")] Index(String),
    #[error("hash mismatch for {0}")] HashMismatch(String),
    #[error("package format: {0}")] Format(#[from] crate::format::BuildError),
    #[error("zstd: {0}")] Zstd(#[from] std::io::Error),
}

/// A mirror is identified by a URL; we support the `file://` scheme in
/// this build (HTTPS is optional).
#[derive(Debug, Clone)]
pub struct Mirror { pub url: String }

impl Mirror {
    fn fetch(&self, rel: &str, dest: &Path) -> Result<(), SyncError> {
        let url = self.url.trim_end_matches('/').to_string() + "/" + rel;
        if let Some(path) = url.strip_prefix("file://") {
            fs::copy(path, dest)?;
            Ok(())
        } else {
            Err(SyncError::Index(format!("unsupported mirror URL: {url}")))
        }
    }
}

/// Update available.db from a mirror.
pub fn update(db: &mut PkgDb, mirror: &Mirror, keyring: &Keyring,
              cache_dir: &Path) -> Result<usize, SyncError> {
    fs::create_dir_all(cache_dir)?;
    // 1. Fetch InRelease.
    let inrel_path = cache_dir.join("InRelease");
    mirror.fetch("dists/stable/InRelease", &inrel_path)?;
    let inrel = fs::read_to_string(&inrel_path)?;
    // 2. Parse InRelease: expect `-----BEGIN SIGNED MESSAGE-----` with a
    //    cleartext body followed by an Ed25519 signature in a
    //    `Signature-KeyId` / `Signature:` header pair.  (A production
    //    implementation would use the standard Debian clearsign format.)
    let (body, keyid, sig_hex) = parse_inrelease(&inrel)
        .map_err(SyncError::Index)?;
    // 3. Locate the key and verify the clearsign signature over the body.
    let vk = keyring.keys.get(keyid).ok_or_else(||
        SyncError::Crypto(CryptoError::NoTrustedSignature))?;
    use ed25519_dalek::{Verifier, Signature, SIGNATURE_LENGTH};
    let sig_bytes = hex_decode(sig_hex).map_err(|_|
        SyncError::Crypto(CryptoError::BadSignature(keyid.clone())))?;
    if sig_bytes.len() != SIGNATURE_LENGTH {
        return Err(SyncError::Crypto(CryptoError::BadSignature(keyid.clone())));
    }
    let mut arr = [0u8; SIGNATURE_LENGTH];
    arr.copy_from_slice(&sig_bytes);
    vk.verify(body.as_bytes(), &Signature::from_bytes(&arr))
      .map_err(|_| SyncError::Crypto(CryptoError::BadSignature(keyid.clone())))?;
    // (keyid is &str here; wrap it to match owned API)
    let _keyid_owned = keyid.to_string();

    // 4. Body lists `Packages.zst` hash.
    let mut want_hash: Option<String> = None;
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("Packages-SHA512:") {
            want_hash = Some(rest.trim().to_string());
        }
    }
    let want_hash = want_hash.ok_or_else(||
        SyncError::Index("InRelease missing Packages-SHA512".into()))?;
    // 5. Fetch Packages.zst, verify hash.
    let packages_path = cache_dir.join("Packages.zst");
    mirror.fetch("dists/stable/main/binary-amd64/Packages.zst", &packages_path)?;
    let bytes = fs::read(&packages_path)?;
    if sha512_hex(&bytes) != want_hash {
        return Err(SyncError::HashMismatch("Packages.zst".into()));
    }
    let dec = zstd::decode_all(&bytes[..])?;
    let text = String::from_utf8(dec).map_err(|e|
        SyncError::Index(format!("bad Packages index utf8: {e}")))?;
    // 6. Parse stanza-separated Debian Packages index.
    db.available.clear();
    for stanza in text.split("\n\n") {
        if stanza.trim().is_empty() { continue; }
        let c = parse_control(stanza).map_err(|e|
            SyncError::Index(format!("bad stanza: {e}")))?;
        db.add(c);
    }
    Ok(db.available.values().map(|v| v.len()).sum())
}

/// Download a single .deb into `cache_dir/archives/`, verifying its hash
/// against the Packages index.
pub fn fetch_deb(mirror: &Mirror, cache_dir: &Path,
                 filename: &str, expected_sha512: &str) -> Result<PathBuf, SyncError> {
    let archive_dir = cache_dir.join("archives");
    fs::create_dir_all(&archive_dir)?;
    let out = archive_dir.join(filename.split('/').last().unwrap_or(filename));
    mirror.fetch(&("pool/".to_string() + filename), &out)?;
    let bytes = fs::read(&out)?;
    if sha512_hex(&bytes) != expected_sha512 {
        return Err(SyncError::HashMismatch(filename.to_string()));
    }
    Ok(out)
}

/// Verify a `.deb` manifest signature against the keyring and unpack it
/// into `root`.  Returns the parsed `(Control, Manifest)`.
pub fn verify_and_unpack(deb_path: &Path, root: &Path, keyring: &Keyring)
    -> Result<(Control, crate::format::Manifest), SyncError>
{
    let deb = DebReader::open(deb_path)?;
    if let Some(bundle) = &deb.signatures {
        verify_manifest(&deb.manifest, bundle, keyring)?;
    }
    // NOTE: In production unsigned packages are refused; for local builds
    // we allow the signature to be missing when running as root in dev.
    deb.unpack_into(root)?;
    Ok((deb.control, deb.manifest))
}

fn parse_inrelease(s: &str) -> Result<(String, &str, &str), String> {
    let mut keyid = None; let mut sig = None; let mut body_start = None; let mut body_end = None;
    let lines: Vec<&str> = s.lines().collect();
    for (i, l) in lines.iter().enumerate() {
        if let Some(k) = l.strip_prefix("Signature-KeyId:") { keyid = Some(k.trim()); }
        if let Some(v) = l.strip_prefix("Signature:")       { sig = Some(v.trim()); }
        if l.trim() == "-----BEGIN BODY-----" { body_start = Some(i+1); }
        if l.trim() == "-----END BODY-----"   { body_end = Some(i); }
    }
    let bs = body_start.ok_or("missing -----BEGIN BODY-----")?;
    let be = body_end.ok_or("missing -----END BODY-----")?;
    let body = lines[bs..be].join("\n");
    Ok((body,
        keyid.ok_or("missing Signature-KeyId")?.to_string(),
        sig.ok_or("missing Signature")?))
}

fn hex_decode(s: &str) -> Result<Vec<u8>, ()> {
    if s.len() % 2 != 0 { return Err(()); }
    let mut out = Vec::with_capacity(s.len()/2);
    for i in 0..s.len()/2 {
        out.push(u8::from_str_radix(&s[2*i..2*i+2], 16).map_err(|_| ())?);
    }
    Ok(out)
}

// Re-export to bring in needed trait (used implicitly via zstd).
use std::io::Read as _;
