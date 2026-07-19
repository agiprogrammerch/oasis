//! Cryptographic primitives — Ed25519 signatures and sha2-512 hashes.
//!
//! We deliberately pick Ed25519 over RSA/PGP because it has short keys,
//! fast batch verification, no ASN.1 footguns, and high-quality safe
//! Rust implementations.  The key hierarchy is:
//!
//!   * root key (offline, air-gapped, ≥1 held by distro)
//!       └── signs repository signing keys (used for InRelease)
//!             └── signs package-uploader keys
//!                   └── signs individual package manifests
//!
//! A package is considered trusted only if:
//!   1. its manifest signature chain leads back to a locally-installed
//!      trusted root key, AND
//!   2. the sha512 in the manifest matches the unpacked file.

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey, Signature, SIGNATURE_LENGTH};
use rand::rngs::OsRng;
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use rand::TryRngCore;

use crate::format::{hex, Manifest, ManifestEntry};

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("io: {0}")] Io(#[from] std::io::Error),
    #[error("bad key: {0}")] Key(String),
    #[error("signature verification failed for key {0}")]
    BadSignature(String),
    #[error("no trusted signature found")]
    NoTrustedSignature,
}

#[derive(Debug, Clone)]
pub struct KeyPair {
    pub signing:    SigningKey,
    pub verifying:  VerifyingKey,
    pub keyid:      String,
}

impl KeyPair {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.try_fill_bytes(&mut bytes).expect("OsRng fill failed");
        let signing = SigningKey::from_bytes(&bytes);
        let verifying = signing.verifying_key();
        let keyid = keyid_of(&verifying);
        Self { signing, verifying, keyid }
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(seed);
        let verifying = signing.verifying_key();
        let keyid = keyid_of(&verifying);
        Self { signing, verifying, keyid }
    }

    pub fn save_private(&self, path: &Path) -> Result<(), CryptoError> {
        fs::write(path, self.signing.to_bytes())?;
        Ok(())
    }
    pub fn load_private(path: &Path) -> Result<Self, CryptoError> {
        let bytes = fs::read(path)?;
        let buf: [u8;32] = bytes.try_into().map_err(|_|
            CryptoError::Key("expected 32-byte seed".into()))?;
        Ok(Self::from_seed(&buf))
    }
}

/// A simple in-memory keyring: keyid -> verifying key.
#[derive(Debug, Default, Clone)]
pub struct Keyring {
    pub keys: BTreeMap<String, VerifyingKey>,
}

impl Keyring {
    pub fn new() -> Self { Self::default() }
    pub fn add(&mut self, key: VerifyingKey) { self.keys.insert(keyid_of(&key), key); }
    pub fn load_dir(&mut self, dir: &Path) -> Result<(), CryptoError> {
        if !dir.exists() { return Ok(()); }
        for entry in fs::read_dir(dir)? {
            let e = entry?;
            let path = e.path();
            if path.extension().and_then(|s| s.to_str()) != Some("pub") { continue; }
            let data = fs::read(&path)?;
            if data.len() != 32 {
                return Err(CryptoError::Key(format!("bad key file {:?}", path)));
            }
            let mut bytes = [0u8;32];
            bytes.copy_from_slice(&data);
            let vk = VerifyingKey::from_bytes(&bytes)
                .map_err(|e| CryptoError::Key(e.to_string()))?;
            self.add(vk);
        }
        Ok(())
    }
    pub fn save(&self, dir: &Path) -> Result<(), CryptoError> {
        fs::create_dir_all(dir)?;
        for (id, k) in &self.keys {
            fs::write(dir.join(format!("{id}.pub")), k.as_bytes())?;
        }
        Ok(())
    }
}

pub fn keyid_of(vk: &VerifyingKey) -> String {
    let mut h = Sha512::new();
    h.update(b"oasis-keyid-v1:");
    h.update(vk.as_bytes());
    let d = h.finalize();
    // Use first 16 hex chars as short keyid.
    hex(&d[..8])
}

pub fn verify_manifest(
    manifest: &Manifest,
    bundle: &crate::format::SignatureBundle,
    keyring: &Keyring,
) -> Result<(), CryptoError> {
    let msg = manifest.canonical_bytes();
    for (keyid, sig_hex) in &bundle.signatures {
        let Some(vk) = keyring.keys.get(keyid) else { continue; };
        let sig_bytes = match hex::decode(sig_hex) {
            Ok(b) if b.len() == SIGNATURE_LENGTH => b,
            _ => continue,
        };
        let mut sig_arr = [0u8; SIGNATURE_LENGTH];
        sig_arr.copy_from_slice(&sig_bytes);
        if vk.verify(&msg, &Signature::from_bytes(&sig_arr)).is_ok() {
            return Ok(());
        }
    }
    Err(CryptoError::NoTrustedSignature)
}

/// Sign a manifest, returning the `{keyid: hex(sig)}` map.
pub fn sign_manifest(manifest: &Manifest, kp: &KeyPair)
    -> Result<BTreeMap<String, String>, CryptoError>
{
    let msg = manifest.canonical_bytes();
    let sig: Signature = kp.signing.sign(&msg);
    let mut m = BTreeMap::new();
    m.insert(kp.keyid.clone(), hex(&sig.to_bytes()));
    Ok(m)
}

/// Hash a single blob, returning hex-encoded sha512.
pub fn sha512_hex(b: &[u8]) -> String {
    let mut h = Sha512::new(); h.update(b);
    hex(&h.finalize())
}

/// Verify a set of manifest entries against the staged file tree.
pub fn verify_staged(root: &Path, entries: &[ManifestEntry]) -> Result<(), CryptoError> {
    for e in entries {
        let rel = e.path.trim_start_matches('/');
        let fp = root.join(rel);
        let bytes = fs::read(&fp).map_err(CryptoError::Io)?;
        let mut h = Sha512::new(); h.update(&bytes);
        let digest: [u8;64] = h.finalize().into();
        if hex(&digest) != e.sha512 {
            return Err(CryptoError::BadSignature(e.path.clone()));
        }
    }
    Ok(())
}

// Small hex decoder (avoids pulling in `hex` crate).
mod hex {
    pub fn decode(s: &str) -> Result<Vec<u8>, ()> {
        if s.len() % 2 != 0 { return Err(()); }
        let mut out = Vec::with_capacity(s.len()/2);
        for i in 0..s.len()/2 {
            let b = u8::from_str_radix(&s[2*i..2*i+2], 16).map_err(|_| ())?;
            out.push(b);
        }
        Ok(out)
    }
}

#[test]
fn sign_and_verify_roundtrip() {
    let mut manifest = Manifest {
        package: "t".into(), version: "1".into(), arch: "amd64".into(),
        entries: vec![ManifestEntry {
            path: "/x".into(), sha512: hex(&[0u8;64]), size: 1, mode: 0o755,
            uid: 0, gid: 0, mtime: 0, conffile: false,
        }],
        payload_digest: hex(&[0u8;64]),
    };
    let kp = KeyPair::generate();
    let mut kr = Keyring::new(); kr.add(kp.verifying);
    let sigs = sign_manifest(&manifest, &kp).unwrap();
    let bundle = crate::format::SignatureBundle { signatures: sigs };
    verify_manifest(&manifest, &bundle, &kr).unwrap();
    // tamper -> fails
    manifest.entries[0].mode = 0o644;
    assert!(verify_manifest(&manifest, &bundle, &kr).is_err());
}
