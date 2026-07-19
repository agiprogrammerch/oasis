//! `pkgrs` – the Oasis package manager CLI.
//!
//! Subcommands:
//!
//!   pkgrs build <dir> [-o <file>]            Build a .deb from a source tree
//!   pkgrs install <pkg|file.deb>...          Install (with deps)
//!   pkgrs remove  <pkg>...                   Uninstall
//!   pkgrs update                             Refresh available-index from mirror
//!   pkgrs upgrade                            Full-system upgrade
//!   pkgrs list [--installed]                 List packages
//!   pkgrs verify <file.deb>                  Verify a .deb signature & manifest
//!   pkgrs keyring add <pubkey-file>          Add a trusted key
//!   pkgrs keyring gen                        Generate an uploader key

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use pkgrs::crypto::{KeyPair, Keyring};
use pkgrs::db::PkgDb;
use pkgrs::format::{DebReader, build_deb};
use pkgrs::sync::{Mirror, update as repo_update};
use pkgrs::tx::Transaction;

#[derive(Parser, Debug)]
#[command(name = "pkgrs", version, about = "Oasis package manager")]
struct Cli {
    /// Alternate root directory (for testing/sandboxing).
    #[arg(long, default_value = "/")]
    root: PathBuf,

    /// Mirror base URL (file:// or https:// ...).
    #[arg(long, default_value = "file:///var/lib/pkgrs/mirror")]
    mirror: String,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Build a .deb from a directory containing DEBIAN/control.
    Build {
        dir: PathBuf,
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        sign_with: Option<PathBuf>,
    },
    /// Install one or more packages or local .deb files.
    Install { pkgs: Vec<String> },
    /// Remove one or more installed packages.
    Remove { pkgs: Vec<String> },
    /// Refresh the available-package index from the mirror.
    Update,
    /// Upgrade all installed packages to the latest available version.
    Upgrade,
    /// List packages in the database.
    List {
        #[arg(long)]
        installed: bool,
        #[arg(long)]
        available: bool,
    },
    /// Verify a local .deb file against the keyring.
    Verify { file: PathBuf },
    /// Generate or import signing keys.
    Keyring {
        #[command(subcommand)]
        cmd: KeyringCmd,
    },
}

#[derive(Subcommand, Debug)]
enum KeyringCmd {
    /// Generate a new signing keypair and store the private part.
    Gen {
        #[arg(long, default_value = "/etc/pkgrs/keys/uploader.key")]
        private: PathBuf,
        #[arg(long, default_value = "/etc/pkgrs/trusted.gpg.d/uploader.pub")]
        public:  PathBuf,
    },
    /// Add a public key to the trusted keyring.
    Add { file: PathBuf },
}

fn main() -> Result<()> {
    env_logger::init();
    let cli = Cli::parse();

    // Normalize root.
    let root = if cli.root == Path::new("/") {
        std::env::var("OASIS_ROOT").map(PathBuf::from).unwrap_or_else(|_| cli.root.clone())
    } else { cli.root.clone() };

    match cli.cmd {
        Cmd::Build { dir, out, sign_with } => {
            let out = out.unwrap_or_else(|| {
                let ctrl = pkgrs::format::parse_control_file(&dir)
                    .with_context(|| format!("reading {:?}/DEBIAN/control", dir))?;
                PathBuf::from(format!("{}_{}_{}.deb", ctrl.package, ctrl.version, ctrl.architecture))
            });
            let kp = match sign_with {
                Some(p) => Some(KeyPair::load_private(&p)?),
                None => None,
            };
            build_deb(&dir, &out, kp.as_ref())?;
            println!("built {:?}", out);
        }
        Cmd::Verify { file } => {
            let kr = load_keyring(&root)?;
            let deb = DebReader::open(&file)?;
            if let Some(bundle) = &deb.signatures {
                pkgrs::crypto::verify_manifest(&deb.manifest, bundle, &kr)?;
                println!("{} {}: signature OK", deb.control.package, deb.control.version);
            } else {
                println!("{} {}: UNSIGNED (warning)", deb.control.package, deb.control.version);
            }
            println!("  {} files, payload sha512={}",
                     deb.manifest.entries.len(), deb.manifest.payload_digest);
        }
        Cmd::Update => {
            let mut db = PkgDb::open(&root)?;
            let kr = load_keyring(&root)?;
            let mirror = Mirror { url: cli.mirror.clone() };
            let cache = root.join("var/cache/pkgrs");
            let n = repo_update(&mut db, &mirror, &kr, &cache)?;
            db.save()?;
            println!("updated index: {n} stanzas");
        }
        Cmd::Install { pkgs } => {
            let mut db = PkgDb::open(&root)?;
            let kr = load_keyring(&root)?;
            let mirror = Some(Mirror { url: cli.mirror.clone() });

            // First, if any argument is a local .deb, register it in the
            // available DB so the resolver sees it.
            for p in &pkgs {
                if p.ends_with(".deb") && Path::new(p).exists() {
                    let deb = DebReader::open(Path::new(p))?;
                    // Cache it under /var/cache/pkgrs/archives/.
                    let cache = root.join("var/cache/pkgrs/archives");
                    std::fs::create_dir_all(&cache)?;
                    let dst = cache.join(format!("{}_{}_{}.deb",
                        deb.control.package, deb.control.version, deb.control.architecture));
                    std::fs::copy(p, &dst)?;
                    db.add(deb.control);
                }
            }

            let mut tx = Transaction::new(&root, &mut db, mirror, kr);
            tx.plan_requests(&pkgs)?;
            println!("planned {} actions:", tx.actions.len());
            for a in &tx.actions {
                println!("  {:?}", a);
            }
            tx.run()?;
            println!("ok.");
        }
        Cmd::Remove { pkgs } => {
            let mut db = PkgDb::open(&root)?;
            let kr = load_keyring(&root)?;
            let mut tx = Transaction::new(&root, &mut db, None, kr);
            for p in pkgs { tx.remove(p); }
            tx.run()?;
            println!("removed.");
        }
        Cmd::Upgrade => {
            let mut db = PkgDb::open(&root)?;
            // Refresh first.
            let kr = load_keyring(&root)?;
            let mirror = Mirror { url: cli.mirror.clone() };
            let cache = root.join("var/cache/pkgrs");
            let _ = repo_update(&mut db, &mirror, &kr, &cache);
            // Build a request list = every installed package.
            let installed: Vec<String> = db.installed.keys().cloned().collect();
            let mut tx = Transaction::new(&root, &mut db, Some(mirror), kr);
            tx.plan_requests(&installed)?;
            tx.run()?;
            println!("upgrade complete.");
        }
        Cmd::List { installed, available } => {
            let db = PkgDb::open(&root)?;
            if installed || !available {
                for r in db.installed.values() {
                    println!("ii  {}  {}  ({})", r.control.package, r.control.version, r.control.architecture);
                }
            }
            if available {
                for (name, vs) in &db.available {
                    for v in vs {
                        let installed_flag =
                            if db.installed.get(name).map(|r| &r.control.version) == Some(&v.version)
                            {"ii"} else {"  "};
                        println!("{installed_flag}av  {}  {}  ({})", v.package, v.version, v.architecture);
                    }
                }
            }
        }
        Cmd::Keyring { cmd } => match cmd {
            KeyringCmd::Gen { private, public } => {
                let kp = KeyPair::generate();
                if let Some(p) = private.parent() { std::fs::create_dir_all(p)?; }
                if let Some(p) = public.parent()  { std::fs::create_dir_all(p)?; }
                kp.save_private(&private)?;
                std::fs::write(&public, kp.verifying.as_bytes())?;
                println!("generated key id={}", kp.keyid);
                println!("  private: {:?}", private);
                println!("  public:  {:?}", public);
            }
            KeyringCmd::Add { file } => {
                let bytes = std::fs::read(&file)?;
                if bytes.len() != 32 { anyhow::bail!("expected 32-byte ed25519 pubkey"); }
                let dir = root.join("etc/pkgrs/trusted.gpg.d");
                std::fs::create_dir_all(&dir)?;
                let mut h = sha2::Sha512::new();
                use sha2::Digest;
                h.update(b"oasis-keyid-v1:"); h.update(&bytes);
                let d = h.finalize();
                let keyid: String = d[..8].iter().map(|b| format!("{:02x}", b)).collect();
                std::fs::write(dir.join(format!("{keyid}.pub")), &bytes)?;
                println!("added key {keyid}");
            }
        },
    }
    Ok(())
}

fn load_keyring(root: &Path) -> Result<Keyring> {
    let mut kr = Keyring::new();
    let dir = root.join("etc/pkgrs/trusted.gpg.d");
    kr.load_dir(&dir)?;
    Ok(kr)
}
