//! `libpkgrs` – reusable library backing the `pkgrs` binary.
//!
//! Re-exports every subsystem so that the CLI and third-party tools can
//! simply depend on `pkgrs = { path = "../pkgrs" }` and get the same
//! API used by the official frontend.

pub mod format;
pub mod crypto;
pub mod deps;
pub mod db;
pub mod sync;
pub mod tx;

pub use format::{Control, Dependency, Manifest, ManifestEntry, RelOp};
pub use crypto::{KeyPair, Keyring};
pub use db::{InstallReason, PkgDb};
pub use deps::{InstallPlan, PkgAtom, plan_install};
pub use tx::{Transaction, TxAction};
