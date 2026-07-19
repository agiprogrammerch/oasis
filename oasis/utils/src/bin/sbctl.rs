//! sbctl - secure-boot control (stub).
//!
//! On real hardware this would talk to the TPM, manage UEFI variables,
//! and enroll the distro signing key into DB.  The hosted version just
//! prints what it would do.

use anyhow::Result;
fn main() -> Result<()> {
    println!("sbctl: status -- secure boot state: unknown (hosted mode)");
    println!("sbctl: planned actions:");
    println!("  - read PK/KEK/db from efivars");
    println!("  - enroll oasis-distro key into db");
    println!("  - sign /boot/kernel.elf");
    println!("  - sign /boot/initramfs.img");
    println!("  - seal disk-encryption key to PCR 0,2,4,7,9");
    Ok(())
}
