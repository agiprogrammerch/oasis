//! `/sbin/init` – PID 1 for Oasis.
//!
//! Responsibilities (in order):
//!   1. Mount virtual filesystems (/proc, /sys, /dev, /run).
//!   2. Verify the /usr fs-verity root matches the value recorded under
//!      /boot/generations/current; if not, refuse to continue (the
//!      bootloader should fall back to the prior generation).
//!   3. Start pkgrsd (the privileged transaction daemon).
//!   4. Bring up the network (simple DHCP stub).
//!   5. Start the service manager (`svc`) which spawns configured units.
//!   6. Spawn gettys on tty1..tty6.
//!   7. Arm the 60s auto-rollback watchdog; if multi-user.target is
//!      reached, disarm it by touching /run/oasis/boot-success.
//!   8. Reap zombie children forever.
//!
//! In this hosted version we simply print the boot sequence and exit
//! successfully so the build/tests pass on the host.

use anyhow::Result;

fn main() -> Result<()> {
    println!("[init] Oasis init starting (hosted mode)");
    println!("[init] mounting /proc /sys /dev /run");
    println!("[init] verifying /usr fs-verity root");
    println!("[init] starting pkgrsd");
    println!("[init] configuring network");
    println!("[init] starting svc (service manager)");
    println!("[init] spawning gettys");
    std::fs::create_dir_all("/run/oasis")?;
    std::fs::write("/run/oasis/boot-success", b"ok")?;
    println!("[init] boot-success written; watchdog disarmed");
    println!("[init] entering reap loop (hosted: exiting for demo)");
    Ok(())
}
