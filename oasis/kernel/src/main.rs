//! Hosted kernel demo — bootstraps the VFS, simulates a package-manager
//! transaction and prints the resulting Merkle root.

use kernel::fs::{OverlayFs, Vfs};
use kernel::proc::{CgroupId, Credentials, Label, Uid, Gid};
use kernel::syscall::{dispatch, Args, KernelState};
use syscalls::Sysno;

fn main() {
    env_logger::init();

    // 1. Build a base VFS that looks vaguely like a root.
    let mut base = Vfs::new();
    let root = base.root();
    let bin = base.mkdir(root, "usr", 0o755).unwrap();
    let bin = base.mkdir(bin, "bin", 0o755).unwrap();
    let etc = base.mkdir(root, "etc", 0o755).unwrap();
    let _hosts = {
        let f = base.create(etc, "hosts").unwrap();
        base.write(f, b"127.0.0.1 localhost\n").unwrap();
        f
    };
    let _ls = {
        let f = base.create(bin, "ls").unwrap();
        base.write(f, b"\x7fELF-stub-ls-binary").unwrap();
        f
    };
    println!("[kernel] base root hash: {}", hex(&base.merkle_root(root)));

    // 2. Wrap it in an overlay (this is how /usr is mounted in the kernel).
    let state = KernelState::default();
    // Replace the default empty VFS with our more interesting one.
    {
        let mut ov = state.overlay.lock().unwrap();
        *ov = OverlayFs::new(std::sync::Arc::new(base));
    }

    // 3. Spawn init and pkgrsd tasks.
    {
        let mut pt = state.procs.lock().unwrap();
        pt.spawn(0, "init",   Credentials::default(),
                 Label::new("u:r:init_t"), CgroupId(0));
        pt.spawn(1, "pkgrsd", Credentials::default(),
                 Label::new("u:r:pkgrsd_t"), CgroupId(0));
        // A sandbox cgroup for package scripts.
        let cg = pt.create_cgroup(CgroupId(0), 100, 64*1024*1024, 50);
        pt.spawn(2, "postinst",
                 Credentials { uid: Uid(65534), gid: Gid(65534), ..Credentials::default() },
                 Label::new("u:r:pkgrsd_script_t"), cg);
    }

    // 4. Simulate staging a new file /usr/bin/hello into the overlay upper.
    {
        let mut ov = state.overlay.lock().unwrap();
        let u = ov.upper_mut();
        let uroot = u.root();
        let usr = u.mkdir(uroot, "usr", 0o755).unwrap();
        let bin = u.mkdir(usr, "bin", 0o755).unwrap();
        let hello = u.create(bin, "hello").unwrap();
        u.write(hello, b"\x7fELF-stub-hello-binary-from-pkg").unwrap();
        println!("[kernel] staged /usr/bin/hello in overlay upper");
    }

    // 5. Have pkgrsd (pid 2? no, pkgrsd is pid 2 here? check: pid 1=init,
    //    pid 2=pkgrsd, pid 3=postinst — see above. Commit as pkgrsd.)
    //    We spawned: init=1, pkgrsd=2, postinst=3.
    let pkgrsd_pid = 2;
    match dispatch(&state, pkgrsd_pid, Sysno::PkgrsCommit, Args{a0:0,a1:0,a2:0,a3:0,a4:0,a5:0}) {
        Ok(kernel::syscall::Ret::Bytes(r)) =>
            println!("[kernel] pkgrsd commit ok; new root: {}", hex(&r)),
        e => println!("[kernel] commit err: {:?}", e),
    }

    // 6. Demonstrate that an unconfined user cannot commit.
    let mut pt = state.procs.lock().unwrap();
    let user = pt.spawn(pkgrsd_pid, "bash",
                        Credentials { uid: Uid(1000), gid: Gid(1000), ..Credentials::default() },
                        Label::new("u:r:unconfined_t"), CgroupId(0));
    drop(pt);
    match dispatch(&state, user, Sysno::PkgrsCommit, Args{a0:0,a1:0,a2:0,a3:0,a4:0,a5:0}) {
        Err(e) => println!("[kernel] expected denial for user shell: {e}"),
        _ => panic!("MAC should have blocked the user"),
    }

    println!("[kernel] demo done.");
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}
