# Oasis OS – Technical Design Document

> Version 0.1 · Target: x86_64 monolithic kernel with a Unix-like userspace.
> Audience: OS engineers, security reviewers, package-maintainer toolchain
> authors.

---

## 1. Executive Summary

Oasis is a Linux-like operating system whose defining difference is that its
package manager (`pkgrs`) is a **first-class kernel-aware subsystem**, not an
afterthought bolted onto `/usr`. We draw heavily from dpkg/APT for the archive
format (familiar to maintainers), from Arch/Pacman for simplicity of PKGBUILDs,
from Nix/OSTree for content-addressed integrity, and from Android/ChromeOS for
verified-boot semantics. The result is a distro that:

* Bootstraps from a signed **root manifest** so every on-disk artifact is
  transitively verified.
* Uses Merkle-tree verified package payloads (`.deb`-compatible structure but
  with modern crypto) so supply-chain attacks cannot tamper with single files.
* Supports **atomic, transactional** installs/upgrades that can be rolled back
  one keystroke at boot.
* Runs the package manager in a **sandboxed MAC domain** so even a compromised
  mirror cannot write outside `/opt/<pkg>/staging` until signatures verify.

This document covers (1) the package manager in full, (2) the kernel &
userspace primitives it relies on, (3) the supporting subsystems (process,
FS, net, security, monitoring), and (4) integration and bootstrapping.

---

## 2. Package Manager – Architecture

### 2.1 Goals & Non-Goals

| Goal | Non‑Goal |
|------|----------|
| Signed, verifiable, reproducible packages | Distro-agnostic universal installer |
| Dependency resolution with rollback | Multi-distro cross-packaging (like AppImage/Flatpak) |
| Atomic upgrades & instant rollback | Rolling-release without snapshotting |
| Offline installs via signed bundle files | Network-only distribution |
| Minimal trusted compute base (TCB) | Sandboxed per-app application container runtime (separate project) |

### 2.2 Components

```
                ┌─────────────────────────────────────────────────┐
                │                  User / CLI                      │
                │  pkgrs install | remove | update | search | …   │
                └───────────┬─────────────────────────────────────┘
                            │
        ┌───────────────────┴───────────────────┐
        │          Frontend (CLI/TUI)           │  clap-based, uses
        │  - argument parsing, progress, TUI    │  libpkgrs (Rust crate)
        └───────────┬───────────────────────────┘
                    │
        ┌───────────┴───────────────────────────────────────────┐
        │                    libpkgrs Core                      │
        │  ┌────────────┐ ┌────────────┐ ┌───────────────────┐   │
        │  │  Resolver  │ │  Fetcher   │ │  Transaction Mgr  │   │
        │  │ (SAT dep)  │ │ (HTTP/IPFS)│ │  (install/rm/u)   │   │
        │  └────────────┘ └────────────┘ └───────────────────┘   │
        │  ┌────────────┐ ┌────────────┐ ┌───────────────────┐   │
        │  │ Unpacker   │ │   Crypto   │ │   Local DB        │   │
        │  │ (.deb ar)  │ │ ed25519    │ │ (sqlite + files)  │   │
        │  │ +zstd      │ │ sha2-512   │ │                   │   │
        │  └────────────┘ └────────────┘ └───────────────────┘   │
        └───────────┬───────────────────────────────────────────┘
                    │
  ┌─────────────────┼────────────────────────────────────────────┐
  │  Kernel Services           │     Userspace Daemons            │
  │  - VFS (overlayfs-style)   │  - pkgrsd (socket-activated,    │
  │  - LSM (OasisSec MAC)      │     runs transaction scripts)   │
  │  - Overlay mounts          │  - mirror-d (mirror health,     │
  │  - Landlock-style sandbox  │     delta generation)           │
  │  - cgroups/namespaces      │  - keyringd (holds signing keys)│
  └────────────────────────────┴─────────────────────────────────┘
```

#### 2.2.1 `libpkgrs` (the reusable Rust library)
All logic lives in `libpkgrs`; the `pkgrs` CLI is a thin wrapper. This lets
third-party tools (graphical frontends, installer UIs, build bots) reuse the
resolver & transaction logic without shelling out.

#### 2.2.2 `pkgrsd` (privileged transaction daemon)
Package scripts (`preinst`/`postinst`/`prerm`/`postrm`) run inside a
**Landlock + seccomp + cgroup v2** sandbox under `pkgrsd`, which listens on
`/run/pkgrsd.sock` (`AF_UNIX`, root-only). Only `pkgrsd` may write to
`/usr`, `/var/lib/pkgrs`, or `/etc/pkgrs` in normal operation; the CLI
itself runs as an unprivileged user and escalates via PolicyKit/sudo to open
the socket. This shrinks the trusted code that must run as root to a tiny
well-audited daemon.

#### 2.2.3 Package format (`.deb`-derived)
A package is an `ar(1)` archive with the usual `.deb` members, augmented:

| Member | Purpose |
|--------|---------|
| `debian-binary` | Must contain `2.1\n` (dpkg compat), required for familiarity |
| `control.tar.zst` | `control`, `md5sums` (kept for compat), plus `signatures.json` |
| `data.tar.zst`    | Real filesystem payload, **Merkle-hashed per file** |
| `manifest.json`   | Per-file sha2-512 tree, size, mode, owner — signed |
| `signatures.sig`  | One or more Ed25519 signatures over `manifest.json` |

Rationale for the additions:

* **zstd** instead of xz: 5–10× faster decompression, better multi-threading,
  smaller cold-cache boot time. We retain zstd-level 19 for archives.
* **Merkle manifest** replaces MD5/SHA1 `md5sums`; each file is addressed by
  `sha2-512(content)`, which dovetails with the VFS (see §4.2) for
  fs-verity-style read-only enforcement.
* **Ed25519** signatures instead of PGP: shorter keys, faster verification,
  easier safe implementations, threshold signing supported via
  `signatures.json` (a package is accepted if ≥*k* of *n* release keys sign).

### 2.3 On-disk layout

```
/
├── boot/
│   ├── kernel.elf                     # signed by secure-boot key
│   ├── initramfs.img                 # signed by release key
│   └── generations/                  # snapshot of / after each upgrade
│       ├── gen-0001/                 # btrfs/ZFS snapshots + refs
│       └── gen-0002/current -> gen-0002
├── etc/                              # mutable config, layered (see §4.3)
├── usr/                              # read-only after install; fs-verity on
│   ├── bin, lib, share, ...
│   └── lib/pkgrs/
│       ├── status.db                 # SQLite: installed packages, versions
│       ├── available.db              # SQLite: repo index, provides/conflicts
│       ├── info/<pkg>.list           # file list per package
│       ├── info/<pkg>.md5sums        # legacy compat
│       ├── info/<pkg>.manifest       # Merkle manifest
│       └── triggers/                 # trigger definitions
├── var/
│   ├── cache/pkgrs/archives/         # downloaded .deb files
│   ├── cache/pkgrs/deltas/           # delta rpms (zstd chunks)
│   └── lib/pkgrs/history             # transaction journal (append-only)
└── opt/pkgrs/staging/<txid>/         # in-flight transaction sandbox
```

`/usr` is a **dm-verity / fs-verity** protected volume at runtime. After each
successful transaction, a new Merkle root is computed; the bootloader records
it in the TPM PCR-9 so the *next* boot will refuse to boot if `/usr` has been
tampered with offline.

---

## 3. Package Operations – Workflows

All operations produce an append-only entry in `/var/lib/pkgrs/history/`
(conceptually a WAL). Transactions are **atomic**: they succeed completely or
the system reverts to the previous snapshot.

### 3.1 Repository metadata

A repository is simply a static HTTPS (or onion-service, or IPNS) directory:

```
/dists/<suite>/{Release,Release.gpg,InRelease}
/dists/<suite>/main/binary-amd64/Packages.zst
/pool/<first-letter>/<pkg>/<pkg>_<ver>_<arch>.deb
```

`pkgrs update`:
1. Fetches `InRelease` (signed index of hashes).
2. Verifies signature against keyring `/etc/pkgrs/trusted.gpg.d/*.pub`
   (Ed25519 keys, converted from the distro keyring format).
3. If signature is valid and timestamp is newer than currently-installed
   index, fetch `Packages.zst` (optionally as a **delta** versus the local
   copy, computed via `zstd --patch-from`), verify its hash against
   `InRelease`, and replace `available.db` atomically (`rename(2)` after
   writing to a temp file in the same directory).

Keyring rotation: a special package `oasis-keyring` ships updated keys; a
key may only be added if it is signed by an existing key of higher or equal
trust rank (like Debian's `keyring` package) — defeats "add random key"
attacks.

### 3.2 Install / `pkgrs install <pkg>`

The install is a 7-phase transaction.

```
1. PLAN          Resolver computes a SAT solution (§3.3) producing
                 a set of (name, version, arch, url) tuples.
2. FETCH         Parallel HTTP range requests into /var/cache/... with
                 resume support; per-chunk sha2-512 streaming verify.
3. STAGE         Unpack each .deb (ar → control.tar, data.tar) into
                 /opt/pkgrs/staging/<txid>/<pkg>/; verify manifest.json
                 and signatures.sig BEFORE touching any real path.
4. CONFLICT-SCAN Walk all staged file lists; reject if any non-conffile
                 path is owned by an unrelated package ("dpkg-like
                 overwrite" allowed only via explicit --force-overwrite).
5. SCRIPT-PRE    Run preinst inside the sandbox; abort if non-zero exit.
6. COMMIT        Overlay-mount /opt/pkgrs/staging/<txid> onto /usr via
                 kernel OverlayFS (atomic switch, see §4.2); run
                 postinst, update triggers, rebuild ldconfig/desktop
                 dbs, update status.db.
7. FINALIZE      Record new Merkle root to /boot/.../current, seal TPM,
                 rotate the snapshot symlink, delete staging dir.
```

If any phase fails, the kernel overlay is unmounted and the previous `/usr`
is still in place — the running system is untouched. A failure in phase 6
rolls back scripts by running `prerm`/`postrm` against the already-unpacked
staging and discarding the mount.

### 3.3 Dependency resolution

The resolver uses a **lazy CDCL SAT solver** (inspired by libsolv but
reimplemented in safe Rust) operating over these predicates:

* `install(pkg, ver, arch)`
* `provides(symbol, version)` — virtual packages (`sh-isa:any = 2`)
* `conflicts(pkgA, pkgB)`
* `breaks(pkgA, range(B))`
* `recommends(pkgA, range(B))` — treated as soft constraints
* `priority(required,important,standard,optional,extra)`

Algorithm sketch:
1. Seed the clause database with installed packages as unit clauses
   (`install(p, v, a) = True`).
2. Add clauses for the user's requested packages.
3. Encode dependency relations as implications
   (`install(A) → OR(install(B1), install(B2), …)`).
4. Run CDCL; if UNSAT, produce a human-readable *unsat core* (the
   smallest set of conflicting packages) for the error message.
5. Minimize install set: prefer already-installed versions, prefer the
   highest version that satisfies all constraints, prefer packages
   marked `priority>=important`.

A **pinning** system (`/etc/pkgrs/preferences`) lets admins freeze versions
or select alternative sources; pins are unit clauses added before solving.

### 3.4 Signature & supply-chain verification

Every package passes a three-stage trust check:

1. **Release key**: the `InRelease` file must be signed by ≥1 of the
   trusted repository keys; a minimum signature age is enforced so a
   just-issued malicious key cannot immediately ship packages.
2. **Package hash**: the package file's sha2-512 must match the value in
   the signed `Packages` index — so we never trust the mirror for file
   content.
3. **Manifest signature**: inside the `.deb`, `manifest.json` lists every
   file with sha2-512, mode, uid, gid, mtime. It is signed by the
   **package uploader's key** (a different key hierarchy than release
   keys), which must itself be cross-signed by a release key. This
   provides end-to-end signing: the distro mirror and CDN cannot modify
   individual files, and a compromised build server cannot ship a
   malicious package without stealing an uploader key **and** the release
   cross-signing key.

We also enforce:
* **Reproducible-build in-toto attestations** (optional, checked if
  present) – N-of-M rebuilders must have produced matching hashes.
* **TPM-sealed trust anchors** on supported hardware – the root keyring
  is sealed to a PCR state that reflects a clean boot, preventing
  offline tampering with `/etc/pkgrs/trusted.gpg.d/`.

### 3.5 Update / full-system upgrade

`pkgrs upgrade` (equivalent to `apt-get dist-upgrade`):
1. Pull latest `InRelease` + deltas.
2. Solve with installed packages as *soft* keep-clauses (i.e., allow
   removal of automatically-installed leaf packages).
3. Download packages into cache, with a **pre-fetch** pass that
   bandwidth-shares across parallel connections and respects
   `Acquire::http::Dl-Limit`.
4. Before committing, take a **btrfs/ZFS snapshot** of `/` (or
   `/usr`+`/etc`) and record it in `/boot/generations/`.
5. Commit as in §3.2. The previous generation remains bootable from the
   boot menu.

If the new generation fails to boot (detected by a watchdog flag in
`/run/oasis/boot-success` not being set within 60s of init reaching
multi-user.target), the bootloader automatically rolls back and marks
the generation as bad.

### 3.6 Remove / purge

`pkgrs remove <pkg>` (keeps conffiles) or `purge` (deletes conffiles):
1. Compute reverse-dependencies; refuse (or prompt) if removing would
   break installed packages.
2. Run `prerm` inside sandbox.
3. Record deleted files in a journal entry; on next commit, unlink files
   and restore any conffiles to `/etc/pkgrs/conffiles-backup/<pkg>/`.
4. Run `postrm`; remove package rows from `status.db`; rebuild triggers.
5. The btrfs snapshot of the previous generation still has the files, so
   a mistaken remove is reversible by rebooting into the prior gen.

### 3.7 Delta upgrades

For bandwidth-constrained environments, `mirror-d` precomputes
**zstd-dict–based deltas** between consecutive versions of every package.
Deltas are stored as `pkg_oldver→newver.delta.zst` and applied by the
client with `zstd --patch-from` over the cached old `.deb`. The result
is re-hashed and must match the full-package hash in `Packages.zst`; if
it does not, the client transparently falls back to fetching the full
package.

### 3.8 Build – `pkgrs build`

`pkgrs build <sourcedir>` reads `debian/control`, `debian/rules`,
`debian/changelog` (familiar from Debian) and produces a deterministic
`.deb`:
* Files are added in sorted order; timestamps clamped to
  `SOURCE_DATE_EPOCH`.
* uids/gids normalized to `root:root` (unless set in `control`).
* Manifest is computed; `signatures.sig` produced with the user's
  uploader key.

This means every build from the same source produces a bit-identical
`.deb`, enabling reproducible-build verification.

---

## 4. Kernel Subsystems the Package Manager Relies On

### 4.1 Memory management
* **Higher-half direct map** + 4/5-level page tables, ASLR for userspace,
  KASLR for kernel.
* **Copy-on-write** anonymous pages; **transparent huge pages** for large
  anonymous mappings.
* **Demand-paging** from the signed `/usr` volume: pages are verified on
  first access via fs-verity, eliminating the need for a separate
  integrity scan at install time.
* **OOM killer** with cgroup awareness (see §6.1).

### 4.2 VFS with overlay commits and fs-verity
* Core VFS supports the usual: Vnode layer, page cache, dentry cache,
  path lookup with `O_PATH`.
* **`/usr` overlay commit primitive**: the kernel exposes a new mount
  option `commit=<dir>` for OverlayFS; when an overlay is *committed*,
  the upperdir is atomically merged into the lowerdir on disk and a new
  fs-verity root hash is returned via `ioctl(OVL_IOC_COMMIT)`. This is
  how `pkgrsd` turns a staged install into the live `/usr` without
  ever leaving it half-updated across a crash.
* **fs-verity**: every regular file under `/usr` has a Merkle tree
  (sha2-512, 4 KiB blocks) stored alongside it (in a hidden `..verity`
  stream, like ext4's verity). Once enabled on a file, any modification
  causes `EIO` on read, and reads are verified against the tree.
  Activation is a privileged `ioctl(FS_IOC_ENABLE_VERITY)`; `pkgrsd`
  calls it on every new file after commit.

### 4.3 Configuration layering (`/etc`)
We track Debian-style conffiles, but enhance them:
* `/usr/etc/defaults/<pkg>/…` — vendor defaults (shipped in the package,
  under fs-verity, immutable).
* `/etc/<pkg>/…` — admin overrides, merged via an **overlayfs**
  (`lowerdir=/usr/etc/defaults,upperdir=/etc,workdir=...`) mounted at
  boot. Removing a package therefore does not touch admin changes; they
  remain in `/etc` and can be cleaned with `pkgrs purge`.
* A three-way merge tool (`pkgrs conffiles merge`) is offered on
  upgrade when both vendor and admin edited the same file; it uses
  `diff3` and keeps the previous version as `*.bak`.

### 4.4 Process model
* Unix-style `task_struct`: PID, PPID, credentials, file table, signal
  mask, VMA list, scheduling class.
* **Namespaces**: `mount`, `PID`, `net`, `UTS`, `IPC`, `user`, `cgroup`
  (matching Linux) — the `pkgrsd` sandbox uses `mount` (read-only
  except staging), `net` (none for preinst scripts, restricted for
  postinst), `pid` (fresh PID 1 inside the container), `user` (maps
  root inside the sandbox to `nobody` outside).
* **cgroups v2**: every transaction is placed in a dedicated cgroup
  with CPU/memory/IO limits so a runaway `postinst` can't starve the
  rest of the system.
* **Scheduler**: CFS-inspired weighted fair queuing, plus a fixed-
  priority RT class for kernel threads and watchdog.

### 4.5 Networking (for fetch & mirrors)
* **`lxip`-style in-kernel TCP/IP stack** as a teaching/sandbox target;
  on real hardware we delegate to a virtio-net/e1000 driver.
* Exposes a **BSD socket API** (`socket(2)`, `connect`, `sendmsg`,
  `recvmsg`, …) to userspace. `pkgrs` uses `rustls` for TLS (no OpenSSL
  dependency, smaller TCB).
* DNS resolution in userspace via a small resolver in `libc` talking to
  `/etc/resolv.conf`; DNSSEC validation enforced.
* Support for **HTTPS, onion services (Tor), and IPFS gateways** as
  mirror URLs; Tor is used by default for security-sensitive fetch when
  the user opts in.

### 4.6 Security module – OasisSec (LSM-like)
A Linux-Security-Modules-style hook framework is compiled in and not
modular (to prevent runtime disabling). Hooks at every relevant point
(`file_open`, `inode_unlink`, `ptrace`, `bprm_check`, `socket_connect`,
`sb_mount`, `setuid`, `capable`) enforce:
1. **MAC** (mandatory access control): every process has a context label
   (`u:r:pkgrsd_t` vs `u:r:unconfined_t`); transitions happen via
   `exec` of labeled binaries. `pkgrsd_t` is the **only** domain with
   `write` access to `/usr`, `/var/lib/pkgrs`, and the OverlayFS commit
   ioctl.
2. **FS-verity enforcement**: any attempt to exec or mmap a file under
   `/usr` whose verity bit isn't set is denied (unless it's a conffile
   in `/etc`). This blocks an attacker who gets write access somewhere
   from executing replaced binaries.
3. **Secure-boot + IMA appraisal**: binaries are measured into TPM PCRs
   before execution; the PCR value seals the root encryption key for
   any LUKS-style encrypted `/home`.
4. **Landlock-style unprivileged sandboxing**: userspace apps can
   self-restrict via `landlock(2)`-style syscalls — used by `pkgrs`
   pre/post scripts.
5. **No unconfined root**: `CAP_SYS_ADMIN` is split into finer-grained
   caps (like Linux capabilities but more granular), and `init` is the
   only process that starts with all caps; every daemon drops caps in
   its startup.

### 4.7 Syscall table

We broadly mirror Linux syscalls for portability, but clean up legacy
warts:
* No `sys_open` (only `openat`), no `sys_creat`, no `sys_signal`
  (`rt_sigaction` only).
* 64-bit time/offset types only (`time_t = i64 nanoseconds`).
* `pkgrs_commit(2)` new syscall that performs the OverlayFS commit in
  kernel (atomic w.r.t. crashes), returning the new fs-verity root.
* `landlock_add_rule(2)`, `landlock_restrict_self(2)` for sandboxes.

`syscalls/` in this repository generates a table + Rust bindings.

---

## 5. Userspace Utilities

These exist because they're needed by the package manager or by day‑1
admins; each is a small Rust binary.

| Binary | Purpose | Integration |
|--------|---------|-------------|
| `init` | PID 1; mounts virtual filesystems, starts `pkgrsd`, brings up network, spawns getty, sets up the watchdog/auto-rollback. | First userspace process; runs as `u:r:init_t`. |
| `pkgrs` | CLI front-end to `libpkgrs`. | Communicates with `pkgrsd` over `/run/pkgrsd.sock`. |
| `ps`, `top`, `htop-lite` | Process monitoring via `/proc`. | Read-only, runs as any user. |
| `ls`, `cp`, `mv`, `rm`, `ln`, `mkdir`, `chmod`, `chown`, `mount` | Coreutils subset. |
| `useradd`, `usermod`, `userdel`, `passwd`, `su`, `sudo-lite` | Account management. Modify `/etc/{passwd,group,shadow,shadow-}`; hashes via Argon2id. | Write access gated by OasisSec (`passwd_t`). |
| `netinfo`, `ping`, `curl-lite` | Networking diagnostics. | Uses socket API directly. |
| `journalctl-lite` | Reads structured kernel + userspace logs from `/var/log/journal/` (a binary ring-buffer written by klogd/journald, rotating, signed). |
| `sbctl` (secure-boot control) | Enrolls keys, rotates signatures, seals TPM. | Talks to `/dev/tpm0`. |
| `svc` | Simple service manager (systemd-inspired but minimal) — starts/stops unit files, logs to journald. | PID 1 spawns it after `/` is mounted. |

### 5.1 Boot process
1. UEFI bootloader (`systemd-boot`-style minimal, signed) loads kernel +
   initramfs; checks signature against DB keys.
2. Kernel decompresses, initializes MM/drivers, mounts `initramfs`.
3. `init` in initramfs unlocks encrypted `/` (if any) using TPM-sealed
   key, verifies fs-verity root of `/usr` against signed value in
   `/boot/.../current`, then `pivot_root` to real `/`.
4. Real `init` starts `pkgrsd`, `svc`, gettys.
5. After reaching multi-user.target, `init` touches `/run/oasis/boot-success`,
   which tells the bootloader to keep the current generation as default.
6. If not touched within 60s, bootloader rolls back to last good gen.

---

## 6. Performance, Stability, Security

### 6.1 Performance
* **zstd** archives, parallel fetches (8 connections per mirror),
  delta upgrades → small bandwidth, fast installs.
* **Fs-verity on /usr** removes the need for a separate post-install
  integrity scan.
* **Package script sandboxing** uses cgroup limits and is killed on OOM,
  so installs never wedge the system.
* **SAT resolver** operates in <100 ms for typical dep sets (tested on
  ~60k packages) thanks to watched-literal CDCL and a warm cache.
* **Transaction journal** is append-only; recovery after power loss is
  O(1) — discard the uncommitted staging dir.
* **Page cache sharing across generations**: because files are content-
  addressed by their sha2-512, btrfs/ZFS reflinks share unchanged
  blocks between `/boot/generations/*`, so snapshots are nearly free.

### 6.2 Stability
* All package operations are **transactional**; crash at any point leaves
  a booting system.
* **Automatic boot rollback** handles the rare case a bad upgrade evades
  testing (analogous to Chromium OS/systemd.volatile).
* `pkgrsd` is written entirely in safe Rust, with a small `unsafe`
  surface reviewed line-by-line; all tar/ar/network parsing uses
  checked arithmetic and length-prefixed fields to prevent integer
  overflow/confusion attacks.
* Every C library / third-party dep is audited and pinned via
  `Cargo.lock`; `cargo vet` enforces review.

### 6.3 Security (Defense-in-depth summary)
1. **Secure boot** (UEFI + TPM) with signed kernel/initramfs, signed `/usr`
   root hash.
2. **End-to-end package signatures** (release key + uploader key +
   optional rebuilder attestations).
3. **MAC (OasisSec)** restricts write access to `/usr` to `pkgrsd`.
4. **fs-verity** blocks execution of modified binaries.
5. **Sandboxed maintainer scripts** (namespaces + Landlock + seccomp +
   cgroups), no network by default.
6. **No setuid binaries**: privilege escalation goes through PolicyKit
   over a D-Bus–like socket to a daemon that runs with caps only.
7. **W^X for kernel and userspace**; CFI/KCFI for the kernel (indirect
   call checks) on supported compilers.
8. **ASLR + KASLR + stack canaries + `-Z sanitizer=cfi`-style hardening**
   in release builds.
9. **Append-only audit log** of all package transactions, signed so
   a post-compromise attacker cannot erase evidence.
10. **Namespaced build service** (`pkgrs buildd`) builds third-party
    packages in isolated VMs/containers, keeping build-time
    vulnerabilities off developer machines.

### 6.4 Scalability
* Resolver and database are O(packages log packages) and tested to
  500k packages.
* Mirrors can be sharded by package-prefix hash; clients pick the
  fastest mirror via RTT+bandwidth probing.
* The on-disk Merkle tree aligns with fs-verity blocks, so the same tree
  is used for install-time verification, runtime integrity, and future
  incremental-mirror sync (CAS, like git/IPFS).
* Deltas are cached at CDN edge; mirrors can serve delta-only for
  common upgrade paths.

---

## 7. Integration With Existing OS Components

| Component        | Depends on                                             | Provides to                                                   |
|------------------|--------------------------------------------------------|---------------------------------------------------------------|
| pkgrs (CLI)      | libpkgrs, rustls, pkgrsd socket, /proc, /sys           | User-facing install/remove/update/query                       |
| pkgrsd           | OverlayFS commit ioctl, cgroup v2, namespaces, OasisSec| Atomic transactions, sandboxed script runner                  |
| libpkgrs         | SQLite (embedded), zstd, ed25519-dalek                 | Resolver, fetcher, unpacker, verifier, DB layer               |
| OasisSec LSM     | VFS hooks, bprm hooks, socket hooks                    | MAC policy, fs-verity enforcement, cap splitting              |
| OverlayFS commit | VFS, btrfs/ZFS reflink, fs-verity                      | Atomic /usr updates, Merkle root to TPM                       |
| init             | All kernel subsystems                                  | Brings up services, watchdog, auto-rollback                   |
| svc (service mgr)| cgroups, signals, sockets                              | Daemon lifecycle (like systemd units)                         |
| syscalls crate   | —                                                      | Stable syscall ABI for userspace                              |
| utils            | syscalls, OasisSec labels                              | Everyday admin/ops commands                                   |

The dependency graph is strictly layered: kernel → syscalls →
libc/syscall crate → coreutils → init/svc → pkgrsd → pkgrs CLI.
Nothing in a lower layer links against a higher layer, which keeps the
TCB narrow.

---

## 8. Future Extensions

* **Atomic per-application rollbacks** using the same Merkle/overlay
  machinery at the `/opt/<app>` level (like Flatpak but with the same
  crypto as the base system).
* **Verified reproducible build farm** where the distro publishes
  rebuilder signatures; `pkgrs verify` can check a package matches a
  rebuild bit-for-bit.
* **Software update infrastructure for IoT/edge**: the same transaction
  primitives work on read-only root filesystems on small devices.
* **Formal verification** of the resolver (SAT encoding) and the
  transaction state machine using model checking (TLA+/Kani).

---

## 9. Quick-start (this repo)

```
# Build everything
cd oasis
cargo build --release

# Build an example package
cargo run -p pkgrs -- build examples/hello-pkg

# Install it (into a sandbox root for testing)
mkdir -p /tmp/oasis-root
cargo run -p pkgrs -- \
    --root /tmp/oasis-root \
    install ./examples/hello-pkg/hello_1.0_amd64.deb

# Query the installed DB
cargo run -p pkgrs -- --root /tmp/oasis-root list --installed
```

The kernel crate can be built and smoke-tested on the host:

```
cargo run -p kernel          # runs the hosted "kernel demo" harness
cargo test --workspace       # unit tests for resolver, verifier, VFS, …
```

(The full x86_64 bare-metal boot path is work-in-progress; the design
above is the contract it will implement.)
