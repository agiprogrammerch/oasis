# Oasis OS

A small Linux-like operating system built as a design reference and teaching
vehicle. This repository contains:

* `docs/` – the full architectural design (start here).
* `kernel/` – a minimal x86_64 monolithic kernel skeleton that exercises the
  VFS, process, memory, network, and security subsystems the package manager
  depends on.
* `pkgrs/` – `pkgrs`, the native `.deb`-inspired package manager.
* `syscalls/` – userspace bindings for the Oasis system-call table.
* `init/` – `/sbin/init` (PID 1).
* `utils/` – core userland utilities (`ps`, `ls`, `top`, `useradd`, `netinfo`,
  `secureboot`, …).
* `examples/` – example package trees you can build with `pkgrs build`.

This is a reference design. The kernel is a self-contained runnable "hosted"
skeleton (it can be compiled for the host target for testing) so that the
subsystems it describes can be unit-tested, while the package manager and
utilities build and run as regular userspace tools today.
