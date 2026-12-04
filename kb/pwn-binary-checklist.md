# Binary analysis and memory safety checklist
tags: pwn binary elf checksec libc heap stack

- Begin with static profiling in `workbench.run`: architecture, linking mode,
  stripped status, security mitigations (`NX`, `PIE`, `RELRO`, `Canary`,
  `seccomp` filters), and exact bundled `libc`/loader versions.
- Map all input entry points, buffer sizes, allocation/free lifetimes, and
  format-string or integer-conversion sites before forming a hypothesis.
- Verify offsets, stack alignment, and symbol addresses locally against the
  provided binary and matching `libc` inside `workbench.run` before testing
  against a remote TCP service.
- Keep remote interaction scripts deterministic with explicit timeouts and
  structured logging of leaked pointers or protocol banners.
