# Reverse engineering triage checklist
tags: rev reverse binary decompile bytecode vm

- Classify the target artifact first (`file`, `strings`, section headers,
  runtime type): native ELF/PE/Mach-O, Python/Java/.NET/WASM bytecode, or
  packed/obfuscated binary.
- Locate the input-validation or key-check function by tracing entry points,
  exported symbols, error strings, or I/O syscalls rather than reading the
  whole disassembly linearly.
- Separate transformation logic (custom cipher, state machine, VM bytecode,
  constraint system) from boilerplate runtime code, and re-implement the
  verifier or inverse function in Python inside `workbench.run`.
- Confirm every candidate solution against the original binary or verifier
  locally before treating the result as validated.
