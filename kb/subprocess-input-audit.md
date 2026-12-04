# Subprocess and input handling audit
tags: web backend subprocess command validation

- Trace user-controlled parameters in source code (`workspace.inspect`) to
  confirm whether external binaries are invoked via argument arrays without a
  shell (`shell=False`, `execFile`) or through string-interpolated shells.
- Check whether argument separators (`--`) and strict allowlists are enforced
  when passing user-supplied filenames, hostnames, or options to CLI tools.
- On black-box services, compare baseline outputs, status codes, and response
  timing using minimal benign syntax differences to distinguish plain input
  rejection from downstream parser or process errors.
- Always treat unexpected error traces or exit-code differences as signals to
  map the exact validation boundary rather than repeating noisy probes.
