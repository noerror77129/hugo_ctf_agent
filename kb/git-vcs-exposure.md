# Version control metadata audit
tags: web vcs git source recon

- Check whether public static hosting inadvertently serves version control
  metadata directories alongside application assets; verify with a baseline
  404 comparison before assuming metadata exists.
- Inspect manifest and reference files first to distinguish a genuine metadata
  directory from a generic fallback HTML page.
- When source history or unpacked repository objects are available in the
  workspace, use `workspace.inspect` or local read-only tooling in
  `workbench.run` to inspect commit history, branches, configuration files,
  and diff entries rather than reading only the working tree.
- Cross-check any configuration keys or route definitions found in history
  against the live application baseline before drawing conclusions.
