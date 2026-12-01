# Local file inclusion to controlled code execution
tags: lfi file-read traversal log-poison rce web

This is generic methodology. Do not paste a specific target's endpoint, path,
credential or flag into this file.

- Establish a missing-file baseline first. A parameter that returns the same
  page for a random value and for a real path is a catch-all, not a read.
- Common traversal shapes to compare: plain relative paths, absolute paths,
  `....//` folds (a single-pass `str_replace('../', '')` can reassemble them),
  URL-encoded and double-encoded dots/slashes, and path-info variants.
- A stream wrapper such as `php://filter` may be rejected because the
  application uses `file_exists()` or a protocol blacklist. A wrapper failure
  does not prove that plain relative traversal is closed.
- Read a generic system file first (`/etc/passwd`, `/etc/hostname`, process
  metadata) and require a content marker in the **complete raw response**.
  A reflected payload or a fixed error page is not a read.
- Save the exact request that produced the marker. Re-test that exact request
  before declaring the primitive dead; a batch of differently encoded variants
  failing is not the same as the working payload failing.
- For log poisoning, prefer the error log when access logs escape quotes. Use a
  quote-free short payload, for example `<?=system($_GET[c])?>`, and a request
  line or header the server logs. A null byte can force a `file_exists()`
  warning to be logged verbatim; treat it as an optional control, not a
  universal requirement.
- Verify execution with a command whose output is distinctive (`id`,
  `hostname`, a random marker). Do not infer command execution from a changed
  page length alone.
- Record failed attempts by category: no write, not includable, parse error,
  wrapper blocked, catch-all, inconclusive. Execution failure is not a
  hypothesis verdict.
