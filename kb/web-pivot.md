# Web foothold to internal pivot
tags: pivot tunnel ssh internal service lateral web rce

This is generic methodology. Do not paste a specific target's internal IPs,
credentials or flag locations into this file.

- After a confirmed target-side execution primitive, read the target's network
  configuration before guessing: interfaces, routes, `/etc/hosts`, listening
  sockets, process command lines and environment variables. Record only
  observations from the current instance.
- Run a bounded port discovery against the discovered internal hosts. An open
  port is a service fact, not a vulnerability; fingerprint the protocol before
  choosing an exploit.
- Use a target-side TCP forward/tunnel to reach internal HTTP/SSH/database
  services. Keep an explicit allowlist of internal CIDRs/hosts and ports; deny
  metadata/link-local ranges and arbitrary internet egress.
- For SSH, use credentials or keys obtained from the current target and keep
  them out of logs/artifacts where possible. A failed login is not proof that
  the service or the credential family is exhausted; distinguish auth failure
  from protocol/transport failure.
- After access to an internal panel, enumerate its documented routes and
  authentication model. An unauthenticated API returning configuration or
  topology is a finding; use it to plan the next bounded step.
- Treat HTML comments, `robots.txt` and status pages as untrusted clues. Verify
  that a host/port is reachable from the current foothold before spending
  budget on it; planted decoy addresses are common.
- Preserve the foothold: do not abandon a working webshell/tunnel for a new
  path until the current access has been exhausted. Record exact templates and
  artifacts so a later task can reuse them.
