# Non-HTTP services and internal forwarding
tags: network ssh port-forward tunnel protocol service

- When non-HTTP ports are open (SSH, FTP, SMTP, RPC, gRPC, message brokers,
  or custom TCP services), capture banners and protocol handshakes first
  before guessing credentials or commands.
- Check whether services allow anonymous access, default read-only queries,
  or version/capability introspection commands.
- When an authorized bastion or SSH account is available and internal-only
  ports are listening on loopback or private interfaces, verify reachability
  directly from that host (`ssh.exec`) or document exact internal host:port
  bindings before routing requests.
- Keep session commands non-interactive and bounded with explicit timeouts so
  hanging sockets do not trigger `job_killed` errors in `workbench.run`.
