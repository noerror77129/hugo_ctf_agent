# Non-HTTP open-port protocol fingerprinting
tags: tcp protocol fingerprint fastcgi redis banner port-scan service workbench

- An open port that is not HTTP does not answer HTTP: sending `GET / HTTP/1.1`
  and reading nothing only proves it is not HTTP, not that the service is
  dead.  Treat "no parseable HTTP response" as *unknown protocol*, never as
  a rejected direction.
- Fingerprint order: (1) silent read for a greeting/banner; (2) one
  protocol-shaped probe per well-known service family for that port; (3)
  only then consider the port exhausted.  Record which probes were tried.
- Common non-HTTP service families by port (textbook defaults, verify
  against the actual target): 21 FTP, 22 SSH, 25 SMTP, 110 POP3 (line
  protocols with `\r\n` greetings); 6379 Redis (RESP: send `PING\r\n`,
  expect `+PONG`); 9000 php-fpm FastCGI (binary records); 11211 memcached
  (text); 3306/5432 MySQL/PostgreSQL (binary handshakes); 27017 MongoDB
  (wire protocol).
- FastCGI framing (php-fpm and compatible pools): send
  BEGIN_REQUEST(role=RESPONDER) then PARAMS records (name/value pairs with
  1-or-4 byte prefixed lengths, empty PARAMS to close) then optional STDIN;
  read until an END_REQUEST record (`\x01\x03` type 3).  A response
  containing `Status:`/`X-Powered-By:` headers proves the service
  correctly identified itself.
- Repeated protocol interaction (binary framing, handshakes, multi-step
  exchanges) belongs in a `workbench.run` script, not in single-shot
  `tcp.exchange` calls: write the frame builder, run it, read the raw
  response, adjust, rerun.  One script iteration is worth many blind
  single sends.
- FastCGI PARAMS commonly accept `PHP_VALUE`/`PHP_ADMIN_VALUE`; pointing
  `SCRIPT_FILENAME` at a known script path (discover the docroot by trying
  standard candidates and reading the error distinction: "Primary script
  unknown" vs actual output) is the generic first step before any
  injection attempt.
- When a raw response arrives as binary, archive it (the workbench broker
  does this automatically) and read it with `artifact.read`/hex preview
  before concluding anything; protocol errors are usually visible in the
  first 64 bytes.
