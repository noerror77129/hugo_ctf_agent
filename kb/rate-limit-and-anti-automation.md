# Rate limiting and verification controls
tags: web auth ratelimit captcha throttle

- Observe response headers (`Retry-After`, `X-RateLimit-*`), status codes
  (`429`, `403`), and session/cookie state changes on repeated requests to
  understand how throttling is scoped (per IP, per session, per account, or
  per route).
- Avoid blind high-volume request loops when throttling or verification
  challenges are active; stop and inspect application logic or alternative
  authenticated surfaces instead.
- Check in source code (`workspace.inspect`) whether rate-limit keys, lockout
  counters, and token expiration checks are applied consistently across login,
  API, and password-reset endpoints.
- Keep request pacing conservative in `workbench.run` scripts and log status
  distributions so transient throttling is not mistaken for endpoint absence.
