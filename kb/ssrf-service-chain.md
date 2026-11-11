# Multi-service and SSRF chains
tags: ssrf service host chain

- When a response exposes a service list or internal hostnames, turn every
  URL, host and host:port into a fact (`surface.extract`).  Then choose the
  next action from the frontier: service -> endpoint -> contract -> primitive.
- A single endpoint returning a fixed error body is a static sentinel.  Record
  it as a negative fact and change dimension (host, method, headers, input
  channel) instead of enumerating more values.
- For server-side fetch candidates, look for an in-band read-back channel:
  product status/export endpoints, error text, logs, or a file written under a
  served directory.  Prefer a channel that returns the fetched body verbatim.
- If only an internal host is reachable, test routing dimensions such as Host
  and forwarded headers; keep each test as a separate intent with a timebox.
