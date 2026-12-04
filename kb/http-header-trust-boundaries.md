# HTTP proxy and header trust boundaries
tags: web http proxy headers origin cors

- Compare responses with and without proxy-related headers (`Host`,
  `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `Origin`,
  `Referer`) to determine which headers the application trusts directly.
- Inspect reverse-proxy configuration and web framework middleware via
  `workspace.inspect` to verify whether trusted proxy IP lists and canonical
  path normalization match between edge and backend.
- Check whether access controls applied at the proxy layer match route
  matching semantics in the upstream application (trailing slashes, URL
  encoding, path parameters, HTTP methods).
- Record baseline status codes and response hashes before testing header
  differences so CDN or default virtual-host fallbacks are not misread as
  access-control changes.
