# HTTP surface enumeration
tags: recon http surface

- Prefer structured extraction over guessing: read the full HTML/JS/JSON
  artifact, then use `js.extract_endpoints` or `surface.extract` to turn
  fetch/axios/href/form/action/URL/host:port strings into facts.
- For JSON responses, look for service lists, URLs, host:port pairs and
  nested endpoints; `surface.extract` walks string values and host/port keys.
- Build a baseline: request the homepage and a known-missing path.  If many
  URLs return the same status and body hash, it is a static fallback, not a
  new surface.
- Treat 401/403 as an authentication surface and 400/415 as a request-shape
  signal; do not keep changing only one parameter value.
