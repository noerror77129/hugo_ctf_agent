# Authentication and session verification
tags: auth session credential

- A `Set-Cookie` or 302 is not proof of authentication.  Re-fetch a protected
  page that differs from the login page and require a 200 response without
  the login form or a credentials error.
- Reuse a verified session (origin + cookie names) across requests.  Do not
  assume a cookie captured on one origin is valid on another.
- If a login fails, distinguish wrong credentials from a wrong request shape:
  check the method, content type, field names and whether the action belongs
  in the query or the body.
- Record a credential fact only after a protected page confirms it; a 200
  login page can be a static fallback.
