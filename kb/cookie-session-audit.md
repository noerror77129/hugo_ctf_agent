# Cookie and session state verification
tags: web auth cookie session jwt

- Inspect all `Set-Cookie` headers and storage artifacts from login, refresh,
  and logout flows; classify the session format (opaque token, signed cookie,
  encoded structured token, or framework-managed store).
- Compare authenticated and unauthenticated responses on the same endpoint to
  confirm whether state is validated server-side or derived from client-held
  attributes.
- Verify signature algorithms, key separation, expiration enforcement, and
  claim normalization (such as role, tenant, or subject identifiers) against
  the application's middleware or configuration when source is available.
- Confirm that logout, password reset, and privilege changes actually
  invalidate or rotate existing session tokens rather than relying solely on
  client-side cookie clearing.
