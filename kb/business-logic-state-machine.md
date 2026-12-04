# Business logic and state machine audit
tags: web logic authz idor workflow race

- Map every state transition in multi-step flows (registration, checkout,
  approval, quota, password reset) and verify whether each step enforces
  server-side preconditions rather than trusting client-supplied step flags.
- Test object-level and function-level authorization consistently across all
  HTTP methods and representation formats (REST, GraphQL, batch endpoints,
  export endpoints), comparing responses across distinct user contexts.
- Check numeric and boundary handling: negative quantities, zero values,
  rounding/precision mismatches, integer overflow, duplicate identifiers,
  and missing required fields.
- Where state updates involve read-modify-write sequences without explicit
  locking or atomic transactions, inspect concurrency handling in source
  code or verify idempotency with controlled parallel requests.
