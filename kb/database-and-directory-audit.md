# Database and directory service audit
tags: database sql nosql redis ldap directory

- After confirming authorized access to a database, cache, or directory
  service, enumerate schemas, namespaces, roles, and server configuration
  settings before inspecting individual records.
- For SQL and NoSQL stores, check current account privileges, linked
  databases, stored procedures, file-access settings, and non-default
  collections or tables.
- For LDAP and directory services, inspect base DNs, naming contexts,
  anonymous bind behavior, and query filter construction in application code
  (`workspace.inspect`).
- Prefer narrow, bounded queries (`LIMIT`, explicit column lists, schema
  metadata) so large datasets do not truncate tool output or stall the run.
