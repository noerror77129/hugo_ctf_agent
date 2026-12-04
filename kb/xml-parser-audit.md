# XML and structured document parser audit
tags: web xml xxe svg docx parser

- Identify every endpoint that parses XML-based formats, including direct XML
  bodies, SOAP endpoints, RSS/Atom feeds, SVG uploads, and archive-wrapped
  office documents.
- Establish a clean baseline request with a minimal well-formed XML document
  and inspect whether the server reflects parsed element text, returns parser
  error messages, or processes silently.
- Review parser configuration in source code (`workspace.inspect`) for
  external DTD loading, entity expansion limits, and resolver settings
  (`resolve_entities`, `disallow-doctype-decl`, `FEATURE_SECURE_PROCESSING`).
- When responses do not echo parsed nodes, compare status codes, parser
  error differences, and timing or schema validation behavior rather than
  repeating identical requests.
