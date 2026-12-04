# Embedded runtime and sandbox boundary review
tags: sandbox js node python eval template

- Locate where untrusted input enters template engines, expression evaluators,
  script runners, or restricted interpreters using `workspace.inspect`.
- Distinguish between pure data interpolation and dynamic code evaluation;
  document the exact engine name, version, context globals, and enabled
  built-ins or helper functions.
- Inspect how the runtime isolates host objects: check prototype chain
  exposure, module loaders, environment variables, and file/process bindings
  available inside the evaluation context.
- Validate boundary behavior with minimal deterministic test expressions
  (such as arithmetic or type inspection) and confirm outputs against a clean
  baseline before testing more complex hypotheses.
