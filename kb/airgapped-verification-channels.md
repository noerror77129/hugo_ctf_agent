# Egress-restricted verification channels
tags: web backend offline diagnostic observation

- Many lab and benchmark environments disable outbound internet access; do
  not assume external callbacks or remote asset fetches will succeed.
- Prefer direct, deterministic observation channels first: synchronous HTTP
  response bodies, error diagnostics, headers, downloadable generated files,
  or state changes visible on another authenticated endpoint.
- When responses are asynchronous or non-echoing, inspect writable static
  directories, application logs, job-status APIs, or timing differentials
  within the authorized target scope.
- Verify network reachability assumptions early with a single controlled
  check and record the constraint in `notes.update` so later steps do not
  waste budget waiting on unreachable callbacks.
