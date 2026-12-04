# Component fingerprinting and version triage
tags: recon version fingerprint cve framework

- Collect concrete version signals before searching advisories: response
  headers, static asset bundle hashes, lockfiles (`package-lock.json`,
  `requirements.txt`, `go.mod`, `pom.xml`), OpenAPI schemas, and error
  response structures.
- When an open-source application is rebranded, compare directory layouts,
  HTML meta tags, CSS/JS module names, and API route patterns rather than
  relying on the visible title or banner text.
- Use `web.search` only after confirming the exact product name and major/minor
  version; cross-check whether the observed configuration actually enables
  the affected component or route.
- Validate any version-based hypothesis with a minimal, non-destructive
  differential check against a baseline request before committing further
  budget to that branch.
