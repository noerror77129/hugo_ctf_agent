# Offline methodology knowledge base

This directory is a curated, read-only library of generic diagnostic and
verification checklists. It is not run history and it is not a place for
challenge answers, endpoints, keys, credentials, or flags.

## Runtime access

- Search summaries across `ctf_agent/skills/` and `kb/`:
  `knowledge(action="search", query="<keywords>")`
- Read the full text of a KB card:
  `knowledge(action="kb", name="<card-stem>")` (or `action="skill"`, which
  falls back to `kb/` when no skill matches)
- Legacy direct KB helpers (`kb.search` / `kb.read`) also read from this tree.

All KB entries are advisory methodology only (`advisory_only=True`) and are
never treated as current-target facts.

## Index

### Web & HTTP Surfaces
- `http-surface.md` — structured HTTP/JS/JSON surface enumeration and baselines
- `web-pivot.md` — pivoting when initial web probes stall
- `auth-session.md` — authentication & session boundary triage
- `cookie-session-audit.md` — cookie/JWT/session state verification
- `http-header-trust-boundaries.md` — proxy/origin header trust boundaries
- `business-logic-state-machine.md` — workflow state machine & authz checks
- `rate-limit-and-anti-automation.md` — throttling & pacing diagnostics
- `version-fingerprint-triage.md` — component fingerprinting & advisory triage
- `git-vcs-exposure.md` — version control metadata audit

### Parsing, Execution & Server-Side Chains
- `xml-parser-audit.md` — XML/SVG/office document parser checks
- `serialization-format-audit.md` — structured decoding & integrity checks
- `runtime-sandbox-review.md` — template/eval/interpreter isolation checks
- `subprocess-input-audit.md` — subprocess argument & validation boundaries
- `airgapped-verification-channels.md` — observation when egress is disabled
- `lfi-to-rce.md` — file-read to server-side execution path analysis
- `ssrf-service-chain.md` — server-side request & internal service chaining

### Infrastructure, Host, Cloud & Data Services
- `non-http-service-fingerprint.md` — non-HTTP protocol identification
- `service-config-and-port-forwarding.md` — non-HTTP configs & internal reachability
- `credential-scope-and-reuse.md` — cross-service credential scope inventory
- `database-and-directory-audit.md` — SQL/NoSQL/Redis/LDAP configuration review
- `container-runtime-boundaries.md` — Docker/Kubernetes isolation review
- `host-permission-audit.md` — Linux/Windows host permissions & services
- `cloud-and-ai-service-audit.md` — Cloud storage/IAM & AI/LLM/MCP boundaries

### Non-Web Tracks
- `misc-and-forensics-checklist.md` — archives, pcap, metadata & encodings
- `crypto-triage-checklist.md` — cryptographic parameter & local verification
- `pwn-binary-checklist.md` — binary mitigations, offsets & local validation
- `reverse-engineering-checklist.md` — static triage & constraint verification

## Relationship with 翰林院 (Hanlin)

Hanlin captures evidence-backed method candidates from runs into the
blackboard, quarantines them, and recalls only reviewed, published generic
methods in later runs. Current-instance observations remain facts on the
blackboard; neither KB articles nor recalled methods are current target facts.
Do not write model output directly into this tree without review.
