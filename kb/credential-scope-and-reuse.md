# Credential scope and service correlation
tags: auth credentials ssh api database reuse

- Whenever a valid credential, API token, or key pair is discovered in an
  authorized artifact or configuration file, map all reachable services on
  the target (HTTP admin portals, SSH, databases, caches, internal APIs)
  before discarding it.
- Keep an explicit inventory of principal -> service -> observed privilege
  level via `notes.update` so verified identities are not re-tested blindly.
- Check whether credentials grant read-only access to configuration files,
  environment metadata, or internal status routes that reveal additional
  service boundaries.
- Validate each credential with a single clean authentication check per
  service and respect lockout or rate-limit signals immediately.
