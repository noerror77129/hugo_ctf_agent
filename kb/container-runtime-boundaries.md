# Container and orchestrator boundary review
tags: container docker kubernetes k8s isolation

- When authorized shell access or deployment manifests are available,
  inspect container runtime configuration: mounted volumes, namespaces,
  user/group IDs, capability sets, and read-only root filesystem settings.
- Review compose files, Dockerfiles, and Kubernetes manifests with
  `workspace.inspect` for service-account token mounts, overly broad RBAC
  roles, host path mounts, or exposed control-plane sockets.
- Verify network segmentation between containers (bridge/internal networks,
  DNS service names, environment-provided service URLs) to understand which
  peer services are reachable from inside the workload.
- Record concrete environment facts (UID, mounts, reachable internal hosts)
  in `notes.update` before evaluating any further boundary checks.
