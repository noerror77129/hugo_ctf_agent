# Host permission and service configuration audit
tags: linux windows host permissions ssh privileges

- Start authorized host inspection (`ssh.exec`) with read-only enumeration of
  current identity, group memberships, OS/kernel version, listening local
  ports, running services, and scheduled tasks.
- Inspect file ownership and permissions on application directories, service
  unit files, backup scripts, and configuration files to identify mismatched
  trust boundaries between service accounts.
- Check process arguments, environment configurations, and local-only
  loopback services that are unreachable from the external network interface.
- For Windows or directory-joined hosts, review local group policy, service
  account delegation settings, certificate templates, and share permissions
  methodically using read-only queries first.
