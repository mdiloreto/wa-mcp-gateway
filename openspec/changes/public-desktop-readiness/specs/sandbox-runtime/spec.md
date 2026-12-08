# Sandbox Runtime Spec Delta

## ADDED Requirements

### Requirement: Cross-platform Docker Desktop compose manifest alongside hardened compose.yaml
`deploy/desktop/compose.desktop.yaml` MUST be shipped alongside an unchanged `deploy/sandbox/compose.yaml`, preserving `egress-proxy` as the sole member of `egress-wan`, `enable_ipv6: false` on all networks, non-root `read_only: true` containers, `cap_drop: [ALL]`, `no-new-privileges:true`, zero `/var/run/docker.sock` mounts, loopback-only publishing, and WAL-safe Docker named volumes for macOS, Windows, and Linux Docker Desktop.

#### Scenario: Desktop compose manifest preserves hardened container and network invariants
- **WHEN** `deploy/desktop/compose.desktop.yaml` is parsed and inspected
- **THEN** all services run non-root with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and zero `/var/run/docker.sock` mounts
- **AND** only `egress-proxy` attaches to `egress-wan`, every network sets `enable_ipv6: false`, all published ports bind strictly to `127.0.0.1`, and `broker-data`, `broker-blobs`, `backups`, and `auth-slot-k` use Docker-managed named volumes rather than host bind mounts

#### Scenario: Hardened Linux compose.yaml remains unchanged
- **WHEN** `deploy/sandbox/compose.yaml` is checked against existing hardened runtime tests
- **THEN** its host `/run/wa-gateway` bind mount, `mcp-ingress` `enable_ip_masquerade: "false"` bridge, `0400` slot secrets, and Docker Engine >= 28 requirements remain completely unchanged

### Requirement: Static and runtime parity verification for desktop compose manifest
CI verification MUST validate `deploy/desktop/compose.desktop.yaml` for container hardening flags, network isolation (`egress-wan`, `enable_ipv6: false`, internal `rpc-slot-k`/`egress-slot-k`/`broker-mcp`), loopback-only port bindings, WAL-safe named volumes (`broker-data`, `broker-blobs`, `backups`, `auth-slot-k`), and opt-in Owner HTTP Bridge disabled by default, while keeping `deploy/sandbox/compose.yaml` hardened defaults unchanged.

#### Scenario: CI checks reject regressions in desktop compose security invariants
- **WHEN** CI runs static manifest validation against `deploy/desktop/compose.desktop.yaml`
- **THEN** validation confirms `owner-bridge` publishing is opt-in (disabled by default via profile/override), every published port binds `127.0.0.1`, no SQLite volume uses a host bind path, and all network and container hardening assertions pass
