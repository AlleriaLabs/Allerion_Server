# Automatic Discovery and Docker Visibility — Phase 4

Status: implementation proposal for review
Branch: `feature/auto-discovery-phase-4`
Baseline: Phase 2 automatic discovery API

## Goal

Provide a useful, server-agnostic view of Docker availability and container state while keeping all Phase 4 operations read-only. Docker is an optional capability; servers without Docker continue to use host process and socket discovery.

## Delivered API additions

All endpoints use the existing authenticated API mechanism.

### `GET /api/docker/status`

Returns a sanitized Docker Engine availability and version summary, plus total, running, and stopped container counts. If Docker is not installed or the read-only proxy is unavailable, the endpoint returns an explicit unavailable result rather than pretending that the host has zero containers.

### `GET /api/containers/{container_id}`

Returns a deliberately minimized inspect view:
- container ID, name, image, creation timestamp
- runtime state, engine state, health state, restart count, exit code and lifecycle timestamps
- published port mappings
- network names
- Docker Compose labels only

The endpoint rejects malformed container IDs before contacting the Docker API.

### Existing endpoints retained

- `GET /api/containers` — container inventory
- `GET /api/containers/{container_id}/stats` — resource usage
- `GET /api/discovery/status`
- `GET /api/discovery/services`
- `POST /api/discovery/scan`

Docker health status is carried into discovered service records when Docker reports `healthy`, `unhealthy`, or `starting`. Containers without a Docker health check remain `not_checked`; Allerion does not infer health from a running state.

## Security boundaries

- No Docker write API calls are added.
- No start, stop, restart, pause, delete, exec, create, pull, or update operation is exposed.
- Container environment variables, command arguments, raw inspect payloads, mount host paths, and logs are never returned by the new detail endpoint.
- Only Docker Compose labels are included; arbitrary labels are omitted.
- Existing loopback-only Docker socket proxy remains read-only (`POST=0`).
- All new API routes are behind the existing authentication gate.
- Container IDs are validated before being interpolated into Docker API paths.

## Compatibility

- Docker is optional. A missing or inaccessible Docker Engine is reported as unavailable.
- Linux host socket/process discovery continues independently.
- No assumptions are made that every server runs Docker, CasaOS, Jellyfin, or any specific service.
- Existing Server Details functions and existing monitoring endpoints are not replaced.

## Not included in Phase 4

- Container/service start, stop, restart, delete, or configuration changes.
- Active HTTP health probes against arbitrary discovered endpoints.
- Podman, Windows, TrueNAS, Proxmox, or Kubernetes adapters.
- Production deployment.

Management actions require a later phase with explicit per-server capability checks, role-based authorization, confirmation UX, audit records, and a write-capable adapter that is never enabled by default.
