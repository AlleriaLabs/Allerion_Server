# Allerion Automatic Service Discovery — Phase 1 Design

Status: Design baseline
Scope: Architecture and API contract only. No scanner or runtime behavior is introduced in this phase.
Initial implementation target: Linux hosts, including Docker/CasaOS deployments. Other environments are represented in the contract but implemented later.

## 1. Goals

Allerion should discover services that actually exist on a server without assuming every server runs the same software.

The discovery system must:
- Inventory listening TCP sockets and identify the owning process when permissions and platform support allow.
- Inventory Docker/Podman workloads through supported read-only APIs when available.
- Classify known services using multiple signals, not port numbers alone.
- Preserve unknown applications as useful discoveries.
- Separate discovery, identification, runtime state, health, and user configuration.
- Report capability limitations honestly.
- Feed the same normalized service model to Android regardless of server operating system.

Out of scope for Phase 1: implementation, active subnet scanning, UDP probing, Windows/TrueNAS/Proxmox collectors, service control, automatic configuration changes, and credential discovery.

## 2. Architecture

The discovery engine is a server-side subsystem with small collectors and a common normalizer.

    Host / Operating System
      ├── Listening socket collector
      ├── Process and system-service collector
      ├── Container collector (Docker / Podman adapters)
      └── Optional platform collectors (future)
                 |
                 v
          Evidence normalizer
                 |
                 v
          Service fingerprint catalog
                 |
                 v
          State + confidence evaluator
                 |
                 v
          Discovery store (bounded, persistent)
                 |
                 v
          Authenticated Allerion Discovery API
                 |
                 v
          Android Server Details / Service Discovery

### Linux host collector (first implementation target)
- Read listening sockets and protocol/port information.
- Resolve PID/process name only when the OS grants permission.
- Use system service metadata when available (for example, systemd); absence of systemd must not fail discovery.
- Never return process command-line arguments, environment variables, raw /proc contents, or credentials.

### Container collector
- Reuse the existing read-only Docker socket proxy and container inventory integration.
- Read container name, image, state, health status, published ports, and labels only where available.
- Do not enable Docker write operations or mount an unrestricted Docker socket into the API.
- Podman is a later adapter and must not be inferred from Docker being unavailable.

### Network collector
- Phase 1 does not enable network-wide scanning.
- Future active checks must be opt-in, limited to explicitly authorized private ranges/targets, bounded by rate and timeout, and auditable.
- Local host socket inventory is the default source of port information.

## 3. State model — do not conflate these signals

Each discovered service carries independent fields:

| Field | Meaning |
|---|---|
| discovery_state | discovered, identified, or unknown |
| runtime_state | running, stopped, or unknown |
| health_state | healthy, unhealthy, degraded, not_checked, or unknown |
| configuration_state | configured, unconfigured, or unknown |
| confidence | Numeric 0–1 confidence in service identity, not health |
| evidence | Sanitized evidence types supporting the result |

An open/listening port is evidence of a listener, not proof that an application is healthy. A process name or well-known port alone is not sufficient to claim a definitive application identity. Health is only reported when an appropriate health check succeeds. A service can be running but unhealthy, or identified while its health remains unknown.

## 4. Normalized service record

Example response object:

    {
      "id": "svc_8d21f4",
      "name": "Jellyfin",
      "service_type": "jellyfin",
      "category": "media",
      "source": ["host_socket", "process"],
      "discovery_state": "identified",
      "runtime_state": "running",
      "health_state": "not_checked",
      "configuration_state": "unconfigured",
      "confidence": 0.96,
      "endpoints": [
        {"protocol": "tcp", "port": 8096, "bind_scope": "lan", "address": null, "url": null}
      ],
      "process": {"name": "jellyfin", "pid": 1234},
      "container": null,
      "evidence": ["known_process_name", "known_default_port"],
      "first_seen": "2026-12-06T00:00:00Z",
      "last_seen": "2026-12-06T00:00:00Z",
      "last_checked": null
    }

IDs are stable across scans where the engine can confidently match the same service instance. If identity cannot be matched safely, create a new ID rather than merging unrelated services. Null means unavailable or not collected; it must not be replaced with invented values.

Do not expose process command lines, environment variables, container environment, secrets, full host filesystem paths, or unrestricted raw banners.

## 5. API contract

All endpoints require the existing authenticated API mechanism (X-Token or a valid authenticated session). Preserve existing API behavior and response formats.

### GET /api/discovery/status

Returns collector capabilities and the last scan state.

    {
      "enabled": true,
      "platform": "linux",
      "collectors": {
        "host_sockets": {"available": true, "last_error": null},
        "processes": {"available": true, "last_error": null},
        "docker": {"available": true, "last_error": null},
        "systemd": {"available": false, "last_error": "not available"}
      },
      "last_scan": {
        "started_at": "2026-12-06T00:00:00Z",
        "completed_at": "2026-12-06T00:00:02Z",
        "state": "completed",
        "services_found": 4
      }
    }

Unavailable collectors must be reported as unavailable, not as an empty result.

### GET /api/discovery/services

Returns the latest normalized service inventory.

    {"schema_version": 1, "items": [], "count": 0, "scan_id": null, "cached": true}

### POST /api/discovery/scan

Starts a bounded scan. The operation is authenticated and rate-limited. It does not accept arbitrary shell commands, URLs, or target ranges.

Request:
    {"force": false}

Accepted response:
    {"scan_id": "scan_20261206_000001", "state": "queued"}

### GET /api/discovery/scans/{scan_id}

Returns queued, running, completed, or failed, timestamps, sanitized collector errors, and result counts. A scan failure in one optional collector must not erase successful results from other collectors.

### Future configuration endpoints (not part of Phase 1 implementation)

- Pin/confirm a discovered service as configured.
- Ignore a service from the user interface without deleting discovery evidence.
- Attach a user-supplied health-check URL to a service.
- Enable authorized network-target discovery.

These actions must be explicit, authenticated, validated, and auditable.

## 6. Discovery and scan behavior

- Initial scan: run after server startup with a short delay, then on a configurable interval.
- Manual scan: user-triggered through Android, with cooldown and concurrency protection.
- Incremental comparison: detect new, changed, missing, and returning services.
- Missing services become stale first; do not delete them after one failed scan.
- Store bounded history and cap inventory size, scan duration, and collector output.
- Use monotonic timing for durations and UTC timestamps for API records.
- One failing collector must not prevent other collectors from completing.

## 7. Security and privacy requirements

- Read-only discovery only. No starting, stopping, restarting, installing, or reconfiguring services.
- No unrestricted port sweep or internet scanning.
- No credential guessing, login attempts, exploit probes, or vulnerability tests.
- Do not expose process arguments, environment variables, secrets, or raw sensitive banners.
- Keep Docker access behind the existing loopback-only read-only socket proxy; never expose Docker API to the LAN.
- Authenticate every discovery endpoint; rate-limit manual scans.
- Future network targets must be explicitly authorized private ranges. Reject loopback, link-local, multicast, broadcast, and public internet targets unless a separate explicit policy is approved.
- Keep an audit record for manual scans and configuration changes.
- Discovery does not imply that a service is secure.

## 8. Android behavior contract

Android consumes the normalized inventory and renders only services the backend actually reports.

- Do not hardcode every server as if it runs Jellyfin, AdGuard, Docker, or any other application.
- Show identity confidence and state honestly; unknown services remain labelled Unknown service.
- Offer management functions only when the service is identified, configured, and the backend advertises the corresponding capability.
- Distinguish Detected from Configured and Healthy.
- Preserve core server monitoring and all existing management functions.
- If discovery is unsupported or unavailable, show a clear explanation and retain existing server metrics.
- An empty list does not mean the server has no services when the relevant collector is unavailable.

## 9. Compatibility and migration

- Keep /api/stats, /api/capabilities, /api/integrations, /api/services, /api/containers, and existing authentication behavior backward compatible.
- Do not repurpose /api/integrations as raw discovery inventory. Integrations represent configured integration state; discovery represents observed services.
- New Android clients should use /api/discovery/* when available and gracefully fall back to current endpoints on older servers.
- Include a top-level schema_version before production implementation.

## 10. Phase 1 acceptance criteria

- [x] Existing backend routes and deployment assumptions inspected.
- [x] Linux-first collector architecture defined.
- [x] Docker read-only discovery boundary documented.
- [x] Service state and confidence semantics defined.
- [x] Normalized service record and API endpoints specified.
- [x] Android consumption and backward-compatibility rules specified.
- [x] Security and privacy constraints documented.
- [x] Backend implementation and automated tests (Phase 2).
- [ ] Android UI integration (Phase 3).


## 11. Phase 2 implementation notes

The Linux-first backend implementation is provided by `service_discovery.py` and is exposed through the existing authenticated request handler.

- `GET /api/discovery/status` reports platform, collector availability, and last scan.
- `GET /api/discovery/services` returns the latest normalized inventory.
- `POST /api/discovery/scan` queues a bounded local scan and enforces a 30-second cooldown.
- `GET /api/discovery/scans/{scan_id}` returns the latest scan result or one of the last 20 scan summaries.
- A first scan is queued eight seconds after backend startup.
- Host discovery uses local listening sockets and best-effort owning process names/PIDs.
- Docker discovery reuses the existing read-only Docker API proxy and only consumes container metadata and published ports.
- Discovery snapshots are stored in `DATA_DIR/service_discovery.json` with owner-only file permissions and atomic replacement.
- Collector failures are isolated; an unavailable collector is not represented as an empty successful inventory.
- Health remains `not_checked`; port discovery does not perform application health checks.
- No arbitrary network ranges, UDP probing, shell execution, credentials, process arguments, or environment variables are collected.

Phase 2 does not add a Windows, TrueNAS, Proxmox, or Podman collector. Those remain future platform adapters.
