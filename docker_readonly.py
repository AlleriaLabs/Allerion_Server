"""Safe, read-only Docker Engine views for Allerion.

Only a small allow-list of metadata is returned. Container environment variables,
commands, mounts, raw inspect payloads, and log output are intentionally excluded.
"""
import re

_CONTAINER_ID = re.compile(r"^[A-Fa-f0-9]{12,64}$")
_HEALTH_STATES = {"healthy", "unhealthy", "starting"}


def _text(value, limit=160):
    return str(value or "")[:limit]


def engine_status(docker_request, inventory):
    """Return a sanitized Docker availability/version summary."""
    try:
        version = docker_request("/version")
        containers = inventory().get("items", [])
    except FileNotFoundError:
        return {"available": False, "configured": False, "error_code": "not_configured"}
    except Exception as exc:
        return {"available": False, "configured": True,
                "error_code": "collector_unavailable", "error_type": exc.__class__.__name__}

    states = [str(item.get("state") or "").lower() for item in containers]
    return {
        "available": True,
        "configured": True,
        "engine": _text(version.get("Platform", {}).get("Name") or "Docker Engine", 80),
        "version": _text(version.get("Version"), 40),
        "api_version": _text(version.get("ApiVersion"), 40),
        "os": _text(version.get("Os"), 40),
        "architecture": _text(version.get("Arch"), 40),
        "container_count": len(containers),
        "running_count": sum(state == "running" for state in states),
        "stopped_count": sum(state not in ("running", "restarting", "paused") for state in states),
        "source": "Docker Engine API",
        "read_only": True,
    }


def container_details(container_id, docker_request):
    """Return a deliberately minimized inspect view for one container."""
    if not isinstance(container_id, str) or not _CONTAINER_ID.fullmatch(container_id):
        raise ValueError("Invalid container ID")

    raw = docker_request("/containers/%s/json" % container_id)
    state = raw.get("State") or {}
    config = raw.get("Config") or {}
    health = (state.get("Health") or {}).get("Status")
    health = health if health in _HEALTH_STATES else "not_checked"

    ports = []
    for container_port, bindings in ((raw.get("NetworkSettings") or {}).get("Ports") or {}).items():
        if not isinstance(bindings, list):
            continue
        for binding in bindings[:20]:
            if not isinstance(binding, dict):
                continue
            host_port = binding.get("HostPort")
            ports.append({
                "container_port": _text(container_port, 24),
                "host_port": _text(host_port, 8) if host_port else None,
                "host_ip": _text(binding.get("HostIp"), 64) if binding.get("HostIp") else None,
            })

    labels = config.get("Labels") or {}
    safe_labels = {
        _text(key, 100): _text(value, 160)
        for key, value in labels.items()
        if isinstance(key, str) and key.startswith("com.docker.compose.") and len(key) < 100
    }
    networks = sorted(_text(name, 100) for name in
                      ((raw.get("NetworkSettings") or {}).get("Networks") or {}).keys())

    running = bool(state.get("Running"))
    status = _text(state.get("Status") or "unknown", 32).lower()
    runtime_state = (
        "paused" if state.get("Paused") or status == "paused" else
        "restarting" if state.get("Restarting") or status == "restarting" else
        "running" if running else
        "stopped" if status in ("created", "exited", "dead", "removing") else "unknown"
    )
    return {
        "id": _text(raw.get("Id"), 64)[:12],
        "name": _text(str(raw.get("Name") or "").lstrip("/"), 120),
        "image": _text(config.get("Image"), 160),
        "created": _text(raw.get("Created"), 40) or None,
        "runtime_state": runtime_state,
        "engine_state": status,
        "health_state": health,
        "restart_count": max(0, int(raw.get("RestartCount") or 0)),
        "exit_code": state.get("ExitCode") if isinstance(state.get("ExitCode"), int) else None,
        "started_at": _text(state.get("StartedAt"), 40) or None,
        "finished_at": _text(state.get("FinishedAt"), 40) or None,
        "ports": ports[:30],
        "networks": networks[:20],
        "compose_labels": safe_labels,
        "read_only": True,
    }
