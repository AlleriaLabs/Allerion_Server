"""Read-only, Linux-first automatic service discovery for Allerion.

This module inventories local listening sockets and optional Docker containers.
It never scans arbitrary network ranges or executes discovered applications.
"""
import hashlib
import json
import os
import platform
import threading
import time
import uuid
from datetime import datetime, timezone

import psutil

SCHEMA_VERSION = 1
MAX_SERVICES = 500
MAX_SCAN_SECONDS = 20
MANUAL_SCAN_COOLDOWN = 30

# Port numbers are supporting evidence only; they never identify a service alone.
PORT_HINTS = {
    80: ("http", "web"), 443: ("https", "web"), 8080: ("http-alt", "web"),
    8443: ("https-alt", "web"), 8096: ("jellyfin", "media"),
    8920: ("jellyfin-https", "media"), 32400: ("plex", "media"),
    8008: ("emby", "media"), 3000: ("web-app", "web"),
    5432: ("postgresql", "database"), 3306: ("mysql", "database"),
    27017: ("mongodb", "database"), 6379: ("redis", "database"),
    22: ("ssh", "remote_access"), 3389: ("rdp", "remote_access"),
    53: ("dns", "network"), 3001: ("adguard-or-web-app", "security"),
    3002: ("adguard-or-web-app", "security"), 2375: ("docker-api", "containers"),
    2376: ("docker-api-tls", "containers"), 8006: ("proxmox", "virtualization"),
}
PROCESS_HINTS = {
    "jellyfin": ("Jellyfin", "jellyfin", "media"),
    "plex": ("Plex Media Server", "plex", "media"),
    "emby": ("Emby", "emby", "media"),
    "adguardhome": ("AdGuard Home", "adguard_home", "security"),
    "nginx": ("Nginx", "nginx", "web"),
    "apache2": ("Apache HTTP Server", "apache", "web"),
    "httpd": ("Apache HTTP Server", "apache", "web"),
    "caddy": ("Caddy", "caddy", "web"),
    "postgres": ("PostgreSQL", "postgresql", "database"),
    "mysqld": ("MySQL", "mysql", "database"),
    "mariadbd": ("MariaDB", "mariadb", "database"),
    "mongod": ("MongoDB", "mongodb", "database"),
    "redis-server": ("Redis", "redis", "database"),
    "dockerd": ("Docker Engine", "docker", "containers"),
    "containerd": ("containerd", "containerd", "containers"),
    "sshd": ("OpenSSH", "ssh", "remote_access"),
    "smbd": ("Samba", "samba", "storage"),
    "minio": ("MinIO", "minio", "storage"),
    "syncthing": ("Syncthing", "syncthing", "productivity"),
    "nextcloud": ("Nextcloud", "nextcloud", "productivity"),
    "pveproxy": ("Proxmox VE", "proxmox", "virtualization"),
}

def _utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

def _safe_text(value, limit=120):
    return str(value or "")[:limit]

def _service_identity(source, process_name, container_id, port, address):
    raw = "|".join((source, process_name or "", container_id or "", str(port), address or ""))
    return "svc_" + hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]

def _bind_scope(address):
    if address in ("0.0.0.0", "::", "*"):
        return "all_interfaces"
    if address in ("127.0.0.1", "::1"):
        return "loopback"
    return "specific"

def _identify(process_name, image="", name="", port=None):
    candidates = [str(process_name or "").lower(), str(image or "").lower(), str(name or "").lower()]
    for candidate in candidates:
        base = os.path.basename(candidate.split(":")[0])
        for key, value in PROCESS_HINTS.items():
            if key in base:
                return value[0], value[1], value[2], 0.96, "process_or_image_name"
    if port in PORT_HINTS:
        hint, category = PORT_HINTS[port]
        return "Unknown service", hint, category, 0.35, "well_known_port_only"
    return "Unknown service", "unknown", "other", 0.0, "listener_only"

class DiscoveryManager:
    def __init__(self, data_dir, container_provider=None):
        self.data_dir = data_dir
        self.state_path = os.path.join(data_dir, "service_discovery.json")
        self.container_provider = container_provider
        self.lock = threading.RLock()
        self.scan_thread = None
        self.last_manual_scan = 0.0
        self.state = {
            "schema_version": SCHEMA_VERSION,
            "enabled": True,
            "platform": platform.system().lower(),
            "collectors": {},
            "last_scan": None,
            "items": [],
            "history": [],
        }
        self._load()

    def _load(self):
        try:
            with open(self.state_path, encoding="utf-8") as handle:
                saved = json.load(handle)
            if isinstance(saved, dict) and saved.get("schema_version") == SCHEMA_VERSION:
                self.state.update(saved)
        except (OSError, ValueError, TypeError):
            pass

    def _save(self):
        os.makedirs(self.data_dir, exist_ok=True)
        temp_path = self.state_path + ".tmp"
        with open(temp_path, "w", encoding="utf-8") as handle:
            json.dump(self.state, handle, separators=(",", ":"))
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, self.state_path)

    def status(self):
        with self.lock:
            return {
                "schema_version": SCHEMA_VERSION,
                "enabled": True,
                "platform": platform.system().lower(),
                "collectors": self.state.get("collectors", {}),
                "last_scan": self.state.get("last_scan"),
                "service_count": len(self.state.get("items", [])),
            }

    def services(self):
        with self.lock:
            items = list(self.state.get("items", []))
            return {"schema_version": SCHEMA_VERSION, "items": items,
                    "count": len(items), "scan_id": (self.state.get("last_scan") or {}).get("scan_id"),
                    "cached": True}

    def scan_details(self, scan_id):
        with self.lock:
            last = self.state.get("last_scan") or {}
            if scan_id == last.get("scan_id"):
                return dict(last)
            for item in self.state.get("history", []):
                if item.get("scan_id") == scan_id:
                    return dict(item)
        return None

    def request_scan(self, force=False, internal=False):
        now = time.monotonic()
        with self.lock:
            last = self.state.get("last_scan") or {}
            if self.scan_thread and self.scan_thread.is_alive():
                return {"scan_id": last.get("scan_id"), "state": "running", "already_running": True}
            if not internal and now - self.last_manual_scan < MANUAL_SCAN_COOLDOWN:
                raise RuntimeError("A manual scan was recently started. Please wait before scanning again.")
            if not internal:
                self.last_manual_scan = now
            scan_id = "scan_" + uuid.uuid4().hex[:16]
            self.state["last_scan"] = {"scan_id": scan_id, "state": "queued",
                                       "started_at": _utc_now(), "completed_at": None,
                                       "services_found": len(self.state.get("items", []))}
            self._save()
            self.scan_thread = threading.Thread(target=self._run_scan, args=(scan_id,), daemon=True)
            self.scan_thread.start()
            return {"scan_id": scan_id, "state": "queued"}

    def _run_scan(self, scan_id):
        started = time.monotonic()
        started_at = _utc_now()
        collectors = {}
        discovered = []
        errors = []

        try:
            try:
                discovered.extend(self._host_socket_services(started))
                collectors["host_sockets"] = {"available": True, "last_error": None}
                collectors["processes"] = {"available": True, "last_error": None}
            except Exception as exc:
                collectors["host_sockets"] = {"available": False, "last_error": exc.__class__.__name__}
                collectors["processes"] = {"available": False, "last_error": exc.__class__.__name__}
                errors.append("host_sockets:" + exc.__class__.__name__)

            if self.container_provider:
                try:
                    container_data = self.container_provider()
                    container_items = container_data.get("items", []) if isinstance(container_data, dict) else []
                    discovered.extend(self._container_services(container_items))
                    collectors["docker"] = {"available": True, "last_error": None}
                except Exception as exc:
                    collectors["docker"] = {"available": False, "last_error": exc.__class__.__name__}
                    errors.append("docker:" + exc.__class__.__name__)
            else:
                collectors["docker"] = {"available": False, "last_error": "not_configured"}
        except Exception as exc:
            errors.append("scan:" + exc.__class__.__name__)

        # Deduplicate identical evidence records while retaining multiple endpoints.
        by_id = {}
        for item in discovered[:MAX_SERVICES]:
            current = by_id.get(item["id"])
            if current:
                current["endpoints"] = (current["endpoints"] + item["endpoints"])[:30]
                current["evidence"] = sorted(set(current["evidence"] + item["evidence"]))
                current["confidence"] = max(current["confidence"], item["confidence"])
            else:
                by_id[item["id"]] = item
        items = list(by_id.values())[:MAX_SERVICES]
        completed_at = _utc_now()
        result = {
            "scan_id": scan_id, "state": "completed", "started_at": started_at,
            "completed_at": completed_at, "duration_ms": round((time.monotonic() - started) * 1000),
            "services_found": len(items), "errors": errors[:10],
        }
        with self.lock:
            self.state["collectors"] = collectors
            self.state["items"] = items
            self.state["last_scan"] = result
            self.state["history"] = ([result] + self.state.get("history", []))[:20]
            self._save()

    def _host_socket_services(self, started):
        rows = psutil.net_connections(kind="inet")
        items = []
        for conn in rows:
            if time.monotonic() - started > MAX_SCAN_SECONDS:
                break
            if conn.status != psutil.CONN_LISTEN or not conn.laddr:
                continue
            local_address = conn.laddr
            address_value = getattr(local_address, "ip", None)
            port_value = getattr(local_address, "port", None)
            if address_value is None or port_value is None:
                address_value, port_value = local_address[0], local_address[1]
            address = _safe_text(address_value, 64)
            port = int(port_value)
            protocol = "tcp" if conn.type == 1 else "udp"
            pid = conn.pid
            process_name = ""
            if pid:
                try:
                    process_name = psutil.Process(pid).name()
                except (psutil.Error, OSError):
                    pass
            display, service_type, category, confidence, evidence = _identify(process_name, port=port)
            items.append({
                "id": _service_identity("host_socket", process_name, None, port, address),
                "name": display if display != "Unknown service" else (_safe_text(process_name) or "Unknown service"),
                "service_type": service_type, "category": category, "source": ["host_socket", "process"] if pid else ["host_socket"],
                "discovery_state": "identified" if confidence >= 0.8 else ("unknown" if confidence == 0 else "discovered"),
                "runtime_state": "running" if pid else "unknown", "health_state": "not_checked",
                "configuration_state": "unconfigured", "confidence": confidence,
                "endpoints": [{"protocol": protocol, "port": port, "bind_scope": _bind_scope(address),
                               "address": address, "url": None}],
                "process": {"name": _safe_text(process_name), "pid": pid} if pid else None,
                "container": None, "evidence": [evidence] + (["owning_pid"] if pid else []),
                "first_seen": _utc_now(), "last_seen": _utc_now(), "last_checked": None,
            })
        return items

    def _container_services(self, containers):
        items = []
        for container in containers[:100]:
            name = _safe_text(container.get("name"), 120)
            image = _safe_text(container.get("image"), 160)
            container_id = _safe_text(container.get("id"), 64)
            state = _safe_text(container.get("state"), 32).lower()
            for port in (container.get("ports") or [])[:30]:
                number = port.get("private_port") or port.get("public_port")
                if not isinstance(number, int):
                    continue
                display, service_type, category, confidence, evidence = _identify("", image, name, number)
                items.append({
                    "id": _service_identity("container", image, container_id, number, ""),
                    "name": display if display != "Unknown service" else (name or "Unknown container service"),
                    "service_type": service_type, "category": category,
                    "source": ["docker_container"], "discovery_state": "identified" if confidence >= 0.8 else ("unknown" if confidence == 0 else "discovered"),
                    "runtime_state": "running" if state == "running" else ("stopped" if state else "unknown"),
                    "health_state": (container.get("health_state") if container.get("health_state") in
                                     ("healthy", "unhealthy", "starting") else "not_checked"),
                    "configuration_state": "unconfigured",
                    "confidence": confidence,
                    "endpoints": [{"protocol": _safe_text(port.get("type") or "tcp", 8),
                                   "port": number, "bind_scope": "lan" if port.get("public_port") else "container",
                                   "address": None, "url": None}],
                    "process": None, "container": {"id": container_id[:12], "name": name, "image": image},
                    "evidence": ["container_metadata", evidence], "first_seen": _utc_now(),
                    "last_seen": _utc_now(), "last_checked": None,
                })
        return items
