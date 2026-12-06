import os
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

import service_discovery


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.manager = service_discovery.DiscoveryManager(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_process_name_identifies_service(self):
        result = service_discovery._identify("jellyfin", port=12345)
        self.assertEqual(result[0], "Jellyfin")
        self.assertEqual(result[1], "jellyfin")
        self.assertGreaterEqual(result[3], 0.8)

    def test_port_alone_does_not_claim_identity_or_health(self):
        row = SimpleNamespace(
            status="LISTEN", laddr=SimpleNamespace(ip="0.0.0.0", port=8096),
            type=1, pid=None,
        )
        with patch.object(service_discovery.psutil, "net_connections", return_value=[row]):
            items = self.manager._host_socket_services(__import__("time").monotonic())
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["discovery_state"], "discovered")
        self.assertEqual(items[0]["health_state"], "not_checked")
        self.assertEqual(items[0]["configuration_state"], "unconfigured")
        self.assertEqual(items[0]["confidence"], 0.35)

    def test_container_services_are_reported_without_exposing_environment(self):
        containers = [{
            "id": "0123456789abcdef", "name": "jellyfin",
            "image": "jellyfin/jellyfin:latest", "state": "running",
            "ports": [{"private_port": 8096, "public_port": 8096, "type": "tcp"}],
            "environment": {"TOKEN": "must-not-leak"},
        }]
        items = self.manager._container_services(containers)
        self.assertEqual(items[0]["name"], "Jellyfin")
        self.assertEqual(items[0]["runtime_state"], "running")
        self.assertEqual(items[0]["health_state"], "not_checked")
        self.assertNotIn("environment", items[0])
        self.assertNotIn("TOKEN", str(items[0]))

    def test_container_health_is_preserved_when_reported(self):
        containers = [{
            "id": "0123456789abcdef", "name": "jellyfin",
            "image": "jellyfin/jellyfin:latest", "state": "running",
            "health_state": "unhealthy", "ports": [{"private_port": 8096, "type": "tcp"}],
        }]
        items = self.manager._container_services(containers)
        self.assertEqual(items[0]["health_state"], "unhealthy")

    def test_status_and_service_response_schema(self):
        status = self.manager.status()
        services = self.manager.services()
        self.assertEqual(status["platform"], service_discovery.platform.system().lower())
        self.assertEqual(services["schema_version"], 1)
        self.assertEqual(services["items"], [])
        self.assertTrue(services["cached"])

    def test_persisted_state_is_private_and_reloaded(self):
        self.manager.state["items"] = [{"id": "svc_test"}]
        self.manager._save()
        mode = os.stat(self.manager.state_path).st_mode & 0o777
        self.assertEqual(mode, 0o600)
        reloaded = service_discovery.DiscoveryManager(self.temp.name)
        self.assertEqual(reloaded.services()["count"], 1)


if __name__ == "__main__":
    unittest.main()
