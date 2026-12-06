import unittest

import docker_readonly


class DockerReadonlyTests(unittest.TestCase):
    def test_engine_status_summarizes_counts(self):
        def request(path):
            self.assertEqual(path, "/version")
            return {"Version": "27.0.1", "ApiVersion": "1.47", "Os": "linux",
                    "Arch": "x86_64", "Platform": {"Name": "Docker Engine"}}

        result = docker_readonly.engine_status(request, lambda: {"items": [
            {"state": "running"}, {"state": "exited"}, {"state": "running"},
        ]})
        self.assertTrue(result["available"])
        self.assertEqual(result["running_count"], 2)
        self.assertEqual(result["stopped_count"], 1)
        self.assertEqual(result["api_version"], "1.47")

    def test_engine_status_reports_missing_engine_without_failing(self):
        def missing(_path):
            raise FileNotFoundError("not configured")
        result = docker_readonly.engine_status(missing, lambda: {"items": []})
        self.assertFalse(result["available"])
        self.assertEqual(result["error_code"], "not_configured")

    def test_container_details_allowlists_metadata_and_redacts_secrets(self):
        inspect = {
            "Id": "a" * 64, "Name": "/media", "Created": "2026-12-06T00:00:00Z",
            "Config": {
                "Image": "example/media:latest",
                "Env": ["API_KEY=secret-value"],
                "Cmd": ["run", "--password", "secret-value"],
                "Labels": {"com.docker.compose.project": "media", "private.token": "secret-value"},
            },
            "State": {"Running": True, "Status": "running",
                      "ExitCode": 0, "Health": {"Status": "healthy"},
                      "StartedAt": "2026-12-06T00:00:00Z"},
            "RestartCount": 2,
            "NetworkSettings": {
                "Ports": {"8096/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8096"}]},
                "Networks": {"bridge": {}, "media-net": {}},
            },
            "Mounts": [{"Source": "/private/path", "Destination": "/config"}],\n            "RestartCount": 2,
        }
        result = docker_readonly.container_details("a" * 64, lambda _path: inspect)
        self.assertEqual(result["runtime_state"], "running")
        self.assertEqual(result["health_state"], "healthy")
        self.assertEqual(result["restart_count"], 2)
        self.assertEqual(result["ports"][0]["host_port"], "8096")
        self.assertEqual(result["compose_labels"], {"com.docker.compose.project": "media"})
        self.assertNotIn("Env", str(result))
        self.assertNotIn("secret-value", str(result))
        self.assertNotIn("/private/path", str(result))
        self.assertNotIn("Cmd", result)
        self.assertNotIn("Mounts", result)

    def test_container_id_is_validated_before_request(self):
        called = []
        with self.assertRaises(ValueError):
            docker_readonly.container_details("../../etc/passwd", lambda path: called.append(path))
        self.assertEqual(called, [])


if __name__ == "__main__":
    unittest.main()
