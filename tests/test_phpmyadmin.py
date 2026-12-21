import unittest

from rebecca_bot import phpmyadmin


class PhpMyAdminTests(unittest.TestCase):
    def test_disabled_reports_info(self):
        data = {
            "ok": True,
            "enabled": False,
            "port": 8080,
            "gateway_port": 2096,
            "path": "/phpmyadmin/",
            "services": {},
            "gateway_listeners": [],
            "files": {},
            "http": {"available": False},
        }
        items = phpmyadmin.findings(data)
        self.assertEqual([x["code"] for x in items], ["phpmyadmin_disabled"])
        self.assertEqual(items[0]["severity"], "info")

    def test_healthy_probe_only_reports_port_metadata_info(self):
        data = {
            "ok": True,
            "enabled": True,
            "port": 8080,
            "gateway_port": 2096,
            "path": "/phpmyadmin/",
            "services": {"mysql": "active", "php8.3-fpm": "active", "rebecca-server": "active"},
            "gateway_listeners": [{"port": 2096, "process": "rebecca-server", "pid": 123, "unit": "rebecca-server.service"}],
            "files": {"index_php": True, "fpm_sockets": ["/run/php/php8.3-fpm.sock"], "fpm_tcp_9000": False},
            "http": {"available": True, "local": {"code": "401", "error": ""}, "public": {"code": "401", "error": ""}},
            "warnings": [],
        }
        items = phpmyadmin.findings(data)
        self.assertEqual([x["code"] for x in items], ["phpmyadmin_port_metadata"])
        self.assertEqual(items[0]["severity"], "info")
        self.assertFalse([x for x in items if x["severity"] in ("warn", "critical")])

    def test_down_services_and_gateway_are_reported(self):
        data = {
            "ok": True,
            "enabled": True,
            "port": 8080,
            "gateway_port": 2096,
            "path": "phpmyadmin",
            "services": {"mysql": "inactive", "php8.3-fpm": "failed", "rebecca-server": "inactive"},
            "gateway_listeners": [],
            "files": {"index_php": False, "fpm_sockets": [], "fpm_tcp_9000": False},
            "http": {"available": True, "local": {"code": "000", "error": "connection refused"}, "public": {}},
            "warnings": [],
        }
        codes = {x["code"] for x in phpmyadmin.findings(data)}
        self.assertIn("phpmyadmin_path_invalid", codes)
        self.assertIn("phpmyadmin_gateway_not_listening", codes)
        self.assertIn("phpmyadmin_runtime_files_missing", codes)
        self.assertIn("phpmyadmin_db_not_active", codes)
        self.assertIn("phpmyadmin_php_not_active", codes)
        self.assertIn("phpmyadmin_rebecca_not_active", codes)
        self.assertIn("phpmyadmin_local_unreachable", codes)

    def test_public_http_error_is_critical(self):
        data = {
            "ok": True,
            "enabled": True,
            "port": 8080,
            "gateway_port": 2096,
            "path": "/phpmyadmin/",
            "services": {"mysql": "active", "php8.3-fpm": "active", "rebecca-server": "active"},
            "gateway_listeners": [{"port": 2096, "process": "rebecca-server", "pid": 1, "unit": "rebecca-server.service"}],
            "files": {"index_php": True, "fpm_sockets": ["/run/php/php8.3-fpm.sock"], "fpm_tcp_9000": False},
            "http": {"available": True, "local": {"code": "401", "error": ""}, "public": {"code": "502", "error": ""}},
            "warnings": [],
        }
        items = {x["code"]: x for x in phpmyadmin.findings(data)}
        self.assertEqual(items["phpmyadmin_public_http_error"]["severity"], "critical")

    def test_sanitize_url_hides_credentials_and_query(self):
        url = "https://admin:s3cret@example.com:2096/api/settings?token=abc123"
        self.assertEqual(
            phpmyadmin.sanitize_url(url),
            "https://example.com:2096/api/settings",
        )

    def test_probe_failure_is_reported(self):
        items = phpmyadmin.findings({"ok": False, "error": "SSH failed"})
        self.assertEqual(items[0]["code"], "phpmyadmin_probe_failed")
        self.assertEqual(items[0]["severity"], "warn")


if __name__ == "__main__":
    unittest.main()
