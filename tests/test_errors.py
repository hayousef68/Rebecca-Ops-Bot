import unittest

from rebecca_bot import errors


class ErrorClassificationTests(unittest.TestCase):
    def test_wireguard_key_error(self):
        res = errors.classify_line("runtime topology apply failed, restarting Xray: invalid WireGuard secret key")
        self.assertIsNotNone(res)
        self.assertEqual(res[0], "invalid_wireguard_key")
        self.assertEqual(res[3], "wg_repair")

    def test_handler_not_found(self):
        res = errors.classify_line("rpc error: failed to remove user: handler not found: Xhttp-7755")
        self.assertEqual(res[0], "handler_not_found")

    def test_tunnel_handshake(self):
        res = errors.classify_line("l3: handshake did not complete: l3: 198.51.100.10:9163 did not answer in 6 attempts")
        self.assertEqual(res[0], "tunnel_handshake")

    def test_health_sweep_ignored(self):
        self.assertIsNone(errors.classify_line("[Node] INFO node health sweep checked=2 failed=0 duration=50ms"))

    def test_tls_handshake_noise_ignored(self):
        self.assertIsNone(errors.classify_line("http: TLS handshake error from 10.10.0.1:43092: EOF"))

    def test_telegram_network(self):
        res = errors.classify_line("telegram.error.NetworkError: httpx.ReadError:")
        self.assertEqual(res[0], "panel_telegram_network")


if __name__ == "__main__":
    unittest.main()
