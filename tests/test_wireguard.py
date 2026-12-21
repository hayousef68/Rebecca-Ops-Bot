import copy
import unittest

from rebecca_bot import wireguard as wg

NOTE = """
[Interface]
PrivateKey = N2iixQVT2JJ2ZU6cJdh6xPAxEOjVDClRfG6FoyKu1YU=
Address = 10.66.66.2/32, fd42:42:42::2/128
MTU = 1380

[Peer]
PublicKey = xljxwrWMqAa6BELLddZp6+mqSH4jaeVjfZ19v6BlcK8=
PresharedKey = qYsbMxqA53l6Edhsb/AaCQ2ocROk0+01bwcjXD91I7I=
Endpoint = wg.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"""


class WireGuardTests(unittest.TestCase):
    def test_parse_valid(self):
        note = wg.parse_wireguard_note(NOTE)
        self.assertEqual(note["private_key"], "N2iixQVT2JJ2ZU6cJdh6xPAxEOjVDClRfG6FoyKu1YU=")
        self.assertEqual(note["addresses"], ["10.66.66.2/32", "fd42:42:42::2/128"])
        self.assertEqual(note["mtu"], 1380)
        self.assertEqual(len(note["peers"]), 1)
        peer = note["peers"][0]
        self.assertEqual(peer["endpoint"], "wg.example.com:51820")
        self.assertEqual(peer["keepAlive"], 25)
        self.assertEqual(peer["preSharedKey"], "qYsbMxqA53l6Edhsb/AaCQ2ocROk0+01bwcjXD91I7I=")

    def test_reject_address_as_key(self):
        bad = NOTE.replace("N2iixQVT2JJ2ZU6cJdh6xPAxEOjVDClRfG6FoyKu1YU=", "100.108.111.60/32")
        with self.assertRaises(wg.WireGuardNoteError):
            wg.parse_wireguard_note(bad)

    def test_reject_missing_peer(self):
        with self.assertRaises(wg.WireGuardNoteError):
            wg.parse_wireguard_note("[Interface]\nPrivateKey = N2iixQVT2JJ2ZU6cJdh6xPAxEOjVDClRfG6FoyKu1YU=\nAddress = 10.0.0.2/32\n")

    def test_reject_bad_endpoint(self):
        bad = NOTE.replace("wg.example.com:51820", "wg.example.com")
        with self.assertRaises(wg.WireGuardNoteError):
            wg.parse_wireguard_note(bad)

    def test_build_outbound(self):
        note = wg.parse_wireguard_note(NOTE)
        ob = wg.build_wireguard_outbound(note, "wg_1212")
        self.assertEqual(ob["protocol"], "wireguard")
        self.assertEqual(ob["tag"], "wg_1212")
        s = ob["settings"]
        self.assertEqual(s["secretKey"], note["private_key"])
        self.assertEqual(s["address"], note["addresses"])
        self.assertEqual(s["mtu"], 1380)
        self.assertEqual(s["peers"][0]["publicKey"], note["peers"][0]["publicKey"])
        self.assertEqual(s["peers"][0]["endpoint"], "wg.example.com:51820")

    def test_upsert_outbound(self):
        cfg = {"outbounds": [{"tag": "DIRECT", "protocol": "freedom"}, {"tag": "wg_1212", "protocol": "wireguard", "settings": {}}]}
        ob = wg.build_wireguard_outbound(wg.parse_wireguard_note(NOTE), "wg_1212")
        self.assertEqual(wg.upsert_outbound(cfg, ob), "replaced")
        self.assertEqual(len(cfg["outbounds"]), 2)
        self.assertEqual(cfg["outbounds"][1]["settings"]["secretKey"], ob["settings"]["secretKey"])

    def test_upsert_routing_rule_replaces_old_and_keeps_others(self):
        cfg = {
            "outbounds": [{"tag": "DIRECT"}, {"tag": "old"}, {"tag": "new"}],
            "inbounds": [{"tag": "xttps-1212", "port": 1212}, {"tag": "xttps-1216", "port": 1216}],
            "routing": {
                "rules": [
                    {"type": "field", "protocol": ["bittorrent"], "outboundTag": "BLOCK"},
                    {"type": "field", "inboundTag": ["xttps-1212", "xttps-1216"], "outboundTag": "old"},
                    {"type": "field", "inboundTag": ["3131"], "outboundTag": "old"},
                ]
            },
        }
        wg.upsert_routing_rule(cfg, ["xttps-1212"], "new")
        rules = cfg["routing"]["rules"]
        self.assertEqual(rules[1]["inboundTag"], ["xttps-1216"])
        self.assertEqual(rules[2]["inboundTag"], ["3131"])
        self.assertEqual(rules[3]["inboundTag"], ["xttps-1212"])
        self.assertEqual(rules[3]["outboundTag"], "new")
        self.assertEqual(wg.route_for_inbound(cfg, "xttps-1212"), "new")

    def test_upsert_routing_inserts_before_catch_all(self):
        cfg = {
            "outbounds": [{"tag": "DIRECT"}, {"tag": "new"}],
            "routing": {"rules": [{"type": "field", "outboundTag": "DIRECT"}]},
        }
        wg.upsert_routing_rule(cfg, ["xttps-1212"], "new")
        self.assertEqual(cfg["routing"]["rules"][0]["outboundTag"], "new")
        self.assertEqual(cfg["routing"]["rules"][1]["outboundTag"], "DIRECT")

    def test_config_link_issues(self):
        cfg = {
            "inbounds": [{"tag": "a", "port": 1}],
            "outbounds": [
                {"tag": "DIRECT", "protocol": "freedom"},
                {"tag": "wg", "protocol": "wireguard", "settings": {"secretKey": "100.108.111.60/32", "peers": [{"publicKey": "xljxwrWMqAa6BELLddZp6+mqSH4jaeVjfZ19v6BlcK8=", "endpoint": "x:1"}]}},
            ],
            "routing": {"rules": [{"type": "field", "inboundTag": ["a"], "outboundTag": "missing"}]},
        }
        issues = wg.config_link_issues(cfg)
        self.assertTrue(any("secretKey" in i for i in issues))
        self.assertTrue(any("missing outbound" in i for i in issues))


if __name__ == "__main__":
    unittest.main()
