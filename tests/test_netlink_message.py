"""Decode the actual update sent by the server's distro pyroute2 package."""

import base64
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files"))


class UpdateMessageTests(unittest.TestCase):
    def test_wire_format_contains_update_only_and_never_contains_a_psk(self):
        try:
            from wireguard_update_only import update_message
        except ModuleNotFoundError as error:
            if error.name == "pyroute2" and __name__ != "__main__":
                self.skipTest("Exercised by the native Debian integration image")
            raise
        public = base64.b64encode(bytes(range(32))).decode()
        for endpoint in ("192.0.2.1:51820", "[2001:db8::1]:51820"):
            message = update_message({"publickey": [public], "allowedips": ["10.0.0.0/24,::1/128"],
                                      "endpoint": [endpoint], "persistentkeepalive": ["25"]})
            message.encode()
            decoded = type(message)(data=message.data)
            decoded.decode()
            self.assertEqual(decoded.get_attr("WGDEVICE_A_IFNAME"), "wg0")
            peer, = decoded.get_attr("WGDEVICE_A_PEERS")
            self.assertEqual(peer.get_attr("WGPEER_A_FLAGS"), 6)
            self.assertEqual(peer.get_attr("WGPEER_A_PUBLIC_KEY"), public.encode())
            self.assertIsNone(peer.get_attr("WGPEER_A_PRESHARED_KEY"))
            self.assertEqual(peer.get_attr("WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL"), 25)
            self.assertEqual(peer.get_attr("WGPEER_A_ENDPOINT")["port"], 51820)
            self.assertEqual([entry["addr"] for entry in peer.get_attr("WGPEER_A_ALLOWEDIPS")], ["10.0.0.0/24", "::1/128"])


if __name__ == "__main__":
    unittest.main()
