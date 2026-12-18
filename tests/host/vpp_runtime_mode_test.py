#!/usr/bin/env python3
"""Exercise the VPP packet graph's process mode getters as compiled C."""

import os
import unittest
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.platform.prebuilt import fixture


class VppRuntimeModeTest(unittest.TestCase):
    def test_process_modes_and_packet_getters(self):
        cases = (
            ("root", "1", "1", 0, 0),
            ("vpn", "1", None, 1, 1),
            ("vpn", None, "1", 0, 1),
            ("vpn", "1", "1", 1, 1),
            ("vpn", "0", "0", 0, 0),
            ("vpn", "true", "true", 0, 0),
            ("invalid", "1", "1", 0, 0),
            (None, "1", "1", 0, 0),
        )
        binary = fixture("vpp-runtime-mode")
        for profile, product, validation, expected_product, expected_enabled in cases:
            with self.subTest(profile=profile, product=product, validation=validation):
                env = os.environ.copy()
                for key, value in (("SAKAMOTO_RUNTIME_PROFILE", profile),
                                   ("SAKAMOTO_PRODUCT_VPN_PRODUCT", product),
                                   ("SAKAMOTO_PRODUCT_VPN_GRAPH_VALIDATION", validation)):
                    if value is None:
                        env.pop(key, None)
                    else:
                        env[key] = value
                subprocess.run([str(binary), str(expected_product),
                                str(expected_enabled)], env=env,
                               check=True, capture_output=True, text=True)


if __name__ == "__main__":
    unittest.main()
