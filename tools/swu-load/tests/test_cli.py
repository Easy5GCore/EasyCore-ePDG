import importlib.machinery
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
path = os.path.join(HERE, "..", "swu-load")
loader = importlib.machinery.SourceFileLoader("swu_load_cli", path)
spec = importlib.util.spec_from_loader("swu_load_cli", loader)
cli = importlib.util.module_from_spec(spec)
loader.exec_module(cli)


class T(unittest.TestCase):
    def test_percentile(self):
        v = [1, 2, 3, 4, 5]
        self.assertEqual(cli.percentile(v, 50), 3)
        self.assertEqual(cli.percentile(v, 0), 1)
        self.assertEqual(cli.percentile(v, 100), 5)
        self.assertAlmostEqual(cli.percentile(v, 90), 4.6)
        self.assertEqual(cli.percentile([7], 99), 7)

    def test_plmn(self):
        self.assertEqual(cli.plmn_parts("00101"), ("001", "001"))
        self.assertEqual(cli.plmn_parts("310260"), ("310", "260"))
        self.assertEqual(cli.plmn_parts("00101", "001", "01"), ("001", "001"))

    def test_mask(self):
        self.assertEqual(cli.mask("001010000000042"), "***0042")

    def test_report(self):
        ev = [
            {"ts": 10, "ue": "ue01", "ev": "down", "cause": "reactivation", "addr": "192.0.2.1"},
            {"ts": 11, "ue": "ue01", "ev": "up", "initial": False, "cause": "reactivation", "reconnect_s": 1.0, "addr": "192.0.2.1"},
            {"ts": 12, "ue": "ue02", "ev": "down", "cause": "dpd", "addr": "192.0.2.1"},
            {"ts": 20, "ue": "ue02", "ev": "up", "initial": False, "cause": "dpd", "reconnect_s": 8.0, "addr": "192.0.2.2"},
            {"ts": 1, "ue": "ue01", "ev": "up", "initial": True, "connect_s": 2.0, "addr": "192.0.2.1"},
        ]
        r = cli.build_report(0, ev)
        self.assertEqual(r["drops"], 2)
        self.assertEqual(r["reestablished"], 2)
        self.assertEqual(r["reconnect_s"]["max"], 8.0)
        self.assertEqual(r["by_cause"]["dpd"]["n"], 1)
        self.assertEqual(r["window_s"], 10)


if __name__ == "__main__":
    unittest.main()
