"""Examples at the boundaries of the four version orders."""

import unittest

from common import ApiError, ECOSYSTEMS, version_id, version_key


class VersionTests(unittest.TestCase):
    def assert_order(self, ecosystem, *versions):
        keys = [version_key(v, ecosystem) for v in versions]
        self.assertEqual(len(set(keys)), len(versions))
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len({version_id(v, ecosystem) for v in versions}), len(versions))

    def assert_aliases(self, ecosystem, *versions):
        self.assertEqual(len({version_key(v, ecosystem) for v in versions}), 1)
        self.assertEqual(len({version_id(v, ecosystem) for v in versions}), 1)

    def test_plain(self):
        self.assertEqual(version_key("0.1.2"), (0, 1, 2))
        self.assert_order("plain", "0.0.0", "0.0.999999999", "0.1.0", "1.9.0", "1.10.0")

    def test_wren(self):
        self.assert_order("wren", "1.0.0--", "1.0.0-000x", "1.0.0-Z", "1.0.0-a",
                          "1.0.0-a.x", "1.0.0-a.2", "1.0.0-a.10", "1.0.0-0",
                          "1.0.0-1", "1.0.0-1.0", "1.0.0", "1.0.1-alpha")
        self.assert_aliases("wren", "1.2.3-a", "1.2.3-a+00000000000", "1.2.3-a+x.y--")
        self.assert_aliases("wren", "1.2.3", "1.2.3+" + "x" * 58)

    def test_heron(self):
        self.assert_order("heron", "0.dev0", "0.dev10", "0a1", "0b0", "0rc9", "0",
                          "0.post1", "0.post10", "0.0.0.0.1", "999999999", "1!0.dev0")
        self.assert_aliases("heron", "0!3.1.0.0.0rc2", "3.1rc2", "3.1.0rc2")
        self.assert_aliases("heron", "0", "0!0.0", "0.0.0.0.0")

    def test_crane(self):
        self.assert_order("crane", "1~~", "1~", "1~a", "1-~", "1", "1-01", "1-A",
                          "1-.", "1-+", "1A", "1a~", "1a0~", "1a", "1a0b", "1a1",
                          "1aa", "1.", "1+", "2", "10", "1:0")
        self.assert_aliases("crane", "1", "01-0", "0:000000001-000000000")
        self.assert_aliases("crane", "2:0.9~rc1-A", "2:00.09~rc01-A0", "2:0.9~rc1-A00")
        self.assert_aliases("crane", "1a", "1a0", "1a00-0")
        self.assert_order("crane", "1.0~beta2-99", "1.0~beta10-1", "1.0", "1.0+dfsg.1")

    def test_validation(self):
        invalid = {
            "plain": ["1", "1.0", "00.1.2", "1.0.0a", "1.0.0+build", "1.0.0.1"],
            "wren": ["1.0", "1.0.0-", "1.0.0+", "1.0.0-1..x", "1.0.0-01",
                     "1.0.0-1000000000", "1.0.0-rc_1", "1.0.0+x.", "1.0.0+x+y",
                     "1.0.0+" + "a" * 59],
            "heron": ["01", "01!2", "1.2.3.4.5.6", "1rc", "1a01", "1.rc1", "1.dev01",
                      "1RC1", "1b2.post1", "1.post1.dev1", "1!1!1"],
            "crane": ["~1", "+2", "01:2", "1:2:3", "1-", "1-a-b", "1_2", "1-0000000000",
                      "1x1234567890", "1" + "a" * 64],
        }
        self.assertEqual(set(ECOSYSTEMS), set(invalid))
        for eco, versions in invalid.items():
            for version in versions + [None, False, 1, [], {}, "", "1.0.0\n", " 1.0.0",
                                       "1.0.0 ", "1.0.\u0662", "1000000000.0.0"]:
                with self.subTest(ecosystem=eco, version=version):
                    with self.assertRaises(ApiError) as err:
                        version_key(version, eco)
                    self.assertEqual((err.exception.status, err.exception.code),
                                     (422, "validation_failed"))
        for eco in (None, "Plain", [], {}, True, "other"):
            with self.assertRaises(ApiError):
                version_id("1.0.0", eco)


if __name__ == "__main__":
    unittest.main()
