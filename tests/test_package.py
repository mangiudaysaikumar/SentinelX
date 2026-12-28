import unittest

import sentinelx


class PackageSmokeTest(unittest.TestCase):
    def test_package_version_is_available(self) -> None:
        self.assertEqual(sentinelx.__version__, "0.1.0")


if __name__ == "__main__":
    unittest.main()