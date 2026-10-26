"""Pure offline policy tests. No external dependencies, admin or network calls."""
import unittest
from policy_sim import OfflinePolicy, Attempt, Decision, TEST_PATHS

class PolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = OfflinePolicy.from_paths(TEST_PATHS)

    def check(self, path, host, port, expected, protocol="tcp", proxy_verified=True):
        result = self.policy.evaluate(Attempt(path, host, port, protocol), proxy_verified=proxy_verified)
        self.assertEqual(expected, result.decision, result.reason)

    def test_desktop_proxy(self): self.check(TEST_PATHS[0], "127.0.0.1", 7898, Decision.ALLOW_PROXY)
    def test_code_proxy(self): self.check(TEST_PATHS[2], "127.0.0.1", 7898, Decision.ALLOW_PROXY)
    def test_npm_proxy(self): self.check(TEST_PATHS[3], "127.0.0.1", 7898, Decision.ALLOW_PROXY)
    def test_cowork_proxy(self): self.check(TEST_PATHS[1], "127.0.0.1", 7898, Decision.ALLOW_PROXY)
    def test_public_ipv4(self): self.check(TEST_PATHS[0], "1.1.1.1", 443, Decision.BLOCK)
    def test_public_ipv6(self): self.check(TEST_PATHS[0], "2606:4700:4700::1111", 443, Decision.BLOCK)
    def test_fake_ipv4(self): self.check(TEST_PATHS[0], "198.18.0.44", 443, Decision.BLOCK)
    def test_documentation_ipv6(self): self.check(TEST_PATHS[0], "2001:2::e", 443, Decision.BLOCK)
    def test_other_local_proxy(self): self.check(TEST_PATHS[0], "127.0.0.1", 7897, Decision.BLOCK)
    def test_ipv6_loopback(self): self.check(TEST_PATHS[0], "::1", 7898, Decision.BLOCK)
    def test_udp(self): self.check(TEST_PATHS[0], "127.0.0.1", 7898, Decision.BLOCK, protocol="udp")
    def test_dns(self): self.check(TEST_PATHS[0], "8.8.8.8", 53, Decision.BLOCK, protocol="udp")
    def test_unverified_proxy(self): self.check(TEST_PATHS[0], "127.0.0.1", 7898, Decision.BLOCK, proxy_verified=False)
    def test_unknown_app(self): self.check(r"C:\Program Files\Other\other.exe", "1.1.1.1", 443, Decision.OUT_OF_SCOPE)
    def test_updated_path(self): self.check(TEST_PATHS[0].replace("3.6556.2.0", "3.9999.1.0"), "1.1.1.1", 443, Decision.OUT_OF_SCOPE)
    def test_child_process(self): self.check(r"C:\Program Files\Git\cmd\git.exe", "1.1.1.1", 443, Decision.OUT_OF_SCOPE)
    def test_wsl_linux_binary(self):
        self.assertEqual(Decision.OUT_OF_SCOPE, self.policy.evaluate(Attempt("/usr/bin/curl", "1.1.1.1", 443)).decision)
    def test_case_insensitive_windows_paths(self): self.check(TEST_PATHS[0].upper(), "127.0.0.1", 7898, Decision.ALLOW_PROXY)
    def test_hostname_denied(self): self.check(TEST_PATHS[0], "example.com", 443, Decision.BLOCK)
    def test_unknown_protocol(self): self.check(TEST_PATHS[0], "127.0.0.1", 7898, Decision.BLOCK, protocol="icmp")
    def test_empty_inventory_rejected(self):
        with self.assertRaises(ValueError): OfflinePolicy.from_paths([])

if __name__ == "__main__":
    unittest.main(verbosity=2)
