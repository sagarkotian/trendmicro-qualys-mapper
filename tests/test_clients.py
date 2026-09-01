import unittest

from tmq_mapper.clients import ACTIVE_STATUSES, QualysClient


class ClientTests(unittest.TestCase):
    def test_active_statuses_exclude_fixed(self) -> None:
        self.assertNotIn("Fixed", ACTIVE_STATUSES)

    def test_pagination_rejects_other_hosts_and_ports(self) -> None:
        with QualysClient(
            "https://qualys.example:443",
            "user",
            "password",
            30,
            True,
        ) as client:
            self.assertEqual(
                client._validate_next_url("https://qualys.example:443/api/next?page=2"),
                "https://qualys.example:443/api/next?page=2",
            )
            with self.assertRaisesRegex(RuntimeError, "untrusted"):
                client._validate_next_url("https://attacker.example/api/next")
            with self.assertRaisesRegex(RuntimeError, "untrusted"):
                client._validate_next_url("https://qualys.example:444/api/next")


if __name__ == "__main__":
    unittest.main()

