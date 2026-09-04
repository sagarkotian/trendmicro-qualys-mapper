import unittest

from tmq_mapper.clients import ACTIVE_STATUSES, DSMClient, QualysClient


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

    def test_insecure_setting_is_applied_to_session(self) -> None:
        with DSMClient("https://dsm.example", "key", "v1", 30, False) as client:
            self.assertIs(client.verify, False)
            self.assertIs(client.session.verify, False)

    def test_ca_bundle_is_applied_to_session(self) -> None:
        with DSMClient(
            "https://dsm.example", "key", "v1", 30, "C:/certs/internal-ca.pem"
        ) as client:
            self.assertEqual(client.session.verify, "C:/certs/internal-ca.pem")


if __name__ == "__main__":
    unittest.main()

