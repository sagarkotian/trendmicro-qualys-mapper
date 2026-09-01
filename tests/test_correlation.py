import tempfile
import unittest
from pathlib import Path

from tmq_mapper.cache import KnowledgeBase
from tmq_mapper.core import correlate
from tmq_mapper.utils import ProgressBar


class FakeQualys:
    def __init__(self) -> None:
        self.calls = 0

    def detections(self, ips: list[str]) -> list[dict[str, str]]:
        self.calls += 1
        return [
            {
                "ip": ips[0],
                "qid": "100",
                "status": "Active",
                "port": "443",
                "protocol": "tcp",
            }
        ]


class CorrelationTests(unittest.TestCase):
    def test_zero_hour_cache_still_uses_freshly_fetched_data(self) -> None:
        trend = [
            {
                "IP Address": "10.0.0.1",
                "Hostname": "server",
                "Rule ID": "7",
                "CVE": "CVE-2026-1234",
                "Name": "rule",
                "Application Type": "app",
                "Priority": "high",
                "Severity": "critical",
                "Mode": "Prevent",
                "Type": "vulnerability",
                "CVSS Score": "9.8",
                "Last Updated": "today",
            }
        ]
        with (
            tempfile.TemporaryDirectory() as directory,
            KnowledgeBase(Path(directory) / "kb.sqlite") as kb,
        ):
            kb.db.execute("INSERT INTO qid VALUES('100','finding','5','')")
            kb.db.execute("INSERT INTO qid_cve VALUES('100','CVE-2026-1234')")
            kb.db.commit()
            client = FakeQualys()
            rows = correlate(
                client,  # type: ignore[arg-type]
                kb,
                trend,
                "source-a",
                0,
                25,
                ProgressBar(enabled=False),
            )
            self.assertEqual(client.calls, 1)
            self.assertEqual(rows[0]["Correlation Status"], "Present in Both")
            self.assertEqual(rows[0]["QID"], "100")


if __name__ == "__main__":
    unittest.main()

