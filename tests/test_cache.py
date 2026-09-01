import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from tmq_mapper.cache import KnowledgeBase
from tmq_mapper.utils import ProgressBar


class CacheTests(unittest.TestCase):
    def test_cache_is_scoped_to_source(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            KnowledgeBase(Path(directory) / "kb.sqlite") as kb,
        ):
            kb.db.execute(
                "INSERT INTO qid(qid,title,severity,last_modified) VALUES('1','x','1','')"
            )
            kb.db.commit()
            kb.bind_source("source-a")
            with self.assertRaisesRegex(ValueError, "different Qualys source"):
                kb.bind_source("source-b")

    def test_atomic_refresh_removes_qids_missing_from_new_download(self) -> None:
        xml = """<KNOWLEDGE_BASE><VULN_LIST><VULN>
        <QID>2</QID><TITLE>New title</TITLE><SEVERITY_LEVEL>4</SEVERITY_LEVEL>
        <CVE_LIST><CVE><ID>CVE-2026-1234</ID></CVE></CVE_LIST>
        </VULN></VULN_LIST></KNOWLEDGE_BASE>"""
        with tempfile.TemporaryDirectory() as directory:
            directory_path = Path(directory)
            xml_path = directory_path / "kb.xml"
            xml_path.write_text(xml, encoding="utf-8")
            with KnowledgeBase(directory_path / "kb.sqlite") as kb:
                kb.db.execute(
                    "INSERT INTO qid(qid,title,severity,last_modified) VALUES('1','old','1','')"
                )
                kb.db.commit()
                count = kb.import_xml(xml_path, ProgressBar(enabled=False), "source-a")
                self.assertEqual(count, 1)
                self.assertEqual(kb.db.execute("SELECT qid FROM qid").fetchall(), [("2",)])

    def test_failed_refresh_leaves_active_tables_unchanged(self) -> None:
        broken_xml = "<KNOWLEDGE_BASE><VULN><QID>2</QID>"
        with tempfile.TemporaryDirectory() as directory:
            directory_path = Path(directory)
            xml_path = directory_path / "broken.xml"
            xml_path.write_text(broken_xml, encoding="utf-8")
            with KnowledgeBase(directory_path / "kb.sqlite") as kb:
                kb.db.execute(
                    "INSERT INTO qid(qid,title,severity,last_modified) VALUES('1','old','1','')"
                )
                kb.db.commit()
                with self.assertRaises(ET.ParseError):
                    kb.import_xml(xml_path, ProgressBar(enabled=False), "source-a")
                self.assertEqual(kb.db.execute("SELECT qid FROM qid").fetchall(), [("1",)])

    def test_detection_rows_do_not_cross_sources(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            KnowledgeBase(Path(directory) / "kb.sqlite") as kb,
        ):
            kb.save_detection_batch(
                "source-a",
                {"10.0.0.1": [{"qid": "1", "ip": "10.0.0.1"}]},
            )
            self.assertIsNotNone(kb.cached_detections("source-a", "10.0.0.1", 1))
            self.assertIsNone(kb.cached_detections("source-b", "10.0.0.1", 1))


if __name__ == "__main__":
    unittest.main()

