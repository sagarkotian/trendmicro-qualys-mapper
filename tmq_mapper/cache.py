from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import urlparse

from .clients import QualysClient
from .utils import CVE_RE, NO_DATA, ProgressBar


def source_fingerprint(url: str, username: str) -> str:
    parsed = urlparse(url.rstrip("/"))
    identity = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}|{username.strip().lower()}"
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]


class KnowledgeBase:
    """Transactional Qualys KB plus source-scoped Host Detection cache."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS metadata(
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS qid(
                qid TEXT PRIMARY KEY,
                title TEXT,
                severity TEXT,
                last_modified TEXT
            );
            CREATE TABLE IF NOT EXISTS qid_cve(
                qid TEXT NOT NULL,
                cve TEXT NOT NULL,
                PRIMARY KEY(qid, cve)
            );
            CREATE INDEX IF NOT EXISTS idx_qid_cve_cve ON qid_cve(cve);
            CREATE TABLE IF NOT EXISTS detection_cache_v2(
                source_id TEXT NOT NULL,
                ip TEXT NOT NULL,
                fetched REAL NOT NULL,
                payload TEXT NOT NULL,
                PRIMARY KEY(source_id, ip)
            );
            CREATE INDEX IF NOT EXISTS idx_detection_cache_v2_fetched
                ON detection_cache_v2(fetched);
            """
        )
        self.db.commit()

    def __enter__(self) -> KnowledgeBase:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self.db.commit()
        self.db.close()

    def count(self) -> int:
        return int(self.db.execute("SELECT COUNT(*) FROM qid").fetchone()[0])

    def _metadata(self, key: str) -> str | None:
        row = self.db.execute("SELECT value FROM metadata WHERE key=?", (key,)).fetchone()
        return str(row[0]) if row else None

    def _set_metadata(self, key: str, value: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO metadata(key,value) VALUES(?,?)", (key, value))

    def bind_source(self, source_id: str) -> None:
        existing = self._metadata("kb_source_id")
        if existing and existing != source_id and self.count():
            raise ValueError(
                "The KnowledgeBase belongs to a different Qualys source. "
                "Use a separate --common-kb file or refresh the intended database."
            )
        if not existing:
            self._set_metadata("kb_source_id", source_id)
            self.db.commit()

    def last_refresh(self) -> float:
        value = self._metadata("kb_refreshed_at")
        try:
            return float(value) if value else 0.0
        except ValueError:
            return 0.0

    def fresh(self, hours: float) -> bool:
        if hours < 0:
            raise ValueError("kb-max-age-hours cannot be negative")
        return self.count() > 0 and time.time() - self.last_refresh() < hours * 3600

    def import_xml(
        self,
        xml_path: Path,
        progress: ProgressBar,
        source_id: str,
    ) -> int:
        """Load into staging tables and atomically swap only after full validation."""
        self.db.executescript(
            """
            DROP TABLE IF EXISTS qid_stage;
            DROP TABLE IF EXISTS qid_cve_stage;
            CREATE TABLE qid_stage(
                qid TEXT PRIMARY KEY,
                title TEXT,
                severity TEXT,
                last_modified TEXT
            );
            CREATE TABLE qid_cve_stage(
                qid TEXT NOT NULL,
                cve TEXT NOT NULL,
                PRIMARY KEY(qid, cve)
            );
            """
        )
        self.db.commit()
        count = 0
        try:
            for _, element in ET.iterparse(xml_path, events=("end",)):
                if element.tag != "VULN":
                    continue
                qid = (element.findtext("QID") or "").strip()
                if qid:
                    title = (element.findtext("TITLE") or "").strip()
                    severity = (element.findtext("SEVERITY_LEVEL") or "").strip()
                    modified = (
                        element.findtext("LAST_SERVICE_MODIFICATION_DATETIME")
                        or element.findtext("LAST_CUSTOMIZATION_DATETIME")
                        or ""
                    ).strip()
                    self.db.execute(
                        "INSERT OR REPLACE INTO qid_stage VALUES(?,?,?,?)",
                        (qid, title, severity, modified),
                    )
                    cves = sorted(
                        {match.upper() for match in CVE_RE.findall(" ".join(element.itertext()))}
                    )
                    self.db.executemany(
                        "INSERT OR REPLACE INTO qid_cve_stage VALUES(?,?)",
                        [(qid, cve) for cve in cves],
                    )
                    count += 1
                    if count % 5000 == 0:
                        self.db.commit()
                        progress.message("QUALYS KB", f"Imported {count:,} staged QIDs")
                element.clear()
            if count == 0:
                raise ValueError("Qualys KnowledgeBase download contained no QIDs")
            self.db.commit()
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("DELETE FROM qid_cve")
            self.db.execute("DELETE FROM qid")
            self.db.execute("INSERT INTO qid SELECT * FROM qid_stage")
            self.db.execute("INSERT INTO qid_cve SELECT * FROM qid_cve_stage")
            self._set_metadata("kb_refreshed_at", str(time.time()))
            self._set_metadata("kb_source_id", source_id)
            self.db.commit()
            return count
        except Exception:
            self.db.rollback()
            raise
        finally:
            self.db.executescript(
                "DROP TABLE IF EXISTS qid_stage; DROP TABLE IF EXISTS qid_cve_stage;"
            )
            self.db.commit()

    def download_full(
        self,
        client: QualysClient,
        temp_path: Path,
        progress: ProgressBar,
        source_id: str,
    ) -> int:
        progress.message("QUALYS KB", "Downloading full KnowledgeBase")
        response = client.post(
            "/api/4.0/fo/knowledge_base/vuln/",
            {"action": "list", "details": "All"},
            stream=True,
        )
        expected = int(response.headers.get("Content-Length", "0") or 0)
        downloaded = 0
        try:
            with temp_path.open("wb") as handle:
                for chunk in response.iter_content(1024 * 1024):
                    if not chunk:
                        continue
                    handle.write(chunk)
                    downloaded += len(chunk)
                    if expected:
                        progress.update("Download Qualys KB", downloaded, expected)
            return self.import_xml(temp_path, progress, source_id)
        finally:
            temp_path.unlink(missing_ok=True)

    def cached_detections(
        self, source_id: str, ip: str, max_age_hours: float
    ) -> list[dict[str, str]] | None:
        if max_age_hours < 0:
            raise ValueError("detection-cache-hours cannot be negative")
        if max_age_hours == 0:
            return None
        row = self.db.execute(
            "SELECT fetched,payload FROM detection_cache_v2 WHERE source_id=? AND ip=?",
            (source_id, ip),
        ).fetchone()
        if not row or time.time() - float(row[0]) >= max_age_hours * 3600:
            return None
        value = json.loads(str(row[1]))
        return value if isinstance(value, list) else None

    def save_detection_batch(
        self, source_id: str, detections_by_ip: dict[str, list[dict[str, str]]]
    ) -> None:
        now = time.time()
        self.db.executemany(
            """
            INSERT OR REPLACE INTO detection_cache_v2(source_id,ip,fetched,payload)
            VALUES(?,?,?,?)
            """,
            [
                (source_id, ip, now, json.dumps(rows, separators=(",", ":")))
                for ip, rows in detections_by_ip.items()
            ],
        )
        self.db.commit()

    def purge_detection_cache(self, older_than_hours: float) -> int:
        cutoff = time.time() - older_than_hours * 3600
        cursor = self.db.execute("DELETE FROM detection_cache_v2 WHERE fetched < ?", (cutoff,))
        self.db.commit()
        return int(cursor.rowcount)

    def metadata_many(self, qids: Iterable[str]) -> dict[str, dict[str, object]]:
        unique = sorted(set(qids))
        output: dict[str, dict[str, object]] = {}
        for offset in range(0, len(unique), 500):
            batch = unique[offset : offset + 500]
            if not batch:
                continue
            marks = ",".join("?" for _ in batch)
            rows = self.db.execute(
                f"""
                SELECT q.qid,q.title,q.severity,qc.cve
                FROM qid q
                LEFT JOIN qid_cve qc ON qc.qid=q.qid
                WHERE q.qid IN ({marks})
                ORDER BY q.qid,qc.cve
                """,
                batch,
            )
            for qid, title, severity, cve in rows:
                item = output.setdefault(
                    str(qid), {"title": title or "", "severity": severity or "", "cves": []}
                )
                if cve:
                    cve_values = item["cves"]
                    if isinstance(cve_values, list):
                        cve_values.append(str(cve))
        return output

    def all_qid_rows(self) -> list[dict[str, str]]:
        rows: list[dict[str, str]] = []
        current_qid: str | None = None
        current: dict[str, str] | None = None
        cves: list[str] = []
        cursor = self.db.execute(
            """
            SELECT q.qid,q.title,q.severity,q.last_modified,qc.cve
            FROM qid q
            LEFT JOIN qid_cve qc ON qc.qid=q.qid
            ORDER BY CAST(q.qid AS INTEGER),q.qid,qc.cve
            """
        )
        for qid, title, severity, modified, cve in cursor:
            qid = str(qid)
            if current_qid != qid:
                if current is not None:
                    current["CVE"] = "; ".join(cves) or NO_DATA
                    rows.append(current)
                current_qid = qid
                current = {
                    "QID": qid,
                    "Qualys Title": title or NO_DATA,
                    "Qualys Severity": severity or NO_DATA,
                    "CVE": NO_DATA,
                    "Qualys Last Modified": modified or NO_DATA,
                }
                cves = []
            if cve:
                cves.append(str(cve))
        if current is not None:
            current["CVE"] = "; ".join(cves) or NO_DATA
            rows.append(current)
        return rows

    def qids_by_cve(self) -> dict[str, set[str]]:
        result: dict[str, set[str]] = {}
        for qid, cve in self.db.execute("SELECT qid,cve FROM qid_cve"):
            result.setdefault(str(cve), set()).add(str(qid))
        return result

