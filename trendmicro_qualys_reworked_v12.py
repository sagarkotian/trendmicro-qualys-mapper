#!/usr/bin/env python3
"""Trend Micro IPS detail export and Qualys VMDR correlation.

Trend Micro API strategy
------------------------
1. GET /computers?expand=all&overrides=false
2. GET /computers/{id}/intrusionprevention/rules?overrides=false
   - Returns the applied rules in computer/policy context and supplies Mode.
3. GET /intrusionpreventionrules/{ruleID}?overrides=false
   - Supplies global rule metadata such as Name, CVE, severity and CVSS fields.
4. GET /applicationtypes/{applicationTypeID}
   - Resolves Application Type when the rule only contains its ID.

Qualys strategy
---------------
1. Download Qualys KnowledgeBase v4 into one shared SQLite file.
2. Subsequent runs read QID/CVE/title/severity from SQLite without KB API calls.
3. Fetch Host Detection v4 in controlled IP batches.
4. Correlate locally using IP and overlapping CVE; output one row per IP+QID.

No effective-mode calculation is performed. Mode is the value returned by the
contextual Trend Micro rule object. Missing fields are written as "No Data".
"""
from __future__ import annotations
import argparse, getpass, ipaddress, json, logging, os, re, sqlite3, time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Set, Tuple
import requests, urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
NO_DATA = "No Data"


class ProgressBar:
    """Small dependency-free terminal progress widget for long API operations."""

    def __init__(self, width: int = 32):
        self.width = width
        self.last_length = 0

    def update(self, stage: str, current: int, total: int, detail: str = "") -> None:
        total = max(total, 1)
        current = min(max(current, 0), total)
        ratio = current / total
        filled = int(self.width * ratio)
        bar = "#" * filled + "-" * (self.width - filled)
        message = f"[{bar}] {ratio:6.1%} | {stage} | {current:,}/{total:,}"
        if detail:
            message += f" | {detail}"
        padding = " " * max(0, self.last_length - len(message))
        print("\r" + message + padding, end="", flush=True)
        self.last_length = len(message)
        if current >= total:
            print()
            self.last_length = 0

    def message(self, stage: str, detail: str) -> None:
        if self.last_length:
            print()
            self.last_length = 0
        print(f"[{stage}] {detail}")


def first(obj: Dict[str, Any], *keys: str, default=None):
    for key in keys:
        if key in obj and obj[key] not in (None, ""):
            return obj[key]
    return default

def listify(value): return value if isinstance(value, list) else [] if value is None else [value]

def flatten(value: Any) -> Iterable[Any]:
    if isinstance(value, dict):
        for item in value.values(): yield from flatten(item)
    elif isinstance(value, list):
        for item in value: yield from flatten(item)
    else: yield value

def nested(obj: Any, keys: Set[str]):
    if isinstance(obj, dict):
        for key, value in obj.items():
            if re.sub(r"[^a-z0-9]", "", key.lower()) in keys and value not in (None, "", [], {}):
                return value
        for value in obj.values():
            result = nested(value, keys)
            if result not in (None, "", [], {}): return result
    elif isinstance(obj, list):
        for value in obj:
            result = nested(value, keys)
            if result not in (None, "", [], {}): return result
    return None

def text_value(value: Any) -> str:
    if isinstance(value, dict): value = first(value, "value", "name", "displayName", "score")
    if isinstance(value, list): return "; ".join(dict.fromkeys(str(x).strip() for x in value if str(x).strip())) or NO_DATA
    text = str(value or "").strip()
    return text or NO_DATA

def split_cves(value: Any) -> List[str]: return sorted({x.upper() for x in CVE_RE.findall(str(value or ""))})
def all_cves(obj: Any) -> str: return "; ".join(split_cves(" ".join(str(x) for x in flatten(obj)))) or NO_DATA

def mode_value(rule: Dict[str, Any]) -> str:
    """Return the rule mode exactly from DSM's contextual detectOnly flag.

    DSM exposes rule mode as a Boolean:
      detectOnly=true  -> Detect Only
      detectOnly=false -> Prevent

    Explicit textual mode/behavior fields are retained as a fallback for other
    DSM versions. Absence of detectOnly is not interpreted as Prevent.
    """
    detect_only = nested(rule, {"detectonly"})
    if isinstance(detect_only, bool):
        return "Detect Only" if detect_only else "Prevent"
    if isinstance(detect_only, (int, float)) and detect_only in {0, 1}:
        return "Detect Only" if bool(detect_only) else "Prevent"
    if isinstance(detect_only, str):
        flag = detect_only.strip().lower()
        if flag in {"true", "yes", "1", "enabled"}:
            return "Detect Only"
        if flag in {"false", "no", "0", "disabled"}:
            return "Prevent"

    raw = nested(rule, {
        "behavior", "behaviormode", "rulebehavior", "rulemode",
        "defaultbehavior", "defaultmode", "mode"
    })
    text = str(raw or "").strip().lower().replace("_", " ").replace("-", " ")
    if "detect" in text:
        return "Detect Only"
    if "prevent" in text or "block" in text:
        return "Prevent"
    if text in {"off", "disabled"}:
        return "Off"
    return NO_DATA

def split_ips(value: Any) -> List[str]:
    result=[]
    for token in re.split(r"[,;\s]+", str(value or "")):
        try: ip=str(ipaddress.ip_interface(token.split("%",1)[0]).ip)
        except ValueError:
            try: ip=str(ipaddress.ip_address(token.split("%",1)[0]))
            except ValueError: continue
        if ip not in result: result.append(ip)
    return result

def computer_ips(obj: Any) -> List[str]:
    result=[]
    if isinstance(obj, dict):
        for key,value in obj.items():
            norm=re.sub(r"[^a-z]","",key.lower())
            if norm in {"ip","ipaddress","lastipused","primaryip","primaryipaddress"}: result += split_ips(value)
            elif isinstance(value,(dict,list)): result += computer_ips(value)
    elif isinstance(obj,list):
        for value in obj: result += computer_ips(value)
    return list(dict.fromkeys(result))
def club(values: Iterable[Any]) -> str:
    out=[]
    for value in values:
        for item in re.split(r"[;,]",str(value or "")):
            item=item.strip()
            if item and item != NO_DATA and item not in out: out.append(item)
    return "; ".join(out) or NO_DATA

def clean_port(value):
    text=str(value or "").strip().replace("\r","").replace("\n","")
    return "" if text.lower() in {"","n/a","na","none","n/a (non-port finding)"} else text

def epoch_to_date(value: Any) -> str:
    if value in (None, ""): return NO_DATA
    if isinstance(value,(int,float)) or str(value).isdigit():
        number=float(value)
        if number > 10_000_000_000: number/=1000
        try: return datetime.fromtimestamp(number,tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except (ValueError,OSError,OverflowError): pass
    return str(value)


class Log:
    def __init__(self,path:Path):
        path.parent.mkdir(parents=True,exist_ok=True)
        self.l=logging.getLogger(f"tmq_{id(self)}"); self.l.setLevel(logging.INFO)
        h=logging.FileHandler(path,encoding="utf-8"); h.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")); self.l.addHandler(h)
    def info(self,x): self.l.info(x)
    def warning(self,x): self.l.warning(x)
    def error(self,x): self.l.error(x)


class Rest:
    def __init__(self,base,headers,timeout,verify,auth=None):
        self.base=base.rstrip("/"); self.timeout=timeout; self.verify=verify
        self.s=requests.Session(); self.s.headers.update(headers); self.s.auth=auth
        retry=Retry(total=4,connect=4,read=4,status=4,allowed_methods=frozenset({"GET","POST"}),status_forcelist=(429,500,502,503,504),backoff_factor=1,respect_retry_after_header=True,raise_on_status=False)
        self.s.mount("https://",HTTPAdapter(max_retries=retry,pool_connections=5,pool_maxsize=5))
        if not verify: urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    def close(self): self.s.close()

class DSM(Rest):
    def __init__(self,url,key,version,timeout,verify): super().__init__(url,{"api-version":version,"api-secret-key":key,"Accept":"application/json"},timeout,verify)
    def get(self, path, params=None):
        response = self.s.get(
            self.base + path,
            params=params,
            timeout=(20, self.timeout),
            verify=self.verify,
        )
        if not response.ok:
            raise RuntimeError(
                f"DSM HTTP {response.status_code}: {response.text[:1200]}"
            )
        return response.json()

    def post_json(self, path, payload):
        """Send a JSON POST request to a DSM search endpoint."""
        response = self.s.post(
            self.base + path,
            json=payload,
            timeout=(20, self.timeout),
            verify=self.verify,
        )
        if not response.ok:
            raise RuntimeError(
                f"DSM HTTP {response.status_code}: {response.text[:1200]}"
            )
        return response.json()
    def computers(self):
        data=self.get("/computers",{"expand":"all","overrides":"false"}); return listify(first(data,"computers","items",default=[]))
    def contextual_rules(self,cid):
        data=self.get(f"/computers/{cid}/intrusionprevention/rules",{"overrides":"false"}); return listify(first(data,"intrusionPreventionRules","rules","items",default=[]))
    def global_rule(self,rid): return self.get(f"/intrusionpreventionrules/{rid}",{"overrides":"false"})
    def all_global_rules(self, page_size=5000):
        """Retrieve the complete IPS rule catalog using ID-based keyset pagination.

        The list endpoint is capped at 5,000 records. DSM's search endpoint is
        called repeatedly with an ID criterion greater than the last retrieved
        rule ID. For an ID search, DSM requires idValue/idTest and the
        fieldName property must be omitted.
        """
        all_rules = []
        seen_ids = set()
        last_id = 0
        page_number = 0

        while True:
            page_number += 1
            payload = {
                "maxItems": page_size,
                "searchCriteria": [
                    {
                        "idValue": last_id,
                        "idTest": "greater-than",
                    }
                ],
                "sortByObjectID": True,
            }
            data = self.post_json(
                "/intrusionpreventionrules/search", payload
            )
            if isinstance(data, dict):
                batch = listify(
                    first(
                        data,
                        "intrusionPreventionRules",
                        "rules",
                        "items",
                        default=[],
                    )
                )
            else:
                batch = listify(data)
            batch = [rule for rule in batch if isinstance(rule, dict)]

            if not batch:
                break

            new_rules = []
            numeric_ids = []
            for rule in batch:
                current_id = rid(rule)
                if not current_id or current_id in seen_ids:
                    continue
                seen_ids.add(current_id)
                new_rules.append(rule)
                if current_id.isdigit():
                    numeric_ids.append(int(current_id))

            if not new_rules:
                raise RuntimeError(
                    "DSM IPS rule pagination stopped making progress: "
                    "the search endpoint returned only duplicate rule IDs"
                )
            if not numeric_ids:
                raise RuntimeError(
                    "DSM IPS rule pagination could not determine a numeric "
                    "last Rule ID"
                )

            all_rules.extend(new_rules)
            new_last_id = max(numeric_ids)
            if new_last_id <= last_id:
                raise RuntimeError(
                    "DSM IPS rule pagination did not advance: "
                    f"previous ID={last_id}, new ID={new_last_id}"
                )
            last_id = new_last_id

            print(
                f"\n[TREND RULE CATALOG] Page {page_number}: "
                f"{len(new_rules):,} new rules; "
                f"total={len(all_rules):,}; last Rule ID={last_id}"
            )

            # Do not assume a short page is the final page. Some DSM versions
            # return fewer than maxItems before the end. The next ID-based page
            # is always requested; an empty response terminates pagination.

        duplicate_count = len(all_rules) - len(
            {rid(rule) for rule in all_rules if rid(rule)}
        )
        if duplicate_count:
            raise RuntimeError(
                f"Duplicate Trend Micro rule IDs found after pagination: "
                f"{duplicate_count}"
            )

        print(
            f"[TREND RULE CATALOG] Complete: "
            f"{len(all_rules):,} unique IPS rules across {page_number:,} pages"
        )
        return all_rules
    def application_type(self,aid): return self.get(f"/applicationtypes/{aid}",{"overrides":"false"})

class Qualys(Rest):
    def __init__(self,url,user,password,timeout,verify,log):
        super().__init__(url,{"X-Requested-With":"TM-Q-Correlation/3.0","Accept":"application/xml"},timeout,verify,(user,password)); self.log=log
    def post(self,path,data,stream=False):
        url=self.base+path
        for attempt in range(6):
            r=self.s.post(url,data=data,timeout=(20,self.timeout),verify=self.verify,stream=stream)
            if r.status_code==409 and not stream:
                try: root=ET.fromstring(r.content)
                except ET.ParseError: root=None
                code=root.findtext(".//CODE","").strip() if root is not None else ""
                wait=0
                if root is not None:
                    for item in root.findall(".//ITEM"):
                        if item.findtext("KEY","").strip()=="SECONDS_TO_WAIT":
                            try: wait=int(item.findtext("VALUE","0"))
                            except ValueError: wait=0
                if code in {"1960","1965"} and attempt<5:
                    delay=max(wait,60 if code=="1965" else 30)+30; print(f"[QUALYS] limit {code}; waiting {delay}s"); time.sleep(delay); continue
            if not r.ok:
                body=r.text[:1500] if not stream else "stream request rejected"
                raise RuntimeError(f"Qualys HTTP {r.status_code}: {body}")
            return r
        raise RuntimeError("Qualys retries exhausted")
    def detections(self,ips:Sequence[str]):
        r=self.post("/api/4.0/fo/asset/host/vm/detection/",{"action":"list","ips":",".join(ips),"status":"New,Active,Re-Opened,Fixed","show_igs":"0","show_results":"0","truncation_limit":"1000"})
        root=ET.fromstring(r.content); rows=[]
        while True:
            for host in root.findall(".//HOST_LIST/HOST"):
                ip=(host.findtext("IP") or "").strip()
                for det in host.findall("./DETECTION_LIST/DETECTION"):
                    rows.append({"ip":ip,"qid":(det.findtext("QID") or "").strip(),"status":(det.findtext("STATUS") or "").strip(),"port":clean_port(det.findtext("PORT")),"protocol":(det.findtext("PROTOCOL") or "").strip()})
            next_url=root.findtext(".//WARNING/URL")
            if not next_url: break
            nr=self.s.get(next_url.strip(),timeout=(20,self.timeout),verify=self.verify); nr.raise_for_status(); root=ET.fromstring(nr.content)
        return rows


class CommonKB:
    """One shared Qualys KnowledgeBase used by all subsequent report runs."""
    def __init__(self,path:Path):
        path.parent.mkdir(parents=True,exist_ok=True); self.path=path; self.db=sqlite3.connect(path); self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT);
        CREATE TABLE IF NOT EXISTS qid(qid TEXT PRIMARY KEY,title TEXT,severity TEXT,last_modified TEXT);
        CREATE TABLE IF NOT EXISTS qid_cve(qid TEXT,cve TEXT,PRIMARY KEY(qid,cve));
        CREATE INDEX IF NOT EXISTS idx_qid_cve_cve ON qid_cve(cve);
        CREATE TABLE IF NOT EXISTS detection_cache(ip TEXT PRIMARY KEY,fetched REAL,payload TEXT);
        """); self.db.commit()
    def close(self): self.db.commit(); self.db.close()
    def count(self): return self.db.execute("SELECT COUNT(*) FROM qid").fetchone()[0]
    def last_refresh(self):
        row=self.db.execute("SELECT value FROM metadata WHERE key='kb_refreshed_at'").fetchone(); return float(row[0]) if row else 0
    def fresh(self,hours): return self.count()>0 and time.time()-self.last_refresh()<hours*3600
    def import_xml(self, xml_path: Path, progress: ProgressBar):
        count = 0
        file_size = max(xml_path.stat().st_size, 1)
        for event,elem in ET.iterparse(xml_path,events=("end",)):
            if elem.tag != "VULN": continue
            qid=(elem.findtext("QID") or "").strip()
            if qid:
                title=(elem.findtext("TITLE") or "").strip(); sev=(elem.findtext("SEVERITY_LEVEL") or "").strip()
                modified=(elem.findtext("LAST_SERVICE_MODIFICATION_DATETIME") or elem.findtext("LAST_CUSTOMIZATION_DATETIME") or "").strip()
                self.db.execute("INSERT OR REPLACE INTO qid VALUES(?,?,?,?)",(qid,title,sev,modified))
                cves=sorted({x.upper() for x in CVE_RE.findall(" ".join(elem.itertext()))})
                self.db.execute("DELETE FROM qid_cve WHERE qid=?",(qid,))
                self.db.executemany("INSERT OR REPLACE INTO qid_cve VALUES(?,?)",[(qid,c) for c in cves]); count+=1
                if count % 5000 == 0:
                    self.db.commit()
                    # ElementTree does not expose exact bytes consumed; count remains the
                    # stable progress indicator during the streamed SQLite import.
                    progress.message("QUALYS KB", f"Imported {count:,} QIDs from {file_size / 1024 / 1024:.1f} MB XML")
            elem.clear()
        self.db.execute("INSERT OR REPLACE INTO metadata VALUES('kb_refreshed_at',?)",(str(time.time()),)); self.db.commit(); return count
    def download_full(self, q: Qualys, temp: Path, progress: ProgressBar):
        progress.message("QUALYS KB", f"Downloading full KnowledgeBase to {temp}")
        r=q.post("/api/4.0/fo/knowledge_base/vuln/",{"action":"list","details":"All"},stream=True)
        expected = int(r.headers.get("Content-Length", "0") or 0)
        downloaded = 0
        with temp.open("wb") as handle:
            for chunk in r.iter_content(1024 * 1024):
                if chunk:
                    handle.write(chunk)
                    downloaded += len(chunk)
                    if expected:
                        progress.update("Download Qualys KB", downloaded, expected, f"{downloaded / 1024 / 1024:.1f} MB")
                
        if not expected:
            progress.message("QUALYS KB", f"Downloaded {downloaded / 1024 / 1024:.1f} MB")
        count = self.import_xml(temp, progress)
        temp.unlink(missing_ok=True)
        progress.message("QUALYS KB", f"Common database refreshed: {count:,} QIDs")
    def qids_for_cves(self,cves:Sequence[str]):
        if not cves:return set()
        marks=",".join("?"*len(cves)); return {r[0] for r in self.db.execute(f"SELECT DISTINCT qid FROM qid_cve WHERE cve IN ({marks})",tuple(cves))}
    def meta(self,qid):
        row=self.db.execute("SELECT title,severity FROM qid WHERE qid=?",(qid,)).fetchone(); cves=[r[0] for r in self.db.execute("SELECT cve FROM qid_cve WHERE qid=? ORDER BY cve",(qid,))]
        return {"title":row[0] if row else "","severity":row[1] if row else "","cves":cves}
    def all_qid_rows(self):
        """Return the complete locally cached Qualys KB, one row per QID."""
        rows = []
        cursor = self.db.execute(
            "SELECT qid,title,severity,last_modified FROM qid ORDER BY CAST(qid AS INTEGER),qid"
        )
        for qid, title, severity, last_modified in cursor:
            cves = [
                item[0] for item in self.db.execute(
                    "SELECT cve FROM qid_cve WHERE qid=? ORDER BY cve", (qid,)
                )
            ]
            rows.append({
                "QID": qid,
                "Qualys Title": title or NO_DATA,
                "Qualys Severity": severity or NO_DATA,
                "CVE": "; ".join(cves) or NO_DATA,
                "Qualys Last Modified": last_modified or NO_DATA,
            })
        return rows
    def cached_ip(self,ip,hours):
        row=self.db.execute("SELECT fetched,payload FROM detection_cache WHERE ip=?",(ip,)).fetchone(); return json.loads(row[1]) if row and time.time()-row[0]<hours*3600 else None
    def save_ip(self,ip,rows): self.db.execute("INSERT OR REPLACE INTO detection_cache VALUES(?,?,?)",(ip,time.time(),json.dumps(rows))); self.db.commit()


def rid(rule): return str(first(rule,"ID","id","ruleID","ruleId","intrusionPreventionRuleID","intrusionPreventionRuleId",default="")).strip()
def field(rule,*candidates): return text_value(nested(rule,{re.sub(r"[^a-z0-9]","",x.lower()) for x in candidates}))
def extract_rule_row(context,global_rule,app_name):
    return {
      "Name":text_value(first(global_rule,"name","displayName","title",default=first(context,"name","displayName"))),
      "Application Type":app_name,
      "Priority":field(global_rule,"priority","rulePriority"),
      "Severity":field(global_rule,"severity","severityLevel","ruleSeverity"),
      "Mode":mode_value(context),
      "Type":field(global_rule,"type","ruleType","vulnerabilityType"),
      "CVE":all_cves(global_rule),
      "CVSS Score":field(global_rule,"cvssScore","cvssBaseScore","cvssV3BaseScore","cvssV2BaseScore","cvss"),
      "Last Updated":epoch_to_date(nested(global_rule,{"lastupdated","lastupdateddate","lastmodified","lastmodifieddate","lastmodifiedtimestamp","lastupdatetime"})),
    }


def collect_trend(dsm: DSM, targets: Set[str], log: Log, progress: ProgressBar):
    computers=dsm.computers(); selected=[c for c in computers if not targets or set(computer_ips(c))&targets]
    if not selected: raise ValueError("No DSM computers matched the requested IP filter")
    rows=[]; errors=[]; global_cache={}; app_cache={}
    for i,computer in enumerate(selected,1):
        cid=first(computer,"ID","id"); host=text_value(first(computer,"hostName","displayName")); ips=computer_ips(computer); iptext="; ".join(ips) or NO_DATA
        progress.update("Trend Micro computers", i, len(selected), f"{host} ({iptext})")
        try:
            rules=dsm.contextual_rules(cid)
            for context in rules:
                ruleid=rid(context)
                if not ruleid: continue
                if ruleid not in global_cache: global_cache[ruleid]=dsm.global_rule(ruleid)
                global_rule=global_cache[ruleid]
                aid=first(global_rule,"applicationTypeID","applicationTypeId",default=first(context,"applicationTypeID","applicationTypeId"))
                app_name=text_value(first(global_rule,"applicationTypeName",default=first(context,"applicationTypeName")))
                if app_name==NO_DATA and aid not in (None,""):
                    key=str(aid)
                    if key not in app_cache:
                        try: app_cache[key]=dsm.application_type(aid)
                        except Exception: app_cache[key]={}
                    app_name=text_value(first(app_cache[key],"name","displayName"))
                detail=extract_rule_row(context,global_rule,app_name)
                rows.append({"IP Address":iptext,"Hostname":host,"Computer ID":cid,"Rule ID":ruleid,**detail})
        except Exception as exc:
            errors.append({"Source":"Trend Micro","IP Address":iptext,"Hostname":host,"Error":f"{type(exc).__name__}: {exc}"}); log.error(str(exc))
    return rows,errors


def correlate(q: Qualys, kb: CommonKB, trend: List[Dict[str, Any]],
              cache_hours: float, batch_size: int,
              progress: ProgressBar) -> List[Dict[str, Any]]:
    """Download all Qualys detections for each Trend IP and compare both datasets.

    Qualys is the primary detection dataset. Every Qualys IP+QID is exported even
    when Trend Micro has no matching CVE. Trend Micro-only rules are appended too.

    Correlation Status values:
      - Present in Both
      - Qualys Only
      - Trend Micro Only
      - Trend Micro Only - No CVE Available
    """
    ips = sorted({ip for row in trend for ip in split_ips(row["IP Address"])})

    # Refresh Host Detection only for IPs whose cache is missing or expired.
    stale: List[str] = []
    for ip in ips:
        if kb.cached_ip(ip, cache_hours) is None:
            stale.append(ip)
    total_batches = max((len(stale) + batch_size - 1) // batch_size, 1)
    for start in range(0, len(stale), batch_size):
        batch = stale[start:start + batch_size]
        batch_number = start // batch_size + 1
        progress.update("Qualys Host Detection", batch_number - 1, total_batches, f"{len(batch)} IPs")
        detections = q.detections(batch)
        by_ip: Dict[str, List[Dict[str, str]]] = {ip: [] for ip in batch}
        for detection in detections:
            if detection["ip"] in by_ip:
                by_ip[detection["ip"]].append(detection)
        for ip in batch:
            kb.save_ip(ip, by_ip[ip])
        progress.update("Qualys Host Detection", batch_number, total_batches, f"{len(batch)} IPs")

    trend_by_ip: Dict[str, List[Dict[str, Any]]] = {}
    for row in trend:
        for ip in split_ips(row["IP Address"]):
            trend_by_ip.setdefault(ip, []).append(row)

    output: List[Dict[str, Any]] = []
    matched_trend_keys: Set[Tuple[str, str]] = set()

    # Export every Qualys finding for each selected IP, then map Trend by CVE overlap.
    for ip_index, ip in enumerate(ips, 1):
        progress.update("Local CVE correlation", ip_index - 1, len(ips), ip)
        detection_rows = kb.cached_ip(ip, cache_hours) or []
        trend_rows = trend_by_ip.get(ip, [])
        grouped_detections: Dict[str, List[Dict[str, str]]] = {}
        for detection in detection_rows:
            qid = str(detection.get("qid", "")).strip()
            if qid:
                grouped_detections.setdefault(qid, []).append(detection)

        for qid, qid_detections in grouped_detections.items():
            metadata = kb.meta(qid)
            qualys_cves = set(metadata.get("cves", []))
            matching_trend: List[Dict[str, Any]] = []
            for trend_row in trend_rows:
                trend_cves = set(split_cves(trend_row.get("CVE")))
                if trend_cves and qualys_cves and trend_cves & qualys_cves:
                    matching_trend.append(trend_row)
                    matched_trend_keys.add((ip, str(trend_row.get("Rule ID", ""))))

            port = club(d.get("port", "") for d in qid_detections)
            if port == NO_DATA:
                port = ""
            protocol = club(d.get("protocol", "") for d in qid_detections)
            if protocol == NO_DATA:
                protocol = ""

            has_match = bool(matching_trend)
            output.append({
                "UID": f"{ip}+{qid}+{port}",
                "IP Address": ip,
                "Hostname": club(r.get("Hostname") for r in trend_rows),
                "QID": qid,
                "CVE": "; ".join(metadata.get("cves", [])) or NO_DATA,
                "Qualys Title": metadata.get("title", "") or NO_DATA,
                "Qualys Severity": metadata.get("severity", "") or NO_DATA,
                "Qualys Status": club(d.get("status", "") for d in qid_detections),
                "Port": port,
                "Protocol": protocol,
                "Correlation Status": "Present in Both" if has_match else "Qualys Only",
                "Trend Micro Name": club(r.get("Name") for r in matching_trend),
                "Trend Micro Application Type": club(r.get("Application Type") for r in matching_trend),
                "Trend Micro Priority": club(r.get("Priority") for r in matching_trend),
                "Trend Micro Severity": club(r.get("Severity") for r in matching_trend),
                "Trend Micro Mode": club(r.get("Mode") for r in matching_trend),
                "Trend Micro Type": club(r.get("Type") for r in matching_trend),
                "Trend Micro Rule ID": club(r.get("Rule ID") for r in matching_trend),
                "Trend Micro CVSS Score": club(r.get("CVSS Score") for r in matching_trend),
                "Trend Micro Last Updated": club(r.get("Last Updated") for r in matching_trend),
            })

        progress.update("Local CVE correlation", ip_index, len(ips), ip)

    # Append Trend Micro rules that were not found in Qualys on the same IP+CVE.
    for ip, trend_rows in trend_by_ip.items():
        for trend_row in trend_rows:
            key = (ip, str(trend_row.get("Rule ID", "")))
            if key in matched_trend_keys:
                continue
            trend_cves = split_cves(trend_row.get("CVE"))
            no_cve = not trend_cves
            output.append({
                "UID": f"{ip}+TM-{trend_row.get('Rule ID', '')}+",
                "IP Address": ip,
                "Hostname": trend_row.get("Hostname", NO_DATA),
                "QID": "",
                "CVE": "; ".join(trend_cves) if trend_cves else NO_DATA,
                "Qualys Title": "",
                "Qualys Severity": "",
                "Qualys Status": "Not Found in Qualys",
                "Port": "",
                "Protocol": "",
                "Correlation Status": (
                    "Trend Micro Only - No CVE Available" if no_cve else "Trend Micro Only"
                ),
                "Trend Micro Name": trend_row.get("Name", NO_DATA),
                "Trend Micro Application Type": trend_row.get("Application Type", NO_DATA),
                "Trend Micro Priority": trend_row.get("Priority", NO_DATA),
                "Trend Micro Severity": trend_row.get("Severity", NO_DATA),
                "Trend Micro Mode": trend_row.get("Mode", NO_DATA),
                "Trend Micro Type": trend_row.get("Type", NO_DATA),
                "Trend Micro Rule ID": trend_row.get("Rule ID", NO_DATA),
                "Trend Micro CVSS Score": trend_row.get("CVSS Score", NO_DATA),
                "Trend Micro Last Updated": trend_row.get("Last Updated", NO_DATA),
            })

    return sorted(
        output,
        key=lambda row: (
            str(row.get("IP Address", "")),
            str(row.get("Correlation Status", "")),
            str(row.get("QID", "")),
            str(row.get("Trend Micro Rule ID", "")),
        ),
    )



def build_cve_inventory(
    trend_rows: List[Dict[str, Any]],
    correlation_rows: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Return one row per IP+CVE with source, rule availability, and rule modes."""
    inventory: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def ensure(ip: str, cve: str) -> Dict[str, Any]:
        return inventory.setdefault(
            (ip, cve),
            {
                "IP Address": ip,
                "CVE": cve,
                "Hostnames": set(),
                "Sources": set(),
                "Qualys QIDs": set(),
                "Qualys Statuses": set(),
                "Trend Rule IDs": set(),
                "Trend Rule Names": set(),
                "Modes": set(),
            },
        )

    for row in trend_rows:
        cves = split_cves(row.get("CVE"))
        for ip in split_ips(row.get("IP Address")):
            for cve in cves:
                item = ensure(ip, cve)
                item["Sources"].add("Trend Micro")
                item["Hostnames"].add(str(row.get("Hostname", "")))
                rule_id = str(row.get("Rule ID", "")).strip()
                if rule_id and rule_id != NO_DATA:
                    item["Trend Rule IDs"].add(rule_id)
                name = str(row.get("Name", "")).strip()
                if name and name != NO_DATA:
                    item["Trend Rule Names"].add(name)
                mode = str(row.get("Mode", "")).strip()
                if mode and mode != NO_DATA:
                    item["Modes"].add(mode)

    for row in correlation_rows:
        qid = str(row.get("QID", "")).strip()
        if not qid:
            continue
        for cve in split_cves(row.get("CVE")):
            item = ensure(str(row.get("IP Address", "")), cve)
            item["Sources"].add("Qualys")
            item["Qualys QIDs"].add(qid)
            status = str(row.get("Qualys Status", "")).strip()
            if status:
                item["Qualys Statuses"].add(status)
            for hostname in re.split(r"[;,]", str(row.get("Hostname", ""))):
                if hostname.strip() and hostname.strip() != NO_DATA:
                    item["Hostnames"].add(hostname.strip())

    output: List[Dict[str, Any]] = []
    for (_, _), item in sorted(inventory.items()):
        sources = item["Sources"]
        modes = item["Modes"]
        source = "Present in Both" if sources == {"Trend Micro", "Qualys"} else next(iter(sources))
        output.append(
            {
                "IP Address": item["IP Address"],
                "Hostname": "; ".join(sorted(item["Hostnames"])) or NO_DATA,
                "CVE": item["CVE"],
                "Source": source,
                "Trend Micro Rule Available": "Yes" if item["Trend Rule IDs"] else "No",
                "Trend Micro Rule ID": "; ".join(sorted(item["Trend Rule IDs"])),
                "Trend Micro Rule Name": "; ".join(sorted(item["Trend Rule Names"])),
                "Trend Micro Mode": "; ".join(sorted(modes)) or NO_DATA,
                "Preventing": "Yes" if "Prevent" in modes else "No",
                "Detecting": "Yes" if "Detect Only" in modes else "No",
                "Off": "Yes" if "Off" in modes else "No",
                "Qualys QID": "; ".join(sorted(item["Qualys QIDs"])),
                "Qualys Status": "; ".join(sorted(item["Qualys Statuses"])),
            }
        )
    return output


def collect_rule_inventory(
    dsm: DSM,
    kb: CommonKB,
    selected_ips: Set[str],
    progress: ProgressBar,
    log: Log,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Map the complete rule catalog and Qualys KB for the requested computer scope.

    If selected_ips is empty, application state is evaluated across the full DSM estate.
    If selected_ips contains addresses, only matching DSM computers are used to determine
    whether each global rule is applied and whether its raw contextual mode is Prevent,
    Detect Only, Off, or unavailable. The full global rule catalog and complete Qualys KB
    are still exported. Stale/deleted computers returning HTTP 404 are logged and skipped.
    """
    errors: List[Dict[str, Any]] = []
    all_computers = dsm.computers()
    computers = (
        [computer for computer in all_computers if set(computer_ips(computer)) & selected_ips]
        if selected_ips
        else all_computers
    )
    if selected_ips and not computers:
        raise ValueError(
            "No DSM computers matched --rule-inventory-ip: "
            + ", ".join(sorted(selected_ips))
        )

    applied: Dict[str, List[Dict[str, str]]] = {}

    for index, computer in enumerate(computers, 1):
        cid = str(first(computer, "ID", "id", default=""))
        hostname = text_value(first(computer, "hostName", "displayName"))
        ip_text = "; ".join(computer_ips(computer)) or NO_DATA
        progress.update("DSM estate rule mapping", index - 1, len(computers), hostname)

        intrusion = first(computer, "intrusionPrevention", "intrusionprevention", default={})
        inventory_rule_ids = []
        if isinstance(intrusion, dict):
            inventory_rule_ids = [str(value) for value in listify(first(intrusion, "ruleIDs", "ruleIds", default=[]))]

        # Establish application from inventory even when the host record is stale.
        for ruleid in inventory_rule_ids:
            applied.setdefault(ruleid, []).append({
                "Computer ID": cid,
                "Hostname": hostname,
                "IP Address": ip_text,
                "Mode": NO_DATA,
            })

        try:
            contextual = dsm.contextual_rules(cid)
            contextual_modes = {rid(rule): mode_value(rule) for rule in contextual if rid(rule)}
            for ruleid, mode in contextual_modes.items():
                records = applied.setdefault(ruleid, [])
                matched = False
                for record in records:
                    if record["Computer ID"] == cid:
                        record["Mode"] = mode
                        matched = True
                if not matched:
                    records.append({
                        "Computer ID": cid,
                        "Hostname": hostname,
                        "IP Address": ip_text,
                        "Mode": mode,
                    })
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            status = "Stale/deleted DSM computer skipped" if "HTTP 404" in message and "Host Object not found" in message else "Contextual rule retrieval failed"
            errors.append({
                "Source": "Trend Micro",
                "IP Address": ip_text,
                "Hostname": hostname,
                "Error": f"{status}; Computer ID={cid}; {message}",
            })
            log.warning(f"{status}; Computer ID={cid}; Hostname={hostname}; {message}")
        progress.update("DSM estate rule mapping", index, len(computers), hostname)

    progress.message("Trend Micro", "Downloading complete global IPS rule catalog")
    global_rules = dsm.all_global_rules()
    app_cache: Dict[str, Dict[str, Any]] = {}
    trend_output: List[Dict[str, Any]] = []
    trend_cve_to_rules: Dict[str, Set[str]] = {}

    for index, global_rule in enumerate(global_rules, 1):
        ruleid = rid(global_rule)
        if not ruleid:
            continue
        app_id = first(global_rule, "applicationTypeID", "applicationTypeId")
        app_name = text_value(first(global_rule, "applicationTypeName"))
        if app_name == NO_DATA and app_id not in (None, ""):
            key = str(app_id)
            if key not in app_cache:
                try:
                    app_cache[key] = dsm.application_type(app_id)
                except Exception as exc:
                    app_cache[key] = {}
                    errors.append({
                        "Source": "Trend Micro Application Type",
                        "IP Address": "",
                        "Hostname": "",
                        "Error": f"Application Type ID={app_id}; {type(exc).__name__}: {exc}",
                    })
            app_name = text_value(first(app_cache[key], "name", "displayName"))

        assignments = applied.get(ruleid, [])
        modes = {item["Mode"] for item in assignments if item["Mode"] != NO_DATA}
        cves = split_cves(all_cves(global_rule))
        qids = kb.qids_for_cves(cves)
        for cve in cves:
            trend_cve_to_rules.setdefault(cve, set()).add(ruleid)

        if "Prevent" in modes:
            classification = "Prevented"
        elif "Detect Only" in modes:
            classification = "Detected"
        elif "Off" in modes:
            classification = "Neither - Off"
        elif assignments:
            classification = "Neither - Mode Unavailable"
        else:
            classification = "Preventable"

        trend_output.append({
            "Inventory Scope": (
                "Selected IPs: " + "; ".join(sorted(selected_ips))
                if selected_ips
                else "Full DSM Estate"
            ),
            "Scoped Computer Count": len(computers),
            "Rule ID": ruleid,
            "Identifier": text_value(first(global_rule, "identifier")),
            "Name": text_value(first(global_rule, "name", "displayName", "title")),
            "Application Type": app_name,
            "Priority": field(global_rule, "priority", "rulePriority"),
            "Severity": field(global_rule, "severity", "severityLevel", "ruleSeverity"),
            "Type": field(global_rule, "type", "ruleType", "vulnerabilityType"),
            "CVE": "; ".join(cves) or NO_DATA,
            "CVSS Score": field(global_rule, "cvssScore", "cvssBaseScore", "cvssV3BaseScore", "cvssV2BaseScore", "cvss"),
            "Last Updated": epoch_to_date(nested(global_rule, {"lastupdated", "lastupdateddate", "lastmodified", "lastmodifieddate", "lastmodifiedtimestamp", "lastupdatetime"})),
            "Applied": "Yes" if assignments else "No",
            "Applied Computer Count": len({item["Computer ID"] for item in assignments}),
            "Applied Computers": club(item["Hostname"] for item in assignments),
            "Applied IP Addresses": club(item["IP Address"] for item in assignments),
            "Applied Modes": club(item["Mode"] for item in assignments),
            "Qualys KB CVE Available": "Yes" if qids else "No",
            "Qualys QID": "; ".join(sorted(qids)),
            "Protection Classification": classification,
            "Preventable": "Yes" if classification == "Preventable" else "No",
            "Prevented": "Yes" if classification == "Prevented" else "No",
            "Detected": "Yes" if classification == "Detected" else "No",
            "Neither": "Yes" if classification.startswith("Neither") else "No",
        })
        if index == 1 or index % 250 == 0 or index == len(global_rules):
            progress.update("Trend Micro global rule catalog", index, len(global_rules), ruleid)

    # Complete Qualys KnowledgeBase inventory, including QIDs/CVEs with no Trend rule.
    qualys_output: List[Dict[str, Any]] = []
    kb_rows = kb.all_qid_rows()
    for index, row in enumerate(kb_rows, 1):
        cves = split_cves(row["CVE"])
        mapped_rule_ids = sorted({rid_value for cve in cves for rid_value in trend_cve_to_rules.get(cve, set())})
        mapped_trend_rows = [item for item in trend_output if item["Rule ID"] in mapped_rule_ids]
        classifications = {item["Protection Classification"] for item in mapped_trend_rows}
        if not mapped_rule_ids:
            kb_classification = "Neither - No Trend Micro Rule"
        elif "Prevented" in classifications:
            kb_classification = "Prevented"
        elif "Detected" in classifications:
            kb_classification = "Detected"
        elif "Preventable" in classifications:
            kb_classification = "Preventable"
        else:
            kb_classification = "Neither"

        qualys_output.append({
            "Inventory Scope": (
                "Selected IPs: " + "; ".join(sorted(selected_ips))
                if selected_ips
                else "Full DSM Estate"
            ),
            "Scoped Computer Count": len(computers),
            **row,
            "Trend Micro Rule Available": "Yes" if mapped_rule_ids else "No",
            "Trend Micro Rule ID": "; ".join(mapped_rule_ids),
            "Trend Micro Rule Name": club(item["Name"] for item in mapped_trend_rows),
            "Trend Micro Applied": "Yes" if any(item["Applied"] == "Yes" for item in mapped_trend_rows) else "No",
            "Trend Micro Applied Modes": club(item["Applied Modes"] for item in mapped_trend_rows),
            "Protection Classification": kb_classification,
            "Preventable": "Yes" if kb_classification == "Preventable" else "No",
            "Prevented": "Yes" if kb_classification == "Prevented" else "No",
            "Detected": "Yes" if kb_classification == "Detected" else "No",
            "Neither": "Yes" if kb_classification.startswith("Neither") else "No",
        })
        if index == 1 or index % 1000 == 0 or index == len(kb_rows):
            progress.update("Complete Qualys KB mapping", index, len(kb_rows), row["QID"])

    return trend_output, qualys_output, errors


def export_rule_inventory(
    path: Path,
    trend_rows: List[Dict[str, Any]],
    qualys_rows: List[Dict[str, Any]],
    errors: List[Dict[str, Any]],
    progress: ProgressBar,
) -> None:
    trend_columns = [
        "Inventory Scope", "Scoped Computer Count",
        "Rule ID", "Identifier", "Name", "Application Type", "Priority",
        "Severity", "Type", "CVE", "CVSS Score", "Last Updated",
        "Applied", "Applied Computer Count", "Applied Computers",
        "Applied IP Addresses", "Applied Modes", "Qualys KB CVE Available",
        "Qualys QID", "Protection Classification", "Preventable",
        "Prevented", "Detected", "Neither",
    ]
    qualys_columns = [
        "Inventory Scope", "Scoped Computer Count",
        "QID", "Qualys Title", "Qualys Severity", "CVE",
        "Qualys Last Modified", "Trend Micro Rule Available",
        "Trend Micro Rule ID", "Trend Micro Rule Name", "Trend Micro Applied",
        "Trend Micro Applied Modes", "Protection Classification",
        "Preventable", "Prevented", "Detected", "Neither",
    ]
    progress.update("Build rule inventory workbook", 0, 3, "Preparing")
    path.parent.mkdir(parents=True, exist_ok=True)
    wb = Workbook()
    wb.remove(wb.active)
    sheet(wb, "Trend Micro Rule Inventory", trend_rows, trend_columns, "C65911")
    progress.update("Build rule inventory workbook", 1, 3, "Trend Micro catalog")
    sheet(wb, "Qualys KB Inventory", qualys_rows, qualys_columns, "2F75B5")
    progress.update("Build rule inventory workbook", 2, 3, "Complete Qualys KB")
    sheet(wb, "Errors", errors, ["Source", "IP Address", "Hostname", "Error"], "7030A0")
    wb.save(path)
    progress.update("Build rule inventory workbook", 3, 3, "Workbook saved")



def build_ip_cve_instances(trend_rows, correlation_rows):
    """Return one consolidated row per unique IP address and CVE."""
    value_fields = [
        "Hostnames", "Sources", "Qualys QIDs", "Qualys Titles",
        "Qualys Severities", "Qualys Statuses", "Ports", "Protocols",
        "Correlation Statuses", "Trend Names", "Trend Application Types",
        "Trend Priorities", "Trend Severities", "Trend Modes", "Trend Types",
        "Trend Rule IDs", "Trend CVSS Scores", "Trend Last Updated",
    ]
    instances = {}

    def ensure(ip, cve):
        return instances.setdefault(
            (ip, cve), {field_name: set() for field_name in value_fields}
        )

    def add(target, field_name, value):
        for item in re.split(r"[;,]", str(value or "")):
            item = item.strip()
            if item and item != NO_DATA:
                target[field_name].add(item)

    for row in trend_rows:
        for ip in split_ips(row.get("IP Address")):
            for cve in split_cves(row.get("CVE")):
                item = ensure(ip, cve)
                item["Sources"].add("Trend Micro")
                add(item, "Hostnames", row.get("Hostname"))
                add(item, "Trend Names", row.get("Name"))
                add(item, "Trend Application Types", row.get("Application Type"))
                add(item, "Trend Priorities", row.get("Priority"))
                add(item, "Trend Severities", row.get("Severity"))
                add(item, "Trend Modes", row.get("Mode"))
                add(item, "Trend Types", row.get("Type"))
                add(item, "Trend Rule IDs", row.get("Rule ID"))
                add(item, "Trend CVSS Scores", row.get("CVSS Score"))
                add(item, "Trend Last Updated", row.get("Last Updated"))

    for row in correlation_rows:
        ip = str(row.get("IP Address", "")).strip()
        if not ip:
            continue
        for cve in split_cves(row.get("CVE")):
            item = ensure(ip, cve)
            if str(row.get("QID", "")).strip():
                item["Sources"].add("Qualys")
            mappings = {
                "Hostnames": "Hostname",
                "Qualys QIDs": "QID",
                "Qualys Titles": "Qualys Title",
                "Qualys Severities": "Qualys Severity",
                "Qualys Statuses": "Qualys Status",
                "Ports": "Port",
                "Protocols": "Protocol",
                "Correlation Statuses": "Correlation Status",
            }
            for target_field, source_field in mappings.items():
                add(item, target_field, row.get(source_field))

    rows = []
    for (ip, cve), values in sorted(instances.items()):
        sources = values["Sources"]
        source = (
            "Present in Both" if sources == {"Qualys", "Trend Micro"}
            else "Qualys Only" if "Qualys" in sources
            else "Trend Micro Only"
        )
        modes = values["Trend Modes"]
        rows.append({
            "Instance UID": f"{ip}+{cve}",
            "IP Address": ip,
            "Hostname": "; ".join(sorted(values["Hostnames"])) or NO_DATA,
            "CVE": cve,
            "Source": source,
            "Qualys QID": "; ".join(sorted(values["Qualys QIDs"])),
            "Qualys Title": "; ".join(sorted(values["Qualys Titles"])),
            "Qualys Severity": "; ".join(sorted(values["Qualys Severities"])),
            "Qualys Status": "; ".join(sorted(values["Qualys Statuses"])),
            "Port": "; ".join(sorted(values["Ports"])),
            "Protocol": "; ".join(sorted(values["Protocols"])),
            "Correlation Status": source,
            "Trend Micro Rule Available": "Yes" if values["Trend Rule IDs"] else "No",
            "Trend Micro Rule ID": "; ".join(sorted(values["Trend Rule IDs"])),
            "Trend Micro Name": "; ".join(sorted(values["Trend Names"])),
            "Trend Micro Application Type": "; ".join(sorted(values["Trend Application Types"])),
            "Trend Micro Priority": "; ".join(sorted(values["Trend Priorities"])),
            "Trend Micro Severity": "; ".join(sorted(values["Trend Severities"])),
            "Trend Micro Mode": "; ".join(sorted(modes)) or NO_DATA,
            "Prevent": "Yes" if "Prevent" in modes else "No",
            "Detect Only": "Yes" if "Detect Only" in modes else "No",
            "Off": "Yes" if "Off" in modes else "No",
            "Trend Micro Type": "; ".join(sorted(values["Trend Types"])),
            "Trend Micro CVSS Score": "; ".join(sorted(values["Trend CVSS Scores"])),
            "Trend Micro Last Updated": "; ".join(sorted(values["Trend Last Updated"])),
        })
    return rows

def sheet(wb,name,rows,columns,color):
    ws=wb.create_sheet(name); ws.freeze_panes="A2"; ws.append(columns)
    for r in rows: ws.append([r.get(c,"") for c in columns])
    for c in ws[1]: c.fill=PatternFill("solid",fgColor=color); c.font=Font(color="FFFFFF",bold=True); c.alignment=Alignment(horizontal="center",wrap_text=True)
    ws.auto_filter.ref=ws.dimensions
    for col in range(1,len(columns)+1):
        vals=[str(ws.cell(row,col).value or "") for row in range(1,min(ws.max_row,250)+1)]; ws.column_dimensions[get_column_letter(col)].width=min(max(max(map(len,vals))+2,12),55)
    for row in ws.iter_rows(min_row=2):
        for c in row: c.alignment=Alignment(vertical="top",wrap_text=True)
def export(
    path,
    trend,
    qualys,
    errors,
    progress: ProgressBar,
    include_ip_cve_instances=False,
):
    total_steps = 4 if include_ip_cve_instances else 3
    progress.update("Build Excel workbook", 0, total_steps, "Preparing data")
    path.parent.mkdir(parents=True, exist_ok=True)
    wb = Workbook()
    wb.remove(wb.active)
    tcols = [
        "IP Address", "Hostname", "Computer ID", "Rule ID", "Name",
        "Application Type", "Priority", "Severity", "Mode", "Type", "CVE",
        "CVSS Score", "Last Updated",
    ]
    qcols = [
        "UID", "IP Address", "Hostname", "QID", "CVE", "Qualys Title",
        "Qualys Severity", "Qualys Status", "Port", "Protocol",
        "Correlation Status", "Trend Micro Name", "Trend Micro Application Type",
        "Trend Micro Priority", "Trend Micro Severity", "Trend Micro Mode",
        "Trend Micro Type", "Trend Micro Rule ID", "Trend Micro CVSS Score",
        "Trend Micro Last Updated",
    ]
    sheet(wb, "Trend Micro Computer Rules", trend, tcols, "C65911")
    progress.update("Build Excel workbook", 1, total_steps, "Trend Micro Computer Rules")
    sheet(wb, "Qualys Correlation", qualys, qcols, "2F75B5")
    progress.update("Build Excel workbook", 2, total_steps, "Qualys Correlation")

    final_step = 3
    if include_ip_cve_instances:
        instance_columns = [
            "Instance UID", "IP Address", "Hostname", "CVE", "Source",
            "Qualys QID", "Qualys Title", "Qualys Severity", "Qualys Status",
            "Port", "Protocol", "Correlation Status",
            "Trend Micro Rule Available", "Trend Micro Rule ID",
            "Trend Micro Name", "Trend Micro Application Type",
            "Trend Micro Priority", "Trend Micro Severity", "Trend Micro Mode",
            "Prevent", "Detect Only", "Off", "Trend Micro Type",
            "Trend Micro CVSS Score", "Trend Micro Last Updated",
        ]
        instance_rows = build_ip_cve_instances(trend, qualys)
        sheet(wb, "IP CVE Instances", instance_rows, instance_columns, "008C95")
        progress.update("Build Excel workbook", 3, total_steps, "IP CVE Instances")
        final_step = 4

    sheet(wb, "Errors", errors, ["Source", "IP Address", "Hostname", "Error"], "7030A0")
    wb.save(path)
    progress.update("Build Excel workbook", final_step, total_steps, "Workbook saved")


def args():
    p=argparse.ArgumentParser(description="Trend Micro computer IPS details with a shared Qualys KnowledgeBase")
    p.add_argument("--dsm-url",default=os.getenv("DSM_URL")); p.add_argument("--dsm-key",default=os.getenv("DSM_API_KEY")); p.add_argument("--dsm-version",default=os.getenv("DSM_API_VERSION","v1"))
    p.add_argument("--qualys-url",default=os.getenv("QUALYS_URL")); p.add_argument("--qualys-user",default=os.getenv("QUALYS_USERNAME")); p.add_argument("--qualys-password",default=os.getenv("QUALYS_PASSWORD"))
    p.add_argument("--common-kb",default=os.getenv("QUALYS_COMMON_KB_FILE",r"C:\DSMReports\Cache\qualys_knowledgebase.sqlite")); p.add_argument("--refresh-kb",action="store_true"); p.add_argument("--kb-max-age-hours",type=float,default=24)
    p.add_argument("--output",default="TrendMicro_Qualys_Reworked.xlsx"); p.add_argument("--trend-rule-inventory-only", action="store_true", help="Export the entire Trend Micro IPS rule catalog and complete Qualys KB mapping; application state is evaluated across the full estate unless --rule-inventory-ip is provided; Host Detection is not called"); p.add_argument("--rule-inventory-ip", action="append", default=[], help="Scope --trend-rule-inventory-only application checks to one or more IPs; repeat this option or provide comma-separated IPs"); p.add_argument("--ip",action="append",default=[]); p.add_argument("--ip-file"); p.add_argument("--ip-cve-instances", action="store_true", help="Add an IP CVE Instances worksheet with one unique row per IP address and CVE") ; p.add_argument("--timeout",type=int,default=300); p.add_argument("--qualys-ip-batch-size",type=int,default=25); p.add_argument("--detection-cache-hours",type=float,default=4); p.add_argument("--dsm-insecure",action="store_true"); p.add_argument("--qualys-insecure",action="store_true"); return p.parse_args()
def targets(a):
    text=" ".join(a.ip)
    if a.ip_file:text+=" "+Path(a.ip_file).read_text(encoding="utf-8-sig")
    return set(split_ips(text))
def rule_inventory_targets(a):
    """Return validated IPs supplied specifically for rule-inventory mode."""
    return set(split_ips(" ".join(a.rule_inventory_ip)))
def main():
    a=args(); output=Path(a.output).expanduser().resolve(); output.parent.mkdir(parents=True,exist_ok=True); log=Log(output.with_suffix(".log"))
    durl=(a.dsm_url or input("DSM URL: ")).rstrip("/"); durl=durl if durl.endswith("/api") else durl+"/api"; dkey=a.dsm_key or getpass.getpass("DSM API key: ")
    qurl=(a.qualys_url or input("Qualys URL: ")).rstrip("/"); quser=a.qualys_user or input("Qualys username: "); qpass=a.qualys_password or getpass.getpass("Qualys password: ")
    progress = ProgressBar()
    dsm = DSM(durl, dkey, a.dsm_version, a.timeout, not a.dsm_insecure)
    q = Qualys(qurl, quser, qpass, a.timeout, not a.qualys_insecure, log)
    kb = CommonKB(Path(a.common_kb).expanduser().resolve())
    trend=[]; qualys=[]; errors=[]
    try:
        if a.refresh_kb or not kb.fresh(a.kb_max_age_hours):
            kb.download_full(q, output.with_suffix(".qualys_kb_download.xml"), progress)
        else:
            progress.message("QUALYS KB", f"Using common database: {kb.path} ({kb.count():,} QIDs)")

        if a.trend_rule_inventory_only:
            inventory_ips = rule_inventory_targets(a)
            if a.ip or a.ip_file:
                progress.message(
                    "RULE INVENTORY",
                    "--ip/--ip-file apply only to normal correlation mode; "
                    "use --rule-inventory-ip for rule inventory scope",
                )
            if inventory_ips:
                progress.message(
                    "RULE INVENTORY",
                    "Evaluating rule application for selected IPs: "
                    + ", ".join(sorted(inventory_ips)),
                )
            else:
                progress.message(
                    "RULE INVENTORY",
                    "No --rule-inventory-ip supplied; evaluating the full DSM estate",
                )
            trend_rule_rows, qualys_kb_rows, rule_errors = collect_rule_inventory(
                dsm, kb, inventory_ips, progress, log
            )
            errors += rule_errors
            export_rule_inventory(
                output, trend_rule_rows, qualys_kb_rows, errors, progress
            )
        else:
            trend, errs = collect_trend(dsm, targets(a), log, progress)
            errors += errs
            qualys = correlate(q, kb, trend, a.detection_cache_hours, a.qualys_ip_batch_size, progress)
            export(
                output, trend, qualys, errors, progress,
                include_ip_cve_instances=a.ip_cve_instances,
            )
        print(f"\nCompleted\nExcel: {output}\nCommon KB: {kb.path}\nLog: {output.with_suffix('.log')}"); return 0
    except Exception as exc:
        errors.append({"Source":"Fatal","Error":f"{type(exc).__name__}: {exc}"}); export(
            output, trend, qualys, errors, progress,
            include_ip_cve_instances=a.ip_cve_instances,
        ); log.error(str(exc)); print(f"Fatal error: {type(exc).__name__}: {exc}\nPartial Excel: {output}"); return 1
    finally: dsm.close(); q.close(); kb.close()
if __name__=="__main__": raise SystemExit(main())
