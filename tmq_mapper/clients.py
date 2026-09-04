from __future__ import annotations

import time
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from typing import Any, TypeAlias, TypeVar
from urllib.parse import urlparse

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.exceptions import InsecureRequestWarning
from urllib3.util.retry import Retry

from .utils import clean_port, first, listify, rule_id

ACTIVE_STATUSES = ("New", "Active", "Re-Opened")
ALL_STATUSES = ACTIVE_STATUSES + ("Fixed",)
TClient = TypeVar("TClient", bound="RestClient")
TLSVerify: TypeAlias = bool | str


class RestClient:
    def __init__(
        self,
        base_url: str,
        headers: dict[str, str],
        timeout: int,
        verify: TLSVerify,
        auth: tuple[str, str] | None = None,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be greater than zero")
        self.base_url = base_url.rstrip("/")
        parsed = urlparse(self.base_url)
        if parsed.scheme not in {"https", "http"} or not parsed.netloc:
            raise ValueError(f"Invalid API URL: {base_url}")
        if parsed.scheme != "https" and verify:
            raise ValueError("API URLs must use HTTPS unless insecure mode is explicit")
        self.timeout = timeout
        self.verify = verify
        if verify is False:
            # Insecure mode is an explicit CLI choice. Avoid emitting the same
            # warning for every API request; the CLI prints one clear warning.
            urllib3.disable_warnings(InsecureRequestWarning)
        self.session = requests.Session()
        self.session.verify = verify
        self.session.headers.update(headers)
        self.session.auth = auth
        retry = Retry(
            total=4,
            connect=4,
            read=4,
            status=4,
            allowed_methods=frozenset({"GET", "POST"}),
            status_forcelist=(429, 500, 502, 503, 504),
            backoff_factor=1,
            respect_retry_after_header=True,
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry, pool_connections=10, pool_maxsize=10)
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)

    def close(self) -> None:
        self.session.close()

    def __enter__(self: TClient) -> TClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class DSMClient(RestClient):
    def __init__(
        self,
        url: str,
        api_key: str,
        version: str,
        timeout: int,
        verify: TLSVerify,
    ) -> None:
        normalized = url.rstrip("/")
        if not normalized.endswith("/api"):
            normalized += "/api"
        super().__init__(
            normalized,
            {
                "api-version": version,
                "api-secret-key": api_key,
                "Accept": "application/json",
            },
            timeout,
            verify,
        )

    def get(self, path: str, params: dict[str, str] | None = None) -> Any:
        response = self.session.get(
            self.base_url + path,
            params=params,
            timeout=(20, self.timeout),
            verify=self.verify,
        )
        if not response.ok:
            raise RuntimeError(f"DSM HTTP {response.status_code}: {response.text[:1200]}")
        return response.json()

    def post_json(self, path: str, payload: dict[str, Any]) -> Any:
        response = self.session.post(
            self.base_url + path,
            json=payload,
            timeout=(20, self.timeout),
            verify=self.verify,
        )
        if not response.ok:
            raise RuntimeError(f"DSM HTTP {response.status_code}: {response.text[:1200]}")
        return response.json()

    def computers(self) -> list[dict[str, Any]]:
        data = self.get("/computers", {"expand": "all", "overrides": "false"})
        values = listify(first(data, "computers", "items", default=[]))
        return [item for item in values if isinstance(item, dict)]

    def contextual_rules(self, computer_id: str) -> list[dict[str, Any]]:
        data = self.get(
            f"/computers/{computer_id}/intrusionprevention/rules",
            {"overrides": "false"},
        )
        values = listify(first(data, "intrusionPreventionRules", "rules", "items", default=[]))
        return [item for item in values if isinstance(item, dict)]

    def application_type(self, application_type_id: str) -> dict[str, Any]:
        return self.get(f"/applicationtypes/{application_type_id}", {"overrides": "false"})

    def all_global_rules(self, page_size: int = 5000) -> list[dict[str, Any]]:
        if page_size <= 0:
            raise ValueError("page_size must be greater than zero")
        rules: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        last_id = 0
        while True:
            payload = {
                "maxItems": page_size,
                "searchCriteria": [{"idValue": last_id, "idTest": "greater-than"}],
                "sortByObjectID": True,
            }
            data = self.post_json("/intrusionpreventionrules/search", payload)
            if isinstance(data, dict):
                batch = listify(
                    first(data, "intrusionPreventionRules", "rules", "items", default=[])
                )
            else:
                batch = listify(data)
            batch = [item for item in batch if isinstance(item, dict)]
            if not batch:
                break
            new_rules: list[dict[str, Any]] = []
            numeric_ids: list[int] = []
            for rule in batch:
                current = rule_id(rule)
                if not current or current in seen_ids:
                    continue
                seen_ids.add(current)
                new_rules.append(rule)
                if current.isdigit():
                    numeric_ids.append(int(current))
            if not new_rules or not numeric_ids:
                raise RuntimeError("DSM IPS rule pagination stopped making progress")
            new_last_id = max(numeric_ids)
            if new_last_id <= last_id:
                raise RuntimeError("DSM IPS rule pagination did not advance")
            rules.extend(new_rules)
            last_id = new_last_id
        return rules


class QualysClient(RestClient):
    def __init__(
        self,
        url: str,
        username: str,
        password: str,
        timeout: int,
        verify: TLSVerify,
        statuses: Sequence[str] = ACTIVE_STATUSES,
    ) -> None:
        unknown = set(statuses) - set(ALL_STATUSES)
        if unknown:
            raise ValueError("Unsupported Qualys status(es): " + ", ".join(sorted(unknown)))
        self.statuses = tuple(statuses)
        super().__init__(
            url,
            {"X-Requested-With": "TM-Q-Correlation/4.0", "Accept": "application/xml"},
            timeout,
            verify,
            (username, password),
        )

    def post(self, path: str, data: dict[str, str], stream: bool = False) -> requests.Response:
        url = self.base_url + path
        for attempt in range(6):
            response = self.session.post(
                url,
                data=data,
                timeout=(20, self.timeout),
                verify=self.verify,
                stream=stream,
            )
            if response.status_code == 409 and not stream:
                try:
                    root = ET.fromstring(response.content)
                except ET.ParseError:
                    root = None
                code = root.findtext(".//CODE", "").strip() if root is not None else ""
                wait = 0
                if root is not None:
                    for item in root.findall(".//ITEM"):
                        if item.findtext("KEY", "").strip() == "SECONDS_TO_WAIT":
                            try:
                                wait = int(item.findtext("VALUE", "0"))
                            except ValueError:
                                wait = 0
                if code in {"1960", "1965"} and attempt < 5:
                    time.sleep(max(wait, 60 if code == "1965" else 30) + 30)
                    continue
            if not response.ok:
                body = response.text[:1500] if not stream else "stream request rejected"
                raise RuntimeError(f"Qualys HTTP {response.status_code}: {body}")
            return response
        raise RuntimeError("Qualys retries exhausted")

    def _validate_next_url(self, url: str) -> str:
        expected = urlparse(self.base_url)
        actual = urlparse(url)
        if actual.scheme != "https" or actual.netloc != expected.netloc:
            raise RuntimeError("Qualys pagination returned an untrusted URL")
        return url

    def detections(self, ips: Sequence[str]) -> list[dict[str, str]]:
        response = self.post(
            "/api/4.0/fo/asset/host/vm/detection/",
            {
                "action": "list",
                "ips": ",".join(ips),
                "status": ",".join(self.statuses),
                "show_igs": "0",
                "show_results": "0",
                "truncation_limit": "1000",
            },
        )
        root = ET.fromstring(response.content)
        rows: list[dict[str, str]] = []
        while True:
            for host in root.findall(".//HOST_LIST/HOST"):
                ip = (host.findtext("IP") or "").strip()
                for detection in host.findall("./DETECTION_LIST/DETECTION"):
                    rows.append(
                        {
                            "ip": ip,
                            "qid": (detection.findtext("QID") or "").strip(),
                            "status": (detection.findtext("STATUS") or "").strip(),
                            "port": clean_port(detection.findtext("PORT")),
                            "protocol": (detection.findtext("PROTOCOL") or "").strip(),
                        }
                    )
            next_url = root.findtext(".//WARNING/URL")
            if not next_url:
                break
            trusted_url = self._validate_next_url(next_url.strip())
            next_response = self.session.get(
                trusted_url, timeout=(20, self.timeout), verify=self.verify
            )
            if not next_response.ok:
                raise RuntimeError(
                    f"Qualys pagination HTTP {next_response.status_code}: "
                    f"{next_response.text[:1000]}"
                )
            root = ET.fromstring(next_response.content)
        return rows

    def check(self) -> None:
        self.post(
            "/api/4.0/fo/knowledge_base/vuln/",
            {"action": "list", "ids": "6", "details": "Basic"},
        )

