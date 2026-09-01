from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
NO_DATA = "No Data"


class ProgressBar:
    """Small dependency-free progress display suitable for long API operations."""

    def __init__(self, width: int = 32, enabled: bool = True) -> None:
        self.width = width
        self.enabled = enabled
        self.last_length = 0

    def update(self, stage: str, current: int, total: int, detail: str = "") -> None:
        if not self.enabled:
            return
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
        if not self.enabled:
            return
        if self.last_length:
            print()
            self.last_length = 0
        print(f"[{stage}] {detail}")


def first(obj: dict[str, Any], *keys: str, default: Any = None) -> Any:
    for key in keys:
        if key in obj and obj[key] not in (None, ""):
            return obj[key]
    return default


def listify(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    return [] if value is None else [value]


def flatten(value: Any) -> Iterable[Any]:
    if isinstance(value, dict):
        for item in value.values():
            yield from flatten(item)
    elif isinstance(value, list):
        for item in value:
            yield from flatten(item)
    else:
        yield value


def nested(obj: Any, normalized_keys: set[str]) -> Any:
    """Compatibility lookup for DSM versions that use different field casing."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            normalized = re.sub(r"[^a-z0-9]", "", key.lower())
            if normalized in normalized_keys and value not in (None, "", [], {}):
                return value
        for value in obj.values():
            result = nested(value, normalized_keys)
            if result not in (None, "", [], {}):
                return result
    elif isinstance(obj, list):
        for value in obj:
            result = nested(value, normalized_keys)
            if result not in (None, "", [], {}):
                return result
    return None


def text_value(value: Any) -> str:
    if isinstance(value, dict):
        value = first(value, "value", "name", "displayName", "score")
    if isinstance(value, list):
        return combine_unique(value)
    text = str(value or "").strip()
    return text or NO_DATA


def split_cves(value: Any) -> list[str]:
    return sorted({match.upper() for match in CVE_RE.findall(str(value or ""))})


def all_cves(obj: Any) -> str:
    return "; ".join(split_cves(" ".join(str(item) for item in flatten(obj)))) or NO_DATA


def mode_value(rule: dict[str, Any]) -> str:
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

    raw = nested(
        rule,
        {
            "behavior",
            "behaviormode",
            "rulebehavior",
            "rulemode",
            "defaultbehavior",
            "defaultmode",
            "mode",
        },
    )
    text = str(raw or "").strip().lower().replace("_", " ").replace("-", " ")
    if "detect" in text:
        return "Detect Only"
    if "prevent" in text or "block" in text:
        return "Prevent"
    if text in {"off", "disabled"}:
        return "Off"
    return NO_DATA


def _parse_ip(token: str) -> str:
    clean = token.split("%", 1)[0]
    try:
        return str(ipaddress.ip_interface(clean).ip)
    except ValueError:
        return str(ipaddress.ip_address(clean))


def parse_ip_tokens(value: Any, *, allow_empty: bool = False) -> list[str]:
    """Strictly parse user-supplied IPs; never turn bad input into full scope."""
    tokens = [token for token in re.split(r"[,;\s]+", str(value or "")) if token]
    if not tokens and not allow_empty:
        raise ValueError("At least one IP address is required")
    result: list[str] = []
    invalid: list[str] = []
    for token in tokens:
        try:
            parsed = _parse_ip(token)
        except ValueError:
            invalid.append(token)
            continue
        if parsed not in result:
            result.append(parsed)
    if invalid:
        raise ValueError("Invalid IP address(es): " + ", ".join(invalid))
    return result


def split_ips_loose(value: Any) -> list[str]:
    """Best-effort parser for untrusted API fields, where invalid values are ignored."""
    result: list[str] = []
    for token in re.split(r"[,;\s]+", str(value or "")):
        if not token:
            continue
        try:
            parsed = _parse_ip(token)
        except ValueError:
            continue
        if parsed not in result:
            result.append(parsed)
    return result


def computer_ips(obj: Any) -> list[str]:
    result: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            normalized = re.sub(r"[^a-z]", "", key.lower())
            if normalized in {
                "ip",
                "ipaddress",
                "lastipused",
                "primaryip",
                "primaryipaddress",
            }:
                result.extend(split_ips_loose(value))
            elif isinstance(value, (dict, list)):
                result.extend(computer_ips(value))
    elif isinstance(obj, list):
        for value in obj:
            result.extend(computer_ips(value))
    return list(dict.fromkeys(result))


def combine_unique(values: Iterable[Any]) -> str:
    """Combine atomic values without corrupting legitimate commas or semicolons."""
    output: list[str] = []
    for value in values:
        candidates = value if isinstance(value, (list, tuple, set)) else [value]
        for candidate in candidates:
            text = str(candidate or "").strip()
            if text and text != NO_DATA and text not in output:
                output.append(text)
    return "; ".join(output) or NO_DATA


def clean_port(value: Any) -> str:
    text = str(value or "").strip().replace("\r", "").replace("\n", "")
    if text.lower() in {"", "n/a", "na", "none", "n/a (non-port finding)"}:
        return ""
    return text


def epoch_to_date(value: Any) -> str:
    if value in (None, ""):
        return NO_DATA
    if isinstance(value, (int, float)) or str(value).isdigit():
        number = float(value)
        if number > 10_000_000_000:
            number /= 1000
        try:
            return datetime.fromtimestamp(number, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except (ValueError, OSError, OverflowError):
            pass
    return str(value)


def field(rule: dict[str, Any], *candidates: str) -> str:
    normalized = {re.sub(r"[^a-z0-9]", "", item.lower()) for item in candidates}
    return text_value(nested(rule, normalized))


def rule_id(rule: dict[str, Any]) -> str:
    return str(
        first(
            rule,
            "ID",
            "id",
            "ruleID",
            "ruleId",
            "intrusionPreventionRuleID",
            "intrusionPreventionRuleId",
            default="",
        )
    ).strip()

