from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Any

from .cache import KnowledgeBase
from .clients import DSMClient, QualysClient
from .utils import (
    NO_DATA,
    ProgressBar,
    all_cves,
    combine_unique,
    computer_ips,
    epoch_to_date,
    field,
    first,
    listify,
    mode_value,
    nested,
    rule_id,
    split_cves,
    split_ips_loose,
    text_value,
)

Row = dict[str, Any]


def extract_rule_row(
    context: dict[str, Any], global_rule: dict[str, Any], application_name: str
) -> Row:
    return {
        "Name": text_value(
            first(
                global_rule,
                "name",
                "displayName",
                "title",
                default=first(context, "name", "displayName"),
            )
        ),
        "Application Type": application_name,
        "Priority": field(global_rule, "priority", "rulePriority"),
        "Severity": field(global_rule, "severity", "severityLevel", "ruleSeverity"),
        "Mode": mode_value(context),
        "Type": field(global_rule, "type", "ruleType", "vulnerabilityType"),
        "CVE": all_cves(global_rule),
        "CVSS Score": field(
            global_rule,
            "cvssScore",
            "cvssBaseScore",
            "cvssV3BaseScore",
            "cvssV2BaseScore",
            "cvss",
        ),
        "Last Updated": epoch_to_date(
            nested(
                global_rule,
                {
                    "lastupdated",
                    "lastupdateddate",
                    "lastmodified",
                    "lastmodifieddate",
                    "lastmodifiedtimestamp",
                    "lastupdatetime",
                },
            )
        ),
    }


def _application_name(
    dsm: DSMClient,
    context: dict[str, Any],
    global_rule: dict[str, Any],
    cache: dict[str, dict[str, Any]],
    errors: list[Row],
) -> str:
    application_id = first(
        global_rule,
        "applicationTypeID",
        "applicationTypeId",
        default=first(context, "applicationTypeID", "applicationTypeId"),
    )
    name = text_value(
        first(
            global_rule,
            "applicationTypeName",
            default=first(context, "applicationTypeName"),
        )
    )
    if name != NO_DATA or application_id in (None, ""):
        return name
    key = str(application_id)
    if key not in cache:
        try:
            cache[key] = dsm.application_type(key)
        except Exception as exc:
            cache[key] = {}
            errors.append(
                {
                    "Source": "Trend Micro Application Type",
                    "IP Address": "",
                    "Hostname": "",
                    "Error": f"Application Type ID={key}; {type(exc).__name__}: {exc}",
                }
            )
    return text_value(first(cache[key], "name", "displayName"))


def collect_trend(
    dsm: DSMClient,
    targets: set[str] | None,
    progress: ProgressBar,
    logger: logging.Logger,
) -> tuple[list[Row], list[Row]]:
    computers = dsm.computers()
    selected = (
        computers
        if targets is None
        else [item for item in computers if set(computer_ips(item)) & targets]
    )
    if not selected:
        raise ValueError("No DSM computers matched the requested IP filter")

    progress.message("Trend Micro", "Downloading the global IPS rule catalog once")
    global_rules = dsm.all_global_rules()
    global_by_id = {rule_id(item): item for item in global_rules if rule_id(item)}
    rows: list[Row] = []
    errors: list[Row] = []
    application_cache: dict[str, dict[str, Any]] = {}

    for index, computer in enumerate(selected, 1):
        computer_id = str(first(computer, "ID", "id", default=""))
        hostname = text_value(first(computer, "hostName", "displayName"))
        ip_text = "; ".join(computer_ips(computer)) or NO_DATA
        progress.update("Trend Micro computers", index - 1, len(selected), hostname)
        try:
            for context in dsm.contextual_rules(computer_id):
                current_rule_id = rule_id(context)
                if not current_rule_id:
                    continue
                global_rule = global_by_id.get(current_rule_id)
                if global_rule is None:
                    errors.append(
                        {
                            "Source": "Trend Micro",
                            "IP Address": ip_text,
                            "Hostname": hostname,
                            "Error": (
                                f"Rule ID {current_rule_id} was absent from the global catalog"
                            ),
                        }
                    )
                    continue
                application_name = _application_name(
                    dsm, context, global_rule, application_cache, errors
                )
                rows.append(
                    {
                        "IP Address": ip_text,
                        "Hostname": hostname,
                        "Computer ID": computer_id,
                        "Rule ID": current_rule_id,
                        **extract_rule_row(context, global_rule, application_name),
                    }
                )
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            errors.append(
                {
                    "Source": "Trend Micro",
                    "IP Address": ip_text,
                    "Hostname": hostname,
                    "Error": message,
                }
            )
            logger.exception("Trend Micro computer collection failed: %s", computer_id)
        progress.update("Trend Micro computers", index, len(selected), hostname)
    return rows, errors


def _detection_groups(
    detections: Sequence[dict[str, str]], granularity: str
) -> list[tuple[str, list[dict[str, str]]]]:
    grouped: dict[tuple[str, ...], list[dict[str, str]]] = {}
    for detection in detections:
        qid = str(detection.get("qid", "")).strip()
        if not qid:
            continue
        key: tuple[str, ...]
        if granularity == "instance":
            key = (
                qid,
                detection.get("port", ""),
                detection.get("protocol", ""),
                detection.get("status", ""),
            )
        else:
            key = (qid,)
        grouped.setdefault(key, []).append(detection)
    return [(key[0], value) for key, value in grouped.items()]


def correlate(
    client: QualysClient,
    kb: KnowledgeBase,
    trend_rows: list[Row],
    source_id: str,
    cache_hours: float,
    batch_size: int,
    progress: ProgressBar,
    granularity: str = "qid",
) -> list[Row]:
    if batch_size <= 0:
        raise ValueError("qualys-ip-batch-size must be greater than zero")
    if cache_hours < 0:
        raise ValueError("detection-cache-hours cannot be negative")
    if granularity not in {"qid", "instance"}:
        raise ValueError("granularity must be 'qid' or 'instance'")

    ips = sorted({ip for row in trend_rows for ip in split_ips_loose(row.get("IP Address"))})
    detections_by_ip: dict[str, list[dict[str, str]]] = {}
    stale: list[str] = []
    for ip in ips:
        cached = kb.cached_detections(source_id, ip, cache_hours)
        if cached is None:
            stale.append(ip)
        else:
            detections_by_ip[ip] = cached

    total_batches = (len(stale) + batch_size - 1) // batch_size
    for start in range(0, len(stale), batch_size):
        batch = stale[start : start + batch_size]
        batch_number = start // batch_size + 1
        progress.update("Qualys Host Detection", batch_number - 1, total_batches)
        fetched = client.detections(batch)
        by_ip: dict[str, list[dict[str, str]]] = {ip: [] for ip in batch}
        for detection in fetched:
            if detection.get("ip") in by_ip:
                by_ip[str(detection["ip"])].append(detection)
        kb.save_detection_batch(source_id, by_ip)
        # Always use data fetched in this run, even when cache_hours is zero.
        detections_by_ip.update(by_ip)
        progress.update("Qualys Host Detection", batch_number, total_batches)

    trend_by_ip: dict[str, list[Row]] = {}
    trend_by_ip_cve: dict[str, dict[str, list[Row]]] = {}
    for row in trend_rows:
        for ip in split_ips_loose(row.get("IP Address")):
            trend_by_ip.setdefault(ip, []).append(row)
            for cve in split_cves(row.get("CVE")):
                trend_by_ip_cve.setdefault(ip, {}).setdefault(cve, []).append(row)

    all_qids = {
        str(item.get("qid", ""))
        for values in detections_by_ip.values()
        for item in values
        if item.get("qid")
    }
    metadata_by_qid = kb.metadata_many(all_qids)
    output: list[Row] = []
    matched_rules: set[tuple[str, str]] = set()

    for ip_index, ip in enumerate(ips, 1):
        progress.update("Local CVE correlation", ip_index - 1, len(ips), ip)
        detection_rows = detections_by_ip.get(ip, [])
        trend_for_ip = trend_by_ip.get(ip, [])
        for qid, qid_detections in _detection_groups(detection_rows, granularity):
            metadata = metadata_by_qid.get(qid, {"title": "", "severity": "", "cves": []})
            raw_cves = metadata.get("cves", [])
            qualys_cves = {str(item) for item in raw_cves} if isinstance(raw_cves, list) else set()
            matching_by_id: dict[str, Row] = {}
            for cve in qualys_cves:
                for trend_row in trend_by_ip_cve.get(ip, {}).get(cve, []):
                    current_rule_id = str(trend_row.get("Rule ID", ""))
                    matching_by_id[current_rule_id] = trend_row
                    matched_rules.add((ip, current_rule_id))
            matching = list(matching_by_id.values())
            port = combine_unique(item.get("port", "") for item in qid_detections)
            protocol = combine_unique(item.get("protocol", "") for item in qid_detections)
            if port == NO_DATA:
                port = ""
            if protocol == NO_DATA:
                protocol = ""
            uid_parts = [ip, qid, port]
            if granularity == "instance":
                uid_parts.extend(
                    [protocol, combine_unique(item.get("status", "") for item in qid_detections)]
                )
            output.append(
                {
                    "UID": "+".join(uid_parts),
                    "IP Address": ip,
                    "Hostname": combine_unique(row.get("Hostname") for row in trend_for_ip),
                    "QID": qid,
                    "CVE": "; ".join(sorted(qualys_cves)) or NO_DATA,
                    "Qualys Title": metadata.get("title") or NO_DATA,
                    "Qualys Severity": metadata.get("severity") or NO_DATA,
                    "Qualys Status": combine_unique(
                        item.get("status", "") for item in qid_detections
                    ),
                    "Port": port,
                    "Protocol": protocol,
                    "Correlation Status": "Present in Both" if matching else "Qualys Only",
                    "Trend Micro Name": combine_unique(row.get("Name") for row in matching),
                    "Trend Micro Application Type": combine_unique(
                        row.get("Application Type") for row in matching
                    ),
                    "Trend Micro Priority": combine_unique(row.get("Priority") for row in matching),
                    "Trend Micro Severity": combine_unique(row.get("Severity") for row in matching),
                    "Trend Micro Mode": combine_unique(row.get("Mode") for row in matching),
                    "Trend Micro Type": combine_unique(row.get("Type") for row in matching),
                    "Trend Micro Rule ID": combine_unique(row.get("Rule ID") for row in matching),
                    "Trend Micro CVSS Score": combine_unique(
                        row.get("CVSS Score") for row in matching
                    ),
                    "Trend Micro Last Updated": combine_unique(
                        row.get("Last Updated") for row in matching
                    ),
                }
            )
        progress.update("Local CVE correlation", ip_index, len(ips), ip)

    for ip, rows in trend_by_ip.items():
        for row in rows:
            current_rule_id = str(row.get("Rule ID", ""))
            if (ip, current_rule_id) in matched_rules:
                continue
            cves = split_cves(row.get("CVE"))
            output.append(
                {
                    "UID": f"{ip}+TM-{current_rule_id}+",
                    "IP Address": ip,
                    "Hostname": row.get("Hostname", NO_DATA),
                    "QID": "",
                    "CVE": "; ".join(cves) or NO_DATA,
                    "Qualys Title": "",
                    "Qualys Severity": "",
                    "Qualys Status": "Not Found in Qualys",
                    "Port": "",
                    "Protocol": "",
                    "Correlation Status": (
                        "Trend Micro Only" if cves else "Trend Micro Only - No CVE Available"
                    ),
                    "Trend Micro Name": row.get("Name", NO_DATA),
                    "Trend Micro Application Type": row.get("Application Type", NO_DATA),
                    "Trend Micro Priority": row.get("Priority", NO_DATA),
                    "Trend Micro Severity": row.get("Severity", NO_DATA),
                    "Trend Micro Mode": row.get("Mode", NO_DATA),
                    "Trend Micro Type": row.get("Type", NO_DATA),
                    "Trend Micro Rule ID": current_rule_id,
                    "Trend Micro CVSS Score": row.get("CVSS Score", NO_DATA),
                    "Trend Micro Last Updated": row.get("Last Updated", NO_DATA),
                }
            )
    return sorted(
        output,
        key=lambda row: (
            str(row.get("IP Address", "")),
            str(row.get("Correlation Status", "")),
            str(row.get("QID", "")),
            str(row.get("Trend Micro Rule ID", "")),
        ),
    )


def mode_coverage(assignments: Sequence[Row]) -> dict[str, Any]:
    by_computer: dict[str, str] = {}
    for assignment in assignments:
        by_computer[str(assignment.get("Computer ID", ""))] = str(assignment.get("Mode", NO_DATA))
    modes = list(by_computer.values())
    prevent = modes.count("Prevent")
    detect = modes.count("Detect Only")
    off = modes.count("Off")
    unknown = len(modes) - prevent - detect - off
    if not modes:
        classification = "Not Applied"
    elif prevent == len(modes):
        classification = "Fully Prevented"
    elif prevent:
        classification = "Partially Prevented"
    elif detect and not off and not unknown:
        classification = "Detect Only"
    elif off and not detect and not unknown:
        classification = "Off"
    else:
        classification = "Mixed - Not Preventing"
    return {
        "Protection Classification": classification,
        "Prevent Computer Count": prevent,
        "Detect Only Computer Count": detect,
        "Off Computer Count": off,
        "Unknown Mode Computer Count": unknown,
    }


def collect_rule_inventory(
    dsm: DSMClient,
    kb: KnowledgeBase,
    targets: set[str] | None,
    progress: ProgressBar,
    logger: logging.Logger,
) -> tuple[list[Row], list[Row], list[Row]]:
    errors: list[Row] = []
    all_computers = dsm.computers()
    computers = (
        all_computers
        if targets is None
        else [item for item in all_computers if set(computer_ips(item)) & targets]
    )
    if not computers:
        raise ValueError("No DSM computers matched the requested inventory scope")
    applied: dict[str, list[Row]] = {}
    for index, computer in enumerate(computers, 1):
        computer_id = str(first(computer, "ID", "id", default=""))
        hostname = text_value(first(computer, "hostName", "displayName"))
        ip_text = "; ".join(computer_ips(computer)) or NO_DATA
        intrusion = first(computer, "intrusionPrevention", "intrusionprevention", default={})
        inventory_ids = (
            [str(value) for value in listify(first(intrusion, "ruleIDs", "ruleIds", default=[]))]
            if isinstance(intrusion, dict)
            else []
        )
        for current_rule_id in inventory_ids:
            applied.setdefault(current_rule_id, []).append(
                {
                    "Computer ID": computer_id,
                    "Hostname": hostname,
                    "IP Address": ip_text,
                    "Mode": NO_DATA,
                }
            )
        try:
            contextual_modes = {
                rule_id(rule): mode_value(rule)
                for rule in dsm.contextual_rules(computer_id)
                if rule_id(rule)
            }
            for current_rule_id, mode in contextual_modes.items():
                records = applied.setdefault(current_rule_id, [])
                existing = next(
                    (item for item in records if item["Computer ID"] == computer_id), None
                )
                if existing:
                    existing["Mode"] = mode
                else:
                    records.append(
                        {
                            "Computer ID": computer_id,
                            "Hostname": hostname,
                            "IP Address": ip_text,
                            "Mode": mode,
                        }
                    )
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            errors.append(
                {
                    "Source": "Trend Micro",
                    "IP Address": ip_text,
                    "Hostname": hostname,
                    "Error": message,
                }
            )
            logger.exception("Contextual rule retrieval failed: %s", computer_id)
        progress.update("DSM estate rule mapping", index, len(computers), hostname)

    global_rules = dsm.all_global_rules()
    qids_by_cve = kb.qids_by_cve()
    application_cache: dict[str, dict[str, Any]] = {}
    trend_output: list[Row] = []
    trend_cve_to_rules: dict[str, set[str]] = {}
    scope = "Full DSM Estate" if targets is None else "Selected IPs: " + "; ".join(sorted(targets))
    for index, global_rule in enumerate(global_rules, 1):
        current_rule_id = rule_id(global_rule)
        if not current_rule_id:
            continue
        application_name = _application_name(dsm, {}, global_rule, application_cache, errors)
        assignments = applied.get(current_rule_id, [])
        cves = split_cves(all_cves(global_rule))
        qids = sorted({qid for cve in cves for qid in qids_by_cve.get(cve, set())})
        for cve in cves:
            trend_cve_to_rules.setdefault(cve, set()).add(current_rule_id)
        coverage = mode_coverage(assignments)
        trend_output.append(
            {
                "Inventory Scope": scope,
                "Scoped Computer Count": len(computers),
                "Rule ID": current_rule_id,
                "Identifier": text_value(first(global_rule, "identifier")),
                "Name": text_value(first(global_rule, "name", "displayName", "title")),
                "Application Type": application_name,
                "Priority": field(global_rule, "priority", "rulePriority"),
                "Severity": field(global_rule, "severity", "severityLevel", "ruleSeverity"),
                "Type": field(global_rule, "type", "ruleType", "vulnerabilityType"),
                "CVE": "; ".join(cves) or NO_DATA,
                "CVSS Score": field(global_rule, "cvssScore", "cvssBaseScore", "cvss"),
                "Last Updated": epoch_to_date(
                    nested(global_rule, {"lastupdated", "lastmodified", "lastmodifiedtimestamp"})
                ),
                "Applied": "Yes" if assignments else "No",
                "Applied Computer Count": len(
                    {str(item.get("Computer ID", "")) for item in assignments}
                ),
                "Applied Computers": combine_unique(item.get("Hostname") for item in assignments),
                "Applied IP Addresses": combine_unique(
                    item.get("IP Address") for item in assignments
                ),
                "Applied Modes": combine_unique(item.get("Mode") for item in assignments),
                "Qualys KB CVE Available": "Yes" if qids else "No",
                "Qualys QID": "; ".join(qids),
                **coverage,
            }
        )
        progress.update("Trend Micro global rule catalog", index, len(global_rules))

    trend_by_rule_id = {str(row["Rule ID"]): row for row in trend_output}
    qualys_output: list[Row] = []
    kb_rows = kb.all_qid_rows()
    for index, row in enumerate(kb_rows, 1):
        mapped_ids = sorted(
            {
                current_rule_id
                for cve in split_cves(row["CVE"])
                for current_rule_id in trend_cve_to_rules.get(cve, set())
            }
        )
        mapped = [trend_by_rule_id[value] for value in mapped_ids if value in trend_by_rule_id]
        classifications = sorted({str(item["Protection Classification"]) for item in mapped})
        if not classifications:
            classification = "No Trend Micro Rule"
        elif len(classifications) == 1:
            classification = classifications[0]
        else:
            classification = "Review Multiple Rules"
        qualys_output.append(
            {
                "Inventory Scope": scope,
                "Scoped Computer Count": len(computers),
                **row,
                "Trend Micro Rule Available": "Yes" if mapped_ids else "No",
                "Trend Micro Rule ID": "; ".join(mapped_ids),
                "Trend Micro Rule Name": combine_unique(item.get("Name") for item in mapped),
                "Trend Micro Applied": "Yes"
                if any(item["Applied"] == "Yes" for item in mapped)
                else "No",
                "Trend Micro Applied Modes": combine_unique(
                    item.get("Applied Modes") for item in mapped
                ),
                "Trend Micro Protection Classifications": "; ".join(classifications),
                "Protection Classification": classification,
            }
        )
        progress.update("Complete Qualys KB mapping", index, len(kb_rows))
    return trend_output, qualys_output, errors


def build_ip_cve_instances(trend_rows: list[Row], correlation_rows: list[Row]) -> list[Row]:
    instances: dict[tuple[str, str], dict[str, set[str]]] = {}
    fields = (
        "Hostnames",
        "Sources",
        "Qualys QIDs",
        "Qualys Titles",
        "Qualys Severities",
        "Qualys Statuses",
        "Ports",
        "Protocols",
        "Trend Names",
        "Trend Application Types",
        "Trend Priorities",
        "Trend Severities",
        "Trend Modes",
        "Trend Types",
        "Trend Rule IDs",
        "Trend CVSS Scores",
        "Trend Last Updated",
    )

    def ensure(ip: str, cve: str) -> dict[str, set[str]]:
        return instances.setdefault((ip, cve), {name: set() for name in fields})

    def add(target: dict[str, set[str]], field_name: str, value: Any) -> None:
        text = str(value or "").strip()
        if text and text != NO_DATA:
            target[field_name].add(text)

    for row in trend_rows:
        for ip in split_ips_loose(row.get("IP Address")):
            for cve in split_cves(row.get("CVE")):
                item = ensure(ip, cve)
                item["Sources"].add("Trend Micro")
                for target, source in {
                    "Hostnames": "Hostname",
                    "Trend Names": "Name",
                    "Trend Application Types": "Application Type",
                    "Trend Priorities": "Priority",
                    "Trend Severities": "Severity",
                    "Trend Modes": "Mode",
                    "Trend Types": "Type",
                    "Trend Rule IDs": "Rule ID",
                    "Trend CVSS Scores": "CVSS Score",
                    "Trend Last Updated": "Last Updated",
                }.items():
                    add(item, target, row.get(source))
    for row in correlation_rows:
        ip = str(row.get("IP Address", ""))
        for cve in split_cves(row.get("CVE")):
            item = ensure(ip, cve)
            if row.get("QID"):
                item["Sources"].add("Qualys")
            for target, source in {
                "Hostnames": "Hostname",
                "Qualys QIDs": "QID",
                "Qualys Titles": "Qualys Title",
                "Qualys Severities": "Qualys Severity",
                "Qualys Statuses": "Qualys Status",
                "Ports": "Port",
                "Protocols": "Protocol",
            }.items():
                add(item, target, row.get(source))
    output: list[Row] = []
    for (ip, cve), values in sorted(instances.items()):
        sources = values["Sources"]
        source = (
            "Present in Both"
            if sources == {"Qualys", "Trend Micro"}
            else "Qualys Only"
            if "Qualys" in sources
            else "Trend Micro Only"
        )
        modes = values["Trend Modes"]
        output.append(
            {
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
                "Trend Micro Application Type": "; ".join(
                    sorted(values["Trend Application Types"])
                ),
                "Trend Micro Priority": "; ".join(sorted(values["Trend Priorities"])),
                "Trend Micro Severity": "; ".join(sorted(values["Trend Severities"])),
                "Trend Micro Mode": "; ".join(sorted(modes)) or NO_DATA,
                "Prevent": "Yes" if "Prevent" in modes else "No",
                "Detect Only": "Yes" if "Detect Only" in modes else "No",
                "Off": "Yes" if "Off" in modes else "No",
                "Trend Micro Type": "; ".join(sorted(values["Trend Types"])),
                "Trend Micro CVSS Score": "; ".join(sorted(values["Trend CVSS Scores"])),
                "Trend Micro Last Updated": "; ".join(sorted(values["Trend Last Updated"])),
            }
        )
    return output

