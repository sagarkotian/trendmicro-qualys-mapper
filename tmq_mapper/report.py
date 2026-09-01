from __future__ import annotations

import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from . import __version__
from .core import Row, build_ip_cve_instances

TREND_COLUMNS = [
    "IP Address",
    "Hostname",
    "Computer ID",
    "Rule ID",
    "Name",
    "Application Type",
    "Priority",
    "Severity",
    "Mode",
    "Type",
    "CVE",
    "CVSS Score",
    "Last Updated",
]
CORRELATION_COLUMNS = [
    "UID",
    "IP Address",
    "Hostname",
    "QID",
    "CVE",
    "Qualys Title",
    "Qualys Severity",
    "Qualys Status",
    "Port",
    "Protocol",
    "Correlation Status",
    "Trend Micro Name",
    "Trend Micro Application Type",
    "Trend Micro Priority",
    "Trend Micro Severity",
    "Trend Micro Mode",
    "Trend Micro Type",
    "Trend Micro Rule ID",
    "Trend Micro CVSS Score",
    "Trend Micro Last Updated",
]
INSTANCE_COLUMNS = [
    "Instance UID",
    "IP Address",
    "Hostname",
    "CVE",
    "Source",
    "Qualys QID",
    "Qualys Title",
    "Qualys Severity",
    "Qualys Status",
    "Port",
    "Protocol",
    "Correlation Status",
    "Trend Micro Rule Available",
    "Trend Micro Rule ID",
    "Trend Micro Name",
    "Trend Micro Application Type",
    "Trend Micro Priority",
    "Trend Micro Severity",
    "Trend Micro Mode",
    "Prevent",
    "Detect Only",
    "Off",
    "Trend Micro Type",
    "Trend Micro CVSS Score",
    "Trend Micro Last Updated",
]
ERROR_COLUMNS = ["Source", "IP Address", "Hostname", "Error"]
INVENTORY_TREND_COLUMNS = [
    "Inventory Scope",
    "Scoped Computer Count",
    "Rule ID",
    "Identifier",
    "Name",
    "Application Type",
    "Priority",
    "Severity",
    "Type",
    "CVE",
    "CVSS Score",
    "Last Updated",
    "Applied",
    "Applied Computer Count",
    "Applied Computers",
    "Applied IP Addresses",
    "Applied Modes",
    "Qualys KB CVE Available",
    "Qualys QID",
    "Protection Classification",
    "Prevent Computer Count",
    "Detect Only Computer Count",
    "Off Computer Count",
    "Unknown Mode Computer Count",
]
INVENTORY_QUALYS_COLUMNS = [
    "Inventory Scope",
    "Scoped Computer Count",
    "QID",
    "Qualys Title",
    "Qualys Severity",
    "CVE",
    "Qualys Last Modified",
    "Trend Micro Rule Available",
    "Trend Micro Rule ID",
    "Trend Micro Rule Name",
    "Trend Micro Applied",
    "Trend Micro Applied Modes",
    "Trend Micro Protection Classifications",
    "Protection Classification",
]


def safe_excel_value(value: Any) -> Any:
    """Prevent untrusted API strings from becoming formulas in Excel."""
    if not isinstance(value, str):
        return value
    if value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def _header_cell(ws: Any, value: str, color: str) -> WriteOnlyCell:
    cell = WriteOnlyCell(ws, value=value)
    cell.fill = PatternFill("solid", fgColor=color)
    cell.font = Font(color="FFFFFF", bold=True)
    cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    return cell


def _data_cell(ws: Any, value: Any) -> WriteOnlyCell:
    cell = WriteOnlyCell(ws, value=safe_excel_value(value))
    cell.alignment = Alignment(vertical="top", wrap_text=True)
    return cell


def _sheet(
    workbook: Workbook,
    name: str,
    rows: list[Row],
    columns: list[str],
    color: str,
) -> None:
    worksheet = workbook.create_sheet(name)
    worksheet.freeze_panes = "A2"
    for index, column in enumerate(columns, 1):
        width = min(max(len(column) + 3, 14), 42)
        worksheet.column_dimensions[get_column_letter(index)].width = width
    worksheet.append([_header_cell(worksheet, column, color) for column in columns])
    for row in rows:
        worksheet.append([_data_cell(worksheet, row.get(column, "")) for column in columns])
    worksheet.auto_filter.ref = f"A1:{get_column_letter(len(columns))}{max(len(rows) + 1, 1)}"


def _summary_rows(
    mode: str,
    counts: dict[str, int],
    run_metadata: dict[str, Any] | None,
) -> list[Row]:
    metadata = {
        "Generated UTC": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "Tool Version": __version__,
        "Mode": mode,
        **(run_metadata or {}),
    }
    rows = [{"Metric": key, "Value": value} for key, value in metadata.items()]
    rows.extend({"Metric": key, "Value": value} for key, value in counts.items())
    return rows


def _atomic_save(workbook: Workbook, path: Path, overwrite: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not overwrite:
        workbook.close()
        raise FileExistsError(f"Output already exists: {path}. Use --overwrite to replace it.")
    temp = path.with_name(f".{path.stem}.{uuid4().hex}.tmp{path.suffix}")
    try:
        workbook.save(temp)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def export_correlation(
    path: Path,
    trend_rows: list[Row],
    correlation_rows: list[Row],
    errors: list[Row],
    include_ip_cve_instances: bool,
    overwrite: bool,
    run_metadata: dict[str, Any] | None = None,
) -> None:
    if path.exists() and not overwrite:
        raise FileExistsError(f"Output already exists: {path}. Use --overwrite to replace it.")
    statuses = Counter(str(row.get("Correlation Status", "Unknown")) for row in correlation_rows)
    counts = {
        "Trend Micro Rule Rows": len(trend_rows),
        "Correlation Rows": len(correlation_rows),
        **{f"Status - {status}": count for status, count in sorted(statuses.items())},
        "Errors": len(errors),
    }
    workbook = Workbook(write_only=True)
    _sheet(
        workbook,
        "Summary",
        _summary_rows("Correlation", counts, run_metadata),
        ["Metric", "Value"],
        "305496",
    )
    _sheet(workbook, "Trend Micro Computer Rules", trend_rows, TREND_COLUMNS, "C65911")
    _sheet(workbook, "Qualys Correlation", correlation_rows, CORRELATION_COLUMNS, "2F75B5")
    if include_ip_cve_instances:
        _sheet(
            workbook,
            "IP CVE Instances",
            build_ip_cve_instances(trend_rows, correlation_rows),
            INSTANCE_COLUMNS,
            "008C95",
        )
    _sheet(workbook, "Errors", errors, ERROR_COLUMNS, "7030A0")
    _atomic_save(workbook, path, overwrite)


def export_inventory(
    path: Path,
    trend_rows: list[Row],
    qualys_rows: list[Row],
    errors: list[Row],
    overwrite: bool,
    run_metadata: dict[str, Any] | None = None,
) -> None:
    if path.exists() and not overwrite:
        raise FileExistsError(f"Output already exists: {path}. Use --overwrite to replace it.")
    classifications = Counter(
        str(row.get("Protection Classification", "Unknown")) for row in trend_rows
    )
    counts = {
        "Trend Micro Rules": len(trend_rows),
        "Qualys QIDs": len(qualys_rows),
        **{
            f"Trend Classification - {classification}": count
            for classification, count in sorted(classifications.items())
        },
        "Errors": len(errors),
    }
    workbook = Workbook(write_only=True)
    _sheet(
        workbook,
        "Summary",
        _summary_rows("Rule Inventory", counts, run_metadata),
        ["Metric", "Value"],
        "305496",
    )
    _sheet(workbook, "Trend Micro Rule Inventory", trend_rows, INVENTORY_TREND_COLUMNS, "C65911")
    _sheet(workbook, "Qualys KB Inventory", qualys_rows, INVENTORY_QUALYS_COLUMNS, "2F75B5")
    _sheet(workbook, "Errors", errors, ERROR_COLUMNS, "7030A0")
    _atomic_save(workbook, path, overwrite)

