from __future__ import annotations

import argparse
import getpass
import logging
import os
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from .cache import KnowledgeBase, source_fingerprint
from .clients import ACTIVE_STATUSES, ALL_STATUSES, DSMClient, QualysClient
from .core import collect_rule_inventory, collect_trend, correlate
from .report import export_correlation, export_inventory
from .utils import ProgressBar, parse_ip_tokens


def _add_connection_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--dsm-url", default=os.getenv("DSM_URL"), help="DSM base URL")
    parser.add_argument("--dsm-key", default=os.getenv("DSM_API_KEY"), help=argparse.SUPPRESS)
    parser.add_argument(
        "--dsm-version",
        default=os.getenv("DSM_API_VERSION", "v1"),
        help="DSM API version",
    )
    parser.add_argument("--qualys-url", default=os.getenv("QUALYS_URL"), help="Qualys platform URL")
    parser.add_argument(
        "--qualys-user", default=os.getenv("QUALYS_USERNAME"), help="Qualys username"
    )
    parser.add_argument(
        "--qualys-password",
        default=os.getenv("QUALYS_PASSWORD"),
        help=argparse.SUPPRESS,
    )
    parser.add_argument("--timeout", type=int, default=300, help="Read timeout in seconds")
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification for both APIs (testing only)",
    )
    parser.add_argument(
        "--dsm-insecure",
        action="store_true",
        help="Disable DSM TLS certificate verification (testing only)",
    )
    parser.add_argument(
        "--dsm-ca-bundle",
        default=os.getenv("DSM_CA_BUNDLE"),
        metavar="PEM_FILE",
        help="PEM certificate/CA bundle used to verify DSM",
    )
    parser.add_argument(
        "--qualys-insecure",
        action="store_true",
        help="Disable Qualys TLS certificate verification (testing only)",
    )
    parser.add_argument(
        "--qualys-ca-bundle",
        default=os.getenv("QUALYS_CA_BUNDLE"),
        metavar="PEM_FILE",
        help="PEM certificate/CA bundle used to verify Qualys",
    )


def _add_kb_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--common-kb",
        default=os.getenv(
            "QUALYS_COMMON_KB_FILE",
            str(Path.home() / ".cache" / "tmq-mapper" / "qualys_knowledgebase.sqlite"),
        ),
        help="Shared Qualys SQLite KnowledgeBase",
    )
    parser.add_argument("--refresh-kb", action="store_true", help="Force a full KB refresh")
    parser.add_argument("--kb-max-age-hours", type=float, default=24, help="Maximum KB age")


def _add_scope_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--ip", action="append", help="IP; repeat or comma-separate")
    group.add_argument("--ip-file", help="Text file containing IP addresses")
    group.add_argument("--all", action="store_true", help="Explicitly select the full DSM estate")


def _add_output_arguments(parser: argparse.ArgumentParser, default: str) -> None:
    parser.add_argument("--output", default=default, help="Output .xlsx path")
    parser.add_argument("--overwrite", action="store_true", help="Replace an existing output file")
    parser.add_argument("--quiet", action="store_true", help="Suppress progress output")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tmq-map",
        description="Correlate Trend Micro IPS rules with Qualys VMDR findings",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    correlation = subparsers.add_parser("correlate", help="Build an IP-level correlation report")
    _add_connection_arguments(correlation)
    _add_kb_arguments(correlation)
    _add_scope_arguments(correlation)
    _add_output_arguments(correlation, "TrendMicro_Qualys_Correlation.xlsx")
    correlation.add_argument(
        "--ip-cve-instances",
        action="store_true",
        help="Add one row per IP and CVE",
    )
    correlation.add_argument("--qualys-ip-batch-size", type=int, default=25, help="IPs per request")
    correlation.add_argument(
        "--detection-cache-hours",
        type=float,
        default=4,
        help="Maximum Host Detection cache age",
    )
    correlation.add_argument(
        "--refresh-detections",
        action="store_true",
        help="Ignore prior Host Detection cache entries for this run",
    )
    correlation.add_argument(
        "--finding-status",
        choices=("active", "all"),
        default="active",
        help="Use active findings only (default) or include Fixed",
    )
    correlation.add_argument(
        "--granularity",
        choices=("qid", "instance"),
        default="qid",
        help="Aggregate by IP+QID or preserve port/protocol/status instances",
    )
    correlation.add_argument(
        "--cache-retention-hours",
        type=float,
        default=720,
        help="Delete older detection cache entries",
    )

    inventory = subparsers.add_parser("inventory", help="Build complete rule and KB inventories")
    _add_connection_arguments(inventory)
    _add_kb_arguments(inventory)
    _add_scope_arguments(inventory)
    _add_output_arguments(inventory, "TrendMicro_Qualys_Rule_Inventory.xlsx")

    doctor = subparsers.add_parser("doctor", help="Validate configuration and API access")
    _add_connection_arguments(doctor)
    _add_kb_arguments(doctor)
    doctor.add_argument("--quiet", action="store_true")
    return parser


def _required(value: str | None, prompt: str) -> str:
    result = (value or input(prompt)).strip()
    if not result:
        raise ValueError(f"{prompt.rstrip(': ')} is required")
    return result


def _secret(value: str | None, prompt: str) -> str:
    result = value or getpass.getpass(prompt)
    if not result:
        raise ValueError(f"{prompt.rstrip(': ')} is required")
    return result


def _targets(args: argparse.Namespace) -> set[str] | None:
    if args.all:
        return None
    value = (
        Path(args.ip_file).read_text(encoding="utf-8-sig")
        if args.ip_file
        else " ".join(args.ip or [])
    )
    return set(parse_ip_tokens(value))


def _logger(path: Path) -> logging.Logger:
    logger = logging.getLogger("tmq_mapper")
    logger.handlers.clear()
    logger.setLevel(logging.INFO)
    path.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(path, mode="w", encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
    logger.addHandler(handler)
    return logger


def _validate_numbers(args: argparse.Namespace) -> None:
    if args.timeout <= 0:
        raise ValueError("--timeout must be greater than zero")
    if args.kb_max_age_hours < 0:
        raise ValueError("--kb-max-age-hours cannot be negative")
    if args.command == "correlate":
        if args.qualys_ip_batch_size <= 0:
            raise ValueError("--qualys-ip-batch-size must be greater than zero")
        if args.detection_cache_hours < 0:
            raise ValueError("--detection-cache-hours cannot be negative")
        if args.cache_retention_hours < 0:
            raise ValueError("--cache-retention-hours cannot be negative")


def _tls_verify(args: argparse.Namespace, service: str) -> bool | str:
    """Return the Requests TLS verification setting for one API service."""
    insecure = args.insecure or getattr(args, f"{service}_insecure")
    bundle_value = getattr(args, f"{service}_ca_bundle")
    if insecure and bundle_value:
        raise ValueError(
            f"--{service}-ca-bundle cannot be combined with --insecure "
            f"or --{service}-insecure"
        )
    if not bundle_value:
        return not insecure
    bundle = Path(bundle_value).expanduser().resolve()
    if not bundle.is_file():
        raise ValueError(f"{service.upper()} CA bundle does not exist: {bundle}")
    return str(bundle)


def _warn_insecure(**services: bool | str) -> None:
    insecure = [name for name, verify in services.items() if verify is False]
    if insecure:
        print(
            "Warning: TLS certificate verification is disabled for "
            + ", ".join(name.upper() for name in insecure)
            + ". Use only on trusted networks.",
            file=sys.stderr,
        )


def _refresh_kb_if_needed(
    args: argparse.Namespace,
    kb: KnowledgeBase,
    client: QualysClient,
    source_id: str,
    progress: ProgressBar,
) -> None:
    kb.bind_source(source_id)
    if not args.refresh_kb and kb.fresh(args.kb_max_age_hours):
        progress.message("QUALYS KB", f"Using {kb.path} ({kb.count():,} QIDs)")
        return
    descriptor, temp_name = tempfile.mkstemp(prefix="tmq-kb-", suffix=".xml", dir=kb.path.parent)
    os.close(descriptor)
    count = kb.download_full(client, Path(temp_name), progress, source_id)
    progress.message("QUALYS KB", f"Refreshed atomically: {count:,} QIDs")


def _doctor(args: argparse.Namespace) -> int:
    _validate_numbers(args)
    dsm_url = _required(args.dsm_url, "DSM URL: ")
    dsm_key = _secret(args.dsm_key, "DSM API key: ")
    qualys_url = _required(args.qualys_url, "Qualys URL: ")
    qualys_user = _required(args.qualys_user, "Qualys username: ")
    qualys_password = _secret(args.qualys_password, "Qualys password: ")
    source_id = source_fingerprint(qualys_url, qualys_user)
    dsm_verify = _tls_verify(args, "dsm")
    qualys_verify = _tls_verify(args, "qualys")
    _warn_insecure(dsm=dsm_verify, qualys=qualys_verify)
    with (
        DSMClient(
            dsm_url,
            dsm_key,
            args.dsm_version,
            args.timeout,
            dsm_verify,
        ) as dsm,
        QualysClient(
            qualys_url,
            qualys_user,
            qualys_password,
            args.timeout,
            qualys_verify,
        ) as qualys,
        KnowledgeBase(Path(args.common_kb).expanduser().resolve()) as kb,
    ):
        computer_count = len(dsm.computers())
        qualys.check()
        if kb.count():
            kb.bind_source(source_id)
        print("Configuration check passed")
        print(f"DSM computers visible: {computer_count:,}")
        print(f"Local Qualys KB QIDs: {kb.count():,}")
        print(f"KB path: {kb.path}")
    return 0


def run(args: argparse.Namespace) -> int:
    if args.command == "doctor":
        return _doctor(args)
    _validate_numbers(args)
    targets = _targets(args)
    output = Path(args.output).expanduser().resolve()
    logger = _logger(output.with_suffix(".log"))
    progress = ProgressBar(enabled=not args.quiet)
    dsm_url = _required(args.dsm_url, "DSM URL: ")
    dsm_key = _secret(args.dsm_key, "DSM API key: ")
    kb_path = Path(args.common_kb).expanduser().resolve()
    dsm_verify = _tls_verify(args, "dsm")
    _warn_insecure(dsm=dsm_verify)

    try:
        with ExitStack() as stack:
            dsm = stack.enter_context(
                DSMClient(
                    dsm_url,
                    dsm_key,
                    args.dsm_version,
                    args.timeout,
                    dsm_verify,
                )
            )
            kb = stack.enter_context(KnowledgeBase(kb_path))
            qualys: QualysClient | None = None
            source_id: str | None = None
            needs_qualys = (
                args.command == "correlate"
                or args.refresh_kb
                or not kb.fresh(args.kb_max_age_hours)
            )
            if needs_qualys:
                qualys_url = _required(args.qualys_url, "Qualys URL: ")
                qualys_user = _required(args.qualys_user, "Qualys username: ")
                qualys_password = _secret(args.qualys_password, "Qualys password: ")
                source_id = source_fingerprint(qualys_url, qualys_user)
                qualys_verify = _tls_verify(args, "qualys")
                _warn_insecure(qualys=qualys_verify)
                statuses = (
                    ALL_STATUSES
                    if getattr(args, "finding_status", "active") == "all"
                    else ACTIVE_STATUSES
                )
                qualys = stack.enter_context(
                    QualysClient(
                        qualys_url,
                        qualys_user,
                        qualys_password,
                        args.timeout,
                        qualys_verify,
                        statuses,
                    )
                )
                _refresh_kb_if_needed(args, kb, qualys, source_id, progress)

            scope_text = "Full DSM Estate" if targets is None else "; ".join(sorted(targets))
            metadata: dict[str, Any] = {
                "Scope": scope_text,
                "KnowledgeBase": str(kb.path),
                "KnowledgeBase QIDs": kb.count(),
            }
            if args.command == "inventory":
                trend_rows, qualys_rows, errors = collect_rule_inventory(
                    dsm, kb, targets, progress, logger
                )
                export_inventory(
                    output,
                    trend_rows,
                    qualys_rows,
                    errors,
                    args.overwrite,
                    metadata,
                )
            else:
                assert qualys is not None and source_id is not None
                trend_rows, errors = collect_trend(dsm, targets, progress, logger)
                cache_hours = 0 if args.refresh_detections else args.detection_cache_hours
                correlation_rows = correlate(
                    qualys,
                    kb,
                    trend_rows,
                    source_id,
                    cache_hours,
                    args.qualys_ip_batch_size,
                    progress,
                    args.granularity,
                )
                kb.purge_detection_cache(args.cache_retention_hours)
                metadata.update(
                    {
                        "Qualys Finding Status": args.finding_status,
                        "Correlation Granularity": args.granularity,
                        "Detection Cache Hours": cache_hours,
                    }
                )
                export_correlation(
                    output,
                    trend_rows,
                    correlation_rows,
                    errors,
                    args.ip_cve_instances,
                    args.overwrite,
                    metadata,
                )
        print(f"Completed\nExcel: {output}\nLog: {output.with_suffix('.log')}")
        return 0
    except Exception:
        logger.exception("Fatal run failure")
        raise


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        return run(parser.parse_args(argv))
    except (
        ValueError,
        RuntimeError,
        FileExistsError,
        OSError,
    ) as exc:
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


def legacy_main(argv: list[str] | None = None) -> int:
    values = list(sys.argv[1:] if argv is None else argv)
    inventory = "--trend-rule-inventory-only" in values
    if inventory:
        values.remove("--trend-rule-inventory-only")
        values = ["--ip" if item == "--rule-inventory-ip" else item for item in values]
        command = "inventory"
    else:
        command = "correlate"
    if not any(item in values for item in ("--ip", "--ip-file", "--all")):
        values.append("--all")
        print(
            "Warning: legacy invocation without an IP implies --all. "
            "Use the new tmq-map subcommands for explicit scope.",
            file=sys.stderr,
        )
    print(
        "Warning: trendmicro_qualys_reworked_v12.py is deprecated; use tmq-map.",
        file=sys.stderr,
    )
    return main([command, *values])


if __name__ == "__main__":
    raise SystemExit(main())

