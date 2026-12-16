#!/usr/bin/env python3
"""Validator for AmneziaVPN split-tunneling JSON and converter from CIDR lists."""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Any, Literal, TypeVar

T = TypeVar("T")

ALLOWED_KEYS = frozenset({"hostname", "ip", "ips"})

_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})$")


@dataclass(frozen=True)
class ValidationIssue:
    """Single validation error or warning for an AmneziaVPN site list."""

    level: Literal["error", "warning"]
    index: int | None
    field: str | None
    message: str

    def format(self) -> str:
        """Format the issue as a human-readable diagnostic line."""
        if self.index is None:
            location = f"root.{self.field}" if self.field else "root"
        elif self.field:
            location = f"item[{self.index}].{self.field}"
        else:
            location = f"item[{self.index}]"
        return f"[{self.level.upper()}] {location}: {self.message}"


@dataclass
class ValidationResult:
    """Aggregated validation result for an AmneziaVPN site list."""

    entries_count: int
    errors: list[ValidationIssue] = field(default_factory=list)
    warnings: list[ValidationIssue] = field(default_factory=list)

    def is_valid(self, strict: bool = False) -> bool:
        """Return True if validation passed (including no warnings when strict)."""
        return len(self.errors) == 0 and (not strict or len(self.warnings) == 0)


@dataclass
class ConversionResult:
    """Result of converting CIDR lines into AmneziaVPN site entries."""

    entries: list[dict[str, Any]]
    skipped: list[tuple[int, str, str]]
    duplicates_removed: int
    input_count: int


@dataclass
class SplitResult:
    """Result of splitting a CIDR list or AmneziaVPN JSON file into parts."""

    output_files: list[tuple[Path, int]]
    total_items: int
    skipped: list[tuple[int, str, str]]
    duplicates_removed: int


def _validate_ipv4_or_cidr(value: str) -> tuple[str | None, str | None]:
    """Validate an IPv4 address or IPv4 CIDR string.

    Returns (error_message, warning_message).
    """
    if "/" in value:
        try:
            ipaddress.IPv4Network(value, strict=True)
            return None, None
        except ValueError:
            pass

        try:
            net = ipaddress.IPv4Network(value, strict=False)
            return (
                None,
                f"host bits set in CIDR '{value}'; canonical form is '{net}'",
            )
        except ValueError:
            pass

        try:
            ipaddress.IPv6Network(value, strict=False)
            return "IPv6 CIDR is not supported by AmneziaVPN", None
        except ValueError:
            return f"invalid IPv4 CIDR '{value}'", None

    try:
        ipaddress.IPv4Address(value)
        return None, None
    except ValueError:
        pass

    try:
        ipaddress.IPv6Address(value)
        return "IPv6 address is not supported by AmneziaVPN", None
    except ValueError:
        return f"invalid IPv4 address '{value}'", None


def _validate_hostname(value: str) -> tuple[str | None, str | None]:
    """Validate an AmneziaVPN hostname field (domain, IPv4, or IPv4 CIDR).

    Returns (error_message, warning_message).
    """
    if not value or value != value.strip():
        return "hostname must be a non-empty string without leading/trailing whitespace", None

    if "://" in value or any(ch.isspace() for ch in value):
        return f"hostname '{value}' must be a domain, IPv4 address, or CIDR (not a URL)", None

    if "*" in value:
        return f"wildcard hostname '{value}' is not supported by AmneziaVPN", None

    if "/" in value:
        return _validate_ipv4_or_cidr(value)

    try:
        ipaddress.IPv4Address(value)
        return None, None
    except ValueError:
        pass

    if ":" in value:
        try:
            ipaddress.IPv6Address(value)
            return "IPv6 address is not supported by AmneziaVPN", None
        except ValueError:
            return f"hostname '{value}' must not contain a port or ':'", None

    try:
        ascii_host = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        return f"invalid domain name '{value}': {exc}", None

    if ascii_host.startswith(".") or ascii_host.endswith("."):
        return f"domain name '{value}' must not start or end with '.'", None

    if len(ascii_host) > 253:
        return f"domain name '{value}' exceeds 253 characters", None

    labels = ascii_host.split(".")
    if len(labels) < 2:
        return f"invalid hostname '{value}': expected a domain with a dot, IPv4, or IPv4 CIDR", None

    for label in labels:
        if not label or not _LABEL_RE.match(label):
            return f"invalid domain label '{label}' in '{value}'", None

    if not _TLD_RE.match(labels[-1]):
        return f"invalid domain or IPv4 address '{value}'", None

    return None, None


def validate_amnezia_json(data: Any) -> ValidationResult:
    """Validate parsed JSON data against the AmneziaVPN split-tunneling schema."""
    errors: list[ValidationIssue] = []
    warnings: list[ValidationIssue] = []

    if not isinstance(data, list):
        errors.append(
            ValidationIssue(
                level="error",
                index=None,
                field=None,
                message=f"root must be a JSON array, got {type(data).__name__}",
            )
        )
        return ValidationResult(entries_count=0, errors=errors, warnings=warnings)

    if len(data) == 0:
        warnings.append(
            ValidationIssue(
                level="warning",
                index=None,
                field=None,
                message="site list is empty",
            )
        )
        return ValidationResult(entries_count=0, errors=errors, warnings=warnings)

    seen_hostnames: dict[str, int] = {}

    for idx, item in enumerate(data):
        if not isinstance(item, dict):
            errors.append(
                ValidationIssue(
                    level="error",
                    index=idx,
                    field=None,
                    message=f"entry must be a JSON object, got {type(item).__name__}",
                )
            )
            continue

        extra_keys = sorted(set(item.keys()) - ALLOWED_KEYS)
        if extra_keys:
            warnings.append(
                ValidationIssue(
                    level="warning",
                    index=idx,
                    field=None,
                    message=f"unknown keys: {', '.join(extra_keys)}",
                )
            )

        if "hostname" not in item:
            errors.append(
                ValidationIssue(
                    level="error",
                    index=idx,
                    field="hostname",
                    message="missing required field 'hostname'",
                )
            )
        else:
            hostname = item["hostname"]
            if not isinstance(hostname, str):
                errors.append(
                    ValidationIssue(
                        level="error",
                        index=idx,
                        field="hostname",
                        message=f"must be a string, got {type(hostname).__name__}",
                    )
                )
            else:
                err, warn = _validate_hostname(hostname)
                if err:
                    errors.append(ValidationIssue("error", idx, "hostname", err))
                if warn:
                    warnings.append(ValidationIssue("warning", idx, "hostname", warn))

                normalized_host = hostname.strip().lower()
                if normalized_host:
                    if normalized_host in seen_hostnames:
                        first_idx = seen_hostnames[normalized_host]
                        warnings.append(
                            ValidationIssue(
                                level="warning",
                                index=idx,
                                field="hostname",
                                message=f"duplicate hostname '{hostname}' (first seen at item[{first_idx}])",
                            )
                        )
                    else:
                        seen_hostnames[normalized_host] = idx

        if "ip" not in item:
            warnings.append(
                ValidationIssue(
                    level="warning",
                    index=idx,
                    field="ip",
                    message="missing field 'ip'",
                )
            )
        else:
            ip_val = item["ip"]
            if not isinstance(ip_val, str):
                errors.append(
                    ValidationIssue(
                        level="error",
                        index=idx,
                        field="ip",
                        message=f"must be a string, got {type(ip_val).__name__}",
                    )
                )
            elif ip_val != "":
                if ip_val != ip_val.strip() or any(ch.isspace() for ch in ip_val):
                    errors.append(
                        ValidationIssue(
                            level="error",
                            index=idx,
                            field="ip",
                            message=f"must not contain whitespace: '{ip_val}'",
                        )
                    )
                else:
                    err, warn = _validate_ipv4_or_cidr(ip_val)
                    if err:
                        errors.append(ValidationIssue("error", idx, "ip", err))
                    if warn:
                        warnings.append(ValidationIssue("warning", idx, "ip", warn))

        if "ips" not in item:
            warnings.append(
                ValidationIssue(
                    level="warning",
                    index=idx,
                    field="ips",
                    message="missing field 'ips'",
                )
            )
        else:
            ips_val = item["ips"]
            if not isinstance(ips_val, list):
                errors.append(
                    ValidationIssue(
                        level="error",
                        index=idx,
                        field="ips",
                        message=f"must be an array, got {type(ips_val).__name__}",
                    )
                )
            else:
                seen_ips: set[str] = set()
                for j, entry_ip in enumerate(ips_val):
                    field_name = f"ips[{j}]"
                    if not isinstance(entry_ip, str):
                        errors.append(
                            ValidationIssue(
                                level="error",
                                index=idx,
                                field=field_name,
                                message=f"must be a string, got {type(entry_ip).__name__}",
                            )
                        )
                        continue

                    if not entry_ip or entry_ip != entry_ip.strip() or any(ch.isspace() for ch in entry_ip):
                        errors.append(
                            ValidationIssue(
                                level="error",
                                index=idx,
                                field=field_name,
                                message=f"must be a non-empty IPv4 string without whitespace: '{entry_ip}'",
                            )
                        )
                        continue

                    err, warn = _validate_ipv4_or_cidr(entry_ip)
                    if err:
                        errors.append(ValidationIssue("error", idx, field_name, err))
                    if warn:
                        warnings.append(ValidationIssue("warning", idx, field_name, warn))

                    if entry_ip in seen_ips:
                        warnings.append(
                            ValidationIssue(
                                level="warning",
                                index=idx,
                                field=field_name,
                                message=f"duplicate IP entry '{entry_ip}'",
                            )
                        )
                    else:
                        seen_ips.add(entry_ip)

    return ValidationResult(entries_count=len(data), errors=errors, warnings=warnings)


def validate_file(path: Path | str) -> ValidationResult:
    """Load JSON from a file path (or '-' for stdin) and validate it."""
    if str(path) == "-":
        raw = sys.stdin.read()
    else:
        raw = Path(path).read_text(encoding="utf-8")

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return ValidationResult(
            entries_count=0,
            errors=[
                ValidationIssue(
                    level="error",
                    index=None,
                    field=None,
                    message=f"invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}",
                )
            ],
            warnings=[],
        )

    return validate_amnezia_json(data)


def convert_cidr_lines(
    lines: Iterable[str],
    *,
    normalize: bool = False,
    dedupe: bool = False,
    collapse: bool = False,
    skip_invalid: bool = False,
) -> ConversionResult:
    """Convert lines of IPv4 CIDRs or addresses into AmneziaVPN site entries."""
    networks: list[ipaddress.IPv4Network] = []
    skipped: list[tuple[int, str, str]] = []

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        token = stripped.split("#", 1)[0].strip()
        if not token:
            continue

        try:
            net = ipaddress.IPv4Network(token, strict=not normalize)
        except ValueError as exc:
            reason = str(exc)
            try:
                ipaddress.IPv6Network(token, strict=False)
                reason = "IPv6 is not supported by AmneziaVPN"
            except ValueError:
                pass

            if skip_invalid:
                skipped.append((line_no, raw_line.rstrip("\r\n"), reason))
                continue
            raise ValueError(f"Line {line_no}: invalid IPv4 CIDR '{token}': {reason}") from exc

        networks.append(net)

    input_count = len(networks)
    duplicates_removed = 0

    if collapse:
        collapsed = list(ipaddress.collapse_addresses(networks))
        duplicates_removed = input_count - len(collapsed)
        networks = collapsed
    elif dedupe:
        deduped: list[ipaddress.IPv4Network] = []
        seen: set[str] = set()
        for net in networks:
            key = str(net)
            if key in seen:
                duplicates_removed += 1
                continue
            seen.add(key)
            deduped.append(net)
        networks = deduped

    entries = [{"hostname": str(net), "ip": "", "ips": []} for net in networks]
    return ConversionResult(
        entries=entries,
        skipped=skipped,
        duplicates_removed=duplicates_removed,
        input_count=input_count,
    )


def format_amnezia_json(entries: list[dict[str, Any]], *, compact: bool = False) -> str:
    """Serialize AmneziaVPN entries to JSON string with trailing newline."""
    if compact:
        return json.dumps(entries, separators=(",", ":"), ensure_ascii=False) + "\n"
    return json.dumps(entries, indent=4, ensure_ascii=False) + "\n"


def convert_file(
    input_path: Path | str,
    output_path: Path | str | None = None,
    *,
    normalize: bool = False,
    dedupe: bool = False,
    collapse: bool = False,
    skip_invalid: bool = False,
    compact: bool = False,
) -> ConversionResult:
    """Convert a CIDR text file (or '-' for stdin) into an AmneziaVPN JSON file."""
    if str(input_path) == "-":
        lines = sys.stdin.read().splitlines()
    else:
        lines = Path(input_path).read_text(encoding="utf-8").splitlines()

    result = convert_cidr_lines(
        lines,
        normalize=normalize,
        dedupe=dedupe,
        collapse=collapse,
        skip_invalid=skip_invalid,
    )

    if output_path is not None:
        payload = format_amnezia_json(result.entries, compact=compact)
        if str(output_path) == "-":
            sys.stdout.write(payload)
        else:
            Path(output_path).write_text(payload, encoding="utf-8")

    return result


def _alpha_suffix(index: int) -> str:
    """Return a two-letter lowercase alphabetic suffix ('aa', 'ab', ..., 'zz')."""
    if not 0 <= index < 26 * 26:
        raise ValueError(f"part index {index} out of range (0..{26 * 26 - 1})")
    first, second = divmod(index, 26)
    return f"{chr(ord('a') + first)}{chr(ord('a') + second)}"


def split_items(items: Sequence[T], parts: int = 2) -> list[list[T]]:
    """Split a sequence into `parts` contiguous balanced chunks."""
    if not 2 <= parts <= 26 * 26:
        raise ValueError(f"parts must be between 2 and {26 * 26}, got {parts}")
    base, extra = divmod(len(items), parts)
    chunks: list[list[T]] = []
    offset = 0
    for i in range(parts):
        size = base + (1 if i < extra else 0)
        chunks.append(list(items[offset : offset + size]))
        offset += size
    return chunks


def split_file(
    input_path: Path | str,
    output_dir: Path | str | None = None,
    *,
    parts: int = 2,
    prefix: str | None = None,
    file_format: Literal["auto", "text", "json"] = "auto",
    normalize: bool = False,
    dedupe: bool = False,
    collapse: bool = False,
    skip_invalid: bool = False,
    compact: bool = False,
) -> SplitResult:
    """Split a CIDR text file or AmneziaVPN JSON file into balanced parts."""
    if not 2 <= parts <= 26 * 26:
        raise ValueError(f"parts must be between 2 and {26 * 26}, got {parts}")

    in_path = Path(input_path)
    resolved_format: Literal["text", "json"]
    if file_format == "auto":
        resolved_format = "json" if in_path.suffix.lower() == ".json" else "text"
    else:
        resolved_format = file_format

    out_dir = Path(output_dir) if output_dir is not None else in_path.parent / "split"
    resolved_prefix = prefix if prefix is not None else f"{in_path.stem}_"

    raw = in_path.read_text(encoding="utf-8")

    if resolved_format == "json":
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
            ) from exc
        if not isinstance(data, list):
            raise ValueError(f"root must be a JSON array, got {type(data).__name__}")

        chunks = split_items(data, parts=parts)
        out_dir.mkdir(parents=True, exist_ok=True)
        output_files: list[tuple[Path, int]] = []
        for idx, chunk in enumerate(chunks):
            out_path = out_dir / f"{resolved_prefix}{_alpha_suffix(idx)}.json"
            out_path.write_text(format_amnezia_json(chunk, compact=compact), encoding="utf-8")
            output_files.append((out_path, len(chunk)))

        return SplitResult(
            output_files=output_files,
            total_items=len(data),
            skipped=[],
            duplicates_removed=0,
        )

    conv = convert_cidr_lines(
        raw.splitlines(),
        normalize=normalize,
        dedupe=dedupe,
        collapse=collapse,
        skip_invalid=skip_invalid,
    )
    cidrs = [entry["hostname"] for entry in conv.entries]
    chunks = split_items(cidrs, parts=parts)
    out_dir.mkdir(parents=True, exist_ok=True)
    output_files = []
    for idx, chunk in enumerate(chunks):
        out_path = out_dir / f"{resolved_prefix}{_alpha_suffix(idx)}"
        payload = ("\n".join(chunk) + "\n") if chunk else ""
        out_path.write_text(payload, encoding="utf-8")
        output_files.append((out_path, len(chunk)))

    return SplitResult(
        output_files=output_files,
        total_items=len(cidrs),
        skipped=conv.skipped,
        duplicates_removed=conv.duplicates_removed,
    )


def _print_issues(issues: list[ValidationIssue], max_items: int, label: str) -> None:
    """Print validation issues to stderr, bounded by max_items (0 = unlimited)."""
    if not issues:
        return
    limit = len(issues) if max_items <= 0 else min(len(issues), max_items)
    for issue in issues[:limit]:
        print(issue.format(), file=sys.stderr)
    if limit < len(issues):
        print(
            f"... and {len(issues) - limit} more {label}(s) omitted (use --max-errors 0 to show all)",
            file=sys.stderr,
        )


def _cmd_validate(args: argparse.Namespace) -> int:
    try:
        result = validate_file(args.input)
    except OSError as exc:
        print(f"Error reading '{args.input}': {exc}", file=sys.stderr)
        return 2

    _print_issues(result.errors, args.max_errors, "error")
    _print_issues(result.warnings, args.max_errors, "warning")

    ok = result.is_valid(strict=args.strict)
    status = "OK" if ok else "INVALID"
    print(
        f"{status}: {result.entries_count} entries, "
        f"{len(result.errors)} error(s), {len(result.warnings)} warning(s)"
    )
    return 0 if ok else 1


def _cmd_convert(args: argparse.Namespace) -> int:
    if args.output is None:
        if args.input == "-":
            resolved_output = "-"
        else:
            in_path = Path(args.input)
            out_path = in_path.with_suffix(".json")
            if out_path.resolve() == in_path.resolve():
                print(
                    f"Refusing to overwrite input file '{args.input}'; specify -o/--output explicitly",
                    file=sys.stderr,
                )
                return 2
            resolved_output = str(out_path)
    else:
        resolved_output = args.output

    try:
        result = convert_file(
            args.input,
            resolved_output,
            normalize=args.normalize,
            dedupe=args.dedupe,
            collapse=args.collapse,
            skip_invalid=args.skip_invalid,
            compact=args.compact,
        )
    except OSError as exc:
        print(f"I/O error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Conversion error: {exc}", file=sys.stderr)
        return 1

    if result.skipped:
        for line_no, raw_line, reason in result.skipped:
            print(
                f"[WARNING] line {line_no}: skipped '{raw_line}' ({reason})",
                file=sys.stderr,
            )

    summary = (
        f"Converted {result.input_count} CIDR(s) -> {len(result.entries)} entry/entries"
        f" (removed {result.duplicates_removed}, skipped {len(result.skipped)})"
    )
    if resolved_output == "-":
        print(summary, file=sys.stderr)
    else:
        print(f"{summary} -> {resolved_output}")
    return 0


def _cmd_split(args: argparse.Namespace) -> int:
    try:
        result = split_file(
            args.input,
            args.output_dir,
            parts=args.parts,
            prefix=args.prefix,
            file_format=args.format,
            normalize=args.normalize,
            dedupe=args.dedupe,
            collapse=args.collapse,
            skip_invalid=args.skip_invalid,
            compact=args.compact,
        )
    except OSError as exc:
        print(f"I/O error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Split error: {exc}", file=sys.stderr)
        return 1

    if result.skipped:
        for line_no, raw_line, reason in result.skipped:
            print(
                f"[WARNING] line {line_no}: skipped '{raw_line}' ({reason})",
                file=sys.stderr,
            )

    parts_desc = ", ".join(f"{path} ({count})" for path, count in result.output_files)
    print(
        f"Split {result.total_items} item(s) into {len(result.output_files)} file(s)"
        f" (removed {result.duplicates_removed}, skipped {len(result.skipped)})"
        f" -> {parts_desc}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="amnezia_sites.py",
        description=(
            "Validate AmneziaVPN split-tunneling JSON files, convert CIDR lists to JSON, "
            "and split lists into parts."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser(
        "validate",
        help="Validate an AmneziaVPN split-tunneling JSON file.",
    )
    validate_parser.add_argument(
        "input",
        help="Path to the JSON file, or '-' to read from stdin.",
    )
    validate_parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings as validation errors.",
    )
    validate_parser.add_argument(
        "--max-errors",
        type=int,
        default=50,
        help="Maximum errors and warnings to print (default: 50, 0 = unlimited).",
    )
    validate_parser.set_defaults(func=_cmd_validate)

    convert_parser = subparsers.add_parser(
        "convert",
        help="Convert a CIDR text file into AmneziaVPN split-tunneling JSON.",
    )
    convert_parser.add_argument(
        "input",
        help="Path to the CIDR text file, or '-' to read from stdin.",
    )
    convert_parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Output JSON file path, or '-' for stdout (default: <input>.json, or stdout for stdin).",
    )
    convert_parser.add_argument(
        "--normalize",
        action="store_true",
        help="Allow host bits in CIDRs and normalize to network address (strict=False).",
    )
    convert_parser.add_argument(
        "--dedupe",
        action="store_true",
        help="Deduplicate CIDRs while preserving order.",
    )
    convert_parser.add_argument(
        "--collapse",
        action="store_true",
        help="Merge overlapping and adjacent CIDRs (implies dedupe and sorting).",
    )
    convert_parser.add_argument(
        "--skip-invalid",
        action="store_true",
        help="Skip invalid lines and report warnings instead of failing.",
    )
    convert_parser.add_argument(
        "--compact",
        action="store_true",
        help="Output compact JSON instead of 4-space indented JSON.",
    )
    convert_parser.set_defaults(func=_cmd_convert)

    split_parser = subparsers.add_parser(
        "split",
        help="Split a CIDR list or AmneziaVPN JSON file into balanced parts.",
    )
    split_parser.add_argument(
        "input",
        nargs="?",
        default="rusnet.txt",
        help="Path to the CIDR text or AmneziaVPN JSON file (default: rusnet.txt).",
    )
    split_parser.add_argument(
        "-d",
        "--output-dir",
        default=None,
        help="Output directory for split files (default: <input_dir>/split).",
    )
    split_parser.add_argument(
        "-n",
        "--parts",
        type=int,
        default=2,
        help="Number of parts to split into (default: 2).",
    )
    split_parser.add_argument(
        "--prefix",
        default=None,
        help="Filename prefix for output parts (default: <input_stem>_).",
    )
    split_parser.add_argument(
        "--format",
        choices=["auto", "text", "json"],
        default="auto",
        help="Input/output format: auto, text, or json (default: auto).",
    )
    split_parser.add_argument(
        "--normalize",
        action="store_true",
        help="Allow host bits in CIDRs and normalize to network address (text mode).",
    )
    split_parser.add_argument(
        "--dedupe",
        action="store_true",
        help="Deduplicate CIDRs while preserving order before splitting (text mode).",
    )
    split_parser.add_argument(
        "--collapse",
        action="store_true",
        help="Merge overlapping and adjacent CIDRs before splitting (text mode).",
    )
    split_parser.add_argument(
        "--skip-invalid",
        action="store_true",
        help="Skip invalid lines and report warnings instead of failing (text mode).",
    )
    split_parser.add_argument(
        "--compact",
        action="store_true",
        help="Output compact JSON instead of 4-space indented JSON (json mode).",
    )
    split_parser.set_defaults(func=_cmd_split)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
