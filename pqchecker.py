#!/usr/bin/env python3

#   ██▓███    █████      ▄████▄   ██░ ██ ▓█████  ▄████▄   ██ ▄█▀▓█████  ██▀███  
#  ▓██░  ██▒▒██▓  ██▒   ▒██▀ ▀█  ▓██░ ██▒▓█   ▀ ▒██▀ ▀█   ██▄█▒ ▓█   ▀ ▓██ ▒ ██▒
#  ▓██░ ██▓▒▒██▒  ██░   ▒▓█    ▄ ▒██▀▀██░▒███   ▒▓█    ▄ ▓███▄░ ▒███   ▓██ ░▄█ ▒
#  ▒██▄█▓▒ ▒░██  █▀ ░   ▒▓▓▄ ▄██▒░▓█ ░██ ▒▓█  ▄ ▒▓▓▄ ▄██▒▓██ █▄ ▒▓█  ▄ ▒██▀▀█▄  
#  ▒██▒ ░  ░░▒███▒█▄    ▒ ▓███▀ ░░▓█▒░██▓░▒████▒▒ ▓███▀ ░▒██▒ █▄░▒████▒░██▓ ▒██▒
#  ▒▓▒░ ░  ░░░ ▒▒░ ▒    ░ ░▒ ▒  ░ ▒ ░░▒░▒░░ ▒░ ░░ ░▒ ▒  ░▒ ▒▒ ▓▒░░ ▒░ ░░ ▒▓ ░▒▓░
#  ░▒ ░      ░ ▒░  ░      ░  ▒    ▒ ░▒░ ░ ░ ░  ░  ░  ▒   ░ ░▒ ▒░ ░ ░  ░  ░▒ ░ ▒░
#  ░░          ░   ░    ░         ░  ░░ ░   ░   ░        ░ ░░ ░    ░     ░░   ░ 
#               ░       ░ ░       ░  ░  ░   ░  ░░ ░      ░  ░      ░  ░   ░     
#                       ░                       ░                               
# By 0xApollyon (https://github.com/0x-Apollyon) and Claude Opus5.5

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import re
import signal
import socket
import sys
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlparse

from openssl_wrapper import openssl_probe
from tls_magic import (
    ALL_GROUP_NAMES,
    CLASSICAL_GROUPS,
    EXTRA_PQ_GROUPS,
    PQ_GROUPS,
    TLS12_FALLBACK_CIPHERS,
    TLS13_CIPHERS,
    ProbeResult,
    raw_tls_probe,
)

# Statuses where the target could not be checked at all (exit code 2)
UNREACHABLE_STATUSES = {"invalid_target", "dns_error", "unreachable", "local_error"}

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[^\n]*")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_text(val: Any) -> str:
    s = _ANSI_RE.sub("", str(val))
    return _CTRL_RE.sub(" ", s).strip()


def parse_target(raw: str, default_port: int = 443) -> tuple[str, int]:
    cleaned = raw.strip()

    if not cleaned:
        raise ValueError("[X] Empty target")

    for ch in cleaned:
        if ord(ch) < 32 or ord(ch) == 127:
            raise ValueError("[X] Target contains invalid control characters")

    if "://" not in cleaned:
        try:
            ipaddress.ip_address(cleaned)
            return cleaned, default_port
        except ValueError:
            pass
        cleaned = f"https://{cleaned}"
    else:
        scheme = cleaned.split("://", 1)[0].lower()
        if scheme not in ("https", "tls"):
            raise ValueError(f"[X] Unsupported scheme '{scheme}://' (use https:// or host[:port])")

    parsed = urlparse(cleaned)
    host = parsed.hostname
    if not host or host.startswith("-") or any(ch.isspace() for ch in host):
        raise ValueError(f"[X] Could not parse valid host from '{raw}'")

    if parsed.port is None:
        port = default_port
    else:
        port = parsed.port

    if not (1 <= port <= 65535):
        raise ValueError(f"[X] Invalid port {port} (must be 1-65535)")

    return host, port


def resolve_target(host: str, port: int, family: int = socket.AF_UNSPEC) -> list[tuple[int, str, tuple[Any, ...]]]:
    infos = socket.getaddrinfo(host, port, family=family, type=socket.SOCK_STREAM)
    candidates: list[tuple[int, str, tuple[Any, ...]]] = []

    for af, _, _, _, sockaddr in infos:
        ip = sockaddr[0]
        if isinstance(ip, str):
            candidates.append((af, ip, sockaddr))

    if not candidates:
        raise OSError(f"[X] DNS lookup returned no addresses for {host}")

    return candidates


def _fail_result(
    target: str,
    engine: str,
    status: str,
    error: str,
    *,
    grade: str = "fail",
    checked_ip: str | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": "1",
        "target": target,
        "engine": engine,
        "grade": grade,
        "status": status,
        "checked_ip": checked_ip,
        "error": error,
    }


def check_target(raw_target: str, *, default_port: int = 443, timeout: float = 5.0, family: int = socket.AF_UNSPEC, engine: str = "raw", enumerate_groups: bool = False) -> dict[str, Any]:
    try:
        host, port = parse_target(raw_target, default_port)
    except ValueError as exc:
        return _fail_result(raw_target, engine, "invalid_target", str(exc))

    if port != 443:
        if ":" in host:
            target_label = f"[{host}]:{port}"
        else:
            target_label = f"{host}:{port}"
    else:
        target_label = host

    try:
        candidates = resolve_target(host, port, family)
    except OSError as exc:
        return _fail_result(target_label, engine, "dns_error", str(exc))

    pq_ids = list(PQ_GROUPS.keys())
    all_ids = pq_ids + list(CLASSICAL_GROUPS.keys())
    all_ciphers = list(TLS13_CIPHERS.keys()) + list(TLS12_FALLBACK_CIPHERS.keys())

    # Try each resolved IP until one connects (dual-stack IPv4 fallback)
    af, ip, sockaddr = candidates[0]
    control = ProbeResult(ok=False, offered_curves=[])
    for af, ip, sockaddr in candidates:
        if engine == "openssl":
            control = openssl_probe(host, ip, port, all_ids, tls13_only=False, timeout=timeout)
        else:
            control = raw_tls_probe(
                host,
                af,
                sockaddr,
                groups=all_ids,
                tls_versions=[0x0304, 0x0303],
                ciphers=all_ciphers,
                timeout=timeout,
                key_share_groups=[0x11EC, 0x001D],
            )
        if control.ok or not control.connect_failed:
            break

    pq_group_names = set(PQ_GROUPS.values())
    pq_offered: list[str] = []
    for g in pq_ids:
        pq_offered.append(ALL_GROUP_NAMES.get(g, f"0x{g:04x}"))

    if control.local_error:
        return _fail_result(target_label, engine, "local_error", control.error or "local engine error")

    if not control.ok:
        if control.alert_code == 70:
            grade, status = "legacy", "legacy-protocol"
        elif control.protocol_error:
            grade, status = "fail", "protocol_error"
        elif control.alert_code is not None:
            grade, status = "fail", "handshake_failed"
        else:
            grade, status = "fail", "unreachable"
        pq = ProbeResult(ok=False, offered_curves=pq_offered, error="skipped (control probe failed)")
    elif control.tls_version != "TLS 1.3":
        grade, status = "legacy", "no-tls13"
        pq = ProbeResult(ok=False, offered_curves=pq_offered, error=f"skipped ({control.tls_version})")
    else:
        if engine == "openssl":
            pq = openssl_probe(host, ip, port, pq_ids, tls13_only=True, timeout=timeout)
        else:
            pq = raw_tls_probe(
                host,
                af,
                sockaddr,
                groups=pq_ids,
                tls_versions=[0x0304],
                ciphers=list(TLS13_CIPHERS.keys()),
                timeout=timeout,
                key_share_groups=[0x11EC],
            )

        if pq.local_error:
            return _fail_result(target_label, engine, "local_error", pq.error or "local engine error", checked_ip=ip)

        if pq.ok and pq.negotiated_curve in pq_group_names:
            grade, status = "good", "supported"
        elif pq.protocol_error:
            grade, status = "fail", "protocol_error"
        else:
            grade, status = "classical", "unsupported"

    result: dict[str, Any] = {
        "schema_version": "1",
        "target": target_label,
        "engine": engine,
        "grade": grade,
        "status": status,
        "checked_ip": ip,
        "tls_version": control.tls_version,
        "cipher_suite": control.cipher_suite,
        "prefers_pq": bool(control.negotiated_curve in pq_group_names),
        "control_probe": control.to_dict(),
        "pq_probe": pq.to_dict(),
    }
    if not control.ok and control.error:
        result["error"] = control.error
    elif pq.protocol_error and pq.error:
        result["error"] = pq.error

    if enumerate_groups and control.ok and control.tls_version == "TLS 1.3":
        enum_map: dict[str, bool | None] = {}
        for gid, gname in {**PQ_GROUPS, **EXTRA_PQ_GROUPS}.items():
            if engine == "openssl":
                p = openssl_probe(host, ip, port, [gid], tls13_only=True, timeout=timeout)
            else:
                p = raw_tls_probe(host, af, sockaddr, [gid], [0x0304], list(TLS13_CIPHERS.keys()), timeout)

            if p.local_error:
                enum_map[gname] = None
            else:
                enum_map[gname] = bool(p.ok and p.negotiated_curve == gname)
        result["supported_pq_groups"] = enum_map

    return result


def _tsv_cell(val: Any) -> str:
    if val is None or val == "":
        return "-"

    cleaned = sanitize_text(val)
    if cleaned:
        return cleaned
    return "-"


def format_tsv_line(res: dict[str, Any]) -> str:
    ctrl = res.get("control_probe") or {}
    pq = res.get("pq_probe") or {}
    curve = pq.get("negotiated_curve") or ctrl.get("negotiated_curve")

    fields = [
        _tsv_cell(res.get("target")),
        _tsv_cell(res.get("grade")),
        _tsv_cell(res.get("status")),
        _tsv_cell(res.get("tls_version")),
        _tsv_cell(curve),
        _tsv_cell(res.get("cipher_suite")),
    ]

    return "\t".join(fields)


def print_result(res: dict[str, Any]) -> None:
    grade = res["grade"]
    if grade == "good":
        badge = "PQ SUPPORTED"
    elif grade == "classical":
        badge = "!! CLASSICAL ONLY"
    elif grade == "legacy":
        badge = "!! NO TLS 1.3"
    else:
        badge = "X FAILED"

    print(f"\n{sanitize_text(res['target'])}   {badge}")
    print("─" * 67)

    if res.get("error"):
        if res.get("checked_ip"):
            print(f"Checked IP: {sanitize_text(res['checked_ip'])}")
        print(f"[X] Error: {sanitize_text(res['error'])}")
        return

    ip = sanitize_text(res.get("checked_ip") or "—")
    tls = sanitize_text(res.get("tls_version") or "—")
    cipher = sanitize_text(res.get("cipher_suite") or "—")
    ctrl = res["control_probe"]
    pq = res["pq_probe"]

    print(f"Checked IP: {ip}")
    print(f"Protocol: {tls} {cipher}")

    ctrl_curve = sanitize_text(ctrl.get("negotiated_curve") or "none")
    if res.get("prefers_pq"):
        ctrl_display = f"{ctrl_curve} (server prefers PQ)"
    else:
        ctrl_display = ctrl_curve
    print(f"Control: {ctrl_display}")

    if pq.get("ok") and pq.get("negotiated_curve"):
        print(f"PQ-Only: {sanitize_text(pq['negotiated_curve'])}  (strict ML-KEM probe passed)")
    else:
        err = sanitize_text(pq.get("error") or "no ML-KEM hybrid negotiated")
        print(f"PQ-Only: unsupported ({err})")

    if "supported_pq_groups" in res:
        print("PQ Matrix:")
        for name, supported in res["supported_pq_groups"].items():
            if supported is None:
                print(f"[?] {name} (unsupported locally)")
            elif supported:
                print(f"[.] {name}")
            else:
                print(f"[X] {name}")


def _port_type(val: str) -> int:
    try:
        port = int(val)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid port '{val}'") from exc

    if not (1 <= port <= 65535):
        raise argparse.ArgumentTypeError(f"port must be between 1 and 65535 (got {port})")
    return port


def _timeout_type(val: str) -> float:
    try:
        t = float(val)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid timeout '{val}'") from exc

    if not math.isfinite(t) or t <= 0:
        raise argparse.ArgumentTypeError(f"timeout must be a finite number > 0 (got {val})")
    return t


def build_parser() -> argparse.ArgumentParser:
    epilog = """
TSV columns (--tsv):
  1:target  2:grade  3:status  4:tls_version  5:curve  6:cipher_suite

Exit codes (when several apply, 2 wins over 3, and 3 wins over 1):
  0  All targets support PQ ML-KEM (or --no-fail is set)
  1  Every target answered, but at least one lacks PQ support or TLS 1.3
  2  Usage error, empty input, invalid target, DNS/network failure, or local engine error
  3  A target was reachable but its handshake failed (TLS alert or protocol violation)

Examples:
  python3 pqchecker.py cloudflare.com (MAC/Linux)
  python pqchecker.py cloudflare.com (Windows)

  grep -v '^#' hosts.txt | python3 pqchecker.py --tsv | column -t -s $'\\t'
  cat hosts.txt | python3 pqchecker.py --jsonl --no-fail | jq -r 'select(.grade != "good") | .target'
"""

    BANNER = r"""
 ██▓███    █████      ▄████▄   ██░ ██ ▓█████  ▄████▄   ██ ▄█▀▓█████  ██▀███  
▓██░  ██▒▒██▓  ██▒   ▒██▀ ▀█  ▓██░ ██▒▓█   ▀ ▒██▀ ▀█   ██▄█▒ ▓█   ▀ ▓██ ▒ ██▒
▓██░ ██▓▒▒██▒  ██░   ▒▓█    ▄ ▒██▀▀██░▒███   ▒▓█    ▄ ▓███▄░ ▒███   ▓██ ░▄█ ▒
▒██▄█▓▒ ▒░██  █▀ ░   ▒▓▓▄ ▄██▒░▓█ ░██ ▒▓█  ▄ ▒▓▓▄ ▄██▒▓██ █▄ ▒▓█  ▄ ▒██▀▀█▄  
▒██▒ ░  ░░▒███▒█▄    ▒ ▓███▀ ░░▓█▒░██▓░▒████▒▒ ▓███▀ ░▒██▒ █▄░▒████▒░██▓ ▒██▒
▒▓▒░ ░  ░░░ ▒▒░ ▒    ░ ░▒ ▒  ░ ▒ ░░▒░▒░░ ▒░ ░░ ░▒ ▒  ░▒ ▒▒ ▓▒░░ ▒░ ░░ ▒▓ ░▒▓░
░▒ ░      ░ ▒░  ░      ░  ▒    ▒ ░▒░ ░ ░ ░  ░  ░  ▒   ░ ░▒ ▒░ ░ ░  ░  ░▒ ░ ▒░
░░          ░   ░    ░         ░  ░░ ░   ░   ░        ░ ░░ ░    ░     ░░   ░ 
             ░       ░ ░       ░  ░  ░   ░  ░░ ░      ░  ░      ░  ░   ░     
                     ░                       ░           
                                         
By: 0xApollyon (https://github.com/0x-Apollyon) and Claude Opus5.5
"""

    p = argparse.ArgumentParser(
        prog="pqchecker.py",
        description=f"{BANNER}\n\nCheck HTTPS/TLS hosts for Post-Quantum TLS 1.3 + ML-KEM hybrid support.",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    p.add_argument(
        "targets",
        nargs="*",
        help="Hostnames, host:port pairs, URLs, or '-' for stdin (defaults to stdin when piped)",
    )

    p.add_argument("-p", "--port", type=_port_type, default=443, help="Default TCP port (default: 443)")
    p.add_argument("-t", "--timeout", type=_timeout_type, default=5.0, help="Timeout per probe connection in seconds (default: 5)")

    p.add_argument(
        "-e",
        "--enumerate",
        action="store_true",
        help="Probe every individual ML-KEM / Kyber group to show full support matrix",
    )

    p.add_argument(
        "--engine",
        choices=["raw", "openssl"],
        default="raw",
        help="Probe engine: 'raw' (zero-dependency TLS 1.3) or 'openssl' (requires OpenSSL 3.5+)",
    )

    ip_group = p.add_mutually_exclusive_group()
    ip_group.add_argument("-4", "--ipv4", action="store_true", help="Force IPv4")
    ip_group.add_argument("-6", "--ipv6", action="store_true", help="Force IPv6")

    out_group = p.add_mutually_exclusive_group()
    out_group.add_argument("--json", action="store_true", help="Output JSON (object for 1 target, array for >1)")
    out_group.add_argument("--jsonl", "--ndjson", action="store_true", help="Stream newline-delimited JSON")
    out_group.add_argument("--tsv", action="store_true", help="Stream tab-separated single-line output")
    out_group.add_argument("-q", "--quiet", action="store_true", help="Suppress stdout (use exit code only)")

    p.add_argument(
        "--no-fail",
        action="store_true",
        help="Exit 0 even if targets fail PQ/TLS checks",
    )

    return p


def iter_targets(cli_targets: list[str]) -> Iterator[str]:
    read_stdin = (not cli_targets and not sys.stdin.isatty()) or ("-" in cli_targets)

    for t in cli_targets:
        if t != "-":
            yield t

    if read_stdin:
        for line in sys.stdin:
            yield from line.split()


def main(argv: list[str] | None = None) -> int:
    sigpipe = getattr(signal, "SIGPIPE", None)
    if isinstance(sigpipe, int):
        signal.signal(sigpipe, signal.SIG_DFL)

    args = build_parser().parse_args(argv)

    if not args.targets and sys.stdin.isatty():
        print("pqchecker: no targets provided", file=sys.stderr)
        return 2

    if args.enumerate and args.tsv:
        print("pqchecker: warning: --enumerate is ignored with --tsv", file=sys.stderr)
        args.enumerate = False

    if args.ipv4:
        family = socket.AF_INET
    elif args.ipv6:
        family = socket.AF_INET6
    else:
        family = socket.AF_UNSPEC

    json_results: list[dict[str, Any]] = []
    checked_count = 0
    has_non_pq = False
    has_handshake_fail = False
    has_unreachable = False

    try:
        for target in iter_targets(args.targets):
            res = check_target(
                target,
                default_port=args.port,
                timeout=args.timeout,
                family=family,
                engine=args.engine,
                enumerate_groups=args.enumerate,
            )
            checked_count = checked_count + 1
            grade = res.get("grade")
            if res.get("status") in UNREACHABLE_STATUSES:
                has_unreachable = True
            elif grade == "fail":
                has_handshake_fail = True
            elif grade != "good":
                has_non_pq = True

            if args.json:
                json_results.append(res)
            elif args.jsonl:
                print(json.dumps(res, separators=(",", ":")), flush=True)
            elif args.tsv:
                print(format_tsv_line(res), flush=True)
            elif not args.quiet:
                print_result(res)
                sys.stdout.flush()

        if checked_count == 0:
            print("pqchecker: no targets read from input", file=sys.stderr)
            return 2

        if args.json:
            if len(json_results) == 1:
                output = json_results[0]
            else:
                output = json_results
            print(json.dumps(output, indent=2), flush=True)
        elif not args.jsonl and not args.tsv and not args.quiet:
            print(flush=True)

    except BrokenPipeError:
        try:
            sys.stdout.close()
        except OSError:
            pass
        return 0

    if args.no_fail:
        return 0
    if has_unreachable:
        return 2
    if has_handshake_fail:
        return 3
    if has_non_pq:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())