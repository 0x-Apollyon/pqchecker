from __future__ import annotations

import re
import shutil
import subprocess

from tls_magic import ALL_GROUP_NAMES, ProbeResult, is_ip_literal


def _parse_openssl_curve(err_text: str, offered: list[str]) -> str | None:
    group_m = re.search(r"^Negotiated TLS1\.3 group:\s*(\S+)\s*$", err_text, re.MULTILINE)
    if group_m and group_m.group(1) in offered:
        return group_m.group(1)

    temp_m = re.search(r"^Peer Temp Key:\s*(.+?)\s*$", err_text, re.MULTILINE)
    if temp_m:
        parts: list[str] = []
        for p in temp_m.group(1).split(","):
            parts.append(p.strip())

        if parts[0] == "ECDH" and len(parts) > 1:
            name = parts[1]
        else:
            name = parts[0]

        aliases = {
            "prime256v1": "secp256r1",
            "P-256": "secp256r1",
            "P-384": "secp384r1",
            "P-521": "secp521r1",
        }
        name = aliases.get(name, name)
        if name in offered:
            return name

    return None


def openssl_probe(host: str, ip: str, port: int, groups: list[int], tls13_only: bool, timeout: float) -> ProbeResult:
    offered: list[str] = []
    for g in groups:
        offered.append(ALL_GROUP_NAMES.get(g, f"0x{g:04x}"))

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return ProbeResult(
            ok=False,
            offered_curves=offered,
            error="openssl binary not found in PATH",
            local_error=True,
        )

    if ":" in ip:
        connect_arg = f"[{ip}]:{port}"
    else:
        connect_arg = f"{ip}:{port}"

    cmd = [openssl_bin, "s_client", "-connect", connect_arg, "-groups", ":".join(offered), "-brief"]
    if not is_ip_literal(host):
        cmd.extend(["-servername", host])
    if tls13_only:
        cmd.append("-tls1_3")

    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return ProbeResult(ok=False, offered_curves=offered, error=f"openssl timed out after {timeout}s")
    except (subprocess.SubprocessError, OSError, ValueError) as exc:
        return ProbeResult(ok=False, offered_curves=offered, error=str(exc), local_error=True)

    # Parse ONLY stderr so server stdout data cannot spoof handshake results
    err_text = proc.stderr
    proto_m = re.search(r"^Protocol version:\s*(\S+)\s*$", err_text, re.MULTILINE)
    cipher_m = re.search(r"^Ciphersuite:\s*(\S+)\s*$", err_text, re.MULTILINE)

    if proc.returncode != 0 or not proto_m:
        err_lines: list[str] = []
        for ln in err_text.splitlines():
            stripped = ln.strip()
            if stripped and not stripped.startswith("Verification:"):
                err_lines.append(stripped)

        if err_lines:
            err_msg = "; ".join(err_lines[-3:])
        else:
            err_msg = f"openssl exited with status {proc.returncode}"

        is_local = (
            "cannot be set" in err_msg
            or "Error setting groups" in err_msg
            or "unknown option" in err_msg.lower()
        )
        conn_failed = (
            "connect:errno" in err_msg
            or "Connection refused" in err_msg
            or "Network is unreachable" in err_msg
            or "No route to host" in err_msg
        )
        return ProbeResult(
            ok=False,
            offered_curves=offered,
            error=err_msg,
            local_error=is_local,
            connect_failed=conn_failed,
        )

    proto_map = {
        "TLSv1": "TLS 1.0",
        "TLSv1.0": "TLS 1.0",
        "TLSv1.1": "TLS 1.1",
        "TLSv1.2": "TLS 1.2",
        "TLSv1.3": "TLS 1.3",
    }
    tls_version = proto_map.get(proto_m.group(1), proto_m.group(1))

    if cipher_m:
        cipher_suite = cipher_m.group(1)
    else:
        cipher_suite = None

    return ProbeResult(
        ok=True,
        offered_curves=offered,
        negotiated_curve=_parse_openssl_curve(err_text, offered),
        tls_version=tls_version,
        cipher_suite=cipher_suite,
    )