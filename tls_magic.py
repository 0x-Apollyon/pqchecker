from __future__ import annotations

import dataclasses
import ipaddress
import os
import secrets
import socket
import struct
import time
from typing import Any

# TLS 1.3 Constants (RFC 8446 & RFC 10024)

HRR_MAGIC = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

# TLS Record & Handshake types
REC_CHANGE_CIPHER_SPEC = 0x14
REC_ALERT = 0x15
REC_HANDSHAKE = 0x16
HS_CLIENT_HELLO = 0x01
HS_SERVER_HELLO = 0x02

# Record & message size limits
MAX_RECORD_LEN = 16384  # 2^14, TLSPlaintext limit (RFC 8446 §5.1)
MAX_SERVER_HELLO_LEN = 72 + 0xFFFF  # Fixed fields (72 B) + largest extensions block

# Dummy client ChangeCipherSpec for middlebox compatibility mode (RFC 8446 Appendix D.4)
CLIENT_CCS_RECORD = struct.pack("!BHHB", REC_CHANGE_CIPHER_SPEC, 0x0303, 1, 0x01)

# TLS Extensions
EXT_SERVER_NAME = 0x0000
EXT_SUPPORTED_GROUPS = 0x000A
EXT_EC_POINT_FORMATS = 0x000B
EXT_SIGNATURE_ALGORITHMS = 0x000D
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_COOKIE = 0x002C
EXT_KEY_SHARE = 0x0033

TLS_VERSIONS: dict[int, str] = {
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

PQ_GROUPS: dict[int, str] = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
}

EXTRA_PQ_GROUPS: dict[int, str] = {
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}

CLASSICAL_GROUPS: dict[int, str] = {
    0x001D: "X25519",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
}

ALL_GROUP_NAMES: dict[int, str] = {
    **PQ_GROUPS,
    **EXTRA_PQ_GROUPS,
    **CLASSICAL_GROUPS,
}

TLS13_CIPHERS: dict[int, str] = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}

# Include non-ECDHE TLS 1.2 ciphers so legacy RSA servers don't fail handshake_failure
TLS12_FALLBACK_CIPHERS: dict[int, str] = {
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
}

ALL_CIPHER_NAMES: dict[int, str] = {**TLS13_CIPHERS, **TLS12_FALLBACK_CIPHERS}

SIGNATURE_ALGORITHMS: list[int] = [
    0x0403,  # ecdsa_secp256r1_sha256
    0x0503,  # ecdsa_secp384r1_sha384
    0x0603,  # ecdsa_secp521r1_sha512
    0x0807,  # ed25519
    0x0808,  # ed448
    0x0804,  # rsa_pss_rsae_sha256
    0x0805,  # rsa_pss_rsae_sha384
    0x0806,  # rsa_pss_rsae_sha512
    0x0809,  # rsa_pss_pss_sha256
    0x080A,  # rsa_pss_pss_sha384
    0x080B,  # rsa_pss_pss_sha512
    0x0401,  # rsa_pkcs1_sha256
    0x0501,  # rsa_pkcs1_sha384
    0x0601,  # rsa_pkcs1_sha512
]

TLS_ALERTS: dict[int, str] = {
    0: "close_notify",
    10: "unexpected_message",
    40: "handshake_failure",
    47: "illegal_parameter",
    50: "decode_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    109: "missing_extension",
    112: "unrecognized_name",
}

# NIST FIPS 186-4 uncompressed base points (0x04 || Gx || Gy) for valid ECDH shares
_P256_POINT = bytes.fromhex(
    "04"
    "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"
    "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5"
)

_P384_POINT = bytes.fromhex(
    "04"
    "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A38"
    "5502F25DBF55296C3A545E3872760AB7"
    "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C0"
    "0A60B1CE1D7E819D7A431D7C90EA0E5F"
)

_P521_POINT = bytes.fromhex(
    "04"
    "00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D"
    "3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5"
    "BD66"
    "011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E"
    "662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD1"
    "6650"
)

_X25519_POINT = b"\x09" + b"\x00" * 31  # Valid RFC 7748 basepoint u=9


@dataclasses.dataclass
class ProbeResult:
    ok: bool
    offered_curves: list[str]
    negotiated_curve: str | None = None
    tls_version: str | None = None
    cipher_suite: str | None = None
    hrr: bool = False
    error: str | None = None

    # Internal classification flags (omitted from JSON unless needed)
    alert_code: int | None = None
    connect_failed: bool = False
    local_error: bool = False
    protocol_error: bool = False

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "ok": self.ok,
            "offered_curves": self.offered_curves,
            "negotiated_curve": self.negotiated_curve,
            "tls_version": self.tls_version,
            "cipher_suite": self.cipher_suite,
            "hrr": self.hrr,
        }
        if self.error:
            d["error"] = self.error
        return d


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _apply_deadline(sock: socket.socket, deadline: float) -> None:
    # Shrink the socket timeout so every operation shares one overall probe deadline
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("[X] TLS probe exceeded its overall timeout")
    sock.settimeout(remaining)


def recv_exact(sock: socket.socket, n: int, deadline: float) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        _apply_deadline(sock, deadline)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("[X] Connection closed by peer during TLS handshake")
        buf.extend(chunk)
    return bytes(buf)


def _pack_ext(ext_type: int, payload: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(payload)) + payload


def _mlkem_ek(k: int) -> bytes:
    # Build a valid-length, mod-3329 compliant FIPS 203 ML-KEM encapsulation key
    out = bytearray(384 * k + 32)
    pos = 0
    for _ in range(128 * k):
        d1 = secrets.randbelow(3329)
        d2 = secrets.randbelow(3329)
        out[pos] = d1 & 0xFF
        out[pos + 1] = ((d1 >> 8) & 0x0F) | ((d2 & 0x0F) << 4)
        out[pos + 2] = (d2 >> 4) & 0xFF
        pos = pos + 3
    out[pos:] = os.urandom(32)
    return bytes(out)


def _build_key_share(group_id: int) -> bytes | None:
    # Return a valid RFC 8446 / RFC 10024 key_exchange payload for group_id
    if group_id == 0x11EC:  # X25519MLKEM768: ML-KEM-768 || X25519 (1216 B)
        return _mlkem_ek(3) + _X25519_POINT
    if group_id == 0x11EB:  # SecP256r1MLKEM768: P-256 || ML-KEM-768 (1249 B)
        return _P256_POINT + _mlkem_ek(3)
    if group_id == 0x11ED:  # SecP384r1MLKEM1024: P-384 || ML-KEM-1024 (1665 B)
        return _P384_POINT + _mlkem_ek(4)
    if group_id == 0x6399:  # X25519Kyber768Draft00: X25519 || Kyber768 (1216 B)
        return _X25519_POINT + _mlkem_ek(3)
    if group_id == 0x0200:  # MLKEM512 (800 B)
        return _mlkem_ek(2)
    if group_id == 0x0201:  # MLKEM768 (1184 B)
        return _mlkem_ek(3)
    if group_id == 0x0202:  # MLKEM1024 (1568 B)
        return _mlkem_ek(4)
    if group_id == 0x001D:  # X25519 (32 B)
        return _X25519_POINT
    if group_id == 0x0017:  # secp256r1 (65 B)
        return _P256_POINT
    if group_id == 0x0018:  # secp384r1 (97 B)
        return _P384_POINT
    if group_id == 0x0019:  # secp521r1 (133 B)
        return _P521_POINT
    return None


def build_client_hello(
    host: str,
    groups: list[int],
    tls_versions: list[int],
    ciphers: list[int],
    key_share_groups: list[int] | None = None,
    cookie: bytes | None = None,
    session_id: bytes | None = None,
    client_random: bytes | None = None,
    record_version: int = 0x0301,
) -> bytes:
    extensions: list[bytes] = []

    if not is_ip_literal(host):
        host_bytes = host.encode("idna")
        sni_entry = struct.pack("!BH", 0x00, len(host_bytes)) + host_bytes
        extensions.append(_pack_ext(EXT_SERVER_NAME, struct.pack("!H", len(sni_entry)) + sni_entry))

    ver_bytes = b"".join(struct.pack("!H", v) for v in tls_versions)
    extensions.append(_pack_ext(EXT_SUPPORTED_VERSIONS, struct.pack("!B", len(ver_bytes)) + ver_bytes))

    grp_bytes = b"".join(struct.pack("!H", g) for g in groups)
    extensions.append(_pack_ext(EXT_SUPPORTED_GROUPS, struct.pack("!H", len(grp_bytes)) + grp_bytes))

    sig_bytes = b"".join(struct.pack("!H", s) for s in SIGNATURE_ALGORITHMS)
    extensions.append(_pack_ext(EXT_SIGNATURE_ALGORITHMS, struct.pack("!H", len(sig_bytes)) + sig_bytes))

    if cookie is not None:
        extensions.append(_pack_ext(EXT_COOKIE, struct.pack("!H", len(cookie)) + cookie))

    if key_share_groups is not None:
        share_targets = key_share_groups
    else:
        share_targets = groups[:1]

    shares_buf = bytearray()
    for gid in share_targets:
        ke = _build_key_share(gid)
        if ke is not None:
            shares_buf.extend(struct.pack("!HH", gid, len(ke)))
            shares_buf.extend(ke)
    extensions.append(_pack_ext(EXT_KEY_SHARE, struct.pack("!H", len(shares_buf)) + bytes(shares_buf)))

    extensions.append(_pack_ext(EXT_EC_POINT_FORMATS, struct.pack("!BB", 1, 0)))

    ext_blob = b"".join(extensions)
    cipher_blob = b"".join(struct.pack("!H", c) for c in ciphers)

    if session_id is not None:
        sid = session_id
    else:
        sid = os.urandom(32)

    if client_random is not None:
        random_bytes = client_random
    else:
        random_bytes = os.urandom(32)

    body = (
        struct.pack("!H", 0x0303)
        + random_bytes
        + struct.pack("!B", len(sid))
        + sid
        + struct.pack("!H", len(cipher_blob))
        + cipher_blob
        + b"\x01\x00"
        + struct.pack("!H", len(ext_blob))
        + ext_blob
    )

    handshake = struct.pack("!B", HS_CLIENT_HELLO) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", REC_HANDSHAKE, record_version, len(handshake)) + handshake


def _read_server_hello(
    sock: socket.socket,
    deadline: float,
) -> tuple[bool, int | None, int | None, str | None, str | None, int | None, bytes | None, str | None]:
    for _ in range(5):  # Guard against warning-alert and ChangeCipherSpec floods
        rec_hdr = recv_exact(sock, 5, deadline)
        rec_type, _, rec_len = struct.unpack("!BHH", rec_hdr)

        if rec_type not in (REC_CHANGE_CIPHER_SPEC, REC_ALERT, REC_HANDSHAKE):
            return False, None, None, None, None, None, None, f"Non-TLS or unexpected record type: 0x{rec_type:02x}"
        if rec_len > MAX_RECORD_LEN:
            raise ValueError(f"[X] Unexpected TLS record length: {rec_len}")

        payload = recv_exact(sock, rec_len, deadline)

        # Skip the dummy ChangeCipherSpec sent in middlebox compatibility mode (RFC 8446 §5, Appendix D.4)
        if rec_type == REC_CHANGE_CIPHER_SPEC:
            if payload != b"\x01":
                raise ValueError(f"[X] Malformed ChangeCipherSpec record: {payload.hex() or 'empty'}")
            continue

        if rec_type == REC_ALERT:
            if len(payload) >= 1:
                level = payload[0]
            else:
                level = 2

            if len(payload) >= 2:
                desc = payload[1]
            else:
                desc = -1

            if level == 1 and desc != 0:
                continue

            alert_name = TLS_ALERTS.get(desc, f"alert_{desc}")
            return False, desc, None, None, None, None, None, f"TLS alert: {alert_name} ({desc})"

        if len(payload) < 4:
            raise ValueError("[X] Truncated TLS handshake header")

        hs_type = payload[0]
        hs_len = int.from_bytes(payload[1:4], "big")

        if hs_type != HS_SERVER_HELLO:
            return False, None, None, None, None, None, None, f"Expected ServerHello (0x02), got 0x{hs_type:02x}"
        if hs_len > MAX_SERVER_HELLO_LEN:
            raise ValueError(f"[X] ServerHello length {hs_len} exceeds the {MAX_SERVER_HELLO_LEN}-byte maximum")

        # Reassemble a ServerHello fragmented across records; other record types must not interleave (RFC 8446 §5.1)
        buf = bytearray(payload)
        while len(buf) < 4 + hs_len:
            frag_hdr = recv_exact(sock, 5, deadline)
            frag_type, _, frag_len = struct.unpack("!BHH", frag_hdr)

            if frag_type != REC_HANDSHAKE:
                raise ValueError(f"[X] Record type 0x{frag_type:02x} interleaved with a fragmented ServerHello")
            if frag_len == 0 or frag_len > MAX_RECORD_LEN:
                raise ValueError(f"[X] Invalid handshake fragment length: {frag_len}")

            buf.extend(recv_exact(sock, frag_len, deadline))

        hs = bytes(buf[4 : 4 + hs_len])
        if len(hs) < 38:
            raise ValueError("[X] Truncated ServerHello message")

        pos = 0
        legacy_ver = struct.unpack_from("!H", hs, pos)[0]
        pos = pos + 2
        server_random = hs[pos : pos + 32]
        pos = pos + 32
        is_hrr = server_random == HRR_MAGIC

        sid_len = hs[pos]
        pos = pos + 1 + sid_len
        if pos + 3 > len(hs):
            raise ValueError("[X] Truncated ServerHello session/cipher fields")

        cipher_id = struct.unpack_from("!H", hs, pos)[0]
        pos = pos + 3  # cipher (2) + compression_method (1)

        tls_ver = TLS_VERSIONS.get(legacy_ver, f"0x{legacy_ver:04x}")
        cipher_name = ALL_CIPHER_NAMES.get(cipher_id, f"0x{cipher_id:04x}")
        curve_id: int | None = None
        cookie: bytes | None = None

        if pos + 2 <= len(hs):
            ext_total = struct.unpack_from("!H", hs, pos)[0]
            pos = pos + 2
            ext_end = min(pos + ext_total, len(hs))
            while pos + 4 <= ext_end:
                ext_type, ext_len = struct.unpack_from("!HH", hs, pos)
                pos = pos + 4
                ext_data = hs[pos : pos + ext_len]
                pos = pos + ext_len

                if ext_type == EXT_SUPPORTED_VERSIONS and len(ext_data) >= 2:
                    v_id = struct.unpack_from("!H", ext_data, 0)[0]
                    tls_ver = TLS_VERSIONS.get(v_id, f"0x{v_id:04x}")
                elif ext_type == EXT_KEY_SHARE and len(ext_data) >= 2:
                    curve_id = struct.unpack_from("!H", ext_data, 0)[0]
                elif ext_type == EXT_COOKIE and len(ext_data) >= 2:
                    ck_len = struct.unpack_from("!H", ext_data, 0)[0]
                    cookie = ext_data[2 : 2 + ck_len]

        return True, None, curve_id, tls_ver, cipher_name, int(is_hrr), cookie, None

    return False, None, None, None, None, None, None, "Too many consecutive TLS warning alerts"


def _hrr_retry_shares(
    hrr_group: int | None,
    cookie: bytes | None,
    groups: list[int],
    sent_shares: list[int],
) -> tuple[list[int] | None, str | None]:
    # Validate a HelloRetryRequest (RFC 8446 §4.1.4) and pick the key shares for the 2nd ClientHello
    if hrr_group is None:
        if cookie is None:
            return None, "HelloRetryRequest requested no change (no key_share or cookie)"
        return sent_shares, None

    group_name = ALL_GROUP_NAMES.get(hrr_group, f"0x{hrr_group:04x}")
    if hrr_group not in groups:
        return None, f"HelloRetryRequest selected {group_name}, which was not offered"
    if hrr_group in sent_shares:
        return None, f"HelloRetryRequest selected {group_name}, which already had a key share"
    if _build_key_share(hrr_group) is None:
        return None, f"HelloRetryRequest selected {group_name}, which has no key share builder"

    return [hrr_group], None


def raw_tls_probe(
    host: str,
    af: int,
    sockaddr: tuple[Any, ...],
    groups: list[int],
    tls_versions: list[int],
    ciphers: list[int],
    timeout: float,
    key_share_groups: list[int] | None = None,
) -> ProbeResult:
    offered: list[str] = []
    for g in groups:
        offered.append(ALL_GROUP_NAMES.get(g, f"0x{g:04x}"))

    if key_share_groups is not None:
        requested_shares = key_share_groups
    else:
        requested_shares = groups[:1]

    # Record which key shares actually go on the wire, for the HelloRetryRequest checks below
    sent_shares: list[int] = []
    for gid in requested_shares:
        if _build_key_share(gid) is not None:
            sent_shares.append(gid)

    sid = os.urandom(32)
    client_random = os.urandom(32)
    client_hello = build_client_hello(
        host,
        groups,
        tls_versions,
        ciphers,
        key_share_groups=sent_shares,
        session_id=sid,
        client_random=client_random,
    )

    deadline = time.monotonic() + timeout
    sock: socket.socket | None = None
    connected = False
    saw_hrr = False

    try:
        sock = socket.socket(af, socket.SOCK_STREAM)
        _apply_deadline(sock, deadline)
        sock.connect(sockaddr)
        connected = True
        sock.sendall(client_hello)

        ok, alert_code, curve_id, tls_ver, cipher_name, hrr_flag, cookie, err = _read_server_hello(sock, deadline)
        saw_hrr = bool(hrr_flag)

        if ok and saw_hrr:
            retry_shares, hrr_err = _hrr_retry_shares(curve_id, cookie, groups, sent_shares)
            if retry_shares is None:
                return ProbeResult(
                    ok=False,
                    offered_curves=offered,
                    hrr=True,
                    error=hrr_err,
                    protocol_error=True,
                )

            hrr_curve_id = curve_id
            hrr_tls_ver = tls_ver
            hrr_cipher_name = cipher_name

            # The 2nd ClientHello keeps everything but key_share and cookie (RFC 8446 §4.1.2)
            retry_hello = build_client_hello(
                host,
                groups,
                tls_versions,
                ciphers,
                key_share_groups=retry_shares,
                cookie=cookie,
                session_id=sid,
                client_random=client_random,
                record_version=0x0303,
            )
            _apply_deadline(sock, deadline)
            sock.sendall(CLIENT_CCS_RECORD + retry_hello)

            ok, alert_code, curve_id, tls_ver, cipher_name, hrr_flag, _, err = _read_server_hello(sock, deadline)

            retry_err: str | None = None
            if ok and hrr_flag:
                retry_err = "Server sent a second HelloRetryRequest"
            elif ok and cipher_name != hrr_cipher_name:
                retry_err = f"ServerHello cipher {cipher_name} differs from HelloRetryRequest cipher {hrr_cipher_name}"
            elif ok and tls_ver != hrr_tls_ver:
                retry_err = f"ServerHello version {tls_ver} differs from HelloRetryRequest version {hrr_tls_ver}"
            elif ok and hrr_curve_id is not None and curve_id != hrr_curve_id:
                retry_err = "ServerHello key_share group differs from the group the HelloRetryRequest selected"
            elif ok and hrr_curve_id is None and curve_id not in retry_shares:
                retry_err = "ServerHello key_share group was not among the offered key shares"

            if retry_err is not None:
                return ProbeResult(
                    ok=False,
                    offered_curves=offered,
                    hrr=True,
                    error=retry_err,
                    protocol_error=True,
                )

        if not ok:
            return ProbeResult(
                ok=False,
                offered_curves=offered,
                hrr=saw_hrr,
                error=err,
                alert_code=alert_code,
            )

        if curve_id is not None:
            curve_name = ALL_GROUP_NAMES.get(curve_id, f"0x{curve_id:04x}")
        else:
            curve_name = None

        return ProbeResult(
            ok=True,
            offered_curves=offered,
            negotiated_curve=curve_name,
            tls_version=tls_ver,
            cipher_suite=cipher_name,
            hrr=saw_hrr,
        )

    except (OSError, EOFError, ValueError, struct.error, IndexError) as exc:
        return ProbeResult(
            ok=False,
            offered_curves=offered,
            hrr=saw_hrr,
            error=str(exc),
            connect_failed=not connected,
        )

    finally:
        if sock is not None:
            sock.close()