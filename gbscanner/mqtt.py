"""Zero-dependency MQTT 3.1.1 protocol engine for GBScanner.

Provides:
1. MQTT Broker Scanner (TCP/TLS online discovery + Anonymous / Auth check)
2. MQTT Client (Subscribe, Publish, TLS, Auth, KeepAlive + Auto-Publish IoT simulator)
3. Mini MQTT Broker Simulator (multi-client TCP broker with wildcards, Retain, QoS 0/1, LWT, Auth)
"""

from __future__ import annotations

import concurrent.futures
import csv
import ipaddress
import json
import math
import random
import re
import socket
import ssl
import struct
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple, Union

from . import __app_name__, __version__
from .models import (
    MqttBrokerClientInfo,
    MqttBrokerEntry,
    MqttBrokerScanResult,
    MqttMessage,
    MqttScanProgress,
)
from .targets import parse_target_spec

# MQTT 3.1.1 Control Packet Types
MQTT_CONNECT = 1
MQTT_CONNACK = 2
MQTT_PUBLISH = 3
MQTT_PUBACK = 4
MQTT_SUBSCRIBE = 8
MQTT_SUBACK = 9
MQTT_UNSUBSCRIBE = 10
MQTT_UNSUBACK = 11
MQTT_PINGREQ = 12
MQTT_PINGRESP = 13
MQTT_DISCONNECT = 14

MQTT_CONNACK_CODES: Dict[int, str] = {
    0: "Connection Accepted",
    1: "Unacceptable Protocol Version",
    2: "Identifier Rejected",
    3: "Server Unavailable",
    4: "Bad Username or Password",
    5: "Not Authorized",
}

MQTT_SIM_PATTERNS: Tuple[str, ...] = ("static", "increment", "sine", "random", "json_sensor")

_MQTT_MAX_PACKET_BYTES = 4 * 1024 * 1024


def _mqtt_utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _mqtt_ip_sort_key(ip: str) -> Tuple[int, str]:
    try:
        return (int(ipaddress.IPv4Address(ip)), ip)
    except ValueError:
        return (0, ip)


def _mqtt_parse_host_port(raw: str, default_port: int = 1883) -> Tuple[str, int]:
    cleaned = (raw or "").strip()
    if not cleaned:
        raise ValueError("Host/IP cannot be empty.")
    for prefix in ("mqtt://", "mqtts://", "tcp://", "ssl://"):
        if cleaned.lower().startswith(prefix):
            cleaned = cleaned[len(prefix):]
            break
    cleaned = cleaned.split("/", 1)[0].strip()
    if cleaned.startswith("[") and "]" in cleaned:
        host_part, rest = cleaned[1:].split("]", 1)
        if rest.startswith(":"):
            p = int(rest[1:])
            if not (1 <= p <= 65535):
                raise ValueError(f"Invalid TCP port: {p}")
            return host_part, p
        return host_part, default_port
    if cleaned.count(":") == 1:
        h, p_str = cleaned.rsplit(":", 1)
        if p_str.isdigit():
            p = int(p_str)
            if not (1 <= p <= 65535):
                raise ValueError(f"Invalid TCP port: {p}")
            return h.strip(), p
    return cleaned, default_port


def _mqtt_decode_payload_text(payload: bytes) -> str:
    if not payload:
        return ""
    try:
        text = payload.decode("utf-8")
        if all(ch.isprintable() or ch in ("\n", "\r", "\t") for ch in text):
            return text
    except UnicodeDecodeError:
        pass
    return f"<binary {len(payload)}B: {payload[:24].hex(' ')}>"


# ---------------------------------------------------------------------------
# MQTT 3.1.1 Wire Codec & Wildcard Matching
# ---------------------------------------------------------------------------

def mqtt_encode_remaining_length(length: int) -> bytes:
    """Encode MQTT variable-length remaining length (1..4 bytes)."""
    if length < 0 or length > 268435455:
        raise ValueError(f"MQTT remaining length out of bounds: {length}")
    out = bytearray()
    val = length
    while True:
        byte = val % 128
        val //= 128
        if val > 0:
            byte |= 0x80
        out.append(byte)
        if val == 0:
            break
    return bytes(out)


def mqtt_encode_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    if len(raw) > 65535:
        raise ValueError("MQTT UTF-8 string exceeds 65535 bytes.")
    return struct.pack(">H", len(raw)) + raw


def mqtt_decode_str(buf: bytes, offset: int) -> Tuple[str, int]:
    if offset + 2 > len(buf):
        raise ValueError("Truncated MQTT string length.")
    slen = struct.unpack(">H", buf[offset : offset + 2])[0]
    end = offset + 2 + slen
    if end > len(buf):
        raise ValueError("Truncated MQTT string bytes.")
    return buf[offset + 2 : end].decode("utf-8", errors="replace"), end


def _mqtt_recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        part = sock.recv(length - len(chunks))
        if not part:
            raise ConnectionError("MQTT peer closed connection")
        chunks.extend(part)
    return bytes(chunks)


def mqtt_read_packet(sock: socket.socket) -> Tuple[int, int, bytes]:
    """Read a complete MQTT control packet from socket. Returns (pkt_type, flags, body)."""
    first = _mqtt_recv_exact(sock, 1)[0]
    pkt_type = (first >> 4) & 0x0F
    flags = first & 0x0F

    mult = 1
    rem_len = 0
    for _ in range(4):
        b = _mqtt_recv_exact(sock, 1)[0]
        rem_len += (b & 0x7F) * mult
        if not (b & 0x80):
            break
        mult *= 128
    else:
        raise ValueError("Malformed MQTT remaining length.")

    if rem_len > _MQTT_MAX_PACKET_BYTES:
        raise ValueError(f"MQTT packet too large ({rem_len} bytes).")

    body = _mqtt_recv_exact(sock, rem_len) if rem_len > 0 else b""
    return pkt_type, flags, body


def mqtt_build_connect(
    client_id: str,
    keepalive: int = 60,
    clean_session: bool = True,
    username: Optional[str] = None,
    password: Optional[str] = None,
    will_topic: Optional[str] = None,
    will_payload: Optional[bytes] = None,
    will_qos: int = 0,
    will_retain: bool = False,
) -> bytes:
    flags = 0x02 if clean_session else 0x00
    payload = bytearray(mqtt_encode_str(client_id))

    if will_topic:
        flags |= 0x04 | ((will_qos & 0x03) << 3) | (0x20 if will_retain else 0)
        payload.extend(mqtt_encode_str(will_topic))
        wp = will_payload or b""
        payload.extend(struct.pack(">H", len(wp)) + wp)

    if username is not None and username != "":
        flags |= 0x80
        payload.extend(mqtt_encode_str(username))
        if password is not None:
            flags |= 0x40
            pw_bytes = password.encode("utf-8")
            payload.extend(struct.pack(">H", len(pw_bytes)) + pw_bytes)

    var_hdr = mqtt_encode_str("MQTT") + struct.pack(">BBH", 4, flags, max(0, min(65535, keepalive)))
    body = var_hdr + bytes(payload)
    return bytes([MQTT_CONNECT << 4]) + mqtt_encode_remaining_length(len(body)) + body


def mqtt_build_connack(return_code: int, session_present: bool = False) -> bytes:
    sp = 1 if (session_present and return_code == 0) else 0
    return struct.pack(">BBBB", MQTT_CONNACK << 4, 2, sp, return_code & 0xFF)


def mqtt_build_publish(
    topic: str,
    payload: bytes,
    qos: int = 0,
    retain: bool = False,
    packet_id: Optional[int] = None,
    dup: bool = False,
) -> bytes:
    qos_val = 1 if qos >= 1 else 0
    flags = (0x08 if dup else 0) | ((qos_val & 0x03) << 1) | (0x01 if retain else 0)
    body = bytearray(mqtt_encode_str(topic))
    if qos_val > 0:
        pid = (packet_id or 1) & 0xFFFF
        if pid == 0:
            pid = 1
        body.extend(struct.pack(">H", pid))
    body.extend(payload)
    return bytes([(MQTT_PUBLISH << 4) | flags]) + mqtt_encode_remaining_length(len(body)) + bytes(body)


def mqtt_build_puback(packet_id: int) -> bytes:
    return struct.pack(">BBH", MQTT_PUBACK << 4, 2, packet_id & 0xFFFF)


def mqtt_build_subscribe(packet_id: int, topics: List[Tuple[str, int]]) -> bytes:
    body = bytearray(struct.pack(">H", packet_id & 0xFFFF))
    for t_filter, qos in topics:
        body.extend(mqtt_encode_str(t_filter))
        body.append(1 if qos >= 1 else 0)
    return bytes([(MQTT_SUBSCRIBE << 4) | 0x02]) + mqtt_encode_remaining_length(len(body)) + bytes(body)


def mqtt_build_suback(packet_id: int, return_codes: List[int]) -> bytes:
    body = struct.pack(">H", packet_id & 0xFFFF) + bytes(rc & 0xFF for rc in return_codes)
    return bytes([MQTT_SUBACK << 4]) + mqtt_encode_remaining_length(len(body)) + body


def mqtt_build_unsubscribe(packet_id: int, topics: List[str]) -> bytes:
    body = bytearray(struct.pack(">H", packet_id & 0xFFFF))
    for t_filter in topics:
        body.extend(mqtt_encode_str(t_filter))
    return bytes([(MQTT_UNSUBSCRIBE << 4) | 0x02]) + mqtt_encode_remaining_length(len(body)) + bytes(body)


def mqtt_build_unsuback(packet_id: int) -> bytes:
    return struct.pack(">BBH", MQTT_UNSUBACK << 4, 2, packet_id & 0xFFFF)


def mqtt_build_pingreq() -> bytes:
    return b"\xC0\x00"


def mqtt_build_pingresp() -> bytes:
    return b"\xD0\x00"


def mqtt_build_disconnect() -> bytes:
    return b"\xE0\x00"


def mqtt_parse_connect(body: bytes) -> Dict[str, Any]:
    """Parse MQTT 3.1 / 3.1.1 CONNECT packet body."""
    proto_name, idx = mqtt_decode_str(body, 0)
    if idx + 4 > len(body):
        raise ValueError("Truncated CONNECT variable header.")
    proto_level, flags, keepalive = struct.unpack(">BBH", body[idx : idx + 4])
    idx += 4

    clean_session = bool(flags & 0x02)
    will_flag = bool(flags & 0x04)
    will_qos = (flags >> 3) & 0x03
    will_retain = bool(flags & 0x20)
    password_flag = bool(flags & 0x40)
    username_flag = bool(flags & 0x80)

    client_id, idx = mqtt_decode_str(body, idx)
    will_topic: Optional[str] = None
    will_payload: bytes = b""
    if will_flag:
        will_topic, idx = mqtt_decode_str(body, idx)
        if idx + 2 > len(body):
            raise ValueError("Truncated will payload length.")
        wlen = struct.unpack(">H", body[idx : idx + 2])[0]
        idx += 2
        if idx + wlen > len(body):
            raise ValueError("Truncated will payload.")
        will_payload = body[idx : idx + wlen]
        idx += wlen

    username: Optional[str] = None
    password: Optional[str] = None
    if username_flag:
        username, idx = mqtt_decode_str(body, idx)
    if password_flag:
        if idx + 2 > len(body):
            raise ValueError("Truncated password length.")
        plen = struct.unpack(">H", body[idx : idx + 2])[0]
        idx += 2
        if idx + plen > len(body):
            raise ValueError("Truncated password.")
        password = body[idx : idx + plen].decode("utf-8", errors="replace")

    return {
        "protocol_name": proto_name,
        "protocol_level": proto_level,
        "clean_session": clean_session,
        "keepalive": keepalive,
        "client_id": client_id,
        "username": username,
        "password": password,
        "will_topic": will_topic,
        "will_payload": will_payload,
        "will_qos": will_qos,
        "will_retain": will_retain,
    }


def mqtt_parse_publish(flags: int, body: bytes) -> Tuple[str, bytes, int, bool, Optional[int]]:
    """Parse PUBLISH packet -> (topic, payload, qos, retain, packet_id)."""
    qos = (flags >> 1) & 0x03
    retain = bool(flags & 0x01)
    topic, idx = mqtt_decode_str(body, 0)
    packet_id: Optional[int] = None
    if qos > 0:
        if idx + 2 > len(body):
            raise ValueError("Truncated PUBLISH packet identifier.")
        packet_id = struct.unpack(">H", body[idx : idx + 2])[0]
        idx += 2
    payload = body[idx:]
    return topic, payload, qos, retain, packet_id


def mqtt_parse_subscribe(body: bytes) -> Tuple[int, List[Tuple[str, int]]]:
    if len(body) < 2:
        raise ValueError("Truncated SUBSCRIBE packet.")
    pid = struct.unpack(">H", body[:2])[0]
    idx = 2
    subs: List[Tuple[str, int]] = []
    while idx < len(body):
        t_filter, idx = mqtt_decode_str(body, idx)
        if idx >= len(body):
            raise ValueError("Missing QoS byte in SUBSCRIBE.")
        qos = body[idx] & 0x03
        idx += 1
        subs.append((t_filter, qos))
    return pid, subs


def mqtt_parse_unsubscribe(body: bytes) -> Tuple[int, List[str]]:
    if len(body) < 2:
        raise ValueError("Truncated UNSUBSCRIBE packet.")
    pid = struct.unpack(">H", body[:2])[0]
    idx = 2
    topics: List[str] = []
    while idx < len(body):
        t_filter, idx = mqtt_decode_str(body, idx)
        topics.append(t_filter)
    return pid, topics


def mqtt_topic_matches(topic_filter: str, topic_name: str) -> bool:
    """Match an MQTT topic name against a subscription filter supporting '+' and '#' wildcards."""
    if not topic_filter or not topic_name:
        return False
    # MQTT 3.1.1 §4.7.2: leading '#' or '+' must not match topics starting with '$'
    if topic_name.startswith("$") and (topic_filter.startswith("#") or topic_filter.startswith("+")):
        return False
    if topic_filter == "#":
        return True

    f_levels = topic_filter.split("/")
    t_levels = topic_name.split("/")

    for idx, f_part in enumerate(f_levels):
        if f_part == "#":
            return idx == len(f_levels) - 1
        if idx >= len(t_levels):
            return False
        if f_part != "+" and f_part != t_levels[idx]:
            return False

    # Handle trailing '/#' matching parent topic (e.g. 'sport/#' matches 'sport')
    if len(f_levels) == len(t_levels) + 1 and f_levels[-1] == "#":
        return True
    return len(f_levels) == len(t_levels)


def _open_mqtt_socket(
    host: str,
    port: int,
    timeout: float = 2.0,
    use_tls: bool = False,
    tls_verify: bool = False,
    source_ip: Optional[str] = None,
) -> socket.socket:
    src_addr: Optional[Tuple[str, int]] = None
    if source_ip and source_ip.strip().lower() not in ("", "auto", "0.0.0.0"):
        src_addr = (source_ip.strip(), 0)
    raw_sock = socket.create_connection((host, port), timeout=timeout, source_address=src_addr)
    raw_sock.settimeout(timeout)
    if not use_tls:
        return raw_sock
    try:
        ctx = ssl.create_default_context()
        if not tls_verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        tls_sock.settimeout(timeout)
        return tls_sock
    except Exception:
        try:
            raw_sock.close()
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Feature 1: MQTT Broker Discovery Scanner
# ---------------------------------------------------------------------------

def probe_mqtt_broker(
    ip: str,
    port: int = 1883,
    use_tls: bool = False,
    tls_verify: bool = False,
    username: Optional[str] = None,
    password: Optional[str] = None,
    timeout: float = 1.0,
    check_sys: bool = True,
    source_ip: Optional[str] = None,
) -> Optional[MqttBrokerEntry]:
    """Probe a single host:port for an online MQTT broker and detect auth policy."""
    t0 = time.perf_counter()
    sock: Optional[socket.socket] = None
    try:
        sock = _open_mqtt_socket(
            ip,
            port,
            timeout=timeout,
            use_tls=use_tls,
            tls_verify=tls_verify,
            source_ip=source_ip,
        )
        cid = f"gbscan-{random.randint(10000, 99999)}"
        sock.sendall(mqtt_build_connect(cid, keepalive=15, clean_session=True, username=username, password=password))
        pkt_type, _flags, body = mqtt_read_packet(sock)
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if pkt_type != MQTT_CONNACK or len(body) < 2:
            return None

        rc = body[1]
        rc_name = MQTT_CONNACK_CODES.get(rc, f"Code {rc}")
        sys_ver: Optional[str] = None

        if rc == 0:
            auth_status = "auth_ok" if (username and username.strip()) else "anonymous"
            note = "Anonymous access allowed" if auth_status == "anonymous" else "Authenticated OK"
            if check_sys:
                try:
                    sock.sendall(mqtt_build_subscribe(1, [("$SYS/broker/version", 0)]))
                    sock.settimeout(min(0.25, timeout))
                    end_t = time.monotonic() + min(0.25, timeout)
                    while time.monotonic() < end_t:
                        p2, f2, b2 = mqtt_read_packet(sock)
                        if p2 == MQTT_PUBLISH:
                            t_name, pl, _q, _r, _pid = mqtt_parse_publish(f2, b2)
                            if t_name == "$SYS/broker/version":
                                sys_ver = _mqtt_decode_payload_text(pl).strip()
                                break
                except (OSError, ValueError):
                    pass
            try:
                sock.sendall(mqtt_build_disconnect())
            except OSError:
                pass
        elif rc in (4, 5):
            auth_status = "auth_required"
            note = f"Auth required ({rc_name})"
        else:
            auth_status = "rejected"
            note = f"Broker replied: {rc_name}"

        return MqttBrokerEntry(
            ip=ip,
            port=port,
            use_tls=use_tls,
            online=True,
            auth_status=auth_status,
            connack_code=rc,
            connack_name=rc_name,
            rtt_ms=rtt_ms,
            sys_broker_version=sys_ver,
            note=note,
        )
    except (OSError, ValueError):
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def scan_mqtt_brokers(
    target_spec: str,
    port: int = 1883,
    use_tls: bool = False,
    tls_verify: bool = False,
    username: Optional[str] = None,
    password: Optional[str] = None,
    timeout: float = 0.8,
    workers: int = 32,
    max_hosts: int = 4096,
    check_sys: bool = True,
    on_found: Optional[Callable[[MqttBrokerEntry], None]] = None,
    on_progress: Optional[Callable[[MqttScanProgress], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> MqttBrokerScanResult:
    """Scan an IP, CIDR, or IP range for online MQTT brokers."""
    raw_target = (target_spec or "").strip()
    if not raw_target:
        raise ValueError("Target IP/CIDR cannot be empty.")

    resolved_port = port
    ip_spec = raw_target
    if "," not in raw_target and " " not in raw_target and "/" not in raw_target and "-" not in raw_target and ":" in raw_target:
        ip_spec, resolved_port = _mqtt_parse_host_port(raw_target, default_port=port)

    if not (1 <= resolved_port <= 65535):
        raise ValueError(f"MQTT TCP port must be 1..65535 (got {resolved_port}).")
    if timeout <= 0:
        raise ValueError("Timeout must be > 0.")

    ips = parse_target_spec(ip_spec, max_hosts=max_hosts)
    t_start = time.monotonic()
    result = MqttBrokerScanResult(
        target_spec=raw_target,
        port=resolved_port,
        use_tls=use_tls,
        timeout_sec=timeout,
        total_targets=len(ips),
        scanned_at=_mqtt_utc_now_iso(),
    )

    lock = threading.Lock()
    probed = [0]
    online_cnt = [0]
    found: List[MqttBrokerEntry] = []

    def _emit_progress(cur: str, phase: str = "scanning") -> None:
        if on_progress:
            on_progress(
                MqttScanProgress(
                    total_targets=len(ips),
                    probed_count=probed[0],
                    online_count=online_cnt[0],
                    elapsed_sec=time.monotonic() - t_start,
                    current_target=cur,
                    phase=phase,
                )
            )

    _emit_progress(f"{ips[0]}:{resolved_port}", "scanning")

    def _probe_one(ip: str) -> None:
        if cancel_event and cancel_event.is_set():
            return
        entry = probe_mqtt_broker(
            ip=ip,
            port=resolved_port,
            use_tls=use_tls,
            tls_verify=tls_verify,
            username=username,
            password=password,
            timeout=timeout,
            check_sys=check_sys,
        )
        with lock:
            probed[0] += 1
            if entry is not None:
                found.append(entry)
                online_cnt[0] += 1
            _emit_progress(f"{ip}:{resolved_port}", "scanning")
        if entry is not None and on_found:
            on_found(entry)

    max_w = max(1, min(workers, len(ips)))
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
            futs = [pool.submit(_probe_one, ip) for ip in ips]
            for fut in concurrent.futures.as_completed(futs):
                fut.result()
    except KeyboardInterrupt:
        if cancel_event:
            cancel_event.set()

    found.sort(key=lambda b: (_mqtt_ip_sort_key(b.ip), b.port))
    result.brokers = found
    result.probed_count = probed[0]
    result.elapsed_sec = time.monotonic() - t_start
    final_phase = "cancelled" if (cancel_event and cancel_event.is_set()) else "done"
    _emit_progress("", final_phase)
    return result


def export_mqtt_scan_json(result: MqttBrokerScanResult, filepath: str) -> None:
    payload = {
        "tool": __app_name__,
        "version": __version__,
        "scan_type": "mqtt_broker_scan",
        **result.to_dict(),
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def export_mqtt_scan_csv(result: MqttBrokerScanResult, filepath: str) -> None:
    fieldnames = ["ip", "port", "use_tls", "auth_status", "connack_code", "connack_name", "rtt_ms", "sys_broker_version", "note"]
    with open(filepath, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for b in result.brokers:
            writer.writerow(
                {
                    "ip": b.ip,
                    "port": b.port,
                    "use_tls": b.use_tls,
                    "auth_status": b.auth_status,
                    "connack_code": b.connack_code if b.connack_code is not None else "",
                    "connack_name": b.connack_name or "",
                    "rtt_ms": b.rtt_ms if b.rtt_ms is not None else "",
                    "sys_broker_version": b.sys_broker_version or "",
                    "note": b.note or "",
                }
            )


def export_mqtt_scan_markdown(result: MqttBrokerScanResult, filepath: str) -> None:
    lines = [
        f"# {__app_name__} — MQTT Broker Scan Report",
        "",
        f"- **Target**: `{result.target_spec}` (Port `{result.port}`, TLS `{result.use_tls}`)",
        f"- **Online Brokers**: `{result.online_count}` (Probed `{result.probed_count}/{result.total_targets}` in `{result.elapsed_sec:.2f}s`)",
        "",
        "| Broker | Auth Policy | RTT (ms) | Version | Note |",
        "|---|---|---:|---|---|",
    ]
    for b in result.brokers:
        rtt = f"{b.rtt_ms:.2f}" if b.rtt_ms is not None else "-"
        ver = (b.sys_broker_version or "-").replace("|", "\\|")
        note = (b.note or "-").replace("|", "\\|")
        lines.append(f"| {b.target} | {b.auth_status.upper()} | {rtt} | {ver} | {note} |")
    lines.append("")
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


# ---------------------------------------------------------------------------
# Feature 2: MQTT 3.1.1 Client (Subscribe / Publish) & Auto-Publisher
# ---------------------------------------------------------------------------

def parse_mqtt_topics_spec(spec: str) -> List[str]:
    """Split comma/semicolon-separated MQTT topic filters into a clean list."""
    raw = (spec or "").strip()
    if not raw:
        return []
    out: List[str] = []
    seen = set()
    for tok in re.split(r"[,;\n]+", raw):
        t = tok.strip()
        if t and t not in seen:
            seen.add(t)
            out.append(t)
    return out


class MqttClient:
    """Zero-dependency thread-safe MQTT 3.1.1 Client supporting TCP/TLS, Auth, Sub & Pub."""

    def __init__(
        self,
        host: str,
        port: int = 1883,
        client_id: str = "",
        username: Optional[str] = None,
        password: Optional[str] = None,
        keepalive: int = 30,
        clean_session: bool = True,
        use_tls: bool = False,
        tls_verify: bool = False,
        timeout: float = 3.0,
        on_message: Optional[Callable[[MqttMessage], None]] = None,
        max_messages: int = 500,
    ) -> None:
        h, p = _mqtt_parse_host_port(host, default_port=port)
        if not (1 <= p <= 65535):
            raise ValueError(f"MQTT port must be 1..65535 (got {p}).")
        if keepalive < 5 or keepalive > 65535:
            raise ValueError("KeepAlive must be between 5 and 65535 seconds.")
        if timeout <= 0:
            raise ValueError("Timeout must be > 0.")

        self.host = h
        self.port = p
        self.client_id = (client_id or "").strip() or f"gbscanner-{random.randint(10000, 99999)}"
        self.username = username if (username is not None and username != "") else None
        self.password = password if self.username is not None else None
        self.keepalive = keepalive
        self.clean_session = clean_session
        self.use_tls = use_tls
        self.tls_verify = tls_verify
        self.timeout = timeout
        self.on_message = on_message

        self._sock: Optional[socket.socket] = None
        self._send_lock = threading.Lock()
        self._msg_lock = threading.Lock()
        self._messages: Deque[MqttMessage] = deque(maxlen=max_messages)
        self._seq = 0
        self._rx_count = 0
        self._tx_count = 0
        self._pkt_id = 0
        self._connected = False
        self._stop_ev = threading.Event()
        self._reader_thread: Optional[threading.Thread] = None
        self._ping_thread: Optional[threading.Thread] = None
        self.subscriptions: List[str] = []
        self.last_error: Optional[str] = None

    @property
    def is_connected(self) -> bool:
        return self._connected

    @property
    def rx_count(self) -> int:
        with self._msg_lock:
            return self._rx_count

    @property
    def tx_count(self) -> int:
        with self._msg_lock:
            return self._tx_count

    def _next_packet_id(self) -> int:
        self._pkt_id = (self._pkt_id % 65535) + 1
        return self._pkt_id

    def _record_message(
        self,
        direction: str,
        topic: str,
        payload: bytes,
        qos: int = 0,
        retain: bool = False,
    ) -> MqttMessage:
        with self._msg_lock:
            self._seq += 1
            if direction == "RX":
                self._rx_count += 1
            elif direction == "TX":
                self._tx_count += 1
            msg = MqttMessage(
                seq=self._seq,
                timestamp=_mqtt_utc_now_iso(),
                direction=direction,
                topic=topic,
                payload_text=_mqtt_decode_payload_text(payload),
                payload_hex=payload[:64].hex(" "),
                payload_len=len(payload),
                qos=qos,
                retain=retain,
                client_id=self.client_id,
                peer=f"{self.host}:{self.port}",
            )
            self._messages.append(msg)
        if self.on_message:
            try:
                self.on_message(msg)
            except Exception:
                pass
        return msg

    def get_messages(self, limit: int = 200) -> List[MqttMessage]:
        with self._msg_lock:
            items = list(self._messages)
        return items[-limit:] if limit > 0 else items

    def clear_messages(self) -> None:
        with self._msg_lock:
            self._messages.clear()

    def connect(self) -> None:
        if self._connected:
            return
        self._stop_ev.clear()
        self.last_error = None
        sock = _open_mqtt_socket(
            self.host,
            self.port,
            timeout=self.timeout,
            use_tls=self.use_tls,
            tls_verify=self.tls_verify,
        )
        try:
            sock.sendall(
                mqtt_build_connect(
                    client_id=self.client_id,
                    keepalive=self.keepalive,
                    clean_session=self.clean_session,
                    username=self.username,
                    password=self.password,
                )
            )
            pkt_type, _flags, body = mqtt_read_packet(sock)
            if pkt_type != MQTT_CONNACK or len(body) < 2:
                raise ConnectionError("Broker did not return a valid MQTT CONNACK.")
            rc = body[1]
            if rc != 0:
                rc_name = MQTT_CONNACK_CODES.get(rc, f"Code {rc}")
                raise ConnectionError(f"MQTT CONNACK rejected ({rc}): {rc_name}")
            sock.settimeout(0.5)
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise

        self._sock = sock
        self._connected = True
        self._reader_thread = threading.Thread(target=self._reader_loop, daemon=True)
        self._reader_thread.start()
        self._ping_thread = threading.Thread(target=self._keepalive_loop, daemon=True)
        self._ping_thread.start()

    def _send_raw(self, data: bytes) -> None:
        with self._send_lock:
            if not self._connected or self._sock is None:
                raise ConnectionError("MQTT client is not connected.")
            self._sock.sendall(data)

    def subscribe(self, topics: List[str], qos: int = 0) -> None:
        clean = [t.strip() for t in topics if t and t.strip()]
        if not clean:
            raise ValueError("Subscribe topic list cannot be empty.")
        qos_val = 1 if qos >= 1 else 0
        pid = self._next_packet_id()
        pkt = mqtt_build_subscribe(pid, [(t, qos_val) for t in clean])
        self._send_raw(pkt)
        for t in clean:
            if t not in self.subscriptions:
                self.subscriptions.append(t)

    def unsubscribe(self, topics: List[str]) -> None:
        clean = [t.strip() for t in topics if t and t.strip()]
        if not clean:
            return
        pid = self._next_packet_id()
        self._send_raw(mqtt_build_unsubscribe(pid, clean))
        self.subscriptions = [s for s in self.subscriptions if s not in clean]

    def publish(
        self,
        topic: str,
        payload: Union[str, bytes],
        qos: int = 0,
        retain: bool = False,
    ) -> MqttMessage:
        t_clean = (topic or "").strip()
        if not t_clean or "+" in t_clean or "#" in t_clean:
            raise ValueError("Publish topic cannot be empty or contain wildcards (+, #).")
        raw_payload = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
        qos_val = 1 if qos >= 1 else 0
        pid = self._next_packet_id() if qos_val > 0 else None
        pkt = mqtt_build_publish(t_clean, raw_payload, qos=qos_val, retain=retain, packet_id=pid)
        self._send_raw(pkt)
        return self._record_message("TX", t_clean, raw_payload, qos=qos_val, retain=retain)

    def _reader_loop(self) -> None:
        try:
            while not self._stop_ev.is_set() and self._sock is not None:
                try:
                    pkt_type, flags, body = mqtt_read_packet(self._sock)
                except socket.timeout:
                    continue
                except (ConnectionError, OSError, ValueError) as exc:
                    if not self._stop_ev.is_set():
                        self.last_error = str(exc)
                    break

                if pkt_type == MQTT_PUBLISH:
                    try:
                        topic, payload, qos, retain, pid = mqtt_parse_publish(flags, body)
                    except ValueError:
                        continue
                    if qos == 1 and pid is not None:
                        try:
                            self._send_raw(mqtt_build_puback(pid))
                        except OSError:
                            break
                    self._record_message("RX", topic, payload, qos=qos, retain=retain)
                elif pkt_type in (MQTT_PINGRESP, MQTT_SUBACK, MQTT_UNSUBACK, MQTT_PUBACK):
                    continue
        finally:
            self._connected = False

    def _keepalive_loop(self) -> None:
        ping_interval = max(2.0, self.keepalive * 0.5)
        while not self._stop_ev.wait(ping_interval):
            if not self._connected:
                break
            try:
                self._send_raw(mqtt_build_pingreq())
            except OSError as exc:
                self.last_error = str(exc)
                self._connected = False
                break

    def disconnect(self) -> None:
        self._stop_ev.set()
        if self._connected and self._sock is not None:
            try:
                with self._send_lock:
                    self._sock.sendall(mqtt_build_disconnect())
            except OSError:
                pass
        self._connected = False
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._reader_thread and self._reader_thread.is_alive():
            self._reader_thread.join(timeout=1.0)
        if self._ping_thread and self._ping_thread.is_alive():
            self._ping_thread.join(timeout=0.5)
        self._reader_thread = None
        self._ping_thread = None


class MqttAutoPublisher:
    """Periodic MQTT publisher for simulating IoT sensors / PLC telemetry."""

    def __init__(
        self,
        client: MqttClient,
        topic: str = "gbscanner/sim/sensor",
        pattern: str = "json_sensor",
        payload_template: str = "{val}",
        min_val: float = 0.0,
        max_val: float = 100.0,
        interval_sec: float = 2.0,
        qos: int = 0,
        retain: bool = False,
    ) -> None:
        if pattern not in MQTT_SIM_PATTERNS:
            raise ValueError(f"Unsupported MQTT pattern '{pattern}'.")
        if min_val > max_val:
            raise ValueError("min_val must be <= max_val.")
        if interval_sec <= 0:
            raise ValueError("interval_sec must be > 0.")

        self.client = client
        self.topic = topic.strip() or "gbscanner/sim/sensor"
        self.pattern = pattern
        self.payload_template = payload_template
        self.min_val = min_val
        self.max_val = max_val
        self.interval_sec = interval_sec
        self.qos = 1 if qos >= 1 else 0
        self.retain = retain
        self.paused = False
        self._tick = 0
        self._stop_ev = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def next_payload(self) -> str:
        self._tick += 1
        pat = self.pattern
        span = max(1.0, self.max_val - self.min_val)
        if pat == "static":
            return self.payload_template
        if pat == "increment":
            val = round(self.min_val + ((self._tick - 1) % (int(span) + 1)), 2)
        elif pat == "sine":
            mid = (self.min_val + self.max_val) / 2.0
            amp = (self.max_val - self.min_val) / 2.0
            val = round(mid + amp * math.sin(self._tick * 0.4), 2)
        elif pat == "random":
            val = round(random.uniform(self.min_val, self.max_val), 2)
        else:  # json_sensor
            mid = (self.min_val + self.max_val) / 2.0
            amp = (self.max_val - self.min_val) / 2.0
            val = round(mid + amp * math.sin(self._tick * 0.35), 2)
            payload_obj = {
                "seq": self._tick,
                "value": val,
                "temp_c": round(20.0 + 10.0 * math.sin(self._tick * 0.25), 2),
                "hum_pct": round(55.0 + 15.0 * math.cos(self._tick * 0.2), 1),
                "ts": _mqtt_utc_now_iso(),
            }
            return json.dumps(payload_obj, ensure_ascii=False)

        tpl = self.payload_template or "{val}"
        return (
            tpl.replace("{val}", str(val))
            .replace("{seq}", str(self._tick))
            .replace("{ts}", _mqtt_utc_now_iso())
        )

    def step(self) -> Optional[MqttMessage]:
        if not self.client.is_connected:
            return None
        payload = self.next_payload()
        return self.client.publish(self.topic, payload, qos=self.qos, retain=self.retain)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_ev.clear()

        def _loop() -> None:
            while not self._stop_ev.wait(self.interval_sec):
                if self.paused or not self.client.is_connected:
                    continue
                try:
                    self.step()
                except Exception:
                    pass

        self._thread = threading.Thread(target=_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_ev.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)
        self._thread = None


def export_mqtt_messages_json(messages: List[MqttMessage], filepath: str, context: Optional[Dict[str, Any]] = None) -> None:
    payload = {
        "tool": __app_name__,
        "version": __version__,
        "scan_type": "mqtt_messages",
        "context": context or {},
        "total_messages": len(messages),
        "messages": [m.to_dict() for m in messages],
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def export_mqtt_messages_csv(messages: List[MqttMessage], filepath: str) -> None:
    fieldnames = ["seq", "timestamp", "direction", "topic", "qos", "retain", "payload_len", "payload_text", "client_id", "peer"]
    with open(filepath, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for m in messages:
            writer.writerow(
                {
                    "seq": m.seq,
                    "timestamp": m.timestamp,
                    "direction": m.direction,
                    "topic": m.topic,
                    "qos": m.qos,
                    "retain": m.retain,
                    "payload_len": m.payload_len,
                    "payload_text": m.payload_text,
                    "client_id": m.client_id or "",
                    "peer": m.peer or "",
                }
            )


def export_mqtt_messages_markdown(messages: List[MqttMessage], filepath: str, title: str = "MQTT Message Log") -> None:
    lines = [
        f"# {__app_name__} — {title}",
        "",
        f"- **Total Messages**: `{len(messages)}`",
        "",
        "| Seq | Dir | Topic | QoS | Retain | Payload |",
        "|---:|---|---|---:|---|---|",
    ]
    for m in messages:
        top = m.topic.replace("|", "\\|")
        pay = m.payload_text[:120].replace("\n", " ").replace("|", "\\|")
        lines.append(f"| {m.seq} | {m.direction} | `{top}` | {m.qos} | {'Y' if m.retain else 'N'} | {pay} |")
    lines.append("")
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


# ---------------------------------------------------------------------------
# Feature 3: Mini MQTT 3.1.1 Broker Simulator
# ---------------------------------------------------------------------------

class _BrokerClientSession:
    def __init__(
        self,
        sock: socket.socket,
        peer: str,
        client_id: str,
        username: Optional[str],
        keepalive: int,
        will_topic: Optional[str],
        will_payload: bytes,
        will_qos: int,
        will_retain: bool,
    ) -> None:
        self.sock = sock
        self.peer = peer
        self.client_id = client_id
        self.username = username
        self.keepalive = keepalive
        self.will_topic = will_topic
        self.will_payload = will_payload
        self.will_qos = will_qos
        self.will_retain = will_retain
        self.connected_at = _mqtt_utc_now_iso()
        self.subscriptions: Dict[str, int] = {}
        self.send_lock = threading.Lock()
        self.clean_disconnect = False
        self._out_pid = 0

    def next_pid(self) -> int:
        self._out_pid = (self._out_pid % 65535) + 1
        return self._out_pid

    def send(self, data: bytes) -> None:
        with self.send_lock:
            self.sock.sendall(data)


class MiniMqttBroker:
    """Zero-dependency multi-client MQTT 3.1.1 Broker Simulator for local / LAN testing."""

    def __init__(
        self,
        bind_ip: str = "0.0.0.0",
        port: int = 1883,
        allow_anonymous: bool = True,
        username: str = "",
        password: str = "",
        on_message: Optional[Callable[[MqttMessage], None]] = None,
        on_client_change: Optional[Callable[[str, str], None]] = None,
        max_messages: int = 500,
    ) -> None:
        if not (0 <= port <= 65535):
            raise ValueError(f"Broker listen port must be 0..65535 (got {port}).")
        self.bind_ip = (bind_ip or "0.0.0.0").strip() or "0.0.0.0"
        self.port = port
        self.allow_anonymous = allow_anonymous
        self.username = (username or "").strip()
        self.password = password or ""
        self.on_message = on_message
        self.on_client_change = on_client_change

        self.bound_address: Tuple[str, int] = (self.bind_ip, self.port)
        self._srv_sock: Optional[socket.socket] = None
        self._accept_thread: Optional[threading.Thread] = None
        self._stop_ev = threading.Event()
        self._running = False
        self.last_error: Optional[str] = None

        self._lock = threading.RLock()
        self._clients: Dict[str, _BrokerClientSession] = {}
        self._retained: Dict[str, Tuple[bytes, int]] = {
            "$SYS/broker/version": (f"{__app_name__} MiniBroker v{__version__}".encode("utf-8"), 0)
        }
        self._messages: Deque[MqttMessage] = deque(maxlen=max_messages)
        self._msg_seq = 0

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def client_count(self) -> int:
        with self._lock:
            return len(self._clients)

    @property
    def message_count(self) -> int:
        with self._lock:
            return self._msg_seq

    @property
    def retained_count(self) -> int:
        with self._lock:
            return len(self._retained)

    def get_clients(self) -> List[MqttBrokerClientInfo]:
        with self._lock:
            return [
                MqttBrokerClientInfo(
                    client_id=s.client_id,
                    peer=s.peer,
                    username=s.username,
                    keepalive=s.keepalive,
                    connected_at=s.connected_at,
                    subscriptions=sorted(s.subscriptions.keys()),
                )
                for s in self._clients.values()
            ]

    def get_messages(self, limit: int = 200) -> List[MqttMessage]:
        with self._lock:
            items = list(self._messages)
        return items[-limit:] if limit > 0 else items

    def get_retained_topics(self) -> Dict[str, str]:
        with self._lock:
            return {k: _mqtt_decode_payload_text(v[0]) for k, v in self._retained.items()}

    def clear_messages(self) -> None:
        with self._lock:
            self._messages.clear()

    def start(self) -> None:
        if self._running:
            return
        self._stop_ev.clear()
        self.last_error = None
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((self.bind_ip, self.port))
            srv.listen(64)
            srv.settimeout(0.25)
        except OSError:
            srv.close()
            raise
        self._srv_sock = srv
        actual_host, actual_port = srv.getsockname()[:2]
        self.bound_address = (actual_host, actual_port)
        self.port = actual_port
        self._running = True
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def _accept_loop(self) -> None:
        while not self._stop_ev.is_set() and self._srv_sock is not None:
            try:
                conn, addr = self._srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            peer = f"{addr[0]}:{addr[1]}"
            t = threading.Thread(target=self._handle_client, args=(conn, peer), daemon=True)
            t.start()

    def _record_and_route(
        self,
        topic: str,
        payload: bytes,
        qos: int = 0,
        retain: bool = False,
        sender_id: str = "broker",
        peer: str = "local",
    ) -> MqttMessage:
        with self._lock:
            if retain:
                if payload:
                    self._retained[topic] = (payload, qos)
                else:
                    self._retained.pop(topic, None)
            self._msg_seq += 1
            msg = MqttMessage(
                seq=self._msg_seq,
                timestamp=_mqtt_utc_now_iso(),
                direction="BROKER",
                topic=topic,
                payload_text=_mqtt_decode_payload_text(payload),
                payload_hex=payload[:64].hex(" "),
                payload_len=len(payload),
                qos=qos,
                retain=retain,
                client_id=sender_id,
                peer=peer,
            )
            self._messages.append(msg)
            targets: List[Tuple[_BrokerClientSession, int]] = []
            for sess in self._clients.values():
                matched_qos = -1
                for t_filter, sub_qos in sess.subscriptions.items():
                    if mqtt_topic_matches(t_filter, topic):
                        matched_qos = max(matched_qos, min(qos, sub_qos))
                if matched_qos >= 0:
                    targets.append((sess, matched_qos))

        for sess, deliv_qos in targets:
            try:
                pid = sess.next_pid() if deliv_qos > 0 else None
                pkt = mqtt_build_publish(topic, payload, qos=deliv_qos, retain=False, packet_id=pid)
                sess.send(pkt)
            except OSError:
                pass

        if self.on_message:
            try:
                self.on_message(msg)
            except Exception:
                pass
        return msg

    def publish_from_broker(
        self,
        topic: str,
        payload: Union[str, bytes],
        qos: int = 0,
        retain: bool = False,
    ) -> MqttMessage:
        t_clean = (topic or "").strip()
        if not t_clean or "+" in t_clean or "#" in t_clean:
            raise ValueError("Publish topic cannot be empty or contain wildcards (+, #).")
        raw = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
        return self._record_and_route(t_clean, raw, qos=1 if qos >= 1 else 0, retain=retain, sender_id="broker", peer="local")

    def _handle_client(self, conn: socket.socket, peer: str) -> None:
        sess: Optional[_BrokerClientSession] = None
        try:
            conn.settimeout(5.0)
            pkt_type, _flags, body = mqtt_read_packet(conn)
            if pkt_type != MQTT_CONNECT:
                return
            info = mqtt_parse_connect(body)
            proto_name = info["protocol_name"]
            if proto_name not in ("MQTT", "MQIsdp"):
                conn.sendall(mqtt_build_connack(1))
                return

            user = info["username"]
            pw = info["password"] or ""
            if not self.allow_anonymous:
                if not user:
                    conn.sendall(mqtt_build_connack(5))  # Not Authorized
                    return
                if self.username and (user != self.username or pw != self.password):
                    conn.sendall(mqtt_build_connack(4))  # Bad Username or Password
                    return

            cid = info["client_id"] or f"anon-{random.randint(10000, 99999)}"
            sess = _BrokerClientSession(
                sock=conn,
                peer=peer,
                client_id=cid,
                username=user,
                keepalive=info["keepalive"],
                will_topic=info["will_topic"],
                will_payload=info["will_payload"],
                will_qos=info["will_qos"],
                will_retain=info["will_retain"],
            )

            old_sess: Optional[_BrokerClientSession] = None
            with self._lock:
                old_sess = self._clients.get(cid)
                self._clients[cid] = sess
            if old_sess is not None:
                old_sess.clean_disconnect = True
                try:
                    old_sess.sock.close()
                except OSError:
                    pass

            sess.send(mqtt_build_connack(0, session_present=False))
            if self.on_client_change:
                try:
                    self.on_client_change("connect", cid)
                except Exception:
                    pass

            conn.settimeout(1.0)
            while not self._stop_ev.is_set():
                try:
                    pt, fl, bd = mqtt_read_packet(conn)
                except socket.timeout:
                    continue
                except (ConnectionError, OSError, ValueError):
                    break

                if pt == MQTT_PINGREQ:
                    sess.send(mqtt_build_pingresp())
                elif pt == MQTT_DISCONNECT:
                    sess.clean_disconnect = True
                    break
                elif pt == MQTT_PUBLISH:
                    topic, payload, qos, retain, pid = mqtt_parse_publish(fl, bd)
                    if qos == 1 and pid is not None:
                        sess.send(mqtt_build_puback(pid))
                    self._record_and_route(topic, payload, qos=qos, retain=retain, sender_id=cid, peer=peer)
                elif pt == MQTT_SUBSCRIBE:
                    pid, sub_list = mqtt_parse_subscribe(bd)
                    rcs: List[int] = []
                    retained_to_send: List[Tuple[str, bytes, int]] = []
                    with self._lock:
                        for t_filter, req_qos in sub_list:
                            granted = 1 if req_qos >= 1 else 0
                            sess.subscriptions[t_filter] = granted
                            rcs.append(granted)
                            for r_topic, (r_payload, r_qos) in self._retained.items():
                                if mqtt_topic_matches(t_filter, r_topic):
                                    retained_to_send.append((r_topic, r_payload, min(granted, r_qos)))
                    sess.send(mqtt_build_suback(pid, rcs))
                    for r_topic, r_payload, r_qos in retained_to_send:
                        r_pid = sess.next_pid() if r_qos > 0 else None
                        sess.send(mqtt_build_publish(r_topic, r_payload, qos=r_qos, retain=True, packet_id=r_pid))
                elif pt == MQTT_UNSUBSCRIBE:
                    pid, unsubs = mqtt_parse_unsubscribe(bd)
                    with self._lock:
                        for tf in unsubs:
                            sess.subscriptions.pop(tf, None)
                    sess.send(mqtt_build_unsuback(pid))
                elif pt == MQTT_PUBACK:
                    continue
        except (OSError, ValueError):
            pass
        finally:
            if sess is not None:
                fire_lwt = (not sess.clean_disconnect) and bool(sess.will_topic) and self._running
                with self._lock:
                    if self._clients.get(sess.client_id) is sess:
                        self._clients.pop(sess.client_id, None)
                if fire_lwt and sess.will_topic:
                    self._record_and_route(
                        sess.will_topic,
                        sess.will_payload,
                        qos=sess.will_qos,
                        retain=sess.will_retain,
                        sender_id=sess.client_id,
                        peer=sess.peer,
                    )
                if self.on_client_change:
                    try:
                        self.on_client_change("disconnect", sess.client_id)
                    except Exception:
                        pass
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop_ev.set()
        self._running = False
        if self._srv_sock is not None:
            try:
                self._srv_sock.close()
            except OSError:
                pass
            self._srv_sock = None
        with self._lock:
            sessions = list(self._clients.values())
            self._clients.clear()
        for sess in sessions:
            sess.clean_disconnect = True
            try:
                sess.sock.close()
            except OSError:
                pass
        if self._accept_thread and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=1.0)
        self._accept_thread = None
