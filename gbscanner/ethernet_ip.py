"""Pure-Python EtherNet/IP (ODVA CIP) discovery, explicit CIP/Tag poller, writer & simulator."""

from __future__ import annotations

import csv
import io
import json
import math
import random
import re
import socket
import struct
import threading
import time
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from .models import (
    EipDeviceEntry,
    EipPollResult,
    EipPollSample,
    EipScanResult,
)
from .targets import parse_target_spec


EIP_DEFAULT_PORT = 44818
EIP_SIM_PATTERNS = ("static", "sine", "increment", "random")

# EtherNet/IP Encapsulation Commands
EIP_CMD_NOP = 0x0000
EIP_CMD_LIST_SERVICES = 0x0004
EIP_CMD_LIST_IDENTITY = 0x0063
EIP_CMD_LIST_INTERFACES = 0x0064
EIP_CMD_REGISTER_SESSION = 0x0065
EIP_CMD_UNREGISTER_SESSION = 0x0066
EIP_CMD_SEND_RR_DATA = 0x006F

# CIP Services
CIP_SVC_GET_ATTR_SINGLE = 0x0E
CIP_SVC_SET_ATTR_SINGLE = 0x10
CIP_SVC_READ_TAG = 0x4C
CIP_SVC_WRITE_TAG = 0x4D
CIP_SVC_UNCONNECTED_SEND = 0x52

# CIP Elementary Data Type Codes
CIP_TYPE_CODES: Dict[str, int] = {
    "BOOL": 0x00C1,
    "SINT": 0x00C2,
    "INT": 0x00C3,
    "DINT": 0x00C4,
    "LINT": 0x00C5,
    "USINT": 0x00C6,
    "UINT": 0x00C7,
    "UDINT": 0x00C8,
    "REAL": 0x00CA,
    "LREAL": 0x00CB,
    "STRING": 0x00DA,
}
CIP_TYPE_NAMES: Dict[int, str] = {v: k for k, v in CIP_TYPE_CODES.items()}

CIP_STATUS_NAMES: Dict[int, str] = {
    0x00: "Success",
    0x01: "Connection failure",
    0x02: "Resource unavailable",
    0x03: "Invalid parameter value",
    0x04: "Path segment error (tag/object not found)",
    0x05: "Path destination unknown",
    0x06: "Partial transfer",
    0x08: "Service not supported",
    0x09: "Invalid attribute value",
    0x0E: "Attribute not settable",
    0x0F: "Privilege violation",
    0x10: "Device state conflict",
    0x13: "Not enough data",
    0x14: "Attribute not supported",
    0x15: "Too much data",
    0x16: "Object does not exist",
    0x1E: "Embedded service error",
    0x26: "Path size invalid",
}

EIP_VENDORS: Dict[int, str] = {
    1: "Rockwell Automation / Allen-Bradley",
    2: "Namco Controls",
    40: "WAGO",
    44: "Festo",
    47: "Omron",
    48: "Turck",
    50: "Schneider Electric",
    90: "HMS Industrial Networks",
    283: "Molex / SST",
    315: "Keyence",
    345: "Beckhoff",
    555: "GBScanner Virtual PLC",
    772: "Siemens",
    999: "Delta Electronics",
}

EIP_DEVICE_TYPES: Dict[int, str] = {
    0: "Generic Device",
    2: "AC Drive",
    7: "General Purpose Discrete I/O",
    10: "Resolver",
    12: "Communications Adapter",
    14: "Programmable Logic Controller",
    24: "Human-Machine Interface",
    37: "Motion Drive",
    43: "Generic Device (Keyable)",
}


def _eip_now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _eip_now_hms() -> str:
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]


# =============================================================================
# EtherNet/IP Encapsulation & CIP Codec
# =============================================================================


def eip_build_encap_header(
    command: int,
    payload: bytes = b"",
    session_handle: int = 0,
    status: int = 0,
    sender_context: bytes = b"GBSCAN01",
    options: int = 0,
) -> bytes:
    ctx = (sender_context or b"\x00" * 8)[:8].ljust(8, b"\x00")
    hdr = struct.pack("<HHII8sI", command & 0xFFFF, len(payload) & 0xFFFF, session_handle & 0xFFFFFFFF, status & 0xFFFFFFFF, ctx, options & 0xFFFFFFFF)
    return hdr + payload


def eip_parse_encap_header(data: bytes) -> Optional[Dict[str, Any]]:
    if len(data) < 24:
        return None
    cmd, length, session, status, ctx, opts = struct.unpack("<HHII8sI", data[:24])
    return {
        "command": cmd,
        "length": length,
        "session_handle": session,
        "status": status,
        "sender_context": ctx,
        "options": opts,
        "payload": data[24 : 24 + length],
    }


def eip_build_list_identity_request() -> bytes:
    return eip_build_encap_header(EIP_CMD_LIST_IDENTITY, b"")


def eip_build_list_identity_response(
    ip: str,
    port: int = EIP_DEFAULT_PORT,
    vendor_id: int = 555,
    device_type: int = 14,
    product_code: int = 1001,
    rev_major: int = 1,
    rev_minor: int = 5,
    status: int = 0x0030,
    serial: int = 0x47425301,
    product_name: str = "GBScanner-EIP-Sim",
    state: int = 0x03,
) -> bytes:
    """Build EtherNet/IP ListIdentity response frame (CPF Item 0x000C)."""
    try:
        ip_bytes = socket.inet_aton(ip if ip and ip != "0.0.0.0" else "127.0.0.1")
    except OSError:
        ip_bytes = socket.inet_aton("127.0.0.1")
    sockaddr = struct.pack("!HH", socket.AF_INET, port & 0xFFFF) + ip_bytes + (b"\x00" * 8)
    name_b = product_name.encode("utf-8", errors="replace")[:255]
    item_data = (
        struct.pack("<H", 1)  # Encapsulation Protocol Version = 1
        + sockaddr
        + struct.pack("<HHHBBHI", vendor_id & 0xFFFF, device_type & 0xFFFF, product_code & 0xFFFF, rev_major & 0xFF, rev_minor & 0xFF, status & 0xFFFF, serial & 0xFFFFFFFF)
        + bytes([len(name_b)])
        + name_b
        + bytes([state & 0xFF])
    )
    cpf = struct.pack("<HHH", 1, 0x000C, len(item_data)) + item_data
    return eip_build_encap_header(EIP_CMD_LIST_IDENTITY, cpf)


def eip_parse_list_identity_response(data: bytes, fallback_ip: str = "", fallback_port: int = EIP_DEFAULT_PORT) -> Optional[EipDeviceEntry]:
    hdr = eip_parse_encap_header(data)
    if not hdr or hdr["command"] != EIP_CMD_LIST_IDENTITY or hdr["status"] != 0:
        return None
    payload = hdr["payload"]
    if len(payload) < 6:
        return None
    item_count = struct.unpack("<H", payload[0:2])[0]
    off = 2
    for _ in range(item_count):
        if off + 4 > len(payload):
            break
        type_id, item_len = struct.unpack("<HH", payload[off : off + 4])
        off += 4
        item = payload[off : off + item_len]
        off += item_len
        if type_id == 0x000C and len(item) >= 34:
            # 2B encap_ver + 16B sockaddr + 14B identity fields + 1B name_len + name + 1B state
            sock_port = struct.unpack("!H", item[4:6])[0]
            try:
                sock_ip = socket.inet_ntoa(item[6:10])
            except Exception:
                sock_ip = fallback_ip
            vendor_id, dev_type, prod_code, rev_maj, rev_min, status, serial = struct.unpack("<HHHBBHI", item[18:32])
            name_len = item[32]
            name_end = min(len(item), 33 + name_len)
            prod_name = item[33:name_end].decode("utf-8", errors="replace").strip("\x00 ")
            state = item[name_end] if name_end < len(item) else 0
            ip_final = fallback_ip or sock_ip
            port_final = fallback_port or sock_port or EIP_DEFAULT_PORT
            return EipDeviceEntry(
                ip=ip_final,
                port=port_final,
                vendor_id=vendor_id,
                vendor_name=EIP_VENDORS.get(vendor_id, f"Vendor-{vendor_id}"),
                device_type=dev_type,
                device_type_name=EIP_DEVICE_TYPES.get(dev_type, f"Type-{dev_type}"),
                product_code=prod_code,
                revision=f"{rev_maj}.{rev_min}",
                status=status,
                serial_hex=f"0x{serial:08X}",
                product_name=prod_name,
                state=state,
            )
    return None


def eip_encode_logical_path(class_id: int, instance_id: int, attribute_id: Optional[int] = None) -> bytes:
    """Encode CIP Logical EPATH (Class / Instance / optional Attribute)."""
    out = bytearray()
    if class_id <= 0xFF:
        out += bytes([0x20, class_id])
    else:
        out += struct.pack("<BBH", 0x21, 0x00, class_id & 0xFFFF)
    if instance_id <= 0xFF:
        out += bytes([0x24, instance_id])
    else:
        out += struct.pack("<BBH", 0x25, 0x00, instance_id & 0xFFFF)
    if attribute_id is not None:
        if attribute_id <= 0xFF:
            out += bytes([0x30, attribute_id])
        else:
            out += struct.pack("<BBH", 0x31, 0x00, attribute_id & 0xFFFF)
    return bytes(out)


def eip_decode_logical_path(path: bytes) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    """Decode CIP Logical EPATH -> (class_id, instance_id, attribute_id)."""
    cls_id = None
    inst_id = None
    attr_id = None
    off = 0
    while off < len(path):
        seg = path[off]
        off += 1
        if seg == 0x20 and off < len(path):
            cls_id = path[off]
            off += 1
        elif seg == 0x21 and off + 3 <= len(path):
            cls_id = struct.unpack("<H", path[off + 1 : off + 3])[0]
            off += 3
        elif seg == 0x24 and off < len(path):
            inst_id = path[off]
            off += 1
        elif seg == 0x25 and off + 3 <= len(path):
            inst_id = struct.unpack("<H", path[off + 1 : off + 3])[0]
            off += 3
        elif seg == 0x30 and off < len(path):
            attr_id = path[off]
            off += 1
        elif seg == 0x31 and off + 3 <= len(path):
            attr_id = struct.unpack("<H", path[off + 1 : off + 3])[0]
            off += 3
        else:
            break
    return cls_id, inst_id, attr_id


def eip_encode_symbolic_path(tag_name: str) -> bytes:
    """Encode Logix ANSI Extended Symbolic EPATH (supports dots & [index])."""
    out = bytearray()
    for part in (tag_name or "").strip().split("."):
        token = part.strip()
        if not token:
            continue
        m = re.match(r"^([^\[\]]+)(?:\[(\d+)\])?$", token)
        if not m:
            sym = token
            idx_str = None
        else:
            sym = m.group(1)
            idx_str = m.group(2)
        sym_b = sym.encode("ascii", errors="replace")
        out += bytes([0x91, len(sym_b)]) + sym_b
        if len(sym_b) % 2 == 1:
            out.append(0x00)
        if idx_str is not None:
            idx = int(idx_str)
            if idx <= 0xFF:
                out += bytes([0x28, idx])
            else:
                out += struct.pack("<BBH", 0x29, 0x00, idx & 0xFFFF)
    return bytes(out)


def eip_decode_symbolic_path(path: bytes) -> str:
    """Decode CIP ANSI Extended Symbolic EPATH back into dotted tag name."""
    parts: List[str] = []
    off = 0
    while off < len(path):
        seg = path[off]
        off += 1
        if seg == 0x91 and off < len(path):
            slen = path[off]
            off += 1
            sym = path[off : off + slen].decode("ascii", errors="replace")
            off += slen + (slen % 2)
            parts.append(sym)
        elif seg == 0x28 and off < len(path):
            idx = path[off]
            off += 1
            if parts:
                parts[-1] = f"{parts[-1]}[{idx}]"
        elif seg == 0x29 and off + 3 <= len(path):
            idx = struct.unpack("<H", path[off + 1 : off + 3])[0]
            off += 3
            if parts:
                parts[-1] = f"{parts[-1]}[{idx}]"
        else:
            break
    return ".".join(parts)


def eip_encode_cip_value(value: Any, dtype_name: str = "REAL") -> Tuple[int, bytes]:
    """Encode Python value into (cip_type_code, raw_bytes)."""
    dt = (dtype_name or "REAL").strip().upper()
    code = CIP_TYPE_CODES.get(dt, CIP_TYPE_CODES["REAL"])
    if dt == "BOOL":
        b = bool(value) if not isinstance(value, str) else value.strip().lower() in ("1", "true", "on", "yes")
        return code, bytes([1 if b else 0])
    if dt == "SINT":
        return code, struct.pack("<b", int(float(value)))
    if dt == "INT":
        return code, struct.pack("<h", int(float(value)))
    if dt == "DINT":
        return code, struct.pack("<i", int(float(value)))
    if dt == "LINT":
        return code, struct.pack("<q", int(float(value)))
    if dt == "USINT":
        return code, struct.pack("<B", int(float(value)) & 0xFF)
    if dt == "UINT":
        return code, struct.pack("<H", int(float(value)) & 0xFFFF)
    if dt == "UDINT":
        return code, struct.pack("<I", int(float(value)) & 0xFFFFFFFF)
    if dt == "LREAL":
        return code, struct.pack("<d", float(value))
    if dt == "STRING":
        raw = str(value).encode("utf-8", errors="replace")[:250]
        return code, struct.pack("<H", len(raw)) + raw
    return CIP_TYPE_CODES["REAL"], struct.pack("<f", float(value))


def eip_decode_cip_value(dtype_code: int, raw: bytes) -> Tuple[str, Any]:
    """Decode CIP type code + raw bytes into (type_name, python_value)."""
    dt = CIP_TYPE_NAMES.get(dtype_code, f"0x{dtype_code:04X}")
    if dtype_code == 0x00C1 and len(raw) >= 1:
        return dt, 1 if raw[0] else 0
    if dtype_code == 0x00C2 and len(raw) >= 1:
        return dt, struct.unpack("<b", raw[:1])[0]
    if dtype_code == 0x00C3 and len(raw) >= 2:
        return dt, struct.unpack("<h", raw[:2])[0]
    if dtype_code == 0x00C4 and len(raw) >= 4:
        return dt, struct.unpack("<i", raw[:4])[0]
    if dtype_code == 0x00C5 and len(raw) >= 8:
        return dt, struct.unpack("<q", raw[:8])[0]
    if dtype_code == 0x00C6 and len(raw) >= 1:
        return dt, struct.unpack("<B", raw[:1])[0]
    if dtype_code == 0x00C7 and len(raw) >= 2:
        return dt, struct.unpack("<H", raw[:2])[0]
    if dtype_code == 0x00C8 and len(raw) >= 4:
        return dt, struct.unpack("<I", raw[:4])[0]
    if dtype_code == 0x00CA and len(raw) >= 4:
        return dt, round(struct.unpack("<f", raw[:4])[0], 4)
    if dtype_code == 0x00CB and len(raw) >= 8:
        return dt, round(struct.unpack("<d", raw[:8])[0], 6)
    if dtype_code == 0x00DA and len(raw) >= 2:
        slen = struct.unpack("<H", raw[:2])[0]
        return dt, raw[2 : 2 + slen].decode("utf-8", errors="replace")
    return dt, raw.hex()


def _eip_wrap_unconnected_send(embedded_cip: bytes, slot: int = 0) -> bytes:
    """Wrap CIP request in Connection Manager UnconnectedSend (0x52) to backplane slot."""
    cm_path = eip_encode_logical_path(0x06, 0x01)
    route = bytes([0x01, int(slot) & 0xFF])  # Port 1 (Backplane), Slot N
    body = bytearray([CIP_SVC_UNCONNECTED_SEND, len(cm_path) // 2]) + cm_path
    body += bytes([0x0A, 0x05])  # priority/tick, timeout_ticks
    body += struct.pack("<H", len(embedded_cip))
    body += embedded_cip
    if len(embedded_cip) % 2 == 1:
        body.append(0x00)
    body += bytes([len(route) // 2, 0x00]) + route
    return bytes(body)


def _eip_wrap_send_rr_data(session_handle: int, cip_msg: bytes, timeout_sec: int = 5) -> bytes:
    cpf = (
        struct.pack("<IH", 0, max(1, int(timeout_sec)))  # interface_handle=0, timeout
        + struct.pack("<H", 2)  # item_count=2
        + struct.pack("<HH", 0x0000, 0)  # Null Address Item
        + struct.pack("<HH", 0x00B2, len(cip_msg))  # Unconnected Data Item
        + cip_msg
    )
    return eip_build_encap_header(EIP_CMD_SEND_RR_DATA, cpf, session_handle=session_handle)


def _eip_extract_cip_from_send_rr_data(payload: bytes) -> Optional[bytes]:
    if len(payload) < 8:
        return None
    item_count = struct.unpack("<H", payload[6:8])[0]
    off = 8
    for _ in range(item_count):
        if off + 4 > len(payload):
            break
        type_id, item_len = struct.unpack("<HH", payload[off : off + 4])
        off += 4
        item = payload[off : off + item_len]
        off += item_len
        if type_id == 0x00B2:
            return item
    return None


def _eip_recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("EtherNet/IP TCP connection closed")
        buf += chunk
    return bytes(buf)


def _eip_recv_encap_packet(sock: socket.socket) -> Dict[str, Any]:
    hdr_raw = _eip_recv_exact(sock, 24)
    cmd, length, session, status, ctx, opts = struct.unpack("<HHII8sI", hdr_raw)
    payload = _eip_recv_exact(sock, length) if length > 0 else b""
    return {
        "command": cmd,
        "length": length,
        "session_handle": session,
        "status": status,
        "sender_context": ctx,
        "options": opts,
        "payload": payload,
    }


def parse_eip_cip_ref(spec: str) -> Tuple[int, int, int]:
    """Parse 'class/instance/attribute' (decimal or 0x hex), e.g. '4/100/3' or '0x01/1/7'."""
    parts = [p.strip() for p in (spec or "").replace(":", "/").split("/") if p.strip()]
    if len(parts) != 3:
        raise ValueError(f"Invalid CIP path '{spec}' (expected class/instance/attribute, e.g. 4/100/3)")
    return int(parts[0], 0), int(parts[1], 0), int(parts[2], 0)


# =============================================================================
# EtherNet/IP Discovery & Explicit CIP/Tag Client
# =============================================================================


def discover_eip_devices(
    target: str = "255.255.255.255",
    port: int = EIP_DEFAULT_PORT,
    timeout_sec: float = 2.0,
    stop_event: Optional[threading.Event] = None,
    on_device: Optional[Callable[[EipDeviceEntry], None]] = None,
) -> EipScanResult:
    """Discover EtherNet/IP devices via UDP ListIdentity (broadcast or unicast IP/CIDR)."""
    t0 = time.perf_counter()
    raw_target = (target or "255.255.255.255").strip()
    is_broadcast = raw_target.lower() in ("broadcast", "255.255.255.255", "*") or raw_target.endswith(".255")

    result = EipScanResult(
        target=raw_target,
        port=int(port),
        scanned_at=_eip_now_iso(),
    )

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    seen: Dict[Tuple[str, int, str], EipDeviceEntry] = {}
    req = eip_build_list_identity_request()
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if is_broadcast:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            dest = "255.255.255.255" if raw_target.lower() in ("broadcast", "*") else raw_target
            sock.sendto(req, (dest, int(port)))
        else:
            targets = parse_target_spec(raw_target, max_hosts=256)
            for ip in targets:
                if stop_event and stop_event.is_set():
                    break
                try:
                    sock.sendto(req, (ip, int(port)))
                except Exception:
                    pass

        deadline = time.monotonic() + max(0.3, float(timeout_sec))
        while True:
            if stop_event and stop_event.is_set():
                break
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            sock.settimeout(min(0.25, rem))
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except Exception:
                break
            entry = eip_parse_list_identity_response(data, fallback_ip=addr[0], fallback_port=addr[1])
            if not entry:
                continue
            entry.rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            key = (entry.ip, entry.port, entry.serial_hex)
            if key in seen:
                continue
            seen[key] = entry
            result.devices.append(entry)
            if on_device:
                try:
                    on_device(entry)
                except Exception:
                    pass
    finally:
        try:
            sock.close()
        except Exception:
            pass

    result.devices.sort(key=lambda d: (d.ip, d.port))
    result.elapsed_sec = round(time.perf_counter() - t0, 3)
    return result


class EipClient:
    """Explicit EtherNet/IP TCP client (RegisterSession + CIP Get/SetAttributeSingle + Logix Read/WriteTag)."""

    def __init__(
        self,
        ip: str,
        port: int = EIP_DEFAULT_PORT,
        timeout_sec: float = 2.0,
        slot: Optional[int] = None,
    ) -> None:
        self.ip = ip
        self.port = int(port)
        self.timeout_sec = max(0.2, float(timeout_sec))
        self.slot = slot
        self._sock: Optional[socket.socket] = None
        self.session_handle: int = 0

    def connect(self) -> None:
        self.close()
        sock = socket.create_connection((self.ip, self.port), timeout=self.timeout_sec)
        sock.settimeout(self.timeout_sec)
        self._sock = sock
        # RegisterSession (protocol version 1, options flags 0)
        reg = eip_build_encap_header(EIP_CMD_REGISTER_SESSION, struct.pack("<HH", 1, 0))
        sock.sendall(reg)
        resp = _eip_recv_encap_packet(sock)
        if resp["command"] != EIP_CMD_REGISTER_SESSION or resp["status"] != 0:
            self.close()
            raise RuntimeError(f"RegisterSession failed (status=0x{resp['status']:08X})")
        self.session_handle = resp["session_handle"]

    def close(self) -> None:
        if self._sock:
            try:
                if self.session_handle:
                    unreg = eip_build_encap_header(EIP_CMD_UNREGISTER_SESSION, b"", session_handle=self.session_handle)
                    self._sock.sendall(unreg)
            except Exception:
                pass
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        self.session_handle = 0

    def __enter__(self) -> "EipClient":
        self.connect()
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _send_cip(self, cip_msg: bytes, use_slot: bool = False) -> Tuple[bool, bytes, Optional[str]]:
        if not self._sock or not self.session_handle:
            self.connect()
        assert self._sock is not None
        wire_cip = _eip_wrap_unconnected_send(cip_msg, self.slot) if (use_slot and self.slot is not None) else cip_msg
        pkt = _eip_wrap_send_rr_data(self.session_handle, wire_cip, timeout_sec=max(2, int(self.timeout_sec)))
        self._sock.sendall(pkt)
        resp = _eip_recv_encap_packet(self._sock)
        if resp["status"] != 0:
            return False, b"", f"Encap status error 0x{resp['status']:08X}"
        cip_reply = _eip_extract_cip_from_send_rr_data(resp["payload"])
        if not cip_reply or len(cip_reply) < 4:
            return False, b"", "Empty or truncated CIP reply"
        gen_status = cip_reply[2]
        ext_words = cip_reply[3]
        data_off = 4 + ext_words * 2
        if gen_status != 0:
            name = CIP_STATUS_NAMES.get(gen_status, f"0x{gen_status:02X}")
            return False, b"", f"CIP status 0x{gen_status:02X}: {name}"
        return True, cip_reply[data_off:], None

    def get_attribute_single(self, class_id: int, instance_id: int, attribute_id: int) -> Tuple[bool, bytes, Optional[str]]:
        epath = eip_encode_logical_path(class_id, instance_id, attribute_id)
        cip = bytes([CIP_SVC_GET_ATTR_SINGLE, len(epath) // 2]) + epath
        return self._send_cip(cip, use_slot=False)

    def set_attribute_single(self, class_id: int, instance_id: int, attribute_id: int, data: bytes) -> Tuple[bool, Optional[str]]:
        epath = eip_encode_logical_path(class_id, instance_id, attribute_id)
        cip = bytes([CIP_SVC_SET_ATTR_SINGLE, len(epath) // 2]) + epath + data
        ok, _, err = self._send_cip(cip, use_slot=False)
        return ok, err

    def read_tag(self, tag_name: str, element_count: int = 1) -> Tuple[bool, Any, str, bytes, Optional[str]]:
        """Read a symbolic Logix tag -> (ok, value, type_name, raw_bytes, error)."""
        epath = eip_encode_symbolic_path(tag_name)
        cip = bytes([CIP_SVC_READ_TAG, len(epath) // 2]) + epath + struct.pack("<H", max(1, int(element_count)))
        ok, data, err = self._send_cip(cip, use_slot=True)
        if not ok:
            return False, None, "", b"", err
        if len(data) < 2:
            return False, None, "", data, "Truncated ReadTag payload"
        dtype_code = struct.unpack("<H", data[:2])[0]
        raw_val = data[2:]
        tname, val = eip_decode_cip_value(dtype_code, raw_val)
        return True, val, tname, raw_val, None

    def write_tag(self, tag_name: str, value: Any, dtype_name: str = "REAL") -> Tuple[bool, Optional[str]]:
        """Write a symbolic Logix tag."""
        epath = eip_encode_symbolic_path(tag_name)
        dtype_code, raw_val = eip_encode_cip_value(value, dtype_name)
        cip = (
            bytes([CIP_SVC_WRITE_TAG, len(epath) // 2])
            + epath
            + struct.pack("<HH", dtype_code, 1)
            + raw_val
        )
        ok, _, err = self._send_cip(cip, use_slot=True)
        return ok, err


def poll_eip_targets(
    ip: str,
    target_spec: str,
    mode: str = "tag",
    port: int = EIP_DEFAULT_PORT,
    interval_sec: float = 1.0,
    count: int = 0,
    timeout_sec: float = 2.0,
    slot: Optional[int] = None,
    stop_event: Optional[threading.Event] = None,
    on_sample: Optional[Callable[[EipPollSample], None]] = None,
) -> EipPollResult:
    """Poll EtherNet/IP symbolic tags (mode='tag') or CIP class/inst/attr (mode='cip')."""
    mode_norm = "cip" if (mode or "tag").strip().lower() == "cip" else "tag"
    items = [tok.strip() for tok in (target_spec or "").replace(";", ",").split(",") if tok.strip()]
    if not items:
        raise ValueError("No EtherNet/IP tags or CIP paths specified")
    parsed_cip: List[Tuple[str, int, int, int]] = []
    if mode_norm == "cip":
        for tok in items:
            c, i, a = parse_eip_cip_ref(tok)
            parsed_cip.append((f"{c}/{i}/{a}", c, i, a))

    res = EipPollResult(
        ip=ip,
        port=int(port),
        mode=mode_norm,
        target_spec=target_spec,
        count=int(count),
        interval_sec=float(interval_sec),
    )

    client = EipClient(ip, port=int(port), timeout_sec=timeout_sec, slot=slot)
    seq = 0
    try:
        while True:
            if stop_event and stop_event.is_set():
                break
            if count > 0 and seq >= count:
                break
            seq += 1
            t0 = time.perf_counter()
            values: Dict[str, Any] = {}
            raw_hex: Dict[str, str] = {}
            errors: List[str] = []
            try:
                if not client.session_handle:
                    client.connect()
                if mode_norm == "tag":
                    for tag in items:
                        if stop_event and stop_event.is_set():
                            break
                        ok, val, _tname, raw_b, err = client.read_tag(tag)
                        if ok:
                            values[tag] = val
                            raw_hex[tag] = raw_b.hex()
                        else:
                            errors.append(f"{tag}: {err or 'err'}")
                else:
                    for label, c, i, a in parsed_cip:
                        if stop_event and stop_event.is_set():
                            break
                        ok, raw_b, err = client.get_attribute_single(c, i, a)
                        if ok:
                            raw_hex[label] = raw_b.hex()
                            # Decode common sizes (1/2/4 bytes) cleanly, else hex/text
                            if len(raw_b) == 4:
                                values[label] = round(struct.unpack("<f", raw_b)[0], 4) if c == 4 else struct.unpack("<I", raw_b)[0]
                            elif len(raw_b) == 2:
                                values[label] = struct.unpack("<H", raw_b)[0]
                            elif len(raw_b) == 1:
                                values[label] = raw_b[0]
                            elif len(raw_b) >= 8 and c == 4:
                                # Assembly object: expose first 4-byte float/int or words
                                values[label] = round(struct.unpack("<f", raw_b[:4])[0], 4)
                            else:
                                values[label] = raw_b.hex()
                        else:
                            errors.append(f"{label}: {err or 'err'}")
            except Exception as exc:
                errors.append(str(exc))
                client.close()

            rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            sample = EipPollSample(
                seq=seq,
                timestamp=_eip_now_hms(),
                ok=len(values) > 0 and len(errors) == 0,
                rtt_ms=rtt_ms,
                values=values,
                raw_hex=raw_hex,
                error="; ".join(errors) if errors else None,
            )
            res.samples.append(sample)
            if on_sample:
                try:
                    on_sample(sample)
                except Exception:
                    pass
            if count > 0 and seq >= count:
                break
            wait_rem = max(0.05, float(interval_sec) - (time.perf_counter() - t0))
            if stop_event:
                if stop_event.wait(wait_rem):
                    break
            else:
                time.sleep(wait_rem)
    finally:
        client.close()
    return res


# =============================================================================
# Pure-Python EtherNet/IP Device Simulator (UDP ListIdentity + TCP CIP/Tag)
# =============================================================================


class EipSimDevice:
    """Dual UDP+TCP EtherNet/IP virtual PLC answering ListIdentity, CIP Identity/Assembly & Logix Tags."""

    def __init__(
        self,
        bind_host: str = "0.0.0.0",
        port: int = EIP_DEFAULT_PORT,
        product_name: str = "GBScanner-EIP-Sim",
        pattern: str = "sine",
        update_interval_sec: float = 0.8,
        on_log: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        self.bind_host = bind_host
        self.port = int(port)
        self.bound_port = int(port)
        self.product_name = product_name
        self.pattern = pattern if pattern in EIP_SIM_PATTERNS else "sine"
        self.update_interval_sec = max(0.2, float(update_interval_sec))
        self.on_log = on_log

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._tcp_sock: Optional[socket.socket] = None
        self._udp_sock: Optional[socket.socket] = None
        self._tcp_thread: Optional[threading.Thread] = None
        self._udp_thread: Optional[threading.Thread] = None
        self._gen_thread: Optional[threading.Thread] = None
        self._running = False
        self._started_at: Optional[str] = None
        self._tick = 0
        self._next_session = 0x10000001
        self._req_count = 0
        self._list_id_count = 0
        self._read_count = 0
        self._write_count = 0
        self._active_sessions = 0
        self._logs: List[Dict[str, Any]] = []

        # Simulated Logix symbolic tags
        self._tags: Dict[str, Dict[str, Any]] = {
            "Temp_C": {"type": "REAL", "value": 42.5, "base": 42.5, "amp": 8.0, "writable": True, "manual": False},
            "Pressure_Bar": {"type": "REAL", "value": 6.2, "base": 6.2, "amp": 1.8, "writable": True, "manual": False},
            "Speed_RPM": {"type": "REAL", "value": 1450.0, "base": 1450.0, "amp": 220.0, "writable": True, "manual": False},
            "Counter": {"type": "DINT", "value": 100, "base": 100, "amp": 50, "writable": True, "manual": False},
            "Setpoint": {"type": "REAL", "value": 50.0, "base": 50.0, "amp": 0.0, "writable": True, "manual": True},
            "Run_Cmd": {"type": "BOOL", "value": 1, "base": 1, "amp": 0, "writable": True, "manual": True},
            "Fault_Code": {"type": "INT", "value": 0, "base": 0, "amp": 0, "writable": True, "manual": True},
        }
        # CIP Assembly Object (Class 0x04) Instance 100 (Input 16B) & Instance 150 (Output 16B)
        self._asm_output = bytearray(struct.pack("<ffff", 50.0, 1.0, 0.0, 0.0))

    @property
    def is_running(self) -> bool:
        return self._running

    def set_pattern(self, pattern: str) -> None:
        if pattern in EIP_SIM_PATTERNS:
            with self._lock:
                self.pattern = pattern

    def set_tag_value(self, tag_name: str, value: Any, dtype: Optional[str] = None) -> bool:
        with self._lock:
            entry = self._tags.get(tag_name)
            if not entry:
                dt = (dtype or "REAL").strip().upper()
                if dt not in CIP_TYPE_CODES:
                    dt = "REAL"
                entry = {"type": dt, "value": 0, "base": 0, "amp": 0.0, "writable": True, "manual": True}
                self._tags[tag_name] = entry
            dt = entry["type"]
            if dt == "BOOL":
                val: Any = 1 if (value in (1, True, "1", "true", "True", "on", "ON")) else 0
            elif dt in ("SINT", "INT", "DINT", "LINT", "USINT", "UINT", "UDINT"):
                val = int(float(value))
            elif dt == "STRING":
                val = str(value)
            else:
                val = round(float(value), 3)
            entry["value"] = val
            entry["base"] = val
            entry["manual"] = True
            return True

    def get_tags_snapshot(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [
                {
                    "name": k,
                    "type": v["type"],
                    "value": v["value"],
                    "writable": bool(v.get("writable", True)),
                }
                for k, v in self._tags.items()
            ]

    def get_numeric_snapshot(self) -> Dict[str, float]:
        with self._lock:
            out: Dict[str, float] = {}
            for k, v in self._tags.items():
                if isinstance(v["value"], (int, float)):
                    out[k] = float(v["value"])
            return out

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "running": self._running,
                "bind_host": self.bind_host,
                "port": self.bound_port,
                "product_name": self.product_name,
                "pattern": self.pattern,
                "sessions": self._active_sessions,
                "requests": self._req_count,
                "list_identity": self._list_id_count,
                "reads": self._read_count,
                "writes": self._write_count,
                "started_at": self._started_at,
                "tags": self.get_tags_snapshot(),
            }

    def get_recent_logs(self, limit: int = 80) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._logs[-limit:])

    def _append_log(self, peer: str, service: str, detail: str, ok: bool = True) -> None:
        entry = {
            "seq": self._req_count,
            "timestamp": _eip_now_hms(),
            "peer": peer,
            "service": service,
            "detail": detail,
            "ok": ok,
        }
        self._logs.append(entry)
        if len(self._logs) > 300:
            self._logs = self._logs[-300:]
        if self.on_log:
            try:
                self.on_log(entry)
            except Exception:
                pass

    def start(self) -> None:
        if self._running:
            return
        self._stop_event.clear()

        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind((self.bind_host, self.port))
        tcp.listen(16)
        tcp.settimeout(0.3)
        self.bound_port = int(tcp.getsockname()[1])
        self._tcp_sock = tcp

        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            udp.bind((self.bind_host, self.bound_port))
            udp.settimeout(0.3)
            self._udp_sock = udp
        except OSError:
            try:
                udp.close()
            except Exception:
                pass
            self._udp_sock = None

        self._running = True
        self._started_at = _eip_now_iso()
        self._tcp_thread = threading.Thread(target=self._tcp_accept_loop, name="gb-eip-sim-tcp", daemon=True)
        self._tcp_thread.start()
        if self._udp_sock is not None:
            self._udp_thread = threading.Thread(target=self._udp_loop, name="gb-eip-sim-udp", daemon=True)
            self._udp_thread.start()
        self._gen_thread = threading.Thread(target=self._gen_loop, name="gb-eip-sim-gen", daemon=True)
        self._gen_thread.start()

    def stop(self) -> None:
        self._running = False
        self._stop_event.set()
        for s in (self._tcp_sock, self._udp_sock):
            if s:
                try:
                    s.close()
                except Exception:
                    pass
        self._tcp_sock = None
        self._udp_sock = None
        for t in (self._tcp_thread, self._udp_thread, self._gen_thread):
            if t and t.is_alive():
                t.join(timeout=1.0)

    def _gen_loop(self) -> None:
        while not self._stop_event.is_set():
            with self._lock:
                self._tick += 1
                pat = self.pattern
                if pat != "static":
                    for idx, (_name, tag) in enumerate(self._tags.items()):
                        if tag.get("manual") or tag.get("amp", 0) <= 0:
                            continue
                        base = float(tag["base"])
                        amp = float(tag["amp"])
                        if pat == "sine":
                            val = base + amp * math.sin((self._tick * 0.28) + idx * 0.8)
                        elif pat == "increment":
                            val = base + ((self._tick * (amp * 0.1)) % (amp * 2.0)) - amp
                        else:
                            val = base + random.uniform(-amp, amp)
                        tag["value"] = int(round(val)) if tag["type"] in ("DINT", "INT", "UINT", "UDINT") else round(val, 2)
            self._stop_event.wait(self.update_interval_sec)

    def _udp_loop(self) -> None:
        while not self._stop_event.is_set() and self._udp_sock is not None:
            try:
                data, addr = self._udp_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            hdr = eip_parse_encap_header(data)
            if hdr and hdr["command"] == EIP_CMD_LIST_IDENTITY:
                with self._lock:
                    self._req_count += 1
                    self._list_id_count += 1
                    self._append_log(f"{addr[0]}:{addr[1]}", "ListIdentity", f"UDP reply ({self.product_name})")
                reply = eip_build_list_identity_response(
                    ip=self.bind_host,
                    port=self.bound_port,
                    product_name=self.product_name,
                )
                try:
                    self._udp_sock.sendto(reply, addr)
                except Exception:
                    pass

    def _tcp_accept_loop(self) -> None:
        while not self._stop_event.is_set() and self._tcp_sock is not None:
            try:
                conn, addr = self._tcp_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_tcp_client, args=(conn, addr), daemon=True)
            t.start()

    def _handle_tcp_client(self, conn: socket.socket, addr: Tuple[str, int]) -> None:
        peer = f"{addr[0]}:{addr[1]}"
        session_id = 0
        with self._lock:
            self._active_sessions += 1
        try:
            conn.settimeout(1.0)
            while not self._stop_event.is_set():
                try:
                    pkt = _eip_recv_encap_packet(conn)
                except socket.timeout:
                    continue
                except (EOFError, OSError):
                    break

                cmd = pkt["command"]
                if cmd == EIP_CMD_LIST_IDENTITY:
                    with self._lock:
                        self._req_count += 1
                        self._list_id_count += 1
                        self._append_log(peer, "ListIdentity", f"TCP reply ({self.product_name})")
                    conn.sendall(eip_build_list_identity_response(self.bind_host, self.bound_port, product_name=self.product_name))
                elif cmd == EIP_CMD_REGISTER_SESSION:
                    with self._lock:
                        self._next_session += 1
                        session_id = self._next_session
                        self._req_count += 1
                        self._append_log(peer, "RegisterSession", f"Session 0x{session_id:08X}")
                    conn.sendall(eip_build_encap_header(EIP_CMD_REGISTER_SESSION, struct.pack("<HH", 1, 0), session_handle=session_id, sender_context=pkt["sender_context"]))
                elif cmd == EIP_CMD_UNREGISTER_SESSION:
                    with self._lock:
                        self._req_count += 1
                        self._append_log(peer, "UnRegisterSession", f"Session 0x{session_id:08X} closed")
                    break
                elif cmd == EIP_CMD_SEND_RR_DATA:
                    cip_req = _eip_extract_cip_from_send_rr_data(pkt["payload"])
                    if not cip_req:
                        continue
                    cip_reply = self._handle_cip(cip_req, peer)
                    resp = _eip_wrap_send_rr_data(session_id or pkt["session_handle"], cip_reply, timeout_sec=0)
                    conn.sendall(resp)
        finally:
            try:
                conn.close()
            except Exception:
                pass
            with self._lock:
                self._active_sessions = max(0, self._active_sessions - 1)

    def _handle_cip(self, cip: bytes, peer: str) -> bytes:
        if len(cip) < 2:
            return bytes([0x80, 0x00, 0x13, 0x00])
        svc = cip[0]
        path_words = cip[1]
        path_end = 2 + path_words * 2
        if path_end > len(cip):
            return bytes([svc | 0x80, 0x00, 0x26, 0x00])

        # Unwrap UnconnectedSend (0x52) transparently
        if svc == CIP_SVC_UNCONNECTED_SEND and len(cip) >= path_end + 4:
            emb_len = struct.unpack("<H", cip[path_end + 2 : path_end + 4])[0]
            emb = cip[path_end + 4 : path_end + 4 + emb_len]
            return self._handle_cip(emb, peer)

        epath = cip[2:path_end]
        body = cip[path_end:]

        if svc == CIP_SVC_GET_ATTR_SINGLE:
            return self._handle_get_attr(epath, peer)
        if svc == CIP_SVC_SET_ATTR_SINGLE:
            return self._handle_set_attr(epath, body, peer)
        if svc == CIP_SVC_READ_TAG:
            return self._handle_read_tag(epath, peer)
        if svc == CIP_SVC_WRITE_TAG:
            return self._handle_write_tag(epath, body, peer)
        return bytes([svc | 0x80, 0x00, 0x08, 0x00])  # Service not supported

    def _handle_get_attr(self, epath: bytes, peer: str) -> bytes:
        cls_id, inst_id, attr_id = eip_decode_logical_path(epath)
        with self._lock:
            self._req_count += 1
            self._read_count += 1
            ref = f"{cls_id}/{inst_id}/{attr_id}"
            # Identity Object (Class 0x01, Instance 1)
            if cls_id == 1 and inst_id == 1:
                if attr_id == 1:
                    data = struct.pack("<H", 555)
                elif attr_id == 2:
                    data = struct.pack("<H", 14)
                elif attr_id == 3:
                    data = struct.pack("<H", 1001)
                elif attr_id == 4:
                    data = bytes([1, 5])
                elif attr_id == 5:
                    data = struct.pack("<H", 0x0030)
                elif attr_id == 6:
                    data = struct.pack("<I", 0x47425301)
                elif attr_id == 7:
                    nb = self.product_name.encode("utf-8", errors="replace")[:255]
                    data = bytes([len(nb)]) + nb
                else:
                    self._append_log(peer, "GetAttr", f"{ref} -> unsupported", ok=False)
                    return bytes([0x8E, 0x00, 0x14, 0x00])
                self._append_log(peer, "GetAttr", f"{ref} OK ({len(data)}B)")
                return bytes([0x8E, 0x00, 0x00, 0x00]) + data

            # Assembly Object (Class 0x04)
            if cls_id == 4 and attr_id == 3:
                if inst_id == 100:
                    data = struct.pack(
                        "<fffi",
                        float(self._tags["Temp_C"]["value"]),
                        float(self._tags["Pressure_Bar"]["value"]),
                        float(self._tags["Speed_RPM"]["value"]),
                        int(self._tags["Counter"]["value"]),
                    )
                    self._append_log(peer, "GetAttr", f"Asm 4/100/3 OK ({len(data)}B)")
                    return bytes([0x8E, 0x00, 0x00, 0x00]) + data
                if inst_id == 150:
                    data = bytes(self._asm_output)
                    self._append_log(peer, "GetAttr", f"Asm 4/150/3 OK ({len(data)}B)")
                    return bytes([0x8E, 0x00, 0x00, 0x00]) + data

            self._append_log(peer, "GetAttr", f"{ref} -> not found", ok=False)
            return bytes([0x8E, 0x00, 0x05, 0x00])

    def _handle_set_attr(self, epath: bytes, body: bytes, peer: str) -> bytes:
        cls_id, inst_id, attr_id = eip_decode_logical_path(epath)
        with self._lock:
            self._req_count += 1
            self._write_count += 1
            ref = f"{cls_id}/{inst_id}/{attr_id}"
            if cls_id == 4 and inst_id == 150 and attr_id == 3:
                self._asm_output = bytearray(body[:64])
                self._append_log(peer, "SetAttr", f"Asm 4/150/3 updated ({len(body)}B)")
                return bytes([0x90, 0x00, 0x00, 0x00])
            self._append_log(peer, "SetAttr", f"{ref} -> not settable", ok=False)
            return bytes([0x90, 0x00, 0x0E, 0x00])

    def _handle_read_tag(self, epath: bytes, peer: str) -> bytes:
        tag_name = eip_decode_symbolic_path(epath)
        with self._lock:
            self._req_count += 1
            self._read_count += 1
            entry = self._tags.get(tag_name)
            if not entry:
                self._append_log(peer, "ReadTag", f"{tag_name} -> not found", ok=False)
                return bytes([0xCC, 0x00, 0x04, 0x00])
            code, raw = eip_encode_cip_value(entry["value"], entry["type"])
            self._append_log(peer, "ReadTag", f"{tag_name} = {entry['value']} ({entry['type']})")
            return bytes([0xCC, 0x00, 0x00, 0x00]) + struct.pack("<H", code) + raw

    def _handle_write_tag(self, epath: bytes, body: bytes, peer: str) -> bytes:
        tag_name = eip_decode_symbolic_path(epath)
        if len(body) < 4:
            return bytes([0xCD, 0x00, 0x13, 0x00])
        dtype_code, _elem_count = struct.unpack("<HH", body[:4])
        raw_val = body[4:]
        tname, val = eip_decode_cip_value(dtype_code, raw_val)
        with self._lock:
            self._req_count += 1
            self._write_count += 1
            entry = self._tags.get(tag_name)
            if not entry:
                self._append_log(peer, "WriteTag", f"{tag_name} -> not found", ok=False)
                return bytes([0xCD, 0x00, 0x04, 0x00])
            entry["value"] = val
            entry["base"] = val
            entry["manual"] = True
            self._append_log(peer, "WriteTag", f"{tag_name} = {val} ({tname})")
            return bytes([0xCD, 0x00, 0x00, 0x00])


# =============================================================================
# Exporters (JSON / CSV / Markdown)
# =============================================================================


def export_eip_scan_json(result: EipScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def export_eip_scan_csv(result: EipScanResult) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ip", "port", "product_name", "vendor_id", "vendor_name", "device_type", "device_type_name", "product_code", "revision", "serial_hex", "status", "rtt_ms"])
    for d in result.devices:
        w.writerow([d.ip, d.port, d.product_name, d.vendor_id, d.vendor_name, d.device_type, d.device_type_name, d.product_code, d.revision, d.serial_hex, f"0x{d.status:04X}", d.rtt_ms])
    return buf.getvalue()


def export_eip_scan_markdown(result: EipScanResult) -> str:
    lines = [
        f"# EtherNet/IP Discovery Report (`{result.target}:{result.port}`)",
        "",
        f"- Scanned at: `{result.scanned_at}`",
        f"- Online devices: **{result.online_count}** (elapsed `{result.elapsed_sec}s`)",
        "",
        "| IP:Port | Product | Vendor | Type | Rev | Serial | RTT (ms) |",
        "|---|---|---|---|---|---|---:|",
    ]
    for d in result.devices:
        lines.append(
            f"| {d.target} | {d.product_name or '-'} | {d.vendor_name} ({d.vendor_id}) | {d.device_type_name} | {d.revision} | `{d.serial_hex}` | {d.rtt_ms if d.rtt_ms is not None else '-'} |"
        )
    return "\n".join(lines) + "\n"


def export_eip_poll_json(result: EipPollResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def export_eip_poll_csv(result: EipPollResult) -> str:
    buf = io.StringIO()
    keys: List[str] = []
    for s in result.samples:
        for k in s.values.keys():
            if k not in keys:
                keys.append(k)
    w = csv.writer(buf)
    w.writerow(["seq", "timestamp", "ok", "rtt_ms"] + keys + ["error"])
    for s in result.samples:
        w.writerow([s.seq, s.timestamp, s.ok, s.rtt_ms] + [s.values.get(k, "") for k in keys] + [s.error or ""])
    return buf.getvalue()


def export_eip_poll_markdown(result: EipPollResult) -> str:
    lines = [
        f"# EtherNet/IP Poll Report (`{result.ip}:{result.port}` mode={result.mode})",
        "",
        f"- Targets: `{result.target_spec}`",
        f"- Samples: **{len(result.samples)}** (OK: {result.success_count}, Err: {result.error_count})",
        "",
        "| # | Time | OK | RTT (ms) | Values |",
        "|---:|---|---|---:|---|",
    ]
    for s in result.samples[-100:]:
        vals = ", ".join(f"{k}={v}" for k, v in s.values.items()) if s.values else (s.error or "-")
        lines.append(f"| {s.seq} | {s.timestamp} | {'OK' if s.ok else 'ERR'} | {s.rtt_ms if s.rtt_ms is not None else '-'} | {vals} |")
    return "\n".join(lines) + "\n"
