"""Pure-Python BACnet/IP (ASHRAE 135 Annex J) discovery, Read/WriteProperty, poller & simulator."""

from __future__ import annotations

import csv
import io
import json
import math
import random
import socket
import struct
import threading
import time
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .models import (
    BacnetDeviceEntry,
    BacnetObjectPoint,
    BacnetPollResult,
    BacnetPollSample,
    BacnetScanResult,
)
from .targets import parse_target_spec


BACNET_DEFAULT_PORT = 47808
BACNET_BVLC_TYPE = 0x81
BACNET_BVLC_ORIGINAL_UNICAST = 0x0A
BACNET_BVLC_ORIGINAL_BROADCAST = 0x0B

BACNET_SIM_PATTERNS = ("static", "sine", "increment", "random")

# Standard ASHRAE 135 object types (short alias -> numeric ID)
BACNET_OBJECT_TYPES: Dict[str, int] = {
    "AI": 0,   # analog-input
    "AO": 1,   # analog-output
    "AV": 2,   # analog-value
    "BI": 3,   # binary-input
    "BO": 4,   # binary-output
    "BV": 5,   # binary-value
    "CAL": 6,  # calendar
    "CMD": 7,  # command
    "DEV": 8,  # device
    "EE": 9,   # event-enrollment
    "FILE": 10,
    "GRP": 11,
    "LOOP": 12,
    "MSI": 13,  # multi-state-input
    "MSO": 14,  # multi-state-output
    "NC": 15,   # notification-class
    "PRG": 16,  # program
    "SCH": 17,  # schedule
    "AVG": 18,  # averaging
    "MSV": 19,  # multi-state-value
    "TL": 20,   # trend-log
}

BACNET_OBJECT_TYPE_NAMES: Dict[int, str] = {v: k for k, v in BACNET_OBJECT_TYPES.items()}

BACNET_OBJECT_LONG_ALIASES: Dict[str, int] = {
    "ANALOG-INPUT": 0,
    "ANALOG_INPUT": 0,
    "ANALOG-OUTPUT": 1,
    "ANALOG_OUTPUT": 1,
    "ANALOG-VALUE": 2,
    "ANALOG_VALUE": 2,
    "BINARY-INPUT": 3,
    "BINARY_INPUT": 3,
    "BINARY-OUTPUT": 4,
    "BINARY_OUTPUT": 4,
    "BINARY-VALUE": 5,
    "BINARY_VALUE": 5,
    "DEVICE": 8,
    "MULTI-STATE-INPUT": 13,
    "MULTI-STATE-OUTPUT": 14,
    "MULTI-STATE-VALUE": 19,
}

# Common BACnet Property Identifiers
BACNET_PROPERTIES: Dict[str, int] = {
    "firmware-revision": 44,
    "max-apdu-length-accepted": 62,
    "model-name": 70,
    "object-identifier": 75,
    "object-list": 76,
    "object-name": 77,
    "object-type": 79,
    "present-value": 85,
    "priority-array": 87,
    "protocol-revision": 139,
    "protocol-version": 98,
    "relinquish-default": 104,
    "status-flags": 111,
    "units": 117,
    "vendor-identifier": 120,
    "vendor-name": 121,
}

BACNET_UNITS: Dict[int, str] = {
    0: "sq-m",
    19: "kW",
    27: "Hz",
    53: "Pa",
    62: "degC",
    64: "degF",
    84: "m3/h",
    95: "no-units",
    98: "%",
    104: "RPM",
    134: "bar",
    135: "mbar",
}

BACNET_VENDORS: Dict[int, str] = {
    0: "ASHRAE",
    1: "NIST",
    2: "The Trane Company",
    5: "Johnson Controls",
    7: "Siemens Building Technologies",
    8: "Delta Controls",
    10: "Schneider Electric",
    17: "Honeywell",
    18: "Alerton",
    24: "Automated Logic",
    36: "Distech Controls",
    49: "Carrier",
    95: "WAGO",
    148: "Beckhoff",
    260: "Contemporary Controls",
    555: "GBScanner Virtual BMS",
}

BACNET_ERROR_CLASSES: Dict[int, str] = {
    0: "device",
    1: "object",
    2: "property",
    3: "resources",
    4: "security",
    5: "services",
    6: "vt",
    7: "communication",
}

BACNET_ERROR_CODES: Dict[int, str] = {
    0: "other",
    25: "operational-problem",
    27: "property-is-not-a-list",
    31: "unknown-object",
    32: "unknown-property",
    37: "value-out-of-range",
    40: "write-access-denied",
    42: "invalid-array-index",
    44: "invalid-data-type",
}


def _bac_now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _bac_now_hms() -> str:
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]


# =============================================================================
# ASN.1 / BACnet Tag Encoding & Decoding Helpers
# =============================================================================


def bacnet_encode_object_id(object_type: int, instance: int) -> bytes:
    """Encode 10-bit object_type + 22-bit instance into 4-byte big-endian word."""
    val = ((int(object_type) & 0x3FF) << 22) | (int(instance) & 0x3FFFFF)
    return struct.pack("!I", val)


def bacnet_decode_object_id(data: bytes) -> Tuple[int, int]:
    """Decode 4-byte BACnet Object Identifier -> (object_type, instance)."""
    if len(data) != 4:
        raise ValueError(f"BACnet ObjectIdentifier requires 4 bytes, got {len(data)}")
    val = struct.unpack("!I", data)[0]
    return (val >> 22) & 0x3FF, val & 0x3FFFFF


def bacnet_object_type_name(object_type: int) -> str:
    return BACNET_OBJECT_TYPE_NAMES.get(int(object_type), f"T{int(object_type)}")


def bacnet_parse_object_ref(spec: str) -> Tuple[int, int]:
    """Parse 'AI:0', 'AV:1', 'analog-input:2', or '0:5' -> (object_type, instance)."""
    raw = (spec or "").strip()
    if ":" not in raw:
        raise ValueError(f"Invalid BACnet point '{spec}' (expected TYPE:INSTANCE, e.g. AI:0)")
    left, right = raw.split(":", 1)
    key = left.strip().upper()
    if key.isdigit():
        obj_type = int(key)
    elif key in BACNET_OBJECT_TYPES:
        obj_type = BACNET_OBJECT_TYPES[key]
    elif key in BACNET_OBJECT_LONG_ALIASES:
        obj_type = BACNET_OBJECT_LONG_ALIASES[key]
    else:
        raise ValueError(f"Unknown BACnet object type '{left}' (use AI/AO/AV/BI/BO/BV/DEV/MSI/MSO/MSV)")
    instance = int(right.strip())
    if not (0 <= instance <= 0x3FFFFF):
        raise ValueError(f"BACnet instance out of range: {instance}")
    return obj_type, instance


def parse_bacnet_points_spec(spec: str) -> List[Tuple[int, int]]:
    """Parse comma-separated BACnet points like 'AI:0, AI:1, AV:0, BI:0'."""
    points: List[Tuple[int, int]] = []
    for part in (spec or "").replace(";", ",").split(","):
        token = part.strip()
        if not token:
            continue
        points.append(bacnet_parse_object_ref(token))
    if not points:
        raise ValueError("No BACnet points specified (e.g. AI:0, AV:0, BI:0)")
    return points


def _bac_encode_uint_bytes(value: int) -> bytes:
    n = max(0, int(value))
    if n == 0:
        return b"\x00"
    length = (n.bit_length() + 7) // 8
    return n.to_bytes(length, "big")


def _bac_encode_sint_bytes(value: int) -> bytes:
    n = int(value)
    for length in (1, 2, 3, 4):
        low = -(1 << (length * 8 - 1))
        high = (1 << (length * 8 - 1)) - 1
        if low <= n <= high:
            return n.to_bytes(length, "big", signed=True)
    return n.to_bytes(8, "big", signed=True)


def _bac_encode_tag_header(tag_num: int, is_context: bool, length: int) -> bytes:
    """Encode BACnet ASN.1 tag header with extended tag/length if needed."""
    cls_bit = 0x08 if is_context else 0x00
    ext_tag = b""
    if tag_num < 15:
        t_nibble = tag_num << 4
    else:
        t_nibble = 0xF0
        ext_tag = bytes([tag_num & 0xFF])

    ext_len = b""
    if length < 5:
        l_nibble = length
    elif length <= 253:
        l_nibble = 5
        ext_len = bytes([length])
    elif length <= 65535:
        l_nibble = 5
        ext_len = bytes([254]) + struct.pack("!H", length)
    else:
        l_nibble = 5
        ext_len = bytes([255]) + struct.pack("!I", length)

    return bytes([t_nibble | cls_bit | l_nibble]) + ext_tag + ext_len


def _bac_encode_context_uint(tag_num: int, value: int) -> bytes:
    raw = _bac_encode_uint_bytes(value)
    return _bac_encode_tag_header(tag_num, True, len(raw)) + raw


def _bac_encode_context_object_id(tag_num: int, obj_type: int, instance: int) -> bytes:
    raw = bacnet_encode_object_id(obj_type, instance)
    return _bac_encode_tag_header(tag_num, True, 4) + raw


def _bac_encode_opening_tag(tag_num: int) -> bytes:
    if tag_num < 15:
        return bytes([(tag_num << 4) | 0x0E])
    return bytes([0xFE, tag_num & 0xFF])


def _bac_encode_closing_tag(tag_num: int) -> bytes:
    if tag_num < 15:
        return bytes([(tag_num << 4) | 0x0F])
    return bytes([0xFF, tag_num & 0xFF])


def bacnet_encode_app_value(value: Any, value_type: str = "auto") -> bytes:
    """Encode a Python value as a BACnet Application-tagged primitive."""
    vt = (value_type or "auto").strip().lower()
    if vt == "null" or value is None or (isinstance(value, str) and value.strip().lower() == "null"):
        return b"\x00"  # App tag 0 (Null), len 0

    if vt == "bool" or (vt == "auto" and isinstance(value, bool)):
        bval = bool(value) if not isinstance(value, str) else value.strip().lower() in ("1", "true", "on", "active", "yes")
        return bytes([0x11 if bval else 0x10])

    if vt in ("enum", "enumerated"):
        ival = int(float(value)) if not isinstance(value, bool) else (1 if value else 0)
        raw = _bac_encode_uint_bytes(ival)
        return _bac_encode_tag_header(9, False, len(raw)) + raw

    if vt in ("uint", "unsigned"):
        ival = int(float(value))
        raw = _bac_encode_uint_bytes(ival)
        return _bac_encode_tag_header(2, False, len(raw)) + raw

    if vt in ("int", "sint", "signed"):
        ival = int(float(value))
        raw = _bac_encode_sint_bytes(ival)
        return _bac_encode_tag_header(3, False, len(raw)) + raw

    if vt in ("real", "float") or (vt == "auto" and isinstance(value, float)):
        raw = struct.pack("!f", float(value))
        return _bac_encode_tag_header(4, False, 4) + raw

    if vt == "double":
        raw = struct.pack("!d", float(value))
        return _bac_encode_tag_header(5, False, 8) + raw

    if vt in ("oid", "object_id") or (
        vt == "auto" and isinstance(value, tuple) and len(value) == 2 and all(isinstance(x, int) for x in value)
    ):
        raw = bacnet_encode_object_id(int(value[0]), int(value[1]))
        return _bac_encode_tag_header(12, False, 4) + raw

    if vt == "bitstring":
        # value as iterable of bools/ints, e.g. [0,0,0,0] for status-flags
        bits = list(value) if isinstance(value, (list, tuple)) else [0, 0, 0, 0]
        unused = (8 - (len(bits) % 8)) % 8
        byte_val = 0
        out = bytearray([unused])
        for idx, bit in enumerate(bits):
            if bit:
                byte_val |= 1 << (7 - (idx % 8))
            if (idx % 8) == 7:
                out.append(byte_val)
                byte_val = 0
        if len(bits) % 8 != 0 or not bits:
            out.append(byte_val)
        return _bac_encode_tag_header(8, False, len(out)) + bytes(out)

    if vt == "auto" and isinstance(value, int):
        if value >= 0:
            raw = _bac_encode_uint_bytes(value)
            return _bac_encode_tag_header(2, False, len(raw)) + raw
        raw = _bac_encode_sint_bytes(value)
        return _bac_encode_tag_header(3, False, len(raw)) + raw

    # Character String (UTF-8 charset byte 0x00)
    text = str(value).encode("utf-8", errors="replace")
    payload = b"\x00" + text
    return _bac_encode_tag_header(7, False, len(payload)) + payload


def _bac_decode_tag(data: bytes, offset: int) -> Tuple[int, bool, str, bytes, int]:
    """Decode one BACnet tag at offset.

    Returns (tag_num, is_context, kind, payload_bytes, next_offset)
    where kind is 'value', 'open', or 'close'.
    """
    if offset >= len(data):
        raise ValueError("Unexpected end of BACnet APDU")
    b0 = data[offset]
    offset += 1
    tag_num = (b0 >> 4) & 0x0F
    is_context = bool(b0 & 0x08)
    lvt = b0 & 0x07

    if tag_num == 15:
        if offset >= len(data):
            raise ValueError("Truncated extended BACnet tag")
        tag_num = data[offset]
        offset += 1

    if is_context and lvt == 6:
        return tag_num, True, "open", b"", offset
    if is_context and lvt == 7:
        return tag_num, True, "close", b"", offset

    # Application Boolean encodes its boolean value directly in LVT (0 or 1)
    if (not is_context) and tag_num == 1:
        return tag_num, False, "value", bytes([1 if lvt else 0]), offset

    if lvt < 5:
        length = lvt
    else:
        if offset >= len(data):
            raise ValueError("Truncated extended BACnet length")
        l1 = data[offset]
        offset += 1
        if l1 < 254:
            length = l1
        elif l1 == 254:
            if offset + 2 > len(data):
                raise ValueError("Truncated 16-bit BACnet length")
            length = struct.unpack("!H", data[offset : offset + 2])[0]
            offset += 2
        else:
            if offset + 4 > len(data):
                raise ValueError("Truncated 32-bit BACnet length")
            length = struct.unpack("!I", data[offset : offset + 4])[0]
            offset += 4

    if offset + length > len(data):
        raise ValueError("Truncated BACnet tag value")
    payload = data[offset : offset + length]
    return tag_num, is_context, "value", payload, offset + length


def _bac_decode_app_value(tag_num: int, payload: bytes) -> Any:
    """Decode BACnet application-tagged value bytes into Python object."""
    if tag_num == 0:  # Null
        return None
    if tag_num == 1:  # Boolean
        return bool(payload[0]) if payload else False
    if tag_num == 2:  # Unsigned Integer
        return int.from_bytes(payload, "big") if payload else 0
    if tag_num == 3:  # Signed Integer
        return int.from_bytes(payload, "big", signed=True) if payload else 0
    if tag_num == 4:  # Real (IEEE 754 float32)
        if len(payload) == 4:
            return round(struct.unpack("!f", payload)[0], 4)
        return 0.0
    if tag_num == 5:  # Double (IEEE 754 float64)
        if len(payload) == 8:
            return round(struct.unpack("!d", payload)[0], 6)
        return 0.0
    if tag_num == 6:  # Octet String
        return payload.hex()
    if tag_num == 7:  # Character String
        if not payload:
            return ""
        charset = payload[0]
        raw = payload[1:]
        if charset == 0:
            return raw.decode("utf-8", errors="replace")
        if charset == 4:
            return raw.decode("utf-16-be", errors="replace")
        return raw.decode("latin-1", errors="replace")
    if tag_num == 8:  # Bit String
        if not payload:
            return ""
        unused = payload[0]
        bits: List[str] = []
        for b in payload[1:]:
            for shift in range(7, -1, -1):
                bits.append("1" if (b & (1 << shift)) else "0")
        if unused > 0 and unused <= len(bits):
            bits = bits[:-unused]
        return "".join(bits)
    if tag_num == 9:  # Enumerated
        return int.from_bytes(payload, "big") if payload else 0
    if tag_num == 12:  # Object Identifier
        if len(payload) == 4:
            ot, inst = bacnet_decode_object_id(payload)
            return (ot, inst)
        return payload.hex()
    return payload.hex()


# =============================================================================
# BVLC / NPDU / APDU Frame Builders & Parsers
# =============================================================================


def _bac_wrap_bvlc_npdu(apdu: bytes, broadcast: bool = False, expecting_reply: bool = False) -> bytes:
    """Wrap APDU in NPDU + BVLC header."""
    if broadcast:
        # Global broadcast DNET=0xFFFF, DLEN=0, hop_count=255
        npdu = b"\x01\x20\xff\xff\x00\xff"
        bvlc_func = BACNET_BVLC_ORIGINAL_BROADCAST
    else:
        ctrl = 0x04 if expecting_reply else 0x00
        npdu = bytes([0x01, ctrl])
        bvlc_func = BACNET_BVLC_ORIGINAL_UNICAST
    total_len = 4 + len(npdu) + len(apdu)
    bvlc = struct.pack("!BBH", BACNET_BVLC_TYPE, bvlc_func, total_len)
    return bvlc + npdu + apdu


def _bac_unwrap_bvlc_npdu(packet: bytes) -> Optional[bytes]:
    """Strip BVLC + NPDU layers and return raw APDU bytes (or None if not APDU)."""
    if len(packet) < 6 or packet[0] != BACNET_BVLC_TYPE:
        return None
    bvlc_func = packet[1]
    bvlc_len = struct.unpack("!H", packet[2:4])[0]
    if bvlc_len > len(packet):
        return None
    offset = 4
    if bvlc_func == 0x04:
        # Forwarded-NPDU has 6-byte originating IP:port
        offset += 6
    elif bvlc_func not in (BACNET_BVLC_ORIGINAL_UNICAST, BACNET_BVLC_ORIGINAL_BROADCAST):
        return None

    if offset + 2 > bvlc_len:
        return None
    npdu_ver = packet[offset]
    npdu_ctrl = packet[offset + 1]
    if npdu_ver != 0x01:
        return None
    offset += 2

    # Bit 7 = network layer message (not APDU)
    if npdu_ctrl & 0x80:
        return None
    # Bit 5 = DNET/DLEN/DADR present
    has_dnet = bool(npdu_ctrl & 0x20)
    if has_dnet:
        if offset + 3 > bvlc_len:
            return None
        dlen = packet[offset + 2]
        offset += 3 + dlen
    # Bit 3 = SNET/SLEN/SADR present
    if npdu_ctrl & 0x08:
        if offset + 3 > bvlc_len:
            return None
        slen = packet[offset + 2]
        offset += 3 + slen
    if has_dnet:
        # Hop count byte
        offset += 1

    if offset >= bvlc_len:
        return None
    return packet[offset:bvlc_len]


def bacnet_build_who_is(
    low_limit: Optional[int] = None,
    high_limit: Optional[int] = None,
    broadcast: bool = True,
) -> bytes:
    """Build BACnet/IP Who-Is frame."""
    apdu = bytearray([0x10, 0x08])  # Unconfirmed-REQ, Who-Is
    if low_limit is not None and high_limit is not None:
        apdu += _bac_encode_context_uint(0, int(low_limit))
        apdu += _bac_encode_context_uint(1, int(high_limit))
    return _bac_wrap_bvlc_npdu(bytes(apdu), broadcast=broadcast, expecting_reply=False)


def bacnet_build_i_am(
    device_id: int,
    max_apdu: int = 1476,
    segmentation: int = 3,
    vendor_id: int = 555,
    broadcast: bool = False,
) -> bytes:
    """Build BACnet/IP I-Am frame."""
    apdu = bytearray([0x10, 0x00])  # Unconfirmed-REQ, I-Am
    apdu += bacnet_encode_app_value((8, int(device_id)), "oid")
    apdu += bacnet_encode_app_value(int(max_apdu), "uint")
    apdu += bacnet_encode_app_value(int(segmentation), "enum")
    apdu += bacnet_encode_app_value(int(vendor_id), "uint")
    return _bac_wrap_bvlc_npdu(bytes(apdu), broadcast=broadcast, expecting_reply=False)


def bacnet_parse_i_am(packet: bytes) -> Optional[Dict[str, int]]:
    """Parse an I-Am UDP packet -> dict(device_id, max_apdu, segmentation, vendor_id)."""
    apdu = _bac_unwrap_bvlc_npdu(packet)
    if not apdu or len(apdu) < 4:
        return None
    if (apdu[0] & 0xF0) != 0x10 or apdu[1] != 0x00:
        return None
    try:
        off = 2
        t1, c1, _, p1, off = _bac_decode_tag(apdu, off)
        t2, c2, _, p2, off = _bac_decode_tag(apdu, off)
        t3, c3, _, p3, off = _bac_decode_tag(apdu, off)
        t4, c4, _, p4, off = _bac_decode_tag(apdu, off)
        if c1 or t1 != 12 or len(p1) != 4:
            return None
        obj_type, dev_id = bacnet_decode_object_id(p1)
        if obj_type != 8:
            return None
        return {
            "device_id": dev_id,
            "max_apdu": int(_bac_decode_app_value(t2, p2)),
            "segmentation": int(_bac_decode_app_value(t3, p3)),
            "vendor_id": int(_bac_decode_app_value(t4, p4)),
        }
    except Exception:
        return None


def bacnet_build_read_property(
    object_type: int,
    instance: int,
    property_id: int = 85,
    invoke_id: int = 1,
    array_index: Optional[int] = None,
) -> bytes:
    """Build BACnet/IP Confirmed ReadProperty request."""
    apdu = bytearray([0x00, 0x05, int(invoke_id) & 0xFF, 0x0C])
    apdu += _bac_encode_context_object_id(0, object_type, instance)
    apdu += _bac_encode_context_uint(1, property_id)
    if array_index is not None:
        apdu += _bac_encode_context_uint(2, int(array_index))
    return _bac_wrap_bvlc_npdu(bytes(apdu), broadcast=False, expecting_reply=True)


def bacnet_build_write_property(
    object_type: int,
    instance: int,
    value: Any,
    property_id: int = 85,
    value_type: str = "auto",
    priority: Optional[int] = None,
    invoke_id: int = 1,
    array_index: Optional[int] = None,
) -> bytes:
    """Build BACnet/IP Confirmed WriteProperty request (supports priority 1..16 and Null relinquish)."""
    apdu = bytearray([0x00, 0x05, int(invoke_id) & 0xFF, 0x0F])
    apdu += _bac_encode_context_object_id(0, object_type, instance)
    apdu += _bac_encode_context_uint(1, property_id)
    if array_index is not None:
        apdu += _bac_encode_context_uint(2, int(array_index))
    apdu += _bac_encode_opening_tag(3)
    apdu += bacnet_encode_app_value(value, value_type)
    apdu += _bac_encode_closing_tag(3)
    if priority is not None:
        prio = max(1, min(16, int(priority)))
        apdu += _bac_encode_context_uint(4, prio)
    return _bac_wrap_bvlc_npdu(bytes(apdu), broadcast=False, expecting_reply=True)


def bacnet_parse_apdu_reply(packet: bytes, expected_invoke_id: Optional[int] = None) -> Tuple[bool, Any, Optional[str]]:
    """Parse Complex-ACK, Simple-ACK, Error, Reject, or Abort APDU.

    Returns (ok, value, error_str).
    """
    apdu = _bac_unwrap_bvlc_npdu(packet)
    if not apdu or len(apdu) < 3:
        return False, None, "Invalid or truncated BACnet/IP frame"

    pdu_type = (apdu[0] >> 4) & 0x0F
    invoke_id = apdu[1]
    if expected_invoke_id is not None and invoke_id != (expected_invoke_id & 0xFF):
        return False, None, f"Mismatched invoke_id ({invoke_id} != {expected_invoke_id & 0xFF})"

    if pdu_type == 2:  # Simple-ACK
        return True, True, None

    if pdu_type == 3:  # Complex-ACK
        if len(apdu) < 4:
            return False, None, "Truncated Complex-ACK"
        off = 3  # skip pdu_type, invoke_id, service_choice
        values: List[Any] = []
        in_value_block = False
        while off < len(apdu):
            tag_num, is_ctx, kind, payload, off = _bac_decode_tag(apdu, off)
            if is_ctx and tag_num == 3 and kind == "open":
                in_value_block = True
                continue
            if is_ctx and tag_num == 3 and kind == "close":
                in_value_block = False
                continue
            if in_value_block and not is_ctx and kind == "value":
                values.append(_bac_decode_app_value(tag_num, payload))
        if len(values) == 1:
            return True, values[0], None
        return True, values, None

    if pdu_type == 5:  # Error-PDU
        try:
            off = 3
            t1, _, _, p1, off = _bac_decode_tag(apdu, off)
            t2, _, _, p2, off = _bac_decode_tag(apdu, off)
            ecls = int(_bac_decode_app_value(t1, p1))
            ecode = int(_bac_decode_app_value(t2, p2))
            cls_name = BACNET_ERROR_CLASSES.get(ecls, str(ecls))
            code_name = BACNET_ERROR_CODES.get(ecode, str(ecode))
            return False, None, f"BACnet Error: {cls_name}/{code_name}"
        except Exception:
            return False, None, "BACnet Error-PDU"

    if pdu_type == 6:  # Reject
        reason = apdu[2] if len(apdu) > 2 else 0
        return False, None, f"BACnet Reject (reason={reason})"

    if pdu_type == 7:  # Abort
        reason = apdu[2] if len(apdu) > 2 else 0
        return False, None, f"BACnet Abort (reason={reason})"

    return False, None, f"Unexpected BACnet PDU type {pdu_type}"


# =============================================================================
# BACnet/IP Client Operations (Discovery, ReadProperty, WriteProperty, Poller)
# =============================================================================


def _bac_udp_exchange(
    ip: str,
    port: int,
    frame: bytes,
    timeout_sec: float = 1.5,
    expected_invoke_id: Optional[int] = None,
) -> Tuple[bool, Any, Optional[str], float]:
    t0 = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(max(0.15, float(timeout_sec)))
        sock.sendto(frame, (ip, int(port)))
        deadline = time.monotonic() + max(0.15, float(timeout_sec))
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return False, None, "Timeout waiting for BACnet reply", (time.perf_counter() - t0) * 1000.0
            sock.settimeout(rem)
            try:
                data, _ = sock.recvfrom(4096)
            except socket.timeout:
                return False, None, "Timeout waiting for BACnet reply", (time.perf_counter() - t0) * 1000.0
            ok, val, err = bacnet_parse_apdu_reply(data, expected_invoke_id=expected_invoke_id)
            if err and "Mismatched invoke_id" in err:
                continue
            rtt = round((time.perf_counter() - t0) * 1000.0, 2)
            return ok, val, err, rtt
    except Exception as exc:
        rtt = round((time.perf_counter() - t0) * 1000.0, 2)
        return False, None, str(exc), rtt
    finally:
        try:
            sock.close()
        except Exception:
            pass


def bacnet_read_property(
    ip: str,
    object_type: int,
    instance: int,
    property_id: int = 85,
    port: int = BACNET_DEFAULT_PORT,
    timeout_sec: float = 1.5,
    array_index: Optional[int] = None,
    invoke_id: int = 1,
) -> Tuple[bool, Any, Optional[str], float]:
    """Read a single BACnet property from a device."""
    frame = bacnet_build_read_property(
        object_type=object_type,
        instance=instance,
        property_id=property_id,
        invoke_id=invoke_id,
        array_index=array_index,
    )
    return _bac_udp_exchange(ip, port, frame, timeout_sec=timeout_sec, expected_invoke_id=invoke_id)


def bacnet_write_property(
    ip: str,
    object_type: int,
    instance: int,
    value: Any,
    property_id: int = 85,
    value_type: str = "auto",
    priority: Optional[int] = None,
    port: int = BACNET_DEFAULT_PORT,
    timeout_sec: float = 1.5,
    invoke_id: int = 2,
) -> Tuple[bool, Optional[str], float]:
    """Write a BACnet property (supports priority 1..16 and Null relinquish)."""
    # Auto-pick Enumerated for Binary objects (BI/BO/BV) unless explicit null
    vt = value_type
    if vt == "auto" and object_type in (3, 4, 5) and value is not None:
        if isinstance(value, str) and value.strip().lower() == "null":
            vt = "null"
        else:
            vt = "enum"
    elif vt == "auto" and object_type in (0, 1, 2) and value is not None:
        if isinstance(value, str) and value.strip().lower() == "null":
            vt = "null"
        else:
            vt = "real"
    frame = bacnet_build_write_property(
        object_type=object_type,
        instance=instance,
        value=value,
        property_id=property_id,
        value_type=vt,
        priority=priority,
        invoke_id=invoke_id,
    )
    ok, _, err, rtt = _bac_udp_exchange(ip, port, frame, timeout_sec=timeout_sec, expected_invoke_id=invoke_id)
    return ok, err, rtt


def bacnet_read_object_list(
    ip: str,
    device_id: int,
    port: int = BACNET_DEFAULT_PORT,
    timeout_sec: float = 1.5,
    max_objects: int = 64,
    read_values: bool = True,
) -> Tuple[List[BacnetObjectPoint], Optional[str]]:
    """Read a BACnet device's object-list and optionally fetch object-name & present-value."""
    ok, raw_list, err, _ = bacnet_read_property(
        ip, 8, int(device_id), property_id=76, port=port, timeout_sec=timeout_sec, invoke_id=10
    )
    oids: List[Tuple[int, int]] = []
    if ok and isinstance(raw_list, list):
        for item in raw_list:
            if isinstance(item, tuple) and len(item) == 2:
                oids.append((int(item[0]), int(item[1])))
    elif ok and isinstance(raw_list, tuple) and len(raw_list) == 2:
        oids.append((int(raw_list[0]), int(raw_list[1])))
    else:
        # Fallback: try reading array_index=0 (count), then index 1..N
        ok0, count_val, err0, _ = bacnet_read_property(
            ip, 8, int(device_id), property_id=76, port=port, timeout_sec=timeout_sec, array_index=0, invoke_id=11
        )
        if not ok0 or not isinstance(count_val, int):
            return [], err or err0 or "Failed to read object-list"
        for idx in range(1, min(count_val, max_objects) + 1):
            oki, item, _, _ = bacnet_read_property(
                ip, 8, int(device_id), property_id=76, port=port, timeout_sec=timeout_sec, array_index=idx, invoke_id=(11 + idx) & 0xFF
            )
            if oki and isinstance(item, tuple) and len(item) == 2:
                oids.append((int(item[0]), int(item[1])))

    points: List[BacnetObjectPoint] = []
    inv = 20
    for ot, inst in oids[:max_objects]:
        pt = BacnetObjectPoint(
            object_type=ot,
            object_type_name=bacnet_object_type_name(ot),
            instance=inst,
        )
        if read_values:
            inv = (inv + 1) & 0xFF
            ok_n, name_v, _, _ = bacnet_read_property(ip, ot, inst, property_id=77, port=port, timeout_sec=min(timeout_sec, 0.8), invoke_id=inv)
            if ok_n and name_v is not None:
                pt.object_name = str(name_v)
            if ot != 8:
                inv = (inv + 1) & 0xFF
                ok_v, val_v, _, _ = bacnet_read_property(ip, ot, inst, property_id=85, port=port, timeout_sec=min(timeout_sec, 0.8), invoke_id=inv)
                if ok_v:
                    pt.present_value = val_v
                inv = (inv + 1) & 0xFF
                ok_u, unit_v, _, _ = bacnet_read_property(ip, ot, inst, property_id=117, port=port, timeout_sec=min(timeout_sec, 0.6), invoke_id=inv)
                if ok_u and isinstance(unit_v, int):
                    pt.units = BACNET_UNITS.get(unit_v, str(unit_v))
        points.append(pt)
    return points, None


def discover_bacnet_devices(
    target: str = "255.255.255.255",
    port: int = BACNET_DEFAULT_PORT,
    timeout_sec: float = 2.0,
    low_limit: Optional[int] = None,
    high_limit: Optional[int] = None,
    enrich: bool = True,
    stop_event: Optional[threading.Event] = None,
    on_device: Optional[Callable[[BacnetDeviceEntry], None]] = None,
) -> BacnetScanResult:
    """Discover BACnet/IP devices via Who-Is (broadcast or unicast IP/range) -> I-Am."""
    t0 = time.perf_counter()
    raw_target = (target or "255.255.255.255").strip()
    is_broadcast = raw_target.lower() in ("broadcast", "255.255.255.255", "*") or raw_target.endswith(".255")

    result = BacnetScanResult(
        target=raw_target,
        port=int(port),
        low_limit=low_limit,
        high_limit=high_limit,
        scanned_at=_bac_now_iso(),
    )

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    seen: Dict[Tuple[str, int, int], BacnetDeviceEntry] = {}
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if is_broadcast:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            dest_ip = "255.255.255.255" if raw_target.lower() in ("broadcast", "*") else raw_target
            frame = bacnet_build_who_is(low_limit=low_limit, high_limit=high_limit, broadcast=True)
            sock.sendto(frame, (dest_ip, int(port)))
        else:
            targets = parse_target_spec(raw_target, max_hosts=256)
            frame = bacnet_build_who_is(low_limit=low_limit, high_limit=high_limit, broadcast=False)
            for ip in targets:
                if stop_event and stop_event.is_set():
                    break
                try:
                    sock.sendto(frame, (ip, int(port)))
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
            iam = bacnet_parse_i_am(data)
            if not iam:
                continue
            dev_id = iam["device_id"]
            if low_limit is not None and dev_id < low_limit:
                continue
            if high_limit is not None and dev_id > high_limit:
                continue
            key = (addr[0], addr[1], dev_id)
            if key in seen:
                continue
            vid = iam["vendor_id"]
            entry = BacnetDeviceEntry(
                ip=addr[0],
                port=addr[1],
                device_id=dev_id,
                max_apdu=iam["max_apdu"],
                segmentation=iam["segmentation"],
                vendor_id=vid,
                vendor_name=BACNET_VENDORS.get(vid, f"Vendor-{vid}"),
                rtt_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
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

    if enrich and result.devices and not (stop_event and stop_event.is_set()):
        for dev in result.devices:
            if stop_event and stop_event.is_set():
                break
            ok_n, val_n, _, _ = bacnet_read_property(dev.ip, 8, dev.device_id, 77, port=dev.port, timeout_sec=0.6, invoke_id=31)
            if ok_n and val_n is not None:
                dev.object_name = str(val_n)
            ok_m, val_m, _, _ = bacnet_read_property(dev.ip, 8, dev.device_id, 70, port=dev.port, timeout_sec=0.6, invoke_id=32)
            if ok_m and val_m is not None:
                dev.model_name = str(val_m)
            ok_v, val_v, _, _ = bacnet_read_property(dev.ip, 8, dev.device_id, 121, port=dev.port, timeout_sec=0.6, invoke_id=33)
            if ok_v and val_v is not None:
                dev.vendor_name = str(val_v)
            ok_f, val_f, _, _ = bacnet_read_property(dev.ip, 8, dev.device_id, 44, port=dev.port, timeout_sec=0.6, invoke_id=34)
            if ok_f and val_f is not None:
                dev.firmware = str(val_f)

    result.devices.sort(key=lambda d: (d.device_id, d.ip))
    result.elapsed_sec = round(time.perf_counter() - t0, 3)
    return result


def poll_bacnet_points(
    ip: str,
    points_spec: str,
    port: int = BACNET_DEFAULT_PORT,
    interval_sec: float = 1.0,
    count: int = 0,
    timeout_sec: float = 1.5,
    stop_event: Optional[threading.Event] = None,
    on_sample: Optional[Callable[[BacnetPollSample], None]] = None,
) -> BacnetPollResult:
    """Continuously (count=0) or finitely poll BACnet/IP present-value across points."""
    parsed = parse_bacnet_points_spec(points_spec)
    res = BacnetPollResult(
        ip=ip,
        port=int(port),
        points_spec=points_spec,
        count=int(count),
        interval_sec=float(interval_sec),
    )
    seq = 0
    inv = 1
    while True:
        if stop_event and stop_event.is_set():
            break
        if count > 0 and seq >= count:
            break
        seq += 1
        t0 = time.perf_counter()
        values: Dict[str, Any] = {}
        errors: List[str] = []
        for ot, inst in parsed:
            if stop_event and stop_event.is_set():
                break
            key = f"{bacnet_object_type_name(ot)}:{inst}"
            inv = (inv % 250) + 1
            ok, val, err, _ = bacnet_read_property(
                ip, ot, inst, property_id=85, port=int(port), timeout_sec=timeout_sec, invoke_id=inv
            )
            if ok:
                values[key] = val
            else:
                errors.append(f"{key}: {err or 'err'}")
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        sample = BacnetPollSample(
            seq=seq,
            timestamp=_bac_now_hms(),
            ok=len(values) > 0 and len(errors) == 0,
            rtt_ms=rtt_ms,
            values=values,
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
    return res


# =============================================================================
# Pure-Python BACnet/IP Device Simulator (Who-Is/I-Am, Read/WriteProperty, Priority)
# =============================================================================


class BacnetSimDevice:
    """In-process BACnet/IP virtual controller (UDP 47808 or ephemeral port)."""

    def __init__(
        self,
        bind_host: str = "0.0.0.0",
        port: int = BACNET_DEFAULT_PORT,
        device_id: int = 1234,
        device_name: str = "GBScanner-HVAC-Sim",
        pattern: str = "sine",
        update_interval_sec: float = 0.8,
        on_log: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        self.bind_host = bind_host
        self.port = int(port)
        self.bound_port = int(port)
        self.device_id = int(device_id)
        self.device_name = device_name
        self.pattern = pattern if pattern in BACNET_SIM_PATTERNS else "sine"
        self.update_interval_sec = max(0.2, float(update_interval_sec))
        self.on_log = on_log

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._rx_thread: Optional[threading.Thread] = None
        self._gen_thread: Optional[threading.Thread] = None
        self._running = False
        self._tick = 0
        self._req_count = 0
        self._who_is_count = 0
        self._read_count = 0
        self._write_count = 0
        self._logs: List[Dict[str, Any]] = []
        self._started_at: Optional[str] = None

        # Simulated HVAC/BMS objects keyed by (obj_type, instance)
        self._objects: Dict[Tuple[int, int], Dict[str, Any]] = {
            (0, 0): {"name": "Supply_Temp_C", "value": 22.5, "base": 22.5, "amp": 3.5, "units": 62, "writable": False, "vtype": "real"},
            (0, 1): {"name": "Return_Temp_C", "value": 24.0, "base": 24.0, "amp": 2.5, "units": 62, "writable": False, "vtype": "real"},
            (0, 2): {"name": "Duct_Pressure_Pa", "value": 180.0, "base": 180.0, "amp": 45.0, "units": 53, "writable": False, "vtype": "real"},
            (1, 0): {"name": "Damper_Cmd_Pct", "value": 50.0, "base": 50.0, "amp": 20.0, "units": 98, "writable": True, "vtype": "real", "priority": [None] * 16, "relinquish": 50.0},
            (2, 0): {"name": "Setpoint_Temp_C", "value": 21.0, "base": 21.0, "amp": 0.0, "units": 62, "writable": True, "vtype": "real", "priority": [None] * 16, "relinquish": 21.0},
            (2, 1): {"name": "Fan_Speed_Pct", "value": 65.0, "base": 65.0, "amp": 15.0, "units": 98, "writable": True, "vtype": "real", "priority": [None] * 16, "relinquish": 65.0},
            (3, 0): {"name": "Fan_Status", "value": 1, "base": 1, "amp": 0, "units": 95, "writable": False, "vtype": "enum"},
            (4, 0): {"name": "Chiller_Enable", "value": 1, "base": 1, "amp": 0, "units": 95, "writable": True, "vtype": "enum", "priority": [None] * 16, "relinquish": 1},
            (5, 0): {"name": "Alarm_Active", "value": 0, "base": 0, "amp": 0, "units": 95, "writable": True, "vtype": "enum", "priority": [None] * 16, "relinquish": 0},
        }

    @property
    def is_running(self) -> bool:
        return self._running

    def _effective_value(self, obj: Dict[str, Any]) -> Any:
        if obj.get("writable"):
            for pv in obj.get("priority", []):
                if pv is not None:
                    return pv
        return obj["value"]

    def _active_priority(self, obj: Dict[str, Any]) -> Optional[int]:
        if obj.get("writable"):
            for idx, pv in enumerate(obj.get("priority", []), start=1):
                if pv is not None:
                    return idx
        return None

    def set_pattern(self, pattern: str) -> None:
        if pattern in BACNET_SIM_PATTERNS:
            with self._lock:
                self.pattern = pattern

    def set_point_value(self, point_key: str, value: Any, priority: Optional[int] = None) -> bool:
        try:
            ot, inst = bacnet_parse_object_ref(point_key)
        except Exception:
            return False
        with self._lock:
            obj = self._objects.get((ot, inst))
            if not obj:
                return False
            is_null = value is None or (isinstance(value, str) and value.strip().lower() == "null")
            if obj.get("writable") and priority is not None:
                p_idx = max(1, min(16, int(priority))) - 1
                if is_null:
                    obj["priority"][p_idx] = None
                else:
                    obj["priority"][p_idx] = int(float(value)) if obj["vtype"] == "enum" else round(float(value), 3)
            elif not is_null:
                val = int(float(value)) if obj["vtype"] == "enum" else round(float(value), 3)
                obj["value"] = val
                obj["base"] = val
                if obj.get("writable"):
                    obj["relinquish"] = val
            return True

    def get_points_snapshot(self) -> List[Dict[str, Any]]:
        with self._lock:
            out: List[Dict[str, Any]] = []
            for (ot, inst), obj in self._objects.items():
                out.append(
                    {
                        "key": f"{bacnet_object_type_name(ot)}:{inst}",
                        "object_type": ot,
                        "instance": inst,
                        "name": obj["name"],
                        "value": self._effective_value(obj),
                        "units": BACNET_UNITS.get(obj["units"], ""),
                        "writable": bool(obj.get("writable")),
                        "active_priority": self._active_priority(obj),
                    }
                )
            return out

    def get_numeric_snapshot(self) -> Dict[str, float]:
        with self._lock:
            out: Dict[str, float] = {}
            for (ot, inst), obj in self._objects.items():
                val = self._effective_value(obj)
                if isinstance(val, (int, float)):
                    out[f"{bacnet_object_type_name(ot)}:{inst}"] = float(val)
            return out

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "running": self._running,
                "bind_host": self.bind_host,
                "port": self.bound_port,
                "device_id": self.device_id,
                "device_name": self.device_name,
                "pattern": self.pattern,
                "requests": self._req_count,
                "who_is": self._who_is_count,
                "reads": self._read_count,
                "writes": self._write_count,
                "started_at": self._started_at,
                "points": self.get_points_snapshot(),
            }

    def get_recent_logs(self, limit: int = 80) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._logs[-limit:])

    def _append_log(self, peer: str, service: str, detail: str, ok: bool = True) -> None:
        entry = {
            "seq": self._req_count,
            "timestamp": _bac_now_hms(),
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
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind_host, self.port))
        sock.settimeout(0.3)
        self._sock = sock
        self.bound_port = int(sock.getsockname()[1])
        self._running = True
        self._started_at = _bac_now_iso()
        self._rx_thread = threading.Thread(target=self._rx_loop, name="gb-bacnet-sim-rx", daemon=True)
        self._gen_thread = threading.Thread(target=self._gen_loop, name="gb-bacnet-sim-gen", daemon=True)
        self._rx_thread.start()
        self._gen_thread.start()

    def stop(self) -> None:
        self._running = False
        self._stop_event.set()
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        if self._rx_thread and self._rx_thread.is_alive():
            self._rx_thread.join(timeout=1.0)
        if self._gen_thread and self._gen_thread.is_alive():
            self._gen_thread.join(timeout=1.0)

    def _gen_loop(self) -> None:
        while not self._stop_event.is_set():
            with self._lock:
                self._tick += 1
                pat = self.pattern
                if pat != "static":
                    for idx, ((ot, _), obj) in enumerate(self._objects.items()):
                        if obj["vtype"] != "real" or obj.get("amp", 0.0) <= 0:
                            continue
                        if self._active_priority(obj) is not None:
                            continue  # overridden by BACnet WriteProperty priority
                        base = float(obj["base"])
                        amp = float(obj["amp"])
                        if pat == "sine":
                            val = base + amp * math.sin((self._tick * 0.25) + idx * 0.9)
                        elif pat == "increment":
                            val = base + ((self._tick * 0.5) % (amp * 2.0)) - amp
                        else:  # random
                            val = base + random.uniform(-amp, amp)
                        obj["value"] = round(val, 2)
            self._stop_event.wait(self.update_interval_sec)

    def _rx_loop(self) -> None:
        while not self._stop_event.is_set() and self._sock is not None:
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                reply = self._handle_packet(data, addr)
                if reply and self._sock is not None:
                    self._sock.sendto(reply, addr)
            except Exception:
                pass

    def _build_error(self, invoke_id: int, service: int, err_cls: int, err_code: int) -> bytes:
        apdu = bytearray([0x50, invoke_id & 0xFF, service & 0xFF])
        apdu += bacnet_encode_app_value(err_cls, "enum")
        apdu += bacnet_encode_app_value(err_code, "enum")
        return _bac_wrap_bvlc_npdu(bytes(apdu), broadcast=False, expecting_reply=False)

    def _build_read_ack(
        self,
        invoke_id: int,
        obj_type: int,
        instance: int,
        prop_id: int,
        encoded_values: bytes,
        array_index: Optional[int] = None,
    ) -> bytes:
        apdu = bytearray([0x30, invoke_id & 0xFF, 0x0C])
        apdu += _bac_encode_context_object_id(0, obj_type, instance)
        apdu += _bac_encode_context_uint(1, prop_id)
        if array_index is not None:
            apdu += _bac_encode_context_uint(2, array_index)
        apdu += _bac_encode_opening_tag(3)
        apdu += encoded_values
        apdu += _bac_encode_closing_tag(3)
        return _bac_wrap_bvlc_npdu(bytes(apdu), broadcast=False, expecting_reply=False)

    def _handle_packet(self, data: bytes, addr: Tuple[str, int]) -> Optional[bytes]:
        apdu = _bac_unwrap_bvlc_npdu(data)
        if not apdu or len(apdu) < 2:
            return None
        pdu_type = (apdu[0] >> 4) & 0x0F
        peer = f"{addr[0]}:{addr[1]}"

        # Unconfirmed-Request (Who-Is = 0x08)
        if pdu_type == 1 and apdu[1] == 0x08:
            low_lim: Optional[int] = None
            high_lim: Optional[int] = None
            off = 2
            while off < len(apdu):
                t, c, kind, p, off = _bac_decode_tag(apdu, off)
                if c and kind == "value":
                    if t == 0:
                        low_lim = int.from_bytes(p, "big")
                    elif t == 1:
                        high_lim = int.from_bytes(p, "big")
            if low_lim is not None and self.device_id < low_lim:
                return None
            if high_lim is not None and self.device_id > high_lim:
                return None
            with self._lock:
                self._req_count += 1
                self._who_is_count += 1
                self._append_log(peer, "Who-Is", f"Replied I-Am (Device {self.device_id})")
            return bacnet_build_i_am(self.device_id, max_apdu=1476, segmentation=3, vendor_id=555, broadcast=False)

        # Confirmed-Request (ReadProperty=0x0C, WriteProperty=0x0F)
        if pdu_type == 0 and len(apdu) >= 4:
            invoke_id = apdu[2]
            service = apdu[3]
            if service == 0x0C:
                return self._handle_read_property(apdu[4:], invoke_id, peer)
            if service == 0x0F:
                return self._handle_write_property(apdu[4:], invoke_id, peer)
        return None

    def _handle_read_property(self, body: bytes, invoke_id: int, peer: str) -> bytes:
        off = 0
        obj_type = -1
        instance = -1
        prop_id = -1
        arr_idx: Optional[int] = None
        while off < len(body):
            t, c, kind, p, off = _bac_decode_tag(body, off)
            if c and kind == "value":
                if t == 0 and len(p) == 4:
                    obj_type, instance = bacnet_decode_object_id(p)
                elif t == 1:
                    prop_id = int.from_bytes(p, "big")
                elif t == 2:
                    arr_idx = int.from_bytes(p, "big")

        with self._lock:
            self._req_count += 1
            self._read_count += 1
            ref = f"{bacnet_object_type_name(obj_type)}:{instance} prop={prop_id}"
            # Device object
            if obj_type == 8 and instance == self.device_id:
                if prop_id == 77:  # object-name
                    val_b = bacnet_encode_app_value(self.device_name, "string")
                elif prop_id == 70:  # model-name
                    val_b = bacnet_encode_app_value("GBScanner-BACnet-Sim", "string")
                elif prop_id == 121:  # vendor-name
                    val_b = bacnet_encode_app_value("GBScanner Virtual BMS", "string")
                elif prop_id == 120:  # vendor-identifier
                    val_b = bacnet_encode_app_value(555, "uint")
                elif prop_id == 44:  # firmware-revision
                    val_b = bacnet_encode_app_value("1.5.0", "string")
                elif prop_id == 62:  # max-apdu
                    val_b = bacnet_encode_app_value(1476, "uint")
                elif prop_id == 98:  # protocol-version
                    val_b = bacnet_encode_app_value(1, "uint")
                elif prop_id == 139:  # protocol-revision
                    val_b = bacnet_encode_app_value(14, "uint")
                elif prop_id == 76:  # object-list
                    all_oids = [(8, self.device_id)] + list(self._objects.keys())
                    if arr_idx is None:
                        val_b = b"".join(bacnet_encode_app_value(oid, "oid") for oid in all_oids)
                    elif arr_idx == 0:
                        val_b = bacnet_encode_app_value(len(all_oids), "uint")
                    elif 1 <= arr_idx <= len(all_oids):
                        val_b = bacnet_encode_app_value(all_oids[arr_idx - 1], "oid")
                    else:
                        self._append_log(peer, "ReadProperty", f"{ref} idx={arr_idx} -> invalid-array-index", ok=False)
                        return self._build_error(invoke_id, 0x0C, 2, 42)
                else:
                    self._append_log(peer, "ReadProperty", f"{ref} -> unknown-property", ok=False)
                    return self._build_error(invoke_id, 0x0C, 2, 32)
                self._append_log(peer, "ReadProperty", f"{ref} OK")
                return self._build_read_ack(invoke_id, obj_type, instance, prop_id, val_b, array_index=arr_idx)

            # Simulated point object
            obj = self._objects.get((obj_type, instance))
            if not obj:
                self._append_log(peer, "ReadProperty", f"{ref} -> unknown-object", ok=False)
                return self._build_error(invoke_id, 0x0C, 1, 31)

            if prop_id == 85:  # present-value
                val_b = bacnet_encode_app_value(self._effective_value(obj), obj["vtype"])
            elif prop_id == 77:  # object-name
                val_b = bacnet_encode_app_value(obj["name"], "string")
            elif prop_id == 117:  # units
                val_b = bacnet_encode_app_value(obj["units"], "enum")
            elif prop_id == 111:  # status-flags
                val_b = bacnet_encode_app_value([0, 0, 0, 0], "bitstring")
            elif prop_id == 79:  # object-type
                val_b = bacnet_encode_app_value(obj_type, "enum")
            elif prop_id == 75:  # object-identifier
                val_b = bacnet_encode_app_value((obj_type, instance), "oid")
            elif prop_id == 104 and obj.get("writable"):  # relinquish-default
                val_b = bacnet_encode_app_value(obj.get("relinquish", obj["base"]), obj["vtype"])
            elif prop_id == 87 and obj.get("writable"):  # priority-array
                prio_arr = obj.get("priority", [None] * 16)
                val_b = b"".join(
                    bacnet_encode_app_value(None, "null") if v is None else bacnet_encode_app_value(v, obj["vtype"])
                    for v in prio_arr
                )
            else:
                self._append_log(peer, "ReadProperty", f"{ref} -> unknown-property", ok=False)
                return self._build_error(invoke_id, 0x0C, 2, 32)

            self._append_log(peer, "ReadProperty", f"{ref} = {self._effective_value(obj)}")
            return self._build_read_ack(invoke_id, obj_type, instance, prop_id, val_b, array_index=arr_idx)

    def _handle_write_property(self, body: bytes, invoke_id: int, peer: str) -> bytes:
        off = 0
        obj_type = -1
        instance = -1
        prop_id = 85
        priority = 16
        in_val = False
        new_val: Any = None
        has_val = False

        while off < len(body):
            t, c, kind, p, off = _bac_decode_tag(body, off)
            if c and t == 3 and kind == "open":
                in_val = True
                continue
            if c and t == 3 and kind == "close":
                in_val = False
                continue
            if in_val and not c and kind == "value":
                new_val = _bac_decode_app_value(t, p)
                has_val = True
                continue
            if c and kind == "value":
                if t == 0 and len(p) == 4:
                    obj_type, instance = bacnet_decode_object_id(p)
                elif t == 1:
                    prop_id = int.from_bytes(p, "big")
                elif t == 4:
                    priority = max(1, min(16, int.from_bytes(p, "big")))

        with self._lock:
            self._req_count += 1
            self._write_count += 1
            ref = f"{bacnet_object_type_name(obj_type)}:{instance}"
            obj = self._objects.get((obj_type, instance))
            if not obj:
                self._append_log(peer, "WriteProperty", f"{ref} -> unknown-object", ok=False)
                return self._build_error(invoke_id, 0x0F, 1, 31)
            if prop_id != 85 or not obj.get("writable"):
                self._append_log(peer, "WriteProperty", f"{ref} -> write-access-denied", ok=False)
                return self._build_error(invoke_id, 0x0F, 2, 40)
            if not has_val:
                return self._build_error(invoke_id, 0x0F, 2, 44)

            if new_val is None:
                obj["priority"][priority - 1] = None
                self._append_log(peer, "WriteProperty", f"{ref} Relinquish @P{priority} -> {self._effective_value(obj)}")
            else:
                if obj["vtype"] == "enum":
                    obj["priority"][priority - 1] = int(bool(new_val)) if isinstance(new_val, bool) else int(float(new_val))
                else:
                    obj["priority"][priority - 1] = round(float(new_val), 3)
                self._append_log(peer, "WriteProperty", f"{ref} = {obj['priority'][priority - 1]} @P{priority}")

        # Simple-ACK
        apdu = bytes([0x20, invoke_id & 0xFF, 0x0F])
        return _bac_wrap_bvlc_npdu(apdu, broadcast=False, expecting_reply=False)


# =============================================================================
# Exporters (JSON / CSV / Markdown)
# =============================================================================


def export_bacnet_scan_json(result: BacnetScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def export_bacnet_scan_csv(result: BacnetScanResult) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ip", "port", "device_id", "object_name", "vendor_id", "vendor_name", "model_name", "firmware", "max_apdu", "rtt_ms"])
    for d in result.devices:
        w.writerow([d.ip, d.port, d.device_id, d.object_name, d.vendor_id, d.vendor_name, d.model_name, d.firmware, d.max_apdu, d.rtt_ms])
    return buf.getvalue()


def export_bacnet_scan_markdown(result: BacnetScanResult) -> str:
    lines = [
        f"# BACnet/IP Discovery Report (`{result.target}:{result.port}`)",
        "",
        f"- Scanned at: `{result.scanned_at}`",
        f"- Online devices: **{result.online_count}** (elapsed `{result.elapsed_sec}s`)",
        "",
        "| Device ID | IP:Port | Name | Vendor | Model | Firmware | RTT (ms) |",
        "|---:|---|---|---|---|---|---:|",
    ]
    for d in result.devices:
        lines.append(
            f"| {d.device_id} | {d.target} | {d.object_name or '-'} | {d.vendor_name} ({d.vendor_id}) | {d.model_name or '-'} | {d.firmware or '-'} | {d.rtt_ms if d.rtt_ms is not None else '-'} |"
        )
    return "\n".join(lines) + "\n"


def export_bacnet_poll_json(result: BacnetPollResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def export_bacnet_poll_csv(result: BacnetPollResult) -> str:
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


def export_bacnet_poll_markdown(result: BacnetPollResult) -> str:
    lines = [
        f"# BACnet/IP Poll Report (`{result.ip}:{result.port}`)",
        "",
        f"- Points: `{result.points_spec}`",
        f"- Samples: **{len(result.samples)}** (OK: {result.success_count}, Err: {result.error_count})",
        "",
        "| # | Time | OK | RTT (ms) | Values |",
        "|---:|---|---|---:|---|",
    ]
    for s in result.samples[-100:]:
        vals = ", ".join(f"{k}={v}" for k, v in s.values.items()) if s.values else (s.error or "-")
        lines.append(f"| {s.seq} | {s.timestamp} | {'OK' if s.ok else 'ERR'} | {s.rtt_ms if s.rtt_ms is not None else '-'} | {vals} |")
    return "\n".join(lines) + "\n"
