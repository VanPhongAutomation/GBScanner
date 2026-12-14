"""Zero-dependency Modbus TCP and Modbus RTU (COM/Serial) polling engine for GBScanner."""

from __future__ import annotations

import concurrent.futures
import csv
import glob
import ipaddress
import json
import math
import os
import random
import re
import select
import socket
import struct
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from . import __app_name__, __version__
from .models import (
    ModbusPollResult,
    ModbusPollSample,
    ModbusSlaveEntry,
    ModbusSlaveLogEntry,
    ModbusSlaveScanProgress,
    ModbusSlaveScanResult,
)
from .targets import parse_target_spec

MODBUS_FUNCTIONS: Dict[int, str] = {
    1: "Read Coils (0x01)",
    2: "Read Discrete Inputs (0x02)",
    3: "Read Holding Registers (0x03)",
    4: "Read Input Registers (0x04)",
}

MODBUS_ALL_FUNCTIONS: Dict[int, str] = {
    **MODBUS_FUNCTIONS,
    5: "Write Single Coil (0x05)",
    6: "Write Single Register (0x06)",
    15: "Write Multiple Coils (0x0F)",
    16: "Write Multiple Registers (0x10)",
}

MODBUS_SIM_PATTERNS: Tuple[str, ...] = ("static", "increment", "sine", "random", "ramp")
MODBUS_GATEWAY_OFFLINE_EXCEPTIONS: Tuple[int, ...] = (0x0A, 0x0B)

MODBUS_EXCEPTIONS: Dict[int, str] = {
    0x01: "Illegal Function",
    0x02: "Illegal Data Address",
    0x03: "Illegal Data Value",
    0x04: "Slave Device Failure",
    0x05: "Acknowledge",
    0x06: "Slave Device Busy",
    0x08: "Memory Parity Error",
    0x0A: "Gateway Path Unavailable",
    0x0B: "Gateway Target Device Failed to Respond",
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def to_signed_16(val: int) -> int:
    """Convert unsigned 16-bit register value (0..65535) to signed int16 (-32768..32767)."""
    val &= 0xFFFF
    return val - 0x10000 if val & 0x8000 else val


def validate_modbus_params(
    unit_id: int,
    function_code: int,
    address: int,
    quantity: int,
    *,
    is_rtu: bool = False,
) -> None:
    """Validate common Modbus read request parameters."""
    max_unit = 247 if is_rtu else 255
    if not (0 <= unit_id <= max_unit):
        raise ValueError(f"Unit/Slave ID must be between 0 and {max_unit} (got {unit_id}).")
    if function_code not in MODBUS_FUNCTIONS:
        raise ValueError(f"Unsupported Modbus function code {function_code}. Supported: 1, 2, 3, 4.")
    if not (0 <= address <= 65535):
        raise ValueError(f"Start address must be between 0 and 65535 (got {address}).")
    max_qty = 2000 if function_code in (1, 2) else 125
    if not (1 <= quantity <= max_qty):
        raise ValueError(
            f"Quantity for FC {function_code} must be between 1 and {max_qty} (got {quantity})."
        )


def modbus_crc16(data: bytes) -> int:
    """Compute standard Modbus RTU CRC-16 (polynomial 0xA001, init 0xFFFF)."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 0x0001:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc & 0xFFFF


def build_modbus_read_pdu(function_code: int, address: int, quantity: int) -> bytes:
    """Build a 5-byte Modbus Read PDU (FC 01..04)."""
    return struct.pack(">BHH", function_code, address, quantity)


def build_tcp_adu(transaction_id: int, unit_id: int, pdu: bytes) -> bytes:
    """Wrap a Modbus PDU with a 7-byte MBAP header for Modbus TCP."""
    length = 1 + len(pdu)
    mbap = struct.pack(">HHHB", transaction_id & 0xFFFF, 0, length, unit_id & 0xFF)
    return mbap + pdu


def build_rtu_adu(unit_id: int, pdu: bytes) -> bytes:
    """Wrap a Modbus PDU with Unit ID and little-endian CRC-16 for Modbus RTU."""
    body = struct.pack(">B", unit_id & 0xFF) + pdu
    crc = modbus_crc16(body)
    return body + struct.pack("<H", crc)


def verify_rtu_adu(frame: bytes) -> bool:
    """Verify minimum RTU frame length and trailing CRC-16."""
    if len(frame) < 4:
        return False
    expected = struct.unpack("<H", frame[-2:])[0]
    return modbus_crc16(frame[:-2]) == expected


def parse_modbus_read_pdu(
    pdu: bytes,
    expected_fc: int,
    quantity: int,
) -> Tuple[Optional[int], Optional[int], List[int], Optional[str]]:
    """
    Parse a Modbus read response PDU.

    Returns: (response_fc, exception_code, values, error_message)
    """
    if not pdu:
        return None, None, [], "Empty Modbus PDU received"

    fc = pdu[0]
    if fc == (expected_fc | 0x80):
        if len(pdu) < 2:
            return fc, None, [], "Truncated Modbus exception response"
        exc_code = pdu[1]
        exc_name = MODBUS_EXCEPTIONS.get(exc_code, f"Exception 0x{exc_code:02X}")
        return fc, exc_code, [], f"Modbus Exception 0x{exc_code:02X}: {exc_name}"

    if fc != expected_fc:
        return fc, None, [], f"Unexpected function code 0x{fc:02X} (expected 0x{expected_fc:02X})"

    if len(pdu) < 2:
        return fc, None, [], "Truncated Modbus response (missing byte count)"

    byte_count = pdu[1]
    payload = pdu[2:]
    if len(payload) < byte_count:
        return fc, None, [], f"Incomplete payload: got {len(payload)} bytes, expected {byte_count}"

    if expected_fc in (1, 2):
        expected_bytes = (quantity + 7) // 8
        if byte_count < expected_bytes:
            return fc, None, [], f"Invalid coil byte count {byte_count} (expected >= {expected_bytes})"
        bits: List[int] = []
        for idx in range(quantity):
            byte_val = payload[idx // 8]
            bits.append((byte_val >> (idx % 8)) & 0x01)
        return fc, None, bits, None

    expected_bytes = quantity * 2
    if byte_count != expected_bytes:
        return fc, None, [], f"Invalid register byte count {byte_count} (expected {expected_bytes})"
    regs = list(struct.unpack(f">{quantity}H", payload[:expected_bytes]))
    return fc, None, regs, None


def format_modbus_values(function_code: int, address: int, values: List[int], limit: int = 8) -> str:
    """Format polled coil or register values into a compact readable summary."""
    if not values:
        return "-"
    shown = values[:limit]
    if function_code in (1, 2):
        parts = [f"@{address + i}={'ON' if v else 'OFF'}" for i, v in enumerate(shown)]
    else:
        parts = [f"@{address + i}={v}(0x{v:04X})" for i, v in enumerate(shown)]
    if len(values) > limit:
        parts.append(f"+{len(values) - limit} more")
    return " ".join(parts)


# ---------------------------------------------------------------------------
# Cross-platform Zero-Dependency COM / Serial Port Discovery & Transport
# ---------------------------------------------------------------------------

def list_serial_ports() -> List[Dict[str, str]]:
    """
    Discover available serial / COM ports without external dependencies.

    Returns a list of dicts with keys: `port`, `description`, `kind`.
    """
    ports: List[Dict[str, str]] = []
    seen = set()

    if os.name == "nt":
        try:
            import winreg  # type: ignore

            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DEVICEMAP\SERIALCOMM") as key:
                idx = 0
                while True:
                    try:
                        dev_name, com_name, _ = winreg.EnumValue(key, idx)
                        idx += 1
                        com_str = str(com_name).strip()
                        if com_str and com_str not in seen:
                            seen.add(com_str)
                            ports.append(
                                {
                                    "port": com_str,
                                    "description": str(dev_name),
                                    "kind": "serial",
                                }
                            )
                    except OSError:
                        break
        except OSError:
            pass
        ports.sort(key=lambda p: (len(p["port"]), p["port"]))
        return ports

    if sys.platform == "darwin":
        for pat in ("/dev/cu.usb*", "/dev/cu.SLAB*", "/dev/cu.wch*", "/dev/cu.*"):
            for path in sorted(glob.glob(pat)):
                if "Bluetooth" in path or path in seen:
                    continue
                seen.add(path)
                ports.append({"port": path, "description": os.path.basename(path), "kind": "usb-serial" if "usb" in path.lower() else "serial"})
        return ports

    # Linux / POSIX
    by_id_map: Dict[str, str] = {}
    for link in sorted(glob.glob("/dev/serial/by-id/*")):
        try:
            target = os.path.realpath(link)
            by_id_map[target] = os.path.basename(link)
        except OSError:
            pass

    for pat, kind in (
        ("/dev/ttyUSB*", "usb-serial"),
        ("/dev/ttyACM*", "usb-cdc"),
        ("/dev/ttyAMA*", "uart"),
        ("/dev/ttyS*", "uart"),
    ):
        for path in sorted(glob.glob(pat)):
            if path in seen:
                continue
            name = os.path.basename(path)
            if pat == "/dev/ttyS*":
                sys_dev = f"/sys/class/tty/{name}/device"
                if not os.path.exists(sys_dev):
                    continue
                type_path = f"/sys/class/tty/{name}/type"
                try:
                    with open(type_path, "r", encoding="utf-8") as tf:
                        if tf.read().strip() == "0":
                            continue
                except OSError:
                    pass
            seen.add(path)
            desc = by_id_map.get(path, name)
            ports.append({"port": path, "description": desc, "kind": kind})

    return ports


class _PosixSerialTransport:
    """Pure-stdlib POSIX serial port transport using termios + select."""

    def __init__(
        self,
        port: str,
        baudrate: int = 9600,
        bytesize: int = 8,
        parity: str = "N",
        stopbits: int = 1,
    ) -> None:
        import termios

        self.port = port
        self.baudrate = baudrate
        self.bytesize = bytesize
        self.parity = parity.upper()
        self.stopbits = stopbits
        self._termios = termios
        self._fd: Optional[int] = None
        self._old_attrs = None
        self._open_and_configure()

    def _open_and_configure(self) -> None:
        t = self._termios
        fd = os.open(self.port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            attrs = t.tcgetattr(fd)
            self._old_attrs = attrs

            iflag, oflag, cflag, lflag, ispeed, ospeed, cc = attrs
            # Raw mode
            iflag &= ~(t.IGNBRK | t.BRKINT | t.PARMRK | t.ISTRIP | t.INLCR | t.IGNCR | t.ICRNL | t.IXON | t.IXOFF | t.IXANY)
            oflag &= ~t.OPOST
            lflag &= ~(t.ECHO | t.ECHONL | t.ICANON | t.ISIG | t.IEXTEN)

            cflag &= ~(t.CSIZE | t.PARENB | t.PARODD | t.CSTOPB)
            if hasattr(t, "CRTSCTS"):
                cflag &= ~t.CRTSCTS
            cflag |= t.CLOCAL | t.CREAD
            cflag |= t.CS7 if self.bytesize == 7 else t.CS8

            if self.parity == "E":
                cflag |= t.PARENB
            elif self.parity == "O":
                cflag |= t.PARENB | t.PARODD

            if self.stopbits == 2:
                cflag |= t.CSTOPB

            baud_const = getattr(t, f"B{self.baudrate}", None)
            if baud_const is None:
                raise ValueError(f"Unsupported POSIX baudrate: {self.baudrate}")

            if hasattr(t, "CBAUD"):
                cflag &= ~t.CBAUD
                cflag |= baud_const
            ispeed = baud_const
            ospeed = baud_const

            cc[t.VMIN] = 0
            cc[t.VTIME] = 0

            t.tcsetattr(fd, t.TCSANOW, [iflag, oflag, cflag, lflag, ispeed, ospeed, cc])
            t.tcflush(fd, t.TCIOFLUSH)
            self._fd = fd
        except Exception:
            os.close(fd)
            raise

    def exchange(self, adu: bytes, expected_len: int, timeout: float) -> bytes:
        if self._fd is None:
            raise OSError("Serial port is closed")
        t = self._termios
        t.tcflush(self._fd, t.TCIFLUSH)

        written = 0
        write_deadline = time.monotonic() + timeout
        while written < len(adu):
            rem = write_deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("Serial write timed out")
            _, writable, _ = select.select([], [self._fd], [], rem)
            if not writable:
                raise TimeoutError("Serial write timed out")
            n = os.write(self._fd, adu[written:])
            if n <= 0:
                raise OSError("Serial write failed")
            written += n

        # Inter-character gap for RTU frame termination (~3.5 char times, minimum 25ms)
        char_time = 11.0 / max(300, self.baudrate)
        inter_frame_gap = max(0.025, char_time * 4.5)
        deadline = time.monotonic() + timeout
        buf = bytearray()

        while True:
            now = time.monotonic()
            rem = deadline - now
            if rem <= 0:
                break
            wait = min(rem, inter_frame_gap) if buf else rem
            readable, _, _ = select.select([self._fd], [], [], wait)
            if not readable:
                if buf:
                    break
                continue
            try:
                chunk = os.read(self._fd, 512)
            except BlockingIOError:
                continue
            if not chunk:
                break
            buf.extend(chunk)

            # Fast completion check: exception frame (5 bytes) or expected normal frame
            if len(buf) >= 5 and (buf[1] & 0x80) and verify_rtu_adu(bytes(buf[:5])):
                return bytes(buf[:5])
            if len(buf) >= expected_len and verify_rtu_adu(bytes(buf[:expected_len])):
                return bytes(buf[:expected_len])

        return bytes(buf)

    def write_frame(self, adu: bytes, timeout: float = 1.0) -> None:
        if self._fd is None:
            raise OSError("Serial port is closed")
        written = 0
        deadline = time.monotonic() + max(0.05, timeout)
        while written < len(adu):
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("Serial write timed out")
            _, writable, _ = select.select([], [self._fd], [], rem)
            if not writable:
                raise TimeoutError("Serial write timed out")
            n = os.write(self._fd, adu[written:])
            if n <= 0:
                raise OSError("Serial write failed")
            written += n

    def read_frame(self, timeout: float = 0.25) -> bytes:
        if self._fd is None:
            raise OSError("Serial port is closed")
        char_time = 11.0 / max(300, self.baudrate)
        inter_frame_gap = max(0.025, char_time * 4.5)
        deadline = time.monotonic() + max(0.02, timeout)
        buf = bytearray()

        while True:
            now = time.monotonic()
            rem = deadline - now
            if rem <= 0:
                break
            wait = min(rem, inter_frame_gap) if buf else rem
            readable, _, _ = select.select([self._fd], [], [], wait)
            if not readable:
                if buf:
                    break
                continue
            try:
                chunk = os.read(self._fd, 512)
            except BlockingIOError:
                continue
            if not chunk:
                break
            buf.extend(chunk)
            exp_len = _expected_rtu_request_len(bytes(buf))
            if exp_len is not None and len(buf) >= exp_len and verify_rtu_adu(bytes(buf[:exp_len])):
                return bytes(buf[:exp_len])
        return bytes(buf)

    def close(self) -> None:
        if self._fd is not None:
            try:
                if self._old_attrs is not None:
                    self._termios.tcsetattr(self._fd, self._termios.TCSANOW, self._old_attrs)
            except Exception:
                pass
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None


class _WindowsSerialTransport:
    """Pure-stdlib Windows COM port transport via kernel32 Win32 API."""

    def __init__(
        self,
        port: str,
        baudrate: int = 9600,
        bytesize: int = 8,
        parity: str = "N",
        stopbits: int = 1,
    ) -> None:
        import ctypes
        from ctypes import wintypes

        self._ctypes = ctypes
        self._k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        self.port = port
        self.baudrate = baudrate
        self.bytesize = bytesize
        self.parity = parity.upper()
        self.stopbits = stopbits
        self._handle: Optional[int] = None

        class DCB(ctypes.Structure):
            _fields_ = [
                ("DCBlength", wintypes.DWORD),
                ("BaudRate", wintypes.DWORD),
                ("fBits", wintypes.DWORD),
                ("wReserved", wintypes.WORD),
                ("XonLim", wintypes.WORD),
                ("XoffLim", wintypes.WORD),
                ("ByteSize", wintypes.BYTE),
                ("Parity", wintypes.BYTE),
                ("StopBits", wintypes.BYTE),
                ("XonChar", ctypes.c_char),
                ("XoffChar", ctypes.c_char),
                ("ErrorChar", ctypes.c_char),
                ("EofChar", ctypes.c_char),
                ("EvtChar", ctypes.c_char),
                ("wReserved1", wintypes.WORD),
            ]

        class COMMTIMEOUTS(ctypes.Structure):
            _fields_ = [
                ("ReadIntervalTimeout", wintypes.DWORD),
                ("ReadTotalTimeoutMultiplier", wintypes.DWORD),
                ("ReadTotalTimeoutConstant", wintypes.DWORD),
                ("WriteTotalTimeoutMultiplier", wintypes.DWORD),
                ("WriteTotalTimeoutConstant", wintypes.DWORD),
            ]

        self._DCB = DCB
        self._COMMTIMEOUTS = COMMTIMEOUTS
        self._wintypes = wintypes
        self._open_and_configure()

    def _open_and_configure(self) -> None:
        ctypes = self._ctypes
        k32 = self._k32
        dev_path = self.port if self.port.startswith(r"\\.") else rf"\\.\{self.port}"
        GENERIC_READ = 0x80000000
        GENERIC_WRITE = 0x40000000
        OPEN_EXISTING = 3
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        handle = k32.CreateFileW(
            dev_path,
            GENERIC_READ | GENERIC_WRITE,
            0,
            None,
            OPEN_EXISTING,
            0,
            None,
        )
        if handle == INVALID_HANDLE_VALUE or handle == 0:
            raise ctypes.WinError()

        try:
            dcb = self._DCB()
            dcb.DCBlength = ctypes.sizeof(self._DCB)
            if not k32.GetCommState(handle, ctypes.byref(dcb)):
                raise ctypes.WinError()
            dcb.BaudRate = self.baudrate
            dcb.ByteSize = self.bytesize
            dcb.Parity = {"N": 0, "O": 1, "E": 2}.get(self.parity, 0)
            dcb.StopBits = 2 if self.stopbits == 2 else 0  # ONESTOPBIT=0, TWOSTOPBITS=2
            # fBinary=1 (bit 0), fParity=1 if parity != N (bit 1), DtrControl=1 (bits 4-5), RtsControl=1 (bits 12-13)
            dcb.fBits = (dcb.fBits & ~0x3FFF) | 0x0001 | (0x0002 if self.parity != "N" else 0) | (1 << 4) | (1 << 12)
            if not k32.SetCommState(handle, ctypes.byref(dcb)):
                raise ctypes.WinError()
            k32.PurgeComm(handle, 0x000F)
            self._handle = handle
        except Exception:
            k32.CloseHandle(handle)
            raise

    def exchange(self, adu: bytes, expected_len: int, timeout: float) -> bytes:
        if self._handle is None:
            raise OSError("COM port is closed")
        ctypes = self._ctypes
        k32 = self._k32
        timeout_ms = max(50, int(timeout * 1000))
        to = self._COMMTIMEOUTS(
            ReadIntervalTimeout=35,
            ReadTotalTimeoutMultiplier=0,
            ReadTotalTimeoutConstant=timeout_ms,
            WriteTotalTimeoutMultiplier=0,
            WriteTotalTimeoutConstant=timeout_ms,
        )
        k32.SetCommTimeouts(self._handle, ctypes.byref(to))
        k32.PurgeComm(self._handle, 0x000C)  # PURGE_TXCLEAR | PURGE_RXCLEAR

        written = self._wintypes.DWORD(0)
        tx_buf = ctypes.create_string_buffer(adu, len(adu))
        if not k32.WriteFile(self._handle, tx_buf, len(adu), ctypes.byref(written), None):
            raise ctypes.WinError()

        rx_size = max(expected_len + 16, 260)
        rx_buf = ctypes.create_string_buffer(rx_size)
        read_bytes = self._wintypes.DWORD(0)
        if not k32.ReadFile(self._handle, rx_buf, rx_size, ctypes.byref(read_bytes), None):
            raise ctypes.WinError()
        return rx_buf.raw[: read_bytes.value]

    def write_frame(self, adu: bytes, timeout: float = 1.0) -> None:
        if self._handle is None:
            raise OSError("COM port is closed")
        ctypes = self._ctypes
        k32 = self._k32
        timeout_ms = max(50, int(timeout * 1000))
        to = self._COMMTIMEOUTS(
            ReadIntervalTimeout=35,
            ReadTotalTimeoutMultiplier=0,
            ReadTotalTimeoutConstant=timeout_ms,
            WriteTotalTimeoutMultiplier=0,
            WriteTotalTimeoutConstant=timeout_ms,
        )
        k32.SetCommTimeouts(self._handle, ctypes.byref(to))
        written = self._wintypes.DWORD(0)
        tx_buf = ctypes.create_string_buffer(adu, len(adu))
        if not k32.WriteFile(self._handle, tx_buf, len(adu), ctypes.byref(written), None):
            raise ctypes.WinError()

    def read_frame(self, timeout: float = 0.25) -> bytes:
        if self._handle is None:
            raise OSError("COM port is closed")
        ctypes = self._ctypes
        k32 = self._k32
        char_ms = (11.0 / max(300, self.baudrate)) * 1000.0
        inter_ms = max(25, int(char_ms * 5.0))
        timeout_ms = max(30, int(timeout * 1000))
        to = self._COMMTIMEOUTS(
            ReadIntervalTimeout=inter_ms,
            ReadTotalTimeoutMultiplier=0,
            ReadTotalTimeoutConstant=timeout_ms,
            WriteTotalTimeoutMultiplier=0,
            WriteTotalTimeoutConstant=1000,
        )
        k32.SetCommTimeouts(self._handle, ctypes.byref(to))
        rx_buf = ctypes.create_string_buffer(260)
        read_bytes = self._wintypes.DWORD(0)
        if not k32.ReadFile(self._handle, rx_buf, 260, ctypes.byref(read_bytes), None):
            raise ctypes.WinError()
        return rx_buf.raw[: read_bytes.value]

    def close(self) -> None:
        if self._handle is not None:
            try:
                self._k32.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None


def open_serial_transport(
    com_port: str,
    baudrate: int = 9600,
    bytesize: int = 8,
    parity: str = "N",
    stopbits: int = 1,
) -> Any:
    """Open a cross-platform zero-dependency serial transport for Modbus RTU."""
    if os.name == "nt":
        return _WindowsSerialTransport(com_port, baudrate=baudrate, bytesize=bytesize, parity=parity, stopbits=stopbits)
    return _PosixSerialTransport(com_port, baudrate=baudrate, bytesize=bytesize, parity=parity, stopbits=stopbits)


# ---------------------------------------------------------------------------
# Socket & Polling Engines
# ---------------------------------------------------------------------------

def _recv_exact(sock: socket.socket, length: int) -> bytes:
    """Receive exactly `length` bytes from a connected socket before timeout."""
    chunks = bytearray()
    while len(chunks) < length:
        part = sock.recv(length - len(chunks))
        if not part:
            raise ConnectionError("Remote Modbus TCP peer closed connection")
        chunks.extend(part)
    return bytes(chunks)


def _run_poll_loop(
    result: ModbusPollResult,
    count: int,
    interval: float,
    exchange_fn: Callable[[int], Tuple[bytes, bytes, bytes, Optional[str]]],
    on_sample: Optional[Callable[[ModbusPollSample], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> ModbusPollResult:
    """
    Shared polling loop for both Modbus TCP and Modbus RTU.

    `exchange_fn(cycle)` returns `(tx_adu, rx_adu, response_pdu, transport_error)`.
    """
    cycle = 0
    try:
        while count == 0 or cycle < count:
            if cancel_event and cancel_event.is_set():
                break
            cycle += 1
            t0 = time.perf_counter()
            tx_adu = b""
            rx_adu = b""
            sample: ModbusPollSample

            try:
                tx_adu, rx_adu, resp_pdu, pre_err = exchange_fn(cycle)
                rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                if pre_err:
                    sample = ModbusPollSample(
                        cycle=cycle,
                        timestamp=_utc_now_iso(),
                        ok=False,
                        rtt_ms=rtt_ms,
                        raw_tx_hex=tx_adu.hex(" ") if tx_adu else None,
                        raw_rx_hex=rx_adu.hex(" ") if rx_adu else None,
                        error=pre_err,
                    )
                else:
                    fc, exc_code, values, parse_err = parse_modbus_read_pdu(
                        resp_pdu, result.function_code, result.quantity
                    )
                    sample = ModbusPollSample(
                        cycle=cycle,
                        timestamp=_utc_now_iso(),
                        ok=(parse_err is None),
                        rtt_ms=rtt_ms,
                        function_code=fc,
                        exception_code=exc_code,
                        exception_name=MODBUS_EXCEPTIONS.get(exc_code) if exc_code is not None else None,
                        values=values,
                        raw_tx_hex=tx_adu.hex(" ") if tx_adu else None,
                        raw_rx_hex=rx_adu.hex(" ") if rx_adu else None,
                        error=parse_err,
                    )
            except Exception as exc:
                rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                sample = ModbusPollSample(
                    cycle=cycle,
                    timestamp=_utc_now_iso(),
                    ok=False,
                    rtt_ms=rtt_ms,
                    raw_tx_hex=tx_adu.hex(" ") if tx_adu else None,
                    raw_rx_hex=rx_adu.hex(" ") if rx_adu else None,
                    error=str(exc),
                )

            result.samples.append(sample)
            if on_sample:
                on_sample(sample)

            if count != 0 and cycle >= count:
                break
            if interval > 0:
                if cancel_event:
                    if cancel_event.wait(interval):
                        break
                else:
                    time.sleep(interval)
    except KeyboardInterrupt:
        if cancel_event:
            cancel_event.set()

    return result


def parse_ip_port(target: str, default_port: int = 502) -> Tuple[str, int]:
    """Parse `IP` or `IP:PORT` (including `[IPv6]:PORT`) into `(host, port)`."""
    raw = target.strip()
    if not raw:
        raise ValueError("Target IP/host cannot be empty.")
    if raw.startswith("[") and "]" in raw:
        host_part, rest = raw[1:].split("]", 1)
        if rest.startswith(":"):
            port_val = int(rest[1:])
            if not (1 <= port_val <= 65535):
                raise ValueError(f"Invalid TCP port: {port_val}")
            return host_part, port_val
        return host_part, default_port
    if raw.count(":") == 1:
        host_part, port_str = raw.rsplit(":", 1)
        if port_str.isdigit():
            port_val = int(port_str)
            if not (1 <= port_val <= 65535):
                raise ValueError(f"Invalid TCP port: {port_val}")
            return host_part.strip(), port_val
    return raw, default_port


def poll_modbus_tcp(
    ip: str,
    port: int = 502,
    unit_id: int = 1,
    function_code: int = 3,
    address: int = 0,
    quantity: int = 10,
    count: int = 1,
    interval: float = 1.0,
    timeout: float = 1.5,
    source_ip: Optional[str] = None,
    source_port: int = 0,
    on_sample: Optional[Callable[[ModbusPollSample], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> ModbusPollResult:
    """
    Poll a Modbus TCP slave by IP address and TCP port.

    Supports Read Coils (FC 1), Read Discrete Inputs (FC 2),
    Read Holding Registers (FC 3), and Read Input Registers (FC 4).
    """
    host, resolved_port = parse_ip_port(ip, default_port=port)
    if not (1 <= resolved_port <= 65535):
        raise ValueError(f"TCP port must be between 1 and 65535 (got {resolved_port}).")
    if not (0 <= source_port <= 65535):
        raise ValueError(f"Master local port must be between 0 and 65535 (got {source_port}).")
    if count < 0:
        raise ValueError("Poll count must be >= 0 (0 = continuous).")
    if interval < 0:
        raise ValueError("Poll interval must be >= 0.")
    if timeout <= 0:
        raise ValueError("Timeout must be > 0.")
    validate_modbus_params(unit_id, function_code, address, quantity, is_rtu=False)

    src_addr: Optional[Tuple[str, int]] = None
    if source_ip and source_ip.strip().lower() not in ("", "auto", "0.0.0.0"):
        src_addr = (source_ip.strip(), source_port)
    elif source_port > 0:
        src_addr = ("0.0.0.0", source_port)

    result = ModbusPollResult(
        protocol="modbus_tcp",
        target=f"{host}:{resolved_port}",
        unit_id=unit_id,
        function_code=function_code,
        function_name=MODBUS_FUNCTIONS[function_code],
        address=address,
        quantity=quantity,
        count=count,
        interval_sec=interval,
        timeout_sec=timeout,
    )

    pdu = build_modbus_read_pdu(function_code, address, quantity)
    sock_holder: List[Optional[socket.socket]] = [None]

    def _close_sock() -> None:
        if sock_holder[0] is not None:
            try:
                sock_holder[0].close()
            except OSError:
                pass
            sock_holder[0] = None

    def _exchange(cycle: int) -> Tuple[bytes, bytes, bytes, Optional[str]]:
        tx_id = cycle & 0xFFFF
        tx_adu = build_tcp_adu(tx_id, unit_id, pdu)
        if sock_holder[0] is None:
            sock = socket.create_connection((host, resolved_port), timeout=timeout, source_address=src_addr)
            sock.settimeout(timeout)
            sock_holder[0] = sock
        sock = sock_holder[0]
        try:
            sock.sendall(tx_adu)
            mbap = _recv_exact(sock, 7)
            rx_tx_id, proto_id, length, rx_unit = struct.unpack(">HHHB", mbap)
            if proto_id != 0:
                _close_sock()
                return tx_adu, mbap, b"", f"Invalid MBAP protocol ID {proto_id}"
            if length < 2 or length > 260:
                _close_sock()
                return tx_adu, mbap, b"", f"Invalid MBAP length {length}"
            rx_pdu = _recv_exact(sock, length - 1)
            rx_adu = mbap + rx_pdu
            if rx_tx_id != tx_id:
                return tx_adu, rx_adu, b"", f"Transaction ID mismatch (sent {tx_id}, got {rx_tx_id})"
            if rx_unit != unit_id:
                return tx_adu, rx_adu, b"", f"Unit ID mismatch (sent {unit_id}, got {rx_unit})"
            return tx_adu, rx_adu, rx_pdu, None
        except Exception:
            _close_sock()
            raise

    try:
        return _run_poll_loop(
            result=result,
            count=count,
            interval=interval,
            exchange_fn=_exchange,
            on_sample=on_sample,
            cancel_event=cancel_event,
        )
    finally:
        _close_sock()


def poll_modbus_rtu(
    com_port: str,
    baudrate: int = 9600,
    bytesize: int = 8,
    parity: str = "N",
    stopbits: int = 1,
    unit_id: int = 1,
    function_code: int = 3,
    address: int = 0,
    quantity: int = 10,
    count: int = 1,
    interval: float = 1.0,
    timeout: float = 1.5,
    on_sample: Optional[Callable[[ModbusPollSample], None]] = None,
    cancel_event: Optional[threading.Event] = None,
    transport: Optional[Any] = None,
) -> ModbusPollResult:
    """
    Poll a Modbus RTU slave over a COM / serial port (`COM3`, `/dev/ttyUSB0`, etc.).

    Zero external dependencies: uses POSIX termios or Windows Win32 DCB API,
    or a caller-supplied `transport` object for testing/simulation.
    """
    com_port_clean = com_port.strip()
    if not com_port_clean:
        raise ValueError("COM / serial port cannot be empty.")
    if baudrate <= 0:
        raise ValueError(f"Baudrate must be > 0 (got {baudrate}).")
    if bytesize not in (7, 8):
        raise ValueError(f"Bytesize must be 7 or 8 (got {bytesize}).")
    parity_norm = parity.strip().upper()
    if parity_norm not in ("N", "E", "O"):
        raise ValueError(f"Parity must be N, E, or O (got {parity}).")
    if stopbits not in (1, 2):
        raise ValueError(f"Stopbits must be 1 or 2 (got {stopbits}).")
    if count < 0:
        raise ValueError("Poll count must be >= 0 (0 = continuous).")
    if interval < 0:
        raise ValueError("Poll interval must be >= 0.")
    if timeout <= 0:
        raise ValueError("Timeout must be > 0.")
    validate_modbus_params(unit_id, function_code, address, quantity, is_rtu=True)

    result = ModbusPollResult(
        protocol="modbus_rtu",
        target=com_port_clean,
        unit_id=unit_id,
        function_code=function_code,
        function_name=MODBUS_FUNCTIONS[function_code],
        address=address,
        quantity=quantity,
        count=count,
        interval_sec=interval,
        timeout_sec=timeout,
        serial_params={
            "baudrate": baudrate,
            "bytesize": bytesize,
            "parity": parity_norm,
            "stopbits": stopbits,
        },
    )

    pdu = build_modbus_read_pdu(function_code, address, quantity)
    tx_adu = build_rtu_adu(unit_id, pdu)
    expected_data_bytes = (quantity + 7) // 8 if function_code in (1, 2) else quantity * 2
    expected_rx_len = 1 + 1 + 1 + expected_data_bytes + 2  # unit + fc + byte_count + data + crc

    owned_transport = transport is None
    active_transport: Any = transport

    def _exchange(_cycle: int) -> Tuple[bytes, bytes, bytes, Optional[str]]:
        nonlocal active_transport
        if active_transport is None:
            active_transport = open_serial_transport(
                com_port_clean,
                baudrate=baudrate,
                bytesize=bytesize,
                parity=parity_norm,
                stopbits=stopbits,
            )
        rx_adu = active_transport.exchange(tx_adu, expected_rx_len, timeout)
        if not rx_adu:
            return tx_adu, b"", b"", f"Timeout waiting for RTU response on {com_port_clean}"
        if len(rx_adu) < 5:
            return tx_adu, rx_adu, b"", f"Truncated RTU frame ({len(rx_adu)} bytes)"
        if not verify_rtu_adu(rx_adu):
            return tx_adu, rx_adu, b"", "Modbus RTU CRC-16 check failed"
        rx_unit = rx_adu[0]
        if rx_unit != unit_id:
            return tx_adu, rx_adu, b"", f"Slave ID mismatch (sent {unit_id}, got {rx_unit})"
        rx_pdu = rx_adu[1:-2]
        return tx_adu, rx_adu, rx_pdu, None

    try:
        return _run_poll_loop(
            result=result,
            count=count,
            interval=interval,
            exchange_fn=_exchange,
            on_sample=on_sample,
            cancel_event=cancel_event,
        )
    finally:
        if owned_transport and active_transport is not None:
            try:
                active_transport.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Export Helpers (JSON, CSV, Markdown)
# ---------------------------------------------------------------------------

def export_modbus_json(result: ModbusPollResult, filepath: str) -> None:
    payload = {
        "tool": __app_name__,
        "version": __version__,
        "scan_type": result.protocol,
        **result.to_dict(),
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def export_modbus_csv(result: ModbusPollResult, filepath: str) -> None:
    fieldnames = [
        "cycle",
        "timestamp",
        "ok",
        "rtt_ms",
        "function_code",
        "exception_code",
        "values",
        "raw_tx_hex",
        "raw_rx_hex",
        "error",
    ]
    with open(filepath, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for s in result.samples:
            writer.writerow(
                {
                    "cycle": s.cycle,
                    "timestamp": s.timestamp,
                    "ok": s.ok,
                    "rtt_ms": s.rtt_ms if s.rtt_ms is not None else "",
                    "function_code": f"0x{s.function_code:02X}" if s.function_code is not None else "",
                    "exception_code": f"0x{s.exception_code:02X}" if s.exception_code is not None else "",
                    "values": ",".join(str(v) for v in s.values),
                    "raw_tx_hex": s.raw_tx_hex or "",
                    "raw_rx_hex": s.raw_rx_hex or "",
                    "error": s.error or "",
                }
            )


def export_modbus_markdown(result: ModbusPollResult, filepath: str) -> None:
    proto_label = "Modbus TCP" if result.protocol == "modbus_tcp" else "Modbus RTU"
    lines = [
        f"# {__app_name__} — {proto_label} Poll Report",
        "",
        f"- **Target**: `{result.target}`",
        f"- **Unit ID**: `{result.unit_id}`",
        f"- **Function**: `{result.function_name}`",
        f"- **Address / Quantity**: `{result.address}` / `{result.quantity}`",
        f"- **Success / Errors**: `{result.success_count}` / `{result.error_count}` (Avg RTT: `{result.avg_rtt_ms or '-'} ms`)",
    ]
    if result.serial_params:
        sp = result.serial_params
        lines.append(
            f"- **Serial**: `{sp.get('baudrate')}` `{sp.get('bytesize')}{sp.get('parity')}{sp.get('stopbits')}`"
        )
    lines.extend(
        [
            "",
            "| Cycle | Status | RTT (ms) | Values | Error |",
            "|---:|---|---:|---|---|",
        ]
    )
    for s in result.samples:
        st = "OK" if s.ok else "ERR"
        rtt = f"{s.rtt_ms:.2f}" if s.rtt_ms is not None else "-"
        vals = format_modbus_values(result.function_code, result.address, s.values, limit=12).replace("|", "\\|")
        err = (s.error or "-").replace("|", "\\|")
        lines.append(f"| {s.cycle} | {st} | {rtt} | {vals} | {err} |")
    lines.append("")
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


# ---------------------------------------------------------------------------
# Feature 2: Modbus Slave Discovery Scanner (TCP by IP/Unit & RTU by Unit ID)
# ---------------------------------------------------------------------------

def _expected_rtu_request_len(buf: bytes) -> Optional[int]:
    """Return expected Modbus RTU request frame length if determinable from header."""
    if len(buf) < 2:
        return None
    fc = buf[1]
    if fc in (1, 2, 3, 4, 5, 6):
        return 8  # unit(1) + fc(1) + addr(2) + qty/val(2) + crc(2)
    if fc in (15, 16):
        if len(buf) < 7:
            return None
        byte_count = buf[6]
        return 7 + byte_count + 2
    return None


def parse_unit_ids_spec(spec: str, *, is_rtu: bool = False) -> List[int]:
    """
    Parse a Modbus Unit/Slave ID specification like '1', '1-32', or '1,2,5-10,247'.

    Returns a sorted, deduplicated list of integer Unit IDs.
    """
    raw = (spec or "").strip()
    if not raw:
        raise ValueError("Unit/Slave ID specification cannot be empty.")
    max_unit = 247 if is_rtu else 255
    units = set()
    for part in re.split(r"[\s,;]+", raw):
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            try:
                lo = int(bounds[0].strip())
                hi = int(bounds[1].strip())
            except ValueError as exc:
                raise ValueError(f"Invalid Unit ID range '{part}'.") from exc
            if lo < 0 or hi > max_unit or lo > hi:
                raise ValueError(f"Unit ID range '{part}' must be within 0..{max_unit} (start <= end).")
            units.update(range(lo, hi + 1))
        else:
            try:
                val = int(part)
            except ValueError as exc:
                raise ValueError(f"Invalid Unit ID '{part}'.") from exc
            if not (0 <= val <= max_unit):
                raise ValueError(f"Unit ID {val} out of bounds (0..{max_unit}).")
            units.add(val)
    if not units:
        raise ValueError("No valid Unit/Slave IDs specified.")
    return sorted(units)


def parse_single_modbus_value(raw: str, *, is_coil: bool = False) -> int:
    """Parse a single register or coil value from decimal, signed int16, hex (0x..), or ON/OFF."""
    s = (raw or "").strip()
    if not s:
        raise ValueError("Value cannot be empty.")
    low = s.lower()
    if is_coil:
        if low in ("1", "on", "true", "yes", "high"):
            return 1
        if low in ("0", "off", "false", "no", "low"):
            return 0
        raise ValueError(f"Invalid coil value '{raw}' (use 0/1 or ON/OFF).")
    try:
        val = int(s, 0)
    except ValueError as exc:
        raise ValueError(f"Invalid register value '{raw}' (use decimal, -32768..65535, or 0xHEX).") from exc
    if not (-32768 <= val <= 65535):
        raise ValueError(f"Register value {val} out of 16-bit range (-32768..65535).")
    return val & 0xFFFF


def parse_register_assignments(spec: str, *, is_coil: bool = False) -> Dict[int, int]:
    """
    Parse register/coil assignments such as '0=100,1=-50,2=0x1A2B,10-15=500'.
    """
    result: Dict[int, int] = {}
    raw = (spec or "").strip()
    if not raw:
        return result
    for token in re.split(r"[\s,;]+", raw):
        if not token:
            continue
        if "=" not in token:
            raise ValueError(f"Invalid assignment '{token}'. Expected format 'addr=value' or 'start-end=value'.")
        lhs, rhs = token.split("=", 1)
        val = parse_single_modbus_value(rhs, is_coil=is_coil)
        lhs = lhs.strip()
        if "-" in lhs:
            a_str, b_str = lhs.split("-", 1)
            try:
                lo = int(a_str.strip(), 0)
                hi = int(b_str.strip(), 0)
            except ValueError as exc:
                raise ValueError(f"Invalid address range '{lhs}'.") from exc
            if lo < 0 or hi > 65535 or lo > hi:
                raise ValueError(f"Address range '{lhs}' must be within 0..65535.")
            if hi - lo + 1 > 4096:
                raise ValueError(f"Address range '{lhs}' exceeds 4096 entries per assignment.")
            for addr in range(lo, hi + 1):
                result[addr] = val
        else:
            try:
                addr = int(lhs, 0)
            except ValueError as exc:
                raise ValueError(f"Invalid address '{lhs}'.") from exc
            if not (0 <= addr <= 65535):
                raise ValueError(f"Address {addr} out of bounds (0..65535).")
            result[addr] = val
    return result


def _ip_sort_key(ip: Optional[str]) -> Tuple[int, str]:
    if not ip:
        return (0, "")
    try:
        return (int(ipaddress.IPv4Address(ip)), ip)
    except ValueError:
        return (0, ip)


def _probe_tcp_unit_on_socket(
    sock: socket.socket,
    tx_id: int,
    unit_id: int,
    pdu: bytes,
    function_code: int,
    quantity: int,
) -> Tuple[bool, str, List[int], Optional[int], Optional[str], Optional[str], Optional[str]]:
    """
    Send a single Modbus TCP probe on an open socket.

    Returns: (is_online, status, values, exc_code, exc_name, rx_hex, note)
    """
    tx_adu = build_tcp_adu(tx_id, unit_id, pdu)
    sock.sendall(tx_adu)
    mbap = _recv_exact(sock, 7)
    rx_tx_id, proto_id, length, rx_unit = struct.unpack(">HHHB", mbap)
    if proto_id != 0 or length < 2 or length > 260:
        return False, "offline", [], None, None, mbap.hex(" "), "Invalid MBAP response"
    rx_pdu = _recv_exact(sock, length - 1)
    rx_adu = mbap + rx_pdu
    rx_hex = rx_adu.hex(" ")
    if rx_tx_id != (tx_id & 0xFFFF):
        return False, "offline", [], None, None, rx_hex, "Transaction ID mismatch"
    if rx_unit != unit_id:
        return False, "offline", [], None, None, rx_hex, f"Unit ID mismatch (got {rx_unit})"

    _fc, exc_code, values, parse_err = parse_modbus_read_pdu(rx_pdu, function_code, quantity)
    if parse_err is None:
        return True, "online", values, None, None, rx_hex, None
    if exc_code is not None:
        exc_name = MODBUS_EXCEPTIONS.get(exc_code, f"Exception 0x{exc_code:02X}")
        if exc_code in MODBUS_GATEWAY_OFFLINE_EXCEPTIONS:
            return False, "offline", [], exc_code, exc_name, rx_hex, exc_name
        return (
            True,
            "online_exception",
            [],
            exc_code,
            exc_name,
            rx_hex,
            f"Online (replied with Modbus Exception 0x{exc_code:02X}: {exc_name})",
        )
    return False, "offline", [], None, None, rx_hex, parse_err


def scan_modbus_tcp_slaves(
    target_spec: str,
    port: int = 502,
    unit_spec: str = "1",
    function_code: int = 3,
    address: int = 0,
    quantity: int = 1,
    timeout: float = 0.5,
    workers: int = 32,
    max_hosts: int = 4096,
    source_ip: Optional[str] = None,
    source_port: int = 0,
    on_found: Optional[Callable[[ModbusSlaveEntry], None]] = None,
    on_progress: Optional[Callable[[ModbusSlaveScanProgress], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> ModbusSlaveScanResult:
    """
    Scan Modbus TCP slaves across an IP / CIDR / IP-range and Unit ID range.

    - Reuses TCP connections across Unit IDs per IP.
    - Immediately skips all Unit IDs on an IP when the Modbus TCP port is closed/unreachable.
    - Treats valid Modbus responses AND non-gateway Modbus exceptions (e.g. Illegal Data Address)
      as proof that the slave is online.
    """
    raw_target = (target_spec or "").strip()
    if not raw_target:
        raise ValueError("Target IP/range cannot be empty.")

    resolved_port = port
    ip_spec_for_parse = raw_target
    # Allow single IP:PORT shorthand when not comma-separated
    if "," not in raw_target and " " not in raw_target and "/" not in raw_target and "-" not in raw_target and ":" in raw_target:
        ip_spec_for_parse, resolved_port = parse_ip_port(raw_target, default_port=port)

    if not (1 <= resolved_port <= 65535):
        raise ValueError(f"TCP port must be between 1 and 65535 (got {resolved_port}).")
    if timeout <= 0:
        raise ValueError("Timeout must be > 0.")

    ips = parse_target_spec(ip_spec_for_parse, max_hosts=max_hosts)
    unit_ids = parse_unit_ids_spec(unit_spec, is_rtu=False)
    validate_modbus_params(unit_ids[0], function_code, address, quantity, is_rtu=False)

    src_addr: Optional[Tuple[str, int]] = None
    if source_ip and source_ip.strip().lower() not in ("", "auto", "0.0.0.0"):
        src_addr = (source_ip.strip(), source_port)
    elif source_port > 0:
        src_addr = ("0.0.0.0", source_port)

    total_probes = len(ips) * len(unit_ids)
    t_start = time.monotonic()
    pdu = build_modbus_read_pdu(function_code, address, quantity)

    result = ModbusSlaveScanResult(
        protocol="modbus_tcp",
        target_spec=raw_target,
        unit_spec=unit_spec.strip(),
        port=resolved_port,
        function_code=function_code,
        address=address,
        quantity=quantity,
        timeout_sec=timeout,
        total_probes=total_probes,
        scanned_at=_utc_now_iso(),
    )

    lock = threading.Lock()
    probed = [0]
    online_cnt = [0]
    found_entries: List[ModbusSlaveEntry] = []

    def _emit_progress(current_target: str, phase: str = "scanning") -> None:
        if on_progress:
            on_progress(
                ModbusSlaveScanProgress(
                    total_probes=total_probes,
                    probed_count=probed[0],
                    online_count=online_cnt[0],
                    elapsed_sec=time.monotonic() - t_start,
                    current_target=current_target,
                    phase=phase,
                )
            )

    _emit_progress(f"{ips[0]}:{resolved_port}", "scanning")

    def _scan_one_ip(ip: str) -> None:
        if cancel_event and cancel_event.is_set():
            return
        sock: Optional[socket.socket] = None

        def _connect() -> Optional[socket.socket]:
            try:
                s = socket.create_connection((ip, resolved_port), timeout=timeout, source_address=src_addr)
                s.settimeout(timeout)
                return s
            except OSError:
                return None

        sock = _connect()
        if sock is None:
            with lock:
                probed[0] += len(unit_ids)
                _emit_progress(f"{ip}:{resolved_port}", "scanning")
            return

        try:
            for idx, uid in enumerate(unit_ids, 1):
                if cancel_event and cancel_event.is_set():
                    break
                if sock is None:
                    sock = _connect()
                    if sock is None:
                        with lock:
                            probed[0] += len(unit_ids) - idx + 1
                            _emit_progress(f"{ip}:{resolved_port}", "scanning")
                        break

                t0 = time.perf_counter()
                is_online = False
                status = "offline"
                values: List[int] = []
                exc_code: Optional[int] = None
                exc_name: Optional[str] = None
                rx_hex: Optional[str] = None
                note: Optional[str] = None
                try:
                    is_online, status, values, exc_code, exc_name, rx_hex, note = _probe_tcp_unit_on_socket(
                        sock, idx, uid, pdu, function_code, quantity
                    )
                except (ConnectionError, OSError):
                    try:
                        sock.close()
                    except OSError:
                        pass
                    sock = None
                    # Retry once if connection was closed by slave between units
                    if idx > 1 and not (cancel_event and cancel_event.is_set()):
                        sock = _connect()
                        if sock is not None:
                            try:
                                t0 = time.perf_counter()
                                is_online, status, values, exc_code, exc_name, rx_hex, note = _probe_tcp_unit_on_socket(
                                    sock, idx, uid, pdu, function_code, quantity
                                )
                            except OSError:
                                try:
                                    sock.close()
                                except OSError:
                                    pass
                                sock = None
                rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)

                entry: Optional[ModbusSlaveEntry] = None
                if is_online:
                    entry = ModbusSlaveEntry(
                        protocol="modbus_tcp",
                        target=f"{ip}:{resolved_port}",
                        ip=ip,
                        port=resolved_port,
                        unit_id=uid,
                        online=True,
                        status=status,
                        rtt_ms=rtt_ms,
                        function_code=function_code,
                        address=address,
                        values=values,
                        exception_code=exc_code,
                        exception_name=exc_name,
                        raw_rx_hex=rx_hex,
                        note=note,
                    )
                with lock:
                    probed[0] += 1
                    if entry is not None:
                        found_entries.append(entry)
                        online_cnt[0] += 1
                    _emit_progress(f"{ip}:{resolved_port} (ID {uid})", "scanning")
                if entry is not None and on_found:
                    on_found(entry)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    max_w = max(1, min(workers, len(ips)))
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
            futs = [pool.submit(_scan_one_ip, ip) for ip in ips]
            for fut in concurrent.futures.as_completed(futs):
                fut.result()
    except KeyboardInterrupt:
        if cancel_event:
            cancel_event.set()

    found_entries.sort(key=lambda e: (_ip_sort_key(e.ip), e.port or 0, e.unit_id))
    result.slaves = found_entries
    result.probed_count = probed[0]
    result.elapsed_sec = time.monotonic() - t_start
    final_phase = "cancelled" if (cancel_event and cancel_event.is_set()) else "done"
    _emit_progress("", final_phase)
    return result


def scan_modbus_rtu_slaves(
    com_port: str,
    baudrate: int = 9600,
    bytesize: int = 8,
    parity: str = "N",
    stopbits: int = 1,
    unit_spec: str = "1-32",
    function_code: int = 3,
    address: int = 0,
    quantity: int = 1,
    timeout: float = 0.25,
    inter_delay: float = 0.02,
    on_found: Optional[Callable[[ModbusSlaveEntry], None]] = None,
    on_progress: Optional[Callable[[ModbusSlaveScanProgress], None]] = None,
    cancel_event: Optional[threading.Event] = None,
    transport: Optional[Any] = None,
) -> ModbusSlaveScanResult:
    """
    Scan Modbus RTU slaves across a Slave/Unit ID range on a COM / serial port.
    """
    com_clean = (com_port or "").strip()
    if not com_clean:
        raise ValueError("COM / serial port cannot be empty.")
    if baudrate <= 0:
        raise ValueError(f"Baudrate must be > 0 (got {baudrate}).")
    if bytesize not in (7, 8):
        raise ValueError(f"Bytesize must be 7 or 8 (got {bytesize}).")
    parity_norm = parity.strip().upper()
    if parity_norm not in ("N", "E", "O"):
        raise ValueError(f"Parity must be N, E, or O (got {parity}).")
    if stopbits not in (1, 2):
        raise ValueError(f"Stopbits must be 1 or 2 (got {stopbits}).")
    if timeout <= 0:
        raise ValueError("Timeout must be > 0.")

    unit_ids = parse_unit_ids_spec(unit_spec, is_rtu=True)
    validate_modbus_params(unit_ids[0], function_code, address, quantity, is_rtu=True)

    pdu = build_modbus_read_pdu(function_code, address, quantity)
    expected_data_bytes = (quantity + 7) // 8 if function_code in (1, 2) else quantity * 2
    expected_rx_len = 1 + 1 + 1 + expected_data_bytes + 2

    t_start = time.monotonic()
    result = ModbusSlaveScanResult(
        protocol="modbus_rtu",
        target_spec=com_clean,
        unit_spec=unit_spec.strip(),
        serial_params={
            "baudrate": baudrate,
            "bytesize": bytesize,
            "parity": parity_norm,
            "stopbits": stopbits,
        },
        function_code=function_code,
        address=address,
        quantity=quantity,
        timeout_sec=timeout,
        total_probes=len(unit_ids),
        scanned_at=_utc_now_iso(),
    )

    owned_transport = transport is None
    active_transport: Any = transport
    if active_transport is None:
        active_transport = open_serial_transport(
            com_clean,
            baudrate=baudrate,
            bytesize=bytesize,
            parity=parity_norm,
            stopbits=stopbits,
        )

    def _emit_progress(cur: str, phase: str = "scanning") -> None:
        if on_progress:
            on_progress(
                ModbusSlaveScanProgress(
                    total_probes=len(unit_ids),
                    probed_count=result.probed_count,
                    online_count=len(result.slaves),
                    elapsed_sec=time.monotonic() - t_start,
                    current_target=cur,
                    phase=phase,
                )
            )

    _emit_progress(f"{com_clean} (ID {unit_ids[0]})", "scanning")

    try:
        for uid in unit_ids:
            if cancel_event and cancel_event.is_set():
                break
            tx_adu = build_rtu_adu(uid, pdu)
            t0 = time.perf_counter()
            rx_adu = b""
            try:
                rx_adu = active_transport.exchange(tx_adu, expected_rx_len, timeout)
            except Exception:
                rx_adu = b""
            rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            result.probed_count += 1

            entry: Optional[ModbusSlaveEntry] = None
            if rx_adu and len(rx_adu) >= 5 and verify_rtu_adu(rx_adu) and rx_adu[0] == uid:
                rx_pdu = rx_adu[1:-2]
                _fc, exc_code, values, parse_err = parse_modbus_read_pdu(rx_pdu, function_code, quantity)
                if parse_err is None:
                    entry = ModbusSlaveEntry(
                        protocol="modbus_rtu",
                        target=com_clean,
                        unit_id=uid,
                        online=True,
                        status="online",
                        rtt_ms=rtt_ms,
                        function_code=function_code,
                        address=address,
                        values=values,
                        raw_rx_hex=rx_adu.hex(" "),
                    )
                elif exc_code is not None and exc_code not in MODBUS_GATEWAY_OFFLINE_EXCEPTIONS:
                    exc_name = MODBUS_EXCEPTIONS.get(exc_code, f"Exception 0x{exc_code:02X}")
                    entry = ModbusSlaveEntry(
                        protocol="modbus_rtu",
                        target=com_clean,
                        unit_id=uid,
                        online=True,
                        status="online_exception",
                        rtt_ms=rtt_ms,
                        function_code=function_code,
                        address=address,
                        exception_code=exc_code,
                        exception_name=exc_name,
                        raw_rx_hex=rx_adu.hex(" "),
                        note=f"Online (replied with Modbus Exception 0x{exc_code:02X}: {exc_name})",
                    )

            if entry is not None:
                result.slaves.append(entry)
                if on_found:
                    on_found(entry)

            _emit_progress(f"{com_clean} (ID {uid})", "scanning")

            if inter_delay > 0 and uid != unit_ids[-1]:
                if cancel_event:
                    if cancel_event.wait(inter_delay):
                        break
                else:
                    time.sleep(inter_delay)
    except KeyboardInterrupt:
        if cancel_event:
            cancel_event.set()
    finally:
        if owned_transport and active_transport is not None:
            try:
                active_transport.close()
            except Exception:
                pass

    result.elapsed_sec = time.monotonic() - t_start
    final_phase = "cancelled" if (cancel_event and cancel_event.is_set()) else "done"
    _emit_progress("", final_phase)
    return result


def export_modbus_scan_json(result: ModbusSlaveScanResult, filepath: str) -> None:
    payload = {
        "tool": __app_name__,
        "version": __version__,
        "scan_type": f"{result.protocol}_slave_scan",
        **result.to_dict(),
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def export_modbus_scan_csv(result: ModbusSlaveScanResult, filepath: str) -> None:
    fieldnames = [
        "protocol",
        "target",
        "ip",
        "port",
        "unit_id",
        "status",
        "rtt_ms",
        "function_code",
        "address",
        "values",
        "exception_code",
        "exception_name",
        "raw_rx_hex",
        "note",
    ]
    with open(filepath, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for s in result.slaves:
            writer.writerow(
                {
                    "protocol": s.protocol,
                    "target": s.target,
                    "ip": s.ip or "",
                    "port": s.port if s.port is not None else "",
                    "unit_id": s.unit_id,
                    "status": s.status,
                    "rtt_ms": s.rtt_ms if s.rtt_ms is not None else "",
                    "function_code": s.function_code,
                    "address": s.address,
                    "values": ",".join(str(v) for v in s.values),
                    "exception_code": f"0x{s.exception_code:02X}" if s.exception_code is not None else "",
                    "exception_name": s.exception_name or "",
                    "raw_rx_hex": s.raw_rx_hex or "",
                    "note": s.note or "",
                }
            )


def export_modbus_scan_markdown(result: ModbusSlaveScanResult, filepath: str) -> None:
    proto_label = "Modbus TCP" if result.protocol == "modbus_tcp" else "Modbus RTU"
    lines = [
        f"# {__app_name__} — {proto_label} Online Slave Scan Report",
        "",
        f"- **Target**: `{result.target_spec}`" + (f" (Port `{result.port}`)" if result.port else ""),
        f"- **Unit IDs**: `{result.unit_spec}`",
        f"- **Probe**: `{MODBUS_FUNCTIONS.get(result.function_code, result.function_code)}` @ Addr `{result.address}`, Qty `{result.quantity}`",
        f"- **Online Slaves Found**: `{result.online_count}` (Probed `{result.probed_count}/{result.total_probes}` in `{result.elapsed_sec:.2f}s`)",
    ]
    if result.serial_params:
        sp = result.serial_params
        lines.append(
            f"- **Serial**: `{sp.get('baudrate')}` `{sp.get('bytesize')}{sp.get('parity')}{sp.get('stopbits')}`"
        )
    lines.extend(
        [
            "",
            "| Target | Unit ID | Status | RTT (ms) | Sample / Note |",
            "|---|---:|---|---:|---|",
        ]
    )
    for s in result.slaves:
        rtt = f"{s.rtt_ms:.2f}" if s.rtt_ms is not None else "-"
        if s.values:
            info = format_modbus_values(s.function_code, s.address, s.values, limit=6)
        elif s.note:
            info = s.note
        else:
            info = "-"
        info_esc = info.replace("|", "\\|")
        lines.append(f"| {s.target} | {s.unit_id} | {s.status.upper()} | {rtt} | {info_esc} |")
    lines.append("")
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


# ---------------------------------------------------------------------------
# Feature 3: Modbus Slave Simulator (DataStore, Auto-Generator, TCP & RTU)
# ---------------------------------------------------------------------------

class ModbusDataStore:
    """Thread-safe sparse Modbus memory map (Coils, Discrete Inputs, Holding & Input Registers)."""

    BANK_NAMES: Dict[str, str] = {
        "hr": "Holding Registers (FC03/06/16)",
        "ir": "Input Registers (FC04)",
        "co": "Coils (FC01/05/15)",
        "di": "Discrete Inputs (FC02)",
    }

    def __init__(self, max_address: int = 65535) -> None:
        if not (0 <= max_address <= 65535):
            raise ValueError("max_address must be between 0 and 65535.")
        self.max_address = max_address
        self._lock = threading.RLock()
        self._coils: Dict[int, int] = {}
        self._discrete_inputs: Dict[int, int] = {}
        self._holding_registers: Dict[int, int] = {}
        self._input_registers: Dict[int, int] = {}

    def _bank_dict(self, bank: str) -> Tuple[Dict[int, int], bool]:
        key = bank.lower()
        if key == "hr":
            return self._holding_registers, False
        if key == "ir":
            return self._input_registers, False
        if key == "co":
            return self._coils, True
        if key == "di":
            return self._discrete_inputs, True
        raise ValueError(f"Unknown Modbus memory bank '{bank}' (use hr, ir, co, di).")

    def _check_range(self, address: int, quantity: int) -> bool:
        return address >= 0 and quantity >= 1 and (address + quantity - 1) <= self.max_address

    def get_bank(self, bank: str, address: int, quantity: int) -> List[int]:
        store, _is_coil = self._bank_dict(bank)
        with self._lock:
            return [store.get(address + i, 0) for i in range(quantity)]

    def set_bank_value(self, bank: str, address: int, value: int) -> None:
        if not (0 <= address <= self.max_address):
            raise ValueError(f"Address {address} out of bounds (0..{self.max_address}).")
        store, is_coil = self._bank_dict(bank)
        norm = (1 if value else 0) if is_coil else (int(value) & 0xFFFF)
        with self._lock:
            if norm == 0:
                store.pop(address, None)
            else:
                store[address] = norm

    def set_bank_values(self, bank: str, address: int, values: List[int]) -> None:
        store, is_coil = self._bank_dict(bank)
        with self._lock:
            for offset, raw_v in enumerate(values):
                addr = address + offset
                if not (0 <= addr <= self.max_address):
                    break
                norm = (1 if raw_v else 0) if is_coil else (int(raw_v) & 0xFFFF)
                if norm == 0:
                    store.pop(addr, None)
                else:
                    store[addr] = norm

    def apply_assignments(self, bank: str, assignments: Dict[int, int]) -> None:
        store, is_coil = self._bank_dict(bank)
        with self._lock:
            for addr, raw_v in assignments.items():
                if not (0 <= addr <= self.max_address):
                    raise ValueError(f"Address {addr} out of bounds (0..{self.max_address}).")
                norm = (1 if raw_v else 0) if is_coil else (int(raw_v) & 0xFFFF)
                if norm == 0:
                    store.pop(addr, None)
                else:
                    store[addr] = norm

    def clear_bank(self, bank: str) -> None:
        store, _ = self._bank_dict(bank)
        with self._lock:
            store.clear()

    def get_coils(self, address: int, quantity: int) -> List[int]:
        return self.get_bank("co", address, quantity)

    def set_coil(self, address: int, value: int) -> None:
        self.set_bank_value("co", address, value)

    def get_discrete_inputs(self, address: int, quantity: int) -> List[int]:
        return self.get_bank("di", address, quantity)

    def set_discrete_input(self, address: int, value: int) -> None:
        self.set_bank_value("di", address, value)

    def get_holding_registers(self, address: int, quantity: int) -> List[int]:
        return self.get_bank("hr", address, quantity)

    def set_holding_register(self, address: int, value: int) -> None:
        self.set_bank_value("hr", address, value)

    def get_input_registers(self, address: int, quantity: int) -> List[int]:
        return self.get_bank("ir", address, quantity)

    def set_input_register(self, address: int, value: int) -> None:
        self.set_bank_value("ir", address, value)

    def handle_pdu(self, pdu: bytes) -> Tuple[bytes, int, Optional[int], Optional[int], Optional[int], str]:
        """
        Execute a Modbus request PDU against this data store.

        Supports FC 01, 02, 03, 04, 05, 06, 15 (0x0F), 16 (0x10).
        Returns: `(response_pdu, fc, address, quantity, exception_code, detail_text)`
        """
        if not pdu:
            return struct.pack(">BB", 0x80, 0x01), 0, None, None, 0x01, "Empty PDU"

        fc = pdu[0]

        def _exc(code: int, addr: Optional[int] = None, qty: Optional[int] = None, msg: str = "") -> Tuple[bytes, int, Optional[int], Optional[int], Optional[int], str]:
            name = MODBUS_EXCEPTIONS.get(code, f"0x{code:02X}")
            return struct.pack(">BB", fc | 0x80, code), fc, addr, qty, code, msg or name

        # FC 01 Read Coils / FC 02 Read Discrete Inputs
        if fc in (1, 2):
            if len(pdu) < 5:
                return _exc(0x03, msg="Truncated read bits request")
            addr, qty = struct.unpack(">HH", pdu[1:5])
            if not (1 <= qty <= 2000):
                return _exc(0x03, addr, qty, f"Invalid coil qty {qty}")
            if not self._check_range(addr, qty):
                return _exc(0x02, addr, qty, f"Address out of range ({addr}..{addr + qty - 1})")
            bank = "co" if fc == 1 else "di"
            bits = self.get_bank(bank, addr, qty)
            byte_count = (qty + 7) // 8
            payload = bytearray(byte_count)
            for idx, bit in enumerate(bits):
                if bit:
                    payload[idx // 8] |= 1 << (idx % 8)
            resp = struct.pack(">BB", fc, byte_count) + bytes(payload)
            return resp, fc, addr, qty, None, f"Read {qty} {'coils' if fc == 1 else 'DIs'} @{addr}"

        # FC 03 Read Holding Registers / FC 04 Read Input Registers
        if fc in (3, 4):
            if len(pdu) < 5:
                return _exc(0x03, msg="Truncated read registers request")
            addr, qty = struct.unpack(">HH", pdu[1:5])
            if not (1 <= qty <= 125):
                return _exc(0x03, addr, qty, f"Invalid register qty {qty}")
            if not self._check_range(addr, qty):
                return _exc(0x02, addr, qty, f"Address out of range ({addr}..{addr + qty - 1})")
            bank = "hr" if fc == 3 else "ir"
            regs = self.get_bank(bank, addr, qty)
            resp = struct.pack(f">BB{qty}H", fc, qty * 2, *regs)
            return resp, fc, addr, qty, None, f"Read {qty} {'HR' if fc == 3 else 'IR'} @{addr}"

        # FC 05 Write Single Coil
        if fc == 5:
            if len(pdu) < 5:
                return _exc(0x03, msg="Truncated write single coil request")
            addr, raw_val = struct.unpack(">HH", pdu[1:5])
            if raw_val not in (0x0000, 0xFF00):
                return _exc(0x03, addr, 1, f"Invalid coil payload 0x{raw_val:04X}")
            if not self._check_range(addr, 1):
                return _exc(0x02, addr, 1, f"Address {addr} out of range")
            bit = 1 if raw_val == 0xFF00 else 0
            self.set_coil(addr, bit)
            return pdu[:5], fc, addr, 1, None, f"Write Coil @{addr}={'ON' if bit else 'OFF'}"

        # FC 06 Write Single Holding Register
        if fc == 6:
            if len(pdu) < 5:
                return _exc(0x03, msg="Truncated write single register request")
            addr, val = struct.unpack(">HH", pdu[1:5])
            if not self._check_range(addr, 1):
                return _exc(0x02, addr, 1, f"Address {addr} out of range")
            self.set_holding_register(addr, val)
            return pdu[:5], fc, addr, 1, None, f"Write HR @{addr}={val} (0x{val:04X})"

        # FC 15 (0x0F) Write Multiple Coils
        if fc == 15:
            if len(pdu) < 6:
                return _exc(0x03, msg="Truncated write multiple coils request")
            addr, qty, byte_count = struct.unpack(">HHB", pdu[1:6])
            expected_bytes = (qty + 7) // 8
            if not (1 <= qty <= 1968) or byte_count != expected_bytes or len(pdu) < 6 + byte_count:
                return _exc(0x03, addr, qty, "Invalid write multiple coils payload")
            if not self._check_range(addr, qty):
                return _exc(0x02, addr, qty, f"Address out of range ({addr}..{addr + qty - 1})")
            data = pdu[6 : 6 + byte_count]
            bits = [(data[i // 8] >> (i % 8)) & 0x01 for i in range(qty)]
            self.set_bank_values("co", addr, bits)
            resp = struct.pack(">BHH", fc, addr, qty)
            return resp, fc, addr, qty, None, f"Write {qty} Coils @{addr}"

        # FC 16 (0x10) Write Multiple Holding Registers
        if fc == 16:
            if len(pdu) < 6:
                return _exc(0x03, msg="Truncated write multiple registers request")
            addr, qty, byte_count = struct.unpack(">HHB", pdu[1:6])
            if not (1 <= qty <= 123) or byte_count != qty * 2 or len(pdu) < 6 + byte_count:
                return _exc(0x03, addr, qty, "Invalid write multiple registers payload")
            if not self._check_range(addr, qty):
                return _exc(0x02, addr, qty, f"Address out of range ({addr}..{addr + qty - 1})")
            vals = list(struct.unpack(f">{qty}H", pdu[6 : 6 + byte_count]))
            self.set_bank_values("hr", addr, vals)
            resp = struct.pack(">BHH", fc, addr, qty)
            return resp, fc, addr, qty, None, f"Write {qty} HR @{addr}"

        return _exc(0x01, msg=f"Unsupported Function Code 0x{fc:02X}")


class ModbusValueGenerator:
    """Periodic register/coil value simulator for ModbusDataStore."""

    def __init__(
        self,
        datastore: ModbusDataStore,
        pattern: str = "static",
        start_addr: int = 0,
        count: int = 20,
        min_val: int = 0,
        max_val: int = 1000,
        interval_sec: float = 1.0,
    ) -> None:
        if pattern not in MODBUS_SIM_PATTERNS:
            raise ValueError(f"Unsupported pattern '{pattern}'. Choose from: {', '.join(MODBUS_SIM_PATTERNS)}")
        if not (0 <= start_addr <= 65535):
            raise ValueError("start_addr must be 0..65535.")
        if not (1 <= count <= 2000):
            raise ValueError("count must be 1..2000.")
        if min_val > max_val or min_val < -32768 or max_val > 65535:
            raise ValueError("min_val/max_val must satisfy -32768 <= min_val <= max_val <= 65535.")
        if interval_sec <= 0:
            raise ValueError("interval_sec must be > 0.")

        self.datastore = datastore
        self.pattern = pattern
        self.start_addr = start_addr
        self.count = count
        self.min_val = min_val
        self.max_val = max_val
        self.interval_sec = interval_sec
        self.paused = False
        self._tick = 0
        self._stop_ev = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def step(self) -> None:
        """Advance simulated register & coil values by one tick."""
        pat = self.pattern
        if pat == "static":
            return
        self._tick += 1
        span = max(1, self.max_val - self.min_val + 1)
        hr_vals: List[int] = []
        ir_vals: List[int] = []
        co_vals: List[int] = []
        di_vals: List[int] = []

        for i in range(self.count):
            if pat == "increment":
                v = self.min_val + ((self._tick + i) % span)
                v_ir = self.min_val + ((self._tick * 2 + i) % span)
                b = ((self._tick + i) % 2)
            elif pat == "sine":
                mid = (self.min_val + self.max_val) / 2.0
                amp = (self.max_val - self.min_val) / 2.0
                v = int(round(mid + amp * math.sin(self._tick * 0.35 + i * 0.45)))
                v_ir = int(round(mid + amp * math.cos(self._tick * 0.35 + i * 0.45)))
                b = 1 if math.sin(self._tick * 0.5 + i * 0.5) >= 0 else 0
            elif pat == "random":
                v = random.randint(self.min_val, self.max_val)
                v_ir = random.randint(self.min_val, self.max_val)
                b = random.randint(0, 1)
            else:  # "ramp" (triangle wave)
                half = max(1, self.max_val - self.min_val)
                period = half * 2
                pos = (self._tick * max(1, half // 10) + i * max(1, half // max(1, self.count))) % period
                v = self.min_val + (pos if pos <= half else period - pos)
                v_ir = self.max_val - (pos if pos <= half else period - pos)
                b = 1 if pos <= half else 0

            hr_vals.append(v & 0xFFFF)
            ir_vals.append(v_ir & 0xFFFF)
            co_vals.append(b)
            di_vals.append(1 - b)

        self.datastore.set_bank_values("hr", self.start_addr, hr_vals)
        self.datastore.set_bank_values("ir", self.start_addr, ir_vals)
        self.datastore.set_bank_values("co", self.start_addr, co_vals)
        self.datastore.set_bank_values("di", self.start_addr, di_vals)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_ev.clear()
        if self.pattern != "static":
            self.step()

        def _loop() -> None:
            while not self._stop_ev.wait(self.interval_sec):
                if not self.paused and self.pattern != "static":
                    self.step()

        self._thread = threading.Thread(target=_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_ev.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)
        self._thread = None


class _BaseModbusSlaveServer:
    """Shared request-logging and generator lifecycle for TCP and RTU Slave Simulators."""

    def __init__(
        self,
        protocol: str,
        unit_id: int = 1,
        accept_any_unit: bool = False,
        datastore: Optional[ModbusDataStore] = None,
        generator: Optional[ModbusValueGenerator] = None,
        on_request: Optional[Callable[[ModbusSlaveLogEntry], None]] = None,
        max_logs: int = 300,
    ) -> None:
        self.protocol = protocol
        self.unit_id = unit_id
        self.accept_any_unit = accept_any_unit
        self.datastore = datastore if datastore is not None else ModbusDataStore()
        self.generator = generator
        self.on_request = on_request
        self._log_lock = threading.Lock()
        self._logs: Deque[ModbusSlaveLogEntry] = deque(maxlen=max_logs)
        self._req_seq = 0
        self._running = False
        self._stop_ev = threading.Event()
        self.last_error: Optional[str] = None

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def request_count(self) -> int:
        with self._log_lock:
            return self._req_seq

    def get_logs(self, limit: int = 200) -> List[ModbusSlaveLogEntry]:
        with self._log_lock:
            items = list(self._logs)
        return items[-limit:] if limit > 0 else items

    def _record_log(
        self,
        peer: str,
        unit_id: int,
        fc: int,
        addr: Optional[int],
        qty: Optional[int],
        exc_code: Optional[int],
        detail: str,
        raw_rx: bytes,
        raw_tx: bytes,
    ) -> ModbusSlaveLogEntry:
        with self._log_lock:
            self._req_seq += 1
            entry = ModbusSlaveLogEntry(
                seq=self._req_seq,
                timestamp=_utc_now_iso(),
                protocol=self.protocol,
                peer=peer,
                unit_id=unit_id,
                function_code=fc,
                address=addr,
                quantity=qty,
                ok=(exc_code is None),
                exception_code=exc_code,
                detail=detail,
                raw_rx_hex=raw_rx.hex(" ") if raw_rx else None,
                raw_tx_hex=raw_tx.hex(" ") if raw_tx else None,
            )
            self._logs.append(entry)
        if self.on_request:
            try:
                self.on_request(entry)
            except Exception:
                pass
        return entry


class ModbusTcpSlaveServer(_BaseModbusSlaveServer):
    """Multi-client zero-dependency Modbus TCP Slave Simulator."""

    def __init__(
        self,
        bind_ip: str = "0.0.0.0",
        port: int = 502,
        unit_id: int = 1,
        accept_any_unit: bool = False,
        datastore: Optional[ModbusDataStore] = None,
        generator: Optional[ModbusValueGenerator] = None,
        on_request: Optional[Callable[[ModbusSlaveLogEntry], None]] = None,
    ) -> None:
        if not (0 <= port <= 65535):
            raise ValueError(f"TCP listen port must be 0..65535 (got {port}).")
        if not (0 <= unit_id <= 255):
            raise ValueError(f"Unit ID must be 0..255 (got {unit_id}).")
        super().__init__(
            protocol="modbus_tcp",
            unit_id=unit_id,
            accept_any_unit=accept_any_unit,
            datastore=datastore,
            generator=generator,
            on_request=on_request,
        )
        self.bind_ip = (bind_ip or "0.0.0.0").strip() or "0.0.0.0"
        self.port = port
        self.bound_address: Tuple[str, int] = (self.bind_ip, self.port)
        self._srv_sock: Optional[socket.socket] = None
        self._accept_thread: Optional[threading.Thread] = None
        self._clients_lock = threading.Lock()
        self._client_socks: List[socket.socket] = []

    @property
    def client_count(self) -> int:
        with self._clients_lock:
            return len(self._client_socks)

    def start(self) -> None:
        if self._running:
            return
        self._stop_ev.clear()
        self.last_error = None
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((self.bind_ip, self.port))
            srv.listen(32)
            srv.settimeout(0.25)
        except OSError:
            srv.close()
            raise
        self._srv_sock = srv
        actual_host, actual_port = srv.getsockname()[:2]
        self.bound_address = (actual_host, actual_port)
        self.port = actual_port
        self._running = True
        if self.generator is not None:
            self.generator.start()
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
            conn.settimeout(1.0)
            with self._clients_lock:
                self._client_socks.append(conn)
            peer = f"{addr[0]}:{addr[1]}"
            t = threading.Thread(target=self._handle_client, args=(conn, peer), daemon=True)
            t.start()

    def _handle_client(self, conn: socket.socket, peer: str) -> None:
        try:
            while not self._stop_ev.is_set():
                try:
                    mbap = _recv_exact(conn, 7)
                except socket.timeout:
                    continue
                except (ConnectionError, OSError):
                    break

                tx_id, proto_id, length, rx_unit = struct.unpack(">HHHB", mbap)
                if proto_id != 0 or length < 2 or length > 260:
                    break
                try:
                    pdu = _recv_exact(conn, length - 1)
                except (socket.timeout, ConnectionError, OSError):
                    break

                rx_adu = mbap + pdu
                if not self.accept_any_unit and rx_unit != self.unit_id:
                    fc = pdu[0] if pdu else 0
                    resp_pdu = struct.pack(">BB", fc | 0x80, 0x0B)
                    tx_adu = build_tcp_adu(tx_id, rx_unit, resp_pdu)
                    try:
                        conn.sendall(tx_adu)
                    except OSError:
                        break
                    self._record_log(
                        peer=peer,
                        unit_id=rx_unit,
                        fc=fc,
                        addr=None,
                        qty=None,
                        exc_code=0x0B,
                        detail=f"Unit {rx_unit} != {self.unit_id} (0x0B)",
                        raw_rx=rx_adu,
                        raw_tx=tx_adu,
                    )
                    continue

                resp_pdu, fc, addr, qty, exc_code, detail = self.datastore.handle_pdu(pdu)
                tx_adu = build_tcp_adu(tx_id, rx_unit, resp_pdu)
                try:
                    conn.sendall(tx_adu)
                except OSError:
                    break
                self._record_log(
                    peer=peer,
                    unit_id=rx_unit,
                    fc=fc,
                    addr=addr,
                    qty=qty,
                    exc_code=exc_code,
                    detail=detail,
                    raw_rx=rx_adu,
                    raw_tx=tx_adu,
                )
        finally:
            with self._clients_lock:
                if conn in self._client_socks:
                    self._client_socks.remove(conn)
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop_ev.set()
        self._running = False
        if self.generator is not None:
            self.generator.stop()
        if self._srv_sock is not None:
            try:
                self._srv_sock.close()
            except OSError:
                pass
            self._srv_sock = None
        with self._clients_lock:
            socks = list(self._client_socks)
            self._client_socks.clear()
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
        if self._accept_thread and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=1.0)
        self._accept_thread = None


class ModbusRtuSlaveServer(_BaseModbusSlaveServer):
    """Zero-dependency Modbus RTU Slave Simulator over COM / serial port."""

    def __init__(
        self,
        com_port: str,
        baudrate: int = 9600,
        bytesize: int = 8,
        parity: str = "N",
        stopbits: int = 1,
        unit_id: int = 1,
        accept_any_unit: bool = False,
        datastore: Optional[ModbusDataStore] = None,
        generator: Optional[ModbusValueGenerator] = None,
        on_request: Optional[Callable[[ModbusSlaveLogEntry], None]] = None,
        transport: Optional[Any] = None,
    ) -> None:
        com_clean = (com_port or "").strip()
        if not com_clean:
            raise ValueError("COM / serial port cannot be empty.")
        if baudrate <= 0:
            raise ValueError(f"Baudrate must be > 0 (got {baudrate}).")
        if bytesize not in (7, 8):
            raise ValueError(f"Bytesize must be 7 or 8 (got {bytesize}).")
        parity_norm = parity.strip().upper()
        if parity_norm not in ("N", "E", "O"):
            raise ValueError(f"Parity must be N, E, or O (got {parity}).")
        if stopbits not in (1, 2):
            raise ValueError(f"Stopbits must be 1 or 2 (got {stopbits}).")
        if not (1 <= unit_id <= 247):
            raise ValueError(f"RTU Slave ID must be 1..247 (got {unit_id}).")

        super().__init__(
            protocol="modbus_rtu",
            unit_id=unit_id,
            accept_any_unit=accept_any_unit,
            datastore=datastore,
            generator=generator,
            on_request=on_request,
        )
        self.com_port = com_clean
        self.baudrate = baudrate
        self.bytesize = bytesize
        self.parity = parity_norm
        self.stopbits = stopbits
        self._injected_transport = transport
        self._active_transport: Any = None
        self._owned_transport = transport is None
        self._serve_thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._running:
            return
        self._stop_ev.clear()
        self.last_error = None
        if self._injected_transport is not None:
            self._active_transport = self._injected_transport
            self._owned_transport = False
        else:
            self._active_transport = open_serial_transport(
                self.com_port,
                baudrate=self.baudrate,
                bytesize=self.bytesize,
                parity=self.parity,
                stopbits=self.stopbits,
            )
            self._owned_transport = True

        self._running = True
        if self.generator is not None:
            self.generator.start()
        self._serve_thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._serve_thread.start()

    def _process_frame(self, frame: bytes) -> None:
        if len(frame) < 4 or not verify_rtu_adu(frame):
            return
        rx_unit = frame[0]
        pdu = frame[1:-2]
        if not pdu:
            return

        # Broadcast write (Unit ID 0): execute write FCs silently without replying
        if rx_unit == 0:
            fc = pdu[0]
            if fc in (5, 6, 15, 16):
                _resp_pdu, fc, addr, qty, exc_code, detail = self.datastore.handle_pdu(pdu)
                self._record_log(
                    peer=self.com_port,
                    unit_id=0,
                    fc=fc,
                    addr=addr,
                    qty=qty,
                    exc_code=exc_code,
                    detail=f"Broadcast: {detail}",
                    raw_rx=frame,
                    raw_tx=b"",
                )
            return

        # On RS-485 RTU bus, silently ignore frames addressed to other slaves
        if not self.accept_any_unit and rx_unit != self.unit_id:
            return

        resp_pdu, fc, addr, qty, exc_code, detail = self.datastore.handle_pdu(pdu)
        tx_adu = build_rtu_adu(rx_unit, resp_pdu)
        if self._active_transport is not None:
            self._active_transport.write_frame(tx_adu, 1.0)
        self._record_log(
            peer=self.com_port,
            unit_id=rx_unit,
            fc=fc,
            addr=addr,
            qty=qty,
            exc_code=exc_code,
            detail=detail,
            raw_rx=frame,
            raw_tx=tx_adu,
        )

    def _serve_loop(self) -> None:
        buf = bytearray()
        try:
            while not self._stop_ev.is_set() and self._active_transport is not None:
                try:
                    chunk = self._active_transport.read_frame(0.15)
                except Exception as exc:
                    if not self._stop_ev.is_set():
                        self.last_error = str(exc)
                    break
                if not chunk:
                    if buf:
                        # Inter-frame silence reached; try processing buffered frame then clear
                        if verify_rtu_adu(bytes(buf)):
                            self._process_frame(bytes(buf))
                        buf.clear()
                    continue

                buf.extend(chunk)
                while buf:
                    exp_len = _expected_rtu_request_len(bytes(buf))
                    if exp_len is not None and len(buf) >= exp_len:
                        candidate = bytes(buf[:exp_len])
                        if verify_rtu_adu(candidate):
                            del buf[:exp_len]
                            self._process_frame(candidate)
                            continue
                    if len(buf) >= 4 and verify_rtu_adu(bytes(buf)):
                        frame = bytes(buf)
                        buf.clear()
                        self._process_frame(frame)
                        break
                    if exp_len is not None and len(buf) < exp_len:
                        # Wait for remaining bytes in next read
                        break
                    if len(buf) > 260:
                        buf.clear()
                        break
                    # Drop leading noise byte if CRC failed at expected length
                    if exp_len is not None and len(buf) >= exp_len:
                        del buf[0]
                    else:
                        break
        finally:
            self._running = False

    def stop(self) -> None:
        self._stop_ev.set()
        self._running = False
        if self.generator is not None:
            self.generator.stop()
        if self._serve_thread and self._serve_thread.is_alive():
            self._serve_thread.join(timeout=1.0)
        self._serve_thread = None
        if self._owned_transport and self._active_transport is not None:
            try:
                self._active_transport.close()
            except Exception:
                pass
        self._active_transport = None

