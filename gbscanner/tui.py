"""Cross-platform zero-dependency interactive ANSI TUI for GBScanner."""

from __future__ import annotations

import os
import re
import shutil
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import __app_name__, __version__
from .bacnet import (
    BACNET_DEFAULT_PORT,
    BACNET_SIM_PATTERNS,
    BacnetSimDevice,
    bacnet_parse_object_ref,
    bacnet_read_object_list,
    bacnet_write_property,
    discover_bacnet_devices,
    export_bacnet_poll_csv,
    export_bacnet_poll_json,
    export_bacnet_poll_markdown,
    export_bacnet_scan_csv,
    export_bacnet_scan_json,
    export_bacnet_scan_markdown,
    poll_bacnet_points,
)
from .ethernet_ip import (
    CIP_TYPE_CODES,
    EIP_DEFAULT_PORT,
    EIP_SIM_PATTERNS,
    EipClient,
    EipSimDevice,
    discover_eip_devices,
    export_eip_poll_csv,
    export_eip_poll_json,
    export_eip_poll_markdown,
    export_eip_scan_csv,
    export_eip_scan_json,
    export_eip_scan_markdown,
    poll_eip_targets,
)
from .interfaces import (
    export_interfaces_json,
    export_interfaces_markdown,
    format_bytes,
    scan_network_interfaces,
)
from .modbus import (
    MODBUS_ALL_FUNCTIONS,
    MODBUS_FUNCTIONS,
    MODBUS_SIM_PATTERNS,
    ModbusDataStore,
    ModbusRtuSlaveServer,
    ModbusTcpSlaveServer,
    ModbusValueGenerator,
    export_modbus_csv,
    export_modbus_json,
    export_modbus_markdown,
    export_modbus_scan_csv,
    export_modbus_scan_json,
    export_modbus_scan_markdown,
    format_modbus_values,
    list_serial_ports,
    parse_ip_port,
    parse_register_assignments,
    parse_single_modbus_value,
    parse_unit_ids_spec,
    poll_modbus_rtu,
    poll_modbus_tcp,
    scan_modbus_rtu_slaves,
    scan_modbus_tcp_slaves,
    to_signed_16,
    validate_modbus_params,
)
from .models import (
    BacnetDeviceEntry,
    BacnetObjectPoint,
    BacnetPollResult,
    BacnetPollSample,
    BacnetScanResult,
    EipDeviceEntry,
    EipPollResult,
    EipPollSample,
    EipScanResult,
    HostNode,
    ModbusPollResult,
    ModbusPollSample,
    ModbusSlaveEntry,
    ModbusSlaveLogEntry,
    ModbusSlaveScanProgress,
    ModbusSlaveScanResult,
    MqttBrokerClientInfo,
    MqttBrokerEntry,
    MqttBrokerScanResult,
    MqttMessage,
    MqttScanProgress,
    NetworkAdapterStatus,
    NetworkInterface,
    PingResult,
    PingSample,
    RestCallRecord,
    RestServerLogEntry,
    ScanConfig,
    ScanProgress,
    UsbDeviceInfo,
    UsbScanResult,
    WsClientSessionInfo,
    WsMessage,
)
from .mqtt import (
    MQTT_SIM_PATTERNS,
    MQTT_VERSIONS,
    MiniMqttBroker,
    MqttAutoPublisher,
    MqttClient,
    export_mqtt_messages_csv,
    export_mqtt_messages_json,
    export_mqtt_messages_markdown,
    export_mqtt_scan_csv,
    export_mqtt_scan_json,
    export_mqtt_scan_markdown,
    parse_mqtt_topics_spec,
    parse_mqtt_user_props,
    scan_mqtt_brokers,
)
from .probes import (
    export_ping_csv,
    export_ping_json,
    export_ping_markdown,
    resolve_ping_target,
    run_ping_session,
)
from .rest_api import (
    REST_AUTH_TYPES,
    REST_METHODS,
    REST_MOCK_PATTERNS,
    MockRestServer,
    export_rest_history_csv,
    export_rest_history_json,
    export_rest_history_markdown,
    export_rest_server_logs_csv,
    export_rest_server_logs_json,
    export_rest_server_logs_markdown,
    normalize_rest_url,
    parse_rest_headers_spec,
    poll_rest_api,
)
from .scanner import IPScanner, export_csv, export_json, export_markdown
from .targets import PORT_PRESETS, detect_local_interfaces, parse_ports_spec, parse_target_spec
from .trend import (
    DATARECORD_DIR,
    TREND_STYLES,
    TREND_WINDOWS,
    TrendSession,
    extract_numeric_fields,
    list_trend_csv_files,
    load_trend_from_csv,
    render_trend_chart,
)
from .usb import export_usb_json, export_usb_markdown, scan_usb_ports
from .websocket import (
    WS_REPLY_MODES,
    WS_SIM_PATTERNS,
    WebSocketClient,
    WebSocketSimServer,
    export_ws_messages_csv,
    export_ws_messages_json,
    export_ws_messages_markdown,
)

IS_WINDOWS = os.name == "nt"

# ANSI color codes
RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
REVERSE = "\x1b[7m"

FG_BLACK = "\x1b[30m"
FG_RED = "\x1b[31m"
FG_GREEN = "\x1b[32m"
FG_YELLOW = "\x1b[33m"
FG_BLUE = "\x1b[34m"
FG_MAGENTA = "\x1b[35m"
FG_CYAN = "\x1b[36m"
FG_WHITE = "\x1b[37m"
FG_BRIGHT_BLACK = "\x1b[90m"
FG_BRIGHT_GREEN = "\x1b[92m"
FG_BRIGHT_YELLOW = "\x1b[93m"
FG_BRIGHT_CYAN = "\x1b[96m"
FG_BRIGHT_WHITE = "\x1b[97m"

BG_BLUE = "\x1b[44m"
BG_CYAN = "\x1b[46m"
BG_DARK = "\x1b[48;5;236m"

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def visible_len(text: str) -> int:
    return len(strip_ansi(text))


def ansi_truncate(text: str, width: int) -> str:
    """Truncate string containing ANSI codes to exact visible width."""
    if width <= 0:
        return ""
    if visible_len(text) <= width:
        return text
    out: List[str] = []
    vis = 0
    i = 0
    target = max(0, width - 1) if width > 3 else width
    while i < len(text) and vis < target:
        if text[i] == "\x1b":
            m = ANSI_RE.match(text, i)
            if m:
                out.append(m.group(0))
                i = m.end()
                continue
        out.append(text[i])
        vis += 1
        i += 1
    if width > 3:
        out.append("…")
    out.append(RESET)
    return "".join(out)


def ansi_pad(text: str, width: int) -> str:
    """Truncate and right-pad ANSI string to exact visible width."""
    t = ansi_truncate(text, width)
    pad = max(0, width - visible_len(t))
    return t + (" " * pad)


_POSIX_ESCAPE_MAP: Dict[str, str] = {
    "[A": "UP",
    "OA": "UP",
    "[B": "DOWN",
    "OB": "DOWN",
    "[C": "RIGHT",
    "OC": "RIGHT",
    "[D": "LEFT",
    "OD": "LEFT",
    "[5~": "PGUP",
    "[6~": "PGDN",
    "[H": "HOME",
    "OH": "HOME",
    "[1~": "HOME",
    "[7~": "HOME",
    "[F": "END",
    "OF": "END",
    "[4~": "END",
    "[8~": "END",
    "OP": "F1",
    "[11~": "F1",
    "OQ": "F2",
    "[12~": "F2",
    "OR": "F3",
    "[13~": "F3",
    # Application Keypad (Numpad) sequences on Linux terminals / SSH / PuTTY
    "Op": "0",
    "Oq": "1",
    "Or": "2",
    "Os": "3",
    "Ot": "4",
    "Ou": "5",
    "Ov": "6",
    "Ow": "7",
    "Ox": "8",
    "Oy": "9",
    "OM": "ENTER",
    "On": ".",
    "Ok": "+",
    "Om": "-",
    "Oj": "*",
    "Oo": "/",
}


def _decode_posix_escape_seq(seq: str) -> str:
    """Decode a POSIX ANSI/VT100 escape payload (bytes after ESC) into a normalized key."""
    if not seq:
        return "ESC"
    if seq in _POSIX_ESCAPE_MAP:
        return _POSIX_ESCAPE_MAP[seq]
    for prefix, mapped in _POSIX_ESCAPE_MAP.items():
        if seq.startswith(prefix):
            return mapped
    return "ESC"


class TerminalIO:
    """Cross-platform raw terminal input and VT100 output handler."""

    def __init__(self) -> None:
        self._fd: Optional[int] = None
        self._tty_fp: Optional[Any] = None
        self._old_termios = None
        self._raw_termios = None
        self._old_sigcont = None
        self._active = False

    def _apply_posix_noncanonical(self, fd: int) -> None:
        """Configure Linux/macOS TTY for immediate single-keystroke input without Enter."""
        import termios

        attrs = termios.tcgetattr(fd)
        # Disable software flow control (Ctrl+S/Q) and parity stripping; keep ICRNL
        attrs[0] &= ~(termios.IXON | termios.IXOFF | termios.ISTRIP | termios.INPCK | termios.BRKINT)
        # Disable canonical line buffering, local echo, extended input processing, and ISIG
        # (Ctrl+C is delivered cleanly as \x03 -> 'CTRL_C' so background servers shut down safely)
        attrs[3] &= ~(termios.ICANON | termios.ECHO | termios.ECHONL | termios.IEXTEN | termios.ISIG)
        attrs[6][termios.VMIN] = 1
        attrs[6][termios.VTIME] = 0
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        self._raw_termios = attrs

    def _ensure_posix_mode(self) -> None:
        """Re-apply non-canonical mode if another process or terminal reset ICANON."""
        if IS_WINDOWS or self._fd is None:
            return
        try:
            import termios

            cur = termios.tcgetattr(self._fd)
            if cur[3] & (termios.ICANON | termios.ECHO):
                self._apply_posix_noncanonical(self._fd)
        except Exception:
            pass

    def __enter__(self) -> "TerminalIO":
        self._enable_vt100()
        if not IS_WINDOWS:
            import termios

            fd: Optional[int] = None
            try:
                if sys.stdin.isatty():
                    fd = sys.stdin.fileno()
                else:
                    self._tty_fp = open("/dev/tty", "rb", buffering=0)
                    fd = self._tty_fp.fileno()
            except OSError:
                fd = None

            if fd is not None:
                try:
                    self._fd = fd
                    self._old_termios = termios.tcgetattr(fd)
                    self._apply_posix_noncanonical(fd)
                    # Re-apply non-canonical mode automatically after Ctrl+Z / fg (SIGCONT)
                    import signal

                    if hasattr(signal, "SIGCONT") and threading.current_thread() is threading.main_thread():
                        prev = signal.getsignal(signal.SIGCONT)

                        def _on_sigcont(signum: int, frame: Any) -> None:
                            self._ensure_posix_mode()
                            if callable(prev):
                                prev(signum, frame)

                        self._old_sigcont = prev
                        signal.signal(signal.SIGCONT, _on_sigcont)
                except Exception:
                    self._fd = None
        self._active = True
        # Alternate screen + hide cursor + DECPNM normal keypad mode (\x1b>) + clear
        sys.stdout.write("\x1b[?1049h\x1b[?25l\x1b>\x1b[2J\x1b[H")
        sys.stdout.flush()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._active = False
        try:
            sys.stdout.write("\x1b[0m\x1b[?25h\x1b[?1049l")
            sys.stdout.flush()
        except OSError:
            pass
        if not IS_WINDOWS:
            if self._old_sigcont is not None:
                try:
                    import signal

                    if hasattr(signal, "SIGCONT") and threading.current_thread() is threading.main_thread():
                        signal.signal(signal.SIGCONT, self._old_sigcont)
                except Exception:
                    pass
                self._old_sigcont = None
            if self._fd is not None and self._old_termios is not None:
                import termios

                try:
                    termios.tcsetattr(self._fd, termios.TCSADRAIN, self._old_termios)
                except termios.error:
                    pass
            if self._tty_fp is not None:
                try:
                    self._tty_fp.close()
                except OSError:
                    pass
                self._tty_fp = None

    @staticmethod
    def _enable_vt100() -> None:
        if not IS_WINDOWS:
            return
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        except Exception:
            pass

    @staticmethod
    def size() -> Tuple[int, int]:
        sz = shutil.get_terminal_size((110, 32))
        return max(60, sz.columns), max(18, sz.lines)

    def read_key(self, timeout: float = 0.08) -> Optional[str]:
        """Read a single key or normalized special key name ('UP', 'DOWN', 'ENTER', etc.)."""
        if IS_WINDOWS:
            import msvcrt

            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if msvcrt.kbhit():  # type: ignore[attr-defined]
                    ch = msvcrt.getwch()  # type: ignore[attr-defined]
                    if ch in ("\x00", "\xe0"):
                        ch2 = msvcrt.getwch()  # type: ignore[attr-defined]
                        return {
                            "H": "UP",
                            "P": "DOWN",
                            "K": "LEFT",
                            "M": "RIGHT",
                            "I": "PGUP",
                            "Q": "PGDN",
                            "G": "HOME",
                            "O": "END",
                            ";": "F1",
                            "<": "F2",
                            "=": "F3",
                        }.get(ch2, None)
                    if ch in ("\r", "\n"):
                        return "ENTER"
                    if ch == "\x1b":
                        return "ESC"
                    if ch in ("\x08", "\x7f"):
                        return "BACKSPACE"
                    if ch == "\t":
                        return "TAB"
                    if ch == "\x03":
                        return "CTRL_C"
                    return ch
                time.sleep(0.015)
            return None

        # POSIX (Linux / macOS)
        import select

        fd = self._fd
        if fd is None:
            if not sys.stdin.isatty():
                time.sleep(timeout)
                return None
            fd = sys.stdin.fileno()

        self._ensure_posix_mode()

        try:
            r, _, _ = select.select([fd], [], [], timeout)
        except (InterruptedError, OSError):
            return None
        if not r:
            return None

        try:
            b = os.read(fd, 1)
        except OSError:
            return None
        if not b:
            return None

        first = b[0]
        # Complete multi-byte UTF-8 character if present
        if first >= 0xC0:
            extra = 1 if (first & 0xE0) == 0xC0 else (2 if (first & 0xF0) == 0xE0 else 3)
            buf = bytearray(b)
            for _ in range(extra):
                try:
                    r_u, _, _ = select.select([fd], [], [], 0.01)
                    if not r_u:
                        break
                    nxt = os.read(fd, 1)
                    if not nxt:
                        break
                    buf.extend(nxt)
                except OSError:
                    break
            ch = buf.decode("utf-8", errors="ignore")
        else:
            ch = b.decode("utf-8", errors="ignore")

        if ch in ("\r", "\n"):
            return "ENTER"
        if ch in ("\x7f", "\x08"):
            return "BACKSPACE"
        if ch == "\t":
            return "TAB"
        if ch == "\x03":
            return "CTRL_C"
        if ch == "\x1b":
            seq_buf = bytearray()
            for _ in range(8):
                try:
                    r2, _, _ = select.select([fd], [], [], 0.025 if not seq_buf else 0.008)
                except (InterruptedError, OSError):
                    break
                if not r2:
                    break
                try:
                    part = os.read(fd, 1)
                except OSError:
                    break
                if not part:
                    break
                seq_buf.extend(part)
                cur_s = seq_buf.decode("utf-8", errors="ignore")
                # Stop once a full CSI/SS3 terminator byte is received
                if len(cur_s) >= 2 and cur_s[0] == "O":
                    break
                if len(cur_s) >= 2 and cur_s[0] == "[" and (cur_s[-1].isalpha() or cur_s[-1] == "~"):
                    break
            return _decode_posix_escape_seq(seq_buf.decode("utf-8", errors="ignore"))
        return ch

    @staticmethod
    def render(lines: List[str]) -> None:
        cols, rows = TerminalIO.size()
        out_lines = [ansi_pad(line, cols) for line in lines[:rows]]
        while len(out_lines) < rows:
            out_lines.append(" " * cols)
        frame = "\x1b[H" + "\r\n".join(out_lines)
        sys.stdout.write(frame)
        sys.stdout.flush()


class ScannerTUI:
    """Full-screen interactive TUI for IP scanning, network card status, and USB ports."""

    SORT_MODES = ["ip", "rtt", "ports", "name"]
    PROFILE_ORDER = ["fast", "standard", "deep"]
    MODBUS_VIEW_MODES = ["uint16", "int16", "hex", "dec_hex", "detail"]

    def __init__(
        self,
        initial_target: Optional[str] = None,
        initial_profile: str = "standard",
        custom_ports: Optional[List[int]] = None,
        timeout: float = 0.8,
        workers: int = 96,
        do_snmp: bool = False,
        initial_trend_csv: Optional[str] = None,
        lang: str = "en",
    ) -> None:
        self.lang: str = "vi" if str(lang).strip().lower() == "vi" else "en"
        self.scanner = IPScanner()
        self.interfaces: List[NetworkInterface] = detect_local_interfaces()
        self.target_spec: str = initial_target or (
            self.interfaces[0].cidr if self.interfaces else "192.168.1.0/24"
        )
        self.profile_name: str = initial_profile if initial_profile in PORT_PRESETS else "standard"
        self.custom_ports: Optional[List[int]] = custom_ports
        self.timeout = timeout
        self.workers = workers
        self.do_snmp = do_snmp

        self._lock = threading.Lock()
        self.nodes: List[HostNode] = []
        self.progress = ScanProgress()
        self.scanning = False
        self.scan_thread: Optional[threading.Thread] = None

        self.selected_idx = 0
        self.list_scroll = 0
        self.detail_scroll = 0
        self.sort_idx = 0
        self.filter_text = ""
        self.status_message = ""
        self.status_ts = 0.0

        # Network adapter status view state
        self.adapters: List[NetworkAdapterStatus] = []
        self.adapter_idx = 0
        self.adapter_list_scroll = 0
        self.adapter_detail_scroll = 0

        # USB port scan view state
        self.usb_result: Optional[UsbScanResult] = None
        self.usb_idx = 0
        self.usb_list_scroll = 0
        self.usb_detail_scroll = 0
        self.usb_show_hubs = True

        # Modbus TCP / RTU polling view state
        self.mb_proto: str = "tcp"  # "tcp" or "rtu"
        self.mb_master_ip: str = "Auto"
        self.mb_master_port: int = 0
        self.mb_tcp_ip: str = "127.0.0.1"
        self.mb_tcp_port: int = 502
        self.mb_tcp_target: str = "127.0.0.1:502"
        self.mb_rtu_port: str = "COM1" if IS_WINDOWS else "/dev/ttyUSB0"
        self.mb_baud: int = 9600
        self.mb_bytesize: int = 8
        self.mb_parity: str = "N"
        self.mb_stopbits: int = 1
        self.mb_unit: int = 1
        self.mb_fc: int = 3
        self.mb_addr: int = 0
        self.mb_qty: int = 10
        self.mb_interval: float = 1.0
        self.mb_count: int = 0  # 0 = continuous
        self.mb_serial_ports: List[dict] = []
        self.mb_setup_cursor: int = 0
        self.mb_setup_origin: str = "main"
        self.mb_form: dict = {}
        self._sync_mb_form_from_state()
        self.mb_result: Optional[ModbusPollResult] = None
        self.mb_polling: bool = False
        self.mb_cancel_event: Optional[threading.Event] = None
        self.mb_thread: Optional[threading.Thread] = None
        self.mb_sample_idx: int = 0
        self.mb_list_scroll: int = 0
        self.mb_detail_scroll: int = 0
        self.mb_view_idx: int = 0

        # Modbus Slave Scanner view state
        self.mb_scan_proto: str = "tcp"
        self.mb_scan_target: str = self.target_spec or "127.0.0.1"
        self.mb_scan_port: int = 502
        self.mb_scan_units: str = "1"
        self.mb_scan_com: str = "COM1" if IS_WINDOWS else "/dev/ttyUSB0"
        self.mb_scan_baud: int = 9600
        self.mb_scan_bytesize: int = 8
        self.mb_scan_parity: str = "N"
        self.mb_scan_stopbits: int = 1
        self.mb_scan_fc: int = 3
        self.mb_scan_addr: int = 0
        self.mb_scan_timeout: float = 0.4
        self.mb_scan_workers: int = 32
        self.mb_scan_setup_cursor: int = 0
        self.mb_scan_origin: str = "main"
        self.mb_scan_form: dict = {}
        self._sync_mb_scan_form_from_state()
        self.mb_scan_result: Optional[ModbusSlaveScanResult] = None
        self.mb_scan_progress: ModbusSlaveScanProgress = ModbusSlaveScanProgress()
        self.mb_scanning: bool = False
        self.mb_scan_cancel: Optional[threading.Event] = None
        self.mb_scan_thread: Optional[threading.Thread] = None
        self.mb_scan_idx: int = 0
        self.mb_scan_list_scroll: int = 0
        self.mb_scan_detail_scroll: int = 0

        # Modbus Slave Simulator view state
        self.mb_sim_proto: str = "tcp"
        self.mb_sim_bind_ip: str = "0.0.0.0"
        self.mb_sim_port: int = 502
        self.mb_sim_com: str = "COM1" if IS_WINDOWS else "/dev/ttyUSB0"
        self.mb_sim_baud: int = 9600
        self.mb_sim_bytesize: int = 8
        self.mb_sim_parity: str = "N"
        self.mb_sim_stopbits: int = 1
        self.mb_sim_unit: int = 1
        self.mb_sim_any_unit: bool = False
        self.mb_sim_pattern: str = "static"
        self.mb_sim_start_addr: int = 0
        self.mb_sim_count: int = 20
        self.mb_sim_min_val: int = 0
        self.mb_sim_max_val: int = 1000
        self.mb_sim_tick: float = 1.0
        self.mb_sim_setup_cursor: int = 0
        self.mb_sim_origin: str = "main"
        self.mb_sim_form: dict = {}
        self._sync_mb_sim_form_from_state()
        self.mb_sim_store: ModbusDataStore = ModbusDataStore()
        self.mb_sim_generator: Optional[ModbusValueGenerator] = None
        self.mb_sim_server: Optional[Any] = None
        self.mb_sim_bank: str = "hr"  # "hr", "ir", "co", "di"
        self.mb_sim_reg_idx: int = 0
        self.mb_sim_view_addr: int = 0
        self.mb_sim_list_scroll: int = 0
        self.mb_sim_log_scroll: int = 0
        self.mb_sim_editing: bool = False
        self.mb_sim_edit_buf: str = ""
        self.mb_sim_edit_mode: str = "value"  # "value" or "goto"

        # Ping IP / Host view state
        self.ping_target: str = "8.8.8.8"
        self.ping_count: int = 0  # 0 = continuous
        self.ping_interval: float = 1.0
        self.ping_timeout: float = 1.0
        self.ping_setup_cursor: int = 0
        self.ping_origin: str = "home_menu"
        self.ping_form: dict = {}
        self._sync_ping_form_from_state()
        self.ping_result: Optional[PingResult] = None
        self.ping_running: bool = False
        self.ping_cancel: Optional[threading.Event] = None
        self.ping_thread: Optional[threading.Thread] = None
        self.ping_sample_idx: int = 0
        self.ping_list_scroll: int = 0

        # Numbered Menu cursors
        self.home_menu_cursor: int = 0
        self.modbus_menu_cursor: int = 0
        self.mqtt_menu_cursor: int = 0
        self.help_origin: str = "home_menu"

        # MQTT Broker Scanner view state
        self.mqtt_scan_target: str = self.target_spec or "127.0.0.1"
        self.mqtt_scan_port: int = 1883
        self.mqtt_scan_version: str = "auto"
        self.mqtt_scan_tls: bool = False
        self.mqtt_scan_tls_verify: bool = False
        self.mqtt_scan_user: str = ""
        self.mqtt_scan_pass: str = ""
        self.mqtt_scan_timeout: float = 0.8
        self.mqtt_scan_workers: int = 32
        self.mqtt_scan_check_sys: bool = True
        self.mqtt_scan_setup_cursor: int = 0
        self.mqtt_scan_origin: str = "mqtt_menu"
        self.mqtt_scan_form: dict = {}
        self._sync_mqtt_scan_form_from_state()
        self.mqtt_scan_result: Optional[MqttBrokerScanResult] = None
        self.mqtt_scan_progress: MqttScanProgress = MqttScanProgress()
        self.mqtt_scanning: bool = False
        self.mqtt_scan_cancel: Optional[threading.Event] = None
        self.mqtt_scan_thread: Optional[threading.Thread] = None
        self.mqtt_scan_idx: int = 0
        self.mqtt_scan_list_scroll: int = 0
        self.mqtt_scan_detail_scroll: int = 0

        # MQTT Client (Sub / Pub / Auto-Publish) view state
        self.mqtt_cli_host: str = "127.0.0.1"
        self.mqtt_cli_port: int = 1883
        self.mqtt_cli_version: str = "auto"
        self.mqtt_cli_content_type: str = ""
        self.mqtt_cli_msg_expiry: int = 0
        self.mqtt_cli_user_props: str = ""
        self.mqtt_cli_tls: bool = False
        self.mqtt_cli_tls_verify: bool = False
        self.mqtt_cli_id: str = ""
        self.mqtt_cli_user: str = ""
        self.mqtt_cli_pass: str = ""
        self.mqtt_cli_keepalive: int = 30
        self.mqtt_cli_sub_topics: str = "#"
        self.mqtt_cli_sub_qos: int = 0
        self.mqtt_cli_pub_topic: str = "gbscanner/test"
        self.mqtt_cli_pub_payload: str = '{"val":{val},"seq":{seq}}'
        self.mqtt_cli_pub_qos: int = 0
        self.mqtt_cli_pub_retain: bool = False
        self.mqtt_cli_pattern: str = "json_sensor"
        self.mqtt_cli_min_val: float = 0.0
        self.mqtt_cli_max_val: float = 100.0
        self.mqtt_cli_tick: float = 2.0
        self.mqtt_cli_setup_cursor: int = 0
        self.mqtt_cli_origin: str = "mqtt_menu"
        self.mqtt_cli_form: dict = {}
        self._sync_mqtt_client_form_from_state()
        self.mqtt_client: Optional[MqttClient] = None
        self.mqtt_autopub: Optional[MqttAutoPublisher] = None
        self.mqtt_autopub_on: bool = False
        self.mqtt_cli_msg_idx: int = 0
        self.mqtt_cli_list_scroll: int = 0
        self.mqtt_cli_detail_scroll: int = 0
        self.mqtt_cli_filter: str = ""
        self.mqtt_cli_prompt: Optional[str] = None  # None, "publish", "subscribe", "filter"
        self.mqtt_cli_prompt_buf: str = ""

        # Mini MQTT Broker Simulator view state
        self.mqtt_brk_bind_ip: str = "0.0.0.0"
        self.mqtt_brk_port: int = 1883
        self.mqtt_brk_allow_anon: bool = True
        self.mqtt_brk_user: str = ""
        self.mqtt_brk_pass: str = ""
        self.mqtt_brk_setup_cursor: int = 0
        self.mqtt_brk_origin: str = "mqtt_menu"
        self.mqtt_brk_form: dict = {}
        self._sync_mqtt_broker_form_from_state()
        self.mqtt_broker: Optional[MiniMqttBroker] = None
        self.mqtt_brk_msg_scroll: int = 0
        self.mqtt_brk_prompt: bool = False
        self.mqtt_brk_prompt_buf: str = ""

        # REST API & WebSocket Sub-menu cursors
        self.rest_menu_cursor: int = 0
        self.ws_menu_cursor: int = 0
        self.bac_menu_cursor: int = 0
        self.eip_menu_cursor: int = 0

        # BACnet/IP Discovery / Poll / Simulator state
        self.bac_scan_target: str = "255.255.255.255"
        self.bac_scan_port: int = BACNET_DEFAULT_PORT
        self.bac_scan_timeout: float = 2.0
        self.bac_scan_low: str = ""
        self.bac_scan_high: str = ""
        self.bac_scan_enrich: bool = True
        self.bac_scan_setup_cursor: int = 0
        self.bac_scan_origin: str = "bacnet_menu"
        self.bac_scan_form: dict = {}
        self._sync_bac_scan_form()
        self.bac_scan_result: Optional[BacnetScanResult] = None
        self.bac_scanning: bool = False
        self.bac_scan_cancel: Optional[threading.Event] = None
        self.bac_scan_thread: Optional[threading.Thread] = None
        self.bac_scan_idx: int = 0
        self.bac_scan_list_scroll: int = 0
        self.bac_scan_detail_scroll: int = 0
        self.bac_scan_objects: Dict[int, List[BacnetObjectPoint]] = {}

        self.bac_poll_ip: str = "127.0.0.1"
        self.bac_poll_port: int = BACNET_DEFAULT_PORT
        self.bac_poll_points: str = "AI:0, AI:1, AV:0, BI:0"
        self.bac_poll_interval: float = 1.0
        self.bac_poll_count: int = 0
        self.bac_poll_timeout: float = 1.5
        self.bac_poll_setup_cursor: int = 0
        self.bac_poll_origin: str = "bacnet_menu"
        self.bac_poll_form: dict = {}
        self._sync_bac_poll_form()
        self.bac_poll_result: Optional[BacnetPollResult] = None
        self.bac_polling: bool = False
        self.bac_poll_cancel: Optional[threading.Event] = None
        self.bac_poll_thread: Optional[threading.Thread] = None
        self.bac_poll_idx: int = 0
        self.bac_poll_list_scroll: int = 0
        self.bac_poll_detail_scroll: int = 0
        self.bac_poll_prompt: bool = False
        self.bac_poll_prompt_buf: str = ""

        self.bac_sim_bind: str = "0.0.0.0"
        self.bac_sim_port: int = BACNET_DEFAULT_PORT
        self.bac_sim_dev_id: int = 1234
        self.bac_sim_name: str = "GBScanner-HVAC-Sim"
        self.bac_sim_pattern: str = "sine"
        self.bac_sim_interval: float = 0.8
        self.bac_sim_setup_cursor: int = 0
        self.bac_sim_origin: str = "bacnet_menu"
        self.bac_sim_form: dict = {}
        self._sync_bac_sim_form()
        self.bac_sim_device: Optional[BacnetSimDevice] = None
        self.bac_sim_pt_idx: int = 0
        self.bac_sim_prompt: bool = False
        self.bac_sim_prompt_buf: str = ""

        # EtherNet/IP Discovery / Poll / Simulator state
        self.eip_scan_target: str = "255.255.255.255"
        self.eip_scan_port: int = EIP_DEFAULT_PORT
        self.eip_scan_timeout: float = 2.0
        self.eip_scan_setup_cursor: int = 0
        self.eip_scan_origin: str = "eip_menu"
        self.eip_scan_form: dict = {}
        self._sync_eip_scan_form()
        self.eip_scan_result: Optional[EipScanResult] = None
        self.eip_scanning: bool = False
        self.eip_scan_cancel: Optional[threading.Event] = None
        self.eip_scan_thread: Optional[threading.Thread] = None
        self.eip_scan_idx: int = 0
        self.eip_scan_list_scroll: int = 0
        self.eip_scan_detail_scroll: int = 0

        self.eip_poll_ip: str = "127.0.0.1"
        self.eip_poll_port: int = EIP_DEFAULT_PORT
        self.eip_poll_mode: str = "tag"
        self.eip_poll_targets: str = "Temp_C, Pressure_Bar, Speed_RPM, Setpoint"
        self.eip_poll_slot: str = ""
        self.eip_poll_interval: float = 1.0
        self.eip_poll_count: int = 0
        self.eip_poll_timeout: float = 2.0
        self.eip_poll_setup_cursor: int = 0
        self.eip_poll_origin: str = "eip_menu"
        self.eip_poll_form: dict = {}
        self._sync_eip_poll_form()
        self.eip_poll_result: Optional[EipPollResult] = None
        self.eip_polling: bool = False
        self.eip_poll_cancel: Optional[threading.Event] = None
        self.eip_poll_thread: Optional[threading.Thread] = None
        self.eip_poll_idx: int = 0
        self.eip_poll_list_scroll: int = 0
        self.eip_poll_detail_scroll: int = 0
        self.eip_poll_prompt: bool = False
        self.eip_poll_prompt_buf: str = ""

        self.eip_sim_bind: str = "0.0.0.0"
        self.eip_sim_port: int = EIP_DEFAULT_PORT
        self.eip_sim_name: str = "GBScanner-EIP-Sim"
        self.eip_sim_pattern: str = "sine"
        self.eip_sim_interval: float = 0.8
        self.eip_sim_setup_cursor: int = 0
        self.eip_sim_origin: str = "eip_menu"
        self.eip_sim_form: dict = {}
        self._sync_eip_sim_form()
        self.eip_sim_device: Optional[EipSimDevice] = None
        self.eip_sim_tag_idx: int = 0
        self.eip_sim_prompt: bool = False
        self.eip_sim_prompt_buf: str = ""

        # REST API Client view state
        self.rest_method: str = "GET"
        self.rest_url: str = "http://127.0.0.1:8080/api/data"
        self.rest_verify_tls: bool = False
        self.rest_auth_type: str = "none"
        self.rest_auth_token: str = ""
        self.rest_auth_user: str = ""
        self.rest_auth_pass: str = ""
        self.rest_api_key_hdr: str = "X-API-Key"
        self.rest_headers_spec: str = ""
        self.rest_body: str = ""
        self.rest_count: int = 1
        self.rest_interval: float = 1.0
        self.rest_timeout: float = 5.0
        self.rest_setup_cursor: int = 0
        self.rest_origin: str = "rest_menu"
        self.rest_form: dict = {}
        self._sync_rest_client_form_from_state()
        self.rest_records: List[RestCallRecord] = []
        self.rest_running: bool = False
        self.rest_cancel: Optional[threading.Event] = None
        self.rest_thread: Optional[threading.Thread] = None
        self.rest_idx: int = 0
        self.rest_list_scroll: int = 0
        self.rest_detail_scroll: int = 0
        self.rest_show_headers: bool = False

        # Mock REST Server view state
        self.rest_srv_bind_ip: str = "0.0.0.0"
        self.rest_srv_port: int = 8080
        self.rest_srv_path: str = "/api/data"
        self.rest_srv_any_path: bool = True
        self.rest_srv_status: int = 200
        self.rest_srv_pattern: str = "json_sensor"
        self.rest_srv_template: str = '{"ok":true,"seq":{seq},"value":{val},"ts":"{ts}"}'
        self.rest_srv_min_val: float = 0.0
        self.rest_srv_max_val: float = 100.0
        self.rest_srv_delay_ms: int = 0
        self.rest_srv_cors: bool = True
        self.rest_srv_setup_cursor: int = 0
        self.rest_srv_origin: str = "rest_menu"
        self.rest_srv_form: dict = {}
        self._sync_rest_server_form_from_state()
        self.rest_server: Optional[MockRestServer] = None
        self.rest_srv_log_idx: int = 0
        self.rest_srv_list_scroll: int = 0
        self.rest_srv_detail_scroll: int = 0
        self.rest_srv_prompt: bool = False
        self.rest_srv_prompt_buf: str = ""

        # WebSocket Server Simulator view state
        self.ws_srv_bind_ip: str = "0.0.0.0"
        self.ws_srv_port: int = 8765
        self.ws_srv_path: str = "/ws"
        self.ws_srv_any_path: bool = True
        self.ws_srv_reply_mode: str = "echo"
        self.ws_srv_auto_push: bool = True
        self.ws_srv_pattern: str = "json_sensor"
        self.ws_srv_template: str = '{"seq":{seq},"value":{val},"ts":"{ts}"}'
        self.ws_srv_min_val: float = 0.0
        self.ws_srv_max_val: float = 100.0
        self.ws_srv_interval: float = 1.0
        self.ws_srv_cert: str = ""
        self.ws_srv_key: str = ""
        self.ws_srv_setup_cursor: int = 0
        self.ws_srv_origin: str = "ws_menu"
        self.ws_srv_form: dict = {}
        self._sync_ws_server_form_from_state()
        self.ws_server: Optional[WebSocketSimServer] = None
        self.ws_srv_prompt: bool = False
        self.ws_srv_prompt_buf: str = ""

        # WebSocket Client view state
        self.ws_cli_url: str = "ws://127.0.0.1:8765/ws"
        self.ws_cli_verify_tls: bool = False
        self.ws_cli_headers_spec: str = ""
        self.ws_cli_timeout: float = 4.0
        self.ws_cli_setup_cursor: int = 0
        self.ws_cli_origin: str = "ws_menu"
        self.ws_cli_form: dict = {}
        self._sync_ws_client_form_from_state()
        self.ws_client: Optional[WebSocketClient] = None
        self.ws_cli_msg_idx: int = 0
        self.ws_cli_list_scroll: int = 0
        self.ws_cli_detail_scroll: int = 0
        self.ws_cli_prompt: bool = False
        self.ws_cli_prompt_buf: str = ""

        # Live Trend & CSV Data Recorder state (shared across all protocols)
        self.trend_session: Optional[TrendSession] = None
        self.trend_origin: str = "home_menu"
        self.trend_source: str = ""
        self.trend_ch_idx: int = 0
        self.trend_prompt: Optional[str] = None  # None, "channels", "yscale"
        self.trend_prompt_buf: str = ""
        self.trend_last_sim_ts: float = 0.0
        self.trend_mb_mode_idx: int = 0
        self.trend_record_dir: str = DATARECORD_DIR
        self.trend_csv_files: List[Dict[str, Any]] = []
        self.trend_csv_idx: int = 0
        self.trend_csv_scroll: int = 0
        self.trend_csv_prompt: bool = False
        self.trend_csv_prompt_buf: str = ""
        self.trend_csv_origin: str = "home_menu"
        self.hw_menu_cursor: int = 0

        # Modal / overlay states:
        # "home_menu", "modbus_menu", "main", "range_picker", "filter", "export", "help",
        # "custom_ports", "interfaces", "usb", "ping", "ping_setup",
        # "modbus", "modbus_setup", "modbus_scan", "modbus_scan_setup", "modbus_sim", "modbus_sim_setup"
        self.mode: str = "main" if initial_target else "home_menu"
        self.export_source: str = "main"
        self.input_buffer: str = self.target_spec
        self.iface_cursor: int = 0
        self.recent_targets: List[str] = []
        if self.target_spec:
            self.recent_targets.append(self.target_spec)
        if initial_trend_csv:
            self._open_trend_csv_file(initial_trend_csv, from_mode="home_menu")

    def _set_status(self, msg: str) -> None:
        self.status_message = msg
        self.status_ts = time.monotonic()

    def _tr(self, en_text: str, vi_text: str) -> str:
        return en_text if self.lang == "en" else vi_text

    def _toggle_lang(self) -> None:
        self.lang = "vi" if self.lang == "en" else "en"
        self._set_status(
            "Language switched to English (EN)." if self.lang == "en" else "Đã chuyển giao diện sang Tiếng Việt (VI)."
        )

    def _active_ports(self) -> List[int]:
        if self.custom_ports is not None:
            return self.custom_ports
        return PORT_PRESETS.get(self.profile_name, PORT_PRESETS["standard"])

    def _refresh_adapters(self) -> None:
        self.adapters = scan_network_interfaces(include_loopback=True, include_down=True)
        self.adapter_idx = 0
        self.adapter_list_scroll = 0
        self.adapter_detail_scroll = 0
        up_cnt = sum(1 for a in self.adapters if a.is_up)
        self._set_status(f"Scanned {len(self.adapters)} network cards ({up_cnt} UP).")

    def _refresh_usb(self) -> None:
        self.usb_result = scan_usb_ports(include_hubs=self.usb_show_hubs)
        self.usb_idx = 0
        self.usb_list_scroll = 0
        self.usb_detail_scroll = 0
        self._set_status(
            f"Scanned USB: {self.usb_result.connected_count} devices, "
            f"{self.usb_result.hub_count} hubs, {len(self.usb_result.ports)} physical ports."
        )

    def _sync_mb_form_from_state(self) -> None:
        self.mb_form = {
            "master_ip": self.mb_master_ip,
            "master_port": str(self.mb_master_port),
            "tcp_ip": self.mb_tcp_ip,
            "tcp_port": str(self.mb_tcp_port),
            "com_port": self.mb_rtu_port,
            "baudrate": str(self.mb_baud),
            "unit_id": str(self.mb_unit),
            "address": str(self.mb_addr),
            "quantity": str(self.mb_qty),
            "interval": str(self.mb_interval),
            "count": str(self.mb_count),
        }

    def _modbus_setup_fields(self) -> List[dict]:
        """Single source of truth for Modbus pre-polling Setup Menu fields."""
        fields: List[dict] = [
            {"key": "protocol", "section": "1. Protocol", "label": "Protocol", "kind": "choice", "hint": "←/→ or Space: TCP / RTU"},
        ]
        if self.mb_proto == "tcp":
            fields.extend([
                {"key": "master_ip", "section": "2. Master Port (TCP)", "label": "Master Bind IP", "kind": "text", "hint": "←/→ local NIC or type IP (Auto = any)"},
                {"key": "master_port", "section": "2. Master Port (TCP)", "label": "Master Local Port", "kind": "int", "hint": "0 = Auto ephemeral port"},
                {"key": "tcp_ip", "section": "3. Target Slave & ID", "label": "Target Slave IP", "kind": "text", "hint": "IP or hostname of Modbus TCP device"},
                {"key": "tcp_port", "section": "3. Target Slave & ID", "label": "Target TCP Port", "kind": "int", "hint": "Default Modbus TCP port: 502"},
                {"key": "unit_id", "section": "3. Target Slave & ID", "label": "Slave / Unit ID", "kind": "int", "hint": "0..255 (←/→ step)"},
            ])
        else:
            fields.extend([
                {"key": "com_port", "section": "2. Master Port (RTU / COM)", "label": "COM / Serial Port", "kind": "text", "hint": "←/→ detected ports or type (COM3, /dev/ttyUSB0)"},
                {"key": "baudrate", "section": "2. Master Port (RTU / COM)", "label": "Baud Rate", "kind": "int", "hint": "←/→ presets (9600, 19200, 115200...) or type"},
                {"key": "bytesize", "section": "2. Master Port (RTU / COM)", "label": "Data Bits", "kind": "choice", "hint": "←/→ 7 or 8 bits"},
                {"key": "parity", "section": "2. Master Port (RTU / COM)", "label": "Parity", "kind": "choice", "hint": "←/→ N (None), E (Even), O (Odd)"},
                {"key": "stopbits", "section": "2. Master Port (RTU / COM)", "label": "Stop Bits", "kind": "choice", "hint": "←/→ 1 or 2"},
                {"key": "unit_id", "section": "3. Target Slave ID", "label": "Slave / Unit ID", "kind": "int", "hint": "1..247 (←/→ step)"},
            ])
        fields.extend([
            {"key": "function_code", "section": "4. Modbus Read Command", "label": "Function Code", "kind": "choice", "hint": "←/→ FC01 Coils, FC02 Inputs, FC03 Holding, FC04 InputReg"},
            {"key": "address", "section": "4. Modbus Read Command", "label": "Start Address", "kind": "int", "hint": "Starting register/coil address (0..65535)"},
            {"key": "quantity", "section": "4. Modbus Read Command", "label": "Quantity", "kind": "int", "hint": "Registers (1..125) or Coils (1..2000)"},
            {"key": "interval", "section": "4. Modbus Read Command", "label": "Poll Interval (s)", "kind": "float", "hint": "Seconds between cycles (e.g. 1.0)"},
            {"key": "count", "section": "4. Modbus Read Command", "label": "Poll Count", "kind": "int", "hint": "0 = Continuous until stopped"},
            {"key": "start", "section": "5. Action", "label": "Start Polling", "kind": "action", "hint": "Press [Enter] or [Space] to start polling"},
        ])
        return fields

    def _open_modbus_view(self, from_mode: str = "main") -> None:
        self.mb_serial_ports = list_serial_ports()
        if self.mb_serial_ports and self.mb_rtu_port in ("COM1", "/dev/ttyUSB0"):
            self.mb_rtu_port = self.mb_serial_ports[0]["port"]
        if from_mode == "main":
            nodes = self._filtered_sorted_nodes()
            if nodes and 0 <= self.selected_idx < len(nodes):
                sel = nodes[self.selected_idx]
                self.mb_tcp_ip = sel.ip
                self.mb_tcp_port = 502
                self.mb_tcp_target = f"{sel.ip}:502"
        elif from_mode == "usb" and self.usb_result and self.usb_result.devices:
            if 0 <= self.usb_idx < len(self.usb_result.devices):
                dev = self.usb_result.devices[self.usb_idx]
                for ep in dev.attached_nodes:
                    if ep.startswith("/dev/tty") or ep.upper().startswith("COM"):
                        self.mb_rtu_port = ep
                        self.mb_proto = "rtu"
                        break
        self.mb_setup_origin = from_mode
        self.mb_setup_cursor = 0
        self._sync_mb_form_from_state()
        self.mode = "modbus_setup"

    def _stop_modbus_poll(self) -> None:
        if self.mb_cancel_event is not None:
            self.mb_cancel_event.set()
        if self.mb_thread and self.mb_thread.is_alive():
            self.mb_thread.join(timeout=1.0)
        with self._lock:
            self.mb_polling = False

    def _start_modbus_poll(self) -> None:
        self._stop_modbus_poll()
        cancel_ev = threading.Event()
        self.mb_cancel_event = cancel_ev
        proto = self.mb_proto
        tcp_ip = self.mb_tcp_ip
        tcp_port = self.mb_tcp_port
        tcp_target = f"{tcp_ip}:{tcp_port}"
        self.mb_tcp_target = tcp_target
        master_ip = self.mb_master_ip
        master_port = self.mb_master_port
        rtu_port = self.mb_rtu_port
        baud = self.mb_baud
        bytesize = self.mb_bytesize
        parity = self.mb_parity
        stopbits = self.mb_stopbits
        unit_id = self.mb_unit
        fc = self.mb_fc
        addr = self.mb_addr
        qty = self.mb_qty
        count = self.mb_count
        interval = self.mb_interval
        timeout = max(self.timeout, 0.5)

        initial_res = ModbusPollResult(
            protocol="modbus_tcp" if proto == "tcp" else "modbus_rtu",
            target=tcp_target if proto == "tcp" else rtu_port,
            unit_id=unit_id,
            function_code=fc,
            function_name=MODBUS_FUNCTIONS.get(fc, f"FC {fc}"),
            address=addr,
            quantity=qty,
            count=count,
            interval_sec=interval,
            timeout_sec=timeout,
            serial_params=None if proto == "tcp" else {
                "baudrate": baud,
                "bytesize": bytesize,
                "parity": parity,
                "stopbits": stopbits,
            },
        )
        with self._lock:
            self.mb_result = initial_res
            self.mb_sample_idx = 0
            self.mb_list_scroll = 0
            self.mb_detail_scroll = 0
            self.mb_polling = True

        def _on_sample(sample: ModbusPollSample) -> None:
            with self._lock:
                if self.mb_result is not None:
                    self.mb_result.samples.append(sample)
                    self.mb_sample_idx = len(self.mb_result.samples) - 1
            self._feed_trend_modbus_sample(sample, fc, addr)

        def _worker() -> None:
            try:
                if proto == "tcp":
                    final_res = poll_modbus_tcp(
                        ip=tcp_ip,
                        port=tcp_port,
                        unit_id=unit_id,
                        function_code=fc,
                        address=addr,
                        quantity=qty,
                        count=count,
                        interval=interval,
                        timeout=timeout,
                        source_ip=master_ip,
                        source_port=master_port,
                        on_sample=_on_sample,
                        cancel_event=cancel_ev,
                    )
                else:
                    final_res = poll_modbus_rtu(
                        com_port=rtu_port,
                        baudrate=baud,
                        bytesize=bytesize,
                        parity=parity,
                        stopbits=stopbits,
                        unit_id=unit_id,
                        function_code=fc,
                        address=addr,
                        quantity=qty,
                        count=count,
                        interval=interval,
                        timeout=timeout,
                        on_sample=_on_sample,
                        cancel_event=cancel_ev,
                    )
                with self._lock:
                    self.mb_result = final_res
                    if final_res.samples:
                        self.mb_sample_idx = len(final_res.samples) - 1
            except Exception as exc:
                self._set_status(f"Modbus poll error: {exc}")
            finally:
                with self._lock:
                    self.mb_polling = False

        self.mb_thread = threading.Thread(target=_worker, daemon=True)
        self.mb_thread.start()
        self._set_status(f"Started Modbus {'TCP' if proto == 'tcp' else 'RTU'} polling...")

    def _cycle_modbus_field(self, key: str, step: int) -> None:
        if key == "protocol":
            self.mb_proto = "rtu" if self.mb_proto == "tcp" else "tcp"
            if self.mb_proto == "rtu":
                self.mb_serial_ports = list_serial_ports()
                if self.mb_serial_ports and self.mb_form.get("com_port", "") in ("", "COM1", "/dev/ttyUSB0"):
                    self.mb_rtu_port = self.mb_serial_ports[0]["port"]
                    self.mb_form["com_port"] = self.mb_rtu_port
            return
        if key == "master_ip":
            opts = ["Auto"] + [i.ip for i in self.interfaces if not i.is_loopback]
            cur = self.mb_form.get("master_ip", "Auto")
            idx = (opts.index(cur) + step) % len(opts) if cur in opts else 0
            self.mb_form["master_ip"] = opts[idx]
            return
        if key == "com_port":
            self.mb_serial_ports = list_serial_ports()
            opts = [p["port"] for p in self.mb_serial_ports]
            if opts:
                cur = self.mb_form.get("com_port", "")
                idx = (opts.index(cur) + step) % len(opts) if cur in opts else 0
                self.mb_form["com_port"] = opts[idx]
            else:
                self._set_status("No COM ports auto-detected; type port path directly.")
            return
        if key == "baudrate":
            presets = ["1200", "2400", "4800", "9600", "19200", "38400", "57600", "115200"]
            cur = self.mb_form.get("baudrate", "9600")
            idx = (presets.index(cur) + step) % len(presets) if cur in presets else presets.index("9600")
            self.mb_form["baudrate"] = presets[idx]
            return
        if key == "bytesize":
            self.mb_bytesize = 7 if self.mb_bytesize == 8 else 8
            return
        if key == "parity":
            order = ["N", "E", "O"]
            self.mb_parity = order[(order.index(self.mb_parity) + step) % len(order)]
            return
        if key == "stopbits":
            self.mb_stopbits = 2 if self.mb_stopbits == 1 else 1
            return
        if key == "function_code":
            self.mb_fc = ((self.mb_fc - 1 + step) % 4) + 1
            return
        if key in ("unit_id", "address", "quantity", "count", "tcp_port", "master_port"):
            limits = {
                "unit_id": (0, 247 if self.mb_proto == "rtu" else 255),
                "address": (0, 65535),
                "quantity": (1, 2000 if self.mb_fc in (1, 2) else 125),
                "count": (0, 100000),
                "tcp_port": (1, 65535),
                "master_port": (0, 65535),
            }
            lo, hi = limits[key]
            try:
                val = int(self.mb_form.get(key) or lo)
            except ValueError:
                val = lo
            self.mb_form[key] = str(max(lo, min(hi, val + step)))

    def _commit_modbus_setup(self) -> bool:
        """Validate setup form, update state, and start polling. Return True on success."""
        try:
            unit_id = int((self.mb_form.get("unit_id") or "").strip())
            address = int((self.mb_form.get("address") or "").strip())
            quantity = int((self.mb_form.get("quantity") or "").strip())
            interval = float((self.mb_form.get("interval") or "").strip())
            count = int((self.mb_form.get("count") or "").strip())
            if interval < 0:
                raise ValueError("Poll interval must be >= 0.")
            if count < 0:
                raise ValueError("Poll count must be >= 0.")
            validate_modbus_params(
                unit_id=unit_id,
                function_code=self.mb_fc,
                address=address,
                quantity=quantity,
                is_rtu=(self.mb_proto == "rtu"),
            )

            if self.mb_proto == "tcp":
                raw_ip = (self.mb_form.get("tcp_ip") or "").strip()
                raw_port = int((self.mb_form.get("tcp_port") or "502").strip())
                host, port = parse_ip_port(raw_ip, default_port=raw_port)
                if not (1 <= port <= 65535):
                    raise ValueError(f"TCP port must be 1..65535 (got {port}).")
                master_ip = (self.mb_form.get("master_ip") or "Auto").strip() or "Auto"
                master_port = int((self.mb_form.get("master_port") or "0").strip())
                if not (0 <= master_port <= 65535):
                    raise ValueError(f"Master local port must be 0..65535 (got {master_port}).")
                self.mb_master_ip = master_ip
                self.mb_master_port = master_port
                self.mb_tcp_ip = host
                self.mb_tcp_port = port
                self.mb_tcp_target = f"{host}:{port}"
            else:
                com_port = (self.mb_form.get("com_port") or "").strip()
                if not com_port:
                    raise ValueError("COM / Serial port cannot be empty.")
                baud = int((self.mb_form.get("baudrate") or "").strip())
                if baud <= 0:
                    raise ValueError("Baud rate must be > 0.")
                self.mb_rtu_port = com_port
                self.mb_baud = baud

            self.mb_unit = unit_id
            self.mb_addr = address
            self.mb_qty = quantity
            self.mb_interval = interval
            self.mb_count = count
            self._sync_mb_form_from_state()
        except ValueError as exc:
            self._set_status(f"Setup error: {exc}")
            return False

        self.mode = "modbus"
        self._start_modbus_poll()
        return True

    def _stop_all_background(self) -> None:
        self._stop_trend_recording_if_active()
        self.scanner.cancel()
        self._stop_modbus_poll()
        self._stop_modbus_scan()
        self._stop_modbus_sim()
        self._stop_ping()
        self._stop_mqtt_scan()
        self._disconnect_mqtt_client()
        self._stop_mqtt_broker()
        self._stop_rest_client()
        self._stop_rest_server()
        self._stop_ws_server()
        self._disconnect_ws_client()
        self._stop_bac_scan()
        self._stop_bac_poll()
        self._stop_bac_sim()
        self._stop_eip_scan()
        self._stop_eip_poll()
        self._stop_eip_sim()

    # --- Live Trend & CSV Recorder Controllers (All Protocols) ---

    TREND_MB_MODES: List[Tuple[bool, float, str]] = [
        (False, 1.0, "UINT16 x1"),
        (True, 1.0, "INT16 x1"),
        (False, 0.1, "UINT16 x0.1"),
        (True, 0.1, "INT16 x0.1"),
        (False, 0.01, "UINT16 x0.01"),
        (True, 0.01, "INT16 x0.01"),
    ]

    @staticmethod
    def _trend_modbus_bank_prefix(fc: int) -> str:
        return {1: "CO", 2: "DI", 3: "HR", 4: "IR"}.get(fc, "REG")

    def _trend_decode_modbus_val(self, raw_val: int, is_coil: bool = False) -> float:
        if is_coil:
            return 1.0 if raw_val else 0.0
        signed, scale, _ = self.TREND_MB_MODES[self.trend_mb_mode_idx % len(self.TREND_MB_MODES)]
        v = to_signed_16(raw_val) if signed else raw_val
        return round(v * scale, 4)

    def _stop_trend_recording_if_active(self) -> None:
        if self.trend_session is not None and self.trend_session.is_recording:
            fp, rows = self.trend_session.stop_record()
            if fp:
                self._set_status(f"Stopped & saved CSV ({rows} rows) -> {fp}")

    def _trend_source_meta(self, source: str) -> Tuple[str, str]:
        if source == "ping":
            return "ping", f"Ping Live Trend ({self.ping_target})"
        if source == "modbus":
            tgt = f"{self.mb_tcp_ip}:{self.mb_tcp_port}" if self.mb_proto == "tcp" else self.mb_rtu_port
            return "modbus", f"Modbus Poller Trend ({tgt} FC{self.mb_fc:02d}@{self.mb_addr})"
        if source == "modbus_sim":
            return "modbus_sim", f"Modbus Slave Sim Trend ({self.mb_sim_bank.upper()}@{self.mb_sim_view_addr})"
        if source == "mqtt_client":
            return "mqtt", f"MQTT Client Trend ({self.mqtt_cli_host}:{self.mqtt_cli_port})"
        if source == "mqtt_broker":
            return "mqtt_broker", f"Mini MQTT Broker Trend ({self.mqtt_brk_bind_ip}:{self.mqtt_brk_port})"
        if source == "rest_client":
            return "rest", f"REST API Client Trend ({self.rest_method} {self.rest_url})"
        if source == "rest_server":
            return "rest_mock", f"Mock REST Server Trend ({self.rest_srv_bind_ip}:{self.rest_srv_port})"
        if source == "ws_client":
            return "ws_client", f"WebSocket Client Trend ({self.ws_cli_url})"
        if source == "ws_server":
            return "ws_server", f"WebSocket Server Trend ({self.ws_srv_bind_ip}:{self.ws_srv_port}{self.ws_srv_path})"
        if source == "bacnet":
            return "bacnet", f"BACnet/IP Poller Trend ({self.bac_poll_ip}:{self.bac_poll_port})"
        if source == "bacnet_sim":
            return "bacnet_sim", f"BACnet/IP Sim Trend (Dev {self.bac_sim_dev_id} @{self.bac_sim_port})"
        if source == "eip":
            return "eip", f"EtherNet/IP Poller Trend ({self.eip_poll_ip}:{self.eip_poll_port})"
        if source == "eip_sim":
            return "eip_sim", f"EtherNet/IP Sim Trend ({self.eip_sim_name} @{self.eip_sim_port})"
        return "generic", "Live Trend"

    def _backfill_trend_from_source(self, source: str, session: TrendSession) -> None:
        base_m = time.monotonic()
        if source == "ping":
            with self._lock:
                samples = list(self.ping_result.samples) if self.ping_result else []
            n = len(samples)
            for idx, s in enumerate(samples):
                if s.ok and s.rtt_ms is not None:
                    session.add_sample({"RTT (ms)": float(s.rtt_ms)}, timestamp_iso=s.timestamp, mono_ts=base_m - (n - 1 - idx))
        elif source == "modbus":
            with self._lock:
                res = self.mb_result
                samples_mb = list(res.samples) if res else []
                fc = res.function_code if res else self.mb_fc
                addr = res.address if res else self.mb_addr
            prefix = self._trend_modbus_bank_prefix(fc)
            is_coil = fc in (1, 2)
            n = len(samples_mb)
            for idx, s in enumerate(samples_mb):
                if s.ok and s.values:
                    vals = {
                        f"{prefix}[{addr + i}]": self._trend_decode_modbus_val(v, is_coil=is_coil)
                        for i, v in enumerate(s.values)
                    }
                    session.add_sample(vals, timestamp_iso=s.timestamp, mono_ts=base_m - (n - 1 - idx))
        elif source == "modbus_sim":
            self._sample_modbus_sim_trend(force=True)
        elif source == "mqtt_client" and self.mqtt_client is not None:
            msgs = self.mqtt_client.get_messages(300)
            n = len(msgs)
            for idx, m in enumerate(msgs):
                if m.direction == "RX":
                    fields = extract_numeric_fields(m.payload_text, prefix=m.topic)
                    if fields:
                        session.add_sample(dict(fields), timestamp_iso=m.timestamp, mono_ts=base_m - (n - 1 - idx) * 0.2)
        elif source == "mqtt_broker" and self.mqtt_broker is not None:
            msgs = self.mqtt_broker.get_messages(300)
            n = len(msgs)
            for idx, m in enumerate(msgs):
                fields = extract_numeric_fields(m.payload_text, prefix=m.topic)
                if fields:
                    session.add_sample(dict(fields), timestamp_iso=m.timestamp, mono_ts=base_m - (n - 1 - idx) * 0.2)
        elif source == "rest_client":
            with self._lock:
                recs = list(self.rest_records)
            n = len(recs)
            for idx, rec in enumerate(recs):
                vals: Dict[str, float] = {}
                if rec.rtt_ms is not None:
                    vals["RTT (ms)"] = float(rec.rtt_ms)
                for k, v in extract_numeric_fields(rec.resp_body):
                    vals[k] = v
                if vals:
                    session.add_sample(vals, timestamp_iso=rec.timestamp, mono_ts=base_m - (n - 1 - idx))
        elif source == "rest_server" and self.rest_server is not None:
            logs = self.rest_server.get_logs(200)
            n = len(logs)
            for idx, entry in enumerate(logs):
                vals = dict(extract_numeric_fields(entry.req_body))
                vals["resp_size (B)"] = float(entry.resp_size)
                session.add_sample(vals, timestamp_iso=entry.timestamp, mono_ts=base_m - (n - 1 - idx) * 0.5)
        elif source == "ws_client" and self.ws_client is not None:
            msgs = self.ws_client.get_messages(300)
            n = len(msgs)
            for idx, m in enumerate(msgs):
                if m.direction == "RX":
                    fields = extract_numeric_fields(m.payload_text)
                    if fields:
                        session.add_sample(dict(fields), timestamp_iso=m.timestamp, mono_ts=base_m - (n - 1 - idx) * 0.2)
        elif source == "ws_server" and self.ws_server is not None:
            msgs = self.ws_server.get_messages(300)
            n = len(msgs)
            for idx, m in enumerate(msgs):
                fields = extract_numeric_fields(m.payload_text)
                if fields:
                    session.add_sample(dict(fields), timestamp_iso=m.timestamp, mono_ts=base_m - (n - 1 - idx) * 0.2)
        elif source == "bacnet":
            with self._lock:
                samples_bac = list(self.bac_poll_result.samples) if self.bac_poll_result else []
            n = len(samples_bac)
            for idx, s in enumerate(samples_bac):
                vals = {k: float(v) for k, v in s.values.items() if isinstance(v, (int, float))}
                if vals:
                    session.add_sample(vals, timestamp_iso=s.timestamp, mono_ts=base_m - (n - 1 - idx))
        elif source == "bacnet_sim":
            self._sample_bacnet_sim_trend(force=True)
        elif source == "eip":
            with self._lock:
                samples_eip = list(self.eip_poll_result.samples) if self.eip_poll_result else []
            n = len(samples_eip)
            for idx, s in enumerate(samples_eip):
                vals = {k: float(v) for k, v in s.values.items() if isinstance(v, (int, float))}
                if vals:
                    session.add_sample(vals, timestamp_iso=s.timestamp, mono_ts=base_m - (n - 1 - idx))
        elif source == "eip_sim":
            self._sample_eip_sim_trend(force=True)

    def _open_trend_view(self, source: str) -> None:
        proto, title = self._trend_source_meta(source)
        # Reuse active session if returning to same protocol source; otherwise create fresh session
        if self.trend_session is None or self.trend_source != source:
            self._stop_trend_recording_if_active()
            session = TrendSession(
                protocol=proto,
                title=title,
                window_size=120,
                style="line",
                max_channels=6,
                record_dir=self.trend_record_dir,
            )
            self.trend_session = session
            self.trend_source = source
            self.trend_ch_idx = 0
            self.trend_prompt = None
            self.trend_prompt_buf = ""
            self._backfill_trend_from_source(source, session)
        else:
            self.trend_session.title = title
        self.trend_origin = source
        self.mode = "trend"

    def _open_trend_csv_picker(self, from_mode: str = "home_menu") -> None:
        self.trend_csv_origin = from_mode
        self.trend_csv_files = list_trend_csv_files(self.trend_record_dir)
        self.trend_csv_idx = 0
        self.trend_csv_scroll = 0
        self.trend_csv_prompt = False
        self.trend_csv_prompt_buf = ""
        self.mode = "trend_csv_picker"
        if self.trend_csv_files:
            self._set_status(f"Found {len(self.trend_csv_files)} CSV file(s) in {self.trend_record_dir}/")
        else:
            self._set_status(f"No CSV files in {self.trend_record_dir}/. Press [2] to enter any CSV path.")

    def _open_trend_csv_file(self, filepath: str, from_mode: str = "trend_csv_picker") -> bool:
        try:
            session = load_trend_from_csv(filepath)
        except (ValueError, OSError) as exc:
            self._set_status(f"CSV load error: {exc}")
            return False
        self._stop_trend_recording_if_active()
        self.trend_session = session
        self.trend_source = "csv"
        self.trend_origin = from_mode
        self.trend_ch_idx = 0
        self.trend_prompt = None
        self.trend_prompt_buf = ""
        self.mode = "trend"
        self._set_status(
            f"Loaded CSV '{os.path.basename(filepath)}' ({session.total_samples} rows, "
            f"{len(session.get_channels())} channels). Use ←/→ to pan, [4] to zoom."
        )
        return True

    def _feed_trend_ping_sample(self, sample: PingSample) -> None:
        ts = self.trend_session
        if ts is None or self.trend_source != "ping":
            return
        if sample.ok and sample.rtt_ms is not None:
            ts.add_sample({"RTT (ms)": float(sample.rtt_ms)}, timestamp_iso=sample.timestamp)

    def _feed_trend_modbus_sample(self, sample: ModbusPollSample, fc: int, addr: int) -> None:
        ts = self.trend_session
        if ts is None or self.trend_source != "modbus":
            return
        if sample.ok and sample.values:
            prefix = self._trend_modbus_bank_prefix(fc)
            is_coil = fc in (1, 2)
            vals = {
                f"{prefix}[{addr + i}]": self._trend_decode_modbus_val(v, is_coil=is_coil)
                for i, v in enumerate(sample.values)
            }
            ts.add_sample(vals, timestamp_iso=sample.timestamp)

    def _sample_modbus_sim_trend(self, force: bool = False) -> None:
        ts = self.trend_session
        if ts is None or self.trend_source != "modbus_sim":
            return
        now = time.monotonic()
        if not force and (now - self.trend_last_sim_ts) < 0.25:
            return
        self.trend_last_sim_ts = now
        bank = self.mb_sim_bank
        prefix = bank.upper()
        is_coil = bank in ("co", "di")
        start = self.mb_sim_view_addr
        qty = min(64, max(6, self.mb_sim_count))
        raw_vals = self.mb_sim_store.get_bank(bank, start, qty)
        vals = {
            f"{prefix}[{start + i}]": self._trend_decode_modbus_val(v, is_coil=is_coil)
            for i, v in enumerate(raw_vals)
        }
        ts.add_sample(vals)

    def _feed_trend_bacnet_sample(self, sample: BacnetPollSample) -> None:
        ts = self.trend_session
        if ts is None or self.trend_source != "bacnet":
            return
        vals = {k: float(v) for k, v in sample.values.items() if isinstance(v, (int, float))}
        if vals:
            ts.add_sample(vals, timestamp_iso=sample.timestamp)

    def _sample_bacnet_sim_trend(self, force: bool = False) -> None:
        ts = self.trend_session
        if ts is None or self.trend_source != "bacnet_sim" or not self.bac_sim_device:
            return
        now = time.monotonic()
        if not force and (now - self.trend_last_sim_ts) < 0.35:
            return
        self.trend_last_sim_ts = now
        vals = self.bac_sim_device.get_numeric_snapshot()
        if vals:
            ts.add_sample(vals)

    def _feed_trend_eip_sample(self, sample: EipPollSample) -> None:
        ts = self.trend_session
        if ts is None or self.trend_source != "eip":
            return
        vals = {k: float(v) for k, v in sample.values.items() if isinstance(v, (int, float))}
        if vals:
            ts.add_sample(vals, timestamp_iso=sample.timestamp)

    def _sample_eip_sim_trend(self, force: bool = False) -> None:
        ts = self.trend_session
        if ts is None or self.trend_source != "eip_sim" or not self.eip_sim_device:
            return
        now = time.monotonic()
        if not force and (now - self.trend_last_sim_ts) < 0.35:
            return
        self.trend_last_sim_ts = now
        vals = self.eip_sim_device.get_numeric_snapshot()
        if vals:
            ts.add_sample(vals)

    def _feed_trend_mqtt_client_msg(self, msg: MqttMessage) -> None:
        ts = self.trend_session
        if ts is None or self.trend_source != "mqtt_client":
            return
        if msg.direction != "RX":
            return
        fields = extract_numeric_fields(msg.payload_text, prefix=msg.topic)
        if fields:
            ts.add_sample(dict(fields), timestamp_iso=msg.timestamp)

    def _feed_trend_mqtt_broker_msg(self, msg: MqttMessage) -> None:
        ts = self.trend_session
        if ts is None or self.trend_source != "mqtt_broker":
            return
        fields = extract_numeric_fields(msg.payload_text, prefix=msg.topic)
        if fields:
            ts.add_sample(dict(fields), timestamp_iso=msg.timestamp)

    def _feed_trend_rest_client_rec(self, rec: RestCallRecord) -> None:
        ts = self.trend_session
        if ts is None or self.trend_source != "rest_client":
            return
        vals: Dict[str, float] = {}
        if rec.rtt_ms is not None:
            vals["RTT (ms)"] = float(rec.rtt_ms)
        for k, v in extract_numeric_fields(rec.resp_body):
            vals[k] = v
        if vals:
            ts.add_sample(vals, timestamp_iso=rec.timestamp)

    def _feed_trend_rest_server_log(self, entry: RestServerLogEntry) -> None:
        ts = self.trend_session
        if ts is None or self.trend_source != "rest_server":
            return
        vals = dict(extract_numeric_fields(entry.req_body))
        vals["resp_size (B)"] = float(entry.resp_size)
        ts.add_sample(vals, timestamp_iso=entry.timestamp)

    def _feed_trend_ws_client_msg(self, msg: WsMessage) -> None:
        ts = self.trend_session
        if ts is None or self.trend_source != "ws_client":
            return
        if msg.direction != "RX":
            return
        fields = extract_numeric_fields(msg.payload_text)
        if fields:
            ts.add_sample(dict(fields), timestamp_iso=msg.timestamp)

    def _feed_trend_ws_server_msg(self, msg: WsMessage) -> None:
        ts = self.trend_session
        if ts is None or self.trend_source != "ws_server":
            return
        fields = extract_numeric_fields(msg.payload_text)
        if fields:
            ts.add_sample(dict(fields), timestamp_iso=msg.timestamp)

    # --- Ping IP / Host Controllers ---

    def _sync_ping_form_from_state(self) -> None:
        self.ping_form = {
            "target": self.ping_target,
            "count": str(self.ping_count),
            "interval": str(self.ping_interval),
            "timeout": str(self.ping_timeout),
        }

    def _ping_setup_fields(self) -> List[dict]:
        return [
            {"key": "target", "section": "1. Ping Target", "label": "IP / Hostname", "kind": "text", "hint": "Type IP (192.168.1.1, 8.8.8.8) or hostname (google.com)"},
            {"key": "count", "section": "2. Ping Options", "label": "Ping Count", "kind": "int", "hint": "0 = Continuous, or ←/→ presets (4, 10, 20, 50, 100)"},
            {"key": "interval", "section": "2. Ping Options", "label": "Interval (s)", "kind": "float", "hint": "Seconds between pings (default: 1.0)"},
            {"key": "timeout", "section": "2. Ping Options", "label": "Timeout (s)", "kind": "float", "hint": "Per-ping timeout in seconds (default: 1.0)"},
            {"key": "start", "section": "3. Action", "label": "Start Ping", "kind": "action", "hint": "Press [Enter] or [Space] to start pinging"},
        ]

    def _open_ping_view(self, from_mode: str = "home_menu") -> None:
        if from_mode == "main":
            nodes = self._filtered_sorted_nodes()
            if nodes and 0 <= self.selected_idx < len(nodes):
                self.ping_target = nodes[self.selected_idx].ip
        self.ping_origin = from_mode
        self.ping_setup_cursor = 0
        self._sync_ping_form_from_state()
        self.mode = "ping_setup"

    def _stop_ping(self) -> None:
        if self.ping_cancel is not None:
            self.ping_cancel.set()
        if self.ping_thread and self.ping_thread.is_alive():
            self.ping_thread.join(timeout=1.0)
        with self._lock:
            self.ping_running = False

    def _start_ping(self) -> None:
        self._stop_ping()
        cancel_ev = threading.Event()
        self.ping_cancel = cancel_ev
        target = self.ping_target
        count = self.ping_count
        interval = self.ping_interval
        timeout = self.ping_timeout

        try:
            resolved_ip = resolve_ping_target(target)
        except ValueError as exc:
            self._set_status(f"Ping error: {exc}")
            return

        init_res = PingResult(
            target=target,
            resolved_ip=resolved_ip,
            count=count,
            interval_sec=interval,
            timeout_sec=timeout,
        )
        with self._lock:
            self.ping_result = init_res
            self.ping_sample_idx = 0
            self.ping_list_scroll = 0
            self.ping_running = True

        def _on_sample(sample: PingSample) -> None:
            with self._lock:
                if self.ping_result is not None:
                    self.ping_result.samples.append(sample)
                    self.ping_sample_idx = len(self.ping_result.samples) - 1
            self._feed_trend_ping_sample(sample)

        def _worker() -> None:
            try:
                final_res = run_ping_session(
                    target=target,
                    count=count,
                    interval=interval,
                    timeout=timeout,
                    on_sample=_on_sample,
                    cancel_event=cancel_ev,
                )
                with self._lock:
                    self.ping_result = final_res
                    if final_res.samples:
                        self.ping_sample_idx = len(final_res.samples) - 1
            except Exception as exc:
                self._set_status(f"Ping error: {exc}")
            finally:
                with self._lock:
                    self.ping_running = False

        self.ping_thread = threading.Thread(target=_worker, daemon=True)
        self.ping_thread.start()
        self._set_status(f"Pinging {target} ({resolved_ip})...")

    def _cycle_ping_field(self, key: str, step: int) -> None:
        if key == "count":
            presets = ["0", "4", "10", "20", "50", "100"]
            cur = self.ping_form.get("count", "0")
            idx = (presets.index(cur) + step) % len(presets) if cur in presets else 0
            self.ping_form["count"] = presets[idx]
        elif key == "interval":
            presets = ["0.2", "0.5", "1.0", "2.0", "5.0"]
            cur = self.ping_form.get("interval", "1.0")
            idx = (presets.index(cur) + step) % len(presets) if cur in presets else 2
            self.ping_form["interval"] = presets[idx]
        elif key == "timeout":
            presets = ["0.5", "1.0", "2.0", "3.0", "5.0"]
            cur = self.ping_form.get("timeout", "1.0")
            idx = (presets.index(cur) + step) % len(presets) if cur in presets else 1
            self.ping_form["timeout"] = presets[idx]

    def _commit_ping_setup(self) -> bool:
        try:
            target = (self.ping_form.get("target") or "").strip()
            resolve_ping_target(target)
            count = int((self.ping_form.get("count") or "0").strip())
            interval = float((self.ping_form.get("interval") or "1.0").strip())
            timeout = float((self.ping_form.get("timeout") or "1.0").strip())
            if count < 0:
                raise ValueError("Ping count must be >= 0 (0 = continuous).")
            if interval < 0:
                raise ValueError("Interval must be >= 0.")
            if timeout <= 0:
                raise ValueError("Timeout must be > 0.")
            self.ping_target = target
            self.ping_count = count
            self.ping_interval = interval
            self.ping_timeout = timeout
            self._sync_ping_form_from_state()
        except ValueError as exc:
            self._set_status(f"Ping setup error: {exc}")
            return False

        self.mode = "ping"
        self._start_ping()
        return True

    # --- MQTT Broker Scanner Controllers ---

    def _sync_mqtt_scan_form_from_state(self) -> None:
        self.mqtt_scan_form = {
            "target_spec": self.mqtt_scan_target,
            "port": str(self.mqtt_scan_port),
            "username": self.mqtt_scan_user,
            "password": self.mqtt_scan_pass,
            "timeout": str(self.mqtt_scan_timeout),
            "workers": str(self.mqtt_scan_workers),
        }

    def _mqtt_scan_setup_fields(self) -> List[dict]:
        return [
            {"key": "target_spec", "section": "1. Target & Protocol", "label": "Target IP / CIDR", "kind": "text", "hint": "IP, CIDR (192.168.1.0/24), or range (192.168.1.1-50)"},
            {"key": "port", "section": "1. Target & Protocol", "label": "TCP Port", "kind": "int", "hint": "1883 (TCP) or 8883 (TLS)"},
            {"key": "version", "section": "1. Target & Protocol", "label": "MQTT Version", "kind": "choice", "hint": "←/→ AUTO (5.0 -> 3.1.1), 5.0, or 3.1.1"},
            {"key": "use_tls", "section": "1. Target & Protocol", "label": "Use TLS / SSL", "kind": "choice", "hint": "←/→ NO (mqtt://) or YES (mqtts://)"},
            {"key": "tls_verify", "section": "1. Target & Protocol", "label": "Verify TLS Cert", "kind": "choice", "hint": "←/→ NO (allow self-signed) or YES"},
            {"key": "username", "section": "2. Auth Probe (Optional)", "label": "Username", "kind": "text", "hint": "Leave empty to test Anonymous access"},
            {"key": "password", "section": "2. Auth Probe (Optional)", "label": "Password", "kind": "text", "hint": "Optional password"},
            {"key": "timeout", "section": "3. Scan Settings", "label": "Timeout (s)", "kind": "float", "hint": "Per-host probe timeout (e.g. 0.8)"},
            {"key": "workers", "section": "3. Scan Settings", "label": "Workers", "kind": "int", "hint": "Concurrent workers (1..128)"},
            {"key": "check_sys", "section": "3. Scan Settings", "label": "Read $SYS Version", "kind": "choice", "hint": "←/→ YES = query $SYS/broker/version"},
            {"key": "start", "section": "4. Action", "label": "Start Broker Scan", "kind": "action", "hint": "Press [Enter] or [Space] to scan MQTT brokers"},
        ]

    def _open_mqtt_scan_view(self, from_mode: str = "mqtt_menu") -> None:
        self.mqtt_scan_origin = from_mode
        self.mqtt_scan_setup_cursor = 0
        self._sync_mqtt_scan_form_from_state()
        self.mode = "mqtt_scan_setup"

    def _stop_mqtt_scan(self) -> None:
        if self.mqtt_scan_cancel is not None:
            self.mqtt_scan_cancel.set()
        if self.mqtt_scan_thread and self.mqtt_scan_thread.is_alive():
            self.mqtt_scan_thread.join(timeout=1.0)
        with self._lock:
            self.mqtt_scanning = False

    def _start_mqtt_scan(self) -> None:
        self._stop_mqtt_scan()
        cancel_ev = threading.Event()
        self.mqtt_scan_cancel = cancel_ev
        target = self.mqtt_scan_target
        port = self.mqtt_scan_port
        use_tls = self.mqtt_scan_tls
        tls_verify = self.mqtt_scan_tls_verify
        user = self.mqtt_scan_user or None
        pw = self.mqtt_scan_pass or None
        timeout = self.mqtt_scan_timeout
        workers = self.mqtt_scan_workers
        check_sys = self.mqtt_scan_check_sys

        init_res = MqttBrokerScanResult(
            target_spec=target,
            port=port,
            use_tls=use_tls,
            timeout_sec=timeout,
        )
        with self._lock:
            self.mqtt_scan_result = init_res
            self.mqtt_scan_progress = MqttScanProgress(phase="scanning")
            self.mqtt_scan_idx = 0
            self.mqtt_scan_list_scroll = 0
            self.mqtt_scan_detail_scroll = 0
            self.mqtt_scanning = True

        def _on_found(entry: MqttBrokerEntry) -> None:
            with self._lock:
                if self.mqtt_scan_result is not None:
                    self.mqtt_scan_result.brokers.append(entry)

        def _on_progress(prog: MqttScanProgress) -> None:
            with self._lock:
                self.mqtt_scan_progress = MqttScanProgress(**prog.__dict__)

        def _worker() -> None:
            try:
                final_res = scan_mqtt_brokers(
                    target_spec=target,
                    port=port,
                    use_tls=use_tls,
                    tls_verify=tls_verify,
                    username=user,
                    password=pw,
                    timeout=timeout,
                    workers=workers,
                    check_sys=check_sys,
                    version=self.mqtt_scan_version,
                    on_found=_on_found,
                    on_progress=_on_progress,
                    cancel_event=cancel_ev,
                )
                with self._lock:
                    self.mqtt_scan_result = final_res
                self._set_status(
                    f"MQTT scan done: {final_res.online_count} broker(s) online "
                    f"({final_res.probed_count}/{final_res.total_targets} in {final_res.elapsed_sec:.1f}s)."
                )
            except Exception as exc:
                self._set_status(f"MQTT scan error: {exc}")
            finally:
                with self._lock:
                    self.mqtt_scanning = False

        self.mqtt_scan_thread = threading.Thread(target=_worker, daemon=True)
        self.mqtt_scan_thread.start()
        self._set_status(f"Scanning MQTT brokers on {target} (port {port})...")

    def _cycle_mqtt_scan_field(self, key: str, step: int) -> None:
        if key == "version":
            idx = (MQTT_VERSIONS.index(self.mqtt_scan_version) + step) % len(MQTT_VERSIONS)
            self.mqtt_scan_version = MQTT_VERSIONS[idx]
        elif key == "use_tls":
            self.mqtt_scan_tls = not self.mqtt_scan_tls
            cur_p = (self.mqtt_scan_form.get("port") or "").strip()
            if self.mqtt_scan_tls and cur_p == "1883":
                self.mqtt_scan_form["port"] = "8883"
            elif (not self.mqtt_scan_tls) and cur_p == "8883":
                self.mqtt_scan_form["port"] = "1883"
        elif key == "tls_verify":
            self.mqtt_scan_tls_verify = not self.mqtt_scan_tls_verify
        elif key == "check_sys":
            self.mqtt_scan_check_sys = not self.mqtt_scan_check_sys
        elif key in ("port", "workers"):
            lo, hi = (1, 65535) if key == "port" else (1, 128)
            try:
                val = int(self.mqtt_scan_form.get(key) or lo)
            except ValueError:
                val = lo
            self.mqtt_scan_form[key] = str(max(lo, min(hi, val + step)))

    def _commit_mqtt_scan_setup(self) -> bool:
        try:
            raw_target = (self.mqtt_scan_form.get("target_spec") or "").strip()
            port = int((self.mqtt_scan_form.get("port") or "1883").strip())
            timeout = float((self.mqtt_scan_form.get("timeout") or "0.8").strip())
            workers = int((self.mqtt_scan_form.get("workers") or "32").strip())
            if not (1 <= port <= 65535):
                raise ValueError(f"TCP port must be 1..65535 (got {port}).")
            if timeout <= 0:
                raise ValueError("Timeout must be > 0.")
            if not (1 <= workers <= 256):
                raise ValueError("Workers must be 1..256.")
            check_spec = raw_target
            if "," not in raw_target and " " not in raw_target and "/" not in raw_target and "-" not in raw_target and ":" in raw_target:
                check_spec, port = parse_ip_port(raw_target, default_port=port)
            parse_target_spec(check_spec)

            self.mqtt_scan_target = raw_target
            self.mqtt_scan_port = port
            self.mqtt_scan_user = (self.mqtt_scan_form.get("username") or "").strip()
            self.mqtt_scan_pass = self.mqtt_scan_form.get("password") or ""
            self.mqtt_scan_timeout = timeout
            self.mqtt_scan_workers = workers
            self._sync_mqtt_scan_form_from_state()
        except ValueError as exc:
            self._set_status(f"MQTT scan setup error: {exc}")
            return False

        self.mode = "mqtt_scan"
        self._start_mqtt_scan()
        return True

    def _connect_selected_mqtt_broker(self) -> None:
        with self._lock:
            brokers = list(self.mqtt_scan_result.brokers) if self.mqtt_scan_result else []
        if not brokers or not (0 <= self.mqtt_scan_idx < len(brokers)):
            self._set_status("No MQTT broker selected.")
            return
        sel = brokers[self.mqtt_scan_idx]
        self._stop_mqtt_scan()
        self.mqtt_cli_host = sel.ip
        self.mqtt_cli_port = sel.port
        self.mqtt_cli_tls = sel.use_tls
        if sel.protocol_version in ("5.0", "3.1.1"):
            self.mqtt_cli_version = sel.protocol_version
        self._sync_mqtt_client_form_from_state()
        self.mqtt_cli_origin = "mqtt_scan"
        self.mqtt_cli_setup_cursor = 0
        self.mode = "mqtt_client_setup"
        self._set_status(f"Loaded {sel.target} into MQTT Client.")

    # --- MQTT Client (Sub / Pub / Auto-Publish) Controllers ---

    def _sync_mqtt_client_form_from_state(self) -> None:
        self.mqtt_cli_form = {
            "host": self.mqtt_cli_host,
            "port": str(self.mqtt_cli_port),
            "client_id": self.mqtt_cli_id,
            "username": self.mqtt_cli_user,
            "password": self.mqtt_cli_pass,
            "keepalive": str(self.mqtt_cli_keepalive),
            "sub_topics": self.mqtt_cli_sub_topics,
            "pub_topic": self.mqtt_cli_pub_topic,
            "pub_payload": self.mqtt_cli_pub_payload,
            "content_type": self.mqtt_cli_content_type,
            "msg_expiry": str(self.mqtt_cli_msg_expiry),
            "user_props": self.mqtt_cli_user_props,
            "min_val": str(self.mqtt_cli_min_val),
            "max_val": str(self.mqtt_cli_max_val),
            "tick": str(self.mqtt_cli_tick),
        }

    def _mqtt_client_setup_fields(self) -> List[dict]:
        return [
            {"key": "host", "section": "1. Broker Connection", "label": "Broker Host / IP", "kind": "text", "hint": "IP or hostname (e.g. 127.0.0.1, test.mosquitto.org)"},
            {"key": "port", "section": "1. Broker Connection", "label": "TCP Port", "kind": "int", "hint": "1883 (TCP) or 8883 (TLS)"},
            {"key": "version", "section": "1. Broker Connection", "label": "MQTT Version", "kind": "choice", "hint": "←/→ AUTO (5.0 -> 3.1.1), 5.0, or 3.1.1"},
            {"key": "use_tls", "section": "1. Broker Connection", "label": "Use TLS / SSL", "kind": "choice", "hint": "←/→ NO or YES"},
            {"key": "tls_verify", "section": "1. Broker Connection", "label": "Verify TLS Cert", "kind": "choice", "hint": "←/→ NO (self-signed OK) or YES"},
            {"key": "client_id", "section": "1. Broker Connection", "label": "Client ID", "kind": "text", "hint": "Leave empty for auto-generated ID"},
            {"key": "username", "section": "1. Broker Connection", "label": "Username", "kind": "text", "hint": "Optional broker auth username"},
            {"key": "password", "section": "1. Broker Connection", "label": "Password", "kind": "text", "hint": "Optional broker auth password"},
            {"key": "keepalive", "section": "1. Broker Connection", "label": "KeepAlive (s)", "kind": "int", "hint": "Seconds between PINGREQ (5..65535)"},
            {"key": "sub_topics", "section": "2. Subscribe", "label": "Subscribe Topics", "kind": "text", "hint": "Comma-separated filters (e.g. #, sensors/+/temp)"},
            {"key": "sub_qos", "section": "2. Subscribe", "label": "Subscribe QoS", "kind": "choice", "hint": "←/→ QoS 0 or QoS 1"},
            {"key": "pub_topic", "section": "3. Publish & Auto-Sim", "label": "Publish Topic", "kind": "text", "hint": "Default topic for manual / auto publish"},
            {"key": "pub_payload", "section": "3. Publish & Auto-Sim", "label": "Payload Template", "kind": "text", "hint": "Text or template with {val}, {seq}, {ts}"},
            {"key": "pub_qos", "section": "3. Publish & Auto-Sim", "label": "Publish QoS", "kind": "choice", "hint": "←/→ QoS 0 or QoS 1"},
            {"key": "pub_retain", "section": "3. Publish & Auto-Sim", "label": "Retain Flag", "kind": "choice", "hint": "←/→ NO or YES"},
            {"key": "content_type", "section": "3. Publish & Auto-Sim", "label": "v5 Content-Type", "kind": "text", "hint": "MQTT 5.0 optional (e.g. application/json)"},
            {"key": "msg_expiry", "section": "3. Publish & Auto-Sim", "label": "v5 Msg Expiry (s)", "kind": "int", "hint": "MQTT 5.0 message expiry seconds (0 = none)"},
            {"key": "user_props", "section": "3. Publish & Auto-Sim", "label": "v5 User Props", "kind": "text", "hint": "MQTT 5.0 key=value pairs (e.g. site=A1, unit=C)"},
            {"key": "pattern", "section": "3. Publish & Auto-Sim", "label": "Auto-Pub Pattern", "kind": "choice", "hint": "←/→ static / increment / sine / random / json_sensor"},
            {"key": "min_val", "section": "3. Publish & Auto-Sim", "label": "Sim Min Value", "kind": "float", "hint": "Minimum generated value"},
            {"key": "max_val", "section": "3. Publish & Auto-Sim", "label": "Sim Max Value", "kind": "float", "hint": "Maximum generated value"},
            {"key": "tick", "section": "3. Publish & Auto-Sim", "label": "Auto-Pub Tick (s)", "kind": "float", "hint": "Seconds between auto-publishes"},
            {"key": "start", "section": "4. Action", "label": "Connect MQTT Client", "kind": "action", "hint": "Press [Enter] or [Space] to connect"},
        ]

    def _open_mqtt_client_view(self, from_mode: str = "mqtt_menu", open_setup: bool = False) -> None:
        self.mqtt_cli_origin = from_mode
        if not open_setup and self.mqtt_client is not None and self.mqtt_client.is_connected:
            self.mode = "mqtt_client"
            return
        self.mqtt_cli_setup_cursor = 0
        self._sync_mqtt_client_form_from_state()
        self.mode = "mqtt_client_setup"

    def _disconnect_mqtt_client(self) -> None:
        if self.mqtt_autopub is not None:
            try:
                self.mqtt_autopub.stop()
            except Exception:
                pass
            self.mqtt_autopub = None
        self.mqtt_autopub_on = False
        if self.mqtt_client is not None:
            try:
                self.mqtt_client.disconnect()
            except Exception:
                pass
            self.mqtt_client = None

    def _connect_mqtt_client(self) -> bool:
        self._disconnect_mqtt_client()
        try:
            client = MqttClient(
                host=self.mqtt_cli_host,
                port=self.mqtt_cli_port,
                client_id=self.mqtt_cli_id,
                username=self.mqtt_cli_user or None,
                password=self.mqtt_cli_pass or None,
                keepalive=self.mqtt_cli_keepalive,
                use_tls=self.mqtt_cli_tls,
                tls_verify=self.mqtt_cli_tls_verify,
                timeout=max(self.timeout, 2.0),
                on_message=self._feed_trend_mqtt_client_msg,
                version=self.mqtt_cli_version,
                content_type=self.mqtt_cli_content_type,
                message_expiry=self.mqtt_cli_msg_expiry,
                user_properties=parse_mqtt_user_props(self.mqtt_cli_user_props),
            )
            client.connect()
            topics = parse_mqtt_topics_spec(self.mqtt_cli_sub_topics)
            if topics:
                client.subscribe(topics, qos=self.mqtt_cli_sub_qos)
            autopub = MqttAutoPublisher(
                client=client,
                topic=self.mqtt_cli_pub_topic,
                pattern=self.mqtt_cli_pattern,
                payload_template=self.mqtt_cli_pub_payload,
                min_val=self.mqtt_cli_min_val,
                max_val=self.mqtt_cli_max_val,
                interval_sec=self.mqtt_cli_tick,
                qos=self.mqtt_cli_pub_qos,
                retain=self.mqtt_cli_pub_retain,
            )
            self.mqtt_client = client
            self.mqtt_autopub = autopub
            self.mqtt_autopub_on = False
            self.mqtt_cli_msg_idx = 0
            self.mqtt_cli_list_scroll = 0
            self.mqtt_cli_detail_scroll = 0
            self._set_status(
                f"Connected MQTT client '{client.client_id}' to {client.host}:{client.port} "
                f"(subs: {', '.join(topics) or 'none'})."
            )
            return True
        except Exception as exc:
            self._set_status(f"MQTT connect failed: {exc}")
            return False

    def _cycle_mqtt_client_field(self, key: str, step: int) -> None:
        if key == "version":
            idx = (MQTT_VERSIONS.index(self.mqtt_cli_version) + step) % len(MQTT_VERSIONS)
            self.mqtt_cli_version = MQTT_VERSIONS[idx]
        elif key == "use_tls":
            self.mqtt_cli_tls = not self.mqtt_cli_tls
            cur_p = (self.mqtt_cli_form.get("port") or "").strip()
            if self.mqtt_cli_tls and cur_p == "1883":
                self.mqtt_cli_form["port"] = "8883"
            elif (not self.mqtt_cli_tls) and cur_p == "8883":
                self.mqtt_cli_form["port"] = "1883"
        elif key == "tls_verify":
            self.mqtt_cli_tls_verify = not self.mqtt_cli_tls_verify
        elif key == "sub_qos":
            self.mqtt_cli_sub_qos = 1 if self.mqtt_cli_sub_qos == 0 else 0
        elif key == "pub_qos":
            self.mqtt_cli_pub_qos = 1 if self.mqtt_cli_pub_qos == 0 else 0
        elif key == "pub_retain":
            self.mqtt_cli_pub_retain = not self.mqtt_cli_pub_retain
        elif key == "pattern":
            idx = (MQTT_SIM_PATTERNS.index(self.mqtt_cli_pattern) + step) % len(MQTT_SIM_PATTERNS)
            self.mqtt_cli_pattern = MQTT_SIM_PATTERNS[idx]
        elif key in ("port", "keepalive"):
            lo, hi = (1, 65535) if key == "port" else (5, 65535)
            try:
                val = int(self.mqtt_cli_form.get(key) or lo)
            except ValueError:
                val = lo
            self.mqtt_cli_form[key] = str(max(lo, min(hi, val + step)))

    def _commit_mqtt_client_setup(self) -> bool:
        try:
            host = (self.mqtt_cli_form.get("host") or "").strip()
            if not host:
                raise ValueError("Broker host/IP cannot be empty.")
            port = int((self.mqtt_cli_form.get("port") or "1883").strip())
            keepalive = int((self.mqtt_cli_form.get("keepalive") or "30").strip())
            min_v = float((self.mqtt_cli_form.get("min_val") or "0").strip())
            max_v = float((self.mqtt_cli_form.get("max_val") or "100").strip())
            tick = float((self.mqtt_cli_form.get("tick") or "2.0").strip())
            if not (1 <= port <= 65535):
                raise ValueError("Port must be 1..65535.")
            if not (5 <= keepalive <= 65535):
                raise ValueError("KeepAlive must be 5..65535.")
            if min_v > max_v:
                raise ValueError("Min value must be <= Max value.")
            if tick <= 0:
                raise ValueError("Auto-Pub tick must be > 0.")

            self.mqtt_cli_host = host
            self.mqtt_cli_port = port
            self.mqtt_cli_id = (self.mqtt_cli_form.get("client_id") or "").strip()
            self.mqtt_cli_user = (self.mqtt_cli_form.get("username") or "").strip()
            self.mqtt_cli_pass = self.mqtt_cli_form.get("password") or ""
            self.mqtt_cli_keepalive = keepalive
            self.mqtt_cli_sub_topics = (self.mqtt_cli_form.get("sub_topics") or "").strip()
            self.mqtt_cli_pub_topic = (self.mqtt_cli_form.get("pub_topic") or "gbscanner/test").strip() or "gbscanner/test"
            self.mqtt_cli_pub_payload = self.mqtt_cli_form.get("pub_payload") or ""
            self.mqtt_cli_content_type = (self.mqtt_cli_form.get("content_type") or "").strip()
            self.mqtt_cli_msg_expiry = max(0, int((self.mqtt_cli_form.get("msg_expiry") or "0").strip() or "0"))
            self.mqtt_cli_user_props = (self.mqtt_cli_form.get("user_props") or "").strip()
            self.mqtt_cli_min_val = min_v
            self.mqtt_cli_max_val = max_v
            self.mqtt_cli_tick = tick
            self._sync_mqtt_client_form_from_state()
        except ValueError as exc:
            self._set_status(f"MQTT client setup error: {exc}")
            return False

        if not self._connect_mqtt_client():
            return False
        self.mode = "mqtt_client"
        return True

    # --- Mini MQTT Broker Simulator Controllers ---

    def _sync_mqtt_broker_form_from_state(self) -> None:
        self.mqtt_brk_form = {
            "bind_ip": self.mqtt_brk_bind_ip,
            "port": str(self.mqtt_brk_port),
            "username": self.mqtt_brk_user,
            "password": self.mqtt_brk_pass,
        }

    def _mqtt_broker_setup_fields(self) -> List[dict]:
        return [
            {"key": "bind_ip", "section": "1. Broker Listen Address", "label": "Bind IP", "kind": "text", "hint": "0.0.0.0 = accept external LAN devices (←/→ cycle NICs)"},
            {"key": "port", "section": "1. Broker Listen Address", "label": "Listen TCP Port", "kind": "int", "hint": "1883 (standard) or 1884 / 18830"},
            {"key": "allow_anon", "section": "2. Authentication Policy", "label": "Allow Anonymous", "kind": "choice", "hint": "←/→ YES (no auth) or NO (require Username/Password)"},
            {"key": "username", "section": "2. Authentication Policy", "label": "Auth Username", "kind": "text", "hint": "Required username when Allow Anonymous = NO"},
            {"key": "password", "section": "2. Authentication Policy", "label": "Auth Password", "kind": "text", "hint": "Required password when Allow Anonymous = NO"},
            {"key": "start", "section": "3. Action", "label": "Start Mini Broker", "kind": "action", "hint": "Press [Enter] or [Space] to start listening"},
        ]

    def _open_mqtt_broker_view(self, from_mode: str = "mqtt_menu", open_setup: bool = False) -> None:
        self.mqtt_brk_origin = from_mode
        if not open_setup and self.mqtt_broker is not None and self.mqtt_broker.is_running:
            self.mode = "mqtt_broker"
            return
        self.mqtt_brk_setup_cursor = 0
        self._sync_mqtt_broker_form_from_state()
        self.mode = "mqtt_broker_setup"

    def _stop_mqtt_broker(self) -> None:
        if self.mqtt_broker is not None:
            try:
                self.mqtt_broker.stop()
            except Exception:
                pass
            self.mqtt_broker = None

    def _start_mqtt_broker(self) -> bool:
        self._stop_mqtt_broker()
        try:
            brk = MiniMqttBroker(
                bind_ip=self.mqtt_brk_bind_ip,
                port=self.mqtt_brk_port,
                allow_anonymous=self.mqtt_brk_allow_anon,
                username=self.mqtt_brk_user,
                password=self.mqtt_brk_pass,
                on_message=self._feed_trend_mqtt_broker_msg,
            )
            brk.start()
            self.mqtt_broker = brk
            self.mqtt_brk_port = brk.bound_address[1]
            self._set_status(
                f"Mini MQTT Broker listening on {brk.bound_address[0]}:{brk.bound_address[1]} "
                f"({'Anonymous' if self.mqtt_brk_allow_anon else 'Auth Required'})."
            )
            return True
        except Exception as exc:
            self._set_status(f"Mini MQTT Broker start failed: {exc}")
            return False

    def _cycle_mqtt_broker_field(self, key: str, step: int) -> None:
        if key == "bind_ip":
            opts = ["0.0.0.0", "127.0.0.1"] + [i.ip for i in self.interfaces if not i.is_loopback]
            cur = self.mqtt_brk_form.get("bind_ip", "0.0.0.0")
            idx = (opts.index(cur) + step) % len(opts) if cur in opts else 0
            self.mqtt_brk_form["bind_ip"] = opts[idx]
        elif key == "allow_anon":
            self.mqtt_brk_allow_anon = not self.mqtt_brk_allow_anon
        elif key == "port":
            try:
                val = int(self.mqtt_brk_form.get("port") or 1883)
            except ValueError:
                val = 1883
            self.mqtt_brk_form["port"] = str(max(1, min(65535, val + step)))

    def _commit_mqtt_broker_setup(self) -> bool:
        try:
            bind_ip = (self.mqtt_brk_form.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0"
            port = int((self.mqtt_brk_form.get("port") or "1883").strip())
            if not (0 <= port <= 65535):
                raise ValueError(f"Listen port must be 0..65535 (got {port}).")
            self.mqtt_brk_bind_ip = bind_ip
            self.mqtt_brk_port = port
            self.mqtt_brk_user = (self.mqtt_brk_form.get("username") or "").strip()
            self.mqtt_brk_pass = self.mqtt_brk_form.get("password") or ""
            self._sync_mqtt_broker_form_from_state()
        except ValueError as exc:
            self._set_status(f"MQTT broker setup error: {exc}")
            return False

        if not self._start_mqtt_broker():
            return False
        self.mode = "mqtt_broker"
        return True

    # --- REST API Client & Mock Server Controllers ---

    def _sync_rest_client_form_from_state(self) -> None:
        self.rest_form = {
            "url": self.rest_url,
            "auth_token": self.rest_auth_token,
            "auth_user": self.rest_auth_user,
            "auth_pass": self.rest_auth_pass,
            "api_key_hdr": self.rest_api_key_hdr,
            "headers": self.rest_headers_spec,
            "body": self.rest_body,
            "count": str(self.rest_count),
            "interval": str(self.rest_interval),
            "timeout": str(self.rest_timeout),
        }

    def _rest_client_setup_fields(self) -> List[dict]:
        fields: List[dict] = [
            {"key": "method", "section": "1. Request Target", "label": "HTTP Method", "kind": "choice", "hint": "←/→ GET / POST / PUT / PATCH / DELETE / HEAD / OPTIONS"},
            {"key": "url", "section": "1. Request Target", "label": "URL", "kind": "text", "hint": "http:// or https:// endpoint URL"},
            {"key": "verify_tls", "section": "1. Request Target", "label": "Verify TLS Cert", "kind": "choice", "hint": "←/→ NO (self-signed OK) or YES"},
            {"key": "auth_type", "section": "2. Auth & Headers", "label": "Auth Type", "kind": "choice", "hint": "←/→ none / bearer / basic / apikey"},
        ]
        if self.rest_auth_type == "bearer":
            fields.append({"key": "auth_token", "section": "2. Auth & Headers", "label": "Bearer Token", "kind": "text", "hint": "Token sent in Authorization: Bearer <token>"})
        elif self.rest_auth_type == "basic":
            fields.extend([
                {"key": "auth_user", "section": "2. Auth & Headers", "label": "Basic Username", "kind": "text", "hint": "HTTP Basic Auth username"},
                {"key": "auth_pass", "section": "2. Auth & Headers", "label": "Basic Password", "kind": "text", "hint": "HTTP Basic Auth password"},
            ])
        elif self.rest_auth_type == "apikey":
            fields.extend([
                {"key": "api_key_hdr", "section": "2. Auth & Headers", "label": "API Key Header", "kind": "text", "hint": "Header name (default: X-API-Key)"},
                {"key": "auth_token", "section": "2. Auth & Headers", "label": "API Key Value", "kind": "text", "hint": "API key value"},
            ])
        fields.extend([
            {"key": "headers", "section": "2. Auth & Headers", "label": "Custom Headers", "kind": "text", "hint": "Optional 'Key: Val; Key2: Val2' or JSON"},
            {"key": "body", "section": "3. Payload & Repeat", "label": "Request Body", "kind": "text", "hint": "JSON or text body (for POST/PUT/PATCH)"},
            {"key": "count", "section": "3. Payload & Repeat", "label": "Call Count", "kind": "int", "hint": "1 = once, 0 = continuous poll, or N"},
            {"key": "interval", "section": "3. Payload & Repeat", "label": "Interval (s)", "kind": "float", "hint": "Seconds between repeated calls"},
            {"key": "timeout", "section": "3. Payload & Repeat", "label": "Timeout (s)", "kind": "float", "hint": "HTTP timeout in seconds (default: 5.0)"},
            {"key": "start", "section": "4. Action", "label": "Send REST Request", "kind": "action", "hint": "Press [Enter] or [Space] to execute"},
        ])
        return fields

    def _open_rest_client_view(self, from_mode: str = "rest_menu") -> None:
        self.rest_origin = from_mode
        self.rest_setup_cursor = 0
        self._sync_rest_client_form_from_state()
        self.mode = "rest_client_setup"

    def _stop_rest_client(self) -> None:
        if self.rest_cancel is not None:
            self.rest_cancel.set()
        if self.rest_thread and self.rest_thread.is_alive():
            self.rest_thread.join(timeout=1.0)
        with self._lock:
            self.rest_running = False

    def _start_rest_client(self) -> None:
        self._stop_rest_client()
        cancel_ev = threading.Event()
        self.rest_cancel = cancel_ev
        try:
            headers = parse_rest_headers_spec(self.rest_headers_spec)
        except ValueError as exc:
            self._set_status(f"Header error: {exc}")
            return

        with self._lock:
            self.rest_running = True

        url = self.rest_url
        method = self.rest_method
        body = self.rest_body
        auth_type = self.rest_auth_type
        auth_token = self.rest_auth_token
        auth_user = self.rest_auth_user
        auth_pass = self.rest_auth_pass
        api_key_hdr = self.rest_api_key_hdr
        timeout = self.rest_timeout
        verify_tls = self.rest_verify_tls
        count = self.rest_count
        interval = self.rest_interval

        def _on_rec(rec: RestCallRecord) -> None:
            with self._lock:
                rec.seq = len(self.rest_records) + 1
                self.rest_records.append(rec)
                self.rest_idx = len(self.rest_records) - 1
                self.rest_detail_scroll = 0
            self._feed_trend_rest_client_rec(rec)

        def _worker() -> None:
            try:
                poll_rest_api(
                    url=url,
                    method=method,
                    headers=headers,
                    body=body,
                    auth_type=auth_type,
                    auth_token=auth_token,
                    auth_user=auth_user,
                    auth_pass=auth_pass,
                    api_key_header=api_key_hdr,
                    timeout=timeout,
                    verify_tls=verify_tls,
                    count=count,
                    interval=interval,
                    on_record=_on_rec,
                    cancel_event=cancel_ev,
                )
            except Exception as exc:
                self._set_status(f"REST request error: {exc}")
            finally:
                with self._lock:
                    self.rest_running = False

        self.rest_thread = threading.Thread(target=_worker, daemon=True)
        self.rest_thread.start()
        self._set_status(f"Sending {method} {url}...")

    def _cycle_rest_client_field(self, key: str, step: int) -> None:
        if key == "method":
            idx = (REST_METHODS.index(self.rest_method) + step) % len(REST_METHODS)
            self.rest_method = REST_METHODS[idx]
        elif key == "verify_tls":
            self.rest_verify_tls = not self.rest_verify_tls
        elif key == "auth_type":
            idx = (REST_AUTH_TYPES.index(self.rest_auth_type) + step) % len(REST_AUTH_TYPES)
            self.rest_auth_type = REST_AUTH_TYPES[idx]
        elif key == "count":
            presets = ["1", "0", "5", "10", "50"]
            cur = self.rest_form.get("count", "1")
            idx = (presets.index(cur) + step) % len(presets) if cur in presets else 0
            self.rest_form["count"] = presets[idx]

    def _commit_rest_client_setup(self) -> bool:
        try:
            url = normalize_rest_url(self.rest_form.get("url") or "")
            parse_rest_headers_spec(self.rest_form.get("headers") or "")
            count = int((self.rest_form.get("count") or "1").strip())
            interval = float((self.rest_form.get("interval") or "1.0").strip())
            timeout = float((self.rest_form.get("timeout") or "5.0").strip())
            if count < 0:
                raise ValueError("Call count must be >= 0.")
            if interval < 0:
                raise ValueError("Interval must be >= 0.")
            if timeout <= 0:
                raise ValueError("Timeout must be > 0.")

            self.rest_url = url
            self.rest_auth_token = (self.rest_form.get("auth_token") or "").strip()
            self.rest_auth_user = (self.rest_form.get("auth_user") or "").strip()
            self.rest_auth_pass = self.rest_form.get("auth_pass") or ""
            self.rest_api_key_hdr = (self.rest_form.get("api_key_hdr") or "X-API-Key").strip() or "X-API-Key"
            self.rest_headers_spec = (self.rest_form.get("headers") or "").strip()
            self.rest_body = self.rest_form.get("body") or ""
            self.rest_count = count
            self.rest_interval = interval
            self.rest_timeout = timeout
            self._sync_rest_client_form_from_state()
        except ValueError as exc:
            self._set_status(f"REST setup error: {exc}")
            return False

        self.mode = "rest_client"
        self._start_rest_client()
        return True

    def _sync_rest_server_form_from_state(self) -> None:
        self.rest_srv_form = {
            "bind_ip": self.rest_srv_bind_ip,
            "port": str(self.rest_srv_port),
            "path": self.rest_srv_path,
            "status_code": str(self.rest_srv_status),
            "template": self.rest_srv_template,
            "min_val": str(self.rest_srv_min_val),
            "max_val": str(self.rest_srv_max_val),
            "delay_ms": str(self.rest_srv_delay_ms),
        }

    def _rest_server_setup_fields(self) -> List[dict]:
        return [
            {"key": "bind_ip", "section": "1. Listen Address", "label": "Bind IP", "kind": "text", "hint": "0.0.0.0 = allow Web Apps on LAN (←/→ cycle NICs)"},
            {"key": "port", "section": "1. Listen Address", "label": "Listen TCP Port", "kind": "int", "hint": "e.g. 8080, 8000, 3000"},
            {"key": "path", "section": "1. Listen Address", "label": "Default Endpoint", "kind": "text", "hint": "e.g. /api/data"},
            {"key": "any_path", "section": "1. Listen Address", "label": "Allow Any Path", "kind": "choice", "hint": "←/→ YES = respond on any URL path"},
            {"key": "status_code", "section": "2. Mock Response", "label": "HTTP Status Code", "kind": "int", "hint": "←/→ presets (200, 201, 400, 401, 404, 500...)"},
            {"key": "pattern", "section": "2. Mock Response", "label": "Response Pattern", "kind": "choice", "hint": "←/→ json_sensor / static / increment / sine / random / echo"},
            {"key": "template", "section": "2. Mock Response", "label": "JSON Template", "kind": "text", "hint": "Placeholders: {val}, {seq}, {ts}, {method}, {path}"},
            {"key": "min_val", "section": "2. Mock Response", "label": "Sim Min Value", "kind": "float", "hint": "Min simulated value"},
            {"key": "max_val", "section": "2. Mock Response", "label": "Sim Max Value", "kind": "float", "hint": "Max simulated value"},
            {"key": "delay_ms", "section": "3. Network Simulation", "label": "Response Delay (ms)", "kind": "int", "hint": "Artificial latency in milliseconds (0 = instant)"},
            {"key": "cors", "section": "3. Network Simulation", "label": "Enable CORS (*)", "kind": "choice", "hint": "←/→ YES = allow browser Web App fetch()"},
            {"key": "start", "section": "4. Action", "label": "Start Mock Server", "kind": "action", "hint": "Press [Enter] or [Space] to start listening"},
        ]

    def _open_rest_server_view(self, from_mode: str = "rest_menu", open_setup: bool = False) -> None:
        self.rest_srv_origin = from_mode
        if not open_setup and self.rest_server is not None and self.rest_server.is_running:
            self.mode = "rest_server"
            return
        self.rest_srv_setup_cursor = 0
        self._sync_rest_server_form_from_state()
        self.mode = "rest_server_setup"

    def _stop_rest_server(self) -> None:
        if self.rest_server is not None:
            try:
                self.rest_server.stop()
            except Exception:
                pass
            self.rest_server = None

    def _start_rest_server(self) -> bool:
        self._stop_rest_server()
        try:
            srv = MockRestServer(
                bind_ip=self.rest_srv_bind_ip,
                port=self.rest_srv_port,
                endpoint_path=self.rest_srv_path,
                allow_any_path=self.rest_srv_any_path,
                status_code=self.rest_srv_status,
                response_template=self.rest_srv_template,
                pattern=self.rest_srv_pattern,
                min_val=self.rest_srv_min_val,
                max_val=self.rest_srv_max_val,
                delay_ms=self.rest_srv_delay_ms,
                cors_enabled=self.rest_srv_cors,
                on_request=self._feed_trend_rest_server_log,
            )
            srv.start()
            self.rest_server = srv
            self.rest_srv_port = srv.bound_address[1]
            self._set_status(
                f"Mock REST Server listening on http://{srv.bound_address[0]}:{srv.bound_address[1]}{self.rest_srv_path}"
            )
            return True
        except Exception as exc:
            self._set_status(f"Mock REST Server start failed: {exc}")
            return False

    def _cycle_rest_server_field(self, key: str, step: int) -> None:
        if key == "bind_ip":
            opts = ["0.0.0.0", "127.0.0.1"] + [i.ip for i in self.interfaces if not i.is_loopback]
            cur = self.rest_srv_form.get("bind_ip", "0.0.0.0")
            idx = (opts.index(cur) + step) % len(opts) if cur in opts else 0
            self.rest_srv_form["bind_ip"] = opts[idx]
        elif key == "any_path":
            self.rest_srv_any_path = not self.rest_srv_any_path
        elif key == "cors":
            self.rest_srv_cors = not self.rest_srv_cors
        elif key == "pattern":
            idx = (REST_MOCK_PATTERNS.index(self.rest_srv_pattern) + step) % len(REST_MOCK_PATTERNS)
            self.rest_srv_pattern = REST_MOCK_PATTERNS[idx]
        elif key == "status_code":
            presets = ["200", "201", "204", "400", "401", "403", "404", "500", "503"]
            cur = self.rest_srv_form.get("status_code", "200")
            idx = (presets.index(cur) + step) % len(presets) if cur in presets else 0
            self.rest_srv_form["status_code"] = presets[idx]
        elif key == "delay_ms":
            presets = ["0", "100", "250", "500", "1000", "2000"]
            cur = self.rest_srv_form.get("delay_ms", "0")
            idx = (presets.index(cur) + step) % len(presets) if cur in presets else 0
            self.rest_srv_form["delay_ms"] = presets[idx]
        elif key == "port":
            try:
                val = int(self.rest_srv_form.get("port") or 8080)
            except ValueError:
                val = 8080
            self.rest_srv_form["port"] = str(max(1, min(65535, val + step)))

    def _commit_rest_server_setup(self) -> bool:
        try:
            bind_ip = (self.rest_srv_form.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0"
            port = int((self.rest_srv_form.get("port") or "8080").strip())
            path = (self.rest_srv_form.get("path") or "/api/data").strip() or "/api/data"
            if not path.startswith("/"):
                path = "/" + path
            status = int((self.rest_srv_form.get("status_code") or "200").strip())
            min_v = float((self.rest_srv_form.get("min_val") or "0").strip())
            max_v = float((self.rest_srv_form.get("max_val") or "100").strip())
            delay_ms = int((self.rest_srv_form.get("delay_ms") or "0").strip())
            if not (0 <= port <= 65535):
                raise ValueError("Listen port must be 0..65535.")
            if not (100 <= status <= 599):
                raise ValueError("Status code must be 100..599.")
            if min_v > max_v:
                raise ValueError("Min value must be <= Max value.")
            if delay_ms < 0:
                raise ValueError("Delay must be >= 0.")

            self.rest_srv_bind_ip = bind_ip
            self.rest_srv_port = port
            self.rest_srv_path = path
            self.rest_srv_status = status
            self.rest_srv_template = self.rest_srv_form.get("template") or ""
            self.rest_srv_min_val = min_v
            self.rest_srv_max_val = max_v
            self.rest_srv_delay_ms = delay_ms
            self._sync_rest_server_form_from_state()
        except ValueError as exc:
            self._set_status(f"Mock REST setup error: {exc}")
            return False

        if not self._start_rest_server():
            return False
        self.mode = "rest_server"
        return True

    # --- WebSocket Server Simulator & Client Controllers ---

    def _sync_ws_server_form_from_state(self) -> None:
        self.ws_srv_form = {
            "bind_ip": self.ws_srv_bind_ip,
            "port": str(self.ws_srv_port),
            "path": self.ws_srv_path,
            "template": self.ws_srv_template,
            "min_val": str(self.ws_srv_min_val),
            "max_val": str(self.ws_srv_max_val),
            "interval": str(self.ws_srv_interval),
            "certfile": self.ws_srv_cert,
            "keyfile": self.ws_srv_key,
        }

    def _ws_server_setup_fields(self) -> List[dict]:
        return [
            {"key": "bind_ip", "section": "1. Listen Address", "label": "Bind IP", "kind": "text", "hint": "0.0.0.0 = allow Web Apps on LAN (←/→ cycle NICs)"},
            {"key": "port", "section": "1. Listen Address", "label": "Listen TCP Port", "kind": "int", "hint": "Default WebSocket port: 8765"},
            {"key": "path", "section": "1. Listen Address", "label": "WebSocket Path", "kind": "text", "hint": "e.g. /ws"},
            {"key": "any_path", "section": "1. Listen Address", "label": "Accept Any Path", "kind": "choice", "hint": "←/→ YES = accept connections on any path"},
            {"key": "reply_mode", "section": "2. Web App Simulation", "label": "On-Message Reply", "kind": "choice", "hint": "←/→ echo / ack_json / broadcast / off"},
            {"key": "auto_push", "section": "2. Web App Simulation", "label": "Auto-Push on Start", "kind": "choice", "hint": "←/→ YES = push simulated frames periodically"},
            {"key": "pattern", "section": "2. Web App Simulation", "label": "Push Pattern", "kind": "choice", "hint": "←/→ json_sensor / static / increment / sine / random"},
            {"key": "template", "section": "2. Web App Simulation", "label": "Payload Template", "kind": "text", "hint": "Placeholders: {val}, {seq}, {ts}"},
            {"key": "min_val", "section": "2. Web App Simulation", "label": "Sim Min Value", "kind": "float", "hint": "Minimum simulated value"},
            {"key": "max_val", "section": "2. Web App Simulation", "label": "Sim Max Value", "kind": "float", "hint": "Maximum simulated value"},
            {"key": "interval", "section": "2. Web App Simulation", "label": "Push Interval (s)", "kind": "float", "hint": "Seconds between auto-push frames"},
            {"key": "certfile", "section": "3. Optional TLS (wss://)", "label": "TLS Cert PEM", "kind": "text", "hint": "Optional cert.pem path for wss://"},
            {"key": "keyfile", "section": "3. Optional TLS (wss://)", "label": "TLS Key PEM", "kind": "text", "hint": "Optional key.pem path for wss://"},
            {"key": "start", "section": "4. Action", "label": "Start WebSocket Server", "kind": "action", "hint": "Press [Enter] or [Space] to start listening"},
        ]

    def _open_ws_server_view(self, from_mode: str = "ws_menu", open_setup: bool = False) -> None:
        self.ws_srv_origin = from_mode
        if not open_setup and self.ws_server is not None and self.ws_server.is_running:
            self.mode = "ws_server"
            return
        self.ws_srv_setup_cursor = 0
        self._sync_ws_server_form_from_state()
        self.mode = "ws_server_setup"

    def _stop_ws_server(self) -> None:
        if self.ws_server is not None:
            try:
                self.ws_server.stop()
            except Exception:
                pass
            self.ws_server = None

    def _start_ws_server(self) -> bool:
        self._stop_ws_server()
        try:
            srv = WebSocketSimServer(
                bind_ip=self.ws_srv_bind_ip,
                port=self.ws_srv_port,
                path=self.ws_srv_path,
                accept_any_path=self.ws_srv_any_path,
                reply_mode=self.ws_srv_reply_mode,
                pattern=self.ws_srv_pattern,
                payload_template=self.ws_srv_template,
                min_val=self.ws_srv_min_val,
                max_val=self.ws_srv_max_val,
                interval_sec=self.ws_srv_interval,
                auto_push=self.ws_srv_auto_push,
                certfile=self.ws_srv_cert,
                keyfile=self.ws_srv_key,
                on_message=self._feed_trend_ws_server_msg,
            )
            srv.start()
            self.ws_server = srv
            self.ws_srv_port = srv.bound_address[1]
            scheme = "wss" if srv.use_tls else "ws"
            self._set_status(
                f"WebSocket Simulator listening on {scheme}://{srv.bound_address[0]}:{srv.bound_address[1]}{self.ws_srv_path}"
            )
            return True
        except Exception as exc:
            self._set_status(f"WebSocket Server start failed: {exc}")
            return False

    def _cycle_ws_server_field(self, key: str, step: int) -> None:
        if key == "bind_ip":
            opts = ["0.0.0.0", "127.0.0.1"] + [i.ip for i in self.interfaces if not i.is_loopback]
            cur = self.ws_srv_form.get("bind_ip", "0.0.0.0")
            idx = (opts.index(cur) + step) % len(opts) if cur in opts else 0
            self.ws_srv_form["bind_ip"] = opts[idx]
        elif key == "any_path":
            self.ws_srv_any_path = not self.ws_srv_any_path
        elif key == "auto_push":
            self.ws_srv_auto_push = not self.ws_srv_auto_push
        elif key == "reply_mode":
            idx = (WS_REPLY_MODES.index(self.ws_srv_reply_mode) + step) % len(WS_REPLY_MODES)
            self.ws_srv_reply_mode = WS_REPLY_MODES[idx]
        elif key == "pattern":
            idx = (WS_SIM_PATTERNS.index(self.ws_srv_pattern) + step) % len(WS_SIM_PATTERNS)
            self.ws_srv_pattern = WS_SIM_PATTERNS[idx]
        elif key == "port":
            try:
                val = int(self.ws_srv_form.get("port") or 8765)
            except ValueError:
                val = 8765
            self.ws_srv_form["port"] = str(max(1, min(65535, val + step)))

    def _commit_ws_server_setup(self) -> bool:
        try:
            bind_ip = (self.ws_srv_form.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0"
            port = int((self.ws_srv_form.get("port") or "8765").strip())
            path = (self.ws_srv_form.get("path") or "/ws").strip() or "/ws"
            if not path.startswith("/"):
                path = "/" + path
            min_v = float((self.ws_srv_form.get("min_val") or "0").strip())
            max_v = float((self.ws_srv_form.get("max_val") or "100").strip())
            interval = float((self.ws_srv_form.get("interval") or "1.0").strip())
            if not (0 <= port <= 65535):
                raise ValueError("Listen port must be 0..65535.")
            if min_v > max_v:
                raise ValueError("Min value must be <= Max value.")
            if interval <= 0:
                raise ValueError("Push interval must be > 0.")

            self.ws_srv_bind_ip = bind_ip
            self.ws_srv_port = port
            self.ws_srv_path = path
            self.ws_srv_template = self.ws_srv_form.get("template") or ""
            self.ws_srv_min_val = min_v
            self.ws_srv_max_val = max_v
            self.ws_srv_interval = interval
            self.ws_srv_cert = (self.ws_srv_form.get("certfile") or "").strip()
            self.ws_srv_key = (self.ws_srv_form.get("keyfile") or "").strip()
            self._sync_ws_server_form_from_state()
        except ValueError as exc:
            self._set_status(f"WebSocket setup error: {exc}")
            return False

        if not self._start_ws_server():
            return False
        self.mode = "ws_server"
        return True

    def _sync_ws_client_form_from_state(self) -> None:
        self.ws_cli_form = {
            "url": self.ws_cli_url,
            "headers": self.ws_cli_headers_spec,
            "timeout": str(self.ws_cli_timeout),
        }

    def _ws_client_setup_fields(self) -> List[dict]:
        return [
            {"key": "url", "section": "1. WebSocket Target", "label": "WebSocket URL", "kind": "text", "hint": "ws:// or wss:// endpoint (e.g. ws://127.0.0.1:8765/ws)"},
            {"key": "verify_tls", "section": "1. WebSocket Target", "label": "Verify TLS Cert", "kind": "choice", "hint": "←/→ NO (self-signed OK) or YES"},
            {"key": "headers", "section": "1. WebSocket Target", "label": "Custom Headers", "kind": "text", "hint": "Optional 'Key: Val; Authorization: Bearer ...'"},
            {"key": "timeout", "section": "1. WebSocket Target", "label": "Timeout (s)", "kind": "float", "hint": "Handshake timeout in seconds (default: 4.0)"},
            {"key": "start", "section": "2. Action", "label": "Connect WebSocket", "kind": "action", "hint": "Press [Enter] or [Space] to connect"},
        ]

    def _open_ws_client_view(self, from_mode: str = "ws_menu", open_setup: bool = False) -> None:
        self.ws_cli_origin = from_mode
        if not open_setup and self.ws_client is not None and self.ws_client.is_connected:
            self.mode = "ws_client"
            return
        self.ws_cli_setup_cursor = 0
        self._sync_ws_client_form_from_state()
        self.mode = "ws_client_setup"

    def _disconnect_ws_client(self) -> None:
        if self.ws_client is not None:
            try:
                self.ws_client.close()
            except Exception:
                pass
            self.ws_client = None

    def _connect_ws_client(self) -> bool:
        self._disconnect_ws_client()
        try:
            headers = parse_rest_headers_spec(self.ws_cli_headers_spec)
            cli = WebSocketClient(
                url=self.ws_cli_url,
                headers=headers,
                verify_tls=self.ws_cli_verify_tls,
                timeout=self.ws_cli_timeout,
                on_message=self._feed_trend_ws_client_msg,
            )
            cli.connect()
            self.ws_client = cli
            self.ws_cli_msg_idx = 0
            self.ws_cli_list_scroll = 0
            self.ws_cli_detail_scroll = 0
            self._set_status(f"Connected WebSocket client to {cli.url}")
            return True
        except Exception as exc:
            self._set_status(f"WebSocket connect failed: {exc}")
            return False

    def _commit_ws_client_setup(self) -> bool:
        try:
            url = (self.ws_cli_form.get("url") or "").strip()
            if not url:
                raise ValueError("WebSocket URL cannot be empty.")
            parse_rest_headers_spec(self.ws_cli_form.get("headers") or "")
            timeout = float((self.ws_cli_form.get("timeout") or "4.0").strip())
            if timeout <= 0:
                raise ValueError("Timeout must be > 0.")
            self.ws_cli_url = url
            self.ws_cli_headers_spec = (self.ws_cli_form.get("headers") or "").strip()
            self.ws_cli_timeout = timeout
            self._sync_ws_client_form_from_state()
        except ValueError as exc:
            self._set_status(f"WebSocket client setup error: {exc}")
            return False

        if not self._connect_ws_client():
            return False
        self.mode = "ws_client"
        return True

    # --- Modbus Slave Scanner Controllers ---

    def _sync_mb_scan_form_from_state(self) -> None:
        self.mb_scan_form = {
            "target_spec": self.mb_scan_target,
            "tcp_port": str(self.mb_scan_port),
            "unit_spec": self.mb_scan_units,
            "com_port": self.mb_scan_com,
            "baudrate": str(self.mb_scan_baud),
            "address": str(self.mb_scan_addr),
            "timeout": str(self.mb_scan_timeout),
            "workers": str(self.mb_scan_workers),
        }

    def _modbus_scan_setup_fields(self) -> List[dict]:
        fields: List[dict] = [
            {"key": "protocol", "section": "1. Protocol", "label": "Protocol", "kind": "choice", "hint": "←/→ or Space: Modbus TCP / Modbus RTU"},
        ]
        if self.mb_scan_proto == "tcp":
            fields.extend([
                {"key": "target_spec", "section": "2. Target IP / Range & Units", "label": "Target IP / CIDR", "kind": "text", "hint": "IP, CIDR (192.168.1.0/24), or range (192.168.1.1-50)"},
                {"key": "tcp_port", "section": "2. Target IP / Range & Units", "label": "TCP Port", "kind": "int", "hint": "Default Modbus TCP port: 502"},
                {"key": "unit_spec", "section": "2. Target IP / Range & Units", "label": "Unit / Slave IDs", "kind": "text", "hint": "e.g. 1, 1-16, 1-247, or 1,2,5-10"},
                {"key": "workers", "section": "2. Target IP / Range & Units", "label": "Workers", "kind": "int", "hint": "Concurrent TCP scan workers (1..128)"},
            ])
        else:
            fields.extend([
                {"key": "com_port", "section": "2. Serial Bus & Slave IDs", "label": "COM / Serial Port", "kind": "text", "hint": "←/→ detected ports or type (COM3, /dev/ttyUSB0)"},
                {"key": "baudrate", "section": "2. Serial Bus & Slave IDs", "label": "Baud Rate", "kind": "int", "hint": "←/→ presets (9600, 19200, 115200...) or type"},
                {"key": "bytesize", "section": "2. Serial Bus & Slave IDs", "label": "Data Bits", "kind": "choice", "hint": "←/→ 7 or 8 bits"},
                {"key": "parity", "section": "2. Serial Bus & Slave IDs", "label": "Parity", "kind": "choice", "hint": "←/→ N (None), E (Even), O (Odd)"},
                {"key": "stopbits", "section": "2. Serial Bus & Slave IDs", "label": "Stop Bits", "kind": "choice", "hint": "←/→ 1 or 2"},
                {"key": "unit_spec", "section": "2. Serial Bus & Slave IDs", "label": "Slave IDs", "kind": "text", "hint": "e.g. 1-32, 1-247, or 1,2,5-10"},
            ])
        fields.extend([
            {"key": "function_code", "section": "3. Probe Settings", "label": "Probe Function", "kind": "choice", "hint": "←/→ FC01 Coils, FC02 Inputs, FC03 Holding, FC04 InputReg"},
            {"key": "address", "section": "3. Probe Settings", "label": "Probe Address", "kind": "int", "hint": "Register/coil address to probe (0..65535)"},
            {"key": "timeout", "section": "3. Probe Settings", "label": "Timeout (s)", "kind": "float", "hint": "Per-probe timeout in seconds (e.g. 0.4)"},
            {"key": "start", "section": "4. Action", "label": "Start Slave Scan", "kind": "action", "hint": "Press [Enter] or [Space] to scan online slaves"},
        ])
        return fields

    def _open_modbus_scan_view(self, from_mode: str = "main") -> None:
        self.mb_serial_ports = list_serial_ports()
        if self.mb_serial_ports and self.mb_scan_com in ("COM1", "/dev/ttyUSB0"):
            self.mb_scan_com = self.mb_serial_ports[0]["port"]
        if from_mode == "main" and self.target_spec:
            self.mb_scan_target = self.target_spec
        elif from_mode == "usb" and self.usb_result and self.usb_result.devices:
            if 0 <= self.usb_idx < len(self.usb_result.devices):
                dev = self.usb_result.devices[self.usb_idx]
                for ep in dev.attached_nodes:
                    if ep.startswith("/dev/tty") or ep.upper().startswith("COM"):
                        self.mb_scan_com = ep
                        self.mb_scan_proto = "rtu"
                        if self.mb_scan_units == "1":
                            self.mb_scan_units = "1-32"
                        break
        self.mb_scan_origin = from_mode
        self.mb_scan_setup_cursor = 0
        self._sync_mb_scan_form_from_state()
        self.mode = "modbus_scan_setup"

    def _stop_modbus_scan(self) -> None:
        if self.mb_scan_cancel is not None:
            self.mb_scan_cancel.set()
        if self.mb_scan_thread and self.mb_scan_thread.is_alive():
            self.mb_scan_thread.join(timeout=1.0)
        with self._lock:
            self.mb_scanning = False

    def _start_modbus_scan(self) -> None:
        self._stop_modbus_scan()
        cancel_ev = threading.Event()
        self.mb_scan_cancel = cancel_ev
        proto = self.mb_scan_proto
        target_spec = self.mb_scan_target
        tcp_port = self.mb_scan_port
        unit_spec = self.mb_scan_units
        com_port = self.mb_scan_com
        baud = self.mb_scan_baud
        bytesize = self.mb_scan_bytesize
        parity = self.mb_scan_parity
        stopbits = self.mb_scan_stopbits
        fc = self.mb_scan_fc
        addr = self.mb_scan_addr
        timeout = self.mb_scan_timeout
        workers = self.mb_scan_workers

        init_res = ModbusSlaveScanResult(
            protocol="modbus_tcp" if proto == "tcp" else "modbus_rtu",
            target_spec=target_spec if proto == "tcp" else com_port,
            unit_spec=unit_spec,
            port=tcp_port if proto == "tcp" else None,
            serial_params=None if proto == "tcp" else {
                "baudrate": baud,
                "bytesize": bytesize,
                "parity": parity,
                "stopbits": stopbits,
            },
            function_code=fc,
            address=addr,
            quantity=1,
            timeout_sec=timeout,
        )
        with self._lock:
            self.mb_scan_result = init_res
            self.mb_scan_progress = ModbusSlaveScanProgress(phase="scanning")
            self.mb_scan_idx = 0
            self.mb_scan_list_scroll = 0
            self.mb_scan_detail_scroll = 0
            self.mb_scanning = True

        def _on_found(entry: ModbusSlaveEntry) -> None:
            with self._lock:
                if self.mb_scan_result is not None:
                    self.mb_scan_result.slaves.append(entry)

        def _on_progress(prog: ModbusSlaveScanProgress) -> None:
            with self._lock:
                self.mb_scan_progress = ModbusSlaveScanProgress(**prog.__dict__)

        def _worker() -> None:
            try:
                if proto == "tcp":
                    final_res = scan_modbus_tcp_slaves(
                        target_spec=target_spec,
                        port=tcp_port,
                        unit_spec=unit_spec,
                        function_code=fc,
                        address=addr,
                        quantity=1,
                        timeout=timeout,
                        workers=workers,
                        on_found=_on_found,
                        on_progress=_on_progress,
                        cancel_event=cancel_ev,
                    )
                else:
                    final_res = scan_modbus_rtu_slaves(
                        com_port=com_port,
                        baudrate=baud,
                        bytesize=bytesize,
                        parity=parity,
                        stopbits=stopbits,
                        unit_spec=unit_spec,
                        function_code=fc,
                        address=addr,
                        quantity=1,
                        timeout=timeout,
                        on_found=_on_found,
                        on_progress=_on_progress,
                        cancel_event=cancel_ev,
                    )
                with self._lock:
                    self.mb_scan_result = final_res
                self._set_status(
                    f"Modbus slave scan complete: {final_res.online_count} online "
                    f"({final_res.probed_count}/{final_res.total_probes} probed in {final_res.elapsed_sec:.1f}s)."
                )
            except Exception as exc:
                self._set_status(f"Modbus slave scan error: {exc}")
            finally:
                with self._lock:
                    self.mb_scanning = False

        self.mb_scan_thread = threading.Thread(target=_worker, daemon=True)
        self.mb_scan_thread.start()
        self._set_status(f"Scanning Modbus {'TCP' if proto == 'tcp' else 'RTU'} online slaves...")

    def _cycle_modbus_scan_field(self, key: str, step: int) -> None:
        if key == "protocol":
            self.mb_scan_proto = "rtu" if self.mb_scan_proto == "tcp" else "tcp"
            if self.mb_scan_proto == "rtu":
                self.mb_serial_ports = list_serial_ports()
                if self.mb_serial_ports and self.mb_scan_form.get("com_port", "") in ("", "COM1", "/dev/ttyUSB0"):
                    self.mb_scan_com = self.mb_serial_ports[0]["port"]
                    self.mb_scan_form["com_port"] = self.mb_scan_com
                if self.mb_scan_form.get("unit_spec", "1") == "1":
                    self.mb_scan_form["unit_spec"] = "1-32"
            return
        if key == "com_port":
            self.mb_serial_ports = list_serial_ports()
            opts = [p["port"] for p in self.mb_serial_ports]
            if opts:
                cur = self.mb_scan_form.get("com_port", "")
                idx = (opts.index(cur) + step) % len(opts) if cur in opts else 0
                self.mb_scan_form["com_port"] = opts[idx]
            else:
                self._set_status("No COM ports auto-detected; type port path directly.")
            return
        if key == "baudrate":
            presets = ["1200", "2400", "4800", "9600", "19200", "38400", "57600", "115200"]
            cur = self.mb_scan_form.get("baudrate", "9600")
            idx = (presets.index(cur) + step) % len(presets) if cur in presets else presets.index("9600")
            self.mb_scan_form["baudrate"] = presets[idx]
            return
        if key == "bytesize":
            self.mb_scan_bytesize = 7 if self.mb_scan_bytesize == 8 else 8
            return
        if key == "parity":
            order = ["N", "E", "O"]
            self.mb_scan_parity = order[(order.index(self.mb_scan_parity) + step) % len(order)]
            return
        if key == "stopbits":
            self.mb_scan_stopbits = 2 if self.mb_scan_stopbits == 1 else 1
            return
        if key == "function_code":
            self.mb_scan_fc = ((self.mb_scan_fc - 1 + step) % 4) + 1
            return
        if key == "unit_spec":
            presets = ["1", "1-16", "1-32", "1-64", "1-247"] if self.mb_scan_proto == "rtu" else ["1", "1-10", "1-32", "1-247"]
            cur = self.mb_scan_form.get("unit_spec", "1")
            idx = (presets.index(cur) + step) % len(presets) if cur in presets else 0
            self.mb_scan_form["unit_spec"] = presets[idx]
            return
        if key in ("tcp_port", "address", "workers"):
            limits = {"tcp_port": (1, 65535), "address": (0, 65535), "workers": (1, 128)}
            lo, hi = limits[key]
            try:
                val = int(self.mb_scan_form.get(key) or lo)
            except ValueError:
                val = lo
            self.mb_scan_form[key] = str(max(lo, min(hi, val + step)))

    def _commit_modbus_scan_setup(self) -> bool:
        try:
            unit_spec = (self.mb_scan_form.get("unit_spec") or "").strip()
            parse_unit_ids_spec(unit_spec, is_rtu=(self.mb_scan_proto == "rtu"))
            addr = int((self.mb_scan_form.get("address") or "0").strip())
            if not (0 <= addr <= 65535):
                raise ValueError("Probe address must be 0..65535.")
            timeout = float((self.mb_scan_form.get("timeout") or "0.4").strip())
            if timeout <= 0:
                raise ValueError("Timeout must be > 0.")

            if self.mb_scan_proto == "tcp":
                raw_target = (self.mb_scan_form.get("target_spec") or "").strip()
                port = int((self.mb_scan_form.get("tcp_port") or "502").strip())
                workers = int((self.mb_scan_form.get("workers") or "32").strip())
                if not (1 <= port <= 65535):
                    raise ValueError(f"TCP port must be 1..65535 (got {port}).")
                if not (1 <= workers <= 256):
                    raise ValueError("Workers must be 1..256.")
                check_spec = raw_target
                if "," not in raw_target and " " not in raw_target and "/" not in raw_target and "-" not in raw_target and ":" in raw_target:
                    check_spec, port = parse_ip_port(raw_target, default_port=port)
                parse_target_spec(check_spec)
                self.mb_scan_target = raw_target
                self.mb_scan_port = port
                self.mb_scan_workers = workers
            else:
                com = (self.mb_scan_form.get("com_port") or "").strip()
                if not com:
                    raise ValueError("COM / serial port cannot be empty.")
                baud = int((self.mb_scan_form.get("baudrate") or "9600").strip())
                if baud <= 0:
                    raise ValueError("Baud rate must be > 0.")
                self.mb_scan_com = com
                self.mb_scan_baud = baud

            self.mb_scan_units = unit_spec
            self.mb_scan_addr = addr
            self.mb_scan_timeout = timeout
            self._sync_mb_scan_form_from_state()
        except ValueError as exc:
            self._set_status(f"Slave scan setup error: {exc}")
            return False

        self.mode = "modbus_scan"
        self._start_modbus_scan()
        return True

    def _poll_selected_scanned_slave(self) -> None:
        with self._lock:
            slaves = list(self.mb_scan_result.slaves) if self.mb_scan_result else []
        if not slaves or not (0 <= self.mb_scan_idx < len(slaves)):
            self._set_status("No online slave selected to poll.")
            return
        sel = slaves[self.mb_scan_idx]
        self._stop_modbus_scan()
        if sel.protocol == "modbus_tcp":
            self.mb_proto = "tcp"
            self.mb_tcp_ip = sel.ip or "127.0.0.1"
            self.mb_tcp_port = sel.port or 502
            self.mb_tcp_target = f"{self.mb_tcp_ip}:{self.mb_tcp_port}"
        else:
            self.mb_proto = "rtu"
            self.mb_rtu_port = sel.target
            self.mb_baud = self.mb_scan_baud
            self.mb_bytesize = self.mb_scan_bytesize
            self.mb_parity = self.mb_scan_parity
            self.mb_stopbits = self.mb_scan_stopbits
        self.mb_unit = sel.unit_id
        self.mb_fc = sel.function_code
        self.mb_addr = sel.address
        self._sync_mb_form_from_state()
        self.mb_setup_origin = "modbus_scan"
        self.mb_setup_cursor = 0
        self.mode = "modbus_setup"
        self._set_status(f"Loaded {sel.target} (Unit {sel.unit_id}) into Modbus Poller.")

    # --- Modbus Slave Simulator Controllers ---

    def _sync_mb_sim_form_from_state(self) -> None:
        self.mb_sim_form = {
            "bind_ip": self.mb_sim_bind_ip,
            "tcp_port": str(self.mb_sim_port),
            "com_port": self.mb_sim_com,
            "baudrate": str(self.mb_sim_baud),
            "unit_id": str(self.mb_sim_unit),
            "start_addr": str(self.mb_sim_start_addr),
            "reg_count": str(self.mb_sim_count),
            "min_val": str(self.mb_sim_min_val),
            "max_val": str(self.mb_sim_max_val),
            "tick": str(self.mb_sim_tick),
        }

    def _modbus_sim_setup_fields(self) -> List[dict]:
        fields: List[dict] = [
            {"key": "protocol", "section": "1. Slave Protocol", "label": "Protocol", "kind": "choice", "hint": "←/→ or Space: Modbus TCP Server / Modbus RTU Slave"},
        ]
        if self.mb_sim_proto == "tcp":
            fields.extend([
                {"key": "bind_ip", "section": "2. Listen Address (TCP)", "label": "Bind IP", "kind": "text", "hint": "0.0.0.0 = allow other PCs on LAN (←/→ cycle NICs)"},
                {"key": "tcp_port", "section": "2. Listen Address (TCP)", "label": "Listen TCP Port", "kind": "int", "hint": "502 (standard) or 1502 / 5020"},
                {"key": "unit_id", "section": "2. Listen Address (TCP)", "label": "Slave / Unit ID", "kind": "int", "hint": "0..255 (←/→ step)"},
                {"key": "any_unit", "section": "2. Listen Address (TCP)", "label": "Accept Any Unit", "kind": "choice", "hint": "←/→ YES = reply to any Unit ID (0..255)"},
            ])
        else:
            fields.extend([
                {"key": "com_port", "section": "2. Serial Port (RTU Slave)", "label": "COM / Serial Port", "kind": "text", "hint": "←/→ detected ports or type (COM3, /dev/ttyUSB0)"},
                {"key": "baudrate", "section": "2. Serial Port (RTU Slave)", "label": "Baud Rate", "kind": "int", "hint": "←/→ presets (9600, 19200, 115200...) or type"},
                {"key": "bytesize", "section": "2. Serial Port (RTU Slave)", "label": "Data Bits", "kind": "choice", "hint": "←/→ 7 or 8 bits"},
                {"key": "parity", "section": "2. Serial Port (RTU Slave)", "label": "Parity", "kind": "choice", "hint": "←/→ N (None), E (Even), O (Odd)"},
                {"key": "stopbits", "section": "2. Serial Port (RTU Slave)", "label": "Stop Bits", "kind": "choice", "hint": "←/→ 1 or 2"},
                {"key": "unit_id", "section": "2. Serial Port (RTU Slave)", "label": "Slave ID", "kind": "int", "hint": "1..247 (←/→ step)"},
                {"key": "any_unit", "section": "2. Serial Port (RTU Slave)", "label": "Accept Any Unit", "kind": "choice", "hint": "←/→ YES = reply to any RTU Slave ID"},
            ])
        fields.extend([
            {"key": "pattern", "section": "3. Register Value Simulation", "label": "Sim Pattern", "kind": "choice", "hint": "←/→ static / increment / sine / random / ramp"},
            {"key": "start_addr", "section": "3. Register Value Simulation", "label": "Start Address", "kind": "int", "hint": "Starting register/coil address (0..65535)"},
            {"key": "reg_count", "section": "3. Register Value Simulation", "label": "Register Count", "kind": "int", "hint": "Number of simulated registers/coils (1..2000)"},
            {"key": "min_val", "section": "3. Register Value Simulation", "label": "Sim Min Value", "kind": "int", "hint": "Min value (-32768..65535)"},
            {"key": "max_val", "section": "3. Register Value Simulation", "label": "Sim Max Value", "kind": "int", "hint": "Max value (-32768..65535)"},
            {"key": "tick", "section": "3. Register Value Simulation", "label": "Update Tick (s)", "kind": "float", "hint": "Seconds between simulation ticks (e.g. 1.0)"},
            {"key": "start", "section": "4. Action", "label": "Start Slave Simulator", "kind": "action", "hint": "Press [Enter] or [Space] to start listening"},
        ])
        return fields

    def _open_modbus_sim_view(self, from_mode: str = "main", open_setup: bool = False) -> None:
        self.mb_serial_ports = list_serial_ports()
        if self.mb_serial_ports and self.mb_sim_com in ("COM1", "/dev/ttyUSB0"):
            self.mb_sim_com = self.mb_serial_ports[0]["port"]
        self.mb_sim_origin = from_mode
        if not open_setup and self.mb_sim_server is not None and self.mb_sim_server.is_running:
            self.mode = "modbus_sim"
            return
        self.mb_sim_setup_cursor = 0
        self._sync_mb_sim_form_from_state()
        self.mode = "modbus_sim_setup"

    def _stop_modbus_sim(self) -> None:
        if self.mb_sim_server is not None:
            try:
                self.mb_sim_server.stop()
            except Exception:
                pass
            self.mb_sim_server = None
        if self.mb_sim_generator is not None:
            try:
                self.mb_sim_generator.stop()
            except Exception:
                pass
            self.mb_sim_generator = None

    def _start_modbus_sim(self) -> bool:
        self._stop_modbus_sim()
        try:
            gen = ModbusValueGenerator(
                datastore=self.mb_sim_store,
                pattern=self.mb_sim_pattern,
                start_addr=self.mb_sim_start_addr,
                count=self.mb_sim_count,
                min_val=self.mb_sim_min_val,
                max_val=self.mb_sim_max_val,
                interval_sec=self.mb_sim_tick,
            )
            if self.mb_sim_proto == "tcp":
                srv: Any = ModbusTcpSlaveServer(
                    bind_ip=self.mb_sim_bind_ip,
                    port=self.mb_sim_port,
                    unit_id=self.mb_sim_unit,
                    accept_any_unit=self.mb_sim_any_unit,
                    datastore=self.mb_sim_store,
                    generator=gen,
                )
            else:
                srv = ModbusRtuSlaveServer(
                    com_port=self.mb_sim_com,
                    baudrate=self.mb_sim_baud,
                    bytesize=self.mb_sim_bytesize,
                    parity=self.mb_sim_parity,
                    stopbits=self.mb_sim_stopbits,
                    unit_id=self.mb_sim_unit,
                    accept_any_unit=self.mb_sim_any_unit,
                    datastore=self.mb_sim_store,
                    generator=gen,
                )
            srv.start()
            self.mb_sim_generator = gen
            self.mb_sim_server = srv
            self.mb_sim_view_addr = self.mb_sim_start_addr
            self.mb_sim_reg_idx = 0
            self.mb_sim_list_scroll = 0
            if self.mb_sim_proto == "tcp":
                self.mb_sim_port = srv.bound_address[1]
                self._set_status(
                    f"Modbus TCP Slave listening on {srv.bound_address[0]}:{srv.bound_address[1]} (Unit {self.mb_sim_unit})."
                )
            else:
                self._set_status(
                    f"Modbus RTU Slave listening on {self.mb_sim_com} "
                    f"({self.mb_sim_baud} {self.mb_sim_bytesize}{self.mb_sim_parity}{self.mb_sim_stopbits}, ID {self.mb_sim_unit})."
                )
            return True
        except Exception as exc:
            self._set_status(f"Slave Simulator start failed: {exc}")
            return False

    def _cycle_modbus_sim_field(self, key: str, step: int) -> None:
        if key == "protocol":
            self.mb_sim_proto = "rtu" if self.mb_sim_proto == "tcp" else "tcp"
            if self.mb_sim_proto == "rtu":
                self.mb_serial_ports = list_serial_ports()
                if self.mb_serial_ports and self.mb_sim_form.get("com_port", "") in ("", "COM1", "/dev/ttyUSB0"):
                    self.mb_sim_com = self.mb_serial_ports[0]["port"]
                    self.mb_sim_form["com_port"] = self.mb_sim_com
                try:
                    if int(self.mb_sim_form.get("unit_id") or "1") < 1:
                        self.mb_sim_form["unit_id"] = "1"
                except ValueError:
                    self.mb_sim_form["unit_id"] = "1"
            return
        if key == "bind_ip":
            opts = ["0.0.0.0", "127.0.0.1"] + [i.ip for i in self.interfaces if not i.is_loopback]
            cur = self.mb_sim_form.get("bind_ip", "0.0.0.0")
            idx = (opts.index(cur) + step) % len(opts) if cur in opts else 0
            self.mb_sim_form["bind_ip"] = opts[idx]
            return
        if key == "com_port":
            self.mb_serial_ports = list_serial_ports()
            opts = [p["port"] for p in self.mb_serial_ports]
            if opts:
                cur = self.mb_sim_form.get("com_port", "")
                idx = (opts.index(cur) + step) % len(opts) if cur in opts else 0
                self.mb_sim_form["com_port"] = opts[idx]
            else:
                self._set_status("No COM ports auto-detected; type port path directly.")
            return
        if key == "baudrate":
            presets = ["1200", "2400", "4800", "9600", "19200", "38400", "57600", "115200"]
            cur = self.mb_sim_form.get("baudrate", "9600")
            idx = (presets.index(cur) + step) % len(presets) if cur in presets else presets.index("9600")
            self.mb_sim_form["baudrate"] = presets[idx]
            return
        if key == "bytesize":
            self.mb_sim_bytesize = 7 if self.mb_sim_bytesize == 8 else 8
            return
        if key == "parity":
            order = ["N", "E", "O"]
            self.mb_sim_parity = order[(order.index(self.mb_sim_parity) + step) % len(order)]
            return
        if key == "stopbits":
            self.mb_sim_stopbits = 2 if self.mb_sim_stopbits == 1 else 1
            return
        if key == "any_unit":
            self.mb_sim_any_unit = not self.mb_sim_any_unit
            return
        if key == "pattern":
            idx = (MODBUS_SIM_PATTERNS.index(self.mb_sim_pattern) + step) % len(MODBUS_SIM_PATTERNS)
            self.mb_sim_pattern = MODBUS_SIM_PATTERNS[idx]
            return
        if key in ("tcp_port", "unit_id", "start_addr", "reg_count", "min_val", "max_val"):
            limits = {
                "tcp_port": (1, 65535),
                "unit_id": (1 if self.mb_sim_proto == "rtu" else 0, 247 if self.mb_sim_proto == "rtu" else 255),
                "start_addr": (0, 65535),
                "reg_count": (1, 2000),
                "min_val": (-32768, 65535),
                "max_val": (-32768, 65535),
            }
            lo, hi = limits[key]
            try:
                val = int(self.mb_sim_form.get(key) or lo)
            except ValueError:
                val = lo
            self.mb_sim_form[key] = str(max(lo, min(hi, val + step)))

    def _commit_modbus_sim_setup(self) -> bool:
        try:
            unit_id = int((self.mb_sim_form.get("unit_id") or "1").strip())
            start_addr = int((self.mb_sim_form.get("start_addr") or "0").strip())
            reg_count = int((self.mb_sim_form.get("reg_count") or "20").strip())
            min_val = int((self.mb_sim_form.get("min_val") or "0").strip())
            max_val = int((self.mb_sim_form.get("max_val") or "1000").strip())
            tick = float((self.mb_sim_form.get("tick") or "1.0").strip())
            if not (0 <= start_addr <= 65535):
                raise ValueError("Start address must be 0..65535.")
            if not (1 <= reg_count <= 2000):
                raise ValueError("Register count must be 1..2000.")
            if min_val > max_val or min_val < -32768 or max_val > 65535:
                raise ValueError("Min/Max must satisfy -32768 <= min <= max <= 65535.")
            if tick <= 0:
                raise ValueError("Update tick must be > 0.")

            if self.mb_sim_proto == "tcp":
                bind_ip = (self.mb_sim_form.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0"
                port = int((self.mb_sim_form.get("tcp_port") or "502").strip())
                if not (0 <= port <= 65535):
                    raise ValueError(f"Listen port must be 0..65535 (got {port}).")
                if not (0 <= unit_id <= 255):
                    raise ValueError(f"TCP Unit ID must be 0..255 (got {unit_id}).")
                self.mb_sim_bind_ip = bind_ip
                self.mb_sim_port = port
            else:
                com = (self.mb_sim_form.get("com_port") or "").strip()
                if not com:
                    raise ValueError("COM / serial port cannot be empty.")
                baud = int((self.mb_sim_form.get("baudrate") or "9600").strip())
                if baud <= 0:
                    raise ValueError("Baud rate must be > 0.")
                if not (1 <= unit_id <= 247):
                    raise ValueError(f"RTU Slave ID must be 1..247 (got {unit_id}).")
                self.mb_sim_com = com
                self.mb_sim_baud = baud

            self.mb_sim_unit = unit_id
            self.mb_sim_start_addr = start_addr
            self.mb_sim_count = reg_count
            self.mb_sim_min_val = min_val
            self.mb_sim_max_val = max_val
            self.mb_sim_tick = tick
            self._sync_mb_sim_form_from_state()
        except ValueError as exc:
            self._set_status(f"Simulator setup error: {exc}")
            return False

        if not self._start_modbus_sim():
            return False
        self.mode = "modbus_sim"
        return True

    def _start_scan(self, target: str) -> None:
        try:
            resolved_ips = parse_target_spec(target)
        except ValueError as exc:
            self._set_status(f"Invalid target: {exc}")
            return

        if self.scanning:
            self.scanner.cancel()
            if self.scan_thread:
                self.scan_thread.join(timeout=1.5)

        self.target_spec = target.strip()
        if self.target_spec not in self.recent_targets:
            self.recent_targets.insert(0, self.target_spec)
            self.recent_targets = self.recent_targets[:6]

        with self._lock:
            self.nodes = []
            self.selected_idx = 0
            self.list_scroll = 0
            self.detail_scroll = 0
            self.progress = ScanProgress(
                phase="starting",
                total_hosts=len(resolved_ips),
                current_detail=f"Scanning {len(resolved_ips)} IPs...",
            )
            self.scanning = True

        cfg = ScanConfig(
            target_spec=self.target_spec,
            ports=self._active_ports(),
            profile_name="custom" if self.custom_ports else self.profile_name,
            timeout=self.timeout,
            ping_timeout=self.timeout,
            workers=self.workers,
            do_snmp=self.do_snmp,
        )

        def _on_progress(prog: ScanProgress) -> None:
            with self._lock:
                self.progress = ScanProgress(**prog.__dict__)

        def _on_node(node: HostNode) -> None:
            with self._lock:
                for i, existing in enumerate(self.nodes):
                    if existing.ip == node.ip:
                        self.nodes[i] = node
                        break
                else:
                    self.nodes.append(node)

        def _worker() -> None:
            try:
                results = self.scanner.scan(cfg, on_progress=_on_progress, on_node_update=_on_node)
                with self._lock:
                    self.nodes = results
            except Exception as exc:
                self._set_status(f"Scan error: {exc}")
            finally:
                with self._lock:
                    self.scanning = False

        self.scan_thread = threading.Thread(target=_worker, daemon=True)
        self.scan_thread.start()
        self.mode = "main"

    def _start_deep_inspect(self, node: HostNode) -> None:
        if self.scanning:
            self._set_status("Wait for active scan to finish before Deep Inspect.")
            return
        self._set_status(f"Deep inspecting {node.ip} (4x ping, SNMP, mDNS, ~200 ports)...")

        def _worker() -> None:
            try:
                updated = self.scanner.deep_inspect_host(node, timeout=max(self.timeout, 0.7))
                with self._lock:
                    for i, existing in enumerate(self.nodes):
                        if existing.ip == updated.ip:
                            self.nodes[i] = updated
                            break
                self._set_status(f"Deep inspect complete for {updated.ip}: {len(updated.ports)} open ports.")
            except Exception as exc:
                self._set_status(f"Deep inspect failed: {exc}")

        threading.Thread(target=_worker, daemon=True).start()

    def _filtered_sorted_nodes(self) -> List[HostNode]:
        with self._lock:
            items = list(self.nodes)

        if self.filter_text:
            q = self.filter_text.lower()
            items = [
                n for n in items
                if q in n.ip.lower()
                or q in n.primary_name.lower()
                or q in (n.mac or "").lower()
                or q in (n.vendor or "").lower()
                or q in n.os_guess.lower()
                or q in n.device_type.lower()
                or any(q in str(p.port) or q in p.service.lower() or q in (p.banner or "").lower() for p in n.ports)
            ]

        mode = self.SORT_MODES[self.sort_idx]
        if mode == "ip":
            items.sort(key=lambda n: n.ip_int)
        elif mode == "rtt":
            items.sort(key=lambda n: (n.rtt_ms is None, n.rtt_ms or 99999.0, n.ip_int))
        elif mode == "ports":
            items.sort(key=lambda n: (-len(n.ports), n.ip_int))
        elif mode == "name":
            items.sort(key=lambda n: (n.primary_name == "-", n.primary_name.lower(), n.ip_int))
        return items

    def run(self) -> None:
        with TerminalIO() as term:
            if self.mode == "main" and self.target_spec:
                self._start_scan(self.target_spec)

            while True:
                cols, rows = term.size()
                lines = self._build_frame(cols, rows)
                term.render(lines)

                key = term.read_key(timeout=0.08)
                if key is None:
                    continue
                if key == "CTRL_C":
                    self._stop_all_background()
                    break
                if self._handle_key(key, rows):
                    break

    def _handle_key(self, key: str, rows: int) -> bool:
        """Handle keyboard input. Return True to quit."""
        if self.mode == "home_menu":
            return self._handle_home_menu_key(key)

        if self.mode == "modbus_menu":
            return self._handle_modbus_menu_key(key)

        if self.mode == "mqtt_menu":
            return self._handle_mqtt_menu_key(key)

        if self.mode == "mqtt_scan_setup":
            return self._handle_mqtt_scan_setup_key(key)

        if self.mode == "mqtt_scan":
            return self._handle_mqtt_scan_key(key)

        if self.mode == "mqtt_client_setup":
            return self._handle_mqtt_client_setup_key(key)

        if self.mode == "mqtt_client":
            return self._handle_mqtt_client_key(key)

        if self.mode == "mqtt_broker_setup":
            return self._handle_mqtt_broker_setup_key(key)

        if self.mode == "mqtt_broker":
            return self._handle_mqtt_broker_key(key)

        if self.mode == "rest_menu":
            return self._handle_rest_menu_key(key)

        if self.mode == "rest_client_setup":
            return self._handle_rest_client_setup_key(key)

        if self.mode == "rest_client":
            return self._handle_rest_client_key(key)

        if self.mode == "rest_server_setup":
            return self._handle_rest_server_setup_key(key)

        if self.mode == "rest_server":
            return self._handle_rest_server_key(key)

        if self.mode == "ws_menu":
            return self._handle_ws_menu_key(key)

        if self.mode == "ws_server_setup":
            return self._handle_ws_server_setup_key(key)

        if self.mode == "ws_server":
            return self._handle_ws_server_key(key)

        if self.mode == "ws_client_setup":
            return self._handle_ws_client_setup_key(key)

        if self.mode == "ws_client":
            return self._handle_ws_client_key(key)

        if self.mode == "bacnet_menu":
            return self._handle_bacnet_menu_key(key)

        if self.mode == "bacnet_scan_setup":
            return self._handle_bacnet_scan_setup_key(key)

        if self.mode == "bacnet_scan":
            return self._handle_bacnet_scan_key(key)

        if self.mode == "bacnet_poll_setup":
            return self._handle_bacnet_poll_setup_key(key)

        if self.mode == "bacnet_poll":
            return self._handle_bacnet_poll_key(key)

        if self.mode == "bacnet_sim_setup":
            return self._handle_bacnet_sim_setup_key(key)

        if self.mode == "bacnet_sim":
            return self._handle_bacnet_sim_key(key)

        if self.mode == "eip_menu":
            return self._handle_eip_menu_key(key)

        if self.mode == "eip_scan_setup":
            return self._handle_eip_scan_setup_key(key)

        if self.mode == "eip_scan":
            return self._handle_eip_scan_key(key)

        if self.mode == "eip_poll_setup":
            return self._handle_eip_poll_setup_key(key)

        if self.mode == "eip_poll":
            return self._handle_eip_poll_key(key)

        if self.mode == "eip_sim_setup":
            return self._handle_eip_sim_setup_key(key)

        if self.mode == "eip_sim":
            return self._handle_eip_sim_key(key)

        if self.mode == "trend":
            return self._handle_trend_key(key)

        if self.mode == "trend_csv_picker":
            return self._handle_trend_csv_picker_key(key)

        if self.mode == "hw_menu":
            return self._handle_hw_menu_key(key)

        if self.mode == "ping_setup":
            return self._handle_ping_setup_key(key)

        if self.mode == "ping":
            return self._handle_ping_key(key)

        if self.mode == "help":
            if key in ("1", "LEFT", "RIGHT"):
                self._toggle_lang()
            elif key in ("ESC", "ENTER", "0"):
                self.mode = self.help_origin
            return False

        if self.mode == "range_picker":
            return self._handle_range_picker_key(key)

        if self.mode == "interfaces":
            return self._handle_interfaces_key(key)

        if self.mode == "usb":
            return self._handle_usb_key(key)

        if self.mode == "modbus":
            return self._handle_modbus_key(key)

        if self.mode == "modbus_setup":
            return self._handle_modbus_setup_key(key)

        if self.mode == "modbus_scan":
            return self._handle_modbus_scan_key(key)

        if self.mode == "modbus_scan_setup":
            return self._handle_modbus_scan_setup_key(key)

        if self.mode == "modbus_sim":
            return self._handle_modbus_sim_key(key)

        if self.mode == "modbus_sim_setup":
            return self._handle_modbus_sim_setup_key(key)

        if self.mode == "filter":
            if key == "ESC":
                self.filter_text = ""
                self.mode = "main"
            elif key == "ENTER":
                self.mode = "main"
                self.selected_idx = 0
                self.list_scroll = 0
            elif key == "BACKSPACE":
                self.filter_text = self.filter_text[:-1]
                self.selected_idx = 0
            elif len(key) == 1 and key.isprintable():
                self.filter_text += key
                self.selected_idx = 0
            return False

        if self.mode == "custom_ports":
            if key == "ESC":
                self.mode = "main"
            elif key == "ENTER":
                try:
                    ports = parse_ports_spec(self.input_buffer)
                    self.custom_ports = ports
                    self.mode = "main"
                    self._set_status(f"Custom ports set ({len(ports)} ports). Press [2] to rescan.")
                except ValueError as exc:
                    self._set_status(str(exc))
            elif key == "BACKSPACE":
                self.input_buffer = self.input_buffer[:-1]
            elif len(key) == 1 and key.isprintable():
                self.input_buffer += key
            return False

        if self.mode == "export":
            return self._handle_export_key(key)

        # --- Main Network Scan Dashboard Keys (Numeric Menu Only) ---
        nodes = self._filtered_sorted_nodes()
        if key == "0":
            self.scanner.cancel()
            self.mode = "home_menu"
            return False
        if key == "ESC":
            if self.scanning:
                self.scanner.cancel()
                self._set_status("Cancelling scan...")
            elif self.filter_text:
                self.filter_text = ""
            else:
                self.mode = "home_menu"
            return False
        if key == "1":
            self.interfaces = detect_local_interfaces()
            self.input_buffer = self.target_spec
            self.mode = "range_picker"
            return False
        if key == "2":
            self._start_scan(self.target_spec)
            return False
        if key == "3":
            if nodes and 0 <= self.selected_idx < len(nodes):
                self._start_deep_inspect(nodes[self.selected_idx])
            else:
                self._set_status("No node selected for Deep Inspect.")
            return False
        if key == "4":
            if self.custom_ports is not None:
                self.custom_ports = None
                self.profile_name = "fast"
            else:
                idx = (self.PROFILE_ORDER.index(self.profile_name) + 1) % len(self.PROFILE_ORDER)
                self.profile_name = self.PROFILE_ORDER[idx]
            self._set_status(f"Profile: {self.profile_name} ({len(self._active_ports())} ports). Press [2] to rescan.")
            return False
        if key == "5":
            self.input_buffer = "22,80,443,502,1883,3389,8080"
            self.mode = "custom_ports"
            return False
        if key == "6":
            self.mode = "filter"
            return False
        if key == "7":
            self.sort_idx = (self.sort_idx + 1) % len(self.SORT_MODES)
            self._set_status(f"Sorted by: {self.SORT_MODES[self.sort_idx]}")
            return False
        if key == "8":
            self.do_snmp = not self.do_snmp
            self._set_status(f"SNMP v2c (public) probe: {'ON' if self.do_snmp else 'OFF'}")
            return False
        if key == "9":
            if not nodes:
                self._set_status("No nodes to export yet.")
            else:
                self.export_source = "main"
                self.mode = "export"
            return False

        # Navigation (Arrows / PgUp / PgDn / Home / End)
        if key == "UP":
            if self.selected_idx > 0:
                self.selected_idx -= 1
                self.detail_scroll = 0
        elif key == "DOWN":
            if nodes and self.selected_idx < len(nodes) - 1:
                self.selected_idx += 1
                self.detail_scroll = 0
        elif key == "HOME":
            self.selected_idx = 0
            self.detail_scroll = 0
        elif key == "END":
            if nodes:
                self.selected_idx = len(nodes) - 1
                self.detail_scroll = 0
        elif key == "PGDN":
            self.detail_scroll += 4
        elif key == "PGUP":
            self.detail_scroll = max(0, self.detail_scroll - 4)
        return False

    def _home_menu_items(self) -> List[Tuple[str, str, str]]:
        return [
            ("1", "Network Scan", self._tr("Scan IP range / Subnet, TCP ports, MAC, Banners", "Quét dải IP / Subnet, cổng TCP, MAC, Banner")),
            ("2", "Ping IP / Host", self._tr("Ping a specific IP address or hostname directly", "Ping trực tiếp địa chỉ IP hoặc hostname tự gõ")),
            ("3", "Modbus Tools  ▸", self._tr("Sub-menu: [1] Poller  [2] Scan Slaves  [3] Slave Simulator", "Sub-menu: [1] Poller  [2] Scan Slaves  [3] Slave Simulator")),
            ("4", "MQTT Tools    ▸", self._tr("MQTT 3.1.1 & 5.0: [1] Scan  [2] Client Sub/Pub  [3] Mini Broker", "MQTT 3.1.1 & 5.0: [1] Scan  [2] Client Sub/Pub  [3] Mini Broker")),
            ("5", "REST API      ▸", self._tr("Sub-menu: [1] REST Client (HTTP/HTTPS)  [2] Mock REST Server", "Sub-menu: [1] REST Client (HTTP/HTTPS)  [2] Mock REST Server")),
            ("6", "WebSocket     ▸", self._tr("Sub-menu: [1] WebSocket Server Sim  [2] WebSocket Client", "Sub-menu: [1] WebSocket Server Sim  [2] WebSocket Client")),
            ("7", "BACnet/IP     ▸", self._tr("BMS/HVAC UDP/47808: [1] Who-Is Scan  [2] Poll/Write  [3] Simulator", "BMS/HVAC UDP/47808: [1] Quét Who-Is  [2] Đọc/Ghi điểm  [3] Giả lập")),
            ("8", "EtherNet/IP   ▸", self._tr("ODVA CIP 44818: [1] ListIdentity  [2] Tag/CIP Poll  [3] Simulator", "ODVA CIP 44818: [1] Quét ListIdentity  [2] Tag/CIP  [3] Giả lập")),
            ("9", "System & Tools▸", self._tr("Trend CSV Viewer, Network Cards, USB Ports, Help / Language (EN/VI)", "Trend CSV Viewer, Card mạng, Cổng USB, Trợ giúp / Ngôn ngữ (EN/VI)")),
            ("0", "Exit", self._tr("Exit GBScanner", "Thoát GBScanner")),
        ]

    def _activate_home_menu_choice(self, num: str) -> bool:
        if num == "0":
            self._stop_all_background()
            return True
        if num == "1":
            self.interfaces = detect_local_interfaces()
            self.input_buffer = self.target_spec
            self.mode = "range_picker"
        elif num == "2":
            self._open_ping_view("home_menu")
        elif num == "3":
            self.modbus_menu_cursor = 0
            self.mode = "modbus_menu"
        elif num == "4":
            self.mqtt_menu_cursor = 0
            self.mode = "mqtt_menu"
        elif num == "5":
            self.rest_menu_cursor = 0
            self.mode = "rest_menu"
        elif num == "6":
            self.ws_menu_cursor = 0
            self.mode = "ws_menu"
        elif num == "7":
            self.bac_menu_cursor = 0
            self.mode = "bacnet_menu"
        elif num == "8":
            self.eip_menu_cursor = 0
            self.mode = "eip_menu"
        elif num == "9":
            self.hw_menu_cursor = 0
            self.mode = "hw_menu"
        return False

    def _hw_menu_items(self) -> List[Tuple[str, str, str]]:
        return [
            ("1", "Trend CSV Viewer", self._tr("Open & replay Trend charts from CSV files (datarecord/ or custom)", "Đọc & xem lại đồ thị Trend từ file CSV (datarecord/ hoặc tùy chọn)")),
            ("2", "Network Cards", self._tr("Inspect all local network adapters (IP, MAC, Speed, RX/TX)", "Kiểm tra trạng thái chi tiết các card mạng hiện tại (IP, MAC, Speed, RX/TX)")),
            ("3", "USB Ports", self._tr("Scan physical USB ports & connected devices (VID:PID, Driver, COM/ttyUSB)", "Quét cổng USB & thiết bị kết nối (VID:PID, Driver, COM / ttyUSB)")),
            ("4", "Help / Language", self._tr("User guide & switch language (English / Tiếng Việt)", "Hướng dẫn sử dụng & chuyển đổi ngôn ngữ (EN / VI)")),
            ("0", "Back to Main Menu", self._tr("Return to Main Menu", "Quay về Menu chính")),
        ]

    def _activate_hw_menu_choice(self, num: str) -> bool:
        if num == "0":
            self.mode = "home_menu"
        elif num == "1":
            self._open_trend_csv_picker("hw_menu")
        elif num == "2":
            self._refresh_adapters()
            self.mode = "interfaces"
        elif num == "3":
            self._refresh_usb()
            self.mode = "usb"
        elif num == "4":
            self.help_origin = "hw_menu"
            self.mode = "help"
        return False

    def _handle_hw_menu_key(self, key: str) -> bool:
        items = self._hw_menu_items()
        if key in ("0", "ESC"):
            self.mode = "home_menu"
            return False
        if key in ("1", "2", "3", "4"):
            return self._activate_hw_menu_choice(key)
        if key == "UP":
            self.hw_menu_cursor = (self.hw_menu_cursor - 1) % len(items)
        elif key in ("DOWN", "TAB"):
            self.hw_menu_cursor = (self.hw_menu_cursor + 1) % len(items)
        elif key in ("LEFT", "RIGHT"):
            self._toggle_lang()
        elif key in ("ENTER", " "):
            return self._activate_hw_menu_choice(items[self.hw_menu_cursor][0])
        return False

    def _handle_trend_csv_picker_key(self, key: str) -> bool:
        if self.trend_csv_prompt:
            if key == "ESC":
                self.trend_csv_prompt = False
                self.trend_csv_prompt_buf = ""
                return False
            if key == "ENTER":
                raw = self.trend_csv_prompt_buf.strip()
                self.trend_csv_prompt = False
                self.trend_csv_prompt_buf = ""
                if raw:
                    self._open_trend_csv_file(raw, from_mode="trend_csv_picker")
                return False
            if key == "BACKSPACE":
                self.trend_csv_prompt_buf = self.trend_csv_prompt_buf[:-1]
                return False
            if len(key) == 1 and key.isprintable():
                self.trend_csv_prompt_buf += key
            return False

        if key in ("0", "ESC"):
            self.mode = self.trend_csv_origin or "home_menu"
            return False
        if key in ("1", "ENTER"):
            if self.trend_csv_files and 0 <= self.trend_csv_idx < len(self.trend_csv_files):
                self._open_trend_csv_file(self.trend_csv_files[self.trend_csv_idx]["path"], from_mode="trend_csv_picker")
            else:
                self.trend_csv_prompt = True
                self.trend_csv_prompt_buf = ""
            return False
        if key == "2":
            self.trend_csv_prompt = True
            self.trend_csv_prompt_buf = ""
            return False
        if key == "3":
            self.trend_csv_files = list_trend_csv_files(self.trend_record_dir)
            self.trend_csv_idx = 0
            self.trend_csv_scroll = 0
            self._set_status(f"Refreshed {self.trend_record_dir}/: {len(self.trend_csv_files)} CSV file(s).")
            return False

        n = len(self.trend_csv_files)
        if key == "UP":
            if self.trend_csv_idx > 0:
                self.trend_csv_idx -= 1
        elif key == "DOWN":
            if n and self.trend_csv_idx < n - 1:
                self.trend_csv_idx += 1
        elif key == "PGUP":
            self.trend_csv_idx = max(0, self.trend_csv_idx - 8)
        elif key == "PGDN":
            if n:
                self.trend_csv_idx = min(n - 1, self.trend_csv_idx + 8)
        return False

    def _handle_home_menu_key(self, key: str) -> bool:
        items = self._home_menu_items()
        if key in ("0", "ESC"):
            self._stop_all_background()
            return True
        if key in ("1", "2", "3", "4", "5", "6", "7", "8", "9"):
            return self._activate_home_menu_choice(key)
        if key == "UP":
            self.home_menu_cursor = (self.home_menu_cursor - 1) % len(items)
        elif key in ("DOWN", "TAB"):
            self.home_menu_cursor = (self.home_menu_cursor + 1) % len(items)
        elif key in ("LEFT", "RIGHT"):
            self._toggle_lang()
        elif key in ("ENTER", " "):
            return self._activate_home_menu_choice(items[self.home_menu_cursor][0])
        return False

    # --- REST API Key Handlers ---

    def _rest_menu_items(self) -> List[Tuple[str, str, str]]:
        srv_tag = " [RUNNING]" if (self.rest_server and self.rest_server.is_running) else ""
        return [
            ("1", "REST API Client", self._tr("Query HTTP/HTTPS APIs (GET/POST/PUT/PATCH/DELETE, Auth, Headers, JSON)", "Truy vấn HTTP/HTTPS (GET/POST/PUT/PATCH/DELETE, Auth, Headers, JSON)")),
            ("2", f"Mock REST Server{srv_tag}", self._tr("Simulate HTTP REST API Server (CORS, Dynamic JSON, Delay, Custom Routes)", "Giả lập HTTP API Server (CORS, JSON biến thiên, Delay, Custom Routes)")),
            ("0", "Back to Main Menu", self._tr("Return to Main Menu", "Quay về Menu chính")),
        ]

    def _activate_rest_menu_choice(self, num: str) -> bool:
        if num == "0":
            self.mode = "home_menu"
        elif num == "1":
            self._open_rest_client_view("rest_menu")
        elif num == "2":
            self._open_rest_server_view("rest_menu")
        return False

    def _handle_rest_menu_key(self, key: str) -> bool:
        items = self._rest_menu_items()
        if key in ("0", "ESC"):
            self.mode = "home_menu"
            return False
        if key in ("1", "2"):
            return self._activate_rest_menu_choice(key)
        if key == "UP":
            self.rest_menu_cursor = (self.rest_menu_cursor - 1) % len(items)
        elif key in ("DOWN", "TAB"):
            self.rest_menu_cursor = (self.rest_menu_cursor + 1) % len(items)
        elif key in ("ENTER", " "):
            return self._activate_rest_menu_choice(items[self.rest_menu_cursor][0])
        return False

    def _handle_rest_client_setup_key(self, key: str) -> bool:
        fields = self._rest_client_setup_fields()
        self.rest_setup_cursor = max(0, min(self.rest_setup_cursor, len(fields) - 1))
        cur = fields[self.rest_setup_cursor]
        fkey = cur["key"]
        fkind = cur["kind"]

        if key == "ESC":
            self.mode = "rest_client" if self.rest_origin == "rest_client" else "rest_menu"
            return False
        if key == "UP":
            self.rest_setup_cursor = (self.rest_setup_cursor - 1) % len(fields)
            return False
        if key in ("DOWN", "TAB"):
            self.rest_setup_cursor = (self.rest_setup_cursor + 1) % len(fields)
            return False
        if key == "LEFT":
            self._cycle_rest_client_field(fkey, -1)
            return False
        if key == "RIGHT":
            self._cycle_rest_client_field(fkey, +1)
            return False
        if key == " ":
            if fkind == "action":
                self._commit_rest_client_setup()
            elif fkind == "choice":
                self._cycle_rest_client_field(fkey, +1)
            elif fkind == "text":
                self.rest_form[fkey] = self.rest_form.get(fkey, "") + " "
            return False
        if key == "ENTER":
            if fkind == "action":
                self._commit_rest_client_setup()
            elif fkind == "choice":
                self._cycle_rest_client_field(fkey, +1)
            else:
                self.rest_setup_cursor = min(len(fields) - 1, self.rest_setup_cursor + 1)
            return False
        if key == "BACKSPACE":
            if fkind in ("text", "int", "float"):
                self.rest_form[fkey] = self.rest_form.get(fkey, "")[:-1]
            return False
        if len(key) == 1 and key.isprintable():
            if fkind == "int":
                if key.isdigit():
                    cur_val = self.rest_form.get(fkey, "")
                    self.rest_form[fkey] = key if cur_val == "0" and fkey != "count" else cur_val + key
            elif fkind == "float":
                if key.isdigit() or (key == "." and "." not in self.rest_form.get(fkey, "")):
                    self.rest_form[fkey] = self.rest_form.get(fkey, "") + key
            elif fkind == "text":
                self.rest_form[fkey] = self.rest_form.get(fkey, "") + key
        return False

    def _handle_rest_client_key(self, key: str) -> bool:
        if key in ("0", "ESC"):
            self._stop_rest_client()
            self.mode = "rest_menu"
            return False
        if key == "1":
            self._stop_rest_client()
            self.rest_origin = "rest_client"
            self.rest_setup_cursor = 0
            self._sync_rest_client_form_from_state()
            self.mode = "rest_client_setup"
            return False
        if key == "2":
            self._start_rest_client()
            return False
        if key == "3":
            self._stop_rest_client()
            self._set_status("Stopped REST API polling.")
            return False
        if key == "4":
            self.rest_show_headers = not self.rest_show_headers
            self.rest_detail_scroll = 0
            self._set_status(f"REST Inspector: {'HEADERS + BODY' if self.rest_show_headers else 'BODY ONLY'}")
            return False
        if key == "5":
            self._open_trend_view("rest_client")
            return False
        if key == "8":
            with self._lock:
                self.rest_records.clear()
                self.rest_idx = 0
                self.rest_list_scroll = 0
                self.rest_detail_scroll = 0
            self._set_status("Cleared REST history.")
            return False
        if key == "9":
            with self._lock:
                has_rec = bool(self.rest_records)
            if has_rec:
                self.export_source = "rest_client"
                self.mode = "export"
            else:
                self._set_status("No REST responses to export yet.")
            return False

        with self._lock:
            n = len(self.rest_records)
        if key == "UP":
            if self.rest_idx > 0:
                self.rest_idx -= 1
                self.rest_detail_scroll = 0
        elif key == "DOWN":
            if n and self.rest_idx < n - 1:
                self.rest_idx += 1
                self.rest_detail_scroll = 0
        elif key == "PGDN":
            self.rest_detail_scroll += 4
        elif key == "PGUP":
            self.rest_detail_scroll = max(0, self.rest_detail_scroll - 4)
        return False

    def _handle_rest_server_setup_key(self, key: str) -> bool:
        fields = self._rest_server_setup_fields()
        self.rest_srv_setup_cursor = max(0, min(self.rest_srv_setup_cursor, len(fields) - 1))
        cur = fields[self.rest_srv_setup_cursor]
        fkey = cur["key"]
        fkind = cur["kind"]

        if key == "ESC":
            self.mode = "rest_server" if self.rest_srv_origin == "rest_server" else "rest_menu"
            return False
        if key == "UP":
            self.rest_srv_setup_cursor = (self.rest_srv_setup_cursor - 1) % len(fields)
            return False
        if key in ("DOWN", "TAB"):
            self.rest_srv_setup_cursor = (self.rest_srv_setup_cursor + 1) % len(fields)
            return False
        if key == "LEFT":
            self._cycle_rest_server_field(fkey, -1)
            return False
        if key == "RIGHT":
            self._cycle_rest_server_field(fkey, +1)
            return False
        if key == " ":
            if fkind == "action":
                self._commit_rest_server_setup()
            elif fkind == "choice":
                self._cycle_rest_server_field(fkey, +1)
            elif fkind == "text":
                self.rest_srv_form[fkey] = self.rest_srv_form.get(fkey, "") + " "
            return False
        if key == "ENTER":
            if fkind == "action":
                self._commit_rest_server_setup()
            elif fkind == "choice":
                self._cycle_rest_server_field(fkey, +1)
            else:
                self.rest_srv_setup_cursor = min(len(fields) - 1, self.rest_srv_setup_cursor + 1)
            return False
        if key == "BACKSPACE":
            if fkind in ("text", "int", "float"):
                self.rest_srv_form[fkey] = self.rest_srv_form.get(fkey, "")[:-1]
            return False
        if len(key) == 1 and key.isprintable():
            if fkind == "int":
                if key.isdigit():
                    cur_val = self.rest_srv_form.get(fkey, "")
                    self.rest_srv_form[fkey] = key if cur_val == "0" and fkey != "delay_ms" else (key if cur_val == "0" else cur_val + key)
            elif fkind == "float":
                cur_val = self.rest_srv_form.get(fkey, "")
                if key == "-" and fkey in ("min_val", "max_val") and not cur_val:
                    self.rest_srv_form[fkey] = "-"
                elif key.isdigit() or (key == "." and "." not in cur_val):
                    self.rest_srv_form[fkey] = cur_val + key
            elif fkind == "text":
                self.rest_srv_form[fkey] = self.rest_srv_form.get(fkey, "") + key
        return False

    def _handle_rest_server_key(self, key: str) -> bool:
        if self.rest_srv_prompt:
            if key == "ESC":
                self.rest_srv_prompt = False
                self.rest_srv_prompt_buf = ""
                return False
            if key == "ENTER":
                raw = self.rest_srv_prompt_buf.strip()
                self.rest_srv_prompt = False
                self.rest_srv_prompt_buf = ""
                if not raw:
                    return False
                try:
                    if not self.rest_server:
                        raise ConnectionError("Start Mock REST Server first ([2]).")
                    if "=" not in raw:
                        raise ValueError("Format: /path=json_body (e.g. /api/status={\"ok\":true})")
                    p_part, b_part = raw.split("=", 1)
                    self.rest_server.set_route(p_part.strip(), b_part.strip())
                    self._set_status(f"Added custom mock route {p_part.strip()}")
                except Exception as exc:
                    self._set_status(f"Route error: {exc}")
                return False
            if key == "BACKSPACE":
                self.rest_srv_prompt_buf = self.rest_srv_prompt_buf[:-1]
                return False
            if len(key) == 1 and key.isprintable():
                self.rest_srv_prompt_buf += key
            return False

        if key in ("0", "ESC"):
            self.mode = "rest_menu"
            return False
        if key == "1":
            self.rest_srv_origin = "rest_server"
            self.rest_srv_setup_cursor = 0
            self._sync_rest_server_form_from_state()
            self.mode = "rest_server_setup"
            return False
        if key == "2":
            self._start_rest_server()
            return False
        if key == "3":
            self._stop_rest_server()
            self._set_status("Stopped Mock REST Server.")
            return False
        if key in ("4", "ENTER"):
            self.rest_srv_prompt = True
            self.rest_srv_prompt_buf = "/api/custom="
            return False
        if key == "5":
            presets = [200, 201, 400, 401, 403, 404, 500, 503]
            idx = (presets.index(self.rest_srv_status) + 1) % len(presets) if self.rest_srv_status in presets else 0
            self.rest_srv_status = presets[idx]
            if self.rest_server:
                self.rest_server.status_code = self.rest_srv_status
            self._set_status(f"Mock REST default HTTP Status -> {self.rest_srv_status}")
            return False
        if key == "6":
            idx = (REST_MOCK_PATTERNS.index(self.rest_srv_pattern) + 1) % len(REST_MOCK_PATTERNS)
            self.rest_srv_pattern = REST_MOCK_PATTERNS[idx]
            if self.rest_server:
                self.rest_server.pattern = self.rest_srv_pattern
            self._set_status(f"Mock REST Response Pattern -> {self.rest_srv_pattern.upper()}")
            return False
        if key == "7":
            self._open_trend_view("rest_server")
            return False
        if key == "8":
            if self.rest_server:
                self.rest_server.clear_logs()
            self.rest_srv_log_idx = 0
            self.rest_srv_list_scroll = 0
            self._set_status("Cleared Mock REST Server logs.")
            return False
        if key == "9":
            if self.rest_server and self.rest_server.get_logs():
                self.export_source = "rest_server"
                self.mode = "export"
            else:
                self._set_status("No Mock REST Server logs to export yet.")
            return False

        logs = self.rest_server.get_logs(200) if self.rest_server else []
        if key == "UP":
            if self.rest_srv_log_idx > 0:
                self.rest_srv_log_idx -= 1
                self.rest_srv_detail_scroll = 0
        elif key == "DOWN":
            if logs and self.rest_srv_log_idx < len(logs) - 1:
                self.rest_srv_log_idx += 1
                self.rest_srv_detail_scroll = 0
        elif key == "PGDN":
            self.rest_srv_detail_scroll += 4
        elif key == "PGUP":
            self.rest_srv_detail_scroll = max(0, self.rest_srv_detail_scroll - 4)
        return False

    # --- WebSocket Key Handlers ---

    def _ws_menu_items(self) -> List[Tuple[str, str, str]]:
        srv_tag = " [RUNNING]" if (self.ws_server and self.ws_server.is_running) else ""
        cli_tag = " [CONNECTED]" if (self.ws_client and self.ws_client.is_connected) else ""
        return [
            ("1", f"WebSocket Server Sim{srv_tag}", self._tr("Simulate RFC 6455 WebSocket Server (ws:// / wss://) for Web Apps", "Giả lập WebSocket Server (ws:// / wss://) cho Web App kết nối realtime")),
            ("2", f"WebSocket Client{cli_tag}", self._tr("Connect to a WebSocket Server (ws:// / wss://), send & inspect live frames", "Kết nối tới WebSocket Server (ws:// / wss://), gửi & xem message live")),
            ("0", "Back to Main Menu", self._tr("Return to Main Menu", "Quay về Menu chính")),
        ]

    def _activate_ws_menu_choice(self, num: str) -> bool:
        if num == "0":
            self.mode = "home_menu"
        elif num == "1":
            self._open_ws_server_view("ws_menu")
        elif num == "2":
            self._open_ws_client_view("ws_menu")
        return False

    def _handle_ws_menu_key(self, key: str) -> bool:
        items = self._ws_menu_items()
        if key in ("0", "ESC"):
            self.mode = "home_menu"
            return False
        if key in ("1", "2"):
            return self._activate_ws_menu_choice(key)
        if key == "UP":
            self.ws_menu_cursor = (self.ws_menu_cursor - 1) % len(items)
        elif key in ("DOWN", "TAB"):
            self.ws_menu_cursor = (self.ws_menu_cursor + 1) % len(items)
        elif key in ("ENTER", " "):
            return self._activate_ws_menu_choice(items[self.ws_menu_cursor][0])
        return False

    def _handle_ws_server_setup_key(self, key: str) -> bool:
        fields = self._ws_server_setup_fields()
        self.ws_srv_setup_cursor = max(0, min(self.ws_srv_setup_cursor, len(fields) - 1))
        cur = fields[self.ws_srv_setup_cursor]
        fkey = cur["key"]
        fkind = cur["kind"]

        if key == "ESC":
            self.mode = "ws_server" if self.ws_srv_origin == "ws_server" else "ws_menu"
            return False
        if key == "UP":
            self.ws_srv_setup_cursor = (self.ws_srv_setup_cursor - 1) % len(fields)
            return False
        if key in ("DOWN", "TAB"):
            self.ws_srv_setup_cursor = (self.ws_srv_setup_cursor + 1) % len(fields)
            return False
        if key == "LEFT":
            self._cycle_ws_server_field(fkey, -1)
            return False
        if key == "RIGHT":
            self._cycle_ws_server_field(fkey, +1)
            return False
        if key == " ":
            if fkind == "action":
                self._commit_ws_server_setup()
            elif fkind == "choice":
                self._cycle_ws_server_field(fkey, +1)
            elif fkind == "text":
                self.ws_srv_form[fkey] = self.ws_srv_form.get(fkey, "") + " "
            return False
        if key == "ENTER":
            if fkind == "action":
                self._commit_ws_server_setup()
            elif fkind == "choice":
                self._cycle_ws_server_field(fkey, +1)
            else:
                self.ws_srv_setup_cursor = min(len(fields) - 1, self.ws_srv_setup_cursor + 1)
            return False
        if key == "BACKSPACE":
            if fkind in ("text", "int", "float"):
                self.ws_srv_form[fkey] = self.ws_srv_form.get(fkey, "")[:-1]
            return False
        if len(key) == 1 and key.isprintable():
            if fkind == "int":
                if key.isdigit():
                    cur_val = self.ws_srv_form.get(fkey, "")
                    self.ws_srv_form[fkey] = key if cur_val == "0" else cur_val + key
            elif fkind == "float":
                cur_val = self.ws_srv_form.get(fkey, "")
                if key == "-" and fkey in ("min_val", "max_val") and not cur_val:
                    self.ws_srv_form[fkey] = "-"
                elif key.isdigit() or (key == "." and "." not in cur_val):
                    self.ws_srv_form[fkey] = cur_val + key
            elif fkind == "text":
                self.ws_srv_form[fkey] = self.ws_srv_form.get(fkey, "") + key
        return False

    def _handle_ws_server_key(self, key: str) -> bool:
        if self.ws_srv_prompt:
            if key == "ESC":
                self.ws_srv_prompt = False
                self.ws_srv_prompt_buf = ""
                return False
            if key == "ENTER":
                raw = self.ws_srv_prompt_buf
                self.ws_srv_prompt = False
                self.ws_srv_prompt_buf = ""
                if not raw:
                    return False
                if not self.ws_server or not self.ws_server.is_running:
                    self._set_status("WebSocket Server is stopped. Press [2] to start.")
                    return False
                cnt = self.ws_server.broadcast_text(raw, direction="TX")
                self._set_status(f"Broadcast sent to {cnt} Web App client(s).")
                return False
            if key == "BACKSPACE":
                self.ws_srv_prompt_buf = self.ws_srv_prompt_buf[:-1]
                return False
            if len(key) == 1 and key.isprintable():
                self.ws_srv_prompt_buf += key
            return False

        if key in ("0", "ESC"):
            self.mode = "ws_menu"
            return False
        if key == "1":
            self.ws_srv_origin = "ws_server"
            self.ws_srv_setup_cursor = 0
            self._sync_ws_server_form_from_state()
            self.mode = "ws_server_setup"
            return False
        if key == "2":
            self._start_ws_server()
            return False
        if key == "3":
            self._stop_ws_server()
            self._set_status("Stopped WebSocket Server Simulator.")
            return False
        if key in ("4", "ENTER"):
            self.ws_srv_prompt = True
            self.ws_srv_prompt_buf = ""
            return False
        if key == "5":
            if self.ws_server and self.ws_server.is_running:
                self.ws_server.push_simulated_once()
                self._set_status("Pushed 1 simulated WebSocket frame to connected clients.")
            else:
                self._set_status("Start WebSocket Server first ([2]).")
            return False
        if key == "6":
            self.ws_srv_auto_push = not self.ws_srv_auto_push
            if self.ws_server:
                self.ws_server.auto_push = self.ws_srv_auto_push
            self._set_status(f"WebSocket Auto-Push: {'ON' if self.ws_srv_auto_push else 'OFF'}")
            return False
        if key == "7":
            idx = (WS_REPLY_MODES.index(self.ws_srv_reply_mode) + 1) % len(WS_REPLY_MODES)
            self.ws_srv_reply_mode = WS_REPLY_MODES[idx]
            if self.ws_server:
                self.ws_server.reply_mode = self.ws_srv_reply_mode
            self._set_status(f"WebSocket Reply Mode -> {self.ws_srv_reply_mode.upper()}")
            return False
        if key == "8":
            self._open_trend_view("ws_server")
            return False
        if key == "9":
            if self.ws_server and self.ws_server.get_messages():
                self.export_source = "ws_server"
                self.mode = "export"
            else:
                self._set_status("No WebSocket Server messages to export yet.")
            return False
        return False

    def _handle_ws_client_setup_key(self, key: str) -> bool:
        fields = self._ws_client_setup_fields()
        self.ws_cli_setup_cursor = max(0, min(self.ws_cli_setup_cursor, len(fields) - 1))
        cur = fields[self.ws_cli_setup_cursor]
        fkey = cur["key"]
        fkind = cur["kind"]

        if key == "ESC":
            self.mode = "ws_client" if self.ws_cli_origin == "ws_client" else "ws_menu"
            return False
        if key == "UP":
            self.ws_cli_setup_cursor = (self.ws_cli_setup_cursor - 1) % len(fields)
            return False
        if key in ("DOWN", "TAB"):
            self.ws_cli_setup_cursor = (self.ws_cli_setup_cursor + 1) % len(fields)
            return False
        if key in ("LEFT", "RIGHT"):
            if fkey == "verify_tls":
                self.ws_cli_verify_tls = not self.ws_cli_verify_tls
            return False
        if key == " ":
            if fkind == "action":
                self._commit_ws_client_setup()
            elif fkey == "verify_tls":
                self.ws_cli_verify_tls = not self.ws_cli_verify_tls
            elif fkind == "text":
                self.ws_cli_form[fkey] = self.ws_cli_form.get(fkey, "") + " "
            return False
        if key == "ENTER":
            if fkind == "action":
                self._commit_ws_client_setup()
            elif fkind == "choice":
                self.ws_cli_verify_tls = not self.ws_cli_verify_tls
            else:
                self.ws_cli_setup_cursor = min(len(fields) - 1, self.ws_cli_setup_cursor + 1)
            return False
        if key == "BACKSPACE":
            if fkind in ("text", "float"):
                self.ws_cli_form[fkey] = self.ws_cli_form.get(fkey, "")[:-1]
            return False
        if len(key) == 1 and key.isprintable():
            if fkind == "float":
                if key.isdigit() or (key == "." and "." not in self.ws_cli_form.get(fkey, "")):
                    self.ws_cli_form[fkey] = self.ws_cli_form.get(fkey, "") + key
            elif fkind == "text":
                self.ws_cli_form[fkey] = self.ws_cli_form.get(fkey, "") + key
        return False

    def _handle_ws_client_key(self, key: str) -> bool:
        if self.ws_cli_prompt:
            if key == "ESC":
                self.ws_cli_prompt = False
                self.ws_cli_prompt_buf = ""
                return False
            if key == "ENTER":
                raw = self.ws_cli_prompt_buf
                self.ws_cli_prompt = False
                self.ws_cli_prompt_buf = ""
                if not raw:
                    return False
                try:
                    if not self.ws_client or not self.ws_client.is_connected:
                        raise ConnectionError("WebSocket client not connected. Press [2] to connect.")
                    self.ws_client.send_text(raw)
                    self._set_status(f"Sent WebSocket frame ({len(raw)} chars).")
                except Exception as exc:
                    self._set_status(f"WebSocket send error: {exc}")
                return False
            if key == "BACKSPACE":
                self.ws_cli_prompt_buf = self.ws_cli_prompt_buf[:-1]
                return False
            if len(key) == 1 and key.isprintable():
                self.ws_cli_prompt_buf += key
            return False

        if key in ("0", "ESC"):
            self.mode = "ws_menu"
            return False
        if key == "1":
            self.ws_cli_origin = "ws_client"
            self.ws_cli_setup_cursor = 0
            self._sync_ws_client_form_from_state()
            self.mode = "ws_client_setup"
            return False
        if key == "2":
            self._connect_ws_client()
            return False
        if key == "3":
            self._disconnect_ws_client()
            self._set_status("Disconnected WebSocket client.")
            return False
        if key in ("4", "ENTER"):
            self.ws_cli_prompt = True
            self.ws_cli_prompt_buf = ""
            return False
        if key == "5":
            if self.ws_client and self.ws_client.is_connected:
                try:
                    self.ws_client.send_ping()
                    self._set_status("Sent WebSocket PING frame.")
                except Exception as exc:
                    self._set_status(f"PING failed: {exc}")
            else:
                self._set_status("WebSocket client is not connected.")
            return False
        if key == "6":
            self._open_trend_view("ws_client")
            return False
        if key == "8":
            if self.ws_client:
                self.ws_client.clear_messages()
            self.ws_cli_msg_idx = 0
            self.ws_cli_list_scroll = 0
            self._set_status("Cleared WebSocket messages.")
            return False
        if key == "9":
            if self.ws_client and self.ws_client.get_messages():
                self.export_source = "ws_client"
                self.mode = "export"
            else:
                self._set_status("No WebSocket messages to export yet.")
            return False

        msgs = self.ws_client.get_messages(300) if self.ws_client else []
        if key == "UP":
            if self.ws_cli_msg_idx > 0:
                self.ws_cli_msg_idx -= 1
                self.ws_cli_detail_scroll = 0
        elif key == "DOWN":
            if msgs and self.ws_cli_msg_idx < len(msgs) - 1:
                self.ws_cli_msg_idx += 1
                self.ws_cli_detail_scroll = 0
        elif key == "PGDN":
            self.ws_cli_detail_scroll += 4
        elif key == "PGUP":
            self.ws_cli_detail_scroll = max(0, self.ws_cli_detail_scroll - 4)
        return False

    def _handle_trend_key(self, key: str) -> bool:
        ts = self.trend_session
        if ts is None:
            self.mode = self.trend_origin or "home_menu"
            return False

        # Inline prompts: channel filter / fixed Y scale
        if self.trend_prompt:
            if key == "ESC":
                self.trend_prompt = None
                self.trend_prompt_buf = ""
                return False
            if key == "ENTER":
                mode_p = self.trend_prompt
                raw = self.trend_prompt_buf.strip()
                self.trend_prompt = None
                self.trend_prompt_buf = ""
                try:
                    if mode_p == "channels":
                        tokens = ts.set_channel_filter(raw)
                        if tokens:
                            # Rebuild channels from current protocol buffer matching the new filter
                            was_rec = ts.is_recording
                            if not was_rec:
                                ts.clear_samples()
                                self._backfill_trend_from_source(self.trend_source, ts)
                            self._set_status(f"Trend channels filter: {', '.join(tokens)}")
                        else:
                            self._set_status("Trend channels filter cleared (AUTO all numeric channels).")
                    elif mode_p == "yscale":
                        if not raw:
                            ts.set_y_bounds(None, None)
                            self._set_status("Trend Y-Scale: AUTO")
                        else:
                            parts = raw.replace(";", ",").split(",")
                            if len(parts) != 2:
                                raise ValueError("Enter 'min,max' (e.g. 0,100) or empty for AUTO.")
                            ts.set_y_bounds(float(parts[0].strip()), float(parts[1].strip()))
                            self._set_status(f"Trend Y-Scale fixed: [{ts.y_min_fixed}, {ts.y_max_fixed}]")
                except ValueError as exc:
                    self._set_status(f"Trend config error: {exc}")
                return False
            if key == "BACKSPACE":
                self.trend_prompt_buf = self.trend_prompt_buf[:-1]
                return False
            if len(key) == 1 and key.isprintable():
                self.trend_prompt_buf += key
            return False

        if key in ("0", "ESC"):
            self.mode = self.trend_origin or "home_menu"
            return False
        if key == "1":
            self.trend_prompt = "channels"
            self.trend_prompt_buf = ",".join(ts.channel_filter)
            return False
        if key == "2":
            if ts.is_playback:
                self._open_trend_csv_picker("home_menu")
            elif ts.is_recording:
                fp, rows = ts.stop_record()
                self._set_status(f"Stopped REC ({rows} rows saved -> {fp})")
            else:
                try:
                    fp = ts.start_record(record_dir=self.trend_record_dir)
                    self._set_status(f"Started REC -> {fp}")
                except OSError as exc:
                    self._set_status(f"Record start failed: {exc}")
            return False
        if key == "3":
            if ts.is_playback:
                ts.window_size = 0
                ts.pan_to_end()
                self._set_status("CSV Trend Zoom: ALL rows.")
            else:
                ts.paused = not ts.paused
                self._set_status(f"Trend Display: {'PAUSED (REC still active if ON)' if ts.paused else 'LIVE'}")
            return False
        if key == "4":
            idx = (TREND_WINDOWS.index(ts.window_size) + 1) % len(TREND_WINDOWS) if ts.window_size in TREND_WINDOWS else 0
            ts.window_size = TREND_WINDOWS[idx]
            ts.pan_view(0)
            w_lbl = "ALL" if ts.window_size <= 0 else f"{ts.window_size} samples"
            self._set_status(f"Trend Window: {w_lbl}")
            return False
        if key == "5":
            idx = (TREND_STYLES.index(ts.style) + 1) % len(TREND_STYLES) if ts.style in TREND_STYLES else 0
            ts.style = TREND_STYLES[idx]
            self._set_status(f"Trend Chart Style: {ts.style.upper()}")
            return False
        if key == "6":
            self.trend_prompt = "yscale"
            if ts.y_min_fixed is not None and ts.y_max_fixed is not None:
                self.trend_prompt_buf = f"{ts.y_min_fixed},{ts.y_max_fixed}"
            else:
                self.trend_prompt_buf = ""
            return False
        if key in ("7", "ENTER", " "):
            ch_name = ts.toggle_channel(self.trend_ch_idx)
            if ch_name:
                ch_list = ts.get_channels()
                st = "ON" if ch_list[self.trend_ch_idx].enabled else "OFF"
                self._set_status(f"Channel '{ch_name}' -> {st}")
            else:
                self._set_status("No channels available yet.")
            return False
        if key == "8":
            if self.trend_source in ("modbus", "modbus_sim"):
                self.trend_mb_mode_idx = (self.trend_mb_mode_idx + 1) % len(self.TREND_MB_MODES)
                _, _, lbl = self.TREND_MB_MODES[self.trend_mb_mode_idx]
                if not ts.is_recording:
                    ts.clear_samples()
                    self._backfill_trend_from_source(self.trend_source, ts)
                self._set_status(f"Modbus Trend Decode: {lbl}")
            else:
                for ch in ts.get_channels():
                    ch.enabled = True
                self._set_status("Enabled all trend channels.")
            return False
        if key == "9":
            if ts.is_playback and ts.source_csv_path:
                self._open_trend_csv_file(ts.source_csv_path, from_mode=self.trend_origin)
            else:
                ts.clear_samples()
                self.trend_ch_idx = 0
                self._set_status("Cleared Trend buffer.")
            return False

        channels = ts.get_channels()
        step_sm = max(1, (ts.window_size // 10) if ts.window_size > 0 else 10)
        step_lg = max(5, (ts.window_size // 2) if ts.window_size > 0 else 50)
        if key == "UP":
            if self.trend_ch_idx > 0:
                self.trend_ch_idx -= 1
        elif key == "DOWN":
            if channels and self.trend_ch_idx < len(channels) - 1:
                self.trend_ch_idx += 1
        elif key == "LEFT":
            ts.pan_view(-step_sm)
        elif key == "RIGHT":
            ts.pan_view(+step_sm)
        elif key == "PGUP":
            ts.pan_view(-step_lg)
        elif key == "PGDN":
            ts.pan_view(+step_lg)
        elif key == "HOME":
            ts.pan_to_start()
        elif key == "END":
            ts.pan_to_end()
        return False

    def _mqtt_menu_items(self) -> List[Tuple[str, str, str]]:
        cli_tag = " [CONNECTED]" if (self.mqtt_client and self.mqtt_client.is_connected) else ""
        brk_tag = " [RUNNING]" if (self.mqtt_broker and self.mqtt_broker.is_running) else ""
        return [
            ("1", "MQTT Broker Scan", self._tr("Scan online MQTT brokers across IP/CIDR (TCP/TLS, Auth/Anonymous check)", "Quét MQTT Broker online theo IP/CIDR (TCP/TLS, check Auth/Anonymous)")),
            ("2", f"MQTT Client (Sub/Pub){cli_tag}", self._tr("Subscribe topics, manual Publish & Auto-Publish simulated sensor data", "Subscribe topic, Publish thủ công & Auto-Publish dữ liệu cảm biến")),
            ("3", f"Mini MQTT Broker Sim{brk_tag}", self._tr("Run built-in multi-client MQTT 3.1.1 Broker for IoT/PLC devices", "Giả lập MQTT Broker nội bộ cho thiết bị / máy khác kết nối")),
            ("0", "Back to Main Menu", self._tr("Return to Main Menu", "Quay về Menu chính")),
        ]

    def _activate_mqtt_menu_choice(self, num: str) -> bool:
        if num == "0":
            self.mode = "home_menu"
        elif num == "1":
            self._open_mqtt_scan_view("mqtt_menu")
        elif num == "2":
            self._open_mqtt_client_view("mqtt_menu")
        elif num == "3":
            self._open_mqtt_broker_view("mqtt_menu")
        return False

    def _handle_mqtt_menu_key(self, key: str) -> bool:
        items = self._mqtt_menu_items()
        if key in ("0", "ESC"):
            self.mode = "home_menu"
            return False
        if key in ("1", "2", "3"):
            return self._activate_mqtt_menu_choice(key)
        if key == "UP":
            self.mqtt_menu_cursor = (self.mqtt_menu_cursor - 1) % len(items)
        elif key in ("DOWN", "TAB"):
            self.mqtt_menu_cursor = (self.mqtt_menu_cursor + 1) % len(items)
        elif key in ("ENTER", " "):
            return self._activate_mqtt_menu_choice(items[self.mqtt_menu_cursor][0])
        return False

    def _handle_mqtt_scan_setup_key(self, key: str) -> bool:
        fields = self._mqtt_scan_setup_fields()
        self.mqtt_scan_setup_cursor = max(0, min(self.mqtt_scan_setup_cursor, len(fields) - 1))
        cur = fields[self.mqtt_scan_setup_cursor]
        fkey = cur["key"]
        fkind = cur["kind"]

        if key == "ESC":
            self.mode = "mqtt_scan" if self.mqtt_scan_origin == "mqtt_scan" else "mqtt_menu"
            return False
        if key == "UP":
            self.mqtt_scan_setup_cursor = (self.mqtt_scan_setup_cursor - 1) % len(fields)
            return False
        if key in ("DOWN", "TAB"):
            self.mqtt_scan_setup_cursor = (self.mqtt_scan_setup_cursor + 1) % len(fields)
            return False
        if key == "LEFT":
            self._cycle_mqtt_scan_field(fkey, -1)
            return False
        if key == "RIGHT":
            self._cycle_mqtt_scan_field(fkey, +1)
            return False
        if key == " ":
            if fkind == "action":
                self._commit_mqtt_scan_setup()
            elif fkind == "choice":
                self._cycle_mqtt_scan_field(fkey, +1)
            elif fkind == "text":
                self.mqtt_scan_form[fkey] = self.mqtt_scan_form.get(fkey, "") + " "
            return False
        if key == "ENTER":
            if fkind == "action":
                self._commit_mqtt_scan_setup()
            elif fkind == "choice":
                self._cycle_mqtt_scan_field(fkey, +1)
            else:
                self.mqtt_scan_setup_cursor = min(len(fields) - 1, self.mqtt_scan_setup_cursor + 1)
            return False
        if key == "BACKSPACE":
            if fkind in ("text", "int", "float"):
                self.mqtt_scan_form[fkey] = self.mqtt_scan_form.get(fkey, "")[:-1]
            return False
        if len(key) == 1 and key.isprintable():
            if fkind == "int":
                if key.isdigit():
                    cur_val = self.mqtt_scan_form.get(fkey, "")
                    self.mqtt_scan_form[fkey] = key if cur_val == "0" else cur_val + key
            elif fkind == "float":
                if key.isdigit() or (key == "." and "." not in self.mqtt_scan_form.get(fkey, "")):
                    self.mqtt_scan_form[fkey] = self.mqtt_scan_form.get(fkey, "") + key
            elif fkind == "text":
                self.mqtt_scan_form[fkey] = self.mqtt_scan_form.get(fkey, "") + key
        return False

    def _handle_mqtt_scan_key(self, key: str) -> bool:
        if key in ("0", "ESC"):
            self._stop_mqtt_scan()
            self.mode = "mqtt_menu"
            return False
        if key == "1":
            self._stop_mqtt_scan()
            self.mqtt_scan_origin = "mqtt_scan"
            self.mqtt_scan_setup_cursor = 0
            self._sync_mqtt_scan_form_from_state()
            self.mode = "mqtt_scan_setup"
            return False
        if key == "2":
            self._start_mqtt_scan()
            return False
        if key == "3":
            self._stop_mqtt_scan()
            self._set_status("Stopped MQTT broker scan.")
            return False
        if key in ("4", "ENTER"):
            self._connect_selected_mqtt_broker()
            return False
        if key == "9":
            with self._lock:
                has_res = self.mqtt_scan_result is not None
            if has_res:
                self.export_source = "mqtt_scan"
                self.mode = "export"
            else:
                self._set_status("No MQTT scan results to export yet.")
            return False

        with self._lock:
            brokers = list(self.mqtt_scan_result.brokers) if self.mqtt_scan_result else []
        if key == "UP":
            if self.mqtt_scan_idx > 0:
                self.mqtt_scan_idx -= 1
                self.mqtt_scan_detail_scroll = 0
        elif key == "DOWN":
            if brokers and self.mqtt_scan_idx < len(brokers) - 1:
                self.mqtt_scan_idx += 1
                self.mqtt_scan_detail_scroll = 0
        elif key == "PGDN":
            self.mqtt_scan_detail_scroll += 4
        elif key == "PGUP":
            self.mqtt_scan_detail_scroll = max(0, self.mqtt_scan_detail_scroll - 4)
        return False

    def _handle_mqtt_client_setup_key(self, key: str) -> bool:
        fields = self._mqtt_client_setup_fields()
        self.mqtt_cli_setup_cursor = max(0, min(self.mqtt_cli_setup_cursor, len(fields) - 1))
        cur = fields[self.mqtt_cli_setup_cursor]
        fkey = cur["key"]
        fkind = cur["kind"]

        if key == "ESC":
            if self.mqtt_cli_origin == "mqtt_client":
                self.mode = "mqtt_client"
            elif self.mqtt_cli_origin == "mqtt_scan":
                self.mode = "mqtt_scan"
            else:
                self.mode = "mqtt_menu"
            return False
        if key == "UP":
            self.mqtt_cli_setup_cursor = (self.mqtt_cli_setup_cursor - 1) % len(fields)
            return False
        if key in ("DOWN", "TAB"):
            self.mqtt_cli_setup_cursor = (self.mqtt_cli_setup_cursor + 1) % len(fields)
            return False
        if key == "LEFT":
            self._cycle_mqtt_client_field(fkey, -1)
            return False
        if key == "RIGHT":
            self._cycle_mqtt_client_field(fkey, +1)
            return False
        if key == " ":
            if fkind == "action":
                self._commit_mqtt_client_setup()
            elif fkind == "choice":
                self._cycle_mqtt_client_field(fkey, +1)
            elif fkind == "text":
                self.mqtt_cli_form[fkey] = self.mqtt_cli_form.get(fkey, "") + " "
            return False
        if key == "ENTER":
            if fkind == "action":
                self._commit_mqtt_client_setup()
            elif fkind == "choice":
                self._cycle_mqtt_client_field(fkey, +1)
            else:
                self.mqtt_cli_setup_cursor = min(len(fields) - 1, self.mqtt_cli_setup_cursor + 1)
            return False
        if key == "BACKSPACE":
            if fkind in ("text", "int", "float"):
                self.mqtt_cli_form[fkey] = self.mqtt_cli_form.get(fkey, "")[:-1]
            return False
        if len(key) == 1 and key.isprintable():
            if fkind == "int":
                if key.isdigit():
                    cur_val = self.mqtt_cli_form.get(fkey, "")
                    self.mqtt_cli_form[fkey] = key if cur_val == "0" else cur_val + key
            elif fkind == "float":
                cur_val = self.mqtt_cli_form.get(fkey, "")
                if key == "-" and fkey in ("min_val", "max_val") and not cur_val:
                    self.mqtt_cli_form[fkey] = "-"
                elif key.isdigit() or (key == "." and "." not in cur_val):
                    self.mqtt_cli_form[fkey] = cur_val + key
            elif fkind == "text":
                self.mqtt_cli_form[fkey] = self.mqtt_cli_form.get(fkey, "") + key
        return False

    def _filtered_mqtt_client_messages(self) -> List[MqttMessage]:
        msgs = self.mqtt_client.get_messages(300) if self.mqtt_client else []
        if not self.mqtt_cli_filter:
            return msgs
        q = self.mqtt_cli_filter.lower()
        return [m for m in msgs if q in m.topic.lower() or q in m.payload_text.lower() or q in m.direction.lower()]

    def _handle_mqtt_client_key(self, key: str) -> bool:
        if self.mqtt_cli_prompt is not None:
            if key == "ESC":
                if self.mqtt_cli_prompt == "filter":
                    self.mqtt_cli_filter = ""
                self.mqtt_cli_prompt = None
                self.mqtt_cli_prompt_buf = ""
                return False
            if key == "ENTER":
                raw = self.mqtt_cli_prompt_buf.strip()
                mode_p = self.mqtt_cli_prompt
                self.mqtt_cli_prompt = None
                self.mqtt_cli_prompt_buf = ""
                if mode_p == "filter":
                    self.mqtt_cli_filter = raw
                    self.mqtt_cli_msg_idx = 0
                    self.mqtt_cli_list_scroll = 0
                    return False
                if not raw:
                    return False
                try:
                    if not self.mqtt_client or not self.mqtt_client.is_connected:
                        raise ConnectionError("MQTT client is not connected. Press [2] to reconnect.")
                    if mode_p == "subscribe":
                        topics = parse_mqtt_topics_spec(raw)
                        self.mqtt_client.subscribe(topics, qos=self.mqtt_cli_sub_qos)
                        self._set_status(f"Subscribed to: {', '.join(topics)}")
                    elif mode_p == "publish":
                        if "=" in raw and not raw.lstrip().startswith("{"):
                            t_part, p_part = raw.split("=", 1)
                            topic = t_part.strip()
                            payload = p_part.strip()
                            self.mqtt_cli_pub_topic = topic
                        else:
                            topic = self.mqtt_cli_pub_topic
                            payload = raw
                        self.mqtt_client.publish(topic, payload, qos=self.mqtt_cli_pub_qos, retain=self.mqtt_cli_pub_retain)
                        self._set_status(f"Published to '{topic}' ({len(payload)}B).")
                except Exception as exc:
                    self._set_status(f"MQTT action error: {exc}")
                return False
            if key == "BACKSPACE":
                self.mqtt_cli_prompt_buf = self.mqtt_cli_prompt_buf[:-1]
                return False
            if len(key) == 1 and key.isprintable():
                self.mqtt_cli_prompt_buf += key
            return False

        if key in ("0", "ESC"):
            self.mode = "mqtt_menu"
            return False
        if key == "1":
            self.mqtt_cli_origin = "mqtt_client"
            self.mqtt_cli_setup_cursor = 0
            self._sync_mqtt_client_form_from_state()
            self.mode = "mqtt_client_setup"
            return False
        if key == "2":
            self._connect_mqtt_client()
            return False
        if key == "3":
            self._disconnect_mqtt_client()
            self._set_status("Disconnected MQTT client.")
            return False
        if key in ("4", "ENTER"):
            self.mqtt_cli_prompt = "publish"
            self.mqtt_cli_prompt_buf = ""
            return False
        if key == "5":
            self.mqtt_cli_prompt = "subscribe"
            self.mqtt_cli_prompt_buf = ""
            return False
        if key == "6":
            if not self.mqtt_client or not self.mqtt_client.is_connected:
                self._set_status("Connect MQTT client first before enabling Auto-Publish.")
                return False
            if self.mqtt_autopub is None:
                self.mqtt_autopub = MqttAutoPublisher(
                    client=self.mqtt_client,
                    topic=self.mqtt_cli_pub_topic,
                    pattern=self.mqtt_cli_pattern,
                    payload_template=self.mqtt_cli_pub_payload,
                    min_val=self.mqtt_cli_min_val,
                    max_val=self.mqtt_cli_max_val,
                    interval_sec=self.mqtt_cli_tick,
                    qos=self.mqtt_cli_pub_qos,
                    retain=self.mqtt_cli_pub_retain,
                )
            if not self.mqtt_autopub_on:
                self.mqtt_autopub.paused = False
                self.mqtt_autopub.start()
                self.mqtt_autopub.step()
                self.mqtt_autopub_on = True
                self._set_status(f"Auto-Publish ON ({self.mqtt_cli_pattern} -> {self.mqtt_cli_pub_topic} every {self.mqtt_cli_tick}s).")
            else:
                self.mqtt_autopub.paused = True
                self.mqtt_autopub_on = False
                self._set_status("Auto-Publish PAUSED.")
            return False
        if key == "7":
            self._open_trend_view("mqtt_client")
            return False
        if key == "8":
            self.mqtt_cli_prompt = "filter"
            self.mqtt_cli_prompt_buf = self.mqtt_cli_filter
            return False
        if key == "9":
            msgs = self._filtered_mqtt_client_messages()
            if msgs:
                self.export_source = "mqtt_client"
                self.mode = "export"
            else:
                self._set_status("No MQTT messages to export yet.")
            return False

        msgs = self._filtered_mqtt_client_messages()
        if key == "UP":
            if self.mqtt_cli_msg_idx > 0:
                self.mqtt_cli_msg_idx -= 1
                self.mqtt_cli_detail_scroll = 0
        elif key == "DOWN":
            if msgs and self.mqtt_cli_msg_idx < len(msgs) - 1:
                self.mqtt_cli_msg_idx += 1
                self.mqtt_cli_detail_scroll = 0
        elif key == "PGDN":
            self.mqtt_cli_detail_scroll += 4
        elif key == "PGUP":
            self.mqtt_cli_detail_scroll = max(0, self.mqtt_cli_detail_scroll - 4)
        return False

    def _handle_mqtt_broker_setup_key(self, key: str) -> bool:
        fields = self._mqtt_broker_setup_fields()
        self.mqtt_brk_setup_cursor = max(0, min(self.mqtt_brk_setup_cursor, len(fields) - 1))
        cur = fields[self.mqtt_brk_setup_cursor]
        fkey = cur["key"]
        fkind = cur["kind"]

        if key == "ESC":
            self.mode = "mqtt_broker" if self.mqtt_brk_origin == "mqtt_broker" else "mqtt_menu"
            return False
        if key == "UP":
            self.mqtt_brk_setup_cursor = (self.mqtt_brk_setup_cursor - 1) % len(fields)
            return False
        if key in ("DOWN", "TAB"):
            self.mqtt_brk_setup_cursor = (self.mqtt_brk_setup_cursor + 1) % len(fields)
            return False
        if key == "LEFT":
            self._cycle_mqtt_broker_field(fkey, -1)
            return False
        if key == "RIGHT":
            self._cycle_mqtt_broker_field(fkey, +1)
            return False
        if key == " ":
            if fkind == "action":
                self._commit_mqtt_broker_setup()
            elif fkind == "choice":
                self._cycle_mqtt_broker_field(fkey, +1)
            elif fkind == "text":
                self.mqtt_brk_form[fkey] = self.mqtt_brk_form.get(fkey, "") + " "
            return False
        if key == "ENTER":
            if fkind == "action":
                self._commit_mqtt_broker_setup()
            elif fkind == "choice":
                self._cycle_mqtt_broker_field(fkey, +1)
            else:
                self.mqtt_brk_setup_cursor = min(len(fields) - 1, self.mqtt_brk_setup_cursor + 1)
            return False
        if key == "BACKSPACE":
            if fkind in ("text", "int"):
                self.mqtt_brk_form[fkey] = self.mqtt_brk_form.get(fkey, "")[:-1]
            return False
        if len(key) == 1 and key.isprintable():
            if fkind == "int":
                if key.isdigit():
                    cur_val = self.mqtt_brk_form.get(fkey, "")
                    self.mqtt_brk_form[fkey] = key if cur_val == "0" else cur_val + key
            elif fkind == "text":
                self.mqtt_brk_form[fkey] = self.mqtt_brk_form.get(fkey, "") + key
        return False

    def _handle_mqtt_broker_key(self, key: str) -> bool:
        if self.mqtt_brk_prompt:
            if key == "ESC":
                self.mqtt_brk_prompt = False
                self.mqtt_brk_prompt_buf = ""
                return False
            if key == "ENTER":
                raw = self.mqtt_brk_prompt_buf.strip()
                self.mqtt_brk_prompt = False
                self.mqtt_brk_prompt_buf = ""
                if not raw:
                    return False
                try:
                    if not self.mqtt_broker or not self.mqtt_broker.is_running:
                        raise ConnectionError("Mini MQTT Broker is not running. Press [2] to start.")
                    if "=" in raw:
                        t_part, p_part = raw.split("=", 1)
                        topic, payload = t_part.strip(), p_part.strip()
                    else:
                        topic, payload = "gbscanner/broker", raw
                    self.mqtt_broker.publish_from_broker(topic, payload, qos=0, retain=False)
                    self._set_status(f"Broker broadcast to '{topic}': {payload[:40]}")
                except Exception as exc:
                    self._set_status(f"Broker publish error: {exc}")
                return False
            if key == "BACKSPACE":
                self.mqtt_brk_prompt_buf = self.mqtt_brk_prompt_buf[:-1]
                return False
            if len(key) == 1 and key.isprintable():
                self.mqtt_brk_prompt_buf += key
            return False

        if key in ("0", "ESC"):
            self.mode = "mqtt_menu"
            return False
        if key == "1":
            self.mqtt_brk_origin = "mqtt_broker"
            self.mqtt_brk_setup_cursor = 0
            self._sync_mqtt_broker_form_from_state()
            self.mode = "mqtt_broker_setup"
            return False
        if key == "2":
            self._start_mqtt_broker()
            return False
        if key == "3":
            self._stop_mqtt_broker()
            self._set_status("Stopped Mini MQTT Broker.")
            return False
        if key in ("4", "ENTER"):
            self.mqtt_brk_prompt = True
            self.mqtt_brk_prompt_buf = "gbscanner/broker="
            return False
        if key == "5":
            self.mqtt_brk_allow_anon = not self.mqtt_brk_allow_anon
            if self.mqtt_broker is not None:
                self.mqtt_broker.allow_anonymous = self.mqtt_brk_allow_anon
            self._set_status(f"Broker Auth Policy: {'ALLOW ANONYMOUS' if self.mqtt_brk_allow_anon else 'AUTH REQUIRED'}")
            return False
        if key == "7":
            self._open_trend_view("mqtt_broker")
            return False
        if key == "8":
            if self.mqtt_broker:
                self.mqtt_broker.clear_messages()
            self._set_status("Cleared Broker message log.")
            return False
        if key == "9":
            if self.mqtt_broker and self.mqtt_broker.get_messages():
                self.export_source = "mqtt_broker"
                self.mode = "export"
            else:
                self._set_status("No Broker messages to export yet.")
            return False
        return False

    def _modbus_menu_items(self) -> List[Tuple[str, str, str]]:
        sim_tag = " [RUNNING]" if (self.mb_sim_server and self.mb_sim_server.is_running) else ""
        return [
            ("1", "Modbus Poller (Master)", self._tr("Poll registers / coils via Modbus TCP (IP) or RTU (COM/Serial)", "Poll đọc thanh ghi / coil qua Modbus TCP (IP) hoặc RTU (COM)")),
            ("2", "Modbus Slave Scan", self._tr("Scan online Modbus Slaves across IP/CIDR or Unit/Slave IDs", "Quét các Modbus Slave đang online theo IP/CIDR hoặc Slave ID")),
            ("3", f"Modbus Slave Simulator{sim_tag}", self._tr("Simulate Modbus Slave (TCP / RTU) registers & coils for external masters", "Giả lập Modbus Slave (TCP / RTU) & giá trị thanh ghi cho máy khác đọc")),
            ("0", "Back to Main Menu", self._tr("Return to Main Menu", "Quay về Menu chính")),
        ]

    def _activate_modbus_menu_choice(self, num: str) -> bool:
        if num == "0":
            self.mode = "home_menu"
        elif num == "1":
            self._open_modbus_view("modbus_menu")
        elif num == "2":
            self._open_modbus_scan_view("modbus_menu")
        elif num == "3":
            self._open_modbus_sim_view("modbus_menu")
        return False

    def _handle_modbus_menu_key(self, key: str) -> bool:
        items = self._modbus_menu_items()
        if key in ("0", "ESC"):
            self.mode = "home_menu"
            return False
        if key in ("1", "2", "3"):
            return self._activate_modbus_menu_choice(key)
        if key == "UP":
            self.modbus_menu_cursor = (self.modbus_menu_cursor - 1) % len(items)
        elif key in ("DOWN", "TAB"):
            self.modbus_menu_cursor = (self.modbus_menu_cursor + 1) % len(items)
        elif key in ("ENTER", " "):
            return self._activate_modbus_menu_choice(items[self.modbus_menu_cursor][0])
        return False

    def _handle_ping_setup_key(self, key: str) -> bool:
        fields = self._ping_setup_fields()
        self.ping_setup_cursor = max(0, min(self.ping_setup_cursor, len(fields) - 1))
        cur = fields[self.ping_setup_cursor]
        fkey = cur["key"]
        fkind = cur["kind"]

        if key == "ESC":
            if self.ping_origin == "ping":
                self.mode = "ping"
            elif self.ping_origin == "main":
                self.mode = "main"
            else:
                self.mode = "home_menu"
            return False
        if key == "UP":
            self.ping_setup_cursor = (self.ping_setup_cursor - 1) % len(fields)
            return False
        if key in ("DOWN", "TAB"):
            self.ping_setup_cursor = (self.ping_setup_cursor + 1) % len(fields)
            return False
        if key == "LEFT":
            self._cycle_ping_field(fkey, -1)
            return False
        if key == "RIGHT":
            self._cycle_ping_field(fkey, +1)
            return False
        if key == " ":
            if fkind == "action":
                self._commit_ping_setup()
            else:
                self._cycle_ping_field(fkey, +1)
            return False
        if key == "ENTER":
            if fkind == "action":
                self._commit_ping_setup()
            else:
                self.ping_setup_cursor = min(len(fields) - 1, self.ping_setup_cursor + 1)
            return False
        if key == "BACKSPACE":
            if fkind in ("text", "int", "float"):
                self.ping_form[fkey] = self.ping_form.get(fkey, "")[:-1]
            return False
        if len(key) == 1 and key.isprintable():
            if fkind == "int":
                if key.isdigit():
                    cur_val = self.ping_form.get(fkey, "")
                    self.ping_form[fkey] = key if cur_val == "0" and fkey != "count" else (key if cur_val == "0" else cur_val + key)
            elif fkind == "float":
                if key.isdigit() or (key == "." and "." not in self.ping_form.get(fkey, "")):
                    self.ping_form[fkey] = self.ping_form.get(fkey, "") + key
            elif fkind == "text":
                self.ping_form[fkey] = self.ping_form.get(fkey, "") + key
        return False

    def _handle_ping_key(self, key: str) -> bool:
        if key in ("0", "ESC"):
            self._stop_ping()
            self.mode = "home_menu"
            return False
        if key == "1":
            self._stop_ping()
            self.ping_origin = "ping"
            self.ping_setup_cursor = 0
            self._sync_ping_form_from_state()
            self.mode = "ping_setup"
            return False
        if key == "2":
            self._start_ping()
            return False
        if key == "3":
            self._stop_ping()
            self._set_status("Stopped Ping.")
            return False
        if key == "4":
            with self._lock:
                if self.ping_result is not None:
                    self.ping_result.samples.clear()
                self.ping_sample_idx = 0
                self.ping_list_scroll = 0
            self._set_status("Cleared Ping history.")
            return False
        if key == "5":
            self._open_trend_view("ping")
            return False
        if key == "9":
            with self._lock:
                has_samples = bool(self.ping_result and self.ping_result.samples)
            if has_samples:
                self.export_source = "ping"
                self.mode = "export"
            else:
                self._set_status("No Ping results to export yet.")
            return False

        with self._lock:
            samples = list(self.ping_result.samples) if self.ping_result else []
        if key == "UP":
            if self.ping_sample_idx > 0:
                self.ping_sample_idx -= 1
        elif key == "DOWN":
            if samples and self.ping_sample_idx < len(samples) - 1:
                self.ping_sample_idx += 1
        elif key == "PGUP":
            self.ping_sample_idx = max(0, self.ping_sample_idx - 8)
        elif key == "PGDN":
            if samples:
                self.ping_sample_idx = min(len(samples) - 1, self.ping_sample_idx + 8)
        return False

    def _handle_export_key(self, key: str) -> bool:
        stamp = time.strftime("%Y%m%d_%H%M%S")
        if key in ("ESC", "0"):
            self.mode = self.export_source
            return False

        if self.export_source == "interfaces":
            if key == "1":
                path = f"gbscan_ifaces_{stamp}.json"
                export_interfaces_json(self.adapters, path)
                self._set_status(f"Exported Interfaces JSON -> {os.path.abspath(path)}")
                self.mode = "interfaces"
            elif key == "3":
                path = f"gbscan_ifaces_{stamp}.md"
                export_interfaces_markdown(self.adapters, path)
                self._set_status(f"Exported Interfaces Markdown -> {os.path.abspath(path)}")
                self.mode = "interfaces"
            return False

        if self.export_source == "usb" and self.usb_result:
            if key == "1":
                path = f"gbscan_usb_{stamp}.json"
                export_usb_json(self.usb_result, path)
                self._set_status(f"Exported USB JSON -> {os.path.abspath(path)}")
                self.mode = "usb"
            elif key == "3":
                path = f"gbscan_usb_{stamp}.md"
                export_usb_markdown(self.usb_result, path)
                self._set_status(f"Exported USB Markdown -> {os.path.abspath(path)}")
                self.mode = "usb"
            return False

        if self.export_source == "ping" and self.ping_result:
            if key == "1":
                path = f"gbscan_ping_{stamp}.json"
                export_ping_json(self.ping_result, path)
                self._set_status(f"Exported Ping JSON -> {os.path.abspath(path)}")
                self.mode = "ping"
            elif key == "2":
                path = f"gbscan_ping_{stamp}.csv"
                export_ping_csv(self.ping_result, path)
                self._set_status(f"Exported Ping CSV -> {os.path.abspath(path)}")
                self.mode = "ping"
            elif key == "3":
                path = f"gbscan_ping_{stamp}.md"
                export_ping_markdown(self.ping_result, path)
                self._set_status(f"Exported Ping Markdown -> {os.path.abspath(path)}")
                self.mode = "ping"
            return False

        if self.export_source == "modbus" and self.mb_result:
            if key == "1":
                path = f"gbscan_modbus_{stamp}.json"
                export_modbus_json(self.mb_result, path)
                self._set_status(f"Exported Modbus JSON -> {os.path.abspath(path)}")
                self.mode = "modbus"
            elif key == "2":
                path = f"gbscan_modbus_{stamp}.csv"
                export_modbus_csv(self.mb_result, path)
                self._set_status(f"Exported Modbus CSV -> {os.path.abspath(path)}")
                self.mode = "modbus"
            elif key == "3":
                path = f"gbscan_modbus_{stamp}.md"
                export_modbus_markdown(self.mb_result, path)
                self._set_status(f"Exported Modbus Markdown -> {os.path.abspath(path)}")
                self.mode = "modbus"
            return False

        if self.export_source == "modbus_scan" and self.mb_scan_result:
            if key == "1":
                path = f"gbscan_mb_slaves_{stamp}.json"
                export_modbus_scan_json(self.mb_scan_result, path)
                self._set_status(f"Exported Modbus Slaves JSON -> {os.path.abspath(path)}")
                self.mode = "modbus_scan"
            elif key == "2":
                path = f"gbscan_mb_slaves_{stamp}.csv"
                export_modbus_scan_csv(self.mb_scan_result, path)
                self._set_status(f"Exported Modbus Slaves CSV -> {os.path.abspath(path)}")
                self.mode = "modbus_scan"
            elif key == "3":
                path = f"gbscan_mb_slaves_{stamp}.md"
                export_modbus_scan_markdown(self.mb_scan_result, path)
                self._set_status(f"Exported Modbus Slaves Markdown -> {os.path.abspath(path)}")
                self.mode = "modbus_scan"
            return False

        if self.export_source == "mqtt_scan" and self.mqtt_scan_result:
            if key == "1":
                path = f"gbscan_mqtt_brokers_{stamp}.json"
                export_mqtt_scan_json(self.mqtt_scan_result, path)
                self._set_status(f"Exported MQTT Brokers JSON -> {os.path.abspath(path)}")
                self.mode = "mqtt_scan"
            elif key == "2":
                path = f"gbscan_mqtt_brokers_{stamp}.csv"
                export_mqtt_scan_csv(self.mqtt_scan_result, path)
                self._set_status(f"Exported MQTT Brokers CSV -> {os.path.abspath(path)}")
                self.mode = "mqtt_scan"
            elif key == "3":
                path = f"gbscan_mqtt_brokers_{stamp}.md"
                export_mqtt_scan_markdown(self.mqtt_scan_result, path)
                self._set_status(f"Exported MQTT Brokers Markdown -> {os.path.abspath(path)}")
                self.mode = "mqtt_scan"
            return False

        if self.export_source == "mqtt_client" and self.mqtt_client:
            msgs = self._filtered_mqtt_client_messages()
            if key == "1":
                path = f"gbscan_mqtt_client_{stamp}.json"
                export_mqtt_messages_json(msgs, path, context={"broker": f"{self.mqtt_client.host}:{self.mqtt_client.port}", "client_id": self.mqtt_client.client_id})
                self._set_status(f"Exported MQTT Client JSON -> {os.path.abspath(path)}")
                self.mode = "mqtt_client"
            elif key == "2":
                path = f"gbscan_mqtt_client_{stamp}.csv"
                export_mqtt_messages_csv(msgs, path)
                self._set_status(f"Exported MQTT Client CSV -> {os.path.abspath(path)}")
                self.mode = "mqtt_client"
            elif key == "3":
                path = f"gbscan_mqtt_client_{stamp}.md"
                export_mqtt_messages_markdown(msgs, path, title=f"MQTT Client Log ({self.mqtt_client.host}:{self.mqtt_client.port})")
                self._set_status(f"Exported MQTT Client Markdown -> {os.path.abspath(path)}")
                self.mode = "mqtt_client"
            return False

        if self.export_source == "mqtt_broker" and self.mqtt_broker:
            msgs = self.mqtt_broker.get_messages(500)
            if key == "1":
                path = f"gbscan_mqtt_broker_{stamp}.json"
                export_mqtt_messages_json(msgs, path, context={"listen": f"{self.mqtt_broker.bound_address[0]}:{self.mqtt_broker.bound_address[1]}"})
                self._set_status(f"Exported MQTT Broker JSON -> {os.path.abspath(path)}")
                self.mode = "mqtt_broker"
            elif key == "2":
                path = f"gbscan_mqtt_broker_{stamp}.csv"
                export_mqtt_messages_csv(msgs, path)
                self._set_status(f"Exported MQTT Broker CSV -> {os.path.abspath(path)}")
                self.mode = "mqtt_broker"
            elif key == "3":
                path = f"gbscan_mqtt_broker_{stamp}.md"
                export_mqtt_messages_markdown(msgs, path, title="Mini MQTT Broker Log")
                self._set_status(f"Exported MQTT Broker Markdown -> {os.path.abspath(path)}")
                self.mode = "mqtt_broker"
            return False

        if self.export_source == "rest_client" and self.rest_records:
            with self._lock:
                recs = list(self.rest_records)
            if key == "1":
                path = f"gbscan_rest_{stamp}.json"
                export_rest_history_json(recs, path)
                self._set_status(f"Exported REST JSON -> {os.path.abspath(path)}")
                self.mode = "rest_client"
            elif key == "2":
                path = f"gbscan_rest_{stamp}.csv"
                export_rest_history_csv(recs, path)
                self._set_status(f"Exported REST CSV -> {os.path.abspath(path)}")
                self.mode = "rest_client"
            elif key == "3":
                path = f"gbscan_rest_{stamp}.md"
                export_rest_history_markdown(recs, path)
                self._set_status(f"Exported REST Markdown -> {os.path.abspath(path)}")
                self.mode = "rest_client"
            return False

        if self.export_source == "rest_server" and self.rest_server:
            logs = self.rest_server.get_logs(500)
            if key == "1":
                path = f"gbscan_rest_mock_{stamp}.json"
                export_rest_server_logs_json(logs, path)
                self._set_status(f"Exported Mock REST JSON -> {os.path.abspath(path)}")
                self.mode = "rest_server"
            elif key == "2":
                path = f"gbscan_rest_mock_{stamp}.csv"
                export_rest_server_logs_csv(logs, path)
                self._set_status(f"Exported Mock REST CSV -> {os.path.abspath(path)}")
                self.mode = "rest_server"
            elif key == "3":
                path = f"gbscan_rest_mock_{stamp}.md"
                export_rest_server_logs_markdown(logs, path)
                self._set_status(f"Exported Mock REST Markdown -> {os.path.abspath(path)}")
                self.mode = "rest_server"
            return False

        if self.export_source == "ws_server" and self.ws_server:
            msgs = self.ws_server.get_messages(500)
            if key == "1":
                path = f"gbscan_ws_server_{stamp}.json"
                export_ws_messages_json(msgs, path, context={"listen": f"{self.ws_server.bound_address[0]}:{self.ws_server.bound_address[1]}"})
                self._set_status(f"Exported WS Server JSON -> {os.path.abspath(path)}")
                self.mode = "ws_server"
            elif key == "2":
                path = f"gbscan_ws_server_{stamp}.csv"
                export_ws_messages_csv(msgs, path)
                self._set_status(f"Exported WS Server CSV -> {os.path.abspath(path)}")
                self.mode = "ws_server"
            elif key == "3":
                path = f"gbscan_ws_server_{stamp}.md"
                export_ws_messages_markdown(msgs, path, title="WebSocket Server Simulator Log")
                self._set_status(f"Exported WS Server Markdown -> {os.path.abspath(path)}")
                self.mode = "ws_server"
            return False

        if self.export_source == "ws_client" and self.ws_client:
            msgs = self.ws_client.get_messages(500)
            if key == "1":
                path = f"gbscan_ws_client_{stamp}.json"
                export_ws_messages_json(msgs, path, context={"url": self.ws_client.url})
                self._set_status(f"Exported WS Client JSON -> {os.path.abspath(path)}")
                self.mode = "ws_client"
            elif key == "2":
                path = f"gbscan_ws_client_{stamp}.csv"
                export_ws_messages_csv(msgs, path)
                self._set_status(f"Exported WS Client CSV -> {os.path.abspath(path)}")
                self.mode = "ws_client"
            elif key == "3":
                path = f"gbscan_ws_client_{stamp}.md"
                export_ws_messages_markdown(msgs, path, title=f"WebSocket Client Log ({self.ws_client.url})")
                self._set_status(f"Exported WS Client Markdown -> {os.path.abspath(path)}")
                self.mode = "ws_client"
            return False

        if self.export_source == "bacnet_scan" and self.bac_scan_result:
            if key in ("1", "2", "3"):
                ext, data = (
                    ("json", export_bacnet_scan_json(self.bac_scan_result)) if key == "1"
                    else ("csv", export_bacnet_scan_csv(self.bac_scan_result)) if key == "2"
                    else ("md", export_bacnet_scan_markdown(self.bac_scan_result))
                )
                path = f"gbscan_bacnet_scan_{stamp}.{ext}"
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(data)
                self._set_status(f"Exported BACnet Scan {ext.upper()} -> {os.path.abspath(path)}")
                self.mode = "bacnet_scan"
            return False

        if self.export_source == "bacnet_poll" and self.bac_poll_result:
            if key in ("1", "2", "3"):
                ext, data = (
                    ("json", export_bacnet_poll_json(self.bac_poll_result)) if key == "1"
                    else ("csv", export_bacnet_poll_csv(self.bac_poll_result)) if key == "2"
                    else ("md", export_bacnet_poll_markdown(self.bac_poll_result))
                )
                path = f"gbscan_bacnet_poll_{stamp}.{ext}"
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(data)
                self._set_status(f"Exported BACnet Poll {ext.upper()} -> {os.path.abspath(path)}")
                self.mode = "bacnet_poll"
            return False

        if self.export_source == "eip_scan" and self.eip_scan_result:
            if key in ("1", "2", "3"):
                ext, data = (
                    ("json", export_eip_scan_json(self.eip_scan_result)) if key == "1"
                    else ("csv", export_eip_scan_csv(self.eip_scan_result)) if key == "2"
                    else ("md", export_eip_scan_markdown(self.eip_scan_result))
                )
                path = f"gbscan_eip_scan_{stamp}.{ext}"
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(data)
                self._set_status(f"Exported EtherNet/IP Scan {ext.upper()} -> {os.path.abspath(path)}")
                self.mode = "eip_scan"
            return False

        if self.export_source == "eip_poll" and self.eip_poll_result:
            if key in ("1", "2", "3"):
                ext, data = (
                    ("json", export_eip_poll_json(self.eip_poll_result)) if key == "1"
                    else ("csv", export_eip_poll_csv(self.eip_poll_result)) if key == "2"
                    else ("md", export_eip_poll_markdown(self.eip_poll_result))
                )
                path = f"gbscan_eip_poll_{stamp}.{ext}"
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(data)
                self._set_status(f"Exported EtherNet/IP Poll {ext.upper()} -> {os.path.abspath(path)}")
                self.mode = "eip_poll"
            return False

        nodes = self._filtered_sorted_nodes()
        if key == "1":
            path = f"gbscan_{stamp}.json"
            export_json(nodes, path, target_spec=self.target_spec)
            self._set_status(f"Exported JSON -> {os.path.abspath(path)}")
            self.mode = "main"
        elif key == "2":
            path = f"gbscan_{stamp}.csv"
            export_csv(nodes, path)
            self._set_status(f"Exported CSV -> {os.path.abspath(path)}")
            self.mode = "main"
        elif key == "3":
            path = f"gbscan_{stamp}.md"
            export_markdown(nodes, path, target_spec=self.target_spec)
            self._set_status(f"Exported Markdown -> {os.path.abspath(path)}")
            self.mode = "main"
        return False

    def _handle_interfaces_key(self, key: str) -> bool:
        if key in ("0", "ESC"):
            self.mode = "home_menu"
            return False
        if key == "1":
            self._refresh_adapters()
            return False
        if key == "9":
            if self.adapters:
                self.export_source = "interfaces"
                self.mode = "export"
            return False

        if key == "UP":
            if self.adapter_idx > 0:
                self.adapter_idx -= 1
                self.adapter_detail_scroll = 0
        elif key == "DOWN":
            if self.adapters and self.adapter_idx < len(self.adapters) - 1:
                self.adapter_idx += 1
                self.adapter_detail_scroll = 0
        elif key == "PGDN":
            self.adapter_detail_scroll += 4
        elif key == "PGUP":
            self.adapter_detail_scroll = max(0, self.adapter_detail_scroll - 4)
        return False

    def _handle_usb_key(self, key: str) -> bool:
        if key in ("0", "ESC"):
            self.mode = "home_menu"
            return False
        if key == "1":
            self._refresh_usb()
            return False
        if key == "2":
            self.usb_show_hubs = not self.usb_show_hubs
            self._refresh_usb()
            return False
        if key == "3":
            # Pre-fill selected COM/ttyUSB port into Modbus tools and open Modbus sub-menu
            if self.usb_result and self.usb_result.devices and 0 <= self.usb_idx < len(self.usb_result.devices):
                dev = self.usb_result.devices[self.usb_idx]
                for ep in dev.attached_nodes:
                    if ep.startswith("/dev/tty") or ep.upper().startswith("COM"):
                        self.mb_rtu_port = ep
                        self.mb_proto = "rtu"
                        self.mb_scan_com = ep
                        self.mb_scan_proto = "rtu"
                        self.mb_sim_com = ep
                        self.mb_sim_proto = "rtu"
                        self._set_status(f"Loaded {ep} into Modbus RTU tools.")
                        break
            self.modbus_menu_cursor = 0
            self.mode = "modbus_menu"
            return False
        if key == "9":
            if self.usb_result:
                self.export_source = "usb"
                self.mode = "export"
            return False

        devices = self.usb_result.devices if self.usb_result else []
        if key == "UP":
            if self.usb_idx > 0:
                self.usb_idx -= 1
                self.usb_detail_scroll = 0
        elif key == "DOWN":
            if devices and self.usb_idx < len(devices) - 1:
                self.usb_idx += 1
                self.usb_detail_scroll = 0
        elif key == "PGDN":
            self.usb_detail_scroll += 4
        elif key == "PGUP":
            self.usb_detail_scroll = max(0, self.usb_detail_scroll - 4)
        return False

    def _handle_modbus_key(self, key: str) -> bool:
        if key in ("0", "ESC"):
            self._stop_modbus_poll()
            self.mode = "modbus_menu"
            return False
        if key == "1":
            self._stop_modbus_poll()
            self.mb_setup_origin = "modbus"
            self.mb_setup_cursor = 0
            self.mb_serial_ports = list_serial_ports()
            self._sync_mb_form_from_state()
            self.mode = "modbus_setup"
            return False
        if key == "2":
            self._start_modbus_poll()
            return False
        if key == "3":
            self._stop_modbus_poll()
            self._set_status("Stopped Modbus polling.")
            return False
        if key == "4":
            self.mb_view_idx = (self.mb_view_idx + 1) % len(self.MODBUS_VIEW_MODES)
            self.mb_detail_scroll = 0
            self._set_status(f"Modbus Data View: {self.MODBUS_VIEW_MODES[self.mb_view_idx].upper()}")
            return False
        if key == "5":
            self._stop_modbus_poll()
            self.mb_proto = "rtu" if self.mb_proto == "tcp" else "tcp"
            if self.mb_proto == "rtu":
                self.mb_serial_ports = list_serial_ports()
            self._set_status(f"Switched Modbus mode to {'TCP' if self.mb_proto == 'tcp' else 'RTU (COM)'}.")
            return False
        if key == "6":
            self.mb_fc = (self.mb_fc % 4) + 1
            self._set_status(f"Modbus Function: {MODBUS_FUNCTIONS[self.mb_fc]}")
            return False
        if key == "7" and self.mb_proto == "rtu":
            self.mb_serial_ports = list_serial_ports()
            if self.mb_serial_ports:
                ports = [p["port"] for p in self.mb_serial_ports]
                nxt = (ports.index(self.mb_rtu_port) + 1) % len(ports) if self.mb_rtu_port in ports else 0
                self.mb_rtu_port = ports[nxt]
                self._set_status(f"Selected COM port: {self.mb_rtu_port}")
            else:
                self._set_status("No COM / serial ports detected.")
            return False
        if key == "8":
            self._open_trend_view("modbus")
            return False
        if key == "9":
            with self._lock:
                has_samples = bool(self.mb_result and self.mb_result.samples)
            if has_samples:
                self.export_source = "modbus"
                self.mode = "export"
            else:
                self._set_status("No Modbus poll samples to export yet.")
            return False

        with self._lock:
            samples = list(self.mb_result.samples) if self.mb_result else []
        if key == "UP":
            if self.mb_sample_idx > 0:
                self.mb_sample_idx -= 1
                self.mb_detail_scroll = 0
        elif key == "DOWN":
            if samples and self.mb_sample_idx < len(samples) - 1:
                self.mb_sample_idx += 1
                self.mb_detail_scroll = 0
        elif key == "PGDN":
            self.mb_detail_scroll += 4
        elif key == "PGUP":
            self.mb_detail_scroll = max(0, self.mb_detail_scroll - 4)
        return False

    def _handle_modbus_setup_key(self, key: str) -> bool:
        fields = self._modbus_setup_fields()
        self.mb_setup_cursor = max(0, min(self.mb_setup_cursor, len(fields) - 1))
        cur = fields[self.mb_setup_cursor]
        fkey = cur["key"]
        fkind = cur["kind"]

        if key == "ESC":
            if self.mb_setup_origin == "modbus":
                self.mode = "modbus"
            elif self.mb_setup_origin == "modbus_scan":
                self.mode = "modbus_scan"
            else:
                self.mode = "modbus_menu"
            return False
        if key == "UP":
            self.mb_setup_cursor = (self.mb_setup_cursor - 1) % len(fields)
            return False
        if key in ("DOWN", "TAB"):
            self.mb_setup_cursor = (self.mb_setup_cursor + 1) % len(fields)
            return False
        if key == "LEFT":
            self._cycle_modbus_field(fkey, -1)
            return False
        if key == "RIGHT":
            self._cycle_modbus_field(fkey, +1)
            return False
        if key == " ":
            if fkind == "action":
                self._commit_modbus_setup()
            else:
                self._cycle_modbus_field(fkey, +1)
            return False
        if key == "ENTER":
            if fkind == "action":
                self._commit_modbus_setup()
            elif fkind == "choice":
                self._cycle_modbus_field(fkey, +1)
            else:
                self.mb_setup_cursor = min(len(fields) - 1, self.mb_setup_cursor + 1)
            return False
        if key == "BACKSPACE":
            if fkind in ("text", "int", "float"):
                self.mb_form[fkey] = self.mb_form.get(fkey, "")[:-1]
            return False
        if len(key) == 1 and key.isprintable():
            if fkind == "int":
                if key.isdigit():
                    cur_val = self.mb_form.get(fkey, "")
                    self.mb_form[fkey] = key if cur_val == "0" and fkey != "count" else cur_val + key
            elif fkind == "float":
                if key.isdigit() or (key == "." and "." not in self.mb_form.get(fkey, "")):
                    self.mb_form[fkey] = self.mb_form.get(fkey, "") + key
            elif fkind == "text":
                cur_val = self.mb_form.get(fkey, "")
                if fkey == "master_ip" and cur_val == "Auto":
                    self.mb_form[fkey] = key
                else:
                    self.mb_form[fkey] = cur_val + key
        return False

    def _handle_range_picker_key(self, key: str) -> bool:
        if key == "ESC":
            self.mode = "main" if self.nodes else "home_menu"
            return False
        if key == "UP":
            if self.interfaces:
                self.iface_cursor = (self.iface_cursor - 1) % len(self.interfaces)
                self.input_buffer = self.interfaces[self.iface_cursor].cidr
        elif key == "DOWN":
            if self.interfaces:
                self.iface_cursor = (self.iface_cursor + 1) % len(self.interfaces)
                self.input_buffer = self.interfaces[self.iface_cursor].cidr
        elif key == "TAB":
            if self.recent_targets:
                nxt = (self.recent_targets.index(self.input_buffer) + 1) % len(self.recent_targets) if self.input_buffer in self.recent_targets else 0
                self.input_buffer = self.recent_targets[nxt]
        elif key == "ENTER":
            target = self.input_buffer.strip()
            if target:
                self._start_scan(target)
        elif key == "BACKSPACE":
            self.input_buffer = self.input_buffer[:-1]
        elif len(key) == 1 and key.isprintable():
            self.input_buffer += key
        return False

    def _handle_modbus_scan_setup_key(self, key: str) -> bool:
        fields = self._modbus_scan_setup_fields()
        self.mb_scan_setup_cursor = max(0, min(self.mb_scan_setup_cursor, len(fields) - 1))
        cur = fields[self.mb_scan_setup_cursor]
        fkey = cur["key"]
        fkind = cur["kind"]

        if key == "ESC":
            if self.mb_scan_origin == "modbus_scan":
                self.mode = "modbus_scan"
            else:
                self.mode = "modbus_menu"
            return False
        if key == "UP":
            self.mb_scan_setup_cursor = (self.mb_scan_setup_cursor - 1) % len(fields)
            return False
        if key in ("DOWN", "TAB"):
            self.mb_scan_setup_cursor = (self.mb_scan_setup_cursor + 1) % len(fields)
            return False
        if key == "LEFT":
            self._cycle_modbus_scan_field(fkey, -1)
            return False
        if key == "RIGHT":
            self._cycle_modbus_scan_field(fkey, +1)
            return False
        if key == " ":
            if fkind == "action":
                self._commit_modbus_scan_setup()
            else:
                self._cycle_modbus_scan_field(fkey, +1)
            return False
        if key == "ENTER":
            if fkind == "action":
                self._commit_modbus_scan_setup()
            elif fkind == "choice":
                self._cycle_modbus_scan_field(fkey, +1)
            else:
                self.mb_scan_setup_cursor = min(len(fields) - 1, self.mb_scan_setup_cursor + 1)
            return False
        if key == "BACKSPACE":
            if fkind in ("text", "int", "float"):
                self.mb_scan_form[fkey] = self.mb_scan_form.get(fkey, "")[:-1]
            return False
        if len(key) == 1 and key.isprintable():
            if fkind == "int":
                if key.isdigit():
                    cur_val = self.mb_scan_form.get(fkey, "")
                    self.mb_scan_form[fkey] = key if cur_val == "0" else cur_val + key
            elif fkind == "float":
                if key.isdigit() or (key == "." and "." not in self.mb_scan_form.get(fkey, "")):
                    self.mb_scan_form[fkey] = self.mb_scan_form.get(fkey, "") + key
            elif fkind == "text":
                self.mb_scan_form[fkey] = self.mb_scan_form.get(fkey, "") + key
        return False

    def _handle_modbus_scan_key(self, key: str) -> bool:
        if key in ("0", "ESC"):
            self._stop_modbus_scan()
            self.mode = "modbus_menu"
            return False
        if key == "1":
            self._stop_modbus_scan()
            self.mb_scan_origin = "modbus_scan"
            self.mb_scan_setup_cursor = 0
            self.mb_serial_ports = list_serial_ports()
            self._sync_mb_scan_form_from_state()
            self.mode = "modbus_scan_setup"
            return False
        if key == "2":
            self._start_modbus_scan()
            return False
        if key == "3":
            self._stop_modbus_scan()
            self._set_status("Stopped Modbus slave scan.")
            return False
        if key in ("4", "ENTER"):
            self._poll_selected_scanned_slave()
            return False
        if key == "9":
            with self._lock:
                has_res = self.mb_scan_result is not None
            if has_res:
                self.export_source = "modbus_scan"
                self.mode = "export"
            else:
                self._set_status("No Modbus slave scan results to export yet.")
            return False

        with self._lock:
            slaves = list(self.mb_scan_result.slaves) if self.mb_scan_result else []
        if key == "UP":
            if self.mb_scan_idx > 0:
                self.mb_scan_idx -= 1
                self.mb_scan_detail_scroll = 0
        elif key == "DOWN":
            if slaves and self.mb_scan_idx < len(slaves) - 1:
                self.mb_scan_idx += 1
                self.mb_scan_detail_scroll = 0
        elif key == "PGDN":
            self.mb_scan_detail_scroll += 4
        elif key == "PGUP":
            self.mb_scan_detail_scroll = max(0, self.mb_scan_detail_scroll - 4)
        return False

    def _handle_modbus_sim_setup_key(self, key: str) -> bool:
        fields = self._modbus_sim_setup_fields()
        self.mb_sim_setup_cursor = max(0, min(self.mb_sim_setup_cursor, len(fields) - 1))
        cur = fields[self.mb_sim_setup_cursor]
        fkey = cur["key"]
        fkind = cur["kind"]

        if key == "ESC":
            if self.mb_sim_origin == "modbus_sim":
                self.mode = "modbus_sim"
            else:
                self.mode = "modbus_menu"
            return False
        if key == "UP":
            self.mb_sim_setup_cursor = (self.mb_sim_setup_cursor - 1) % len(fields)
            return False
        if key in ("DOWN", "TAB"):
            self.mb_sim_setup_cursor = (self.mb_sim_setup_cursor + 1) % len(fields)
            return False
        if key == "LEFT":
            self._cycle_modbus_sim_field(fkey, -1)
            return False
        if key == "RIGHT":
            self._cycle_modbus_sim_field(fkey, +1)
            return False
        if key == " ":
            if fkind == "action":
                self._commit_modbus_sim_setup()
            else:
                self._cycle_modbus_sim_field(fkey, +1)
            return False
        if key == "ENTER":
            if fkind == "action":
                self._commit_modbus_sim_setup()
            elif fkind == "choice":
                self._cycle_modbus_sim_field(fkey, +1)
            else:
                self.mb_sim_setup_cursor = min(len(fields) - 1, self.mb_sim_setup_cursor + 1)
            return False
        if key == "BACKSPACE":
            if fkind in ("text", "int", "float"):
                self.mb_sim_form[fkey] = self.mb_sim_form.get(fkey, "")[:-1]
            return False
        if len(key) == 1 and key.isprintable():
            if fkind == "int":
                cur_val = self.mb_sim_form.get(fkey, "")
                if key == "-" and fkey in ("min_val", "max_val") and not cur_val:
                    self.mb_sim_form[fkey] = "-"
                elif key.isdigit():
                    self.mb_sim_form[fkey] = key if cur_val == "0" and fkey not in ("start_addr", "min_val") else cur_val + key
            elif fkind == "float":
                if key.isdigit() or (key == "." and "." not in self.mb_sim_form.get(fkey, "")):
                    self.mb_sim_form[fkey] = self.mb_sim_form.get(fkey, "") + key
            elif fkind == "text":
                self.mb_sim_form[fkey] = self.mb_sim_form.get(fkey, "") + key
        return False

    def _handle_modbus_sim_key(self, key: str) -> bool:
        if self.mb_sim_editing:
            if key == "ESC":
                self.mb_sim_editing = False
                self.mb_sim_edit_buf = ""
                return False
            if key == "ENTER":
                raw = self.mb_sim_edit_buf.strip()
                self.mb_sim_editing = False
                self.mb_sim_edit_buf = ""
                if not raw:
                    return False
                try:
                    if self.mb_sim_edit_mode == "goto":
                        addr = int(raw, 0)
                        if not (0 <= addr <= 65535):
                            raise ValueError("Address must be 0..65535.")
                        self.mb_sim_view_addr = addr
                        self.mb_sim_reg_idx = 0
                        self.mb_sim_list_scroll = 0
                        self._set_status(f"Jumped register view to address {addr}.")
                    else:
                        is_coil = self.mb_sim_bank in ("co", "di")
                        if "=" in raw:
                            assigns = parse_register_assignments(raw, is_coil=is_coil)
                            self.mb_sim_store.apply_assignments(self.mb_sim_bank, assigns)
                            self._set_status(f"Updated {len(assigns)} entries in {self.mb_sim_bank.upper()}.")
                        else:
                            val = parse_single_modbus_value(raw, is_coil=is_coil)
                            addr = min(65535, self.mb_sim_view_addr + self.mb_sim_reg_idx)
                            self.mb_sim_store.set_bank_value(self.mb_sim_bank, addr, val)
                            self._set_status(f"Set {self.mb_sim_bank.upper()}[{addr}] = {val}.")
                except ValueError as exc:
                    self._set_status(f"Edit error: {exc}")
                return False
            if key == "BACKSPACE":
                self.mb_sim_edit_buf = self.mb_sim_edit_buf[:-1]
                return False
            if len(key) == 1 and key.isprintable():
                self.mb_sim_edit_buf += key
            return False

        if key in ("0", "ESC"):
            self._stop_modbus_sim()
            self.mode = "modbus_menu"
            return False
        if key == "1":
            self.mb_sim_origin = "modbus_sim"
            self.mb_sim_setup_cursor = 0
            self.mb_serial_ports = list_serial_ports()
            self._sync_mb_sim_form_from_state()
            self.mode = "modbus_sim_setup"
            return False
        if key == "2":
            self._start_modbus_sim()
            return False
        if key == "3":
            self._stop_modbus_sim()
            self._set_status("Stopped Modbus Slave Simulator.")
            return False
        if key in ("4", "ENTER"):
            addr = min(65535, self.mb_sim_view_addr + self.mb_sim_reg_idx)
            cur_v = self.mb_sim_store.get_bank(self.mb_sim_bank, addr, 1)[0]
            self.mb_sim_edit_mode = "value"
            self.mb_sim_edit_buf = str(cur_v)
            self.mb_sim_editing = True
            return False
        if key == "5":
            banks = ["hr", "ir", "co", "di"]
            self.mb_sim_bank = banks[(banks.index(self.mb_sim_bank) + 1) % len(banks)]
            self._set_status(f"Simulator Bank: {ModbusDataStore.BANK_NAMES[self.mb_sim_bank]}")
            return False
        if key == "6":
            idx = (MODBUS_SIM_PATTERNS.index(self.mb_sim_pattern) + 1) % len(MODBUS_SIM_PATTERNS)
            self.mb_sim_pattern = MODBUS_SIM_PATTERNS[idx]
            if self.mb_sim_generator is not None:
                self.mb_sim_generator.pattern = self.mb_sim_pattern
                if self.mb_sim_pattern != "static":
                    self.mb_sim_generator.paused = False
                    self.mb_sim_generator.step()
            self._set_status(f"Simulation pattern: {self.mb_sim_pattern.upper()}")
            return False
        if key == "7":
            if self.mb_sim_generator is not None:
                self.mb_sim_generator.paused = not self.mb_sim_generator.paused
                self._set_status(f"Auto-simulation: {'PAUSED' if self.mb_sim_generator.paused else 'RUNNING'}")
            return False
        if key == "8":
            self.mb_sim_edit_mode = "goto"
            self.mb_sim_edit_buf = str(self.mb_sim_view_addr)
            self.mb_sim_editing = True
            return False
        if key == "9":
            self._open_trend_view("modbus_sim")
            return False
        if key in ("RIGHT", "+", "="):
            addr = min(65535, self.mb_sim_view_addr + self.mb_sim_reg_idx)
            cur_v = self.mb_sim_store.get_bank(self.mb_sim_bank, addr, 1)[0]
            nxt_v = (1 - cur_v) if self.mb_sim_bank in ("co", "di") else ((cur_v + 1) & 0xFFFF)
            self.mb_sim_store.set_bank_value(self.mb_sim_bank, addr, nxt_v)
            return False
        if key in ("LEFT", "-"):
            addr = min(65535, self.mb_sim_view_addr + self.mb_sim_reg_idx)
            cur_v = self.mb_sim_store.get_bank(self.mb_sim_bank, addr, 1)[0]
            nxt_v = (1 - cur_v) if self.mb_sim_bank in ("co", "di") else ((cur_v - 1) & 0xFFFF)
            self.mb_sim_store.set_bank_value(self.mb_sim_bank, addr, nxt_v)
            return False

        row_count = max(20, self.mb_sim_count)
        if key == "UP":
            if self.mb_sim_reg_idx > 0:
                self.mb_sim_reg_idx -= 1
            elif self.mb_sim_view_addr > 0:
                self.mb_sim_view_addr -= 1
        elif key == "DOWN":
            if self.mb_sim_view_addr + self.mb_sim_reg_idx < 65535:
                if self.mb_sim_reg_idx < row_count - 1:
                    self.mb_sim_reg_idx += 1
                else:
                    self.mb_sim_view_addr = min(65535 - row_count + 1, self.mb_sim_view_addr + 1)
        elif key == "PGDN":
            self.mb_sim_view_addr = min(65535, self.mb_sim_view_addr + 10)
        elif key == "PGUP":
            self.mb_sim_view_addr = max(0, self.mb_sim_view_addr - 10)
        return False

    # --- Frame Builders ---

    def _build_frame(self, cols: int, rows: int) -> List[str]:
        if self.mode == "home_menu":
            return self._build_home_menu(cols, rows)
        if self.mode == "modbus_menu":
            return self._build_modbus_menu(cols, rows)
        if self.mode == "mqtt_menu":
            return self._build_mqtt_menu(cols, rows)
        if self.mode == "mqtt_scan_setup":
            return self._build_mqtt_scan_setup(cols, rows)
        if self.mode == "mqtt_scan":
            return self._build_mqtt_scan_view(cols, rows)
        if self.mode == "mqtt_client_setup":
            return self._build_mqtt_client_setup(cols, rows)
        if self.mode == "mqtt_client":
            return self._build_mqtt_client_view(cols, rows)
        if self.mode == "mqtt_broker_setup":
            return self._build_mqtt_broker_setup(cols, rows)
        if self.mode == "mqtt_broker":
            return self._build_mqtt_broker_view(cols, rows)
        if self.mode == "rest_menu":
            return self._build_rest_menu(cols, rows)
        if self.mode == "rest_client_setup":
            return self._build_rest_client_setup(cols, rows)
        if self.mode == "rest_client":
            return self._build_rest_client_view(cols, rows)
        if self.mode == "rest_server_setup":
            return self._build_rest_server_setup(cols, rows)
        if self.mode == "rest_server":
            return self._build_rest_server_view(cols, rows)
        if self.mode == "ws_menu":
            return self._build_ws_menu(cols, rows)
        if self.mode == "ws_server_setup":
            return self._build_ws_server_setup(cols, rows)
        if self.mode == "ws_server":
            return self._build_ws_server_view(cols, rows)
        if self.mode == "ws_client_setup":
            return self._build_ws_client_setup(cols, rows)
        if self.mode == "ws_client":
            return self._build_ws_client_view(cols, rows)
        if self.mode == "bacnet_menu":
            return self._build_bacnet_menu(cols, rows)
        if self.mode == "bacnet_scan_setup":
            return self._build_bacnet_scan_setup(cols, rows)
        if self.mode == "bacnet_scan":
            return self._build_bacnet_scan_view(cols, rows)
        if self.mode == "bacnet_poll_setup":
            return self._build_bacnet_poll_setup(cols, rows)
        if self.mode == "bacnet_poll":
            return self._build_bacnet_poll_view(cols, rows)
        if self.mode == "bacnet_sim_setup":
            return self._build_bacnet_sim_setup(cols, rows)
        if self.mode == "bacnet_sim":
            return self._build_bacnet_sim_view(cols, rows)
        if self.mode == "eip_menu":
            return self._build_eip_menu(cols, rows)
        if self.mode == "eip_scan_setup":
            return self._build_eip_scan_setup(cols, rows)
        if self.mode == "eip_scan":
            return self._build_eip_scan_view(cols, rows)
        if self.mode == "eip_poll_setup":
            return self._build_eip_poll_setup(cols, rows)
        if self.mode == "eip_poll":
            return self._build_eip_poll_view(cols, rows)
        if self.mode == "eip_sim_setup":
            return self._build_eip_sim_setup(cols, rows)
        if self.mode == "eip_sim":
            return self._build_eip_sim_view(cols, rows)
        if self.mode == "trend":
            return self._build_trend_view(cols, rows)
        if self.mode == "trend_csv_picker":
            return self._build_trend_csv_picker(cols, rows)
        if self.mode == "hw_menu":
            return self._build_hw_menu(cols, rows)
        if self.mode == "ping_setup":
            return self._build_ping_setup(cols, rows)
        if self.mode == "ping":
            return self._build_ping_view(cols, rows)
        if self.mode == "range_picker":
            return self._build_range_picker(cols, rows)
        if self.mode == "interfaces":
            return self._build_interfaces_view(cols, rows)
        if self.mode == "usb":
            return self._build_usb_view(cols, rows)
        if self.mode == "modbus":
            return self._build_modbus_view(cols, rows)
        if self.mode == "modbus_setup":
            return self._build_modbus_setup(cols, rows)
        if self.mode == "modbus_scan":
            return self._build_modbus_scan_view(cols, rows)
        if self.mode == "modbus_scan_setup":
            return self._build_modbus_scan_setup(cols, rows)
        if self.mode == "modbus_sim":
            return self._build_modbus_sim_view(cols, rows)
        if self.mode == "modbus_sim_setup":
            return self._build_modbus_sim_setup(cols, rows)
        if self.mode == "help":
            return self._build_help(cols, rows)
        if self.mode == "export":
            return self._build_export_modal(cols, rows)
        if self.mode == "custom_ports":
            return self._build_custom_ports_modal(cols, rows)
        return self._build_main_dashboard(cols, rows)

    def _build_header(self, cols: int) -> List[str]:
        with self._lock:
            prog = ScanProgress(**self.progress.__dict__)

        prof = f"custom({len(self._active_ports())})" if self.custom_ports else f"{self.profile_name}({len(self._active_ports())}p)"
        snmp_tag = f"{FG_GREEN}SNMP:ON{RESET}" if self.do_snmp else f"{DIM}SNMP:OFF{RESET}"

        title = (
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} {RESET} "
            f"{FG_CYAN}Target:{RESET} {BOLD}{self.target_spec}{RESET}  "
            f"{FG_CYAN}Profile:{RESET} {prof}  {snmp_tag}"
        )

        total = max(1, prog.total_hosts)
        if prog.phase == "discovering":
            ratio = min(1.0, prog.probed_hosts / total)
            phase_lbl = f"{FG_YELLOW}DISCOVERING {prog.probed_hosts}/{prog.total_hosts}{RESET}"
        elif prog.phase == "enriching":
            ratio = min(1.0, prog.enriched_hosts / max(1, prog.alive_hosts))
            phase_lbl = f"{FG_CYAN}ENRICHING {prog.enriched_hosts}/{prog.alive_hosts}{RESET}"
        elif prog.phase == "cancelled":
            ratio = 1.0
            phase_lbl = f"{FG_RED}CANCELLED{RESET}"
        else:
            ratio = 1.0 if prog.total_hosts else 0.0
            phase_lbl = f"{FG_GREEN}READY{RESET}"

        bar_w = 18
        filled = int(round(ratio * bar_w))
        bar = f"[{FG_BRIGHT_GREEN}{'#' * filled}{DIM}{'-' * (bar_w - filled)}{RESET}]"

        stats = (
            f"{bar} {phase_lbl}  "
            f"{FG_BRIGHT_GREEN}Alive:{RESET} {BOLD}{prog.alive_hosts}{RESET}/{prog.total_hosts}  "
            f"{FG_BRIGHT_CYAN}OpenPorts:{RESET} {BOLD}{prog.open_ports_total}{RESET}  "
            f"{FG_YELLOW}Time:{RESET} {prog.elapsed_sec:.1f}s"
        )

        if self.filter_text or self.mode == "filter":
            cursor = "_" if self.mode == "filter" else ""
            stats += f"  {BG_DARK}{FG_BRIGHT_YELLOW} Filter: {self.filter_text}{cursor} {RESET}"

        sep = f"{DIM}{'-' * cols}{RESET}"
        return [title, stats, sep]

    def _build_footer(self, cols: int) -> List[str]:
        if self.status_message and (time.monotonic() - self.status_ts) < 10.0:
            msg_line = f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
        elif self.mode == "filter":
            msg_line = f"{FG_CYAN}Type filter text (IP, MAC, vendor, port, OS) | [Enter] Keep | [Esc] Clear{RESET}"
        else:
            msg_line = (
                f"{DIM}↑/↓ Select Node  |  PgUp/PgDn Scroll Details  |  Sort: {self.SORT_MODES[self.sort_idx]}{RESET}"
            )

        keys = (
            f"{BOLD}[1]{RESET}Range  {BOLD}[2]{RESET}Rescan  {BOLD}[3]{RESET}Deep  "
            f"{BOLD}[4]{RESET}Profile  {BOLD}[5]{RESET}Ports  {BOLD}[6]{RESET}Filter  "
            f"{BOLD}[7]{RESET}Sort  {BOLD}[8]{RESET}SNMP  {BOLD}[9]{RESET}Export  {BOLD}[0]{RESET}Menu"
        )
        return [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]

    def _build_main_dashboard(self, cols: int, rows: int) -> List[str]:
        header = self._build_header(cols)
        footer = self._build_footer(cols)
        body_rows = max(6, rows - len(header) - len(footer))

        nodes = self._filtered_sorted_nodes()
        if nodes:
            self.selected_idx = max(0, min(self.selected_idx, len(nodes) - 1))
        else:
            self.selected_idx = 0

        split_side_by_side = cols >= 116
        selected_node = nodes[self.selected_idx] if nodes else None

        if split_side_by_side:
            left_w = max(58, int(cols * 0.54))
            right_w = cols - left_w - 3
            left_lines = self._render_node_table(nodes, left_w, body_rows)
            right_lines = self._render_node_detail(selected_node, right_w, body_rows)
            body = [
                f"{ansi_pad(left_lines[i], left_w)} {DIM}|{RESET} {ansi_pad(right_lines[i], right_w)}"
                for i in range(body_rows)
            ]
        else:
            top_h = max(5, body_rows // 2)
            bot_h = body_rows - top_h - 1
            top_lines = self._render_node_table(nodes, cols, top_h)
            bot_lines = self._render_node_detail(selected_node, cols, bot_h)
            body = top_lines + [f"{DIM}{'=' * cols}{RESET}"] + bot_lines

        return header + body + footer

    def _render_node_table(self, nodes: List[HostNode], width: int, height: int) -> List[str]:
        lines: List[str] = []
        col_hdr = f"{BOLD}{FG_CYAN}  {'IP':<15} {'NAME':<18} {'MAC / VENDOR':<22} {'RTT':>6} {'PORTS'}{RESET}"
        lines.append(col_hdr)

        list_h = max(1, height - 1)
        if not nodes:
            empty_msg = "Scanning network..." if self.scanning else "No alive nodes found (press [1] to pick another range)."
            lines.append(f"  {DIM}{empty_msg}{RESET}")
            while len(lines) < height:
                lines.append("")
            return lines[:height]

        if self.selected_idx < self.list_scroll:
            self.list_scroll = self.selected_idx
        elif self.selected_idx >= self.list_scroll + list_h:
            self.list_scroll = self.selected_idx - list_h + 1

        visible = nodes[self.list_scroll : self.list_scroll + list_h]
        for idx_offset, n in enumerate(visible):
            abs_idx = self.list_scroll + idx_offset
            is_sel = abs_idx == self.selected_idx

            name = n.primary_name
            if n.is_gateway:
                name = f"[GW] {name}"
            elif n.is_local_host:
                name = f"[ME] {name}"

            mac_vend = n.vendor or (n.mac or "-")
            if n.mac and n.vendor:
                mac_vend = f"{n.vendor} ({n.mac[-5:]})"
            elif n.mac:
                mac_vend = n.mac

            rtt_s = f"{n.rtt_ms:.1f}ms" if n.rtt_ms is not None else "-"
            ports_s = ",".join(str(p.port) for p in n.ports[:5])
            if len(n.ports) > 5:
                ports_s += f"+{len(n.ports) - 5}"
            if not ports_s:
                ports_s = "-"

            marker = ">" if is_sel else " "
            row_txt = f"{marker} {n.ip:<15} {name[:18]:<18} {mac_vend[:22]:<22} {rtt_s:>6} {ports_s}"
            if is_sel:
                lines.append(f"{REVERSE}{BOLD}{ansi_pad(row_txt, width)}{RESET}")
            else:
                if n.is_gateway:
                    lines.append(f"{FG_BRIGHT_YELLOW}{row_txt}{RESET}")
                elif n.ports:
                    lines.append(f"{FG_BRIGHT_WHITE}{row_txt}{RESET}")
                else:
                    lines.append(f"{FG_WHITE}{row_txt}{RESET}")

        while len(lines) < height:
            lines.append("")
        return lines[:height]

    def _render_node_detail(self, node: Optional[HostNode], width: int, height: int) -> List[str]:
        if not node:
            out = [f"{BOLD}{FG_CYAN}Node Inspector{RESET}", f"{DIM}Select an alive node to view full details.{RESET}"]
            while len(out) < height:
                out.append("")
            return out[:height]

        doc: List[str] = []
        badges: List[str] = []
        if node.is_gateway:
            badges.append(f"{FG_YELLOW}[GATEWAY]{RESET}")
        if node.is_local_host:
            badges.append(f"{FG_GREEN}[LOCAL HOST]{RESET}")
        if node.deep_inspected:
            badges.append(f"{FG_CYAN}[DEEP INSPECTED]{RESET}")
        if node.mac_randomized:
            badges.append(f"{FG_MAGENTA}[RANDOM MAC]{RESET}")

        doc.append(f"{BOLD}{FG_BRIGHT_CYAN}NODE DETAIL: {node.ip}{RESET}  {' '.join(badges)}")
        doc.append(f"{FG_CYAN}Primary Name:{RESET} {BOLD}{node.primary_name}{RESET}   {FG_CYAN}Role:{RESET} {node.device_type}")
        doc.append(
            f"{FG_CYAN}OS Guess:{RESET} {node.os_guess} ({node.os_confidence})   "
            f"{FG_CYAN}Discovery:{RESET} {', '.join(node.discovery_methods) or '-'}"
        )

        rtt_detail = f"{node.rtt_ms:.2f} ms" if node.rtt_ms is not None else "-"
        if node.rtt_min_ms is not None and node.rtt_avg_ms is not None and node.rtt_max_ms is not None:
            rtt_detail = f"min/avg/max = {node.rtt_min_ms:.1f}/{node.rtt_avg_ms:.1f}/{node.rtt_max_ms:.1f} ms"
        ttl_detail = f"{node.ttl} (est. {node.hop_estimate} hops)" if node.ttl is not None else "-"
        doc.append(f"{FG_CYAN}Latency:{RESET} {rtt_detail}   {FG_CYAN}TTL:{RESET} {ttl_detail}")

        doc.append(
            f"{FG_CYAN}MAC:{RESET} {node.mac or '-'}   "
            f"{FG_CYAN}Vendor:{RESET} {node.vendor or '-'}"
        )

        if node.hostname:
            doc.append(f"{FG_CYAN}Reverse DNS:{RESET} {node.hostname}")
        if node.netbios_name or node.netbios_domain:
            doc.append(
                f"{FG_CYAN}NetBIOS:{RESET} {node.netbios_name or '-'} "
                f"(Workgroup/Domain: {node.netbios_domain or '-'})"
            )
        if node.mdns_names:
            doc.append(f"{FG_CYAN}mDNS Names:{RESET} {', '.join(node.mdns_names)}")
        if node.mdns_services:
            doc.append(f"{FG_CYAN}mDNS Services:{RESET} {', '.join(node.mdns_services[:8])}")

        if node.upnp:
            u = node.upnp
            upnp_bits = [x for x in (u.friendly_name, u.manufacturer, u.model_name, u.model_number) if x]
            if upnp_bits:
                doc.append(f"{FG_CYAN}UPnP Device:{RESET} {' | '.join(upnp_bits)}")
            if u.serial_number:
                doc.append(f"{FG_CYAN}UPnP Serial:{RESET} {u.serial_number}")
            if u.server:
                doc.append(f"{FG_CYAN}SSDP Server:{RESET} {u.server}")

        if node.snmp:
            if node.snmp.sys_name:
                doc.append(f"{FG_CYAN}SNMP sysName:{RESET} {node.snmp.sys_name}")
            if node.snmp.sys_descr:
                doc.append(f"{FG_CYAN}SNMP sysDescr:{RESET} {node.snmp.sys_descr[:140]}")

        if node.findings:
            doc.append("")
            doc.append(f"{BOLD}{FG_BRIGHT_YELLOW}Findings & Notes:{RESET}")
            for f_item in node.findings:
                doc.append(f"  {FG_YELLOW}• {f_item}{RESET}")

        doc.append("")
        doc.append(f"{BOLD}{FG_BRIGHT_GREEN}Open Ports ({len(node.ports)}):{RESET}")
        if not node.ports:
            doc.append(f"  {DIM}No open TCP ports detected in current profile.{RESET}")
        else:
            for p in node.ports:
                banner_str = f" — {p.banner}" if p.banner else ""
                doc.append(f"  {FG_GREEN}{p.port:<5}/tcp{RESET} {BOLD}{p.service:<14}{RESET}{banner_str}")
                if p.http:
                    h = p.http
                    if h.redirect:
                        doc.append(f"           {DIM}Redirect: {h.redirect}{RESET}")
                    if h.powered_by:
                        doc.append(f"           {DIM}Powered-By: {h.powered_by}{RESET}")
                    if h.auth_header:
                        doc.append(f"           {DIM}Auth: {h.auth_header}{RESET}")
                    if h.tls:
                        t = h.tls
                        tls_flags = []
                        if t.self_signed:
                            tls_flags.append("SELF-SIGNED")
                        if t.expired:
                            tls_flags.append("EXPIRED")
                        flag_txt = f" [{', '.join(tls_flags)}]" if tls_flags else ""
                        doc.append(
                            f"           {FG_CYAN}TLS:{RESET} CN={t.subject_cn or '-'} | "
                            f"Issuer={t.issuer or '-'} | Exp={t.not_after or '-'}{flag_txt}"
                        )
                        if t.sans:
                            doc.append(f"           {DIM}SANs: {', '.join(t.sans)}{RESET}")
                if p.note:
                    doc.append(f"           {FG_YELLOW}! {p.note}{RESET}")

        max_scroll = max(0, len(doc) - height)
        self.detail_scroll = min(self.detail_scroll, max_scroll)
        view = doc[self.detail_scroll : self.detail_scroll + height]
        while len(view) < height:
            view.append("")
        return view[:height]

    # --- Network Interfaces Status View ---

    def _build_interfaces_view(self, cols: int, rows: int) -> List[str]:
        up_cnt = sum(1 for a in self.adapters if a.is_up)
        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — Network Interfaces Status {RESET}  "
            f"{FG_BRIGHT_GREEN}UP:{RESET} {BOLD}{up_cnt}{RESET}/{len(self.adapters)}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓ Select Card  |  PgUp/PgDn Scroll Details{RESET}"
        )
        keys = (
            f"{BOLD}[1]{RESET}Refresh  {BOLD}[9]{RESET}Export  {BOLD}[0]{RESET}Main Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        if self.adapters:
            self.adapter_idx = max(0, min(self.adapter_idx, len(self.adapters) - 1))
        else:
            self.adapter_idx = 0
        sel = self.adapters[self.adapter_idx] if self.adapters else None

        if cols >= 116:
            left_w = max(56, int(cols * 0.52))
            right_w = cols - left_w - 3
            left = self._render_adapter_table(left_w, body_rows)
            right = self._render_adapter_detail(sel, right_w, body_rows)
            body = [
                f"{ansi_pad(left[i], left_w)} {DIM}|{RESET} {ansi_pad(right[i], right_w)}"
                for i in range(body_rows)
            ]
        else:
            top_h = max(5, body_rows // 2)
            bot_h = body_rows - top_h - 1
            top = self._render_adapter_table(cols, top_h)
            bot = self._render_adapter_detail(sel, cols, bot_h)
            body = top + [f"{DIM}{'=' * cols}{RESET}"] + bot

        return header + body + footer

    def _render_adapter_table(self, width: int, height: int) -> List[str]:
        lines = [f"{BOLD}{FG_CYAN}  {'INTERFACE':<15} {'STATE':<6} {'TYPE':<9} {'SPEED':<8} {'IPv4'}{RESET}"]
        list_h = max(1, height - 1)
        if not self.adapters:
            lines.append(f"  {DIM}No network adapters detected.{RESET}")
            while len(lines) < height:
                lines.append("")
            return lines[:height]

        if self.adapter_idx < self.adapter_list_scroll:
            self.adapter_list_scroll = self.adapter_idx
        elif self.adapter_idx >= self.adapter_list_scroll + list_h:
            self.adapter_list_scroll = self.adapter_idx - list_h + 1

        for idx_off, a in enumerate(self.adapters[self.adapter_list_scroll : self.adapter_list_scroll + list_h]):
            abs_idx = self.adapter_list_scroll + idx_off
            is_sel = abs_idx == self.adapter_idx
            marker = ">" if is_sel else " "
            spd = f"{a.speed_mbps}M" if a.speed_mbps else "-"
            row = f"{marker} {a.name[:15]:<15} {a.oper_state.upper()[:6]:<6} {a.adapter_type[:9]:<9} {spd:<8} {a.primary_ipv4}"
            if is_sel:
                lines.append(f"{REVERSE}{BOLD}{ansi_pad(row, width)}{RESET}")
            elif a.is_up:
                lines.append(f"{FG_BRIGHT_GREEN}{row}{RESET}")
            else:
                lines.append(f"{DIM}{row}{RESET}")

        while len(lines) < height:
            lines.append("")
        return lines[:height]

    def _render_adapter_detail(self, a: Optional[NetworkAdapterStatus], width: int, height: int) -> List[str]:
        if not a:
            out = [f"{BOLD}{FG_CYAN}Adapter Inspector{RESET}", f"{DIM}No adapter selected.{RESET}"]
            while len(out) < height:
                out.append("")
            return out[:height]

        doc: List[str] = [
            f"{BOLD}{FG_BRIGHT_CYAN}ADAPTER: {a.name}{RESET}  "
            f"({FG_BRIGHT_GREEN + 'UP' + RESET if a.is_up else FG_RED + a.oper_state.upper() + RESET})",
            f"{FG_CYAN}Type:{RESET} {a.adapter_type}   {FG_CYAN}Admin:{RESET} {a.admin_state}   "
            f"{FG_CYAN}Carrier:{RESET} {'YES' if a.carrier is True else ('NO' if a.carrier is False else '-')}",
            f"{FG_CYAN}Description:{RESET} {a.description or '-'}",
            f"{FG_CYAN}Driver:{RESET} {a.driver or '-'}   {FG_CYAN}MTU:{RESET} {a.mtu or '-'}",
            f"{FG_CYAN}MAC Address:{RESET} {a.mac or '-'}",
            f"{FG_CYAN}Link Speed:{RESET} {f'{a.speed_mbps} Mbps' if a.speed_mbps else '-'}   "
            f"{FG_CYAN}Duplex:{RESET} {a.duplex or '-'}",
        ]
        if a.ssid:
            doc.append(f"{FG_CYAN}Wi-Fi SSID:{RESET} {a.ssid}")
        doc.append(f"{FG_CYAN}IPv4:{RESET} {', '.join(a.ipv4) or '-'}")
        if a.ipv6:
            doc.append(f"{FG_CYAN}IPv6:{RESET} {', '.join(a.ipv6[:3])}")
        doc.append(f"{FG_CYAN}Gateway:{RESET} {a.gateway or '-'}   {FG_CYAN}DNS:{RESET} {', '.join(a.dns_servers) or '-'}")
        doc.append("")
        doc.append(f"{BOLD}{FG_BRIGHT_YELLOW}Traffic Statistics:{RESET}")
        doc.append(
            f"  RX: {format_bytes(a.rx_bytes)}  |  Packets: {a.rx_packets if a.rx_packets is not None else '-'}  "
            f"|  Errors: {a.rx_errors if a.rx_errors is not None else '-'}"
        )
        doc.append(
            f"  TX: {format_bytes(a.tx_bytes)}  |  Packets: {a.tx_packets if a.tx_packets is not None else '-'}  "
            f"|  Errors: {a.tx_errors if a.tx_errors is not None else '-'}"
        )

        max_scroll = max(0, len(doc) - height)
        self.adapter_detail_scroll = min(self.adapter_detail_scroll, max_scroll)
        view = doc[self.adapter_detail_scroll : self.adapter_detail_scroll + height]
        while len(view) < height:
            view.append("")
        return view[:height]

    # --- USB Ports & Connections View ---

    def _build_usb_view(self, cols: int, rows: int) -> List[str]:
        res = self.usb_result
        dev_cnt = res.connected_count if res else 0
        hub_cnt = res.hub_count if res else 0
        port_cnt = len(res.ports) if res else 0
        hub_tag = f"{FG_GREEN}Hubs:ON{RESET}" if self.usb_show_hubs else f"{DIM}Hubs:OFF{RESET}"

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — USB Ports & Connections {RESET}  "
            f"{FG_BRIGHT_GREEN}Devices:{RESET} {BOLD}{dev_cnt}{RESET}  "
            f"{FG_CYAN}Hubs:{RESET} {hub_cnt}  {FG_YELLOW}Ports:{RESET} {port_cnt}  {hub_tag}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓ Select USB Device  |  PgUp/PgDn Scroll Details{RESET}"
        )
        keys = (
            f"{BOLD}[1]{RESET}Rescan USB  {BOLD}[2]{RESET}Toggle Hubs  {BOLD}[3]{RESET}Modbus Tools  "
            f"{BOLD}[9]{RESET}Export  {BOLD}[0]{RESET}Main Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        devices = res.devices if res else []
        if devices:
            self.usb_idx = max(0, min(self.usb_idx, len(devices) - 1))
        else:
            self.usb_idx = 0
        sel = devices[self.usb_idx] if devices else None

        if cols >= 116:
            left_w = max(56, int(cols * 0.54))
            right_w = cols - left_w - 3
            left = self._render_usb_table(devices, left_w, body_rows)
            right = self._render_usb_detail(sel, res, right_w, body_rows)
            body = [
                f"{ansi_pad(left[i], left_w)} {DIM}|{RESET} {ansi_pad(right[i], right_w)}"
                for i in range(body_rows)
            ]
        else:
            top_h = max(5, body_rows // 2)
            bot_h = body_rows - top_h - 1
            top = self._render_usb_table(devices, cols, top_h)
            bot = self._render_usb_detail(sel, res, cols, bot_h)
            body = top + [f"{DIM}{'=' * cols}{RESET}"] + bot

        return header + body + footer

    def _render_usb_table(self, devices: List[UsbDeviceInfo], width: int, height: int) -> List[str]:
        lines = [f"{BOLD}{FG_CYAN}  {'PORT':<12} {'VID:PID':<10} {'CLASS':<18} {'SPEED':<8} {'DEVICE'}{RESET}"]
        list_h = max(1, height - 1)
        if not devices:
            lines.append(f"  {DIM}No USB devices detected.{RESET}")
            while len(lines) < height:
                lines.append("")
            return lines[:height]

        if self.usb_idx < self.usb_list_scroll:
            self.usb_list_scroll = self.usb_idx
        elif self.usb_idx >= self.usb_list_scroll + list_h:
            self.usb_list_scroll = self.usb_idx - list_h + 1

        for idx_off, d in enumerate(devices[self.usb_list_scroll : self.usb_list_scroll + list_h]):
            abs_idx = self.usb_list_scroll + idx_off
            is_sel = abs_idx == self.usb_idx
            marker = ">" if is_sel else " "
            loc = f"B{d.bus or '-'}:{d.port_path or '-'}"
            spd = f"{d.speed_mbps:g}M" if d.speed_mbps else "-"
            row = f"{marker} {loc[:12]:<12} {d.vid_pid:<10} {d.device_class[:18]:<18} {spd:<8} {d.display_name}"
            if is_sel:
                lines.append(f"{REVERSE}{BOLD}{ansi_pad(row, width)}{RESET}")
            elif d.is_hub:
                lines.append(f"{DIM}{row}{RESET}")
            else:
                lines.append(f"{FG_BRIGHT_WHITE}{row}{RESET}")

        while len(lines) < height:
            lines.append("")
        return lines[:height]

    def _render_usb_detail(
        self,
        d: Optional[UsbDeviceInfo],
        res: Optional[UsbScanResult],
        width: int,
        height: int,
    ) -> List[str]:
        doc: List[str] = []
        if d:
            hub_badge = f" {FG_YELLOW}[HUB]{RESET}" if d.is_hub else ""
            doc.append(f"{BOLD}{FG_BRIGHT_CYAN}USB DEVICE: {d.display_name}{RESET}{hub_badge}")
            doc.append(f"{FG_CYAN}VID:PID:{RESET} {d.vid_pid}   {FG_CYAN}Status:{RESET} {d.status}")
            doc.append(f"{FG_CYAN}Bus / Dev:{RESET} Bus {d.bus or '-'} / Dev {d.device_num or '-'}   {FG_CYAN}Port:{RESET} {d.port_path or '-'}")
            doc.append(f"{FG_CYAN}Class:{RESET} {d.device_class}   {FG_CYAN}USB Version:{RESET} {d.usb_version or '-'}")
            doc.append(f"{FG_CYAN}Speed:{RESET} {d.speed_label or '-'}")
            doc.append(f"{FG_CYAN}Vendor:{RESET} {d.vendor or '-'}   {FG_CYAN}Serial:{RESET} {d.serial or '-'}")
            pwr = f"{d.max_power_ma} mA" if d.max_power_ma is not None else "-"
            doc.append(f"{FG_CYAN}Power:{RESET} {pwr} ({d.power_state or '-'})   {FG_CYAN}Driver:{RESET} {d.driver or '-'}")
            if d.attached_nodes:
                doc.append(f"{FG_BRIGHT_GREEN}Attached Nodes:{RESET} {', '.join(d.attached_nodes)}")
        else:
            doc.append(f"{BOLD}{FG_CYAN}USB Inspector{RESET}")
            doc.append(f"{DIM}No USB device selected.{RESET}")

        if res and res.ports:
            doc.append("")
            doc.append(f"{BOLD}{FG_BRIGHT_YELLOW}Physical USB Ports ({len(res.ports)}):{RESET}")
            for p in res.ports:
                st_col = FG_BRIGHT_GREEN if p.state == "connected" else DIM
                dev_txt = f" -> {p.device_name}" if p.device_name else ""
                doc.append(f"  {st_col}{p.port_path:<16} [{p.state}]{dev_txt}{RESET}")

        max_scroll = max(0, len(doc) - height)
        self.usb_detail_scroll = min(self.usb_detail_scroll, max_scroll)
        view = doc[self.usb_detail_scroll : self.usb_detail_scroll + height]
        while len(view) < height:
            view.append("")
        return view[:height]

    def _build_range_picker(self, cols: int, rows: int) -> List[str]:
        lines: List[str] = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — Select Target IP Range {RESET}",
            "",
            f"  {BOLD}{FG_CYAN}1. Detected Local Interfaces & Subnets:{RESET} {DIM}(Use ↑/↓ to select){RESET}",
        ]
        if not self.interfaces:
            lines.append(f"     {DIM}No active non-loopback interfaces detected.{RESET}")
        else:
            for idx, iface in enumerate(self.interfaces[:8]):
                prefix = f"{REVERSE}{BOLD} > " if idx == self.iface_cursor else "   "
                suffix = RESET if idx == self.iface_cursor else ""
                lines.append(f"  {prefix}{iface.display_label()}{suffix}")

        lines.extend([
            "",
            f"  {BOLD}{FG_CYAN}2. Target IP / CIDR / Range:{RESET}",
            f"     {BG_DARK}{FG_BRIGHT_WHITE} {self.input_buffer}_ {RESET}",
            "",
            f"  {DIM}Examples:{RESET}",
            f"    {FG_GREEN}192.168.1.0/24{RESET}              Scan entire Class C subnet (254 hosts)",
            f"    {FG_GREEN}192.168.1.1-50{RESET}              Scan shorthand IP range (.1 to .50)",
            f"    {FG_GREEN}10.0.0.10-10.0.0.99{RESET}         Scan explicit IP range",
            f"    {FG_GREEN}192.168.1.1, 192.168.1.50{RESET}   Scan multiple targets",
            "",
            f"  {FG_CYAN}Recent:{RESET} {', '.join(self.recent_targets) or '-'}  {DIM}([Tab] cycle recent){RESET}",
            "",
            f"  {BOLD}[Enter]{RESET} Start IP Scan   {BOLD}[↑/↓]{RESET} Select Local Subnet   {BOLD}[Tab]{RESET} Recent   {BOLD}[Esc]{RESET} Back to Main Menu",
        ])
        if self.status_message:
            lines.append("")
            lines.append(f"  {FG_RED}{self.status_message}{RESET}")
        return lines[:rows]

    def _build_export_modal(self, cols: int, rows: int) -> List[str]:
        if self.export_source == "interfaces":
            return [
                f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} Export Network Interfaces Status ({len(self.adapters)} cards) {RESET}",
                "",
                f"  Choose format to save into current directory ({os.getcwd()}):",
                "",
                f"    {BOLD}[1]{RESET} JSON (.json)     — Full adapter status, IPs, speed, RX/TX stats",
                f"    {BOLD}[3]{RESET} Markdown (.md)   — Human-readable adapter status table",
                "",
                f"    {BOLD}[0]{RESET} Cancel (Esc)",
            ][:rows]

        if self.export_source == "usb" and self.usb_result:
            return [
                f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} Export USB Ports Scan ({self.usb_result.connected_count} devices) {RESET}",
                "",
                f"  Choose format to save into current directory ({os.getcwd()}):",
                "",
                f"    {BOLD}[1]{RESET} JSON (.json)     — Full USB devices, ports, VID/PID, endpoints",
                f"    {BOLD}[3]{RESET} Markdown (.md)   — Human-readable USB ports & connections table",
                "",
                f"    {BOLD}[0]{RESET} Cancel (Esc)",
            ][:rows]

        if self.export_source == "ping" and self.ping_result:
            return [
                f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} Export Ping Results ({self.ping_result.sent_count} packets) {RESET}",
                "",
                f"  Choose format to save into current directory ({os.getcwd()}):",
                "",
                f"    {BOLD}[1]{RESET} JSON (.json)     — Full Ping summary, RTT stats & replies",
                f"    {BOLD}[2]{RESET} CSV (.csv)       — Sequence-by-sequence spreadsheet table",
                f"    {BOLD}[3]{RESET} Markdown (.md)   — Human-readable Ping report",
                "",
                f"    {BOLD}[0]{RESET} Cancel (Esc)",
            ][:rows]

        if self.export_source == "modbus" and self.mb_result:
            return [
                f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} Export Modbus Poll ({len(self.mb_result.samples)} samples) {RESET}",
                "",
                f"  Choose format to save into current directory ({os.getcwd()}):",
                "",
                f"    {BOLD}[1]{RESET} JSON (.json)     — Full Modbus frames, values & timings",
                f"    {BOLD}[2]{RESET} CSV (.csv)       — Cycle-by-cycle spreadsheet table",
                f"    {BOLD}[3]{RESET} Markdown (.md)   — Human-readable Modbus polling report",
                "",
                f"    {BOLD}[0]{RESET} Cancel (Esc)",
            ][:rows]

        if self.export_source == "modbus_scan" and self.mb_scan_result:
            return [
                f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} Export Modbus Online Slaves ({self.mb_scan_result.online_count} online) {RESET}",
                "",
                f"  Choose format to save into current directory ({os.getcwd()}):",
                "",
                f"    {BOLD}[1]{RESET} JSON (.json)     — Full discovered online slaves & sample responses",
                f"    {BOLD}[2]{RESET} CSV (.csv)       — Spreadsheet table of online slaves",
                f"    {BOLD}[3]{RESET} Markdown (.md)   — Human-readable online slave discovery report",
                "",
                f"    {BOLD}[0]{RESET} Cancel (Esc)",
            ][:rows]

        if self.export_source == "mqtt_scan" and self.mqtt_scan_result:
            return [
                f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} Export MQTT Brokers ({self.mqtt_scan_result.online_count} online) {RESET}",
                "",
                f"  Choose format to save into current directory ({os.getcwd()}):",
                "",
                f"    {BOLD}[1]{RESET} JSON (.json)     — Full discovered MQTT brokers, auth & version",
                f"    {BOLD}[2]{RESET} CSV (.csv)       — Spreadsheet table of online MQTT brokers",
                f"    {BOLD}[3]{RESET} Markdown (.md)   — Human-readable MQTT broker scan report",
                "",
                f"    {BOLD}[0]{RESET} Cancel (Esc)",
            ][:rows]

        if self.export_source == "mqtt_client" and self.mqtt_client:
            cnt = len(self._filtered_mqtt_client_messages())
            return [
                f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} Export MQTT Client Messages ({cnt} msgs) {RESET}",
                "",
                f"  Choose format to save into current directory ({os.getcwd()}):",
                "",
                f"    {BOLD}[1]{RESET} JSON (.json)     — Full MQTT RX/TX message log & payloads",
                f"    {BOLD}[2]{RESET} CSV (.csv)       — Spreadsheet table of MQTT messages",
                f"    {BOLD}[3]{RESET} Markdown (.md)   — Human-readable MQTT message log",
                "",
                f"    {BOLD}[0]{RESET} Cancel (Esc)",
            ][:rows]

        if self.export_source == "mqtt_broker" and self.mqtt_broker:
            cnt = len(self.mqtt_broker.get_messages(500))
            return [
                f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} Export Mini MQTT Broker Messages ({cnt} msgs) {RESET}",
                "",
                f"  Choose format to save into current directory ({os.getcwd()}):",
                "",
                f"    {BOLD}[1]{RESET} JSON (.json)     — Full Broker routed message log",
                f"    {BOLD}[2]{RESET} CSV (.csv)       — Spreadsheet table of Broker messages",
                f"    {BOLD}[3]{RESET} Markdown (.md)   — Human-readable Broker message log",
                "",
                f"    {BOLD}[0]{RESET} Cancel (Esc)",
            ][:rows]

        if self.export_source == "rest_client" and self.rest_records:
            return [
                f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} Export REST API Queries ({len(self.rest_records)} calls) {RESET}",
                "",
                f"  Choose format to save into current directory ({os.getcwd()}):",
                "",
                f"    {BOLD}[1]{RESET} JSON (.json)     — Full REST requests, headers & response bodies",
                f"    {BOLD}[2]{RESET} CSV (.csv)       — Spreadsheet table of REST calls & RTTs",
                f"    {BOLD}[3]{RESET} Markdown (.md)   — Human-readable REST API report",
                "",
                f"    {BOLD}[0]{RESET} Cancel (Esc)",
            ][:rows]

        if self.export_source == "rest_server" and self.rest_server:
            cnt = len(self.rest_server.get_logs(500))
            return [
                f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} Export Mock REST Server Logs ({cnt} requests) {RESET}",
                "",
                f"  Choose format to save into current directory ({os.getcwd()}):",
                "",
                f"    {BOLD}[1]{RESET} JSON (.json)     — Full incoming HTTP requests & mock responses",
                f"    {BOLD}[2]{RESET} CSV (.csv)       — Spreadsheet table of HTTP requests",
                f"    {BOLD}[3]{RESET} Markdown (.md)   — Human-readable Mock REST Server log",
                "",
                f"    {BOLD}[0]{RESET} Cancel (Esc)",
            ][:rows]

        if self.export_source == "ws_server" and self.ws_server:
            cnt = len(self.ws_server.get_messages(500))
            return [
                f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} Export WebSocket Server Log ({cnt} msgs) {RESET}",
                "",
                f"  Choose format to save into current directory ({os.getcwd()}):",
                "",
                f"    {BOLD}[1]{RESET} JSON (.json)     — Full WebSocket RX/TX/PUSH message log",
                f"    {BOLD}[2]{RESET} CSV (.csv)       — Spreadsheet table of WebSocket messages",
                f"    {BOLD}[3]{RESET} Markdown (.md)   — Human-readable WebSocket Server report",
                "",
                f"    {BOLD}[0]{RESET} Cancel (Esc)",
            ][:rows]

        if self.export_source == "ws_client" and self.ws_client:
            cnt = len(self.ws_client.get_messages(500))
            return [
                f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} Export WebSocket Client Log ({cnt} msgs) {RESET}",
                "",
                f"  Choose format to save into current directory ({os.getcwd()}):",
                "",
                f"    {BOLD}[1]{RESET} JSON (.json)     — Full WebSocket RX/TX message log",
                f"    {BOLD}[2]{RESET} CSV (.csv)       — Spreadsheet table of WebSocket messages",
                f"    {BOLD}[3]{RESET} Markdown (.md)   — Human-readable WebSocket Client report",
                "",
                f"    {BOLD}[0]{RESET} Cancel (Esc)",
            ][:rows]

        if self.export_source in ("bacnet_scan", "bacnet_poll", "eip_scan", "eip_poll"):
            lbl_map = {
                "bacnet_scan": "BACnet/IP Discovery",
                "bacnet_poll": "BACnet/IP Poll Samples",
                "eip_scan": "EtherNet/IP Discovery",
                "eip_poll": "EtherNet/IP Poll Samples",
            }
            return [
                f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} Export {lbl_map[self.export_source]} {RESET}",
                "",
                f"  Choose format to save into current directory ({os.getcwd()}):",
                "",
                f"    {BOLD}[1]{RESET} JSON (.json)     — Full structured protocol report",
                f"    {BOLD}[2]{RESET} CSV (.csv)       — Spreadsheet table",
                f"    {BOLD}[3]{RESET} Markdown (.md)   — Human-readable report",
                "",
                f"    {BOLD}[0]{RESET} Cancel (Esc)",
            ][:rows]

        nodes = self._filtered_sorted_nodes()
        return [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} Export Scan Results ({len(nodes)} nodes) {RESET}",
            "",
            f"  Choose format to save into current directory ({os.getcwd()}):",
            "",
            f"    {BOLD}[1]{RESET} JSON (.json)     — Full structured data (ports, banners, TLS, UPnP, SNMP)",
            f"    {BOLD}[2]{RESET} CSV (.csv)       — Spreadsheet-ready table",
            f"    {BOLD}[3]{RESET} Markdown (.md)   — Human-readable network audit report",
            "",
            f"    {BOLD}[0]{RESET} Cancel (Esc)",
        ][:rows]

    def _build_custom_ports_modal(self, cols: int, rows: int) -> List[str]:
        return [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} Custom Port List / Ranges {RESET}",
            "",
            f"  Enter ports (e.g. {FG_GREEN}22,80,443,502,1883,8000-8090{RESET} or {FG_GREEN}fast / standard / deep{RESET}):",
            "",
            f"    {BG_DARK}{FG_BRIGHT_WHITE} {self.input_buffer}_ {RESET}",
            "",
            f"  {BOLD}[Enter]{RESET} Apply   {BOLD}[Esc]{RESET} Cancel",
        ][:rows]

    def _build_help(self, cols: int, rows: int) -> List[str]:
        lang_tag = f"{FG_BRIGHT_GREEN}English (EN){RESET}" if self.lang == "en" else f"{FG_BRIGHT_YELLOW}Tiếng Việt (VI){RESET}"
        return [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — {self._tr('Numeric Navigation Guide & Language', 'Hướng dẫn điều khiển bằng phím số & Ngôn ngữ')} {RESET}",
            "",
            f"  {BOLD}{FG_CYAN}{self._tr('Active Language', 'Ngôn ngữ đang dùng')}:{RESET} {lang_tag}   {DIM}({self._tr('Press [1] or ←/→ to switch EN / VI', 'Nhấn [1] hoặc ←/→ để đổi EN / VI')}){RESET}",
            "",
            f"  {BOLD}{FG_CYAN}{self._tr('Main Menu (press number key or ↑/↓ + Enter):', 'Menu chính (chọn theo số hoặc ↑/↓ + Enter):')}{RESET}",
            f"    [1] Network Scan      {self._tr('Scan IP range / Subnet, TCP ports, MAC, Banners', 'Quét dải IP / Subnet, cổng TCP, MAC, Banner')}",
            f"    [2] Ping IP / Host    {self._tr('Ping a specific IP address or hostname directly', 'Ping trực tiếp địa chỉ IP hoặc hostname tự gõ')}",
            f"    [3] Modbus Tools  ▸   {self._tr('Open Modbus Sub-menu (Poller / Scan Slaves / Slave Sim)', 'Mở Sub-menu Modbus (Poller / Scan Slaves / Slave Sim)')}",
            f"    [4] MQTT Tools    ▸   {self._tr('MQTT 3.1.1 & 5.0 (Broker Scan / Client Sub-Pub / Dual Mini Broker)', 'MQTT 3.1.1 & 5.0 (Broker Scan / Client Sub-Pub / Mini Broker)')}",
            f"    [5] REST API      ▸   {self._tr('Open REST Sub-menu (REST Client HTTP/HTTPS / Mock REST Server)', 'Mở Sub-menu REST (REST Client HTTP/HTTPS / Mock REST Server)')}",
            f"    [6] WebSocket     ▸   {self._tr('Open WebSocket Sub-menu (WS Server Sim / WS Client)', 'Mở Sub-menu WebSocket (WS Server Sim cho Web App / WS Client)')}",
            f"    [7] BACnet/IP     ▸   {self._tr('BMS/HVAC UDP/47808 (Who-Is Scan / Read-Poll-Write / Device Sim)', 'BMS/HVAC UDP/47808 (Quét Who-Is / Đọc-Poll-Ghi / Giả lập Device)')}",
            f"    [8] EtherNet/IP   ▸   {self._tr('ODVA CIP 44818 (ListIdentity Scan / Tag-CIP Poll-Write / PLC Sim)', 'ODVA CIP 44818 (Quét ListIdentity / Tag-CIP Poll-Write / Giả lập PLC)')}",
            f"    [9] System & Tools▸   {self._tr('Trend CSV Viewer, Network Cards, USB Ports, Help / Language', 'Trend CSV Viewer, Card mạng, Cổng USB, Hướng dẫn / Ngôn ngữ')}",
            f"    [0] Exit / Back       {self._tr('Return to previous menu or exit from Main Menu', 'Quay lại menu trước hoặc thoát ở Menu chính')}",
            "",
            f"  {BOLD}{FG_CYAN}{self._tr('Global Navigation Keys:', 'Điều hướng chung trên mọi màn hình:')}{RESET}",
            f"    [1]..[9]              {self._tr('Trigger the matching action on the bottom bar', 'Chọn chức năng tương ứng trên thanh menu bên dưới')}",
            f"    [0] / [Esc]           {self._tr('Back to previous menu (no letter hotkeys needed)', 'Quay về menu trước (không cần nhớ phím chữ cái)')}",
            f"    ↑ / ↓  &  PgUp / PgDn {self._tr('Move selection & scroll detail pane / pan CSV Trend', 'Chọn dòng trong bảng & cuộn khung chi tiết / trượt CSV Trend')}",
            f"    ← / →                 {self._tr('Cycle setup choices, inc/dec Sim value, switch EN/VI on Main Menu', 'Đổi tùy chọn cài đặt, tăng/giảm Sim, đổi EN/VI ở Menu chính')}",
            f"    Enter / Ctrl+C        {self._tr('Confirm selection / Quick exit', 'Xác nhận / Thoát nhanh chương trình')}",
            "",
            f"  {DIM}{self._tr('Press [1] or ←/→ to toggle EN/VI · Press [0], [Enter], or [Esc] to return.', 'Nhấn [1] hoặc ←/→ để đổi EN/VI · Nhấn [0], [Enter], hoặc [Esc] để quay lại.')}{RESET}",
        ][:rows]

    # --- Modbus Poller Views ---

    def _build_modbus_view(self, cols: int, rows: int) -> List[str]:
        with self._lock:
            res = self.mb_result
            samples = list(res.samples) if res else []
            polling = self.mb_polling

        proto_lbl = "Modbus TCP" if self.mb_proto == "tcp" else "Modbus RTU"
        target_lbl = self.mb_tcp_target if self.mb_proto == "tcp" else f"{self.mb_rtu_port} ({self.mb_baud} {self.mb_bytesize}{self.mb_parity}{self.mb_stopbits})"
        state_lbl = f"{FG_YELLOW}POLLING{RESET}" if polling else f"{FG_GREEN}IDLE{RESET}"
        fc_lbl = MODBUS_FUNCTIONS.get(self.mb_fc, f"FC {self.mb_fc}")
        view_lbl = self.MODBUS_VIEW_MODES[self.mb_view_idx].upper()
        ok_cnt = sum(1 for s in samples if s.ok)
        err_cnt = len(samples) - ok_cnt

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — {proto_lbl} Poller {RESET}  "
            f"{FG_CYAN}Target:{RESET} {BOLD}{target_lbl}{RESET}  {state_lbl}",
            f"  {FG_CYAN}Unit:{RESET} {self.mb_unit}  {FG_CYAN}Func:{RESET} {fc_lbl}  "
            f"{FG_CYAN}Addr:{RESET} {self.mb_addr}  {FG_CYAN}Qty:{RESET} {self.mb_qty}  "
            f"{FG_CYAN}View:{RESET} {BOLD}{view_lbl}{RESET}  "
            f"{FG_BRIGHT_GREEN}OK:{RESET} {ok_cnt}  {FG_RED}ERR:{RESET} {err_cnt}",
            f"{DIM}{'-' * cols}{RESET}",
        ]

        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓ Cycle  |  [4] Format (UINT16/INT16/HEX/DEC+HEX/DETAIL)  |  PgUp/PgDn Scroll{RESET}"
        )
        com_hint = f"{BOLD}[7]{RESET}COM  " if self.mb_proto == "rtu" else ""
        keys = (
            f"{BOLD}[1]{RESET}Setup  {BOLD}[2]{RESET}Restart  {BOLD}[3]{RESET}Stop  "
            f"{BOLD}[4]{RESET}View  {BOLD}[5]{RESET}TCP/RTU  {BOLD}[6]{RESET}Func  {com_hint}"
            f"{BOLD}[8]{RESET}Trend  {BOLD}[9]{RESET}Export  {BOLD}[0]{RESET}Modbus Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        if samples:
            self.mb_sample_idx = max(0, min(self.mb_sample_idx, len(samples) - 1))
        else:
            self.mb_sample_idx = 0
        sel = samples[self.mb_sample_idx] if samples else None
        prev_sample = samples[self.mb_sample_idx - 1] if (samples and self.mb_sample_idx > 0) else None

        if cols >= 100:
            left_w = 27
            right_w = cols - left_w - 3
            left = self._render_modbus_samples(samples, left_w, body_rows)
            right = self._render_modbus_detail(sel, prev_sample, right_w, body_rows)
            body = [
                f"{ansi_pad(left[i], left_w)} {DIM}|{RESET} {ansi_pad(right[i], right_w)}"
                for i in range(body_rows)
            ]
        else:
            top_h = min(4, max(2, body_rows // 5))
            bot_h = body_rows - top_h - 1
            top = self._render_modbus_samples(samples, cols, top_h)
            bot = self._render_modbus_detail(sel, prev_sample, cols, bot_h)
            body = top + [f"{DIM}{'=' * cols}{RESET}"] + bot

        return header + body + footer

    def _render_modbus_samples(self, samples: List[ModbusPollSample], width: int, height: int) -> List[str]:
        compact = width < 40
        hdr = f"  {'CYC':<4} {'ST':<3} {'RTT':>6} {'INFO'}" if compact else f"  {'CYC':<5} {'STAT':<5} {'RTT':>8}  {'VALUES / ERROR'}"
        lines = [f"{BOLD}{FG_CYAN}{hdr}{RESET}"]
        list_h = max(1, height - 1)
        if not samples:
            lines.append(f"  {DIM}No samples.{RESET}" if compact else f"  {DIM}No samples yet. Press [1] Setup or [2] Start.{RESET}")
            while len(lines) < height:
                lines.append("")
            return lines[:height]

        if self.mb_sample_idx < self.mb_list_scroll:
            self.mb_list_scroll = self.mb_sample_idx
        elif self.mb_sample_idx >= self.mb_list_scroll + list_h:
            self.mb_list_scroll = self.mb_sample_idx - list_h + 1

        for idx_off, s in enumerate(samples[self.mb_list_scroll : self.mb_list_scroll + list_h]):
            abs_idx = self.mb_list_scroll + idx_off
            is_sel = abs_idx == self.mb_sample_idx
            marker = ">" if is_sel else " "
            st = "OK" if s.ok else "ERR"
            rtt = f"{s.rtt_ms:.0f}ms" if (compact and s.rtt_ms is not None) else (f"{s.rtt_ms:.1f}ms" if s.rtt_ms is not None else "-")
            if compact:
                info = f"{len(s.values)}v" if s.ok else "err"
                row = f"{marker}#{s.cycle:<3} {st:<3} {rtt:>6} {info}"
            else:
                summary = format_modbus_values(self.mb_fc, self.mb_addr, s.values, limit=6) if s.ok else (s.error or "Error")
                row = f"{marker} #{s.cycle:<4} {st:<5} {rtt:>8}  {summary}"
            if is_sel:
                lines.append(f"{REVERSE}{BOLD}{ansi_pad(row, width)}{RESET}")
            elif s.ok:
                lines.append(f"{FG_BRIGHT_GREEN}{row}{RESET}")
            else:
                lines.append(f"{FG_RED}{row}{RESET}")

        while len(lines) < height:
            lines.append("")
        return lines[:height]

    def _render_modbus_detail(
        self,
        sample: Optional[ModbusPollSample],
        prev_sample: Optional[ModbusPollSample],
        width: int,
        height: int,
    ) -> List[str]:
        doc: List[str] = []
        view_mode = self.MODBUS_VIEW_MODES[self.mb_view_idx]

        if not sample:
            doc.append(f"{BOLD}{FG_CYAN}Modbus Data Decode Grid{RESET}")
            doc.append(f"{DIM}Press [2] to start polling or [1] to open Setup Menu.{RESET}")
            if self.mb_proto == "rtu":
                doc.append("")
                doc.append(f"{BOLD}{FG_CYAN}Detected COM / Serial Ports ({len(self.mb_serial_ports)}):{RESET}")
                if self.mb_serial_ports:
                    for p in self.mb_serial_ports[:6]:
                        mark = f"{FG_BRIGHT_GREEN}*{RESET}" if p["port"] == self.mb_rtu_port else " "
                        doc.append(f"  {mark} {p['port']} ({p['kind']}) - {p['description']}")
                else:
                    doc.append(f"  {DIM}None detected.{RESET}")
            while len(doc) < height:
                doc.append("")
            return doc[:height]

        st_col = FG_BRIGHT_GREEN if sample.ok else FG_RED
        rtt_txt = f"{sample.rtt_ms:.2f}ms" if sample.rtt_ms is not None else "-"

        if not sample.ok or not sample.values:
            doc.append(f"{BOLD}{FG_BRIGHT_CYAN}CYCLE #{sample.cycle}{RESET}  {st_col}{'OK' if sample.ok else 'ERROR'}{RESET}  {DIM}RTT {rtt_txt}{RESET}")
            doc.append(f"{FG_CYAN}Timestamp:{RESET} {sample.timestamp}")
            if sample.error:
                doc.append(f"{FG_RED}Error:{RESET} {sample.error}")
            if sample.raw_tx_hex:
                doc.append(f"{FG_CYAN}TX:{RESET} {sample.raw_tx_hex}")
            if sample.raw_rx_hex:
                doc.append(f"{FG_CYAN}RX:{RESET} {sample.raw_rx_hex}")
        elif view_mode == "detail":
            doc.append(f"{BOLD}{FG_BRIGHT_CYAN}CYCLE #{sample.cycle}{RESET}  {st_col}OK{RESET}  {DIM}RTT {rtt_txt} | {len(sample.values)} items{RESET}")
            if sample.raw_tx_hex:
                doc.append(f"{FG_CYAN}TX:{RESET} {sample.raw_tx_hex}")
            if sample.raw_rx_hex:
                doc.append(f"{FG_CYAN}RX:{RESET} {sample.raw_rx_hex}")
            doc.append("")
            if self.mb_fc in (1, 2):
                doc.append(f"{BOLD}{FG_BRIGHT_YELLOW}ADDR    STATE{RESET}")
                for idx, val in enumerate(sample.values):
                    badge = f"{FG_BRIGHT_GREEN}ON (1){RESET}" if val else f"{DIM}OFF (0){RESET}"
                    doc.append(f"{self.mb_addr + idx:<7} {badge}")
            else:
                doc.append(f"{BOLD}{FG_BRIGHT_YELLOW}{'ADDR':<7} {'UINT16':>7} {'INT16':>7} {'HEX':>7}  {'BIN'}{RESET}")
                for idx, val in enumerate(sample.values):
                    doc.append(
                        f"{self.mb_addr + idx:<7} {val:>7} {to_signed_16(val):>7} "
                        f"0x{val:04X}  {val:016b}"
                    )
        else:
            prev_vals = prev_sample.values if (prev_sample and prev_sample.ok and len(prev_sample.values) == len(sample.values)) else None
            if height >= 16:
                doc.append(
                    f"{BOLD}{FG_BRIGHT_CYAN}CYCLE #{sample.cycle}{RESET} {st_col}OK{RESET} {DIM}({rtt_txt}){RESET}  "
                    f"{FG_BRIGHT_YELLOW}Data Decode [{view_mode.upper()}] ({len(sample.values)} items, Addr {self.mb_addr}..{self.mb_addr + len(sample.values) - 1}){RESET}"
                )

            if self.mb_fc in (1, 2):
                # Multi-column bit grid (20 bits/row when wide, else 16 or 10)
                cols_per_row = 20 if width >= 50 else (16 if width >= 42 else 10)
                col_hdr = " ".join(f"{i:>1}" if i < 10 else f"{i % 10:>1}" for i in range(cols_per_row))
                doc.append(f"{BOLD}{FG_CYAN}ADDR  {col_hdr}{RESET}")
                for row_start in range(0, len(sample.values), cols_per_row):
                    chunk = sample.values[row_start : row_start + cols_per_row]
                    cells = []
                    for off, val in enumerate(chunk):
                        changed = prev_vals is not None and prev_vals[row_start + off] != val
                        if changed:
                            cells.append(f"{FG_BRIGHT_YELLOW}{BOLD}{val}{RESET}")
                        elif val:
                            cells.append(f"{FG_BRIGHT_GREEN}1{RESET}")
                        else:
                            cells.append(f"{DIM}0{RESET}")
                    doc.append(f"{FG_CYAN}{self.mb_addr + row_start:05d}:{RESET} " + " ".join(cells))
            else:
                # Multi-column 16-bit register grid: fit 10/row so >=125 regs fit in 13 lines
                if view_mode == "dec_hex":
                    cell_w = 11  # "65535/FFFF "
                    cols_per_row = 10 if width >= 117 else (8 if width >= 95 else (5 if width >= 62 else 4))
                    fmt_cell = lambda v: f"{v:>5}/{v:04X}"
                elif view_mode == "hex":
                    cell_w = 5   # "FFFF "
                    cols_per_row = 10 if width >= 57 else (8 if width >= 47 else 5)
                    fmt_cell = lambda v: f"{v:04X}"
                elif view_mode == "int16":
                    cell_w = 7   # "-32768 "
                    cols_per_row = 10 if width >= 77 else (8 if width >= 63 else 5)
                    fmt_cell = lambda v: f"{to_signed_16(v):>6}"
                else:
                    cell_w = 6   # "65535 "
                    cols_per_row = 10 if width >= 67 else (8 if width >= 55 else 5)
                    fmt_cell = lambda v: f"{v:>5}"

                hdr_cells = " ".join(f"{('+' + str(i)):>{cell_w - 1}}" for i in range(cols_per_row))
                if height < 16:
                    doc.append(f"{BOLD}{FG_CYAN}#{sample.cycle:<4}{RESET} {BOLD}{FG_CYAN}{hdr_cells}{RESET}")
                else:
                    doc.append(f"{BOLD}{FG_CYAN}ADDR   {hdr_cells}{RESET}")

                for row_start in range(0, len(sample.values), cols_per_row):
                    chunk = sample.values[row_start : row_start + cols_per_row]
                    cells = []
                    for off, val in enumerate(chunk):
                        txt = fmt_cell(val)
                        changed = prev_vals is not None and prev_vals[row_start + off] != val
                        if changed:
                            cells.append(f"{FG_BRIGHT_YELLOW}{BOLD}{txt}{RESET}")
                        elif val == 0:
                            cells.append(f"{DIM}{txt}{RESET}")
                        else:
                            cells.append(f"{FG_BRIGHT_WHITE}{txt}{RESET}")
                    doc.append(f"{FG_CYAN}{self.mb_addr + row_start:05d}:{RESET} " + " ".join(cells))

        max_scroll = max(0, len(doc) - height)
        self.mb_detail_scroll = min(self.mb_detail_scroll, max_scroll)
        view = doc[self.mb_detail_scroll : self.mb_detail_scroll + height]
        while len(view) < height:
            view.append("")
        return view[:height]

    def _format_modbus_setup_value(self, key: str) -> str:
        if key == "protocol":
            return "Modbus TCP (Ethernet/IP)" if self.mb_proto == "tcp" else "Modbus RTU (COM/Serial)"
        if key == "bytesize":
            return f"{self.mb_bytesize} bits"
        if key == "parity":
            names = {"N": "N (None)", "E": "E (Even)", "O": "O (Odd)"}
            return names.get(self.mb_parity, self.mb_parity)
        if key == "stopbits":
            return f"{self.mb_stopbits}"
        if key == "function_code":
            return MODBUS_FUNCTIONS.get(self.mb_fc, f"FC {self.mb_fc}")
        if key == "start":
            return ">>> START POLLING <<<"
        return self.mb_form.get(key, "")

    def _build_modbus_setup(self, cols: int, rows: int) -> List[str]:
        fields = self._modbus_setup_fields()
        self.mb_setup_cursor = max(0, min(self.mb_setup_cursor, len(fields) - 1))

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — Modbus Polling Setup Menu {RESET}  "
            f"{FG_CYAN}Mode:{RESET} {BOLD}{'Modbus TCP' if self.mb_proto == 'tcp' else 'Modbus RTU (COM)'}{RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]

        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓/Tab: Select Field  |  ←/→/Space: Change Option  |  Type: Edit Value  |  Enter: Next / Start{RESET}"
        )
        keys = (
            f"{BOLD}[↑/↓]{RESET}Field  {BOLD}[←/→]{RESET}Option  {BOLD}[Type]{RESET}Edit  "
            f"{BOLD}[Enter]{RESET}Next/Start  {BOLD}[Esc]{RESET}Back"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = []
        last_sec = ""
        cursor_doc_line = 0
        for idx, f in enumerate(fields):
            sec = f["section"]
            if sec != last_sec:
                if doc:
                    doc.append("")
                doc.append(f"  {BOLD}{FG_BRIGHT_CYAN}{sec}{RESET}")
                last_sec = sec

            is_sel = idx == self.mb_setup_cursor
            if is_sel:
                cursor_doc_line = len(doc)
            val_str = self._format_modbus_setup_value(f["key"])
            if f["kind"] == "action":
                if is_sel:
                    doc.append(f"    {REVERSE}{BOLD}  {val_str}  {RESET}   {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_BRIGHT_GREEN}{BOLD}[ {val_str} ]{RESET}   {DIM}{f['hint']}{RESET}")
            else:
                cursor_ch = "_" if (is_sel and f["kind"] in ("text", "int", "float")) else ""
                lbl = f"{f['label']:<20}"
                val_box = f" {val_str}{cursor_ch} "
                if is_sel:
                    doc.append(f"  {FG_BRIGHT_YELLOW}>{RESET} {BOLD}{lbl}{RESET} {REVERSE}{BOLD}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_CYAN}{lbl}{RESET} {BG_DARK}{FG_BRIGHT_WHITE}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")

        if self.mb_proto == "rtu":
            doc.append("")
            if self.mb_serial_ports:
                ports_txt = ", ".join(f"{p['port']} ({p['kind']})" for p in self.mb_serial_ports[:6])
                doc.append(f"  {DIM}Detected COM Ports: {ports_txt}{RESET}")
            else:
                doc.append(f"  {DIM}Detected COM Ports: None (type COM3 or /dev/ttyUSB0 directly){RESET}")

        # Keep selected field visible on smaller terminals
        start_line = 0
        if len(doc) > body_rows and cursor_doc_line >= body_rows - 2:
            start_line = min(len(doc) - body_rows, max(0, cursor_doc_line - body_rows + 3))
        view = [ansi_truncate(line, cols) for line in doc[start_line : start_line + body_rows]]
        while len(view) < body_rows:
            view.append("")

        return header + view + footer

    # --- Modbus Slave Scanner Views ---

    def _format_modbus_scan_setup_value(self, key: str) -> str:
        if key == "protocol":
            return "Modbus TCP (IP / Subnet + Unit IDs)" if self.mb_scan_proto == "tcp" else "Modbus RTU (COM / Serial + Slave IDs)"
        if key == "bytesize":
            return f"{self.mb_scan_bytesize} bits"
        if key == "parity":
            names = {"N": "N (None)", "E": "E (Even)", "O": "O (Odd)"}
            return names.get(self.mb_scan_parity, self.mb_scan_parity)
        if key == "stopbits":
            return f"{self.mb_scan_stopbits}"
        if key == "function_code":
            return MODBUS_FUNCTIONS.get(self.mb_scan_fc, f"FC {self.mb_scan_fc}")
        if key == "start":
            return ">>> START SLAVE SCAN <<<"
        return self.mb_scan_form.get(key, "")

    def _build_modbus_scan_setup(self, cols: int, rows: int) -> List[str]:
        fields = self._modbus_scan_setup_fields()
        self.mb_scan_setup_cursor = max(0, min(self.mb_scan_setup_cursor, len(fields) - 1))

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — Modbus Online Slave Scanner Setup {RESET}  "
            f"{FG_CYAN}Mode:{RESET} {BOLD}{'Modbus TCP' if self.mb_scan_proto == 'tcp' else 'Modbus RTU (COM)'}{RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓/Tab: Select Field  |  ←/→/Space: Change Option  |  Type: Edit  |  Enter: Next / Start Scan{RESET}"
        )
        keys = (
            f"{BOLD}[↑/↓]{RESET}Field  {BOLD}[←/→]{RESET}Option  {BOLD}[Type]{RESET}Edit  "
            f"{BOLD}[Enter]{RESET}Next/Start  {BOLD}[Esc]{RESET}Back"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = []
        last_sec = ""
        cursor_doc_line = 0
        for idx, f in enumerate(fields):
            sec = f["section"]
            if sec != last_sec:
                if doc:
                    doc.append("")
                doc.append(f"  {BOLD}{FG_BRIGHT_CYAN}{sec}{RESET}")
                last_sec = sec
            is_sel = idx == self.mb_scan_setup_cursor
            if is_sel:
                cursor_doc_line = len(doc)
            val_str = self._format_modbus_scan_setup_value(f["key"])
            if f["kind"] == "action":
                if is_sel:
                    doc.append(f"    {REVERSE}{BOLD}  {val_str}  {RESET}   {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_BRIGHT_GREEN}{BOLD}[ {val_str} ]{RESET}   {DIM}{f['hint']}{RESET}")
            else:
                cursor_ch = "_" if (is_sel and f["kind"] in ("text", "int", "float")) else ""
                lbl = f"{f['label']:<20}"
                val_box = f" {val_str}{cursor_ch} "
                if is_sel:
                    doc.append(f"  {FG_BRIGHT_YELLOW}>{RESET} {BOLD}{lbl}{RESET} {REVERSE}{BOLD}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_CYAN}{lbl}{RESET} {BG_DARK}{FG_BRIGHT_WHITE}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")

        if self.mb_scan_proto == "rtu":
            doc.append("")
            if self.mb_serial_ports:
                ports_txt = ", ".join(f"{p['port']} ({p['kind']})" for p in self.mb_serial_ports[:6])
                doc.append(f"  {DIM}Detected COM Ports: {ports_txt}{RESET}")
            else:
                doc.append(f"  {DIM}Detected COM Ports: None (type COM3 or /dev/ttyUSB0 directly){RESET}")

        start_line = 0
        if len(doc) > body_rows and cursor_doc_line >= body_rows - 2:
            start_line = min(len(doc) - body_rows, max(0, cursor_doc_line - body_rows + 3))
        view = [ansi_truncate(line, cols) for line in doc[start_line : start_line + body_rows]]
        while len(view) < body_rows:
            view.append("")
        return header + view + footer

    def _build_modbus_scan_view(self, cols: int, rows: int) -> List[str]:
        with self._lock:
            res = self.mb_scan_result
            slaves = list(res.slaves) if res else []
            prog = ModbusSlaveScanProgress(**self.mb_scan_progress.__dict__)
            scanning = self.mb_scanning

        proto_lbl = "Modbus TCP" if self.mb_scan_proto == "tcp" else "Modbus RTU"
        target_lbl = f"{self.mb_scan_target} (Port {self.mb_scan_port})" if self.mb_scan_proto == "tcp" else f"{self.mb_scan_com} ({self.mb_scan_baud} {self.mb_scan_bytesize}{self.mb_scan_parity}{self.mb_scan_stopbits})"
        total = max(1, prog.total_probes)
        ratio = min(1.0, prog.probed_count / total) if prog.total_probes else (0.0 if scanning else 1.0)
        bar_w = 16
        filled = int(round(ratio * bar_w))
        bar = f"[{FG_BRIGHT_GREEN}{'#' * filled}{DIM}{'-' * (bar_w - filled)}{RESET}]"
        st_lbl = f"{FG_YELLOW}SCANNING {prog.probed_count}/{prog.total_probes}{RESET}" if scanning else f"{FG_GREEN}{prog.phase.upper()}{RESET}"

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — {proto_lbl} Online Slaves {RESET}  "
            f"{FG_CYAN}Target:{RESET} {BOLD}{target_lbl}{RESET}  {FG_CYAN}IDs:{RESET} {self.mb_scan_units}",
            f"  {bar} {st_lbl}  {FG_BRIGHT_GREEN}Online:{RESET} {BOLD}{len(slaves)}{RESET}  "
            f"{FG_CYAN}Probe:{RESET} FC{self.mb_scan_fc:02d}@{self.mb_scan_addr}  "
            f"{FG_YELLOW}Time:{RESET} {prog.elapsed_sec:.1f}s  {DIM}{prog.current_target}{RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓ Select Online Slave  |  [4]/[Enter] Open in Poller  |  PgUp/PgDn Scroll Details{RESET}"
        )
        keys = (
            f"{BOLD}[1]{RESET}Setup  {BOLD}[2]{RESET}Rescan  {BOLD}[3]{RESET}Stop  "
            f"{BOLD}[4]{RESET}Poll Slave  {BOLD}[9]{RESET}Export  {BOLD}[0]{RESET}Modbus Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        if slaves:
            self.mb_scan_idx = max(0, min(self.mb_scan_idx, len(slaves) - 1))
        else:
            self.mb_scan_idx = 0
        sel = slaves[self.mb_scan_idx] if slaves else None

        if cols >= 106:
            left_w = max(54, int(cols * 0.56))
            right_w = cols - left_w - 3
            left = self._render_modbus_scan_table(slaves, left_w, body_rows)
            right = self._render_modbus_scan_detail(sel, right_w, body_rows)
            body = [
                f"{ansi_pad(left[i], left_w)} {DIM}|{RESET} {ansi_pad(right[i], right_w)}"
                for i in range(body_rows)
            ]
        else:
            top_h = max(5, body_rows // 2)
            bot_h = body_rows - top_h - 1
            top = self._render_modbus_scan_table(slaves, cols, top_h)
            bot = self._render_modbus_scan_detail(sel, cols, bot_h)
            body = top + [f"{DIM}{'=' * cols}{RESET}"] + bot

        return header + body + footer

    def _render_modbus_scan_table(self, slaves: List[ModbusSlaveEntry], width: int, height: int) -> List[str]:
        lines = [f"{BOLD}{FG_CYAN}  {'TARGET':<21} {'UNIT':>4} {'STATUS':<10} {'RTT':>7} {'SAMPLE / INFO'}{RESET}"]
        list_h = max(1, height - 1)
        if not slaves:
            empty = "Scanning for online Modbus slaves..." if self.mb_scanning else "No online Modbus slaves found. Press [1] Setup or [2] Rescan."
            lines.append(f"  {DIM}{empty}{RESET}")
            while len(lines) < height:
                lines.append("")
            return lines[:height]

        if self.mb_scan_idx < self.mb_scan_list_scroll:
            self.mb_scan_list_scroll = self.mb_scan_idx
        elif self.mb_scan_idx >= self.mb_scan_list_scroll + list_h:
            self.mb_scan_list_scroll = self.mb_scan_idx - list_h + 1

        for idx_off, s in enumerate(slaves[self.mb_scan_list_scroll : self.mb_scan_list_scroll + list_h]):
            abs_idx = self.mb_scan_list_scroll + idx_off
            is_sel = abs_idx == self.mb_scan_idx
            marker = ">" if is_sel else " "
            st = "ONLINE" if s.status == "online" else "ONLINE*"
            rtt = f"{s.rtt_ms:.1f}ms" if s.rtt_ms is not None else "-"
            if s.values:
                info = format_modbus_values(s.function_code, s.address, s.values, limit=3)
            elif s.exception_name:
                info = f"Exc 0x{s.exception_code:02X}: {s.exception_name}"
            else:
                info = "-"
            row = f"{marker} {s.target[:21]:<21} {s.unit_id:>4} {st:<10} {rtt:>7} {info}"
            if is_sel:
                lines.append(f"{REVERSE}{BOLD}{ansi_pad(row, width)}{RESET}")
            elif s.status == "online":
                lines.append(f"{FG_BRIGHT_GREEN}{row}{RESET}")
            else:
                lines.append(f"{FG_BRIGHT_YELLOW}{row}{RESET}")

        while len(lines) < height:
            lines.append("")
        return lines[:height]

    def _render_modbus_scan_detail(self, slave: Optional[ModbusSlaveEntry], width: int, height: int) -> List[str]:
        if not slave:
            out = [
                f"{BOLD}{FG_CYAN}Online Slave Inspector{RESET}",
                f"{DIM}Select a discovered online slave to inspect its response or press [Enter] to poll it.{RESET}",
            ]
            while len(out) < height:
                out.append("")
            return out[:height]

        st_col = FG_BRIGHT_GREEN if slave.status == "online" else FG_BRIGHT_YELLOW
        doc: List[str] = [
            f"{BOLD}{FG_BRIGHT_CYAN}SLAVE: {slave.target} (Unit ID {slave.unit_id}){RESET}",
            f"{FG_CYAN}Protocol:{RESET} {'Modbus TCP' if slave.protocol == 'modbus_tcp' else 'Modbus RTU'}   "
            f"{FG_CYAN}Status:{RESET} {st_col}{slave.status.upper()}{RESET}",
            f"{FG_CYAN}RTT:{RESET} {f'{slave.rtt_ms:.2f} ms' if slave.rtt_ms is not None else '-'}",
            f"{FG_CYAN}Probe:{RESET} {MODBUS_FUNCTIONS.get(slave.function_code, f'FC {slave.function_code}')} @ Addr {slave.address}",
        ]
        if slave.values:
            doc.append(f"{FG_CYAN}Sample Data:{RESET} {format_modbus_values(slave.function_code, slave.address, slave.values, limit=8)}")
        if slave.exception_code is not None:
            doc.append(f"{FG_YELLOW}Exception:{RESET} 0x{slave.exception_code:02X} — {slave.exception_name or ''}")
        if slave.note:
            doc.append(f"{FG_CYAN}Note:{RESET} {slave.note}")
        if slave.raw_rx_hex:
            doc.append(f"{FG_CYAN}Raw RX:{RESET} {slave.raw_rx_hex}")
        doc.append("")
        doc.append(f"{FG_BRIGHT_GREEN}Tip:{RESET} Press {BOLD}[4]{RESET} or {BOLD}[Enter]{RESET} to load this slave into Modbus Poller.")

        max_scroll = max(0, len(doc) - height)
        self.mb_scan_detail_scroll = min(self.mb_scan_detail_scroll, max_scroll)
        view = doc[self.mb_scan_detail_scroll : self.mb_scan_detail_scroll + height]
        while len(view) < height:
            view.append("")
        return view[:height]

    # --- Modbus Slave Simulator Views ---

    def _format_modbus_sim_setup_value(self, key: str) -> str:
        if key == "protocol":
            return "Modbus TCP Slave Server" if self.mb_sim_proto == "tcp" else "Modbus RTU Slave (COM/Serial)"
        if key == "bytesize":
            return f"{self.mb_sim_bytesize} bits"
        if key == "parity":
            names = {"N": "N (None)", "E": "E (Even)", "O": "O (Odd)"}
            return names.get(self.mb_sim_parity, self.mb_sim_parity)
        if key == "stopbits":
            return f"{self.mb_sim_stopbits}"
        if key == "any_unit":
            return "YES (Accept any Unit ID)" if self.mb_sim_any_unit else "NO (Match Slave ID only)"
        if key == "pattern":
            return self.mb_sim_pattern.upper()
        if key == "start":
            return ">>> START SLAVE SIMULATOR <<<"
        return self.mb_sim_form.get(key, "")

    def _build_modbus_sim_setup(self, cols: int, rows: int) -> List[str]:
        fields = self._modbus_sim_setup_fields()
        self.mb_sim_setup_cursor = max(0, min(self.mb_sim_setup_cursor, len(fields) - 1))

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — Modbus Slave Simulator Setup {RESET}  "
            f"{FG_CYAN}Mode:{RESET} {BOLD}{'Modbus TCP Server' if self.mb_sim_proto == 'tcp' else 'Modbus RTU Slave'}{RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓/Tab: Select Field  |  ←/→/Space: Change Option  |  Type: Edit  |  Enter: Next / Start{RESET}"
        )
        keys = (
            f"{BOLD}[↑/↓]{RESET}Field  {BOLD}[←/→]{RESET}Option  {BOLD}[Type]{RESET}Edit  "
            f"{BOLD}[Enter]{RESET}Next/Start  {BOLD}[Esc]{RESET}Back"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = []
        last_sec = ""
        cursor_doc_line = 0
        for idx, f in enumerate(fields):
            sec = f["section"]
            if sec != last_sec:
                if doc:
                    doc.append("")
                doc.append(f"  {BOLD}{FG_BRIGHT_CYAN}{sec}{RESET}")
                last_sec = sec
            is_sel = idx == self.mb_sim_setup_cursor
            if is_sel:
                cursor_doc_line = len(doc)
            val_str = self._format_modbus_sim_setup_value(f["key"])
            if f["kind"] == "action":
                if is_sel:
                    doc.append(f"    {REVERSE}{BOLD}  {val_str}  {RESET}   {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_BRIGHT_GREEN}{BOLD}[ {val_str} ]{RESET}   {DIM}{f['hint']}{RESET}")
            else:
                cursor_ch = "_" if (is_sel and f["kind"] in ("text", "int", "float")) else ""
                lbl = f"{f['label']:<20}"
                val_box = f" {val_str}{cursor_ch} "
                if is_sel:
                    doc.append(f"  {FG_BRIGHT_YELLOW}>{RESET} {BOLD}{lbl}{RESET} {REVERSE}{BOLD}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_CYAN}{lbl}{RESET} {BG_DARK}{FG_BRIGHT_WHITE}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")

        if self.mb_sim_proto == "tcp":
            lan_ips = [i.ip for i in self.interfaces if not i.is_loopback]
            if lan_ips:
                doc.append("")
                doc.append(f"  {DIM}Local LAN IPs (for external machines to connect): {', '.join(lan_ips[:4])}{RESET}")
        else:
            doc.append("")
            if self.mb_serial_ports:
                ports_txt = ", ".join(f"{p['port']} ({p['kind']})" for p in self.mb_serial_ports[:6])
                doc.append(f"  {DIM}Detected COM Ports: {ports_txt}{RESET}")
            else:
                doc.append(f"  {DIM}Detected COM Ports: None (type COM3 or /dev/ttyUSB0 directly){RESET}")

        start_line = 0
        if len(doc) > body_rows and cursor_doc_line >= body_rows - 2:
            start_line = min(len(doc) - body_rows, max(0, cursor_doc_line - body_rows + 3))
        view = [ansi_truncate(line, cols) for line in doc[start_line : start_line + body_rows]]
        while len(view) < body_rows:
            view.append("")
        return header + view + footer

    def _build_modbus_sim_view(self, cols: int, rows: int) -> List[str]:
        srv = self.mb_sim_server
        running = bool(srv and srv.is_running)
        req_cnt = srv.request_count if srv else 0
        logs = srv.get_logs(100) if srv else []

        if self.mb_sim_proto == "tcp":
            bind_host, bind_port = srv.bound_address if srv else (self.mb_sim_bind_ip, self.mb_sim_port)
            lan_ips = [i.ip for i in self.interfaces if not i.is_loopback]
            lan_hint = f" (LAN {lan_ips[0]}:{bind_port})" if (bind_host == "0.0.0.0" and lan_ips) else ""
            listen_lbl = f"{bind_host}:{bind_port}{lan_hint}"
            clients_lbl = f"  {FG_CYAN}Clients:{RESET} {srv.client_count if srv else 0}"
        else:
            listen_lbl = f"{self.mb_sim_com} ({self.mb_sim_baud} {self.mb_sim_bytesize}{self.mb_sim_parity}{self.mb_sim_stopbits})"
            clients_lbl = ""

        state_lbl = f"{FG_BRIGHT_GREEN}LISTENING{RESET}" if running else f"{FG_RED}STOPPED{RESET}"
        unit_lbl = f"{self.mb_sim_unit} (ANY)" if self.mb_sim_any_unit else str(self.mb_sim_unit)
        paused = bool(self.mb_sim_generator and self.mb_sim_generator.paused)
        sim_state = "PAUSED" if paused else self.mb_sim_pattern.upper()
        bank_lbl = ModbusDataStore.BANK_NAMES.get(self.mb_sim_bank, self.mb_sim_bank.upper())

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — Modbus {'TCP' if self.mb_sim_proto == 'tcp' else 'RTU'} Slave Simulator {RESET}  "
            f"{FG_CYAN}Listen:{RESET} {BOLD}{listen_lbl}{RESET}  {state_lbl}",
            f"  {FG_CYAN}Unit:{RESET} {unit_lbl}{clients_lbl}  {FG_CYAN}Reqs:{RESET} {BOLD}{req_cnt}{RESET}  "
            f"{FG_CYAN}Pattern:{RESET} {FG_YELLOW}{sim_state}{RESET}  {FG_CYAN}Bank:{RESET} {BOLD}{bank_lbl}{RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]

        if self.mb_sim_editing:
            if self.mb_sim_edit_mode == "goto":
                msg_line = f"{BG_DARK}{FG_BRIGHT_YELLOW} Jump to Address (0..65535): {self.mb_sim_edit_buf}_  [Enter] Go | [Esc] Cancel {RESET}"
            else:
                addr = min(65535, self.mb_sim_view_addr + self.mb_sim_reg_idx)
                msg_line = (
                    f"{BG_DARK}{FG_BRIGHT_YELLOW} Set {self.mb_sim_bank.upper()}[{addr}] "
                    f"(or bulk '0=100,1-5=50'): {self.mb_sim_edit_buf}_  [Enter] Apply | [Esc] Cancel {RESET}"
                )
        elif self.status_message and (time.monotonic() - self.status_ts) < 10.0:
            msg_line = f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
        else:
            msg_line = f"{DIM}↑/↓ Select Addr  |  ←/→ (-/+) Dec/Inc  |  [4]/[Enter] Edit Value  |  [5] Bank  |  [6] Pattern{RESET}"

        keys = (
            f"{BOLD}[1]{RESET}Setup {BOLD}[2]{RESET}Start {BOLD}[3]{RESET}Stop "
            f"{BOLD}[4]{RESET}Edit {BOLD}[5]{RESET}Bank {BOLD}[6]{RESET}Pattern {BOLD}[7]{RESET}Pause "
            f"{BOLD}[8]{RESET}Goto {BOLD}[9]{RESET}Trend {BOLD}[0]{RESET}Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        if cols >= 104:
            left_w = max(46, int(cols * 0.48))
            right_w = cols - left_w - 3
            left = self._render_modbus_sim_registers(left_w, body_rows)
            right = self._render_modbus_sim_logs(logs, right_w, body_rows)
            body = [
                f"{ansi_pad(left[i], left_w)} {DIM}|{RESET} {ansi_pad(right[i], right_w)}"
                for i in range(body_rows)
            ]
        else:
            top_h = max(5, body_rows // 2)
            bot_h = body_rows - top_h - 1
            top = self._render_modbus_sim_registers(cols, top_h)
            bot = self._render_modbus_sim_logs(logs, cols, bot_h)
            body = top + [f"{DIM}{'=' * cols}{RESET}"] + bot

        return header + body + footer

    def _render_modbus_sim_registers(self, width: int, height: int) -> List[str]:
        is_coil = self.mb_sim_bank in ("co", "di")
        if is_coil:
            hdr = f"  {'ADDR':<7} {'STATE':<10} {'BIT'}"
        else:
            hdr = f"  {'ADDR':<7} {'UINT16':>7} {'INT16':>7} {'HEX':>7}  {'BIN'}"
        lines = [f"{BOLD}{FG_CYAN}{hdr}{RESET}"]
        list_h = max(1, height - 1)

        total_rows = min(max(20, self.mb_sim_count), 65536 - self.mb_sim_view_addr)
        self.mb_sim_reg_idx = max(0, min(self.mb_sim_reg_idx, max(0, total_rows - 1)))
        if self.mb_sim_reg_idx < self.mb_sim_list_scroll:
            self.mb_sim_list_scroll = self.mb_sim_reg_idx
        elif self.mb_sim_reg_idx >= self.mb_sim_list_scroll + list_h:
            self.mb_sim_list_scroll = self.mb_sim_reg_idx - list_h + 1

        start_addr = self.mb_sim_view_addr + self.mb_sim_list_scroll
        qty = min(list_h, max(0, total_rows - self.mb_sim_list_scroll))
        vals = self.mb_sim_store.get_bank(self.mb_sim_bank, start_addr, qty) if qty > 0 else []

        for off, val in enumerate(vals):
            abs_idx = self.mb_sim_list_scroll + off
            addr = start_addr + off
            is_sel = abs_idx == self.mb_sim_reg_idx
            marker = ">" if is_sel else " "
            if is_coil:
                st = "ON" if val else "OFF"
                row = f"{marker} {addr:<7} {st:<10} {val}"
            else:
                row = f"{marker} {addr:<7} {val:>7} {to_signed_16(val):>7} 0x{val:04X}  {val:016b}"
            if is_sel:
                lines.append(f"{REVERSE}{BOLD}{ansi_pad(row, width)}{RESET}")
            elif val:
                lines.append(f"{FG_BRIGHT_GREEN if is_coil else FG_BRIGHT_WHITE}{row}{RESET}")
            else:
                lines.append(f"{DIM}{row}{RESET}")

        while len(lines) < height:
            lines.append("")
        return lines[:height]

    def _render_modbus_sim_logs(self, logs: List[ModbusSlaveLogEntry], width: int, height: int) -> List[str]:
        lines = [f"{BOLD}{FG_CYAN}Incoming Master Requests (latest {len(logs)}){RESET}"]
        list_h = max(1, height - 1)
        if not logs:
            lines.append(f"  {DIM}Waiting for external Modbus master connections / requests...{RESET}")
            lines.append(f"  {DIM}Supports FC01/02/03/04 (Read) & FC05/06/15/16 (Write).{RESET}")
            while len(lines) < height:
                lines.append("")
            return lines[:height]

        recent = list(reversed(logs))[:list_h]
        for entry in recent:
            ts = entry.timestamp.split("T")[-1][:8] if "T" in entry.timestamp else entry.timestamp[:8]
            st_col = FG_BRIGHT_GREEN if entry.ok else FG_YELLOW
            fc_tag = f"FC{entry.function_code:02d}"
            row = f"#{entry.seq:<4} {ts} {entry.peer[:16]:<16} ID={entry.unit_id:<3} {fc_tag} {entry.detail}"
            lines.append(f"{st_col}{ansi_truncate(row, width)}{RESET}")

        while len(lines) < height:
            lines.append("")
        return lines[:height]

    # --- Numbered Main Menu & Sub-Menus ---

    def _build_home_menu(self, cols: int, rows: int) -> List[str]:
        items = self._home_menu_items()
        self.home_menu_cursor = max(0, min(self.home_menu_cursor, len(items) - 1))

        lang_badge = f"{FG_BRIGHT_YELLOW}[LANG: {self.lang.upper()} · ←/→]{RESET}"
        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — MAIN MENU {RESET}  {lang_badge}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}{self._tr('Press [1]..[9] to open tool (or ↑/↓ + Enter)  |  ←/→ Switch EN/VI  |  [0] Exit', 'Nhấn phím số [1]..[9] để mở chức năng (hoặc ↑/↓ + Enter)  |  ←/→ Đổi EN/VI  |  [0] Thoát')}{RESET}"
        )
        keys = (
            f"{BOLD}[1]{RESET}Net {BOLD}[2]{RESET}Ping {BOLD}[3]{RESET}Modbus {BOLD}[4]{RESET}MQTT "
            f"{BOLD}[5]{RESET}REST {BOLD}[6]{RESET}WS {BOLD}[7]{RESET}CSV {BOLD}[8]{RESET}HW {BOLD}[9]{RESET}Help/Lang {BOLD}[0]{RESET}Exit"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = [
            "",
            f"  {BOLD}{FG_BRIGHT_CYAN}{self._tr('Select a tool (press matching number key):', 'Chọn chức năng (gõ phím số tương ứng):')}{RESET}",
            "",
        ]
        for idx, (num, title, desc) in enumerate(items):
            if num == "0":
                doc.append("")
            is_sel = idx == self.home_menu_cursor
            if is_sel:
                row = f"  > [{num}]  {title:<22}  —  {desc}"
                doc.append(f"{REVERSE}{BOLD}{ansi_pad(row, cols)}{RESET}")
            else:
                num_col = FG_RED if num == "0" else FG_BRIGHT_GREEN
                doc.append(f"    {num_col}{BOLD}[{num}]{RESET}  {BOLD}{FG_BRIGHT_WHITE}{title:<22}{RESET}  {DIM}—  {desc}{RESET}")

        if self.interfaces:
            iface_summary = ", ".join(f"{i.name}:{i.ip}" for i in self.interfaces[:3])
            doc.extend(["", f"  {DIM}Local IPv4: {iface_summary}{RESET}"])
        if self.mb_sim_server and self.mb_sim_server.is_running:
            doc.append(f"  {FG_BRIGHT_GREEN}● {self._tr('Modbus Slave Simulator running in background ([3] → [3])', 'Modbus Slave Simulator đang chạy nền (vào [3] → [3] để xem/dừng)')}{RESET}")
        if self.mqtt_broker and self.mqtt_broker.is_running:
            doc.append(f"  {FG_BRIGHT_GREEN}● {self._tr('Mini MQTT Broker running in background ([4] → [3])', 'Mini MQTT Broker đang chạy nền (vào [4] → [3] để xem/dừng)')}{RESET}")
        if self.mqtt_client and self.mqtt_client.is_connected:
            doc.append(f"  {FG_BRIGHT_CYAN}● {self._tr(f'MQTT Client connected to {self.mqtt_client.host}:{self.mqtt_client.port} ([4] → [2])', f'MQTT Client đang kết nối {self.mqtt_client.host}:{self.mqtt_client.port} (vào [4] → [2])')}{RESET}")
        if self.rest_server and self.rest_server.is_running:
            doc.append(f"  {FG_BRIGHT_GREEN}● {self._tr(f'Mock REST Server running on :{self.rest_server.bound_address[1]} ([5] → [2])', f'Mock REST Server đang chạy :{self.rest_server.bound_address[1]} (vào [5] → [2])')}{RESET}")
        if self.ws_server and self.ws_server.is_running:
            doc.append(f"  {FG_BRIGHT_GREEN}● {self._tr(f'WebSocket Server Sim running on :{self.ws_server.bound_address[1]} ({self.ws_server.client_count} clients, [6] → [1])', f'WebSocket Server Sim đang chạy :{self.ws_server.bound_address[1]} ({self.ws_server.client_count} clients, vào [6] → [1])')}{RESET}")

        view = [ansi_truncate(line, cols) for line in doc[:body_rows]]
        while len(view) < body_rows:
            view.append("")
        return header + view + footer

    def _build_modbus_menu(self, cols: int, rows: int) -> List[str]:
        items = self._modbus_menu_items()
        self.modbus_menu_cursor = max(0, min(self.modbus_menu_cursor, len(items) - 1))

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — MODBUS TOOLS SUB-MENU {RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}{self._tr('Press [1]..[3] to choose Modbus tool (or ↑/↓ + Enter)  |  [0] Back', 'Nhấn phím số [1]..[3] để chọn công cụ Modbus (hoặc ↑/↓ + Enter)  |  [0] Quay lại')}{RESET}"
        )
        keys = (
            f"{BOLD}[1]{RESET}Modbus Poller  {BOLD}[2]{RESET}Modbus Slave Scan  "
            f"{BOLD}[3]{RESET}Modbus Slave Sim  {BOLD}[0]{RESET}Back to Main Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = [
            "",
            f"  {BOLD}{FG_BRIGHT_CYAN}{self._tr('Modbus TCP & RTU (COM/Serial) — Select Mode:', 'Modbus TCP & RTU (COM/Serial) — Chọn chế độ:')}{RESET}",
            "",
        ]
        for idx, (num, title, desc) in enumerate(items):
            if num == "0":
                doc.append("")
            is_sel = idx == self.modbus_menu_cursor
            if is_sel:
                row = f"  > [{num}]  {title:<28}  —  {desc}"
                doc.append(f"{REVERSE}{BOLD}{ansi_pad(row, cols)}{RESET}")
            else:
                num_col = FG_YELLOW if num == "0" else FG_BRIGHT_GREEN
                doc.append(f"    {num_col}{BOLD}[{num}]{RESET}  {BOLD}{FG_BRIGHT_WHITE}{title:<28}{RESET}  {DIM}—  {desc}{RESET}")

        view = [ansi_truncate(line, cols) for line in doc[:body_rows]]
        while len(view) < body_rows:
            view.append("")
        return header + view + footer

    # --- Ping IP / Host Views ---

    def _build_ping_setup(self, cols: int, rows: int) -> List[str]:
        fields = self._ping_setup_fields()
        self.ping_setup_cursor = max(0, min(self.ping_setup_cursor, len(fields) - 1))

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — Ping IP / Hostname Setup {RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}{self._tr('Type target IP or hostname  |  ↑/↓ Select  |  ←/→ Presets  |  Enter Start', 'Gõ trực tiếp địa chỉ IP hoặc hostname  |  ↑/↓ Chọn mục  |  ←/→ Đổi preset  |  Enter Bắt đầu')}{RESET}"
        )
        keys = (
            f"{BOLD}[↑/↓]{RESET}Field  {BOLD}[←/→]{RESET}Preset  {BOLD}[Type]{RESET}Edit IP  "
            f"{BOLD}[Enter]{RESET}Next/Start  {BOLD}[Esc]{RESET}Back"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = []
        last_sec = ""
        cursor_doc_line = 0
        for idx, f in enumerate(fields):
            sec = f["section"]
            if sec != last_sec:
                if doc:
                    doc.append("")
                doc.append(f"  {BOLD}{FG_BRIGHT_CYAN}{sec}{RESET}")
                last_sec = sec
            is_sel = idx == self.ping_setup_cursor
            if is_sel:
                cursor_doc_line = len(doc)
            if f["kind"] == "action":
                val_str = ">>> START PING <<<"
                if is_sel:
                    doc.append(f"    {REVERSE}{BOLD}  {val_str}  {RESET}   {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_BRIGHT_GREEN}{BOLD}[ {val_str} ]{RESET}   {DIM}{f['hint']}{RESET}")
            else:
                val_str = self.ping_form.get(f["key"], "")
                if f["key"] == "count" and val_str == "0":
                    val_disp = "0 (Continuous)"
                else:
                    val_disp = val_str
                cursor_ch = "_" if is_sel else ""
                lbl = f"{f['label']:<20}"
                val_box = f" {val_disp}{cursor_ch} "
                if is_sel:
                    doc.append(f"  {FG_BRIGHT_YELLOW}>{RESET} {BOLD}{lbl}{RESET} {REVERSE}{BOLD}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_CYAN}{lbl}{RESET} {BG_DARK}{FG_BRIGHT_WHITE}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")

        if self.interfaces:
            gws = [i.gateway for i in self.interfaces if i.gateway]
            if gws:
                doc.extend(["", f"  {DIM}{self._tr('Suggested Local Gateways', 'Local Gateway gợi ý')}: {', '.join(gws[:3])}{RESET}"])

        start_line = 0
        if len(doc) > body_rows and cursor_doc_line >= body_rows - 2:
            start_line = min(len(doc) - body_rows, max(0, cursor_doc_line - body_rows + 3))
        view = [ansi_truncate(line, cols) for line in doc[start_line : start_line + body_rows]]
        while len(view) < body_rows:
            view.append("")
        return header + view + footer

    def _build_ping_view(self, cols: int, rows: int) -> List[str]:
        with self._lock:
            res = self.ping_result
            samples = list(res.samples) if res else []
            running = self.ping_running

        target_lbl = res.target if res else self.ping_target
        ip_lbl = res.resolved_ip if (res and res.resolved_ip) else target_lbl
        if ip_lbl != target_lbl:
            target_disp = f"{target_lbl} ({ip_lbl})"
        else:
            target_disp = target_lbl

        state_lbl = f"{FG_YELLOW}PINGING{RESET}" if running else f"{FG_GREEN}IDLE{RESET}"
        sent = len(samples)
        recv = sum(1 for s in samples if s.ok)
        lost = sent - recv
        loss_pct = round((lost / sent) * 100.0, 1) if sent else 0.0
        rtts = [s.rtt_ms for s in samples if s.ok and s.rtt_ms is not None]
        min_s = f"{min(rtts):.1f}" if rtts else "-"
        avg_s = f"{(sum(rtts) / len(rtts)):.1f}" if rtts else "-"
        max_s = f"{max(rtts):.1f}" if rtts else "-"
        loss_col = FG_BRIGHT_GREEN if lost == 0 else (FG_YELLOW if loss_pct < 50 else FG_RED)

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — Ping Monitor {RESET}  "
            f"{FG_CYAN}Target:{RESET} {BOLD}{target_disp}{RESET}  {state_lbl}",
            f"  {FG_CYAN}Sent:{RESET} {BOLD}{sent}{RESET}  {FG_BRIGHT_GREEN}Recv:{RESET} {BOLD}{recv}{RESET}  "
            f"{loss_col}Lost: {lost} ({loss_pct:.1f}%){RESET}  "
            f"{FG_CYAN}RTT(ms) min/avg/max:{RESET} {BOLD}{min_s}/{avg_s}/{max_s}{RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}{self._tr('↑/↓ Scroll Ping History  |  [1] New IP  |  [2] Restart  |  [3] Stop  |  [5] Trend  |  [0] Main Menu', '↑/↓ Cuộn lịch sử Ping  |  [1] Đổi IP  |  [2] Chạy lại  |  [3] Dừng  |  [5] Trend  |  [0] Main Menu')}{RESET}"
        )
        keys = (
            f"{BOLD}[1]{RESET}New IP  {BOLD}[2]{RESET}Restart  {BOLD}[3]{RESET}Stop  "
            f"{BOLD}[4]{RESET}Clear  {BOLD}[5]{RESET}Trend  {BOLD}[9]{RESET}Export  {BOLD}[0]{RESET}Main Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        lines = [f"{BOLD}{FG_CYAN}  {'SEQ':<6} {'TIME':<10} {'STATUS':<9} {'TARGET':<18} {'RTT':>9}  {'TTL':>4}  {'LATENCY BAR / DETAIL'}{RESET}"]
        list_h = max(1, body_rows - 1)

        if not samples:
            empty = "Sending ICMP echo requests..." if running else "No ping replies yet. Press [1] to enter IP or [2] to start."
            lines.append(f"  {DIM}{empty}{RESET}")
            while len(lines) < body_rows:
                lines.append("")
            return header + lines[:body_rows] + footer

        self.ping_sample_idx = max(0, min(self.ping_sample_idx, len(samples) - 1))
        if self.ping_sample_idx < self.ping_list_scroll:
            self.ping_list_scroll = self.ping_sample_idx
        elif self.ping_sample_idx >= self.ping_list_scroll + list_h:
            self.ping_list_scroll = self.ping_sample_idx - list_h + 1

        max_bar = max(8, min(28, cols - 68))
        for idx_off, s in enumerate(samples[self.ping_list_scroll : self.ping_list_scroll + list_h]):
            abs_idx = self.ping_list_scroll + idx_off
            is_sel = abs_idx == self.ping_sample_idx
            marker = ">" if is_sel else " "
            ts = s.timestamp.split("T")[-1][:8] if "T" in s.timestamp else s.timestamp[:8]
            st = "REPLY" if s.ok else "TIMEOUT"
            rtt_str = f"{s.rtt_ms:.2f}ms" if s.rtt_ms is not None else "-"
            ttl_str = str(s.ttl) if s.ttl is not None else "-"
            if s.ok and s.rtt_ms is not None:
                bar_len = max(1, min(max_bar, int(round((s.rtt_ms / 100.0) * max_bar))))
                detail = "#" * bar_len
            else:
                detail = s.error or "Request timed out"
            row = f"{marker} #{s.seq:<4} {ts:<10} {st:<9} {ip_lbl[:18]:<18} {rtt_str:>9}  {ttl_str:>4}  {detail}"
            if is_sel:
                lines.append(f"{REVERSE}{BOLD}{ansi_pad(row, cols)}{RESET}")
            elif s.ok:
                lines.append(f"{FG_BRIGHT_GREEN}{row}{RESET}")
            else:
                lines.append(f"{FG_RED}{row}{RESET}")

        while len(lines) < body_rows:
            lines.append("")
        return header + lines[:body_rows] + footer

    # --- MQTT Tools Sub-Menu & Views ---

    def _build_mqtt_menu(self, cols: int, rows: int) -> List[str]:
        items = self._mqtt_menu_items()
        self.mqtt_menu_cursor = max(0, min(self.mqtt_menu_cursor, len(items) - 1))

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — MQTT TOOLS SUB-MENU {RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}{self._tr('Press [1]..[3] to choose MQTT tool (or ↑/↓ + Enter)  |  [0] Back', 'Nhấn phím số [1]..[3] để chọn công cụ MQTT (hoặc ↑/↓ + Enter)  |  [0] Quay lại')}{RESET}"
        )
        keys = (
            f"{BOLD}[1]{RESET}Broker Scan  {BOLD}[2]{RESET}Client Sub/Pub  "
            f"{BOLD}[3]{RESET}Mini Broker Sim  {BOLD}[0]{RESET}Back to Main Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = [
            "",
            f"  {BOLD}{FG_BRIGHT_CYAN}{self._tr('MQTT 3.1.1 (TCP & TLS/SSL) — Select Mode:', 'MQTT 3.1.1 (TCP & TLS/SSL) — Chọn chế độ:')}{RESET}",
            "",
        ]
        for idx, (num, title, desc) in enumerate(items):
            if num == "0":
                doc.append("")
            is_sel = idx == self.mqtt_menu_cursor
            if is_sel:
                row = f"  > [{num}]  {title:<32}  —  {desc}"
                doc.append(f"{REVERSE}{BOLD}{ansi_pad(row, cols)}{RESET}")
            else:
                num_col = FG_YELLOW if num == "0" else FG_BRIGHT_GREEN
                doc.append(f"    {num_col}{BOLD}[{num}]{RESET}  {BOLD}{FG_BRIGHT_WHITE}{title:<32}{RESET}  {DIM}—  {desc}{RESET}")

        view = [ansi_truncate(line, cols) for line in doc[:body_rows]]
        while len(view) < body_rows:
            view.append("")
        return header + view + footer

    def _format_mqtt_scan_setup_value(self, key: str) -> str:
        if key == "version":
            return "AUTO (5.0 -> 3.1.1)" if self.mqtt_scan_version == "auto" else f"MQTT {self.mqtt_scan_version}"
        if key == "use_tls":
            return "YES (mqtts:// TLS)" if self.mqtt_scan_tls else "NO (mqtt:// TCP)"
        if key == "tls_verify":
            return "YES (Verify CA)" if self.mqtt_scan_tls_verify else "NO (Allow Self-Signed)"
        if key == "check_sys":
            return "YES ($SYS/broker/version)" if self.mqtt_scan_check_sys else "NO"
        if key == "password":
            pw = self.mqtt_scan_form.get("password", "")
            return ("*" * len(pw)) if pw else ""
        if key == "start":
            return ">>> START MQTT BROKER SCAN <<<"
        return self.mqtt_scan_form.get(key, "")

    def _build_mqtt_scan_setup(self, cols: int, rows: int) -> List[str]:
        fields = self._mqtt_scan_setup_fields()
        self.mqtt_scan_setup_cursor = max(0, min(self.mqtt_scan_setup_cursor, len(fields) - 1))

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — MQTT Broker Scanner Setup {RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓/Tab: Select Field  |  ←/→: Toggle Option  |  Type: Edit  |  Enter: Next / Start{RESET}"
        )
        keys = f"{BOLD}[↑/↓]{RESET}Field  {BOLD}[←/→]{RESET}Option  {BOLD}[Type]{RESET}Edit  {BOLD}[Enter]{RESET}Next/Start  {BOLD}[Esc]{RESET}Back"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = []
        last_sec = ""
        cursor_doc_line = 0
        for idx, f in enumerate(fields):
            sec = f["section"]
            if sec != last_sec:
                if doc:
                    doc.append("")
                doc.append(f"  {BOLD}{FG_BRIGHT_CYAN}{sec}{RESET}")
                last_sec = sec
            is_sel = idx == self.mqtt_scan_setup_cursor
            if is_sel:
                cursor_doc_line = len(doc)
            val_str = self._format_mqtt_scan_setup_value(f["key"])
            if f["kind"] == "action":
                if is_sel:
                    doc.append(f"    {REVERSE}{BOLD}  {val_str}  {RESET}   {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_BRIGHT_GREEN}{BOLD}[ {val_str} ]{RESET}   {DIM}{f['hint']}{RESET}")
            else:
                cursor_ch = "_" if (is_sel and f["kind"] in ("text", "int", "float")) else ""
                lbl = f"{f['label']:<20}"
                val_box = f" {val_str}{cursor_ch} "
                if is_sel:
                    doc.append(f"  {FG_BRIGHT_YELLOW}>{RESET} {BOLD}{lbl}{RESET} {REVERSE}{BOLD}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_CYAN}{lbl}{RESET} {BG_DARK}{FG_BRIGHT_WHITE}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")

        start_line = 0
        if len(doc) > body_rows and cursor_doc_line >= body_rows - 2:
            start_line = min(len(doc) - body_rows, max(0, cursor_doc_line - body_rows + 3))
        view = [ansi_truncate(line, cols) for line in doc[start_line : start_line + body_rows]]
        while len(view) < body_rows:
            view.append("")
        return header + view + footer

    def _build_mqtt_scan_view(self, cols: int, rows: int) -> List[str]:
        with self._lock:
            res = self.mqtt_scan_result
            brokers = list(res.brokers) if res else []
            prog = MqttScanProgress(**self.mqtt_scan_progress.__dict__)
            scanning = self.mqtt_scanning

        total = max(1, prog.total_targets)
        ratio = min(1.0, prog.probed_count / total) if prog.total_targets else (0.0 if scanning else 1.0)
        bar_w = 16
        filled = int(round(ratio * bar_w))
        bar = f"[{FG_BRIGHT_GREEN}{'#' * filled}{DIM}{'-' * (bar_w - filled)}{RESET}]"
        st_lbl = f"{FG_YELLOW}SCANNING {prog.probed_count}/{prog.total_targets}{RESET}" if scanning else f"{FG_GREEN}{prog.phase.upper()}{RESET}"
        scheme = "TLS" if self.mqtt_scan_tls else "TCP"

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — MQTT Online Brokers ({scheme}) {RESET}  "
            f"{FG_CYAN}Target:{RESET} {BOLD}{self.mqtt_scan_target}:{self.mqtt_scan_port}{RESET}",
            f"  {bar} {st_lbl}  {FG_BRIGHT_GREEN}Online:{RESET} {BOLD}{len(brokers)}{RESET}  "
            f"{FG_YELLOW}Time:{RESET} {prog.elapsed_sec:.1f}s  {DIM}{prog.current_target}{RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓ Select Broker  |  [4]/[Enter] Connect MQTT Client  |  PgUp/PgDn Scroll{RESET}"
        )
        keys = (
            f"{BOLD}[1]{RESET}Setup  {BOLD}[2]{RESET}Rescan  {BOLD}[3]{RESET}Stop  "
            f"{BOLD}[4]{RESET}Connect Client  {BOLD}[9]{RESET}Export  {BOLD}[0]{RESET}MQTT Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        if brokers:
            self.mqtt_scan_idx = max(0, min(self.mqtt_scan_idx, len(brokers) - 1))
        else:
            self.mqtt_scan_idx = 0
        sel = brokers[self.mqtt_scan_idx] if brokers else None

        if cols >= 106:
            left_w = max(54, int(cols * 0.56))
            right_w = cols - left_w - 3
            left = self._render_mqtt_scan_table(brokers, left_w, body_rows)
            right = self._render_mqtt_scan_detail(sel, right_w, body_rows)
            body = [f"{ansi_pad(left[i], left_w)} {DIM}|{RESET} {ansi_pad(right[i], right_w)}" for i in range(body_rows)]
        else:
            top_h = max(5, body_rows // 2)
            bot_h = body_rows - top_h - 1
            body = self._render_mqtt_scan_table(brokers, cols, top_h) + [f"{DIM}{'=' * cols}{RESET}"] + self._render_mqtt_scan_detail(sel, cols, bot_h)
        return header + body + footer

    def _render_mqtt_scan_table(self, brokers: List[MqttBrokerEntry], width: int, height: int) -> List[str]:
        lines = [f"{BOLD}{FG_CYAN}  {'BROKER':<26} {'AUTH':<14} {'RTT':>7} {'VERSION / NOTE'}{RESET}"]
        list_h = max(1, height - 1)
        if not brokers:
            empty = "Scanning for online MQTT brokers..." if self.mqtt_scanning else "No MQTT brokers found. Press [1] Setup or [2] Rescan."
            lines.append(f"  {DIM}{empty}{RESET}")
            while len(lines) < height:
                lines.append("")
            return lines[:height]

        if self.mqtt_scan_idx < self.mqtt_scan_list_scroll:
            self.mqtt_scan_list_scroll = self.mqtt_scan_idx
        elif self.mqtt_scan_idx >= self.mqtt_scan_list_scroll + list_h:
            self.mqtt_scan_list_scroll = self.mqtt_scan_idx - list_h + 1

        for idx_off, b in enumerate(brokers[self.mqtt_scan_list_scroll : self.mqtt_scan_list_scroll + list_h]):
            abs_idx = self.mqtt_scan_list_scroll + idx_off
            is_sel = abs_idx == self.mqtt_scan_idx
            marker = ">" if is_sel else " "
            rtt = f"{b.rtt_ms:.1f}ms" if b.rtt_ms is not None else "-"
            info = b.sys_broker_version or b.note or "-"
            row = f"{marker} {b.target[:24]:<24} v{b.protocol_version:<5} {b.auth_status.upper():<13} {rtt:>7} {info}"
            if is_sel:
                lines.append(f"{REVERSE}{BOLD}{ansi_pad(row, width)}{RESET}")
            elif b.auth_status in ("anonymous", "auth_ok"):
                lines.append(f"{FG_BRIGHT_GREEN}{row}{RESET}")
            else:
                lines.append(f"{FG_BRIGHT_YELLOW}{row}{RESET}")

        while len(lines) < height:
            lines.append("")
        return lines[:height]

    def _render_mqtt_scan_detail(self, b: Optional[MqttBrokerEntry], width: int, height: int) -> List[str]:
        if not b:
            out = [
                f"{BOLD}{FG_CYAN}MQTT Broker Inspector{RESET}",
                f"{DIM}Select a discovered online broker or press [4]/[Enter] to connect MQTT Client.{RESET}",
            ]
            while len(out) < height:
                out.append("")
            return out[:height]

        auth_col = FG_BRIGHT_GREEN if b.auth_status in ("anonymous", "auth_ok") else FG_BRIGHT_YELLOW
        doc: List[str] = [
            f"{BOLD}{FG_BRIGHT_CYAN}BROKER: {b.target}{RESET}",
            f"{FG_CYAN}Auth Policy:{RESET} {auth_col}{b.auth_status.upper()}{RESET}   "
            f"{FG_CYAN}RTT:{RESET} {f'{b.rtt_ms:.2f} ms' if b.rtt_ms is not None else '-'}",
            f"{FG_CYAN}CONNACK:{RESET} {b.connack_code} — {b.connack_name or '-'}",
            f"{FG_CYAN}Protocol:{RESET} {FG_BRIGHT_GREEN}MQTT {b.protocol_version}{RESET}   {FG_CYAN}TLS / SSL:{RESET} {'YES' if b.use_tls else 'NO'}",
        ]
        if b.capabilities:
            caps = ", ".join(f"{k}={v}" for k, v in b.capabilities.items())
            doc.append(f"{FG_CYAN}v5 Capabilities:{RESET} {caps}")
        if b.sys_broker_version:
            doc.append(f"{FG_BRIGHT_GREEN}$SYS Version:{RESET} {b.sys_broker_version}")
        if b.note:
            doc.append(f"{FG_CYAN}Note:{RESET} {b.note}")
        doc.append("")
        doc.append(f"{FG_BRIGHT_GREEN}Tip:{RESET} Press {BOLD}[4]{RESET} or {BOLD}[Enter]{RESET} to connect MQTT Client to this broker.")

        max_scroll = max(0, len(doc) - height)
        self.mqtt_scan_detail_scroll = min(self.mqtt_scan_detail_scroll, max_scroll)
        view = doc[self.mqtt_scan_detail_scroll : self.mqtt_scan_detail_scroll + height]
        while len(view) < height:
            view.append("")
        return view[:height]

    def _format_mqtt_client_setup_value(self, key: str) -> str:
        if key == "version":
            return "AUTO (5.0 -> 3.1.1)" if self.mqtt_cli_version == "auto" else f"MQTT {self.mqtt_cli_version}"
        if key == "use_tls":
            return "YES (mqtts:// TLS)" if self.mqtt_cli_tls else "NO (mqtt:// TCP)"
        if key == "tls_verify":
            return "YES (Verify CA)" if self.mqtt_cli_tls_verify else "NO (Allow Self-Signed)"
        if key == "sub_qos":
            return f"QoS {self.mqtt_cli_sub_qos}"
        if key == "pub_qos":
            return f"QoS {self.mqtt_cli_pub_qos}"
        if key == "pub_retain":
            return "YES" if self.mqtt_cli_pub_retain else "NO"
        if key == "pattern":
            return self.mqtt_cli_pattern.upper()
        if key == "password":
            pw = self.mqtt_cli_form.get("password", "")
            return ("*" * len(pw)) if pw else ""
        if key == "start":
            return ">>> CONNECT MQTT CLIENT <<<"
        return self.mqtt_cli_form.get(key, "")

    def _build_mqtt_client_setup(self, cols: int, rows: int) -> List[str]:
        fields = self._mqtt_client_setup_fields()
        self.mqtt_cli_setup_cursor = max(0, min(self.mqtt_cli_setup_cursor, len(fields) - 1))

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — MQTT Client (Sub / Pub / Sim) Setup {RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓/Tab: Select Field  |  ←/→: Toggle Option  |  Type: Edit  |  Enter: Next / Connect{RESET}"
        )
        keys = f"{BOLD}[↑/↓]{RESET}Field  {BOLD}[←/→]{RESET}Option  {BOLD}[Type]{RESET}Edit  {BOLD}[Enter]{RESET}Next/Connect  {BOLD}[Esc]{RESET}Back"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = []
        last_sec = ""
        cursor_doc_line = 0
        for idx, f in enumerate(fields):
            sec = f["section"]
            if sec != last_sec:
                if doc:
                    doc.append("")
                doc.append(f"  {BOLD}{FG_BRIGHT_CYAN}{sec}{RESET}")
                last_sec = sec
            is_sel = idx == self.mqtt_cli_setup_cursor
            if is_sel:
                cursor_doc_line = len(doc)
            val_str = self._format_mqtt_client_setup_value(f["key"])
            if f["kind"] == "action":
                if is_sel:
                    doc.append(f"    {REVERSE}{BOLD}  {val_str}  {RESET}   {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_BRIGHT_GREEN}{BOLD}[ {val_str} ]{RESET}   {DIM}{f['hint']}{RESET}")
            else:
                cursor_ch = "_" if (is_sel and f["kind"] in ("text", "int", "float")) else ""
                lbl = f"{f['label']:<20}"
                val_box = f" {val_str}{cursor_ch} "
                if is_sel:
                    doc.append(f"  {FG_BRIGHT_YELLOW}>{RESET} {BOLD}{lbl}{RESET} {REVERSE}{BOLD}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_CYAN}{lbl}{RESET} {BG_DARK}{FG_BRIGHT_WHITE}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")

        start_line = 0
        if len(doc) > body_rows and cursor_doc_line >= body_rows - 2:
            start_line = min(len(doc) - body_rows, max(0, cursor_doc_line - body_rows + 3))
        view = [ansi_truncate(line, cols) for line in doc[start_line : start_line + body_rows]]
        while len(view) < body_rows:
            view.append("")
        return header + view + footer

    def _build_mqtt_client_view(self, cols: int, rows: int) -> List[str]:
        cli = self.mqtt_client
        connected = bool(cli and cli.is_connected)
        msgs = self._filtered_mqtt_client_messages()
        rx_cnt = cli.rx_count if cli else 0
        tx_cnt = cli.tx_count if cli else 0
        subs_txt = ", ".join(cli.subscriptions[:3]) if (cli and cli.subscriptions) else "-"
        scheme = "mqtts" if self.mqtt_cli_tls else "mqtt"
        target_lbl = f"{scheme}://{self.mqtt_cli_host}:{self.mqtt_cli_port}"
        st_lbl = f"{FG_BRIGHT_GREEN}CONNECTED{RESET}" if connected else f"{FG_RED}DISCONNECTED{RESET}"
        ver_lbl = f" {FG_BRIGHT_CYAN}[v{cli.version_label}]{RESET}" if cli else ""
        auto_lbl = f"{FG_BRIGHT_GREEN}ON({self.mqtt_cli_pattern}){RESET}" if self.mqtt_autopub_on else f"{DIM}OFF{RESET}"

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — MQTT Client {RESET}  "
            f"{FG_CYAN}Broker:{RESET} {BOLD}{target_lbl}{RESET}{ver_lbl}  {st_lbl}",
            f"  {FG_CYAN}Subs:{RESET} {subs_txt}  {FG_BRIGHT_GREEN}RX:{RESET} {rx_cnt}  "
            f"{FG_BRIGHT_CYAN}TX:{RESET} {tx_cnt}  {FG_CYAN}AutoPub:{RESET} {auto_lbl}"
            + (f"  {FG_YELLOW}Filter:{self.mqtt_cli_filter}{RESET}" if self.mqtt_cli_filter else ""),
            f"{DIM}{'-' * cols}{RESET}",
        ]

        if self.mqtt_cli_prompt == "publish":
            msg_line = (
                f"{BG_DARK}{FG_BRIGHT_YELLOW} Publish to '{self.mqtt_cli_pub_topic}' "
                f"(or 'topic=payload'): {self.mqtt_cli_prompt_buf}_  [Enter] Send | [Esc] Cancel {RESET}"
            )
        elif self.mqtt_cli_prompt == "subscribe":
            msg_line = (
                f"{BG_DARK}{FG_BRIGHT_YELLOW} Subscribe Topic(s) (comma-separated, e.g. sensors/#): "
                f"{self.mqtt_cli_prompt_buf}_  [Enter] Sub | [Esc] Cancel {RESET}"
            )
        elif self.mqtt_cli_prompt == "filter":
            msg_line = (
                f"{BG_DARK}{FG_BRIGHT_YELLOW} Filter Topic/Payload: {self.mqtt_cli_prompt_buf}_  [Enter] Apply | [Esc] Clear {RESET}"
            )
        elif self.status_message and (time.monotonic() - self.status_ts) < 10.0:
            msg_line = f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
        else:
            msg_line = f"{DIM}↑/↓ Select Message  |  [4]/[Enter] Publish  |  [5] Sub Topic  |  [6] Toggle Auto-Publish{RESET}"

        keys = (
            f"{BOLD}[1]{RESET}Setup {BOLD}[2]{RESET}Conn {BOLD}[3]{RESET}Disc {BOLD}[4]{RESET}Pub "
            f"{BOLD}[5]{RESET}Sub {BOLD}[6]{RESET}AutoPub {BOLD}[7]{RESET}Trend {BOLD}[8]{RESET}Filt {BOLD}[9]{RESET}Exp {BOLD}[0]{RESET}Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        if msgs:
            self.mqtt_cli_msg_idx = max(0, min(self.mqtt_cli_msg_idx, len(msgs) - 1))
        else:
            self.mqtt_cli_msg_idx = 0
        sel = msgs[self.mqtt_cli_msg_idx] if msgs else None

        if cols >= 106:
            left_w = max(54, int(cols * 0.56))
            right_w = cols - left_w - 3
            left = self._render_mqtt_msg_table(msgs, left_w, body_rows)
            right = self._render_mqtt_msg_detail(sel, right_w, body_rows)
            body = [f"{ansi_pad(left[i], left_w)} {DIM}|{RESET} {ansi_pad(right[i], right_w)}" for i in range(body_rows)]
        else:
            top_h = max(5, body_rows // 2)
            bot_h = body_rows - top_h - 1
            body = self._render_mqtt_msg_table(msgs, cols, top_h) + [f"{DIM}{'=' * cols}{RESET}"] + self._render_mqtt_msg_detail(sel, cols, bot_h)
        return header + body + footer

    def _render_mqtt_msg_table(self, msgs: List[MqttMessage], width: int, height: int) -> List[str]:
        lines = [f"{BOLD}{FG_CYAN}  {'SEQ':<5} {'DIR':<3} {'TIME':<8} {'TOPIC':<20} {'PAYLOAD'}{RESET}"]
        list_h = max(1, height - 1)
        if not msgs:
            lines.append(f"  {DIM}No messages yet. Press [4] to Publish, [5] to Subscribe, or [6] for Auto-Pub.{RESET}")
            while len(lines) < height:
                lines.append("")
            return lines[:height]

        if self.mqtt_cli_msg_idx < self.mqtt_cli_list_scroll:
            self.mqtt_cli_list_scroll = self.mqtt_cli_msg_idx
        elif self.mqtt_cli_msg_idx >= self.mqtt_cli_list_scroll + list_h:
            self.mqtt_cli_list_scroll = self.mqtt_cli_msg_idx - list_h + 1

        for idx_off, m in enumerate(msgs[self.mqtt_cli_list_scroll : self.mqtt_cli_list_scroll + list_h]):
            abs_idx = self.mqtt_cli_list_scroll + idx_off
            is_sel = abs_idx == self.mqtt_cli_msg_idx
            marker = ">" if is_sel else " "
            ts = m.timestamp.split("T")[-1][:8] if "T" in m.timestamp else m.timestamp[:8]
            one_line = m.payload_text.replace("\r", " ").replace("\n", " ")
            row = f"{marker}#{m.seq:<4} {m.direction[:3]:<3} {ts:<8} {m.topic[:20]:<20} {one_line}"
            if is_sel:
                lines.append(f"{REVERSE}{BOLD}{ansi_pad(row, width)}{RESET}")
            elif m.direction == "TX":
                lines.append(f"{FG_BRIGHT_CYAN}{row}{RESET}")
            else:
                lines.append(f"{FG_BRIGHT_GREEN}{row}{RESET}")

        while len(lines) < height:
            lines.append("")
        return lines[:height]

    def _render_mqtt_msg_detail(self, m: Optional[MqttMessage], width: int, height: int) -> List[str]:
        if not m:
            out = [
                f"{BOLD}{FG_CYAN}MQTT Message Inspector{RESET}",
                f"{DIM}Select a message to view full topic, JSON/text payload and raw hex.{RESET}",
            ]
            while len(out) < height:
                out.append("")
            return out[:height]

        doc: List[str] = [
            f"{BOLD}{FG_BRIGHT_CYAN}MSG #{m.seq} ({m.direction}){RESET}  {FG_CYAN}v{m.protocol_version}{RESET}  {DIM}{m.timestamp}{RESET}",
            f"{FG_CYAN}Topic:{RESET} {BOLD}{m.topic}{RESET}",
            f"{FG_CYAN}QoS:{RESET} {m.qos}   {FG_CYAN}Retain:{RESET} {'YES' if m.retain else 'NO'}   {FG_CYAN}Size:{RESET} {m.payload_len} B",
        ]
        if m.properties:
            if m.properties.get("content_type"):
                doc.append(f"{FG_CYAN}Content-Type:{RESET} {m.properties['content_type']}")
            if m.properties.get("message_expiry") is not None:
                doc.append(f"{FG_CYAN}Message Expiry:{RESET} {m.properties['message_expiry']}s")
            if m.properties.get("topic_alias"):
                doc.append(f"{FG_CYAN}Topic Alias:{RESET} {m.properties['topic_alias']}")
            if m.properties.get("user_properties"):
                up_str = ", ".join(f"{k}={v}" for k, v in m.properties["user_properties"])
                doc.append(f"{FG_CYAN}User Props:{RESET} {up_str}")
        doc.extend([
            "",
            f"{BOLD}{FG_BRIGHT_YELLOW}Payload:{RESET}",
        ])
        # Pretty-print JSON payloads when valid JSON
        pretty = m.payload_text
        if pretty.lstrip().startswith(("{", "[")):
            try:
                import json as _json

                pretty = _json.dumps(_json.loads(pretty), indent=2, ensure_ascii=False)
            except Exception:
                pass
        for ln in pretty.splitlines() or ["(empty)"]:
            doc.append(f"  {FG_BRIGHT_WHITE}{ln}{RESET}")
        if m.payload_hex:
            doc.extend(["", f"{FG_CYAN}Hex:{RESET} {DIM}{m.payload_hex}{RESET}"])

        max_scroll = max(0, len(doc) - height)
        self.mqtt_cli_detail_scroll = min(self.mqtt_cli_detail_scroll, max_scroll)
        view = doc[self.mqtt_cli_detail_scroll : self.mqtt_cli_detail_scroll + height]
        while len(view) < height:
            view.append("")
        return view[:height]

    def _format_mqtt_broker_setup_value(self, key: str) -> str:
        if key == "allow_anon":
            return "YES (Anonymous Allowed)" if self.mqtt_brk_allow_anon else "NO (Require Username/Password)"
        if key == "password":
            pw = self.mqtt_brk_form.get("password", "")
            return ("*" * len(pw)) if pw else ""
        if key == "start":
            return ">>> START MINI MQTT BROKER <<<"
        return self.mqtt_brk_form.get(key, "")

    def _build_mqtt_broker_setup(self, cols: int, rows: int) -> List[str]:
        fields = self._mqtt_broker_setup_fields()
        self.mqtt_brk_setup_cursor = max(0, min(self.mqtt_brk_setup_cursor, len(fields) - 1))

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — Mini MQTT Broker Simulator Setup {RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓/Tab: Select Field  |  ←/→: Toggle Option  |  Type: Edit  |  Enter: Next / Start{RESET}"
        )
        keys = f"{BOLD}[↑/↓]{RESET}Field  {BOLD}[←/→]{RESET}Option  {BOLD}[Type]{RESET}Edit  {BOLD}[Enter]{RESET}Next/Start  {BOLD}[Esc]{RESET}Back"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = []
        last_sec = ""
        cursor_doc_line = 0
        for idx, f in enumerate(fields):
            sec = f["section"]
            if sec != last_sec:
                if doc:
                    doc.append("")
                doc.append(f"  {BOLD}{FG_BRIGHT_CYAN}{sec}{RESET}")
                last_sec = sec
            is_sel = idx == self.mqtt_brk_setup_cursor
            if is_sel:
                cursor_doc_line = len(doc)
            val_str = self._format_mqtt_broker_setup_value(f["key"])
            if f["kind"] == "action":
                if is_sel:
                    doc.append(f"    {REVERSE}{BOLD}  {val_str}  {RESET}   {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_BRIGHT_GREEN}{BOLD}[ {val_str} ]{RESET}   {DIM}{f['hint']}{RESET}")
            else:
                cursor_ch = "_" if (is_sel and f["kind"] in ("text", "int")) else ""
                lbl = f"{f['label']:<20}"
                val_box = f" {val_str}{cursor_ch} "
                if is_sel:
                    doc.append(f"  {FG_BRIGHT_YELLOW}>{RESET} {BOLD}{lbl}{RESET} {REVERSE}{BOLD}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_CYAN}{lbl}{RESET} {BG_DARK}{FG_BRIGHT_WHITE}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")

        lan_ips = [i.ip for i in self.interfaces if not i.is_loopback]
        if lan_ips:
            doc.extend(["", f"  {DIM}Local LAN IPs (for IoT devices / other PCs to connect): {', '.join(lan_ips[:4])}{RESET}"])

        start_line = 0
        if len(doc) > body_rows and cursor_doc_line >= body_rows - 2:
            start_line = min(len(doc) - body_rows, max(0, cursor_doc_line - body_rows + 3))
        view = [ansi_truncate(line, cols) for line in doc[start_line : start_line + body_rows]]
        while len(view) < body_rows:
            view.append("")
        return header + view + footer

    def _build_mqtt_broker_view(self, cols: int, rows: int) -> List[str]:
        brk = self.mqtt_broker
        running = bool(brk and brk.is_running)
        bind_host, bind_port = brk.bound_address if brk else (self.mqtt_brk_bind_ip, self.mqtt_brk_port)
        lan_ips = [i.ip for i in self.interfaces if not i.is_loopback]
        lan_hint = f" (LAN {lan_ips[0]}:{bind_port})" if (bind_host == "0.0.0.0" and lan_ips) else ""
        st_lbl = f"{FG_BRIGHT_GREEN}LISTENING{RESET}" if running else f"{FG_RED}STOPPED{RESET}"
        auth_lbl = f"{FG_BRIGHT_GREEN}ANONYMOUS{RESET}" if self.mqtt_brk_allow_anon else f"{FG_YELLOW}AUTH{RESET}"
        clients = brk.get_clients() if brk else []
        msgs = brk.get_messages(100) if brk else []
        retained = brk.get_retained_topics() if brk else {}

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — Mini MQTT Broker Simulator {RESET}  "
            f"{FG_CYAN}Listen:{RESET} {BOLD}{bind_host}:{bind_port}{lan_hint}{RESET}  {st_lbl}",
            f"  {FG_CYAN}Auth:{RESET} {auth_lbl}  {FG_BRIGHT_GREEN}Clients:{RESET} {BOLD}{len(clients)}{RESET}  "
            f"{FG_CYAN}Msgs:{RESET} {BOLD}{brk.message_count if brk else 0}{RESET}  "
            f"{FG_YELLOW}Retained:{RESET} {len(retained)}",
            f"{DIM}{'-' * cols}{RESET}",
        ]

        if self.mqtt_brk_prompt:
            msg_line = (
                f"{BG_DARK}{FG_BRIGHT_YELLOW} Broker Broadcast ('topic=payload'): "
                f"{self.mqtt_brk_prompt_buf}_  [Enter] Send | [Esc] Cancel {RESET}"
            )
        elif self.status_message and (time.monotonic() - self.status_ts) < 10.0:
            msg_line = f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
        else:
            msg_line = f"{DIM}[4]/[Enter] Broadcast message from Broker  |  [5] Toggle Anonymous/Auth  |  [0] MQTT Menu (runs in background){RESET}"

        keys = (
            f"{BOLD}[1]{RESET}Setup {BOLD}[2]{RESET}Start {BOLD}[3]{RESET}Stop {BOLD}[4]{RESET}Publish "
            f"{BOLD}[5]{RESET}Auth {BOLD}[7]{RESET}Trend {BOLD}[8]{RESET}Clear {BOLD}[9]{RESET}Export {BOLD}[0]{RESET}MQTT Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        if cols >= 104:
            left_w = max(44, int(cols * 0.44))
            right_w = cols - left_w - 3
            left = self._render_mqtt_broker_clients(clients, retained, left_w, body_rows)
            right = self._render_mqtt_broker_logs(msgs, right_w, body_rows)
            body = [f"{ansi_pad(left[i], left_w)} {DIM}|{RESET} {ansi_pad(right[i], right_w)}" for i in range(body_rows)]
        else:
            top_h = max(5, body_rows // 2)
            bot_h = body_rows - top_h - 1
            body = self._render_mqtt_broker_clients(clients, retained, cols, top_h) + [f"{DIM}{'=' * cols}{RESET}"] + self._render_mqtt_broker_logs(msgs, cols, bot_h)
        return header + body + footer

    def _render_mqtt_broker_clients(
        self,
        clients: List[MqttBrokerClientInfo],
        retained: Dict[str, str],
        width: int,
        height: int,
    ) -> List[str]:
        doc: List[str] = [f"{BOLD}{FG_CYAN}Connected Clients ({len(clients)}){RESET}"]
        if not clients:
            doc.append(f"  {DIM}Waiting for MQTT devices / clients to connect...{RESET}")
        else:
            for c in clients[: max(1, height // 2)]:
                subs = ", ".join(c.subscriptions[:3]) or "-"
                usr = f" ({c.username})" if c.username else ""
                doc.append(f"  {FG_BRIGHT_GREEN}●{RESET} {BOLD}{c.client_id[:18]}{RESET}{usr} {DIM}{c.peer}{RESET}")
                doc.append(f"    {DIM}subs: {subs}{RESET}")

        doc.append("")
        doc.append(f"{BOLD}{FG_BRIGHT_YELLOW}Retained Topics ({len(retained)}){RESET}")
        for k, v in list(retained.items())[:8]:
            doc.append(f"  {FG_CYAN}{k}{RESET} = {DIM}{v[:36]}{RESET}")

        view = [ansi_truncate(line, width) for line in doc[:height]]
        while len(view) < height:
            view.append("")
        return view[:height]

    def _render_mqtt_broker_logs(self, msgs: List[MqttMessage], width: int, height: int) -> List[str]:
        lines = [f"{BOLD}{FG_CYAN}Routed Broker Messages (latest {len(msgs)}){RESET}"]
        list_h = max(1, height - 1)
        if not msgs:
            lines.append(f"  {DIM}No messages routed yet. Connect a client or press [4] to publish.{RESET}")
            lines.append(f"  {DIM}Supports MQTT 3.1.1, QoS 0/1, wildcards (+, #), Retain & LWT.{RESET}")
            while len(lines) < height:
                lines.append("")
            return lines[:height]

        for m in list(reversed(msgs))[:list_h]:
            ts = m.timestamp.split("T")[-1][:8] if "T" in m.timestamp else m.timestamp[:8]
            one_line = m.payload_text.replace("\r", " ").replace("\n", " ")
            ret_tag = "R" if m.retain else " "
            row = f"#{m.seq:<4} {ts} {(m.client_id or '-')[:12]:<12} Q{m.qos}{ret_tag} {m.topic[:18]:<18} {one_line}"
            lines.append(f"{FG_BRIGHT_WHITE}{ansi_truncate(row, width)}{RESET}")

        while len(lines) < height:
            lines.append("")
        return lines[:height]

    # --- REST API Sub-Menu & Views ---

    def _render_setup_form_lines(
        self,
        fields: List[dict],
        cursor: int,
        val_fn: Callable[[str], str],
        cols: int,
        body_rows: int,
        extra_lines: Optional[List[str]] = None,
    ) -> List[str]:
        doc: List[str] = []
        last_sec = ""
        cursor_doc_line = 0
        for idx, f in enumerate(fields):
            sec = f["section"]
            if sec != last_sec:
                if doc:
                    doc.append("")
                doc.append(f"  {BOLD}{FG_BRIGHT_CYAN}{sec}{RESET}")
                last_sec = sec
            is_sel = idx == cursor
            if is_sel:
                cursor_doc_line = len(doc)
            val_str = val_fn(f["key"])
            if f["kind"] == "action":
                if is_sel:
                    doc.append(f"    {REVERSE}{BOLD}  {val_str}  {RESET}   {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_BRIGHT_GREEN}{BOLD}[ {val_str} ]{RESET}   {DIM}{f['hint']}{RESET}")
            else:
                cursor_ch = "_" if (is_sel and f["kind"] in ("text", "int", "float")) else ""
                lbl = f"{f['label']:<20}"
                val_box = f" {val_str}{cursor_ch} "
                if is_sel:
                    doc.append(f"  {FG_BRIGHT_YELLOW}>{RESET} {BOLD}{lbl}{RESET} {REVERSE}{BOLD}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_CYAN}{lbl}{RESET} {BG_DARK}{FG_BRIGHT_WHITE}{val_box:<31}{RESET}  {DIM}{f['hint']}{RESET}")

        if extra_lines:
            doc.extend(extra_lines)

        start_line = 0
        if len(doc) > body_rows and cursor_doc_line >= body_rows - 2:
            start_line = min(len(doc) - body_rows, max(0, cursor_doc_line - body_rows + 3))
        view = [ansi_truncate(line, cols) for line in doc[start_line : start_line + body_rows]]
        while len(view) < body_rows:
            view.append("")
        return view

    def _build_rest_menu(self, cols: int, rows: int) -> List[str]:
        items = self._rest_menu_items()
        self.rest_menu_cursor = max(0, min(self.rest_menu_cursor, len(items) - 1))

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — REST API SUB-MENU {RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}{self._tr('Press [1]..[2] to choose REST API tool (or ↑/↓ + Enter)  |  [0] Back', 'Nhấn phím số [1]..[2] để chọn công cụ REST API (hoặc ↑/↓ + Enter)  |  [0] Quay lại')}{RESET}"
        )
        keys = f"{BOLD}[1]{RESET}REST API Client  {BOLD}[2]{RESET}Mock REST Server  {BOLD}[0]{RESET}Back to Main Menu"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = [
            "",
            f"  {BOLD}{FG_BRIGHT_CYAN}{self._tr('HTTP / HTTPS REST API — Select Mode:', 'HTTP / HTTPS REST API — Chọn chế độ:')}{RESET}",
            "",
        ]
        for idx, (num, title, desc) in enumerate(items):
            if num == "0":
                doc.append("")
            is_sel = idx == self.rest_menu_cursor
            if is_sel:
                row = f"  > [{num}]  {title:<28}  —  {desc}"
                doc.append(f"{REVERSE}{BOLD}{ansi_pad(row, cols)}{RESET}")
            else:
                num_col = FG_YELLOW if num == "0" else FG_BRIGHT_GREEN
                doc.append(f"    {num_col}{BOLD}[{num}]{RESET}  {BOLD}{FG_BRIGHT_WHITE}{title:<28}{RESET}  {DIM}—  {desc}{RESET}")

        view = [ansi_truncate(line, cols) for line in doc[:body_rows]]
        while len(view) < body_rows:
            view.append("")
        return header + view + footer

    def _format_rest_client_setup_value(self, key: str) -> str:
        if key == "method":
            return self.rest_method
        if key == "verify_tls":
            return "YES (Verify CA)" if self.rest_verify_tls else "NO (Allow Self-Signed)"
        if key == "auth_type":
            return self.rest_auth_type.upper()
        if key == "auth_pass":
            pw = self.rest_form.get("auth_pass", "")
            return ("*" * len(pw)) if pw else ""
        if key == "count":
            c = self.rest_form.get("count", "1")
            return "0 (Continuous)" if c == "0" else c
        if key == "start":
            return ">>> SEND REST REQUEST <<<"
        return self.rest_form.get(key, "")

    def _build_rest_client_setup(self, cols: int, rows: int) -> List[str]:
        fields = self._rest_client_setup_fields()
        self.rest_setup_cursor = max(0, min(self.rest_setup_cursor, len(fields) - 1))

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — REST API Client Setup {RESET}  "
            f"{FG_CYAN}Method:{RESET} {BOLD}{self.rest_method}{RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓/Tab: Select Field  |  ←/→: Toggle Option  |  Type: Edit  |  Enter: Next / Send{RESET}"
        )
        keys = f"{BOLD}[↑/↓]{RESET}Field  {BOLD}[←/→]{RESET}Option  {BOLD}[Type]{RESET}Edit  {BOLD}[Enter]{RESET}Next/Send  {BOLD}[Esc]{RESET}Back"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))
        view = self._render_setup_form_lines(fields, self.rest_setup_cursor, self._format_rest_client_setup_value, cols, body_rows)
        return header + view + footer

    def _build_rest_client_view(self, cols: int, rows: int) -> List[str]:
        with self._lock:
            recs = list(self.rest_records)
            running = self.rest_running

        st_lbl = f"{FG_YELLOW}REQUESTING{RESET}" if running else f"{FG_GREEN}IDLE{RESET}"
        ok_cnt = sum(1 for r in recs if r.ok)
        err_cnt = len(recs) - ok_cnt

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — REST API Client {RESET}  "
            f"{FG_CYAN}{self.rest_method}{RESET} {BOLD}{self.rest_url}{RESET}  {st_lbl}",
            f"  {FG_CYAN}Calls:{RESET} {len(recs)}  {FG_BRIGHT_GREEN}OK:{RESET} {ok_cnt}  "
            f"{FG_RED}ERR:{RESET} {err_cnt}  {FG_CYAN}Inspector:{RESET} {'HEADERS+BODY' if self.rest_show_headers else 'BODY'}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓ Select Response  |  PgUp/PgDn Scroll Body  |  [2] Send Again  |  [4] Toggle Headers{RESET}"
        )
        keys = (
            f"{BOLD}[1]{RESET}Setup  {BOLD}[2]{RESET}Send  {BOLD}[3]{RESET}Stop  {BOLD}[4]{RESET}Headers  "
            f"{BOLD}[5]{RESET}Trend  {BOLD}[8]{RESET}Clear  {BOLD}[9]{RESET}Export  {BOLD}[0]{RESET}REST Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        if recs:
            self.rest_idx = max(0, min(self.rest_idx, len(recs) - 1))
        else:
            self.rest_idx = 0
        sel = recs[self.rest_idx] if recs else None

        if cols >= 106:
            left_w = max(44, int(cols * 0.44))
            right_w = cols - left_w - 3
            left = self._render_rest_history(recs, left_w, body_rows)
            right = self._render_rest_detail(sel, right_w, body_rows)
            body = [f"{ansi_pad(left[i], left_w)} {DIM}|{RESET} {ansi_pad(right[i], right_w)}" for i in range(body_rows)]
        else:
            top_h = max(4, body_rows // 3)
            bot_h = body_rows - top_h - 1
            body = self._render_rest_history(recs, cols, top_h) + [f"{DIM}{'=' * cols}{RESET}"] + self._render_rest_detail(sel, cols, bot_h)
        return header + body + footer

    def _render_rest_history(self, recs: List[RestCallRecord], width: int, height: int) -> List[str]:
        lines = [f"{BOLD}{FG_CYAN}  {'SEQ':<4} {'METH':<6} {'STAT':<5} {'RTT':>8} {'SIZE':>7} {'URL'}{RESET}"]
        list_h = max(1, height - 1)
        if not recs:
            lines.append(f"  {DIM}No calls yet. Press [1] Setup or [2] Send.{RESET}")
            while len(lines) < height:
                lines.append("")
            return lines[:height]

        if self.rest_idx < self.rest_list_scroll:
            self.rest_list_scroll = self.rest_idx
        elif self.rest_idx >= self.rest_list_scroll + list_h:
            self.rest_list_scroll = self.rest_idx - list_h + 1

        for idx_off, r in enumerate(recs[self.rest_list_scroll : self.rest_list_scroll + list_h]):
            abs_idx = self.rest_list_scroll + idx_off
            is_sel = abs_idx == self.rest_idx
            marker = ">" if is_sel else " "
            st = str(r.status_code) if r.status_code is not None else "ERR"
            rtt = f"{r.rtt_ms:.0f}ms" if r.rtt_ms is not None else "-"
            sz = f"{r.resp_size}B"
            row = f"{marker}#{r.seq:<3} {r.method[:6]:<6} {st:<5} {rtt:>8} {sz:>7} {r.url}"
            if is_sel:
                lines.append(f"{REVERSE}{BOLD}{ansi_pad(row, width)}{RESET}")
            elif r.ok:
                lines.append(f"{FG_BRIGHT_GREEN}{row}{RESET}")
            else:
                lines.append(f"{FG_RED}{row}{RESET}")

        while len(lines) < height:
            lines.append("")
        return lines[:height]

    def _render_rest_detail(self, rec: Optional[RestCallRecord], width: int, height: int) -> List[str]:
        if not rec:
            out = [f"{BOLD}{FG_CYAN}REST Response Inspector{RESET}", f"{DIM}Send a request to inspect status, headers, and pretty-printed JSON.{RESET}"]
            while len(out) < height:
                out.append("")
            return out[:height]

        st_col = FG_BRIGHT_GREEN if rec.ok else FG_RED
        st_txt = f"{rec.status_code} {rec.reason or ''}".strip() if rec.status_code is not None else "ERROR"
        rtt_txt = f"{rec.rtt_ms:.2f} ms" if rec.rtt_ms is not None else "-"
        doc: List[str] = [
            f"{BOLD}{FG_BRIGHT_CYAN}#{rec.seq} {rec.method}{RESET} {st_col}{BOLD}{st_txt}{RESET}  {DIM}RTT {rtt_txt} | {rec.resp_size} B{RESET}",
            f"{FG_CYAN}URL:{RESET} {rec.url}",
        ]
        if rec.error:
            doc.append(f"{FG_RED}Error:{RESET} {rec.error}")
        if self.rest_show_headers and rec.resp_headers:
            doc.extend(["", f"{BOLD}{FG_BRIGHT_YELLOW}Response Headers:{RESET}"])
            for k, v in rec.resp_headers.items():
                doc.append(f"  {FG_CYAN}{k}:{RESET} {v}")
        if rec.resp_body:
            doc.extend(["", f"{BOLD}{FG_BRIGHT_YELLOW}Response Body:{RESET}"])
            pretty = rec.resp_body
            if pretty.lstrip().startswith(("{", "[")):
                try:
                    import json as _json

                    pretty = _json.dumps(_json.loads(pretty), indent=2, ensure_ascii=False)
                except Exception:
                    pass
            for ln in pretty.splitlines()[:400]:
                doc.append(f"  {FG_BRIGHT_WHITE}{ln}{RESET}")

        max_scroll = max(0, len(doc) - height)
        self.rest_detail_scroll = min(self.rest_detail_scroll, max_scroll)
        view = doc[self.rest_detail_scroll : self.rest_detail_scroll + height]
        while len(view) < height:
            view.append("")
        return view[:height]

    def _format_rest_server_setup_value(self, key: str) -> str:
        if key == "any_path":
            return "YES (Match Any URL Path)" if self.rest_srv_any_path else "NO (Default Endpoint Only)"
        if key == "cors":
            return "YES (Access-Control-Allow-Origin: *)" if self.rest_srv_cors else "NO"
        if key == "pattern":
            return self.rest_srv_pattern.upper()
        if key == "start":
            return ">>> START MOCK REST SERVER <<<"
        return self.rest_srv_form.get(key, "")

    def _build_rest_server_setup(self, cols: int, rows: int) -> List[str]:
        fields = self._rest_server_setup_fields()
        self.rest_srv_setup_cursor = max(0, min(self.rest_srv_setup_cursor, len(fields) - 1))

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — Mock REST Server Setup {RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓/Tab: Select Field  |  ←/→: Toggle Option  |  Type: Edit  |  Enter: Next / Start{RESET}"
        )
        keys = f"{BOLD}[↑/↓]{RESET}Field  {BOLD}[←/→]{RESET}Option  {BOLD}[Type]{RESET}Edit  {BOLD}[Enter]{RESET}Next/Start  {BOLD}[Esc]{RESET}Back"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))
        extra = []
        lan_ips = [i.ip for i in self.interfaces if not i.is_loopback]
        if lan_ips:
            extra = ["", f"  {DIM}Local LAN URL for Web Apps: http://{lan_ips[0]}:{self.rest_srv_form.get('port', '8080')}{self.rest_srv_form.get('path', '/api/data')}{RESET}"]
        view = self._render_setup_form_lines(fields, self.rest_srv_setup_cursor, self._format_rest_server_setup_value, cols, body_rows, extra)
        return header + view + footer

    def _build_rest_server_view(self, cols: int, rows: int) -> List[str]:
        srv = self.rest_server
        running = bool(srv and srv.is_running)
        host, port = srv.bound_address if srv else (self.rest_srv_bind_ip, self.rest_srv_port)
        lan_ips = [i.ip for i in self.interfaces if not i.is_loopback]
        lan_hint = f" (LAN http://{lan_ips[0]}:{port}{self.rest_srv_path})" if (host == "0.0.0.0" and lan_ips) else ""
        st_lbl = f"{FG_BRIGHT_GREEN}LISTENING{RESET}" if running else f"{FG_RED}STOPPED{RESET}"
        logs = srv.get_logs(200) if srv else []

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — Mock REST Server {RESET}  "
            f"{FG_CYAN}URL:{RESET} {BOLD}http://{host}:{port}{self.rest_srv_path}{lan_hint}{RESET}  {st_lbl}",
            f"  {FG_CYAN}Reqs:{RESET} {BOLD}{srv.request_count if srv else 0}{RESET}  "
            f"{FG_CYAN}Status:{RESET} {BOLD}{self.rest_srv_status}{RESET}  "
            f"{FG_CYAN}Pattern:{RESET} {FG_YELLOW}{self.rest_srv_pattern.upper()}{RESET}  "
            f"{FG_CYAN}CORS:{RESET} {'ON' if self.rest_srv_cors else 'OFF'}  "
            f"{FG_CYAN}Delay:{RESET} {self.rest_srv_delay_ms}ms",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        if self.rest_srv_prompt:
            msg_line = (
                f"{BG_DARK}{FG_BRIGHT_YELLOW} Add Custom Route ('/path=json'): "
                f"{self.rest_srv_prompt_buf}_  [Enter] Save | [Esc] Cancel {RESET}"
            )
        elif self.status_message and (time.monotonic() - self.status_ts) < 10.0:
            msg_line = f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
        else:
            msg_line = f"{DIM}[4] Add Custom Route  |  [5] Cycle HTTP Status  |  [6] Cycle Pattern  |  [0] REST Menu (runs in background){RESET}"

        keys = (
            f"{BOLD}[1]{RESET}Setup {BOLD}[2]{RESET}Start {BOLD}[3]{RESET}Stop {BOLD}[4]{RESET}Route "
            f"{BOLD}[5]{RESET}Status {BOLD}[6]{RESET}Pattern {BOLD}[7]{RESET}Trend {BOLD}[8]{RESET}Clear {BOLD}[9]{RESET}Export {BOLD}[0]{RESET}Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        if logs:
            self.rest_srv_log_idx = max(0, min(self.rest_srv_log_idx, len(logs) - 1))
        else:
            self.rest_srv_log_idx = 0
        sel = logs[self.rest_srv_log_idx] if logs else None

        if cols >= 106:
            left_w = max(46, int(cols * 0.48))
            right_w = cols - left_w - 3
            left = self._render_rest_server_logs(logs, left_w, body_rows)
            right = self._render_rest_server_detail(sel, srv, right_w, body_rows)
            body = [f"{ansi_pad(left[i], left_w)} {DIM}|{RESET} {ansi_pad(right[i], right_w)}" for i in range(body_rows)]
        else:
            top_h = max(5, body_rows // 2)
            bot_h = body_rows - top_h - 1
            body = self._render_rest_server_logs(logs, cols, top_h) + [f"{DIM}{'=' * cols}{RESET}"] + self._render_rest_server_detail(sel, srv, cols, bot_h)
        return header + body + footer

    def _render_rest_server_logs(self, logs: List[RestServerLogEntry], width: int, height: int) -> List[str]:
        lines = [f"{BOLD}{FG_CYAN}  {'SEQ':<4} {'TIME':<8} {'METH':<6} {'ST':<4} {'PATH'}{RESET}"]
        list_h = max(1, height - 1)
        if not logs:
            lines.append(f"  {DIM}Waiting for Web App / HTTP client requests...{RESET}")
            while len(lines) < height:
                lines.append("")
            return lines[:height]

        if self.rest_srv_log_idx < self.rest_srv_list_scroll:
            self.rest_srv_list_scroll = self.rest_srv_log_idx
        elif self.rest_srv_log_idx >= self.rest_srv_list_scroll + list_h:
            self.rest_srv_list_scroll = self.rest_srv_log_idx - list_h + 1

        for idx_off, e in enumerate(logs[self.rest_srv_list_scroll : self.rest_srv_list_scroll + list_h]):
            abs_idx = self.rest_srv_list_scroll + idx_off
            is_sel = abs_idx == self.rest_srv_log_idx
            marker = ">" if is_sel else " "
            ts = e.timestamp.split("T")[-1][:8] if "T" in e.timestamp else e.timestamp[:8]
            row = f"{marker}#{e.seq:<3} {ts:<8} {e.method[:6]:<6} {e.status_code:<4} {e.path}"
            if is_sel:
                lines.append(f"{REVERSE}{BOLD}{ansi_pad(row, width)}{RESET}")
            elif 200 <= e.status_code < 400:
                lines.append(f"{FG_BRIGHT_GREEN}{row}{RESET}")
            else:
                lines.append(f"{FG_YELLOW}{row}{RESET}")

        while len(lines) < height:
            lines.append("")
        return lines[:height]

    def _render_rest_server_detail(self, e: Optional[RestServerLogEntry], srv: Optional[MockRestServer], width: int, height: int) -> List[str]:
        doc: List[str] = []
        if e:
            doc.append(f"{BOLD}{FG_BRIGHT_CYAN}REQ #{e.seq} {e.method} {e.path}{RESET}  ({e.status_code})")
            doc.append(f"{FG_CYAN}Peer:{RESET} {e.peer}   {FG_CYAN}Delay:{RESET} {e.delay_ms}ms")
            if e.req_body:
                doc.extend(["", f"{BOLD}{FG_BRIGHT_YELLOW}Request Body:{RESET}", f"  {e.req_body[:300]}"])
            doc.extend(["", f"{BOLD}{FG_BRIGHT_GREEN}Mock Response Sent:{RESET}", f"  {e.resp_body[:400]}"])
        else:
            doc.append(f"{BOLD}{FG_CYAN}Mock REST Inspector{RESET}")
            doc.append(f"{DIM}Any GET/POST/PUT/DELETE from your Web App will appear here.{RESET}")

        if srv:
            routes = srv.get_routes()
            if routes:
                doc.extend(["", f"{BOLD}{FG_BRIGHT_YELLOW}Custom Routes ({len(routes)}):{RESET}"])
                for rpath, (rcode, rbody) in routes.items():
                    doc.append(f"  {FG_CYAN}{rpath}{RESET} [{rcode}] -> {DIM}{rbody[:42]}{RESET}")

        max_scroll = max(0, len(doc) - height)
        self.rest_srv_detail_scroll = min(self.rest_srv_detail_scroll, max_scroll)
        view = [ansi_truncate(ln, width) for ln in doc[self.rest_srv_detail_scroll : self.rest_srv_detail_scroll + height]]
        while len(view) < height:
            view.append("")
        return view[:height]

    # --- WebSocket Sub-Menu & Views ---

    def _build_ws_menu(self, cols: int, rows: int) -> List[str]:
        items = self._ws_menu_items()
        self.ws_menu_cursor = max(0, min(self.ws_menu_cursor, len(items) - 1))

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — WEBSOCKET SUB-MENU {RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}{self._tr('Press [1]..[2] to choose WebSocket tool (or ↑/↓ + Enter)  |  [0] Back', 'Nhấn phím số [1]..[2] để chọn công cụ WebSocket (hoặc ↑/↓ + Enter)  |  [0] Quay lại')}{RESET}"
        )
        keys = f"{BOLD}[1]{RESET}WebSocket Server Sim  {BOLD}[2]{RESET}WebSocket Client  {BOLD}[0]{RESET}Back to Main Menu"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = [
            "",
            f"  {BOLD}{FG_BRIGHT_CYAN}{self._tr('WebSocket RFC 6455 (ws:// & wss://) — Select Mode:', 'WebSocket RFC 6455 (ws:// & wss://) — Chọn chế độ:')}{RESET}",
            "",
        ]
        for idx, (num, title, desc) in enumerate(items):
            if num == "0":
                doc.append("")
            is_sel = idx == self.ws_menu_cursor
            if is_sel:
                row = f"  > [{num}]  {title:<30}  —  {desc}"
                doc.append(f"{REVERSE}{BOLD}{ansi_pad(row, cols)}{RESET}")
            else:
                num_col = FG_YELLOW if num == "0" else FG_BRIGHT_GREEN
                doc.append(f"    {num_col}{BOLD}[{num}]{RESET}  {BOLD}{FG_BRIGHT_WHITE}{title:<30}{RESET}  {DIM}—  {desc}{RESET}")

        view = [ansi_truncate(line, cols) for line in doc[:body_rows]]
        while len(view) < body_rows:
            view.append("")
        return header + view + footer

    def _format_ws_server_setup_value(self, key: str) -> str:
        if key == "any_path":
            return "YES (Accept Any Path)" if self.ws_srv_any_path else "NO (Match WS Path Only)"
        if key == "auto_push":
            return "YES (Push Periodically)" if self.ws_srv_auto_push else "NO (Manual / Reply Only)"
        if key == "reply_mode":
            return self.ws_srv_reply_mode.upper()
        if key == "pattern":
            return self.ws_srv_pattern.upper()
        if key == "start":
            return ">>> START WEBSOCKET SERVER <<<"
        return self.ws_srv_form.get(key, "")

    def _build_ws_server_setup(self, cols: int, rows: int) -> List[str]:
        fields = self._ws_server_setup_fields()
        self.ws_srv_setup_cursor = max(0, min(self.ws_srv_setup_cursor, len(fields) - 1))

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — WebSocket Server Simulator Setup {RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓/Tab: Select Field  |  ←/→: Toggle Option  |  Type: Edit  |  Enter: Next / Start{RESET}"
        )
        keys = f"{BOLD}[↑/↓]{RESET}Field  {BOLD}[←/→]{RESET}Option  {BOLD}[Type]{RESET}Edit  {BOLD}[Enter]{RESET}Next/Start  {BOLD}[Esc]{RESET}Back"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))
        extra = []
        lan_ips = [i.ip for i in self.interfaces if not i.is_loopback]
        if lan_ips:
            scheme = "wss" if self.ws_srv_form.get("certfile") else "ws"
            extra = ["", f"  {DIM}Web App connect URL: {scheme}://{lan_ips[0]}:{self.ws_srv_form.get('port', '8765')}{self.ws_srv_form.get('path', '/ws')}{RESET}"]
        view = self._render_setup_form_lines(fields, self.ws_srv_setup_cursor, self._format_ws_server_setup_value, cols, body_rows, extra)
        return header + view + footer

    def _build_ws_server_view(self, cols: int, rows: int) -> List[str]:
        srv = self.ws_server
        running = bool(srv and srv.is_running)
        host, port = srv.bound_address if srv else (self.ws_srv_bind_ip, self.ws_srv_port)
        scheme = "wss" if (srv and srv.use_tls) else "ws"
        lan_ips = [i.ip for i in self.interfaces if not i.is_loopback]
        lan_hint = f" (LAN {scheme}://{lan_ips[0]}:{port}{self.ws_srv_path})" if (host == "0.0.0.0" and lan_ips) else ""
        st_lbl = f"{FG_BRIGHT_GREEN}LISTENING{RESET}" if running else f"{FG_RED}STOPPED{RESET}"
        push_lbl = f"{FG_BRIGHT_GREEN}ON({self.ws_srv_pattern}){RESET}" if self.ws_srv_auto_push else f"{DIM}OFF{RESET}"
        clients = srv.get_clients() if srv else []
        msgs = srv.get_messages(100) if srv else []

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — WebSocket Server Simulator {RESET}  "
            f"{FG_CYAN}URL:{RESET} {BOLD}{scheme}://{host}:{port}{self.ws_srv_path}{lan_hint}{RESET}  {st_lbl}",
            f"  {FG_BRIGHT_GREEN}Clients:{RESET} {BOLD}{len(clients)}{RESET}  "
            f"{FG_CYAN}Msgs:{RESET} {BOLD}{srv.message_count if srv else 0}{RESET}  "
            f"{FG_CYAN}AutoPush:{RESET} {push_lbl}  "
            f"{FG_CYAN}Reply:{RESET} {FG_YELLOW}{self.ws_srv_reply_mode.upper()}{RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        if self.ws_srv_prompt:
            msg_line = (
                f"{BG_DARK}{FG_BRIGHT_YELLOW} Broadcast to All Web Apps: "
                f"{self.ws_srv_prompt_buf}_  [Enter] Send | [Esc] Cancel {RESET}"
            )
        elif self.status_message and (time.monotonic() - self.status_ts) < 10.0:
            msg_line = f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
        else:
            msg_line = f"{DIM}[4] Broadcast text/JSON  |  [5] Push 1 simulated frame  |  [6] Toggle Auto-Push  |  [7] Reply Mode{RESET}"

        keys = (
            f"{BOLD}[1]{RESET}Setup {BOLD}[2]{RESET}Start {BOLD}[3]{RESET}Stop {BOLD}[4]{RESET}Send "
            f"{BOLD}[5]{RESET}Push1 {BOLD}[6]{RESET}AutoPush {BOLD}[7]{RESET}Reply {BOLD}[8]{RESET}Trend {BOLD}[9]{RESET}Exp {BOLD}[0]{RESET}Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        if cols >= 104:
            left_w = max(40, int(cols * 0.40))
            right_w = cols - left_w - 3
            left = self._render_ws_server_clients(clients, left_w, body_rows)
            right = self._render_ws_server_logs(msgs, right_w, body_rows)
            body = [f"{ansi_pad(left[i], left_w)} {DIM}|{RESET} {ansi_pad(right[i], right_w)}" for i in range(body_rows)]
        else:
            top_h = max(4, body_rows // 3)
            bot_h = body_rows - top_h - 1
            body = self._render_ws_server_clients(clients, cols, top_h) + [f"{DIM}{'=' * cols}{RESET}"] + self._render_ws_server_logs(msgs, cols, bot_h)
        return header + body + footer

    def _render_ws_server_clients(self, clients: List[WsClientSessionInfo], width: int, height: int) -> List[str]:
        doc: List[str] = [f"{BOLD}{FG_CYAN}Connected Web Apps ({len(clients)}){RESET}"]
        if not clients:
            doc.append(f"  {DIM}Waiting for browser / WebSocket clients...{RESET}")
            doc.append(f"  {DIM}JS: new WebSocket('ws://HOST:{self.ws_srv_port}{self.ws_srv_path}'){RESET}")
        else:
            for c in clients[: max(1, height - 1)]:
                orig = f" ({c.origin})" if c.origin else ""
                doc.append(f"  {FG_BRIGHT_GREEN}●{RESET} {BOLD}{c.client_id}{RESET} {c.peer} {FG_CYAN}{c.path}{RESET}{DIM}{orig}{RESET}")
        view = [ansi_truncate(ln, width) for ln in doc[:height]]
        while len(view) < height:
            view.append("")
        return view[:height]

    def _render_ws_server_logs(self, msgs: List[WsMessage], width: int, height: int) -> List[str]:
        lines = [f"{BOLD}{FG_CYAN}Live WebSocket Traffic (latest {len(msgs)}){RESET}"]
        list_h = max(1, height - 1)
        if not msgs:
            lines.append(f"  {DIM}No frames yet. Connect a Web App or press [4] to broadcast.{RESET}")
            while len(lines) < height:
                lines.append("")
            return lines[:height]

        for m in list(reversed(msgs))[:list_h]:
            ts = m.timestamp.split("T")[-1][:8] if "T" in m.timestamp else m.timestamp[:8]
            one_line = m.payload_text.replace("\r", " ").replace("\n", " ")
            col = FG_BRIGHT_GREEN if m.direction == "RX" else (FG_BRIGHT_CYAN if m.direction in ("TX", "PUSH") else FG_YELLOW)
            row = f"#{m.seq:<4} {ts} {m.direction:<5} {(m.client_id or '-')[:8]:<8} {one_line}"
            lines.append(f"{col}{ansi_truncate(row, width)}{RESET}")
        while len(lines) < height:
            lines.append("")
        return lines[:height]

    def _format_ws_client_setup_value(self, key: str) -> str:
        if key == "verify_tls":
            return "YES (Verify CA)" if self.ws_cli_verify_tls else "NO (Allow Self-Signed)"
        if key == "start":
            return ">>> CONNECT WEBSOCKET CLIENT <<<"
        return self.ws_cli_form.get(key, "")

    def _build_ws_client_setup(self, cols: int, rows: int) -> List[str]:
        fields = self._ws_client_setup_fields()
        self.ws_cli_setup_cursor = max(0, min(self.ws_cli_setup_cursor, len(fields) - 1))

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — WebSocket Client Setup {RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓/Tab: Select Field  |  ←/→: Toggle Option  |  Type: Edit  |  Enter: Next / Connect{RESET}"
        )
        keys = f"{BOLD}[↑/↓]{RESET}Field  {BOLD}[←/→]{RESET}Option  {BOLD}[Type]{RESET}Edit  {BOLD}[Enter]{RESET}Next/Connect  {BOLD}[Esc]{RESET}Back"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))
        view = self._render_setup_form_lines(fields, self.ws_cli_setup_cursor, self._format_ws_client_setup_value, cols, body_rows)
        return header + view + footer

    def _build_ws_client_view(self, cols: int, rows: int) -> List[str]:
        cli = self.ws_client
        connected = bool(cli and cli.is_connected)
        msgs = cli.get_messages(300) if cli else []
        st_lbl = f"{FG_BRIGHT_GREEN}CONNECTED{RESET}" if connected else f"{FG_RED}DISCONNECTED{RESET}"

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — WebSocket Client {RESET}  "
            f"{FG_CYAN}URL:{RESET} {BOLD}{self.ws_cli_url}{RESET}  {st_lbl}",
            f"  {FG_BRIGHT_GREEN}RX:{RESET} {cli.rx_count if cli else 0}  "
            f"{FG_BRIGHT_CYAN}TX:{RESET} {cli.tx_count if cli else 0}  {FG_CYAN}Total:{RESET} {len(msgs)}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        if self.ws_cli_prompt:
            msg_line = (
                f"{BG_DARK}{FG_BRIGHT_YELLOW} Send WebSocket Message: "
                f"{self.ws_cli_prompt_buf}_  [Enter] Send | [Esc] Cancel {RESET}"
            )
        elif self.status_message and (time.monotonic() - self.status_ts) < 10.0:
            msg_line = f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
        else:
            msg_line = f"{DIM}↑/↓ Select Frame  |  [4]/[Enter] Send Text/JSON  |  [5] Send PING  |  PgUp/PgDn Scroll{RESET}"

        keys = (
            f"{BOLD}[1]{RESET}Setup {BOLD}[2]{RESET}Conn {BOLD}[3]{RESET}Disc {BOLD}[4]{RESET}Send "
            f"{BOLD}[5]{RESET}Ping {BOLD}[6]{RESET}Trend {BOLD}[8]{RESET}Clear {BOLD}[9]{RESET}Export {BOLD}[0]{RESET}WS Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        if msgs:
            self.ws_cli_msg_idx = max(0, min(self.ws_cli_msg_idx, len(msgs) - 1))
        else:
            self.ws_cli_msg_idx = 0
        sel = msgs[self.ws_cli_msg_idx] if msgs else None

        if cols >= 106:
            left_w = max(50, int(cols * 0.52))
            right_w = cols - left_w - 3
            left = self._render_ws_client_table(msgs, left_w, body_rows)
            right = self._render_ws_client_detail(sel, right_w, body_rows)
            body = [f"{ansi_pad(left[i], left_w)} {DIM}|{RESET} {ansi_pad(right[i], right_w)}" for i in range(body_rows)]
        else:
            top_h = max(5, body_rows // 2)
            bot_h = body_rows - top_h - 1
            body = self._render_ws_client_table(msgs, cols, top_h) + [f"{DIM}{'=' * cols}{RESET}"] + self._render_ws_client_detail(sel, cols, bot_h)
        return header + body + footer

    def _render_ws_client_table(self, msgs: List[WsMessage], width: int, height: int) -> List[str]:
        lines = [f"{BOLD}{FG_CYAN}  {'SEQ':<5} {'DIR':<4} {'TIME':<8} {'SIZE':>6} {'PAYLOAD'}{RESET}"]
        list_h = max(1, height - 1)
        if not msgs:
            lines.append(f"  {DIM}No WebSocket frames yet. Press [4] to send a message.{RESET}")
            while len(lines) < height:
                lines.append("")
            return lines[:height]

        if self.ws_cli_msg_idx < self.ws_cli_list_scroll:
            self.ws_cli_list_scroll = self.ws_cli_msg_idx
        elif self.ws_cli_msg_idx >= self.ws_cli_list_scroll + list_h:
            self.ws_cli_list_scroll = self.ws_cli_msg_idx - list_h + 1

        for idx_off, m in enumerate(msgs[self.ws_cli_list_scroll : self.ws_cli_list_scroll + list_h]):
            abs_idx = self.ws_cli_list_scroll + idx_off
            is_sel = abs_idx == self.ws_cli_msg_idx
            marker = ">" if is_sel else " "
            ts = m.timestamp.split("T")[-1][:8] if "T" in m.timestamp else m.timestamp[:8]
            one_line = m.payload_text.replace("\r", " ").replace("\n", " ")
            row = f"{marker}#{m.seq:<4} {m.direction[:4]:<4} {ts:<8} {m.payload_len:>5}B {one_line}"
            if is_sel:
                lines.append(f"{REVERSE}{BOLD}{ansi_pad(row, width)}{RESET}")
            elif m.direction == "TX":
                lines.append(f"{FG_BRIGHT_CYAN}{row}{RESET}")
            else:
                lines.append(f"{FG_BRIGHT_GREEN}{row}{RESET}")

        while len(lines) < height:
            lines.append("")
        return lines[:height]

    def _render_ws_client_detail(self, m: Optional[WsMessage], width: int, height: int) -> List[str]:
        if not m:
            out = [f"{BOLD}{FG_CYAN}WebSocket Frame Inspector{RESET}", f"{DIM}Select a frame to inspect pretty JSON or raw payload.{RESET}"]
            while len(out) < height:
                out.append("")
            return out[:height]

        doc: List[str] = [
            f"{BOLD}{FG_BRIGHT_CYAN}FRAME #{m.seq} ({m.direction}){RESET}  {DIM}{m.timestamp}{RESET}",
            f"{FG_CYAN}Opcode:{RESET} {m.opcode}   {FG_CYAN}Size:{RESET} {m.payload_len} B",
            "",
            f"{BOLD}{FG_BRIGHT_YELLOW}Payload:{RESET}",
        ]
        pretty = m.payload_text
        if pretty.lstrip().startswith(("{", "[")):
            try:
                import json as _json

                pretty = _json.dumps(_json.loads(pretty), indent=2, ensure_ascii=False)
            except Exception:
                pass
        for ln in pretty.splitlines() or ["(empty)"]:
            doc.append(f"  {FG_BRIGHT_WHITE}{ln}{RESET}")

        max_scroll = max(0, len(doc) - height)
        self.ws_cli_detail_scroll = min(self.ws_cli_detail_scroll, max_scroll)
        view = doc[self.ws_cli_detail_scroll : self.ws_cli_detail_scroll + height]
        while len(view) < height:
            view.append("")
        return view[:height]

    def _build_trend_view(self, cols: int, rows: int) -> List[str]:
        ts = self.trend_session
        if ts is None:
            ts = TrendSession(protocol="generic", title="Live Trend", record_dir=self.trend_record_dir)
            self.trend_session = ts

        if self.trend_source == "modbus_sim":
            self._sample_modbus_sim_trend(force=False)
        elif self.trend_source == "bacnet_sim":
            self._sample_bacnet_sim_trend(force=False)
        elif self.trend_source == "eip_sim":
            self._sample_eip_sim_trend(force=False)

        channels = ts.get_channels()
        if channels:
            self.trend_ch_idx = max(0, min(self.trend_ch_idx, len(channels) - 1))
        else:
            self.trend_ch_idx = 0

        if ts.is_playback:
            rec_lbl = f"{FG_CYAN}{BOLD}CSV FILE{RESET} {DIM}({ts.source_csv_path or '-'}){RESET}"
            state_lbl = f"{FG_BRIGHT_CYAN}{BOLD}PLAYBACK{RESET}"
        elif ts.is_recording:
            el = int(ts.record_elapsed_sec)
            mm, ss = divmod(el, 60)
            fname = os.path.basename(ts.record_filepath or "")
            rec_lbl = f"{FG_RED}{BOLD}● REC {mm:02d}:{ss:02d} ({ts.record_rows} rows -> {self.trend_record_dir}/{fname}){RESET}"
            state_lbl = f"{FG_YELLOW}{BOLD}PAUSED{RESET}" if ts.paused else f"{FG_BRIGHT_GREEN}{BOLD}LIVE{RESET}"
        else:
            rec_lbl = f"{DIM}REC: OFF (folder: {self.trend_record_dir}/){RESET}"
            state_lbl = f"{FG_YELLOW}{BOLD}PAUSED{RESET}" if ts.paused else f"{FG_BRIGHT_GREEN}{BOLD}LIVE{RESET}"

        win_lbl = "ALL" if ts.window_size <= 0 else str(ts.window_size)
        pan_lbl = f"  {FG_YELLOW}Pan:-{ts.view_offset}{RESET}" if ts.view_offset > 0 else ""
        yscale_lbl = (
            f"[{ts.y_min_fixed:g}..{ts.y_max_fixed:g}]"
            if (ts.y_min_fixed is not None and ts.y_max_fixed is not None)
            else "AUTO"
        )
        filt_lbl = ",".join(ts.channel_filter) if ts.channel_filter else "ALL (auto)"
        extra_mb = ""
        if self.trend_source in ("modbus", "modbus_sim"):
            _, _, mb_lbl = self.TREND_MB_MODES[self.trend_mb_mode_idx % len(self.TREND_MB_MODES)]
            extra_mb = f"  {FG_CYAN}Decode:{RESET} {FG_YELLOW}{mb_lbl}{RESET}"

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — {ts.title} {RESET}  {state_lbl}  {rec_lbl}",
            f"  {FG_CYAN}Style:{RESET} {BOLD}{ts.style.upper()}{RESET}  "
            f"{FG_CYAN}Win:{RESET} {win_lbl}{pan_lbl}  "
            f"{FG_CYAN}Y-Scale:{RESET} {yscale_lbl}  "
            f"{FG_CYAN}Filter:{RESET} {filt_lbl}  "
            f"{FG_CYAN}Samples:{RESET} {ts.total_samples}{extra_mb}",
            f"{DIM}{'-' * cols}{RESET}",
        ]

        if self.trend_prompt == "channels":
            hint = (
                "e.g. 0,1,2 or HR[0],HR[3]"
                if self.trend_source in ("modbus", "modbus_sim")
                else "e.g. temp_c,hum_pct or factory/line1 (empty=AUTO)"
            )
            msg_line = (
                f"{BG_DARK}{FG_BRIGHT_YELLOW} Select Channels ({hint}): "
                f"{self.trend_prompt_buf}_  [Enter] Apply | [Esc] Cancel {RESET}"
            )
        elif self.trend_prompt == "yscale":
            msg_line = (
                f"{BG_DARK}{FG_BRIGHT_YELLOW} Fixed Y-Scale 'min,max' (empty = AUTO): "
                f"{self.trend_prompt_buf}_  [Enter] Apply | [Esc] Cancel {RESET}"
            )
        elif self.status_message and (time.monotonic() - self.status_ts) < 10.0:
            msg_line = f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
        elif ts.is_playback:
            msg_line = (
                f"{DIM}{self._tr('←/→ or PgUp/PgDn Pan Time  |  Home/End Start/End  |  ↑/↓ Select Channel + [Enter]/[7] Toggle  |  [4] Zoom  |  [5] Style', '←/→ hoặc PgUp/PgDn Cuộn thời gian  |  Home/End Đầu/Cuối  |  ↑/↓ Chọn kênh + [Enter]/[7] Ẩn/Hiện  |  [4] Zoom  |  [5] Đổi Style')}{RESET}"
            )
        else:
            msg_line = (
                f"{DIM}↑/↓ Select Channel  |  ←/→ Pan  |  [Enter]/[7] Toggle ON/OFF  |  "
                f"[2] Start/Stop CSV Record -> {self.trend_record_dir}/{RESET}"
            )

        if ts.is_playback:
            btn2 = f"{BOLD}[2]{RESET}OpenCSV"
            btn3 = f"{BOLD}[3]{RESET}FitALL"
            btn9 = f"{BOLD}[9]{RESET}Reload"
        else:
            btn2 = f"{FG_RED}{BOLD}[2]StopREC{RESET}" if ts.is_recording else f"{BOLD}[2]{RESET}StartREC"
            btn3 = f"{BOLD}[3]{RESET}{'Resume' if ts.paused else 'Pause'}"
            btn9 = f"{BOLD}[9]{RESET}Clr"
        k8_lbl = f"{BOLD}[8]{RESET}Scale " if self.trend_source in ("modbus", "modbus_sim") else f"{BOLD}[8]{RESET}AllON "
        keys = (
            f"{BOLD}[1]{RESET}ChFilter {btn2} {btn3} "
            f"{BOLD}[4]{RESET}Win {BOLD}[5]{RESET}Style {BOLD}[6]{RESET}YScale "
            f"{BOLD}[7]{RESET}Toggle {k8_lbl}{btn9} {BOLD}[0]{RESET}Back"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]

        body_rows = max(8, rows - len(header) - len(footer))
        legend_h = min(max(3, len(channels) + 2), max(3, body_rows // 3))
        chart_h = max(6, body_rows - legend_h - 1)

        chart_lines = render_trend_chart(ts, cols, chart_h)
        legend_lines: List[str] = [
            f"{BOLD}{FG_CYAN}  {'CH':<3} {'ON':<4} {'CHANNEL NAME':<28} {'LAST':>10} {'MIN':>10} {'AVG':>10} {'MAX':>10} {'PTS':>6}{RESET}"
        ]
        if not channels:
            legend_lines.append(
                f"  {DIM}Waiting for numeric data from {self.trend_source}... "
                f"(Press [2] anytime to Start/Stop CSV recording to {self.trend_record_dir}/){RESET}"
            )
        else:
            vis_slots = max(1, legend_h - 1)
            start_i = max(0, self.trend_ch_idx - vis_slots + 1)
            for idx in range(start_i, min(len(channels), start_i + vis_slots)):
                ch = channels[idx]
                last_v, min_v, avg_v, max_v = ch.stats(ts.window_size, ts.view_offset)
                is_sel = idx == self.trend_ch_idx
                marker = ">" if is_sel else " "
                on_tag = "YES" if ch.enabled else "OFF"
                dot = f"{ch.color}●{RESET}" if ch.enabled else f"{DIM}○{RESET}"
                lv = f"{last_v:.2f}" if last_v is not None else "-"
                mn = f"{min_v:.2f}" if min_v is not None else "-"
                av = f"{avg_v:.2f}" if avg_v is not None else "-"
                mx = f"{max_v:.2f}" if max_v is not None else "-"
                row_txt = f"{marker}#{idx + 1:<2} {on_tag:<4} {ch.name[:28]:<28} {lv:>10} {mn:>10} {av:>10} {mx:>10} {ch.sample_count:>6}"
                if is_sel:
                    legend_lines.append(f"{REVERSE}{BOLD}{ansi_pad(row_txt, cols)}{RESET}")
                else:
                    legend_lines.append(f" {dot}{row_txt[1:]}")

        while len(legend_lines) < legend_h:
            legend_lines.append("")

        body = chart_lines[:chart_h] + [f"{DIM}{'-' * cols}{RESET}"] + legend_lines[:legend_h]
        return header + body + footer

    def _build_hw_menu(self, cols: int, rows: int) -> List[str]:
        items = self._hw_menu_items()
        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — {self._tr('System & Tools', 'Hệ thống & Công cụ')} {RESET}",
            f"  {DIM}{self._tr('Press [1]..[4] or ↑/↓ + Enter · ←/→ Toggle EN/VI · [0] Back to Main Menu', 'Chọn chức năng bằng phím số [1]..[4] hoặc ↑/↓ + Enter · ←/→ Đổi EN/VI · [0] Quay về Menu chính')}{RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        body: List[str] = [
            "",
            f"  {BOLD}{FG_BRIGHT_CYAN}{self._tr('SYSTEM, TREND ARCHIVE & HARDWARE TOOLS', 'HỆ THỐNG, TREND CSV & PHẦN CỨNG')}{RESET}",
            "",
        ]
        for idx, (num, title, desc) in enumerate(items):
            is_sel = idx == self.hw_menu_cursor
            if num == "0":
                body.append("")
            row = f"  [{num}]  {title:<24}  {desc}"
            if is_sel:
                body.append(f"{REVERSE}{BOLD}{ansi_pad(row, cols)}{RESET}")
            else:
                body.append(f"  {FG_BRIGHT_CYAN}{BOLD}[{num}]{RESET}  {BOLD}{title:<24}{RESET}  {DIM}{desc}{RESET}")
        footer = [
            f"{DIM}{'-' * cols}{RESET}",
            f"{BG_DARK}{FG_BRIGHT_WHITE} {BOLD}[1]{RESET}Trend CSV  {BOLD}[2]{RESET}Network Cards  {BOLD}[3]{RESET}USB Ports  {BOLD}[4]{RESET}Help/Lang  {BOLD}[0]{RESET}Back{RESET}",
        ]
        avail = max(4, rows - len(header) - len(footer))
        while len(body) < avail:
            body.append("")
        return header + body[:avail] + footer

    def _build_trend_csv_picker(self, cols: int, rows: int) -> List[str]:
        files = self.trend_csv_files
        if files:
            self.trend_csv_idx = max(0, min(self.trend_csv_idx, len(files) - 1))
        else:
            self.trend_csv_idx = 0

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — Trend CSV Viewer {RESET}  "
            f"{FG_CYAN}Folder:{RESET} {BOLD}{os.path.abspath(self.trend_record_dir)}{RESET}",
            f"  {FG_CYAN}Recorded CSV Files:{RESET} {BOLD}{len(files)}{RESET}  "
            f"{DIM}{self._tr('(Reads any CSV with numeric columns — ←/→ Pan, [4] Zoom, [5] Style)', '(Hỗ trợ đọc mọi file CSV có cột số — dùng ←/→ để cuộn thời gian, [4] Zoom, [5] Style)')}{RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]

        if self.trend_csv_prompt:
            msg_line = (
                f"{BG_DARK}{FG_BRIGHT_YELLOW} Enter CSV File Path: "
                f"{self.trend_csv_prompt_buf}_  [Enter] Open | [Esc] Cancel {RESET}"
            )
        elif self.status_message and (time.monotonic() - self.status_ts) < 10.0:
            msg_line = f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
        else:
            msg_line = (
                f"{DIM}{self._tr(f'↑/↓ Select file in {self.trend_record_dir}/  |  [Enter]/[1] Open Trend  |  [2] Custom CSV Path  |  [3] Refresh', f'↑/↓ Chọn file trong {self.trend_record_dir}/  |  [Enter]/[1] Mở đồ thị Trend  |  [2] Nhập đường dẫn file CSV bất kỳ  |  [3] Làm mới')}{RESET}"
            )

        keys = (
            f"{BOLD}[1]{RESET}Open Selected  {BOLD}[2]{RESET}Custom CSV Path  "
            f"{BOLD}[3]{RESET}Refresh  {BOLD}[0]{RESET}Main Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        lines: List[str] = [
            f"{BOLD}{FG_CYAN}  {'#':<4} {'FILENAME':<44} {'SIZE':>10}  {'MODIFIED':<20}{RESET}"
        ]
        list_h = max(1, body_rows - 1)
        if not files:
            lines.append("")
            lines.append(f"  {DIM}{self._tr(f'No CSV files found in {self.trend_record_dir}/.', f'Chưa có file CSV nào trong thư mục {self.trend_record_dir}/.')}{RESET}")
            lines.append(f"  {DIM}{self._tr('Open Live Trend in any protocol and press [2] Start REC to save CSV, or press [2] here to enter any CSV path.', 'Hãy mở Live Trend ở bất kỳ giao thức nào và bấm [2] Start REC để ghi, hoặc bấm [2] để nhập đường dẫn file CSV có sẵn.')}{RESET}")
        else:
            if self.trend_csv_idx < self.trend_csv_scroll:
                self.trend_csv_scroll = self.trend_csv_idx
            elif self.trend_csv_idx >= self.trend_csv_scroll + list_h:
                self.trend_csv_scroll = self.trend_csv_idx - list_h + 1

            for off, item in enumerate(files[self.trend_csv_scroll : self.trend_csv_scroll + list_h]):
                abs_i = self.trend_csv_scroll + off
                is_sel = abs_i == self.trend_csv_idx
                marker = ">" if is_sel else " "
                sz = format_bytes(item["size_bytes"])
                row = f"{marker}{abs_i + 1:<3} {item['name'][:44]:<44} {sz:>10}  {item['mtime_str']:<20}"
                if is_sel:
                    lines.append(f"{REVERSE}{BOLD}{ansi_pad(row, cols)}{RESET}")
                else:
                    lines.append(f" {FG_BRIGHT_WHITE}{row[1:]}{RESET}")

        while len(lines) < body_rows:
            lines.append("")
        return header + lines[:body_rows] + footer


    # =========================================================================
    # Generic Form Helpers (used by BACnet/IP & EtherNet/IP setup views)
    # =========================================================================

    def _build_generic_setup(
        self,
        title: str,
        fields: List[dict],
        cursor: int,
        val_fn: Callable[[str], str],
        cols: int,
        rows: int,
    ) -> List[str]:
        cur_idx = max(0, min(cursor, len(fields) - 1))
        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — {title} {RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓/Tab: Select  |  ←/→: Toggle  |  Type: Edit  |  Enter: Next / Start  |  Esc: Back{RESET}"
        )
        keys = f"{BOLD}[↑/↓]{RESET}Field  {BOLD}[←/→]{RESET}Option  {BOLD}[Type]{RESET}Edit  {BOLD}[Enter]{RESET}Next/Start  {BOLD}[Esc]{RESET}Back"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = []
        last_sec = ""
        cursor_doc_line = 0
        for idx, f in enumerate(fields):
            sec = f["section"]
            if sec != last_sec:
                if doc:
                    doc.append("")
                doc.append(f"  {BOLD}{FG_BRIGHT_CYAN}{sec}{RESET}")
                last_sec = sec
            is_sel = idx == cur_idx
            if is_sel:
                cursor_doc_line = len(doc)
            val_str = val_fn(f["key"])
            if f["kind"] == "action":
                if is_sel:
                    doc.append(f"    {REVERSE}{BOLD}  {val_str}  {RESET}   {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_BRIGHT_GREEN}{BOLD}[ {val_str} ]{RESET}   {DIM}{f['hint']}{RESET}")
            else:
                cch = "_" if (is_sel and f["kind"] in ("text", "int", "float")) else ""
                lbl = f"{f['label']:<20}"
                vbox = f" {val_str}{cch} "
                if is_sel:
                    doc.append(f"  {FG_BRIGHT_YELLOW}>{RESET} {BOLD}{lbl}{RESET} {REVERSE}{BOLD}{vbox:<31}{RESET}  {DIM}{f['hint']}{RESET}")
                else:
                    doc.append(f"    {FG_CYAN}{lbl}{RESET} {BG_DARK}{FG_BRIGHT_WHITE}{vbox:<31}{RESET}  {DIM}{f['hint']}{RESET}")

        start_line = 0
        if len(doc) > body_rows and cursor_doc_line >= body_rows - 2:
            start_line = min(len(doc) - body_rows, max(0, cursor_doc_line - body_rows + 3))
        view = [ansi_truncate(line, cols) for line in doc[start_line : start_line + body_rows]]
        while len(view) < body_rows:
            view.append("")
        return header + view + footer

    def _handle_generic_setup_key(
        self,
        key: str,
        fields: List[dict],
        cursor_attr: str,
        form: dict,
        back_mode: str,
        cycle_fn: Callable[[str, int], None],
        commit_fn: Callable[[], bool],
    ) -> bool:
        cur_idx = max(0, min(getattr(self, cursor_attr), len(fields) - 1))
        setattr(self, cursor_attr, cur_idx)
        cur = fields[cur_idx]
        fkey = cur["key"]
        fkind = cur["kind"]

        if key == "ESC":
            self.mode = back_mode
            return False
        if key == "UP":
            setattr(self, cursor_attr, (cur_idx - 1) % len(fields))
            return False
        if key in ("DOWN", "TAB"):
            setattr(self, cursor_attr, (cur_idx + 1) % len(fields))
            return False
        if key == "LEFT":
            cycle_fn(fkey, -1)
            return False
        if key == "RIGHT":
            cycle_fn(fkey, +1)
            return False
        if key == " ":
            if fkind == "action":
                commit_fn()
            elif fkind == "choice":
                cycle_fn(fkey, +1)
            elif fkind == "text":
                form[fkey] = form.get(fkey, "") + " "
            return False
        if key == "ENTER":
            if fkind == "action":
                commit_fn()
            elif fkind == "choice":
                cycle_fn(fkey, +1)
            else:
                setattr(self, cursor_attr, min(len(fields) - 1, cur_idx + 1))
            return False
        if key == "BACKSPACE":
            if fkind in ("text", "int", "float"):
                form[fkey] = form.get(fkey, "")[:-1]
            return False
        if len(key) == 1 and key.isprintable():
            if fkind == "int":
                if key.isdigit():
                    cv = form.get(fkey, "")
                    form[fkey] = key if cv == "0" else cv + key
            elif fkind == "float":
                cv = form.get(fkey, "")
                if key.isdigit() or (key == "." and "." not in cv):
                    form[fkey] = cv + key
            elif fkind == "text":
                form[fkey] = form.get(fkey, "") + key
        return False

    # =========================================================================
    # BACnet/IP Suite (Menu, Discovery, Poller/Writer, Device Simulator)
    # =========================================================================

    def _sync_bac_scan_form(self) -> None:
        self.bac_scan_form = {
            "target": self.bac_scan_target,
            "port": str(self.bac_scan_port),
            "timeout": str(self.bac_scan_timeout),
            "low": self.bac_scan_low,
            "high": self.bac_scan_high,
        }

    def _sync_bac_poll_form(self) -> None:
        self.bac_poll_form = {
            "ip": self.bac_poll_ip,
            "port": str(self.bac_poll_port),
            "points": self.bac_poll_points,
            "interval": str(self.bac_poll_interval),
            "count": str(self.bac_poll_count),
            "timeout": str(self.bac_poll_timeout),
        }

    def _sync_bac_sim_form(self) -> None:
        self.bac_sim_form = {
            "bind": self.bac_sim_bind,
            "port": str(self.bac_sim_port),
            "device_id": str(self.bac_sim_dev_id),
            "name": self.bac_sim_name,
            "interval": str(self.bac_sim_interval),
        }

    def _stop_bac_scan(self) -> None:
        if self.bac_scan_cancel:
            self.bac_scan_cancel.set()
        if self.bac_scan_thread and self.bac_scan_thread.is_alive():
            self.bac_scan_thread.join(timeout=1.0)
        with self._lock:
            self.bac_scanning = False

    def _stop_bac_poll(self) -> None:
        if self.bac_poll_cancel:
            self.bac_poll_cancel.set()
        if self.bac_poll_thread and self.bac_poll_thread.is_alive():
            self.bac_poll_thread.join(timeout=1.0)
        with self._lock:
            self.bac_polling = False

    def _stop_bac_sim(self) -> None:
        if self.bac_sim_device:
            try:
                self.bac_sim_device.stop()
            except Exception:
                pass
            self.bac_sim_device = None

    def _bacnet_menu_items(self) -> List[Tuple[str, str, str]]:
        sim_tag = " [RUNNING]" if (self.bac_sim_device and self.bac_sim_device.is_running) else ""
        return [
            ("1", "Device Discovery (Who-Is)", self._tr("Broadcast or Unicast Who-Is -> I-Am + Read Object-List", "Quét Broadcast/Unicast Who-Is -> I-Am + Đọc Object-List")),
            ("2", "Read / Poll / Write Points", self._tr("Poll AI/AO/AV/BI/BO/BV present-value, WriteProperty + Priority & Trend", "Đọc liên tục AI/AO/AV/BI/BO/BV, Ghi Property + Priority & Trend")),
            ("3", f"BACnet Device Simulator{sim_tag}", self._tr("Virtual HVAC/BMS controller on UDP/47808 (Who-Is, Read/Write, Priority)", "Giả lập bộ điều khiển HVAC/BMS UDP/47808 (Who-Is, Đọc/Ghi, Priority)")),
            ("0", "Back to Main Menu", self._tr("Return to Main Menu", "Quay về Menu chính")),
        ]

    def _handle_bacnet_menu_key(self, key: str) -> bool:
        items = self._bacnet_menu_items()
        if key in ("0", "ESC"):
            self.mode = "home_menu"
            return False
        if key == "1":
            self._sync_bac_scan_form()
            self.bac_scan_setup_cursor = 0
            self.bac_scan_origin = "bacnet_menu"
            self.mode = "bacnet_scan_setup"
            return False
        if key == "2":
            self._sync_bac_poll_form()
            self.bac_poll_setup_cursor = 0
            self.bac_poll_origin = "bacnet_menu"
            self.mode = "bacnet_poll_setup"
            return False
        if key == "3":
            if self.bac_sim_device and self.bac_sim_device.is_running:
                self.mode = "bacnet_sim"
            else:
                self._sync_bac_sim_form()
                self.bac_sim_setup_cursor = 0
                self.bac_sim_origin = "bacnet_menu"
                self.mode = "bacnet_sim_setup"
            return False
        if key == "UP":
            self.bac_menu_cursor = (self.bac_menu_cursor - 1) % len(items)
        elif key in ("DOWN", "TAB"):
            self.bac_menu_cursor = (self.bac_menu_cursor + 1) % len(items)
        elif key in ("ENTER", " "):
            return self._handle_bacnet_menu_key(items[self.bac_menu_cursor][0])
        return False

    def _build_bacnet_menu(self, cols: int, rows: int) -> List[str]:
        items = self._bacnet_menu_items()
        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — BACnet/IP Suite (ASHRAE 135 Annex J) {RESET}",
            f"  {DIM}{self._tr('Press [1]..[3] or ↑/↓ + Enter · [0] Back to Main Menu', 'Chọn chức năng [1]..[3] hoặc ↑/↓ + Enter · [0] Quay về Menu chính')}{RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        body: List[str] = ["", f"  {BOLD}{FG_BRIGHT_CYAN}BACnet/IP (UDP/47808) DIAGNOSTICS & SIMULATOR{RESET}", ""]
        for idx, (num, title, desc) in enumerate(items):
            if num == "0":
                body.append("")
            row = f"  [{num}]  {title:<32}  {desc}"
            if idx == self.bac_menu_cursor:
                body.append(f"{REVERSE}{BOLD}{ansi_pad(row, cols)}{RESET}")
            else:
                body.append(f"  {FG_BRIGHT_GREEN if num != '0' else FG_YELLOW}{BOLD}[{num}]{RESET}  {BOLD}{title:<32}{RESET}  {DIM}{desc}{RESET}")
        footer = [
            f"{DIM}{'-' * cols}{RESET}",
            f"{BG_DARK}{FG_BRIGHT_WHITE} {BOLD}[1]{RESET}Who-Is Scan  {BOLD}[2]{RESET}Poll/Write  {BOLD}[3]{RESET}Simulator  {BOLD}[0]{RESET}Main Menu{RESET}",
        ]
        avail = max(4, rows - len(header) - len(footer))
        while len(body) < avail:
            body.append("")
        return header + body[:avail] + footer

    def _bacnet_scan_fields(self) -> List[dict]:
        return [
            {"key": "target", "section": "1. Who-Is Target", "label": "Broadcast / IP", "kind": "text", "hint": "255.255.255.255, subnet .255, or single IP (127.0.0.1)"},
            {"key": "port", "section": "1. Who-Is Target", "label": "UDP Port", "kind": "int", "hint": "Default 47808 (0xBAC0)"},
            {"key": "timeout", "section": "1. Who-Is Target", "label": "Listen Timeout (s)", "kind": "float", "hint": "Seconds to wait for I-Am replies (e.g. 2.0)"},
            {"key": "low", "section": "2. Device ID Range (Optional)", "label": "Low Instance", "kind": "int", "hint": "Leave empty for all devices"},
            {"key": "high", "section": "2. Device ID Range (Optional)", "label": "High Instance", "kind": "int", "hint": "Leave empty for all devices"},
            {"key": "enrich", "section": "2. Device ID Range (Optional)", "label": "Read Device Info", "kind": "choice", "hint": "←/→ YES = query object-name/model/vendor/firmware"},
            {"key": "start", "section": "3. Action", "label": "Start Who-Is Discovery", "kind": "action", "hint": "Press [Enter] or [Space] to scan BACnet/IP devices"},
        ]

    def _cycle_bac_scan_field(self, key: str, step: int) -> None:
        if key == "enrich":
            self.bac_scan_enrich = not self.bac_scan_enrich

    def _start_bac_scan(self) -> None:
        self._stop_bac_scan()
        cancel_ev = threading.Event()
        self.bac_scan_cancel = cancel_ev
        low = int(self.bac_scan_low) if self.bac_scan_low.isdigit() else None
        high = int(self.bac_scan_high) if self.bac_scan_high.isdigit() else None
        with self._lock:
            self.bac_scan_result = BacnetScanResult(target=self.bac_scan_target, port=self.bac_scan_port)
            self.bac_scan_objects = {}
            self.bac_scan_idx = 0
            self.bac_scanning = True

        def _worker() -> None:
            try:
                res = discover_bacnet_devices(
                    target=self.bac_scan_target,
                    port=self.bac_scan_port,
                    timeout_sec=self.bac_scan_timeout,
                    low_limit=low,
                    high_limit=high,
                    enrich=self.bac_scan_enrich,
                    stop_event=cancel_ev,
                )
                with self._lock:
                    self.bac_scan_result = res
                self._set_status(f"BACnet Who-Is done: {res.online_count} device(s) found in {res.elapsed_sec:.2f}s.")
            except Exception as exc:
                self._set_status(f"BACnet scan error: {exc}")
            finally:
                with self._lock:
                    self.bac_scanning = False

        self.bac_scan_thread = threading.Thread(target=_worker, daemon=True)
        self.bac_scan_thread.start()
        self._set_status(f"Sending BACnet Who-Is to {self.bac_scan_target}:{self.bac_scan_port}...")

    def _commit_bac_scan_setup(self) -> bool:
        try:
            self.bac_scan_target = (self.bac_scan_form.get("target") or "255.255.255.255").strip() or "255.255.255.255"
            self.bac_scan_port = max(1, min(65535, int((self.bac_scan_form.get("port") or "47808").strip())))
            self.bac_scan_timeout = max(0.3, float((self.bac_scan_form.get("timeout") or "2.0").strip()))
            self.bac_scan_low = (self.bac_scan_form.get("low") or "").strip()
            self.bac_scan_high = (self.bac_scan_form.get("high") or "").strip()
            self._sync_bac_scan_form()
        except ValueError as exc:
            self._set_status(f"BACnet setup error: {exc}")
            return False
        self.mode = "bacnet_scan"
        self._start_bac_scan()
        return True

    def _handle_bacnet_scan_setup_key(self, key: str) -> bool:
        return self._handle_generic_setup_key(
            key, self._bacnet_scan_fields(), "bac_scan_setup_cursor", self.bac_scan_form,
            self.bac_scan_origin, self._cycle_bac_scan_field, self._commit_bac_scan_setup,
        )

    def _build_bacnet_scan_setup(self, cols: int, rows: int) -> List[str]:
        def _val(k: str) -> str:
            if k == "enrich":
                return "YES (Read Name/Model)" if self.bac_scan_enrich else "NO (I-Am only)"
            if k == "start":
                return ">>> START BACnet WHO-IS SCAN <<<"
            return self.bac_scan_form.get(k, "")
        return self._build_generic_setup("BACnet/IP Discovery Setup", self._bacnet_scan_fields(), self.bac_scan_setup_cursor, _val, cols, rows)

    def _handle_bacnet_scan_key(self, key: str) -> bool:
        if key in ("0", "ESC"):
            self._stop_bac_scan()
            self.mode = "bacnet_menu"
            return False
        if key == "1":
            self._stop_bac_scan()
            self.bac_scan_origin = "bacnet_scan"
            self._sync_bac_scan_form()
            self.mode = "bacnet_scan_setup"
            return False
        if key == "2":
            self._start_bac_scan()
            return False
        if key == "3":
            self._stop_bac_scan()
            self._set_status("Stopped BACnet discovery.")
            return False
        with self._lock:
            devs = list(self.bac_scan_result.devices) if self.bac_scan_result else []
        if key == "4" and devs and 0 <= self.bac_scan_idx < len(devs):
            dev = devs[self.bac_scan_idx]
            self._set_status(f"Reading object-list from Device {dev.device_id} ({dev.target})...")
            pts, err = bacnet_read_object_list(dev.ip, dev.device_id, port=dev.port, timeout_sec=1.5)
            if err:
                self._set_status(f"Object-list error: {err}")
            else:
                with self._lock:
                    self.bac_scan_objects[dev.device_id] = pts
                self._set_status(f"Loaded {len(pts)} object(s) from Device {dev.device_id}.")
            return False
        if key in ("5", "ENTER") and devs and 0 <= self.bac_scan_idx < len(devs):
            dev = devs[self.bac_scan_idx]
            self.bac_poll_ip = dev.ip
            self.bac_poll_port = dev.port
            pts = self.bac_scan_objects.get(dev.device_id) or []
            non_dev = [p.key for p in pts if p.object_type != 8][:6]
            if non_dev:
                self.bac_poll_points = ", ".join(non_dev)
            self._sync_bac_poll_form()
            self.bac_poll_origin = "bacnet_scan"
            self.mode = "bacnet_poll_setup"
            return False
        if key == "9" and self.bac_scan_result:
            self.export_source = "bacnet_scan"
            self.mode = "export"
            return False
        if key == "UP" and self.bac_scan_idx > 0:
            self.bac_scan_idx -= 1
            self.bac_scan_detail_scroll = 0
        elif key == "DOWN" and devs and self.bac_scan_idx < len(devs) - 1:
            self.bac_scan_idx += 1
            self.bac_scan_detail_scroll = 0
        elif key == "PGDN":
            self.bac_scan_detail_scroll += 4
        elif key == "PGUP":
            self.bac_scan_detail_scroll = max(0, self.bac_scan_detail_scroll - 4)
        return False

    def _build_bacnet_scan_view(self, cols: int, rows: int) -> List[str]:
        with self._lock:
            res = self.bac_scan_result
            devs = list(res.devices) if res else []
            scanning = self.bac_scanning
            objs_map = dict(self.bac_scan_objects)
        st = f"{FG_YELLOW}SCANNING...{RESET}" if scanning else f"{FG_GREEN}DONE ({len(devs)} found){RESET}"
        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — BACnet/IP Discovered Devices {RESET}  "
            f"{FG_CYAN}Target:{RESET} {self.bac_scan_target}:{self.bac_scan_port}  {st}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓ Select  |  [4] Read Object-List  |  [5]/[Enter] Open Point Poller  |  [9] Export{RESET}"
        )
        keys = f"{BOLD}[1]{RESET}Setup  {BOLD}[2]{RESET}Rescan  {BOLD}[3]{RESET}Stop  {BOLD}[4]{RESET}Objects  {BOLD}[5]{RESET}Poll  {BOLD}[9]{RESET}Export  {BOLD}[0]{RESET}Menu"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        if devs:
            self.bac_scan_idx = max(0, min(self.bac_scan_idx, len(devs) - 1))
        sel = devs[self.bac_scan_idx] if devs else None

        left_w = max(48, int(cols * 0.55)) if cols >= 100 else cols
        left = [f"{BOLD}{FG_CYAN}  {'DEV ID':<8} {'IP:PORT':<22} {'NAME':<18} {'VENDOR'}{RESET}"]
        if not devs:
            left.append(f"  {DIM}{'Waiting for BACnet I-Am replies...' if scanning else 'No BACnet/IP devices found. Press [2] Rescan or start [3] Simulator.'}{RESET}")
        else:
            for idx, d in enumerate(devs[: max(1, body_rows - 1)]):
                mk = ">" if idx == self.bac_scan_idx else " "
                row = f"{mk} {d.device_id:<8} {d.target:<22} {(d.object_name or '-')[:18]:<18} {d.vendor_name}"
                left.append(f"{REVERSE}{BOLD}{ansi_pad(row, left_w)}{RESET}" if idx == self.bac_scan_idx else f"{FG_BRIGHT_GREEN}{row}{RESET}")
        while len(left) < body_rows:
            left.append("")

        if cols >= 100:
            right_w = cols - left_w - 3
            doc: List[str] = []
            if not sel:
                doc = [f"{BOLD}{FG_CYAN}BACnet Device Inspector{RESET}", f"{DIM}Select a device and press [4] to browse its Object-List.{RESET}"]
            else:
                doc = [
                    f"{BOLD}{FG_BRIGHT_CYAN}DEVICE {sel.device_id} ({sel.target}){RESET}",
                    f"{FG_CYAN}Name:{RESET} {sel.object_name or '-'}   {FG_CYAN}Model:{RESET} {sel.model_name or '-'}",
                    f"{FG_CYAN}Vendor:{RESET} {sel.vendor_name} ({sel.vendor_id})   {FG_CYAN}FW:{RESET} {sel.firmware or '-'}",
                    f"{FG_CYAN}Max APDU:{RESET} {sel.max_apdu}   {FG_CYAN}RTT:{RESET} {sel.rtt_ms or '-'} ms",
                    "",
                ]
                pts = objs_map.get(sel.device_id)
                if pts is None:
                    doc.append(f"{DIM}Press [4] to read Device Object-List & Present-Values.{RESET}")
                else:
                    doc.append(f"{BOLD}{FG_BRIGHT_YELLOW}Objects ({len(pts)}):{RESET}")
                    for p in pts:
                        doc.append(f"  {FG_CYAN}{p.key:<8}{RESET} {p.object_name:<20} {FG_BRIGHT_GREEN}{p.present_value}{RESET} {DIM}{p.units}{RESET}")
            view_r = doc[self.bac_scan_detail_scroll : self.bac_scan_detail_scroll + body_rows]
            while len(view_r) < body_rows:
                view_r.append("")
            body = [f"{ansi_pad(left[i], left_w)} {DIM}|{RESET} {ansi_pad(view_r[i], right_w)}" for i in range(body_rows)]
        else:
            body = [ansi_truncate(ln, cols) for ln in left[:body_rows]]
        return header + body + footer

    def _bacnet_poll_fields(self) -> List[dict]:
        return [
            {"key": "ip", "section": "1. Target Device", "label": "Device IP", "kind": "text", "hint": "BACnet/IP controller IP (e.g. 127.0.0.1)"},
            {"key": "port", "section": "1. Target Device", "label": "UDP Port", "kind": "int", "hint": "Default 47808"},
            {"key": "points", "section": "2. Points (Object:Inst)", "label": "Points List", "kind": "text", "hint": "Comma-separated: AI:0, AI:1, AV:0, BI:0"},
            {"key": "interval", "section": "3. Polling", "label": "Interval (s)", "kind": "float", "hint": "Seconds between polls (e.g. 1.0)"},
            {"key": "count", "section": "3. Polling", "label": "Cycles (0=Cont)", "kind": "int", "hint": "0 = continuous polling"},
            {"key": "timeout", "section": "3. Polling", "label": "Timeout (s)", "kind": "float", "hint": "Per-read UDP timeout"},
            {"key": "start", "section": "4. Action", "label": "Start BACnet Polling", "kind": "action", "hint": "Press [Enter] or [Space] to poll"},
        ]

    def _start_bac_poll(self) -> None:
        self._stop_bac_poll()
        cancel_ev = threading.Event()
        self.bac_poll_cancel = cancel_ev
        with self._lock:
            self.bac_poll_result = BacnetPollResult(ip=self.bac_poll_ip, port=self.bac_poll_port, points_spec=self.bac_poll_points, count=self.bac_poll_count, interval_sec=self.bac_poll_interval)
            self.bac_poll_idx = 0
            self.bac_polling = True

        def _on_sample(s: BacnetPollSample) -> None:
            with self._lock:
                if self.bac_poll_result:
                    self.bac_poll_result.samples.append(s)
                    self.bac_poll_idx = len(self.bac_poll_result.samples) - 1
            self._feed_trend_bacnet_sample(s)

        def _worker() -> None:
            try:
                poll_bacnet_points(
                    ip=self.bac_poll_ip,
                    points_spec=self.bac_poll_points,
                    port=self.bac_poll_port,
                    interval_sec=self.bac_poll_interval,
                    count=self.bac_poll_count,
                    timeout_sec=self.bac_poll_timeout,
                    stop_event=cancel_ev,
                    on_sample=_on_sample,
                )
            except Exception as exc:
                self._set_status(f"BACnet poll error: {exc}")
            finally:
                with self._lock:
                    self.bac_polling = False

        self.bac_poll_thread = threading.Thread(target=_worker, daemon=True)
        self.bac_poll_thread.start()
        self._set_status(f"Polling BACnet {self.bac_poll_ip}:{self.bac_poll_port} [{self.bac_poll_points}]...")

    def _commit_bac_poll_setup(self) -> bool:
        try:
            self.bac_poll_ip = (self.bac_poll_form.get("ip") or "127.0.0.1").strip()
            self.bac_poll_port = max(1, min(65535, int((self.bac_poll_form.get("port") or "47808").strip())))
            self.bac_poll_points = (self.bac_poll_form.get("points") or "AI:0, AV:0").strip()
            self.bac_poll_interval = max(0.1, float((self.bac_poll_form.get("interval") or "1.0").strip()))
            self.bac_poll_count = max(0, int((self.bac_poll_form.get("count") or "0").strip()))
            self.bac_poll_timeout = max(0.2, float((self.bac_poll_form.get("timeout") or "1.5").strip()))
            self._sync_bac_poll_form()
        except ValueError as exc:
            self._set_status(f"BACnet poll setup error: {exc}")
            return False
        self.mode = "bacnet_poll"
        self._start_bac_poll()
        return True

    def _handle_bacnet_poll_setup_key(self, key: str) -> bool:
        return self._handle_generic_setup_key(
            key, self._bacnet_poll_fields(), "bac_poll_setup_cursor", self.bac_poll_form,
            self.bac_poll_origin, lambda _k, _s: None, self._commit_bac_poll_setup,
        )

    def _build_bacnet_poll_setup(self, cols: int, rows: int) -> List[str]:
        return self._build_generic_setup(
            "BACnet/IP Poller Setup", self._bacnet_poll_fields(), self.bac_poll_setup_cursor,
            lambda k: ">>> START BACnet POLLER <<<" if k == "start" else self.bac_poll_form.get(k, ""), cols, rows,
        )

    def _handle_bacnet_poll_key(self, key: str) -> bool:
        if self.bac_poll_prompt:
            if key == "ESC":
                self.bac_poll_prompt = False
                self.bac_poll_prompt_buf = ""
                return False
            if key == "ENTER":
                raw = self.bac_poll_prompt_buf.strip()
                self.bac_poll_prompt = False
                self.bac_poll_prompt_buf = ""
                if raw and "=" in raw:
                    try:
                        left, right = raw.split("=", 1)
                        prio: Optional[int] = None
                        if "@" in right:
                            val_s, p_s = right.split("@", 1)
                            prio = int(p_s.strip())
                        else:
                            val_s = right
                        ot, inst = bacnet_parse_object_ref(left.strip())
                        ok, err, rtt = bacnet_write_property(self.bac_poll_ip, ot, inst, val_s.strip(), priority=prio, port=self.bac_poll_port)
                        self._set_status(f"WriteProperty {left.strip()}={val_s.strip()} -> {'OK' if ok else err} ({rtt:.1f}ms)")
                    except Exception as exc:
                        self._set_status(f"WriteProperty error: {exc}")
                return False
            if key == "BACKSPACE":
                self.bac_poll_prompt_buf = self.bac_poll_prompt_buf[:-1]
            elif len(key) == 1 and key.isprintable():
                self.bac_poll_prompt_buf += key
            return False

        if key in ("0", "ESC"):
            self._stop_bac_poll()
            self.mode = "bacnet_menu"
            return False
        if key == "1":
            self._stop_bac_poll()
            self.bac_poll_origin = "bacnet_poll"
            self._sync_bac_poll_form()
            self.mode = "bacnet_poll_setup"
            return False
        if key == "2":
            self._start_bac_poll()
            return False
        if key == "3":
            self._stop_bac_poll()
            self._set_status("Stopped BACnet polling.")
            return False
        if key == "4":
            self.bac_poll_prompt = True
            self.bac_poll_prompt_buf = "AV:0=25.0@8"
            return False
        if key == "7":
            self._open_trend_view("bacnet")
            return False
        if key == "9" and self.bac_poll_result:
            self.export_source = "bacnet_poll"
            self.mode = "export"
            return False
        with self._lock:
            n = len(self.bac_poll_result.samples) if self.bac_poll_result else 0
        if key == "UP" and self.bac_poll_idx > 0:
            self.bac_poll_idx -= 1
        elif key == "DOWN" and n and self.bac_poll_idx < n - 1:
            self.bac_poll_idx += 1
        return False

    def _build_bacnet_poll_view(self, cols: int, rows: int) -> List[str]:
        with self._lock:
            res = self.bac_poll_result
            samples = list(res.samples) if res else []
            polling = self.bac_polling
        st = f"{FG_YELLOW}POLLING{RESET}" if polling else f"{FG_GREEN}IDLE{RESET}"
        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — BACnet/IP Poller & Writer {RESET}  "
            f"{FG_CYAN}{self.bac_poll_ip}:{self.bac_poll_port}{RESET}  {st}",
            f"  {FG_CYAN}Points:{RESET} {self.bac_poll_points}   {FG_BRIGHT_GREEN}Samples:{RESET} {len(samples)}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        if self.bac_poll_prompt:
            msg_line = f"{BG_DARK}{FG_BRIGHT_YELLOW} WriteProperty (OBJ:INST=VAL[@PRIO], use 'null' to relinquish): {self.bac_poll_prompt_buf}_ {RESET}"
        elif self.status_message and (time.monotonic() - self.status_ts) < 10.0:
            msg_line = f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
        else:
            msg_line = f"{DIM}[4] WriteProperty (e.g. AV:0=25.5@8 or AV:0=null@8)  |  [7] Live Trend + CSV  |  [9] Export{RESET}"
        keys = f"{BOLD}[1]{RESET}Setup {BOLD}[2]{RESET}Start {BOLD}[3]{RESET}Stop {BOLD}[4]{RESET}Write {BOLD}[7]{RESET}Trend {BOLD}[9]{RESET}Export {BOLD}[0]{RESET}Menu"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        lines = [f"{BOLD}{FG_CYAN}  {'#':<5} {'TIME':<12} {'OK':<4} {'RTT':>7}  {'PRESENT VALUES'}{RESET}"]
        show = samples[-(body_rows - 1) :] if samples else []
        if not show:
            lines.append(f"  {DIM}Waiting for BACnet ReadProperty samples...{RESET}")
        else:
            for s in reversed(show):
                vals = ", ".join(f"{k}={v}" for k, v in s.values.items()) if s.values else (s.error or "-")
                col = FG_BRIGHT_GREEN if s.ok else FG_RED
                lines.append(f"  {col}#{s.seq:<4} {s.timestamp:<12} {'OK' if s.ok else 'ERR':<4} {(s.rtt_ms or 0):>6.1f}ms  {vals}{RESET}")
        while len(lines) < body_rows:
            lines.append("")
        return header + [ansi_truncate(x, cols) for x in lines[:body_rows]] + footer

    def _bacnet_sim_fields(self) -> List[dict]:
        return [
            {"key": "bind", "section": "1. Virtual Controller", "label": "Bind IP", "kind": "text", "hint": "0.0.0.0 (all NICs) or 127.0.0.1"},
            {"key": "port", "section": "1. Virtual Controller", "label": "UDP Port", "kind": "int", "hint": "Default 47808 (0xBAC0)"},
            {"key": "device_id", "section": "1. Virtual Controller", "label": "Device Instance", "kind": "int", "hint": "Unique BACnet Device ID (e.g. 1234)"},
            {"key": "name", "section": "1. Virtual Controller", "label": "Device Name", "kind": "text", "hint": "Object-Name reported in ReadProperty"},
            {"key": "pattern", "section": "2. Waveform", "label": "Value Pattern", "kind": "choice", "hint": "←/→ static / sine / increment / random"},
            {"key": "interval", "section": "2. Waveform", "label": "Update Tick (s)", "kind": "float", "hint": "Seconds between waveform updates"},
            {"key": "start", "section": "3. Action", "label": "Start BACnet Simulator", "kind": "action", "hint": "Press [Enter] or [Space] to start"},
        ]

    def _cycle_bac_sim_field(self, key: str, step: int) -> None:
        if key == "pattern":
            idx = (BACNET_SIM_PATTERNS.index(self.bac_sim_pattern) + step) % len(BACNET_SIM_PATTERNS)
            self.bac_sim_pattern = BACNET_SIM_PATTERNS[idx]

    def _start_bac_sim(self) -> bool:
        self._stop_bac_sim()
        try:
            sim = BacnetSimDevice(
                bind_host=self.bac_sim_bind,
                port=self.bac_sim_port,
                device_id=self.bac_sim_dev_id,
                device_name=self.bac_sim_name,
                pattern=self.bac_sim_pattern,
                update_interval_sec=self.bac_sim_interval,
            )
            sim.start()
            self.bac_sim_device = sim
            self.bac_sim_port = sim.bound_port
            self._set_status(f"BACnet Simulator running: Device {sim.device_id} on UDP {sim.bind_host}:{sim.bound_port}")
            return True
        except Exception as exc:
            self._set_status(f"BACnet Sim start error: {exc}")
            return False

    def _commit_bac_sim_setup(self) -> bool:
        try:
            self.bac_sim_bind = (self.bac_sim_form.get("bind") or "0.0.0.0").strip()
            self.bac_sim_port = max(0, min(65535, int((self.bac_sim_form.get("port") or "47808").strip())))
            self.bac_sim_dev_id = max(0, min(4194302, int((self.bac_sim_form.get("device_id") or "1234").strip())))
            self.bac_sim_name = (self.bac_sim_form.get("name") or "GBScanner-HVAC-Sim").strip()
            self.bac_sim_interval = max(0.2, float((self.bac_sim_form.get("interval") or "0.8").strip()))
            self._sync_bac_sim_form()
        except ValueError as exc:
            self._set_status(f"BACnet Sim setup error: {exc}")
            return False
        if not self._start_bac_sim():
            return False
        self.mode = "bacnet_sim"
        return True

    def _handle_bacnet_sim_setup_key(self, key: str) -> bool:
        return self._handle_generic_setup_key(
            key, self._bacnet_sim_fields(), "bac_sim_setup_cursor", self.bac_sim_form,
            self.bac_sim_origin, self._cycle_bac_sim_field, self._commit_bac_sim_setup,
        )

    def _build_bacnet_sim_setup(self, cols: int, rows: int) -> List[str]:
        def _val(k: str) -> str:
            if k == "pattern":
                return self.bac_sim_pattern.upper()
            if k == "start":
                return ">>> START BACnet SIMULATOR <<<"
            return self.bac_sim_form.get(k, "")
        return self._build_generic_setup("BACnet/IP Device Simulator Setup", self._bacnet_sim_fields(), self.bac_sim_setup_cursor, _val, cols, rows)

    def _handle_bacnet_sim_key(self, key: str) -> bool:
        pts = self.bac_sim_device.get_points_snapshot() if self.bac_sim_device else []
        if self.bac_sim_prompt:
            if key == "ESC":
                self.bac_sim_prompt = False
                self.bac_sim_prompt_buf = ""
                return False
            if key == "ENTER":
                raw = self.bac_sim_prompt_buf.strip()
                self.bac_sim_prompt = False
                self.bac_sim_prompt_buf = ""
                if self.bac_sim_device and pts and 0 <= self.bac_sim_pt_idx < len(pts) and raw:
                    pt = pts[self.bac_sim_pt_idx]
                    self.bac_sim_device.set_point_value(pt["key"], raw)
                    self._set_status(f"Updated {pt['key']} ({pt['name']}) = {raw}")
                return False
            if key == "BACKSPACE":
                self.bac_sim_prompt_buf = self.bac_sim_prompt_buf[:-1]
            elif len(key) == 1 and key.isprintable():
                self.bac_sim_prompt_buf += key
            return False

        if key in ("0", "ESC"):
            self.mode = "bacnet_menu"
            return False
        if key == "1":
            self.bac_sim_origin = "bacnet_sim"
            self._sync_bac_sim_form()
            self.mode = "bacnet_sim_setup"
            return False
        if key == "2":
            self._start_bac_sim()
            return False
        if key == "3":
            self._stop_bac_sim()
            self._set_status("Stopped BACnet Simulator.")
            return False
        if key == "4" and self.bac_sim_device:
            idx = (BACNET_SIM_PATTERNS.index(self.bac_sim_pattern) + 1) % len(BACNET_SIM_PATTERNS)
            self.bac_sim_pattern = BACNET_SIM_PATTERNS[idx]
            self.bac_sim_device.set_pattern(self.bac_sim_pattern)
            self._set_status(f"BACnet Sim pattern -> {self.bac_sim_pattern.upper()}")
            return False
        if key in ("5", "ENTER") and self.bac_sim_device and pts:
            self.bac_sim_prompt = True
            self.bac_sim_prompt_buf = str(pts[self.bac_sim_pt_idx]["value"])
            return False
        if key == "7":
            self._open_trend_view("bacnet_sim")
            return False
        if key == "UP" and self.bac_sim_pt_idx > 0:
            self.bac_sim_pt_idx -= 1
        elif key == "DOWN" and pts and self.bac_sim_pt_idx < len(pts) - 1:
            self.bac_sim_pt_idx += 1
        return False

    def _build_bacnet_sim_view(self, cols: int, rows: int) -> List[str]:
        sim = self.bac_sim_device
        st = sim.get_stats() if sim else {"running": False, "points": [], "requests": 0, "who_is": 0, "reads": 0, "writes": 0}
        pts = st["points"]
        logs = sim.get_recent_logs(20) if sim else []
        run_lbl = f"{FG_BRIGHT_GREEN}RUNNING{RESET}" if st["running"] else f"{FG_RED}STOPPED{RESET}"
        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — BACnet/IP Device Simulator {RESET}  "
            f"Dev {self.bac_sim_dev_id} @ {self.bac_sim_bind}:{self.bac_sim_port}  {run_lbl}",
            f"  {FG_CYAN}Pattern:{RESET} {self.bac_sim_pattern.upper()}  {FG_CYAN}Who-Is:{RESET} {st['who_is']}  "
            f"{FG_CYAN}Reads:{RESET} {st['reads']}  {FG_CYAN}Writes:{RESET} {st['writes']}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        if self.bac_sim_prompt and pts:
            msg_line = f"{BG_DARK}{FG_BRIGHT_YELLOW} Set {pts[self.bac_sim_pt_idx]['key']} value: {self.bac_sim_prompt_buf}_ [Enter] Apply {RESET}"
        elif self.status_message and (time.monotonic() - self.status_ts) < 10.0:
            msg_line = f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
        else:
            msg_line = f"{DIM}↑/↓ Select Point  |  [4] Cycle Pattern  |  [5]/[Enter] Edit Value  |  [7] Live Trend{RESET}"
        keys = f"{BOLD}[1]{RESET}Setup {BOLD}[2]{RESET}Start {BOLD}[3]{RESET}Stop {BOLD}[4]{RESET}Pattern {BOLD}[5]{RESET}Edit {BOLD}[7]{RESET}Trend {BOLD}[0]{RESET}Menu"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        if pts:
            self.bac_sim_pt_idx = max(0, min(self.bac_sim_pt_idx, len(pts) - 1))
        left_w = max(50, int(cols * 0.56)) if cols >= 100 else cols
        left = [f"{BOLD}{FG_CYAN}  {'POINT':<8} {'NAME':<20} {'VALUE':>10} {'UNIT':<6} {'WR/PRIO'}{RESET}"]
        for idx, p in enumerate(pts):
            mk = ">" if idx == self.bac_sim_pt_idx else " "
            wr = f"W(P{p['active_priority']})" if p["active_priority"] else ("W" if p["writable"] else "RO")
            row = f"{mk} {p['key']:<8} {p['name']:<20} {str(p['value']):>10} {p['units']:<6} {wr}"
            left.append(f"{REVERSE}{BOLD}{ansi_pad(row, left_w)}{RESET}" if idx == self.bac_sim_pt_idx else f"{FG_BRIGHT_WHITE}{row}{RESET}")
        while len(left) < body_rows:
            left.append("")

        if cols >= 100:
            right_w = cols - left_w - 3
            right = [f"{BOLD}{FG_CYAN}Recent BACnet Requests:{RESET}"]
            for lg in reversed(logs[-(body_rows - 1) :]):
                c = FG_BRIGHT_GREEN if lg["ok"] else FG_RED
                right.append(f"{c}{lg['timestamp']} {lg['service']:<12} {lg['detail']}{RESET}")
            while len(right) < body_rows:
                right.append("")
            body = [f"{ansi_pad(left[i], left_w)} {DIM}|{RESET} {ansi_pad(right[i], right_w)}" for i in range(body_rows)]
        else:
            body = [ansi_truncate(x, cols) for x in left[:body_rows]]
        return header + body + footer

    # =========================================================================
    # EtherNet/IP (ODVA CIP) Suite (Menu, Discovery, Poller/Writer, Simulator)
    # =========================================================================

    def _sync_eip_scan_form(self) -> None:
        self.eip_scan_form = {
            "target": self.eip_scan_target,
            "port": str(self.eip_scan_port),
            "timeout": str(self.eip_scan_timeout),
        }

    def _sync_eip_poll_form(self) -> None:
        self.eip_poll_form = {
            "ip": self.eip_poll_ip,
            "port": str(self.eip_poll_port),
            "targets": self.eip_poll_targets,
            "slot": self.eip_poll_slot,
            "interval": str(self.eip_poll_interval),
            "count": str(self.eip_poll_count),
            "timeout": str(self.eip_poll_timeout),
        }

    def _sync_eip_sim_form(self) -> None:
        self.eip_sim_form = {
            "bind": self.eip_sim_bind,
            "port": str(self.eip_sim_port),
            "name": self.eip_sim_name,
            "interval": str(self.eip_sim_interval),
        }

    def _stop_eip_scan(self) -> None:
        if self.eip_scan_cancel:
            self.eip_scan_cancel.set()
        if self.eip_scan_thread and self.eip_scan_thread.is_alive():
            self.eip_scan_thread.join(timeout=1.0)
        with self._lock:
            self.eip_scanning = False

    def _stop_eip_poll(self) -> None:
        if self.eip_poll_cancel:
            self.eip_poll_cancel.set()
        if self.eip_poll_thread and self.eip_poll_thread.is_alive():
            self.eip_poll_thread.join(timeout=1.0)
        with self._lock:
            self.eip_polling = False

    def _stop_eip_sim(self) -> None:
        if self.eip_sim_device:
            try:
                self.eip_sim_device.stop()
            except Exception:
                pass
            self.eip_sim_device = None

    def _eip_menu_items(self) -> List[Tuple[str, str, str]]:
        sim_tag = " [RUNNING]" if (self.eip_sim_device and self.eip_sim_device.is_running) else ""
        return [
            ("1", "Device Discovery (ListIdentity)", self._tr("Broadcast/Unicast UDP 44818 ListIdentity -> Vendor, Product, Serial", "Quét UDP 44818 ListIdentity -> Hãng, Sản phẩm, Serial, Revision")),
            ("2", "Tag / CIP Poller & Write", self._tr("Poll Logix Tags or CIP Class/Inst/Attr over TCP 44818 + Write & Trend", "Đọc Tag Logix hoặc CIP Class/Inst/Attr qua TCP 44818 + Ghi & Trend")),
            ("3", f"EtherNet/IP PLC Simulator{sim_tag}", self._tr("Dual UDP+TCP 44818 virtual PLC (ListIdentity, CIP Assembly, Logix Tags)", "Giả lập PLC ảo UDP+TCP 44818 (ListIdentity, CIP Assembly, Logix Tags)")),
            ("0", "Back to Main Menu", self._tr("Return to Main Menu", "Quay về Menu chính")),
        ]

    def _handle_eip_menu_key(self, key: str) -> bool:
        items = self._eip_menu_items()
        if key in ("0", "ESC"):
            self.mode = "home_menu"
            return False
        if key == "1":
            self._sync_eip_scan_form()
            self.eip_scan_setup_cursor = 0
            self.eip_scan_origin = "eip_menu"
            self.mode = "eip_scan_setup"
            return False
        if key == "2":
            self._sync_eip_poll_form()
            self.eip_poll_setup_cursor = 0
            self.eip_poll_origin = "eip_menu"
            self.mode = "eip_poll_setup"
            return False
        if key == "3":
            if self.eip_sim_device and self.eip_sim_device.is_running:
                self.mode = "eip_sim"
            else:
                self._sync_eip_sim_form()
                self.eip_sim_setup_cursor = 0
                self.eip_sim_origin = "eip_menu"
                self.mode = "eip_sim_setup"
            return False
        if key == "UP":
            self.eip_menu_cursor = (self.eip_menu_cursor - 1) % len(items)
        elif key in ("DOWN", "TAB"):
            self.eip_menu_cursor = (self.eip_menu_cursor + 1) % len(items)
        elif key in ("ENTER", " "):
            return self._handle_eip_menu_key(items[self.eip_menu_cursor][0])
        return False

    def _build_eip_menu(self, cols: int, rows: int) -> List[str]:
        items = self._eip_menu_items()
        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — EtherNet/IP Suite (ODVA CIP) {RESET}",
            f"  {DIM}{self._tr('Press [1]..[3] or ↑/↓ + Enter · [0] Back to Main Menu', 'Chọn chức năng [1]..[3] hoặc ↑/↓ + Enter · [0] Quay về Menu chính')}{RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        body: List[str] = ["", f"  {BOLD}{FG_BRIGHT_CYAN}ETHERNET/IP (TCP/UDP 44818) DIAGNOSTICS & PLC SIMULATOR{RESET}", ""]
        for idx, (num, title, desc) in enumerate(items):
            if num == "0":
                body.append("")
            row = f"  [{num}]  {title:<32}  {desc}"
            if idx == self.eip_menu_cursor:
                body.append(f"{REVERSE}{BOLD}{ansi_pad(row, cols)}{RESET}")
            else:
                body.append(f"  {FG_BRIGHT_GREEN if num != '0' else FG_YELLOW}{BOLD}[{num}]{RESET}  {BOLD}{title:<32}{RESET}  {DIM}{desc}{RESET}")
        footer = [
            f"{DIM}{'-' * cols}{RESET}",
            f"{BG_DARK}{FG_BRIGHT_WHITE} {BOLD}[1]{RESET}ListIdentity  {BOLD}[2]{RESET}Tag/CIP Poll  {BOLD}[3]{RESET}PLC Simulator  {BOLD}[0]{RESET}Main Menu{RESET}",
        ]
        avail = max(4, rows - len(header) - len(footer))
        while len(body) < avail:
            body.append("")
        return header + body[:avail] + footer

    def _eip_scan_fields(self) -> List[dict]:
        return [
            {"key": "target", "section": "1. ListIdentity Target", "label": "Broadcast / IP", "kind": "text", "hint": "255.255.255.255, subnet .255, or IP (127.0.0.1)"},
            {"key": "port", "section": "1. ListIdentity Target", "label": "UDP Port", "kind": "int", "hint": "Default 44818 (0xAF12)"},
            {"key": "timeout", "section": "1. ListIdentity Target", "label": "Listen Timeout (s)", "kind": "float", "hint": "Seconds to collect ListIdentity replies"},
            {"key": "start", "section": "2. Action", "label": "Start ListIdentity Scan", "kind": "action", "hint": "Press [Enter] or [Space] to discover PLCs"},
        ]

    def _start_eip_scan(self) -> None:
        self._stop_eip_scan()
        cancel_ev = threading.Event()
        self.eip_scan_cancel = cancel_ev
        with self._lock:
            self.eip_scan_result = EipScanResult(target=self.eip_scan_target, port=self.eip_scan_port)
            self.eip_scan_idx = 0
            self.eip_scanning = True

        def _worker() -> None:
            try:
                res = discover_eip_devices(
                    target=self.eip_scan_target,
                    port=self.eip_scan_port,
                    timeout_sec=self.eip_scan_timeout,
                    stop_event=cancel_ev,
                )
                with self._lock:
                    self.eip_scan_result = res
                self._set_status(f"EtherNet/IP ListIdentity done: {res.online_count} device(s) in {res.elapsed_sec:.2f}s.")
            except Exception as exc:
                self._set_status(f"EtherNet/IP scan error: {exc}")
            finally:
                with self._lock:
                    self.eip_scanning = False

        self.eip_scan_thread = threading.Thread(target=_worker, daemon=True)
        self.eip_scan_thread.start()
        self._set_status(f"Sending EtherNet/IP ListIdentity to {self.eip_scan_target}:{self.eip_scan_port}...")

    def _commit_eip_scan_setup(self) -> bool:
        try:
            self.eip_scan_target = (self.eip_scan_form.get("target") or "255.255.255.255").strip() or "255.255.255.255"
            self.eip_scan_port = max(1, min(65535, int((self.eip_scan_form.get("port") or "44818").strip())))
            self.eip_scan_timeout = max(0.3, float((self.eip_scan_form.get("timeout") or "2.0").strip()))
            self._sync_eip_scan_form()
        except ValueError as exc:
            self._set_status(f"EtherNet/IP scan setup error: {exc}")
            return False
        self.mode = "eip_scan"
        self._start_eip_scan()
        return True

    def _handle_eip_scan_setup_key(self, key: str) -> bool:
        return self._handle_generic_setup_key(
            key, self._eip_scan_fields(), "eip_scan_setup_cursor", self.eip_scan_form,
            self.eip_scan_origin, lambda _k, _s: None, self._commit_eip_scan_setup,
        )

    def _build_eip_scan_setup(self, cols: int, rows: int) -> List[str]:
        return self._build_generic_setup(
            "EtherNet/IP Discovery Setup", self._eip_scan_fields(), self.eip_scan_setup_cursor,
            lambda k: ">>> START ETHERNET/IP LISTIDENTITY <<<" if k == "start" else self.eip_scan_form.get(k, ""), cols, rows,
        )

    def _handle_eip_scan_key(self, key: str) -> bool:
        if key in ("0", "ESC"):
            self._stop_eip_scan()
            self.mode = "eip_menu"
            return False
        if key == "1":
            self._stop_eip_scan()
            self.eip_scan_origin = "eip_scan"
            self._sync_eip_scan_form()
            self.mode = "eip_scan_setup"
            return False
        if key == "2":
            self._start_eip_scan()
            return False
        if key == "3":
            self._stop_eip_scan()
            self._set_status("Stopped EtherNet/IP discovery.")
            return False
        with self._lock:
            devs = list(self.eip_scan_result.devices) if self.eip_scan_result else []
        if key in ("4", "ENTER") and devs and 0 <= self.eip_scan_idx < len(devs):
            dev = devs[self.eip_scan_idx]
            self.eip_poll_ip = dev.ip
            self.eip_poll_port = dev.port
            self._sync_eip_poll_form()
            self.eip_poll_origin = "eip_scan"
            self.mode = "eip_poll_setup"
            return False
        if key == "9" and self.eip_scan_result:
            self.export_source = "eip_scan"
            self.mode = "export"
            return False
        if key == "UP" and self.eip_scan_idx > 0:
            self.eip_scan_idx -= 1
        elif key == "DOWN" and devs and self.eip_scan_idx < len(devs) - 1:
            self.eip_scan_idx += 1
        return False

    def _build_eip_scan_view(self, cols: int, rows: int) -> List[str]:
        with self._lock:
            res = self.eip_scan_result
            devs = list(res.devices) if res else []
            scanning = self.eip_scanning
        st = f"{FG_YELLOW}SCANNING...{RESET}" if scanning else f"{FG_GREEN}DONE ({len(devs)} found){RESET}"
        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — EtherNet/IP Discovered Devices {RESET}  "
            f"{FG_CYAN}Target:{RESET} {self.eip_scan_target}:{self.eip_scan_port}  {st}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}↑/↓ Select Device  |  [4]/[Enter] Open Tag/CIP Poller  |  [9] Export{RESET}"
        )
        keys = f"{BOLD}[1]{RESET}Setup  {BOLD}[2]{RESET}Rescan  {BOLD}[3]{RESET}Stop  {BOLD}[4]{RESET}Poll Tags  {BOLD}[9]{RESET}Export  {BOLD}[0]{RESET}Menu"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        if devs:
            self.eip_scan_idx = max(0, min(self.eip_scan_idx, len(devs) - 1))
        lines = [f"{BOLD}{FG_CYAN}  {'IP:PORT':<22} {'PRODUCT':<22} {'VENDOR':<24} {'REV':<6} {'SERIAL'}{RESET}"]
        if not devs:
            lines.append(f"  {DIM}{'Waiting for ListIdentity replies...' if scanning else 'No EtherNet/IP devices found. Press [2] Rescan or start [3] Simulator.'}{RESET}")
        else:
            for idx, d in enumerate(devs[: max(1, body_rows - 1)]):
                mk = ">" if idx == self.eip_scan_idx else " "
                row = f"{mk} {d.target:<22} {(d.product_name or '-')[:22]:<22} {d.vendor_name[:24]:<24} {d.revision:<6} {d.serial_hex}"
                lines.append(f"{REVERSE}{BOLD}{ansi_pad(row, cols)}{RESET}" if idx == self.eip_scan_idx else f"{FG_BRIGHT_GREEN}{row}{RESET}")
        while len(lines) < body_rows:
            lines.append("")
        return header + [ansi_truncate(x, cols) for x in lines[:body_rows]] + footer

    def _eip_poll_fields(self) -> List[dict]:
        return [
            {"key": "ip", "section": "1. Target PLC", "label": "PLC IP", "kind": "text", "hint": "EtherNet/IP PLC IP (e.g. 127.0.0.1)"},
            {"key": "port", "section": "1. Target PLC", "label": "TCP Port", "kind": "int", "hint": "Default 44818"},
            {"key": "mode", "section": "2. Access Mode", "label": "Mode", "kind": "choice", "hint": "←/→ TAG (Logix Symbolic) or CIP (Class/Inst/Attr)"},
            {"key": "targets", "section": "2. Access Mode", "label": "Tags / CIP Paths", "kind": "text", "hint": "TAG: Temp_C, Setpoint  |  CIP: 4/100/3, 1/1/1"},
            {"key": "slot", "section": "2. Access Mode", "label": "CPU Slot (Opt)", "kind": "int", "hint": "Backplane slot for ControlLogix (e.g. 0), empty = direct"},
            {"key": "interval", "section": "3. Polling", "label": "Interval (s)", "kind": "float", "hint": "Seconds between polls"},
            {"key": "count", "section": "3. Polling", "label": "Cycles (0=Cont)", "kind": "int", "hint": "0 = continuous polling"},
            {"key": "timeout", "section": "3. Polling", "label": "Timeout (s)", "kind": "float", "hint": "TCP socket timeout"},
            {"key": "start", "section": "4. Action", "label": "Start EtherNet/IP Poll", "kind": "action", "hint": "Press [Enter] or [Space] to poll"},
        ]

    def _cycle_eip_poll_field(self, key: str, step: int) -> None:
        if key == "mode":
            self.eip_poll_mode = "cip" if self.eip_poll_mode == "tag" else "tag"
            if self.eip_poll_mode == "cip" and "Temp_C" in self.eip_poll_form.get("targets", ""):
                self.eip_poll_form["targets"] = "4/100/3, 1/1/1, 1/1/5"
            elif self.eip_poll_mode == "tag" and "4/100/3" in self.eip_poll_form.get("targets", ""):
                self.eip_poll_form["targets"] = "Temp_C, Pressure_Bar, Speed_RPM, Setpoint"

    def _start_eip_poll(self) -> None:
        self._stop_eip_poll()
        cancel_ev = threading.Event()
        self.eip_poll_cancel = cancel_ev
        slot_val = int(self.eip_poll_slot) if self.eip_poll_slot.isdigit() else None
        with self._lock:
            self.eip_poll_result = EipPollResult(
                ip=self.eip_poll_ip, port=self.eip_poll_port, mode=self.eip_poll_mode,
                target_spec=self.eip_poll_targets, count=self.eip_poll_count, interval_sec=self.eip_poll_interval,
            )
            self.eip_poll_idx = 0
            self.eip_polling = True

        def _on_sample(s: EipPollSample) -> None:
            with self._lock:
                if self.eip_poll_result:
                    self.eip_poll_result.samples.append(s)
                    self.eip_poll_idx = len(self.eip_poll_result.samples) - 1
            self._feed_trend_eip_sample(s)

        def _worker() -> None:
            try:
                poll_eip_targets(
                    ip=self.eip_poll_ip,
                    target_spec=self.eip_poll_targets,
                    mode=self.eip_poll_mode,
                    port=self.eip_poll_port,
                    interval_sec=self.eip_poll_interval,
                    count=self.eip_poll_count,
                    timeout_sec=self.eip_poll_timeout,
                    slot=slot_val,
                    stop_event=cancel_ev,
                    on_sample=_on_sample,
                )
            except Exception as exc:
                self._set_status(f"EtherNet/IP poll error: {exc}")
            finally:
                with self._lock:
                    self.eip_polling = False

        self.eip_poll_thread = threading.Thread(target=_worker, daemon=True)
        self.eip_poll_thread.start()
        self._set_status(f"Polling EtherNet/IP {self.eip_poll_ip}:{self.eip_poll_port} ({self.eip_poll_mode.upper()})...")

    def _commit_eip_poll_setup(self) -> bool:
        try:
            self.eip_poll_ip = (self.eip_poll_form.get("ip") or "127.0.0.1").strip()
            self.eip_poll_port = max(1, min(65535, int((self.eip_poll_form.get("port") or "44818").strip())))
            self.eip_poll_targets = (self.eip_poll_form.get("targets") or "Temp_C").strip()
            self.eip_poll_slot = (self.eip_poll_form.get("slot") or "").strip()
            self.eip_poll_interval = max(0.1, float((self.eip_poll_form.get("interval") or "1.0").strip()))
            self.eip_poll_count = max(0, int((self.eip_poll_form.get("count") or "0").strip()))
            self.eip_poll_timeout = max(0.2, float((self.eip_poll_form.get("timeout") or "2.0").strip()))
            self._sync_eip_poll_form()
        except ValueError as exc:
            self._set_status(f"EtherNet/IP poll setup error: {exc}")
            return False
        self.mode = "eip_poll"
        self._start_eip_poll()
        return True

    def _handle_eip_poll_setup_key(self, key: str) -> bool:
        return self._handle_generic_setup_key(
            key, self._eip_poll_fields(), "eip_poll_setup_cursor", self.eip_poll_form,
            self.eip_poll_origin, self._cycle_eip_poll_field, self._commit_eip_poll_setup,
        )

    def _build_eip_poll_setup(self, cols: int, rows: int) -> List[str]:
        def _val(k: str) -> str:
            if k == "mode":
                return "TAG (Logix Symbolic)" if self.eip_poll_mode == "tag" else "CIP (Class/Inst/Attr)"
            if k == "start":
                return ">>> START ETHERNET/IP POLLER <<<"
            return self.eip_poll_form.get(k, "")
        return self._build_generic_setup("EtherNet/IP Poller Setup", self._eip_poll_fields(), self.eip_poll_setup_cursor, _val, cols, rows)

    def _handle_eip_poll_key(self, key: str) -> bool:
        if self.eip_poll_prompt:
            if key == "ESC":
                self.eip_poll_prompt = False
                self.eip_poll_prompt_buf = ""
                return False
            if key == "ENTER":
                raw = self.eip_poll_prompt_buf.strip()
                self.eip_poll_prompt = False
                self.eip_poll_prompt_buf = ""
                if raw and "=" in raw:
                    try:
                        tag, right = raw.split("=", 1)
                        if ":" in right:
                            val_s, dt = right.rsplit(":", 1)
                        else:
                            val_s, dt = right, "REAL"
                        slot_val = int(self.eip_poll_slot) if self.eip_poll_slot.isdigit() else None
                        with EipClient(self.eip_poll_ip, port=self.eip_poll_port, slot=slot_val) as cli:
                            ok, err = cli.write_tag(tag.strip(), val_s.strip(), dt.strip().upper())
                        self._set_status(f"WriteTag {tag.strip()}={val_s.strip()} ({dt.upper()}) -> {'OK' if ok else err}")
                    except Exception as exc:
                        self._set_status(f"WriteTag error: {exc}")
                return False
            if key == "BACKSPACE":
                self.eip_poll_prompt_buf = self.eip_poll_prompt_buf[:-1]
            elif len(key) == 1 and key.isprintable():
                self.eip_poll_prompt_buf += key
            return False

        if key in ("0", "ESC"):
            self._stop_eip_poll()
            self.mode = "eip_menu"
            return False
        if key == "1":
            self._stop_eip_poll()
            self.eip_poll_origin = "eip_poll"
            self._sync_eip_poll_form()
            self.mode = "eip_poll_setup"
            return False
        if key == "2":
            self._start_eip_poll()
            return False
        if key == "3":
            self._stop_eip_poll()
            self._set_status("Stopped EtherNet/IP polling.")
            return False
        if key == "4":
            self.eip_poll_prompt = True
            self.eip_poll_prompt_buf = "Setpoint=55.5:REAL"
            return False
        if key == "7":
            self._open_trend_view("eip")
            return False
        if key == "9" and self.eip_poll_result:
            self.export_source = "eip_poll"
            self.mode = "export"
            return False
        return False

    def _build_eip_poll_view(self, cols: int, rows: int) -> List[str]:
        with self._lock:
            res = self.eip_poll_result
            samples = list(res.samples) if res else []
            polling = self.eip_polling
        st = f"{FG_YELLOW}POLLING{RESET}" if polling else f"{FG_GREEN}IDLE{RESET}"
        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — EtherNet/IP Poller ({self.eip_poll_mode.upper()}) {RESET}  "
            f"{FG_CYAN}{self.eip_poll_ip}:{self.eip_poll_port}{RESET}  {st}",
            f"  {FG_CYAN}Targets:{RESET} {self.eip_poll_targets}   {FG_BRIGHT_GREEN}Samples:{RESET} {len(samples)}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        if self.eip_poll_prompt:
            msg_line = f"{BG_DARK}{FG_BRIGHT_YELLOW} WriteTag (TAG=VAL:TYPE, e.g. Setpoint=55.5:REAL or Run_Cmd=1:BOOL): {self.eip_poll_prompt_buf}_ {RESET}"
        elif self.status_message and (time.monotonic() - self.status_ts) < 10.0:
            msg_line = f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
        else:
            msg_line = f"{DIM}[4] WriteTag  |  [7] Live Trend + CSV  |  [9] Export  |  [0] EtherNet/IP Menu{RESET}"
        keys = f"{BOLD}[1]{RESET}Setup {BOLD}[2]{RESET}Start {BOLD}[3]{RESET}Stop {BOLD}[4]{RESET}WriteTag {BOLD}[7]{RESET}Trend {BOLD}[9]{RESET}Export {BOLD}[0]{RESET}Menu"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        lines = [f"{BOLD}{FG_CYAN}  {'#':<5} {'TIME':<12} {'OK':<4} {'RTT':>7}  {'VALUES'}{RESET}"]
        show = samples[-(body_rows - 1) :] if samples else []
        if not show:
            lines.append(f"  {DIM}Waiting for EtherNet/IP samples...{RESET}")
        else:
            for s in reversed(show):
                vals = ", ".join(f"{k}={v}" for k, v in s.values.items()) if s.values else (s.error or "-")
                col = FG_BRIGHT_GREEN if s.ok else FG_RED
                lines.append(f"  {col}#{s.seq:<4} {s.timestamp:<12} {'OK' if s.ok else 'ERR':<4} {(s.rtt_ms or 0):>6.1f}ms  {vals}{RESET}")
        while len(lines) < body_rows:
            lines.append("")
        return header + [ansi_truncate(x, cols) for x in lines[:body_rows]] + footer

    def _eip_sim_fields(self) -> List[dict]:
        return [
            {"key": "bind", "section": "1. Virtual PLC", "label": "Bind IP", "kind": "text", "hint": "0.0.0.0 (all NICs) or 127.0.0.1"},
            {"key": "port", "section": "1. Virtual PLC", "label": "TCP/UDP Port", "kind": "int", "hint": "Default 44818"},
            {"key": "name", "section": "1. Virtual PLC", "label": "Product Name", "kind": "text", "hint": "Reported in ListIdentity & Identity Obj"},
            {"key": "pattern", "section": "2. Waveform", "label": "Value Pattern", "kind": "choice", "hint": "←/→ static / sine / increment / random"},
            {"key": "interval", "section": "2. Waveform", "label": "Update Tick (s)", "kind": "float", "hint": "Seconds between waveform updates"},
            {"key": "start", "section": "3. Action", "label": "Start PLC Simulator", "kind": "action", "hint": "Press [Enter] or [Space] to start"},
        ]

    def _cycle_eip_sim_field(self, key: str, step: int) -> None:
        if key == "pattern":
            idx = (EIP_SIM_PATTERNS.index(self.eip_sim_pattern) + step) % len(EIP_SIM_PATTERNS)
            self.eip_sim_pattern = EIP_SIM_PATTERNS[idx]

    def _start_eip_sim(self) -> bool:
        self._stop_eip_sim()
        try:
            sim = EipSimDevice(
                bind_host=self.eip_sim_bind,
                port=self.eip_sim_port,
                product_name=self.eip_sim_name,
                pattern=self.eip_sim_pattern,
                update_interval_sec=self.eip_sim_interval,
            )
            sim.start()
            self.eip_sim_device = sim
            self.eip_sim_port = sim.bound_port
            self._set_status(f"EtherNet/IP Simulator running: {sim.product_name} on TCP+UDP {sim.bind_host}:{sim.bound_port}")
            return True
        except Exception as exc:
            self._set_status(f"EtherNet/IP Sim start error: {exc}")
            return False

    def _commit_eip_sim_setup(self) -> bool:
        try:
            self.eip_sim_bind = (self.eip_sim_form.get("bind") or "0.0.0.0").strip()
            self.eip_sim_port = max(0, min(65535, int((self.eip_sim_form.get("port") or "44818").strip())))
            self.eip_sim_name = (self.eip_sim_form.get("name") or "GBScanner-EIP-Sim").strip()
            self.eip_sim_interval = max(0.2, float((self.eip_sim_form.get("interval") or "0.8").strip()))
            self._sync_eip_sim_form()
        except ValueError as exc:
            self._set_status(f"EtherNet/IP Sim setup error: {exc}")
            return False
        if not self._start_eip_sim():
            return False
        self.mode = "eip_sim"
        return True

    def _handle_eip_sim_setup_key(self, key: str) -> bool:
        return self._handle_generic_setup_key(
            key, self._eip_sim_fields(), "eip_sim_setup_cursor", self.eip_sim_form,
            self.eip_sim_origin, self._cycle_eip_sim_field, self._commit_eip_sim_setup,
        )

    def _build_eip_sim_setup(self, cols: int, rows: int) -> List[str]:
        def _val(k: str) -> str:
            if k == "pattern":
                return self.eip_sim_pattern.upper()
            if k == "start":
                return ">>> START ETHERNET/IP SIMULATOR <<<"
            return self.eip_sim_form.get(k, "")
        return self._build_generic_setup("EtherNet/IP PLC Simulator Setup", self._eip_sim_fields(), self.eip_sim_setup_cursor, _val, cols, rows)

    def _handle_eip_sim_key(self, key: str) -> bool:
        tags = self.eip_sim_device.get_tags_snapshot() if self.eip_sim_device else []
        if self.eip_sim_prompt:
            if key == "ESC":
                self.eip_sim_prompt = False
                self.eip_sim_prompt_buf = ""
                return False
            if key == "ENTER":
                raw = self.eip_sim_prompt_buf.strip()
                self.eip_sim_prompt = False
                self.eip_sim_prompt_buf = ""
                if self.eip_sim_device and tags and 0 <= self.eip_sim_tag_idx < len(tags) and raw:
                    tg = tags[self.eip_sim_tag_idx]
                    self.eip_sim_device.set_tag_value(tg["name"], raw)
                    self._set_status(f"Updated tag {tg['name']} = {raw}")
                return False
            if key == "BACKSPACE":
                self.eip_sim_prompt_buf = self.eip_sim_prompt_buf[:-1]
            elif len(key) == 1 and key.isprintable():
                self.eip_sim_prompt_buf += key
            return False

        if key in ("0", "ESC"):
            self.mode = "eip_menu"
            return False
        if key == "1":
            self.eip_sim_origin = "eip_sim"
            self._sync_eip_sim_form()
            self.mode = "eip_sim_setup"
            return False
        if key == "2":
            self._start_eip_sim()
            return False
        if key == "3":
            self._stop_eip_sim()
            self._set_status("Stopped EtherNet/IP Simulator.")
            return False
        if key == "4" and self.eip_sim_device:
            idx = (EIP_SIM_PATTERNS.index(self.eip_sim_pattern) + 1) % len(EIP_SIM_PATTERNS)
            self.eip_sim_pattern = EIP_SIM_PATTERNS[idx]
            self.eip_sim_device.set_pattern(self.eip_sim_pattern)
            self._set_status(f"EtherNet/IP Sim pattern -> {self.eip_sim_pattern.upper()}")
            return False
        if key in ("5", "ENTER") and self.eip_sim_device and tags:
            self.eip_sim_prompt = True
            self.eip_sim_prompt_buf = str(tags[self.eip_sim_tag_idx]["value"])
            return False
        if key == "7":
            self._open_trend_view("eip_sim")
            return False
        if key == "UP" and self.eip_sim_tag_idx > 0:
            self.eip_sim_tag_idx -= 1
        elif key == "DOWN" and tags and self.eip_sim_tag_idx < len(tags) - 1:
            self.eip_sim_tag_idx += 1
        return False

    def _build_eip_sim_view(self, cols: int, rows: int) -> List[str]:
        sim = self.eip_sim_device
        st = sim.get_stats() if sim else {"running": False, "tags": [], "sessions": 0, "list_identity": 0, "reads": 0, "writes": 0}
        tags = st["tags"]
        logs = sim.get_recent_logs(20) if sim else []
        run_lbl = f"{FG_BRIGHT_GREEN}RUNNING{RESET}" if st["running"] else f"{FG_RED}STOPPED{RESET}"
        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — EtherNet/IP PLC Simulator {RESET}  "
            f"{self.eip_sim_name} @ {self.eip_sim_bind}:{self.eip_sim_port}  {run_lbl}",
            f"  {FG_CYAN}Pattern:{RESET} {self.eip_sim_pattern.upper()}  {FG_CYAN}Sessions:{RESET} {st['sessions']}  "
            f"{FG_CYAN}ListID:{RESET} {st['list_identity']}  {FG_CYAN}Reads:{RESET} {st['reads']}  {FG_CYAN}Writes:{RESET} {st['writes']}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        if self.eip_sim_prompt and tags:
            msg_line = f"{BG_DARK}{FG_BRIGHT_YELLOW} Set tag '{tags[self.eip_sim_tag_idx]['name']}' value: {self.eip_sim_prompt_buf}_ [Enter] Apply {RESET}"
        elif self.status_message and (time.monotonic() - self.status_ts) < 10.0:
            msg_line = f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
        else:
            msg_line = f"{DIM}↑/↓ Select Tag  |  [4] Cycle Pattern  |  [5]/[Enter] Edit Value  |  [7] Live Trend{RESET}"
        keys = f"{BOLD}[1]{RESET}Setup {BOLD}[2]{RESET}Start {BOLD}[3]{RESET}Stop {BOLD}[4]{RESET}Pattern {BOLD}[5]{RESET}Edit {BOLD}[7]{RESET}Trend {BOLD}[0]{RESET}Menu"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(6, rows - len(header) - len(footer))

        if tags:
            self.eip_sim_tag_idx = max(0, min(self.eip_sim_tag_idx, len(tags) - 1))
        left_w = max(48, int(cols * 0.54)) if cols >= 100 else cols
        left = [f"{BOLD}{FG_CYAN}  {'TAG NAME':<22} {'TYPE':<8} {'VALUE':>14}{RESET}"]
        for idx, t in enumerate(tags):
            mk = ">" if idx == self.eip_sim_tag_idx else " "
            row = f"{mk} {t['name']:<22} {t['type']:<8} {str(t['value']):>14}"
            left.append(f"{REVERSE}{BOLD}{ansi_pad(row, left_w)}{RESET}" if idx == self.eip_sim_tag_idx else f"{FG_BRIGHT_WHITE}{row}{RESET}")
        while len(left) < body_rows:
            left.append("")

        if cols >= 100:
            right_w = cols - left_w - 3
            right = [f"{BOLD}{FG_CYAN}Recent EtherNet/IP / CIP Requests:{RESET}"]
            for lg in reversed(logs[-(body_rows - 1) :]):
                c = FG_BRIGHT_GREEN if lg["ok"] else FG_RED
                right.append(f"{c}{lg['timestamp']} {lg['service']:<14} {lg['detail']}{RESET}")
            while len(right) < body_rows:
                right.append("")
            body = [f"{ansi_pad(left[i], left_w)} {DIM}|{RESET} {ansi_pad(right[i], right_w)}" for i in range(body_rows)]
        else:
            body = [ansi_truncate(x, cols) for x in left[:body_rows]]
        return header + body + footer
