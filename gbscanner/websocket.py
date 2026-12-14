"""Zero-dependency RFC 6455 WebSocket Server Simulator & Client for GBScanner."""

from __future__ import annotations

import base64
import csv
import hashlib
import json
import math
import os
import random
import socket
import ssl
import struct
import threading
import time
import urllib.parse
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from . import __app_name__, __version__
from .models import WsClientSessionInfo, WsMessage

WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

WS_OPCODE_CONT = 0x0
WS_OPCODE_TEXT = 0x1
WS_OPCODE_BINARY = 0x2
WS_OPCODE_CLOSE = 0x8
WS_OPCODE_PING = 0x9
WS_OPCODE_PONG = 0xA

WS_SIM_PATTERNS: Tuple[str, ...] = ("static", "increment", "sine", "random", "json_sensor")
WS_REPLY_MODES: Tuple[str, ...] = ("echo", "ack_json", "broadcast", "off")

_WS_MAX_FRAME_BYTES = 4 * 1024 * 1024


def _ws_utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ws_recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        part = sock.recv(length - len(chunks))
        if not part:
            raise ConnectionError("WebSocket peer closed connection")
        chunks.extend(part)
    return bytes(chunks)


def _ws_read_http_headers(sock: socket.socket, max_bytes: int = 16384) -> bytes:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(1024)
        if not chunk:
            raise ConnectionError("WebSocket peer closed connection during handshake")
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ValueError("HTTP handshake headers too large")
    return bytes(buf)


def ws_compute_accept_key(sec_ws_key: str) -> str:
    """Compute RFC 6455 Sec-WebSocket-Accept header value."""
    digest = hashlib.sha1((sec_ws_key.strip() + WS_MAGIC_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def ws_build_frame(payload: bytes, opcode: int = WS_OPCODE_TEXT, mask: bool = False, fin: bool = True) -> bytes:
    """Build a single RFC 6455 WebSocket frame."""
    first = (0x80 if fin else 0x00) | (opcode & 0x0F)
    plen = len(payload)
    mask_bit = 0x80 if mask else 0x00

    hdr = bytearray([first])
    if plen < 126:
        hdr.append(mask_bit | plen)
    elif plen <= 0xFFFF:
        hdr.append(mask_bit | 126)
        hdr.extend(struct.pack("!H", plen))
    else:
        hdr.append(mask_bit | 127)
        hdr.extend(struct.pack("!Q", plen))

    if mask:
        mkey = os.urandom(4)
        hdr.extend(mkey)
        masked = bytes(b ^ mkey[i & 3] for i, b in enumerate(payload))
        return bytes(hdr) + masked
    return bytes(hdr) + payload


def ws_read_frame(sock: socket.socket) -> Tuple[int, bytes]:
    """Read a complete WebSocket message (reassembling fragmented frames). Returns (opcode, payload)."""
    msg_opcode: Optional[int] = None
    msg_buf = bytearray()

    while True:
        hdr2 = _ws_recv_exact(sock, 2)
        b0, b1 = hdr2[0], hdr2[1]
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        plen = b1 & 0x7F

        if plen == 126:
            plen = struct.unpack("!H", _ws_recv_exact(sock, 2))[0]
        elif plen == 127:
            plen = struct.unpack("!Q", _ws_recv_exact(sock, 8))[0]

        if plen > _WS_MAX_FRAME_BYTES:
            raise ValueError(f"WebSocket frame too large ({plen} bytes)")

        mkey = _ws_recv_exact(sock, 4) if masked else b""
        payload = _ws_recv_exact(sock, plen) if plen > 0 else b""
        if masked and payload:
            payload = bytes(b ^ mkey[i & 3] for i, b in enumerate(payload))

        # Control frames (Close/Ping/Pong) are never fragmented
        if opcode >= 0x8:
            return opcode, payload

        if msg_opcode is None:
            msg_opcode = opcode
        msg_buf.extend(payload)
        if len(msg_buf) > _WS_MAX_FRAME_BYTES:
            raise ValueError("Reassembled WebSocket message too large")
        if fin:
            return msg_opcode, bytes(msg_buf)


def _ws_decode_text(payload: bytes, opcode: int) -> str:
    if opcode == WS_OPCODE_BINARY:
        return f"<binary {len(payload)}B: {payload[:32].hex(' ')}>"
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        return payload.decode("latin-1", errors="replace")


def _ws_generate_payload(pattern: str, template: str, tick: int, min_val: float, max_val: float) -> str:
    now_iso = _ws_utc_now_iso()
    span = max(1.0, max_val - min_val)
    if pattern == "static":
        return template
    if pattern == "increment":
        val = round(min_val + ((tick - 1) % (int(span) + 1)), 2)
    elif pattern == "sine":
        mid = (min_val + max_val) / 2.0
        amp = (max_val - min_val) / 2.0
        val = round(mid + amp * math.sin(tick * 0.4), 2)
    elif pattern == "random":
        val = round(random.uniform(min_val, max_val), 2)
    else:  # json_sensor
        mid = (min_val + max_val) / 2.0
        amp = (max_val - min_val) / 2.0
        val = round(mid + amp * math.sin(tick * 0.35), 2)
        return json.dumps(
            {
                "type": "telemetry",
                "seq": tick,
                "value": val,
                "temp_c": round(22.0 + 8.0 * math.sin(tick * 0.25), 2),
                "hum_pct": round(55.0 + 12.0 * math.cos(tick * 0.2), 1),
                "ts": now_iso,
            },
            ensure_ascii=False,
        )
    tpl = template or "{val}"
    return (
        tpl.replace("{val}", str(val))
        .replace("{seq}", str(tick))
        .replace("{ts}", now_iso)
    )


# ---------------------------------------------------------------------------
# Feature 1: WebSocket Server Simulator (for Web App / Browser Connections)
# ---------------------------------------------------------------------------

class _WsServerSession:
    def __init__(self, client_id: str, sock: socket.socket, peer: str, path: str, origin: Optional[str]) -> None:
        self.client_id = client_id
        self.sock = sock
        self.peer = peer
        self.path = path
        self.origin = origin
        self.connected_at = _ws_utc_now_iso()
        self.send_lock = threading.Lock()

    def send_frame(self, payload: bytes, opcode: int = WS_OPCODE_TEXT) -> None:
        frame = ws_build_frame(payload, opcode=opcode, mask=False)
        with self.send_lock:
            self.sock.sendall(frame)


class WebSocketSimServer:
    """Zero-dependency multi-client RFC 6455 WebSocket Server Simulator for Web Apps."""

    def __init__(
        self,
        bind_ip: str = "0.0.0.0",
        port: int = 8765,
        path: str = "/ws",
        accept_any_path: bool = True,
        reply_mode: str = "echo",
        pattern: str = "json_sensor",
        payload_template: str = '{"seq":{seq},"value":{val},"ts":"{ts}"}',
        min_val: float = 0.0,
        max_val: float = 100.0,
        interval_sec: float = 1.0,
        auto_push: bool = False,
        certfile: str = "",
        keyfile: str = "",
        on_message: Optional[Callable[[WsMessage], None]] = None,
        on_client_change: Optional[Callable[[str, str], None]] = None,
        max_messages: int = 500,
    ) -> None:
        if not (0 <= port <= 65535):
            raise ValueError(f"Listen port must be 0..65535 (got {port}).")
        if reply_mode not in WS_REPLY_MODES:
            raise ValueError(f"Unsupported reply_mode '{reply_mode}'.")
        if pattern not in WS_SIM_PATTERNS:
            raise ValueError(f"Unsupported pattern '{pattern}'.")
        if min_val > max_val:
            raise ValueError("min_val must be <= max_val.")
        if interval_sec <= 0:
            raise ValueError("interval_sec must be > 0.")

        self.bind_ip = (bind_ip or "0.0.0.0").strip() or "0.0.0.0"
        self.port = port
        p_clean = (path or "/ws").strip()
        self.path = p_clean if p_clean.startswith("/") else "/" + p_clean
        self.accept_any_path = accept_any_path
        self.reply_mode = reply_mode
        self.pattern = pattern
        self.payload_template = payload_template
        self.min_val = min_val
        self.max_val = max_val
        self.interval_sec = interval_sec
        self.auto_push = auto_push
        self.certfile = (certfile or "").strip()
        self.keyfile = (keyfile or "").strip()
        self.use_tls = bool(self.certfile)
        self.on_message = on_message
        self.on_client_change = on_client_change

        self.bound_address: Tuple[str, int] = (self.bind_ip, self.port)
        self._srv_sock: Optional[socket.socket] = None
        self._ssl_ctx: Optional[ssl.SSLContext] = None
        self._accept_thread: Optional[threading.Thread] = None
        self._push_thread: Optional[threading.Thread] = None
        self._stop_ev = threading.Event()
        self._running = False
        self.last_error: Optional[str] = None

        self._lock = threading.RLock()
        self._sessions: Dict[str, _WsServerSession] = {}
        self._messages: Deque[WsMessage] = deque(maxlen=max_messages)
        self._msg_seq = 0
        self._client_seq = 0
        self._push_tick = 0

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def client_count(self) -> int:
        with self._lock:
            return len(self._sessions)

    @property
    def message_count(self) -> int:
        with self._lock:
            return self._msg_seq

    def get_clients(self) -> List[WsClientSessionInfo]:
        with self._lock:
            return [
                WsClientSessionInfo(
                    client_id=s.client_id,
                    peer=s.peer,
                    path=s.path,
                    origin=s.origin,
                    connected_at=s.connected_at,
                )
                for s in self._sessions.values()
            ]

    def get_messages(self, limit: int = 200) -> List[WsMessage]:
        with self._lock:
            items = list(self._messages)
        return items[-limit:] if limit > 0 else items

    def clear_messages(self) -> None:
        with self._lock:
            self._messages.clear()

    def _record_msg(
        self,
        direction: str,
        text: str,
        opcode: int = WS_OPCODE_TEXT,
        client_id: Optional[str] = None,
        peer: Optional[str] = None,
    ) -> WsMessage:
        with self._lock:
            self._msg_seq += 1
            msg = WsMessage(
                seq=self._msg_seq,
                timestamp=_ws_utc_now_iso(),
                direction=direction,
                payload_text=text,
                payload_len=len(text.encode("utf-8", errors="ignore")),
                opcode=opcode,
                client_id=client_id,
                peer=peer,
            )
            self._messages.append(msg)
        if self.on_message:
            try:
                self.on_message(msg)
            except Exception:
                pass
        return msg

    def broadcast_text(self, text: str, direction: str = "TX", exclude_id: Optional[str] = None) -> int:
        payload = text.encode("utf-8")
        with self._lock:
            targets = [s for cid, s in self._sessions.items() if cid != exclude_id]
        sent_cnt = 0
        for sess in targets:
            try:
                sess.send_frame(payload, opcode=WS_OPCODE_TEXT)
                sent_cnt += 1
            except OSError:
                pass
        self._record_msg(direction, text, opcode=WS_OPCODE_TEXT, client_id=f"all({sent_cnt})", peer="broadcast")
        return sent_cnt

    def push_simulated_once(self) -> str:
        with self._lock:
            self._push_tick += 1
            tick = self._push_tick
            pat = self.pattern
            tpl = self.payload_template
            lo, hi = self.min_val, self.max_val
        text = _ws_generate_payload(pat, tpl, tick, lo, hi)
        self.broadcast_text(text, direction="PUSH")
        return text

    def start(self) -> None:
        if self._running:
            return
        self._stop_ev.clear()
        self.last_error = None

        if self.certfile:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=self.certfile, keyfile=self.keyfile or None)
            self._ssl_ctx = ctx
        else:
            self._ssl_ctx = None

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
        self._push_thread = threading.Thread(target=self._push_loop, daemon=True)
        self._push_thread.start()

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

    def _push_loop(self) -> None:
        while not self._stop_ev.wait(self.interval_sec):
            if not self._running:
                break
            if self.auto_push and self.client_count > 0:
                try:
                    self.push_simulated_once()
                except Exception:
                    pass

    def _handle_client(self, raw_conn: socket.socket, peer: str) -> None:
        conn: socket.socket = raw_conn
        sess: Optional[_WsServerSession] = None
        try:
            conn.settimeout(5.0)
            if self._ssl_ctx is not None:
                conn = self._ssl_ctx.wrap_socket(raw_conn, server_side=True)

            raw_req = _ws_read_http_headers(conn)
            header_part = raw_req.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
            lines = header_part.split("\r\n")
            if not lines or not lines[0].upper().startswith("GET "):
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                return

            parts = lines[0].split(" ")
            req_path = parts[1] if len(parts) >= 2 else "/"
            clean_path = urllib.parse.urlsplit(req_path).path
            if (not self.accept_any_path) and clean_path != self.path:
                conn.sendall(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")
                return

            headers: Dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            ws_key = headers.get("sec-websocket-key")
            if not ws_key or "websocket" not in headers.get("upgrade", "").lower():
                conn.sendall(b"HTTP/1.1 426 Upgrade Required\r\nConnection: close\r\n\r\n")
                return

            accept = ws_compute_accept_key(ws_key)
            handshake = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n"
                "Access-Control-Allow-Origin: *\r\n"
                "\r\n"
            ).encode("ascii")
            conn.sendall(handshake)

            with self._lock:
                self._client_seq += 1
                cid = f"ws-{self._client_seq}"
                sess = _WsServerSession(cid, conn, peer, req_path, headers.get("origin"))
                self._sessions[cid] = sess

            self._record_msg("EVENT", f"Connected ({req_path})", client_id=cid, peer=peer)
            if self.on_client_change:
                try:
                    self.on_client_change("connect", cid)
                except Exception:
                    pass

            conn.settimeout(1.0)
            while not self._stop_ev.is_set():
                try:
                    opcode, payload = ws_read_frame(conn)
                except socket.timeout:
                    continue
                except (ConnectionError, OSError, ValueError):
                    break

                if opcode == WS_OPCODE_CLOSE:
                    try:
                        sess.send_frame(b"", opcode=WS_OPCODE_CLOSE)
                    except OSError:
                        pass
                    break
                if opcode == WS_OPCODE_PING:
                    try:
                        sess.send_frame(payload, opcode=WS_OPCODE_PONG)
                    except OSError:
                        break
                    continue
                if opcode == WS_OPCODE_PONG:
                    continue

                if opcode in (WS_OPCODE_TEXT, WS_OPCODE_BINARY):
                    text = _ws_decode_text(payload, opcode)
                    self._record_msg("RX", text, opcode=opcode, client_id=cid, peer=peer)

                    mode = self.reply_mode
                    if mode == "echo":
                        sess.send_frame(payload, opcode=opcode)
                        self._record_msg("TX", text, opcode=opcode, client_id=cid, peer=peer)
                    elif mode == "ack_json":
                        ack = json.dumps({"ack": True, "from": cid, "received": text, "ts": _ws_utc_now_iso()}, ensure_ascii=False)
                        sess.send_frame(ack.encode("utf-8"), opcode=WS_OPCODE_TEXT)
                        self._record_msg("TX", ack, opcode=WS_OPCODE_TEXT, client_id=cid, peer=peer)
                    elif mode == "broadcast":
                        self.broadcast_text(text, direction="TX", exclude_id=cid)
        except (OSError, ValueError):
            pass
        finally:
            if sess is not None:
                with self._lock:
                    self._sessions.pop(sess.client_id, None)
                self._record_msg("EVENT", "Disconnected", client_id=sess.client_id, peer=sess.peer)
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
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for s in sessions:
            try:
                s.send_frame(b"", opcode=WS_OPCODE_CLOSE)
            except OSError:
                pass
            try:
                s.sock.close()
            except OSError:
                pass
        if self._accept_thread and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=1.0)
        if self._push_thread and self._push_thread.is_alive():
            self._push_thread.join(timeout=1.0)
        self._accept_thread = None
        self._push_thread = None


# ---------------------------------------------------------------------------
# Feature 2: WebSocket Client (ws:// and wss://)
# ---------------------------------------------------------------------------

class WebSocketClient:
    """Zero-dependency RFC 6455 WebSocket Client supporting ws:// and wss://."""

    def __init__(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        verify_tls: bool = False,
        timeout: float = 4.0,
        on_message: Optional[Callable[[WsMessage], None]] = None,
        max_messages: int = 500,
    ) -> None:
        raw = (url or "").strip()
        if not raw:
            raise ValueError("WebSocket URL cannot be empty.")
        if "://" not in raw:
            raw = "ws://" + raw
        parsed = urllib.parse.urlsplit(raw)
        scheme = parsed.scheme.lower()
        if scheme not in ("ws", "wss"):
            raise ValueError(f"Unsupported WebSocket scheme '{scheme}'. Use ws:// or wss://.")
        if not parsed.hostname:
            raise ValueError(f"Missing host in WebSocket URL '{url}'.")
        if timeout <= 0:
            raise ValueError("Timeout must be > 0.")

        self.url = raw
        self.use_tls = scheme == "wss"
        self.host = parsed.hostname
        self.port = parsed.port or (443 if self.use_tls else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        self.path = path
        self.headers = dict(headers) if headers else {}
        self.verify_tls = verify_tls
        self.timeout = timeout
        self.on_message = on_message

        self._sock: Optional[socket.socket] = None
        self._send_lock = threading.Lock()
        self._msg_lock = threading.Lock()
        self._messages: Deque[WsMessage] = deque(maxlen=max_messages)
        self._seq = 0
        self._rx_count = 0
        self._tx_count = 0
        self._connected = False
        self._stop_ev = threading.Event()
        self._reader_thread: Optional[threading.Thread] = None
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

    def _record_msg(self, direction: str, text: str, opcode: int = WS_OPCODE_TEXT) -> WsMessage:
        with self._msg_lock:
            self._seq += 1
            if direction == "RX":
                self._rx_count += 1
            elif direction == "TX":
                self._tx_count += 1
            msg = WsMessage(
                seq=self._seq,
                timestamp=_ws_utc_now_iso(),
                direction=direction,
                payload_text=text,
                payload_len=len(text.encode("utf-8", errors="ignore")),
                opcode=opcode,
                peer=f"{self.host}:{self.port}",
            )
            self._messages.append(msg)
        if self.on_message:
            try:
                self.on_message(msg)
            except Exception:
                pass
        return msg

    def get_messages(self, limit: int = 200) -> List[WsMessage]:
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

        raw_sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        raw_sock.settimeout(self.timeout)
        sock: socket.socket = raw_sock
        if self.use_tls:
            try:
                ctx = ssl.create_default_context()
                if not self.verify_tls:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)
                sock.settimeout(self.timeout)
            except Exception:
                raw_sock.close()
                raise

        try:
            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            host_hdr = f"{self.host}:{self.port}" if self.port not in (80, 443) else self.host
            req_lines = [
                f"GET {self.path} HTTP/1.1",
                f"Host: {host_hdr}",
                "Upgrade: websocket",
                "Connection: Upgrade",
                f"Sec-WebSocket-Key: {ws_key}",
                "Sec-WebSocket-Version: 13",
                f"User-Agent: {__app_name__}/{__version__}",
            ]
            for k, v in self.headers.items():
                req_lines.append(f"{k}: {v}")
            req_lines.extend(["", ""])
            sock.sendall("\r\n".join(req_lines).encode("utf-8"))

            resp_raw = _ws_read_http_headers(sock)
            hdr_part = resp_raw.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
            lines = hdr_part.split("\r\n")
            if not lines or "101" not in lines[0]:
                raise ConnectionError(f"WebSocket handshake failed: {lines[0] if lines else 'Empty response'}")
            resp_hdrs: Dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    resp_hdrs[k.strip().lower()] = v.strip()
            expected_accept = ws_compute_accept_key(ws_key)
            if resp_hdrs.get("sec-websocket-accept") != expected_accept:
                raise ConnectionError("Invalid Sec-WebSocket-Accept from server.")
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

    def send_text(self, text: str) -> WsMessage:
        frame = ws_build_frame(text.encode("utf-8"), opcode=WS_OPCODE_TEXT, mask=True)
        with self._send_lock:
            if not self._connected or self._sock is None:
                raise ConnectionError("WebSocket client is not connected.")
            self._sock.sendall(frame)
        return self._record_msg("TX", text, opcode=WS_OPCODE_TEXT)

    def send_ping(self, payload: bytes = b"ping") -> None:
        frame = ws_build_frame(payload, opcode=WS_OPCODE_PING, mask=True)
        with self._send_lock:
            if not self._connected or self._sock is None:
                raise ConnectionError("WebSocket client is not connected.")
            self._sock.sendall(frame)

    def _reader_loop(self) -> None:
        try:
            while not self._stop_ev.is_set() and self._sock is not None:
                try:
                    opcode, payload = ws_read_frame(self._sock)
                except socket.timeout:
                    continue
                except (ConnectionError, OSError, ValueError) as exc:
                    if not self._stop_ev.is_set():
                        self.last_error = str(exc)
                    break

                if opcode == WS_OPCODE_CLOSE:
                    break
                if opcode == WS_OPCODE_PING:
                    try:
                        with self._send_lock:
                            if self._sock:
                                self._sock.sendall(ws_build_frame(payload, opcode=WS_OPCODE_PONG, mask=True))
                    except OSError:
                        break
                    continue
                if opcode == WS_OPCODE_PONG:
                    continue
                if opcode in (WS_OPCODE_TEXT, WS_OPCODE_BINARY):
                    self._record_msg("RX", _ws_decode_text(payload, opcode), opcode=opcode)
        finally:
            self._connected = False

    def close(self) -> None:
        self._stop_ev.set()
        if self._connected and self._sock is not None:
            try:
                with self._send_lock:
                    self._sock.sendall(ws_build_frame(b"", opcode=WS_OPCODE_CLOSE, mask=True))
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
        self._reader_thread = None


def export_ws_messages_json(messages: List[WsMessage], filepath: str, context: Optional[Dict[str, Any]] = None) -> None:
    payload = {
        "tool": __app_name__,
        "version": __version__,
        "scan_type": "websocket_messages",
        "context": context or {},
        "total_messages": len(messages),
        "messages": [m.to_dict() for m in messages],
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def export_ws_messages_csv(messages: List[WsMessage], filepath: str) -> None:
    fieldnames = ["seq", "timestamp", "direction", "opcode", "payload_len", "payload_text", "client_id", "peer"]
    with open(filepath, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for m in messages:
            writer.writerow(
                {
                    "seq": m.seq,
                    "timestamp": m.timestamp,
                    "direction": m.direction,
                    "opcode": m.opcode,
                    "payload_len": m.payload_len,
                    "payload_text": m.payload_text,
                    "client_id": m.client_id or "",
                    "peer": m.peer or "",
                }
            )


def export_ws_messages_markdown(messages: List[WsMessage], filepath: str, title: str = "WebSocket Log") -> None:
    lines = [
        f"# {__app_name__} — {title}",
        "",
        f"- **Total Messages**: `{len(messages)}`",
        "",
        "| Seq | Dir | Client / Peer | Size (B) | Payload |",
        "|---:|---|---|---:|---|",
    ]
    for m in messages:
        who = (m.client_id or m.peer or "-").replace("|", "\\|")
        pay = m.payload_text[:120].replace("\n", " ").replace("|", "\\|")
        lines.append(f"| {m.seq} | {m.direction} | {who} | {m.payload_len} | {pay} |")
    lines.append("")
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
