"""Zero-dependency HTTP/HTTPS REST API Client & Mock REST Server for GBScanner."""

from __future__ import annotations

import base64
import csv
import http.client
import http.server
import json
import math
import random
import ssl
import threading
import time
import urllib.parse
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from . import __app_name__, __version__
from .models import RestCallRecord, RestServerLogEntry

REST_METHODS: Tuple[str, ...] = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
REST_AUTH_TYPES: Tuple[str, ...] = ("none", "bearer", "basic", "apikey")
REST_MOCK_PATTERNS: Tuple[str, ...] = ("static", "increment", "sine", "random", "json_sensor", "echo")


def _rest_utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_rest_headers_spec(spec: str) -> Dict[str, str]:
    """
    Parse custom headers from JSON object or semicolon/newline-separated 'Key: Value' pairs.
    """
    raw = (spec or "").strip()
    if not raw:
        return {}
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                return {str(k).strip(): str(v).strip() for k, v in obj.items() if str(k).strip()}
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON headers: {exc}") from exc

    headers: Dict[str, str] = {}
    for part in raw.replace("\n", ";").split(";"):
        item = part.strip()
        if not item:
            continue
        if ":" not in item:
            raise ValueError(f"Invalid header '{item}'. Expected 'Key: Value'.")
        k, v = item.split(":", 1)
        k_clean = k.strip()
        if not k_clean:
            raise ValueError(f"Empty header name in '{item}'.")
        headers[k_clean] = v.strip()
    return headers


def normalize_rest_url(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        raise ValueError("URL cannot be empty.")
    if "://" not in raw:
        raw = "http://" + raw
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme '{parsed.scheme}'. Use http:// or https://.")
    if not parsed.netloc:
        raise ValueError(f"Missing host in URL '{url}'.")
    return raw


def send_rest_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: str = "",
    auth_type: str = "none",
    auth_token: str = "",
    auth_user: str = "",
    auth_pass: str = "",
    api_key_header: str = "X-API-Key",
    timeout: float = 5.0,
    verify_tls: bool = False,
    follow_redirects: bool = True,
    seq: int = 1,
) -> RestCallRecord:
    """Execute a single HTTP/HTTPS REST request and return a RestCallRecord."""
    norm_url = normalize_rest_url(url)
    meth = (method or "GET").strip().upper()
    if meth not in REST_METHODS:
        raise ValueError(f"Unsupported HTTP method '{meth}'.")
    if timeout <= 0:
        raise ValueError("Timeout must be > 0.")

    req_headers: Dict[str, str] = {"User-Agent": f"{__app_name__}/{__version__}"}
    if headers:
        req_headers.update(headers)

    atype = (auth_type or "none").strip().lower()
    if atype == "bearer" and auth_token:
        req_headers["Authorization"] = f"Bearer {auth_token}"
    elif atype == "basic" and (auth_user or auth_pass):
        token = base64.b64encode(f"{auth_user}:{auth_pass}".encode("utf-8")).decode("ascii")
        req_headers["Authorization"] = f"Basic {token}"
    elif atype == "apikey" and auth_token:
        hdr_name = (api_key_header or "X-API-Key").strip() or "X-API-Key"
        req_headers[hdr_name] = auth_token

    body_bytes: Optional[bytes] = None
    if body and meth not in ("GET", "HEAD"):
        body_bytes = body.encode("utf-8")
        if not any(k.lower() == "content-type" for k in req_headers):
            stripped = body.lstrip()
            if stripped.startswith(("{", "[")):
                req_headers["Content-Type"] = "application/json; charset=utf-8"
            else:
                req_headers["Content-Type"] = "text/plain; charset=utf-8"

    t0 = time.perf_counter()
    current_url = norm_url
    redirects_left = 5 if follow_redirects else 0

    try:
        while True:
            parsed = urllib.parse.urlsplit(current_url)
            is_https = parsed.scheme.lower() == "https"
            host = parsed.hostname or ""
            port = parsed.port or (443 if is_https else 80)
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"

            if is_https:
                ctx = ssl.create_default_context()
                if not verify_tls:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=timeout)

            try:
                conn.request(meth, path, body=body_bytes, headers=req_headers)
                resp = conn.getresponse()
                raw_data = resp.read()
                status = resp.status
                reason = resp.reason
                resp_hdrs = {k: v for k, v in resp.getheaders()}
            finally:
                conn.close()

            if redirects_left > 0 and status in (301, 302, 303, 307, 308):
                loc = next((v for k, v in resp_hdrs.items() if k.lower() == "location"), None)
                if loc:
                    current_url = urllib.parse.urljoin(current_url, loc)
                    redirects_left -= 1
                    if status == 303:
                        meth = "GET"
                        body_bytes = None
                    continue
            break

        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        try:
            body_text = raw_data.decode("utf-8")
        except UnicodeDecodeError:
            body_text = raw_data.decode("latin-1", errors="replace")

        return RestCallRecord(
            seq=seq,
            timestamp=_rest_utc_now_iso(),
            method=meth,
            url=current_url,
            ok=(200 <= status < 400),
            status_code=status,
            reason=reason,
            rtt_ms=rtt_ms,
            resp_size=len(raw_data),
            resp_headers=resp_hdrs,
            resp_body=body_text,
        )
    except Exception as exc:
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return RestCallRecord(
            seq=seq,
            timestamp=_rest_utc_now_iso(),
            method=meth,
            url=current_url,
            ok=False,
            rtt_ms=rtt_ms,
            error=str(exc),
        )


def poll_rest_api(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: str = "",
    auth_type: str = "none",
    auth_token: str = "",
    auth_user: str = "",
    auth_pass: str = "",
    api_key_header: str = "X-API-Key",
    timeout: float = 5.0,
    verify_tls: bool = False,
    count: int = 1,
    interval: float = 1.0,
    on_record: Optional[Callable[[RestCallRecord], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> List[RestCallRecord]:
    """Execute one or multiple REST requests (`count = 0` runs until cancelled)."""
    normalize_rest_url(url)
    if count < 0:
        raise ValueError("Count must be >= 0 (0 = continuous).")
    if interval < 0:
        raise ValueError("Interval must be >= 0.")

    records: List[RestCallRecord] = []
    seq = 0
    try:
        while count == 0 or seq < count:
            if cancel_event and cancel_event.is_set():
                break
            seq += 1
            rec = send_rest_request(
                url=url,
                method=method,
                headers=headers,
                body=body,
                auth_type=auth_type,
                auth_token=auth_token,
                auth_user=auth_user,
                auth_pass=auth_pass,
                api_key_header=api_key_header,
                timeout=timeout,
                verify_tls=verify_tls,
                seq=seq,
            )
            records.append(rec)
            if on_record:
                on_record(rec)
            if count != 0 and seq >= count:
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
    return records


def export_rest_history_json(records: List[RestCallRecord], filepath: str) -> None:
    payload = {
        "tool": __app_name__,
        "version": __version__,
        "scan_type": "rest_client",
        "total_calls": len(records),
        "records": [r.to_dict() for r in records],
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def export_rest_history_csv(records: List[RestCallRecord], filepath: str) -> None:
    fieldnames = ["seq", "timestamp", "method", "url", "ok", "status_code", "reason", "rtt_ms", "resp_size", "error"]
    with open(filepath, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in records:
            writer.writerow(
                {
                    "seq": r.seq,
                    "timestamp": r.timestamp,
                    "method": r.method,
                    "url": r.url,
                    "ok": r.ok,
                    "status_code": r.status_code if r.status_code is not None else "",
                    "reason": r.reason or "",
                    "rtt_ms": r.rtt_ms if r.rtt_ms is not None else "",
                    "resp_size": r.resp_size,
                    "error": r.error or "",
                }
            )


def export_rest_history_markdown(records: List[RestCallRecord], filepath: str) -> None:
    lines = [
        f"# {__app_name__} — REST API Query Report",
        "",
        f"- **Total Calls**: `{len(records)}`",
        "",
        "| Seq | Method | URL | Status | RTT (ms) | Size (B) | Error |",
        "|---:|---|---|---:|---:|---:|---|",
    ]
    for r in records:
        st = f"{r.status_code} {r.reason or ''}".strip() if r.status_code is not None else "ERR"
        rtt = f"{r.rtt_ms:.2f}" if r.rtt_ms is not None else "-"
        url_esc = r.url.replace("|", "\\|")
        err_esc = (r.error or "-").replace("|", "\\|")
        lines.append(f"| {r.seq} | {r.method} | `{url_esc}` | {st} | {rtt} | {r.resp_size} | {err_esc} |")
    lines.append("")
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


# ---------------------------------------------------------------------------
# Feature 2: Mock REST API Server (CORS-enabled for Web App Testing)
# ---------------------------------------------------------------------------

class _ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class MockRestServer:
    """Zero-dependency Mock REST API Server with CORS, simulated data & custom routes."""

    def __init__(
        self,
        bind_ip: str = "0.0.0.0",
        port: int = 8080,
        endpoint_path: str = "/api/data",
        allow_any_path: bool = True,
        status_code: int = 200,
        content_type: str = "application/json",
        response_template: str = '{"ok":true,"seq":{seq},"value":{val},"ts":"{ts}"}',
        pattern: str = "json_sensor",
        min_val: float = 0.0,
        max_val: float = 100.0,
        delay_ms: int = 0,
        cors_enabled: bool = True,
        on_request: Optional[Callable[[RestServerLogEntry], None]] = None,
        max_logs: int = 300,
    ) -> None:
        if not (0 <= port <= 65535):
            raise ValueError(f"Listen port must be 0..65535 (got {port}).")
        if not (100 <= status_code <= 599):
            raise ValueError(f"HTTP status code must be 100..599 (got {status_code}).")
        if pattern not in REST_MOCK_PATTERNS:
            raise ValueError(f"Unsupported pattern '{pattern}'.")
        if min_val > max_val:
            raise ValueError("min_val must be <= max_val.")
        if delay_ms < 0:
            raise ValueError("delay_ms must be >= 0.")

        self.bind_ip = (bind_ip or "0.0.0.0").strip() or "0.0.0.0"
        self.port = port
        ep = (endpoint_path or "/api/data").strip()
        self.endpoint_path = ep if ep.startswith("/") else "/" + ep
        self.allow_any_path = allow_any_path
        self.status_code = status_code
        self.content_type = (content_type or "application/json").strip()
        self.response_template = response_template
        self.pattern = pattern
        self.min_val = min_val
        self.max_val = max_val
        self.delay_ms = delay_ms
        self.cors_enabled = cors_enabled
        self.on_request = on_request

        self.bound_address: Tuple[str, int] = (self.bind_ip, self.port)
        self._lock = threading.RLock()
        self._custom_routes: Dict[str, Tuple[int, str]] = {}
        self._logs: Deque[RestServerLogEntry] = deque(maxlen=max_logs)
        self._seq = 0
        self._running = False
        self._httpd: Optional[_ReusableThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def request_count(self) -> int:
        with self._lock:
            return self._seq

    def set_route(self, path: str, body: str, status_code: Optional[int] = None) -> None:
        p = path.strip()
        if not p.startswith("/"):
            p = "/" + p
        code = status_code if status_code is not None else self.status_code
        with self._lock:
            self._custom_routes[p] = (code, body)

    def get_routes(self) -> Dict[str, Tuple[int, str]]:
        with self._lock:
            return dict(self._custom_routes)

    def get_logs(self, limit: int = 200) -> List[RestServerLogEntry]:
        with self._lock:
            items = list(self._logs)
        return items[-limit:] if limit > 0 else items

    def clear_logs(self) -> None:
        with self._lock:
            self._logs.clear()

    def _render_response(self, method: str, path: str, req_body: str, req_headers: Dict[str, str]) -> Tuple[int, str]:
        with self._lock:
            seq = self._seq + 1
            clean_path = urllib.parse.urlsplit(path).path
            if clean_path in self._custom_routes:
                code, tpl = self._custom_routes[clean_path]
            elif (not self.allow_any_path) and clean_path != self.endpoint_path:
                return 404, json.dumps({"error": "Not Found", "path": clean_path})
            else:
                code = self.status_code
                tpl = self.response_template
            pat = self.pattern
            lo, hi = self.min_val, self.max_val

        now_iso = _rest_utc_now_iso()
        if pat == "echo":
            parsed_req: Any = req_body
            if req_body.lstrip().startswith(("{", "[")):
                try:
                    parsed_req = json.loads(req_body)
                except json.JSONDecodeError:
                    pass
            return code, json.dumps(
                {
                    "ok": True,
                    "seq": seq,
                    "method": method,
                    "path": path,
                    "body": parsed_req,
                    "headers": req_headers,
                    "ts": now_iso,
                },
                ensure_ascii=False,
            )

        span = max(1.0, hi - lo)
        if pat == "increment":
            val = round(lo + ((seq - 1) % (int(span) + 1)), 2)
        elif pat == "sine":
            mid = (lo + hi) / 2.0
            amp = (hi - lo) / 2.0
            val = round(mid + amp * math.sin(seq * 0.4), 2)
        elif pat == "random":
            val = round(random.uniform(lo, hi), 2)
        elif pat == "json_sensor" and clean_path not in self._custom_routes:
            mid = (lo + hi) / 2.0
            amp = (hi - lo) / 2.0
            val = round(mid + amp * math.sin(seq * 0.35), 2)
            return code, json.dumps(
                {
                    "ok": True,
                    "seq": seq,
                    "path": clean_path,
                    "value": val,
                    "temp_c": round(22.0 + 8.0 * math.sin(seq * 0.25), 2),
                    "hum_pct": round(55.0 + 12.0 * math.cos(seq * 0.2), 1),
                    "ts": now_iso,
                },
                ensure_ascii=False,
            )
        else:  # static or custom route
            val = round(lo, 2)

        body = (
            tpl.replace("{val}", str(val))
            .replace("{seq}", str(seq))
            .replace("{ts}", now_iso)
            .replace("{method}", method)
            .replace("{path}", clean_path)
        )
        return code, body

    def _record_log(self, entry: RestServerLogEntry) -> None:
        with self._lock:
            self._logs.append(entry)
        if self.on_request:
            try:
                self.on_request(entry)
            except Exception:
                pass

    def start(self) -> None:
        if self._running:
            return
        parent = self

        class _MockHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_cors(self) -> None:
                if parent.cors_enabled:
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD")
                    self.send_header("Access-Control-Allow-Headers", "*")

            def _handle_any(self, method: str) -> None:
                req_hdrs = {k: v for k, v in self.headers.items()}
                clen = int(self.headers.get("Content-Length") or "0")
                raw_req = self.rfile.read(clen) if clen > 0 else b""
                req_text = raw_req.decode("utf-8", errors="replace")

                if method == "OPTIONS" and parent.cors_enabled:
                    self.send_response(204)
                    self._send_cors()
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                delay_ms = parent.delay_ms
                if delay_ms > 0:
                    time.sleep(delay_ms / 1000.0)

                code, resp_text = parent._render_response(method, self.path, req_text, req_hdrs)
                resp_bytes = resp_text.encode("utf-8")

                with parent._lock:
                    parent._seq += 1
                    seq = parent._seq

                self.send_response(code)
                self._send_cors()
                self.send_header("Content-Type", f"{parent.content_type}; charset=utf-8")
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.send_header("X-Mock-Server", f"{__app_name__}/{__version__}")
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(resp_bytes)

                peer = f"{self.client_address[0]}:{self.client_address[1]}"
                parent._record_log(
                    RestServerLogEntry(
                        seq=seq,
                        timestamp=_rest_utc_now_iso(),
                        peer=peer,
                        method=method,
                        path=self.path,
                        status_code=code,
                        req_headers=req_hdrs,
                        req_body=req_text,
                        resp_body=resp_text,
                        delay_ms=delay_ms,
                    )
                )

            def do_GET(self) -> None:
                self._handle_any("GET")

            def do_POST(self) -> None:
                self._handle_any("POST")

            def do_PUT(self) -> None:
                self._handle_any("PUT")

            def do_PATCH(self) -> None:
                self._handle_any("PATCH")

            def do_DELETE(self) -> None:
                self._handle_any("DELETE")

            def do_HEAD(self) -> None:
                self._handle_any("HEAD")

            def do_OPTIONS(self) -> None:
                self._handle_any("OPTIONS")

        httpd = _ReusableThreadingHTTPServer((self.bind_ip, self.port), _MockHandler)
        self._httpd = httpd
        actual_host, actual_port = httpd.server_address[:2]
        self.bound_address = (actual_host, actual_port)
        self.port = actual_port
        self._running = True
        self._thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)
        self._thread = None


def export_rest_server_logs_json(logs: List[RestServerLogEntry], filepath: str) -> None:
    payload = {
        "tool": __app_name__,
        "version": __version__,
        "scan_type": "rest_mock_server",
        "total_requests": len(logs),
        "requests": [e.to_dict() for e in logs],
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def export_rest_server_logs_csv(logs: List[RestServerLogEntry], filepath: str) -> None:
    fieldnames = ["seq", "timestamp", "peer", "method", "path", "status_code", "delay_ms", "req_body", "resp_body"]
    with open(filepath, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for e in logs:
            writer.writerow(
                {
                    "seq": e.seq,
                    "timestamp": e.timestamp,
                    "peer": e.peer,
                    "method": e.method,
                    "path": e.path,
                    "status_code": e.status_code,
                    "delay_ms": e.delay_ms,
                    "req_body": e.req_body,
                    "resp_body": e.resp_body,
                }
            )


def export_rest_server_logs_markdown(logs: List[RestServerLogEntry], filepath: str) -> None:
    lines = [
        f"# {__app_name__} — Mock REST Server Log",
        "",
        f"- **Total Requests**: `{len(logs)}`",
        "",
        "| Seq | Peer | Method | Path | Status | Delay (ms) |",
        "|---:|---|---|---|---:|---:|",
    ]
    for e in logs:
        p_esc = e.path.replace("|", "\\|")
        lines.append(f"| {e.seq} | {e.peer} | {e.method} | `{p_esc}` | {e.status_code} | {e.delay_ms} |")
    lines.append("")
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
