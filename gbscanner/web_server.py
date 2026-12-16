"""Zero-dependency HTTP/JSON Web UI backend server for GBScanner."""

from __future__ import annotations

import http.server
import json
import os
import threading
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from . import __app_name__, __version__
from .bacnet import (
    BACNET_DEFAULT_PORT,
    BACNET_SIM_PATTERNS,
    BacnetSimDevice,
    bacnet_parse_object_ref,
    bacnet_read_object_list,
    bacnet_write_property,
    discover_bacnet_devices,
    poll_bacnet_points,
)
from .ethernet_ip import (
    EIP_DEFAULT_PORT,
    EIP_SIM_PATTERNS,
    EipClient,
    EipSimDevice,
    discover_eip_devices,
    poll_eip_targets,
)
from .interfaces import scan_network_interfaces
from .modbus import (
    MODBUS_FUNCTIONS,
    MODBUS_SIM_PATTERNS,
    ModbusDataStore,
    ModbusRtuSlaveServer,
    ModbusTcpSlaveServer,
    ModbusValueGenerator,
    list_serial_ports,
    parse_register_assignments,
    poll_modbus_rtu,
    poll_modbus_tcp,
    scan_modbus_rtu_slaves,
    scan_modbus_tcp_slaves,
    to_signed_16,
)
from .models import (
    BacnetPollResult,
    BacnetPollSample,
    BacnetScanResult,
    EipPollResult,
    EipPollSample,
    EipScanResult,
    HostNode,
    ModbusPollResult,
    ModbusPollSample,
    ModbusSlaveEntry,
    ModbusSlaveScanProgress,
    ModbusSlaveScanResult,
    MqttBrokerEntry,
    MqttBrokerScanResult,
    MqttMessage,
    MqttScanProgress,
    PingResult,
    PingSample,
    RestCallRecord,
    RestServerLogEntry,
    ScanConfig,
    ScanProgress,
    WsMessage,
)
from .mqtt import (
    MQTT_SIM_PATTERNS,
    MiniMqttBroker,
    MqttAutoPublisher,
    MqttClient,
    parse_mqtt_topics_spec,
    parse_mqtt_user_props,
    scan_mqtt_brokers,
)
from .probes import resolve_ping_target, run_ping_session
from .rest_api import (
    REST_AUTH_TYPES,
    REST_METHODS,
    REST_MOCK_PATTERNS,
    MockRestServer,
    normalize_rest_url,
    parse_rest_headers_spec,
    poll_rest_api,
)
from .scanner import IPScanner
from .targets import PORT_PRESETS, detect_local_interfaces, parse_ports_spec, parse_target_spec
from .trend import (
    DATARECORD_DIR,
    TrendSession,
    extract_numeric_fields,
    list_trend_csv_files,
    load_trend_from_csv,
)
from .usb import scan_usb_ports
from .web_ui import WEB_UI_HTML
from .websocket import (
    WS_REPLY_MODES,
    WS_SIM_PATTERNS,
    WebSocketClient,
    WebSocketSimServer,
)


class _WebReusableHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class GBScannerWebState:
    """Thread-safe controller owning all live protocol sessions for the Web UI."""

    def __init__(self, lang: str = "en", record_dir: str = DATARECORD_DIR) -> None:
        self.lang: str = "vi" if str(lang).lower() == "vi" else "en"
        self.record_dir: str = record_dir
        self._lock = threading.RLock()

        # 1. Network Scan
        self.scanner = IPScanner()
        self.scan_nodes: List[HostNode] = []
        self.scan_progress = ScanProgress()
        self.scanning = False
        self.scan_target = ""
        self.scan_error = ""
        self.scan_thread: Optional[threading.Thread] = None

        # 2. Ping
        self.ping_result: Optional[PingResult] = None
        self.ping_running = False
        self.ping_cancel: Optional[threading.Event] = None
        self.ping_thread: Optional[threading.Thread] = None
        self.ping_error = ""

        # 3. Modbus Poller / Scan / Sim
        self.mb_result: Optional[ModbusPollResult] = None
        self.mb_polling = False
        self.mb_cancel: Optional[threading.Event] = None
        self.mb_thread: Optional[threading.Thread] = None
        self.mb_error = ""

        self.mb_scan_result: Optional[ModbusSlaveScanResult] = None
        self.mb_scan_progress = ModbusSlaveScanProgress()
        self.mb_scanning = False
        self.mb_scan_cancel: Optional[threading.Event] = None
        self.mb_scan_thread: Optional[threading.Thread] = None
        self.mb_scan_error = ""

        self.mb_sim_store = ModbusDataStore()
        self.mb_sim_generator: Optional[ModbusValueGenerator] = None
        self.mb_sim_server: Optional[Any] = None
        self.mb_sim_proto = "tcp"
        self.mb_sim_unit = 1
        self.mb_sim_pattern = "static"

        # 4. MQTT Scan / Client / Broker
        self.mqtt_scan_result: Optional[MqttBrokerScanResult] = None
        self.mqtt_scan_progress = MqttScanProgress()
        self.mqtt_scanning = False
        self.mqtt_scan_cancel: Optional[threading.Event] = None
        self.mqtt_scan_thread: Optional[threading.Thread] = None
        self.mqtt_scan_error = ""

        self.mqtt_client: Optional[MqttClient] = None
        self.mqtt_autopub: Optional[MqttAutoPublisher] = None
        self.mqtt_autopub_on = False
        self.mqtt_broker: Optional[MiniMqttBroker] = None

        # 5. REST Client / Mock Server
        self.rest_records: List[RestCallRecord] = []
        self.rest_running = False
        self.rest_cancel: Optional[threading.Event] = None
        self.rest_thread: Optional[threading.Thread] = None
        self.rest_error = ""
        self.rest_server: Optional[MockRestServer] = None

        # 6. WebSocket Server / Client
        self.ws_server: Optional[WebSocketSimServer] = None
        self.ws_client: Optional[WebSocketClient] = None

        # 6b. BACnet/IP
        self.bac_scan_result: Optional[BacnetScanResult] = None
        self.bac_scanning = False
        self.bac_scan_cancel: Optional[threading.Event] = None
        self.bac_scan_thread: Optional[threading.Thread] = None
        self.bac_scan_error = ""
        self.bac_poll_result: Optional[BacnetPollResult] = None
        self.bac_polling = False
        self.bac_poll_cancel: Optional[threading.Event] = None
        self.bac_poll_thread: Optional[threading.Thread] = None
        self.bac_poll_error = ""
        self.bac_sim_device: Optional[BacnetSimDevice] = None

        # 6c. EtherNet/IP
        self.eip_scan_result: Optional[EipScanResult] = None
        self.eip_scanning = False
        self.eip_scan_cancel: Optional[threading.Event] = None
        self.eip_scan_thread: Optional[threading.Thread] = None
        self.eip_scan_error = ""
        self.eip_poll_result: Optional[EipPollResult] = None
        self.eip_polling = False
        self.eip_poll_cancel: Optional[threading.Event] = None
        self.eip_poll_thread: Optional[threading.Thread] = None
        self.eip_poll_error = ""
        self.eip_sim_device: Optional[EipSimDevice] = None

        # 7. Live Trend & CSV Recorder
        self.trend_source: str = "modbus"
        self.trend_session: TrendSession = TrendSession(
            protocol="modbus",
            title="Live Trend (Modbus)",
            window_size=120,
            max_channels=8,
            record_dir=self.record_dir,
        )
        self.trend_mb_signed: bool = False
        self.trend_mb_scale: float = 1.0
        self._last_sim_sample_ts: float = 0.0
        self._cached_ifaces: List[Dict[str, Any]] = []
        self._cached_serial_ports: List[Dict[str, Any]] = []
        self._last_hw_cache_ts: float = 0.0

    # --- Overview ---

    def overview(self) -> Dict[str, Any]:
        now = time.monotonic()
        if not self._cached_ifaces or (now - self._last_hw_cache_ts) >= 15.0:
            ifaces = detect_local_interfaces(include_loopback=False)
            self._cached_ifaces = [dict(i.__dict__) for i in ifaces]
            self._cached_serial_ports = list_serial_ports()
            self._last_hw_cache_ts = now
        return {
            "app_name": __app_name__,
            "version": __version__,
            "lang": self.lang,
            "record_dir": os.path.abspath(self.record_dir),
            "interfaces": list(self._cached_ifaces),
            "serial_ports": list(self._cached_serial_ports),
            "running": {
                "scan": self.scanning,
                "ping": self.ping_running,
                "modbus_poll": self.mb_polling,
                "modbus_scan": self.mb_scanning,
                "modbus_sim": bool(self.mb_sim_server and self.mb_sim_server.is_running),
                "mqtt_scan": self.mqtt_scanning,
                "mqtt_client": bool(self.mqtt_client and self.mqtt_client.is_connected),
                "mqtt_broker": bool(self.mqtt_broker and self.mqtt_broker.is_running),
                "rest_client": self.rest_running,
                "rest_server": bool(self.rest_server and self.rest_server.is_running),
                "ws_server": bool(self.ws_server and self.ws_server.is_running),
                "ws_client": bool(self.ws_client and self.ws_client.is_connected),
                "bacnet_scan": self.bac_scanning,
                "bacnet_poll": self.bac_polling,
                "bacnet_sim": bool(self.bac_sim_device and self.bac_sim_device.is_running),
                "eip_scan": self.eip_scanning,
                "eip_poll": self.eip_polling,
                "eip_sim": bool(self.eip_sim_device and self.eip_sim_device.is_running),
                "trend_recording": self.trend_session.is_recording,
            },
        }

    def stop_all(self) -> None:
        if self.trend_session.is_recording:
            self.trend_session.stop_record()
        self.scanner.cancel()
        self.stop_ping()
        self.stop_modbus_poll()
        self.stop_modbus_scan()
        self.stop_modbus_sim()
        self.stop_mqtt_scan()
        self.disconnect_mqtt_client()
        self.stop_mqtt_broker()
        self.stop_rest_client()
        self.stop_rest_server()
        self.stop_ws_server()
        self.disconnect_ws_client()
        self.stop_bacnet_scan()
        self.stop_bacnet_poll()
        self.stop_bacnet_sim()
        self.stop_eip_scan()
        self.stop_eip_poll()
        self.stop_eip_sim()

    # --- Trend ingestion helpers ---

    def _trend_feed(self, source: str, values: Dict[str, float], ts_iso: Optional[str] = None) -> None:
        with self._lock:
            if self.trend_source == source and not self.trend_session.is_playback and values:
                self.trend_session.add_sample(values, timestamp_iso=ts_iso)

    def _decode_mb(self, val: int, is_coil: bool) -> float:
        if is_coil:
            return 1.0 if val else 0.0
        v = to_signed_16(val) if self.trend_mb_signed else val
        return round(v * self.trend_mb_scale, 4)

    def select_trend_source(self, source: str, signed: Optional[bool] = None, scale: Optional[float] = None) -> Dict[str, Any]:
        with self._lock:
            if signed is not None:
                self.trend_mb_signed = bool(signed)
            if scale is not None and scale > 0:
                self.trend_mb_scale = float(scale)
            if self.trend_session.is_recording and source != self.trend_source:
                self.trend_session.stop_record()

            self.trend_source = source
            self.trend_session = TrendSession(
                protocol=source,
                title=f"Live Trend ({source.upper()})",
                window_size=120,
                max_channels=8,
                record_dir=self.record_dir,
            )
            self._backfill_trend(source)
        return self.get_trend_data()

    def _backfill_trend(self, source: str) -> None:
        base_m = time.monotonic()
        ts = self.trend_session
        if source == "ping" and self.ping_result:
            samples = list(self.ping_result.samples)
            for idx, s in enumerate(samples):
                if s.ok and s.rtt_ms is not None:
                    ts.add_sample({"RTT (ms)": float(s.rtt_ms)}, timestamp_iso=s.timestamp, mono_ts=base_m - (len(samples) - 1 - idx))
        elif source == "modbus" and self.mb_result:
            res = self.mb_result
            pref = {1: "CO", 2: "DI", 3: "HR", 4: "IR"}.get(res.function_code, "REG")
            is_coil = res.function_code in (1, 2)
            for idx, s in enumerate(res.samples):
                if s.ok and s.values:
                    vals = {f"{pref}[{res.address + i}]": self._decode_mb(v, is_coil) for i, v in enumerate(s.values[:8])}
                    ts.add_sample(vals, timestamp_iso=s.timestamp, mono_ts=base_m - (len(res.samples) - 1 - idx))
        elif source == "modbus_sim":
            self._sample_mb_sim_into_trend(force=True)
        elif source == "mqtt_client" and self.mqtt_client:
            msgs = [m for m in self.mqtt_client.get_messages(300) if m.direction == "RX"]
            for idx, m in enumerate(msgs):
                fields = extract_numeric_fields(m.payload_text, prefix=m.topic)
                if fields:
                    ts.add_sample(dict(fields), timestamp_iso=m.timestamp, mono_ts=base_m - (len(msgs) - 1 - idx) * 0.2)
        elif source == "mqtt_broker" and self.mqtt_broker:
            msgs = self.mqtt_broker.get_messages(300)
            for idx, m in enumerate(msgs):
                fields = extract_numeric_fields(m.payload_text, prefix=m.topic)
                if fields:
                    ts.add_sample(dict(fields), timestamp_iso=m.timestamp, mono_ts=base_m - (len(msgs) - 1 - idx) * 0.2)
        elif source == "rest_client":
            recs = list(self.rest_records)
            for idx, r in enumerate(recs):
                vals: Dict[str, float] = {}
                if r.rtt_ms is not None:
                    vals["RTT (ms)"] = float(r.rtt_ms)
                for k, v in extract_numeric_fields(r.resp_body):
                    vals[k] = v
                if vals:
                    ts.add_sample(vals, timestamp_iso=r.timestamp, mono_ts=base_m - (len(recs) - 1 - idx))
        elif source == "rest_server" and self.rest_server:
            logs = self.rest_server.get_logs(200)
            for idx, e in enumerate(logs):
                vals = dict(extract_numeric_fields(e.req_body))
                vals["resp_size (B)"] = float(e.resp_size)
                ts.add_sample(vals, timestamp_iso=e.timestamp, mono_ts=base_m - (len(logs) - 1 - idx) * 0.5)
        elif source == "ws_client" and self.ws_client:
            msgs = [m for m in self.ws_client.get_messages(300) if m.direction == "RX"]
            for idx, m in enumerate(msgs):
                fields = extract_numeric_fields(m.payload_text)
                if fields:
                    ts.add_sample(dict(fields), timestamp_iso=m.timestamp, mono_ts=base_m - (len(msgs) - 1 - idx) * 0.2)
        elif source == "ws_server" and self.ws_server:
            msgs = self.ws_server.get_messages(300)
            for idx, m in enumerate(msgs):
                fields = extract_numeric_fields(m.payload_text)
                if fields:
                    ts.add_sample(dict(fields), timestamp_iso=m.timestamp, mono_ts=base_m - (len(msgs) - 1 - idx) * 0.2)
        elif source == "bacnet" and self.bac_poll_result:
            samples = list(self.bac_poll_result.samples)
            for idx, s in enumerate(samples):
                vals = {k: float(v) for k, v in s.values.items() if isinstance(v, (int, float))}
                if vals:
                    ts.add_sample(vals, timestamp_iso=s.timestamp, mono_ts=base_m - (len(samples) - 1 - idx))
        elif source == "bacnet_sim" and self.bac_sim_device:
            vals = self.bac_sim_device.get_numeric_snapshot()
            if vals:
                ts.add_sample(vals)
        elif source == "eip" and self.eip_poll_result:
            samples = list(self.eip_poll_result.samples)
            for idx, s in enumerate(samples):
                vals = {k: float(v) for k, v in s.values.items() if isinstance(v, (int, float))}
                if vals:
                    ts.add_sample(vals, timestamp_iso=s.timestamp, mono_ts=base_m - (len(samples) - 1 - idx))
        elif source == "eip_sim" and self.eip_sim_device:
            vals = self.eip_sim_device.get_numeric_snapshot()
            if vals:
                ts.add_sample(vals)

    def _sample_mb_sim_into_trend(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self._last_sim_sample_ts) < 0.35:
            return
        self._last_sim_sample_ts = now
        raw = self.mb_sim_store.get_bank("hr", 0, 8)
        vals = {f"HR[{i}]": self._decode_mb(v, False) for i, v in enumerate(raw)}
        self._trend_feed("modbus_sim", vals)

    def get_trend_data(self, window: Optional[int] = None) -> Dict[str, Any]:
        with self._lock:
            if self.trend_source == "modbus_sim" and not self.trend_session.is_playback:
                self._sample_mb_sim_into_trend(force=False)
            elif self.trend_source == "bacnet_sim" and self.bac_sim_device and not self.trend_session.is_playback:
                now = time.monotonic()
                if (now - self._last_sim_sample_ts) >= 0.35:
                    self._last_sim_sample_ts = now
                    vals = self.bac_sim_device.get_numeric_snapshot()
                    if vals:
                        self._trend_feed("bacnet_sim", vals)
            elif self.trend_source == "eip_sim" and self.eip_sim_device and not self.trend_session.is_playback:
                now = time.monotonic()
                if (now - self._last_sim_sample_ts) >= 0.35:
                    self._last_sim_sample_ts = now
                    vals = self.eip_sim_device.get_numeric_snapshot()
                    if vals:
                        self._trend_feed("eip_sim", vals)
            ts = self.trend_session
            win = ts.window_size if window is None else max(0, int(window))
            channels_out = []
            for ch in ts.get_channels():
                pts, s_i, e_i, tot = ch.visible_slice(window=win, offset=0)
                lv, mn, av, mx = ch.stats(window=win, offset=0)
                t0 = pts[0][0] if pts else 0.0
                channels_out.append(
                    {
                        "name": ch.name,
                        "enabled": ch.enabled,
                        "count": tot,
                        "last": lv,
                        "min": mn,
                        "avg": av,
                        "max": mx,
                        "points": [[round(t - t0, 3), v] for t, v in pts],
                    }
                )
            return {
                "source": self.trend_source,
                "title": ts.title,
                "is_playback": ts.is_playback,
                "source_csv_path": ts.source_csv_path,
                "recording": ts.is_recording,
                "record_filepath": ts.record_filepath,
                "record_filename": os.path.basename(ts.record_filepath) if ts.record_filepath else None,
                "record_rows": ts.record_rows,
                "record_elapsed_sec": round(ts.record_elapsed_sec, 1),
                "total_samples": ts.total_samples,
                "filter": list(ts.channel_filter),
                "mb_signed": self.trend_mb_signed,
                "mb_scale": self.trend_mb_scale,
                "channels": channels_out,
            }

    # --- 1. Network Scan ---

    def start_scan(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        target = (payload.get("target") or "").strip()
        if not target:
            ifaces = detect_local_interfaces(include_loopback=False)
            target = ifaces[0].cidr if ifaces else "192.168.1.0/24"
        profile = (payload.get("profile") or "standard").strip().lower()
        if profile not in PORT_PRESETS:
            profile = "standard"
        ports_raw = (payload.get("ports") or "").strip()
        ports = parse_ports_spec(ports_raw) if ports_raw else list(PORT_PRESETS[profile])
        resolved = parse_target_spec(target, max_hosts=4096)
        timeout = max(0.15, float(payload.get("timeout", 0.8)))
        workers = max(1, min(256, int(payload.get("workers", 96))))
        do_snmp = bool(payload.get("snmp", False))

        self.scanner.cancel()
        if self.scan_thread and self.scan_thread.is_alive():
            self.scan_thread.join(timeout=1.0)

        with self._lock:
            self.scan_target = target
            self.scan_nodes = []
            self.scan_error = ""
            self.scan_progress = ScanProgress(phase="starting", total_hosts=len(resolved))
            self.scanning = True

        cfg = ScanConfig(
            target_spec=target,
            ports=ports,
            profile_name="custom" if ports_raw else profile,
            timeout=timeout,
            ping_timeout=timeout,
            workers=workers,
            do_snmp=do_snmp,
        )

        def _on_prog(p: ScanProgress) -> None:
            with self._lock:
                self.scan_progress = ScanProgress(**p.__dict__)

        def _on_node(node: HostNode) -> None:
            with self._lock:
                for i, cur in enumerate(self.scan_nodes):
                    if cur.ip == node.ip:
                        self.scan_nodes[i] = node
                        break
                else:
                    self.scan_nodes.append(node)

        def _worker() -> None:
            try:
                res = self.scanner.scan(cfg, on_progress=_on_prog, on_node_update=_on_node)
                with self._lock:
                    self.scan_nodes = res
            except Exception as exc:
                with self._lock:
                    self.scan_error = str(exc)
            finally:
                with self._lock:
                    self.scanning = False

        self.scan_thread = threading.Thread(target=_worker, daemon=True)
        self.scan_thread.start()
        return {"ok": True, "target": target, "total_hosts": len(resolved)}

    def deep_inspect(self, ip: str) -> Dict[str, Any]:
        with self._lock:
            node = next((n for n in self.scan_nodes if n.ip == ip), None)
        if node is None:
            raise ValueError(f"Host '{ip}' not found in current scan.")
        updated = self.scanner.deep_inspect_host(node, timeout=0.8)
        with self._lock:
            for i, cur in enumerate(self.scan_nodes):
                if cur.ip == updated.ip:
                    self.scan_nodes[i] = updated
                    break
        return {"ok": True, "node": updated.to_dict()}

    def get_scan_status(self) -> Dict[str, Any]:
        with self._lock:
            nodes = sorted(self.scan_nodes, key=lambda n: n.ip_int)
            return {
                "scanning": self.scanning,
                "target": self.scan_target,
                "error": self.scan_error,
                "progress": self.scan_progress.__dict__,
                "nodes": [n.to_dict() for n in nodes],
            }

    # --- 2. Ping ---

    def stop_ping(self) -> None:
        if self.ping_cancel:
            self.ping_cancel.set()
        if self.ping_thread and self.ping_thread.is_alive():
            self.ping_thread.join(timeout=1.0)
        with self._lock:
            self.ping_running = False

    def start_ping(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        target = (payload.get("target") or "").strip()
        resolved_ip = resolve_ping_target(target)
        count = max(0, int(payload.get("count", 0)))
        interval = max(0.0, float(payload.get("interval", 1.0)))
        timeout = max(0.2, float(payload.get("timeout", 1.0)))

        self.stop_ping()
        cancel_ev = threading.Event()
        self.ping_cancel = cancel_ev
        init_res = PingResult(target=target, resolved_ip=resolved_ip, count=count, interval_sec=interval, timeout_sec=timeout)
        with self._lock:
            self.ping_result = init_res
            self.ping_error = ""
            self.ping_running = True

        def _on_sample(s: PingSample) -> None:
            with self._lock:
                if self.ping_result:
                    self.ping_result.samples.append(s)
            if s.ok and s.rtt_ms is not None:
                self._trend_feed("ping", {"RTT (ms)": float(s.rtt_ms)}, ts_iso=s.timestamp)

        def _worker() -> None:
            try:
                res = run_ping_session(target=target, count=count, interval=interval, timeout=timeout, on_sample=_on_sample, cancel_event=cancel_ev)
                with self._lock:
                    self.ping_result = res
            except Exception as exc:
                with self._lock:
                    self.ping_error = str(exc)
            finally:
                with self._lock:
                    self.ping_running = False

        self.ping_thread = threading.Thread(target=_worker, daemon=True)
        self.ping_thread.start()
        return {"ok": True, "target": target, "resolved_ip": resolved_ip}

    def get_ping_status(self) -> Dict[str, Any]:
        with self._lock:
            res = self.ping_result
            return {
                "running": self.ping_running,
                "error": self.ping_error,
                "result": res.to_dict() if res else None,
            }

    # --- 3. Modbus Poller / Scan / Simulator ---

    def stop_modbus_poll(self) -> None:
        if self.mb_cancel:
            self.mb_cancel.set()
        if self.mb_thread and self.mb_thread.is_alive():
            self.mb_thread.join(timeout=1.0)
        with self._lock:
            self.mb_polling = False

    def start_modbus_poll(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        proto = (payload.get("protocol") or "tcp").strip().lower()
        fc = int(payload.get("fc", 3))
        addr = int(payload.get("address", 0))
        qty = int(payload.get("quantity", 10))
        unit = int(payload.get("unit_id", 1))
        count = int(payload.get("count", 0))
        interval = float(payload.get("interval", 1.0))
        timeout = max(0.2, float(payload.get("timeout", 1.0)))

        self.stop_modbus_poll()
        cancel_ev = threading.Event()
        self.mb_cancel = cancel_ev

        if proto == "tcp":
            ip = (payload.get("ip") or "127.0.0.1").strip()
            port = int(payload.get("port", 502))
            tgt_label = f"{ip}:{port}"
            serial_p = None
        else:
            com = (payload.get("com_port") or "").strip()
            baud = int(payload.get("baudrate", 9600))
            bytesize = int(payload.get("bytesize", 8))
            parity = (payload.get("parity") or "N").strip().upper()
            stopbits = int(payload.get("stopbits", 1))
            tgt_label = com
            serial_p = {"baudrate": baud, "bytesize": bytesize, "parity": parity, "stopbits": stopbits}

        init_res = ModbusPollResult(
            protocol="modbus_tcp" if proto == "tcp" else "modbus_rtu",
            target=tgt_label,
            unit_id=unit,
            function_code=fc,
            function_name=MODBUS_FUNCTIONS.get(fc, f"FC {fc}"),
            address=addr,
            quantity=qty,
            count=count,
            interval_sec=interval,
            timeout_sec=timeout,
            serial_params=serial_p,
        )
        with self._lock:
            self.mb_result = init_res
            self.mb_error = ""
            self.mb_polling = True

        pref = {1: "CO", 2: "DI", 3: "HR", 4: "IR"}.get(fc, "REG")
        is_coil = fc in (1, 2)

        def _on_sample(s: ModbusPollSample) -> None:
            with self._lock:
                if self.mb_result:
                    self.mb_result.samples.append(s)
            if s.ok and s.values:
                vals = {f"{pref}[{addr + i}]": self._decode_mb(v, is_coil) for i, v in enumerate(s.values[:8])}
                self._trend_feed("modbus", vals, ts_iso=s.timestamp)

        def _worker() -> None:
            try:
                if proto == "tcp":
                    res = poll_modbus_tcp(ip=ip, port=port, unit_id=unit, function_code=fc, address=addr, quantity=qty, count=count, interval=interval, timeout=timeout, on_sample=_on_sample, cancel_event=cancel_ev)
                else:
                    res = poll_modbus_rtu(com_port=com, baudrate=baud, bytesize=bytesize, parity=parity, stopbits=stopbits, unit_id=unit, function_code=fc, address=addr, quantity=qty, count=count, interval=interval, timeout=timeout, on_sample=_on_sample, cancel_event=cancel_ev)
                with self._lock:
                    self.mb_result = res
            except Exception as exc:
                with self._lock:
                    self.mb_error = str(exc)
            finally:
                with self._lock:
                    self.mb_polling = False

        self.mb_thread = threading.Thread(target=_worker, daemon=True)
        self.mb_thread.start()
        return {"ok": True, "target": tgt_label}

    def get_modbus_poll_status(self) -> Dict[str, Any]:
        with self._lock:
            res = self.mb_result
            if not res:
                return {"polling": self.mb_polling, "error": self.mb_error, "result": None}
            d = res.to_dict()
            # Keep payload light for fast polling (last 80 samples)
            d["samples"] = d["samples"][-80:]
            return {"polling": self.mb_polling, "error": self.mb_error, "result": d}

    def stop_modbus_scan(self) -> None:
        if self.mb_scan_cancel:
            self.mb_scan_cancel.set()
        if self.mb_scan_thread and self.mb_scan_thread.is_alive():
            self.mb_scan_thread.join(timeout=1.0)
        with self._lock:
            self.mb_scanning = False

    def start_modbus_scan(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        proto = (payload.get("protocol") or "tcp").strip().lower()
        unit_spec = (payload.get("unit_spec") or "1-32").strip()
        fc = int(payload.get("fc", 3))
        addr = int(payload.get("address", 0))
        timeout = max(0.15, float(payload.get("timeout", 0.5)))

        self.stop_modbus_scan()
        cancel_ev = threading.Event()
        self.mb_scan_cancel = cancel_ev
        with self._lock:
            self.mb_scan_result = ModbusSlaveScanResult(
                protocol="modbus_tcp" if proto == "tcp" else "modbus_rtu",
                target_spec=str(payload.get("target") or payload.get("com_port") or ""),
                unit_spec=unit_spec,
                function_code=fc,
                address=addr,
                quantity=max(1, int(payload.get("quantity", 1))),
                timeout_sec=timeout,
                port=int(payload.get("port", 502)) if proto == "tcp" else None,
            )
            self.mb_scan_progress = ModbusSlaveScanProgress(phase="scanning")
            self.mb_scan_error = ""
            self.mb_scanning = True

        def _on_found(e: ModbusSlaveEntry) -> None:
            with self._lock:
                if self.mb_scan_result:
                    self.mb_scan_result.slaves.append(e)

        def _on_prog(p: ModbusSlaveScanProgress) -> None:
            with self._lock:
                self.mb_scan_progress = ModbusSlaveScanProgress(**p.__dict__)

        def _worker() -> None:
            try:
                if proto == "tcp":
                    res = scan_modbus_tcp_slaves(
                        target_spec=(payload.get("target") or "127.0.0.1").strip(),
                        port=int(payload.get("port", 502)),
                        unit_spec=unit_spec,
                        function_code=fc,
                        address=addr,
                        timeout=timeout,
                        workers=min(64, max(1, int(payload.get("workers", 32)))),
                        on_found=_on_found,
                        on_progress=_on_prog,
                        cancel_event=cancel_ev,
                    )
                else:
                    res = scan_modbus_rtu_slaves(
                        com_port=(payload.get("com_port") or "").strip(),
                        baudrate=int(payload.get("baudrate", 9600)),
                        bytesize=int(payload.get("bytesize", 8)),
                        parity=(payload.get("parity") or "N").strip().upper(),
                        stopbits=int(payload.get("stopbits", 1)),
                        unit_spec=unit_spec,
                        function_code=fc,
                        address=addr,
                        timeout=timeout,
                        on_found=_on_found,
                        on_progress=_on_prog,
                        cancel_event=cancel_ev,
                    )
                with self._lock:
                    self.mb_scan_result = res
            except Exception as exc:
                with self._lock:
                    self.mb_scan_error = str(exc)
            finally:
                with self._lock:
                    self.mb_scanning = False

        self.mb_scan_thread = threading.Thread(target=_worker, daemon=True)
        self.mb_scan_thread.start()
        return {"ok": True}

    def get_modbus_scan_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "scanning": self.mb_scanning,
                "error": self.mb_scan_error,
                "progress": self.mb_scan_progress.__dict__,
                "result": self.mb_scan_result.to_dict() if self.mb_scan_result else None,
            }

    def stop_modbus_sim(self) -> None:
        if self.mb_sim_server:
            try:
                self.mb_sim_server.stop()
            except Exception:
                pass
            self.mb_sim_server = None
        if self.mb_sim_generator:
            try:
                self.mb_sim_generator.stop()
            except Exception:
                pass
            self.mb_sim_generator = None

    def start_modbus_sim(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.stop_modbus_sim()
        proto = (payload.get("protocol") or "tcp").strip().lower()
        unit_id = int(payload.get("unit_id", 1))
        any_unit = bool(payload.get("any_unit", False))
        pattern = (payload.get("pattern") or "static").strip().lower()
        if pattern not in MODBUS_SIM_PATTERNS:
            pattern = "static"
        start_addr = int(payload.get("start_addr", 0))
        reg_count = max(1, int(payload.get("reg_count", 20)))
        min_val = int(payload.get("min_val", 0))
        max_val = int(payload.get("max_val", 1000))
        tick = max(0.1, float(payload.get("tick", 1.0)))

        gen = ModbusValueGenerator(
            datastore=self.mb_sim_store,
            pattern=pattern,
            start_addr=start_addr,
            count=reg_count,
            min_val=min_val,
            max_val=max_val,
            interval_sec=tick,
        )
        if proto == "tcp":
            bind_ip = (payload.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0"
            port = int(payload.get("port", 502))
            srv: Any = ModbusTcpSlaveServer(
                bind_ip=bind_ip,
                port=port,
                unit_id=unit_id,
                accept_any_unit=any_unit,
                datastore=self.mb_sim_store,
                generator=gen,
            )
        else:
            srv = ModbusRtuSlaveServer(
                com_port=(payload.get("com_port") or "").strip(),
                baudrate=int(payload.get("baudrate", 9600)),
                bytesize=int(payload.get("bytesize", 8)),
                parity=(payload.get("parity") or "N").strip().upper(),
                stopbits=int(payload.get("stopbits", 1)),
                unit_id=unit_id,
                accept_any_unit=any_unit,
                datastore=self.mb_sim_store,
                generator=gen,
            )
        srv.start()
        self.mb_sim_proto = proto
        self.mb_sim_unit = unit_id
        self.mb_sim_pattern = pattern
        self.mb_sim_generator = gen
        self.mb_sim_server = srv
        return self.get_modbus_sim_status()

    def set_modbus_sim_values(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        bank = (payload.get("bank") or "hr").strip().lower()
        spec = (payload.get("spec") or "").strip()
        is_coil = bank in ("co", "di")
        assigns = parse_register_assignments(spec, is_coil=is_coil)
        self.mb_sim_store.apply_assignments(bank, assigns)
        return self.get_modbus_sim_status(bank=bank)

    def get_modbus_sim_status(self, bank: str = "hr", start: int = 0, count: int = 24) -> Dict[str, Any]:
        srv = self.mb_sim_server
        vals = self.mb_sim_store.get_bank(bank, max(0, start), max(1, min(100, count)))
        logs = srv.get_logs(80) if srv else []
        bound = list(srv.bound_address) if (srv and hasattr(srv, "bound_address")) else None
        return {
            "running": bool(srv and srv.is_running),
            "protocol": self.mb_sim_proto,
            "bound_address": bound,
            "unit_id": self.mb_sim_unit,
            "pattern": self.mb_sim_pattern,
            "request_count": srv.request_count if srv else 0,
            "bank": bank,
            "start": start,
            "values": vals,
            "logs": [e.to_dict() for e in logs],
        }

    # --- 4. MQTT ---

    def stop_mqtt_scan(self) -> None:
        if self.mqtt_scan_cancel:
            self.mqtt_scan_cancel.set()
        if self.mqtt_scan_thread and self.mqtt_scan_thread.is_alive():
            self.mqtt_scan_thread.join(timeout=1.0)
        with self._lock:
            self.mqtt_scanning = False

    def start_mqtt_scan(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        target = (payload.get("target") or "127.0.0.1").strip()
        port = int(payload.get("port", 1883))
        use_tls = bool(payload.get("tls", False))
        timeout = max(0.2, float(payload.get("timeout", 0.8)))

        self.stop_mqtt_scan()
        cancel_ev = threading.Event()
        self.mqtt_scan_cancel = cancel_ev
        with self._lock:
            self.mqtt_scan_result = MqttBrokerScanResult(target_spec=target, port=port, use_tls=use_tls, timeout_sec=timeout)
            self.mqtt_scan_progress = MqttScanProgress(phase="scanning")
            self.mqtt_scan_error = ""
            self.mqtt_scanning = True

        def _on_found(b: MqttBrokerEntry) -> None:
            with self._lock:
                if self.mqtt_scan_result:
                    self.mqtt_scan_result.brokers.append(b)

        def _on_prog(p: MqttScanProgress) -> None:
            with self._lock:
                self.mqtt_scan_progress = MqttScanProgress(**p.__dict__)

        def _worker() -> None:
            try:
                res = scan_mqtt_brokers(
                    target_spec=target,
                    port=port,
                    use_tls=use_tls,
                    tls_verify=bool(payload.get("tls_verify", False)),
                    username=(payload.get("username") or "").strip() or None,
                    password=payload.get("password") or None,
                    timeout=timeout,
                    workers=min(64, max(1, int(payload.get("workers", 32)))),
                    version=str(payload.get("version") or "auto"),
                    on_found=_on_found,
                    on_progress=_on_prog,
                    cancel_event=cancel_ev,
                )
                with self._lock:
                    self.mqtt_scan_result = res
            except Exception as exc:
                with self._lock:
                    self.mqtt_scan_error = str(exc)
            finally:
                with self._lock:
                    self.mqtt_scanning = False

        self.mqtt_scan_thread = threading.Thread(target=_worker, daemon=True)
        self.mqtt_scan_thread.start()
        return {"ok": True}

    def get_mqtt_scan_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "scanning": self.mqtt_scanning,
                "error": self.mqtt_scan_error,
                "progress": self.mqtt_scan_progress.__dict__,
                "result": self.mqtt_scan_result.to_dict() if self.mqtt_scan_result else None,
            }

    def disconnect_mqtt_client(self) -> None:
        if self.mqtt_autopub:
            try:
                self.mqtt_autopub.stop()
            except Exception:
                pass
            self.mqtt_autopub = None
        self.mqtt_autopub_on = False
        if self.mqtt_client:
            try:
                self.mqtt_client.disconnect()
            except Exception:
                pass
            self.mqtt_client = None

    def connect_mqtt_client(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.disconnect_mqtt_client()

        def _on_msg(m: MqttMessage) -> None:
            if m.direction == "RX":
                fields = extract_numeric_fields(m.payload_text, prefix=m.topic)
                if fields:
                    self._trend_feed("mqtt_client", dict(fields), ts_iso=m.timestamp)

        cli = MqttClient(
            host=(payload.get("host") or "127.0.0.1").strip(),
            port=int(payload.get("port", 1883)),
            client_id=(payload.get("client_id") or "").strip(),
            username=(payload.get("username") or "").strip() or None,
            password=payload.get("password") or None,
            keepalive=int(payload.get("keepalive", 30)),
            use_tls=bool(payload.get("tls", False)),
            tls_verify=bool(payload.get("tls_verify", False)),
            timeout=3.0,
            on_message=_on_msg,
            version=str(payload.get("version") or "auto"),
            content_type=str(payload.get("content_type") or ""),
            message_expiry=max(0, int(payload.get("message_expiry") or 0)),
            user_properties=parse_mqtt_user_props(str(payload.get("user_properties") or "")),
        )
        cli.connect()
        sub_spec = (payload.get("topics") or "#").strip()
        if sub_spec:
            cli.subscribe(parse_mqtt_topics_spec(sub_spec), qos=int(payload.get("qos", 0)))
        self.mqtt_client = cli
        return self.get_mqtt_client_status()

    def get_mqtt_client_status(self) -> Dict[str, Any]:
        cli = self.mqtt_client
        return {
            "connected": bool(cli and cli.is_connected),
            "host": cli.host if cli else "",
            "port": cli.port if cli else 1883,
            "client_id": cli.client_id if cli else "",
            "protocol_version": cli.version_label if cli else "auto",
            "capabilities": dict(cli.server_capabilities) if cli else {},
            "autopub_on": self.mqtt_autopub_on,
            "rx_count": cli.rx_count if cli else 0,
            "tx_count": cli.tx_count if cli else 0,
            "messages": [m.to_dict() for m in cli.get_messages(150)] if cli else [],
        }

    def stop_mqtt_broker(self) -> None:
        if self.mqtt_broker:
            try:
                self.mqtt_broker.stop()
            except Exception:
                pass
            self.mqtt_broker = None

    def start_mqtt_broker(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.stop_mqtt_broker()

        def _on_msg(m: MqttMessage) -> None:
            fields = extract_numeric_fields(m.payload_text, prefix=m.topic)
            if fields:
                self._trend_feed("mqtt_broker", dict(fields), ts_iso=m.timestamp)

        brk = MiniMqttBroker(
            bind_ip=(payload.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0",
            port=int(payload.get("port", 1883)),
            allow_anonymous=bool(payload.get("allow_anonymous", True)),
            username=(payload.get("username") or "").strip(),
            password=payload.get("password") or "",
            on_message=_on_msg,
        )
        brk.start()
        self.mqtt_broker = brk
        return self.get_mqtt_broker_status()

    def get_mqtt_broker_status(self) -> Dict[str, Any]:
        brk = self.mqtt_broker
        return {
            "running": bool(brk and brk.is_running),
            "bound_address": list(brk.bound_address) if brk else None,
            "allow_anonymous": brk.allow_anonymous if brk else True,
            "clients": [c.to_dict() for c in brk.get_clients()] if brk else [],
            "messages": [m.to_dict() for m in brk.get_messages(150)] if brk else [],
        }

    # --- 5. REST ---

    def stop_rest_client(self) -> None:
        if self.rest_cancel:
            self.rest_cancel.set()
        if self.rest_thread and self.rest_thread.is_alive():
            self.rest_thread.join(timeout=1.0)
        with self._lock:
            self.rest_running = False

    def start_rest_client(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        url = normalize_rest_url(payload.get("url") or "")
        method = (payload.get("method") or "GET").strip().upper()
        if method not in REST_METHODS:
            raise ValueError(f"Unsupported HTTP method '{method}'.")
        auth_type = (payload.get("auth_type") or "none").strip().lower()
        if auth_type not in REST_AUTH_TYPES:
            auth_type = "none"
        headers = parse_rest_headers_spec(payload.get("headers") or "")
        body = payload.get("body") or ""
        count = max(0, int(payload.get("count", 1)))
        interval = max(0.0, float(payload.get("interval", 1.0)))
        timeout = max(0.2, float(payload.get("timeout", 5.0)))

        self.stop_rest_client()
        cancel_ev = threading.Event()
        self.rest_cancel = cancel_ev
        with self._lock:
            self.rest_error = ""
            self.rest_running = True

        def _on_rec(rec: RestCallRecord) -> None:
            with self._lock:
                rec.seq = len(self.rest_records) + 1
                self.rest_records.append(rec)
                if len(self.rest_records) > 200:
                    self.rest_records = self.rest_records[-200:]
            vals: Dict[str, float] = {}
            if rec.rtt_ms is not None:
                vals["RTT (ms)"] = float(rec.rtt_ms)
            for k, v in extract_numeric_fields(rec.resp_body):
                vals[k] = v
            if vals:
                self._trend_feed("rest_client", vals, ts_iso=rec.timestamp)

        def _worker() -> None:
            try:
                poll_rest_api(
                    url=url,
                    method=method,
                    headers=headers,
                    body=body,
                    auth_type=auth_type,
                    auth_token=payload.get("auth_token") or "",
                    auth_user=payload.get("auth_user") or "",
                    auth_pass=payload.get("auth_pass") or "",
                    api_key_header=payload.get("api_key_header") or "X-API-Key",
                    timeout=timeout,
                    verify_tls=bool(payload.get("verify_tls", False)),
                    count=count,
                    interval=interval,
                    on_record=_on_rec,
                    cancel_event=cancel_ev,
                )
            except Exception as exc:
                with self._lock:
                    self.rest_error = str(exc)
            finally:
                with self._lock:
                    self.rest_running = False

        self.rest_thread = threading.Thread(target=_worker, daemon=True)
        self.rest_thread.start()
        return {"ok": True}

    def get_rest_client_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "running": self.rest_running,
                "error": self.rest_error,
                "records": [r.to_dict() for r in self.rest_records[-80:]],
            }

    def stop_rest_server(self) -> None:
        if self.rest_server:
            try:
                self.rest_server.stop()
            except Exception:
                pass
            self.rest_server = None

    def start_rest_server(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.stop_rest_server()

        def _on_req(entry: RestServerLogEntry) -> None:
            vals = dict(extract_numeric_fields(entry.req_body))
            vals["resp_size (B)"] = float(entry.resp_size)
            self._trend_feed("rest_server", vals, ts_iso=entry.timestamp)

        pat = (payload.get("pattern") or "json_sensor").strip().lower()
        if pat not in REST_MOCK_PATTERNS:
            pat = "json_sensor"
        srv = MockRestServer(
            bind_ip=(payload.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0",
            port=int(payload.get("port", 8080)),
            endpoint_path=(payload.get("path") or "/api/data").strip() or "/api/data",
            allow_any_path=bool(payload.get("allow_any_path", True)),
            status_code=int(payload.get("status_code", 200)),
            response_template=payload.get("template") or '{"ok":true,"seq":{seq},"value":{val},"ts":"{ts}"}',
            pattern=pat,
            min_val=float(payload.get("min_val", 0.0)),
            max_val=float(payload.get("max_val", 100.0)),
            delay_ms=max(0, int(payload.get("delay_ms", 0))),
            cors_enabled=bool(payload.get("cors", True)),
            on_request=_on_req,
        )
        srv.start()
        self.rest_server = srv
        return self.get_rest_server_status()

    def get_rest_server_status(self) -> Dict[str, Any]:
        srv = self.rest_server
        return {
            "running": bool(srv and srv.is_running),
            "bound_address": list(srv.bound_address) if srv else None,
            "path": srv.endpoint_path if srv else "/api/data",
            "status_code": srv.status_code if srv else 200,
            "pattern": srv.pattern if srv else "json_sensor",
            "request_count": srv.request_count if srv else 0,
            "routes": {k: {"status": v[0], "body": v[1]} for k, v in srv.get_routes().items()} if srv else {},
            "logs": [e.to_dict() for e in srv.get_logs(120)] if srv else [],
        }

    # --- 6. WebSocket ---

    def stop_ws_server(self) -> None:
        if self.ws_server:
            try:
                self.ws_server.stop()
            except Exception:
                pass
            self.ws_server = None

    def start_ws_server(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.stop_ws_server()

        def _on_msg(m: WsMessage) -> None:
            fields = extract_numeric_fields(m.payload_text)
            if fields:
                self._trend_feed("ws_server", dict(fields), ts_iso=m.timestamp)

        reply = (payload.get("reply_mode") or "echo").strip().lower()
        if reply not in WS_REPLY_MODES:
            reply = "echo"
        pat = (payload.get("pattern") or "json_sensor").strip().lower()
        if pat not in WS_SIM_PATTERNS:
            pat = "json_sensor"

        srv = WebSocketSimServer(
            bind_ip=(payload.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0",
            port=int(payload.get("port", 8765)),
            path=(payload.get("path") or "/ws").strip() or "/ws",
            accept_any_path=bool(payload.get("accept_any_path", True)),
            reply_mode=reply,
            pattern=pat,
            payload_template=payload.get("template") or '{"seq":{seq},"value":{val},"ts":"{ts}"}',
            min_val=float(payload.get("min_val", 0.0)),
            max_val=float(payload.get("max_val", 100.0)),
            interval_sec=max(0.1, float(payload.get("interval", 1.0))),
            auto_push=bool(payload.get("auto_push", False)),
            on_message=_on_msg,
        )
        srv.start()
        self.ws_server = srv
        return self.get_ws_server_status()

    def get_ws_server_status(self) -> Dict[str, Any]:
        srv = self.ws_server
        return {
            "running": bool(srv and srv.is_running),
            "bound_address": list(srv.bound_address) if srv else None,
            "path": srv.path if srv else "/ws",
            "reply_mode": srv.reply_mode if srv else "echo",
            "auto_push": srv.auto_push if srv else False,
            "pattern": srv.pattern if srv else "json_sensor",
            "clients": [c.to_dict() for c in srv.get_clients()] if srv else [],
            "messages": [m.to_dict() for m in srv.get_messages(150)] if srv else [],
        }

    def disconnect_ws_client(self) -> None:
        if self.ws_client:
            try:
                self.ws_client.close()
            except Exception:
                pass
            self.ws_client = None

    def connect_ws_client(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.disconnect_ws_client()

        def _on_msg(m: WsMessage) -> None:
            if m.direction == "RX":
                fields = extract_numeric_fields(m.payload_text)
                if fields:
                    self._trend_feed("ws_client", dict(fields), ts_iso=m.timestamp)

        headers = parse_rest_headers_spec(payload.get("headers") or "")
        cli = WebSocketClient(
            url=(payload.get("url") or "").strip(),
            headers=headers,
            verify_tls=bool(payload.get("verify_tls", False)),
            timeout=max(0.5, float(payload.get("timeout", 4.0))),
            on_message=_on_msg,
        )
        cli.connect()
        self.ws_client = cli
        return self.get_ws_client_status()

    def get_ws_client_status(self) -> Dict[str, Any]:
        cli = self.ws_client
        return {
            "connected": bool(cli and cli.is_connected),
            "url": cli.url if cli else "",
            "rx_count": cli.rx_count if cli else 0,
            "tx_count": cli.tx_count if cli else 0,
            "messages": [m.to_dict() for m in cli.get_messages(150)] if cli else [],
        }

    # --- 7. BACnet/IP ---

    def stop_bacnet_scan(self) -> None:
        if self.bac_scan_cancel:
            self.bac_scan_cancel.set()
        if self.bac_scan_thread and self.bac_scan_thread.is_alive():
            self.bac_scan_thread.join(timeout=1.0)
        with self._lock:
            self.bac_scanning = False

    def start_bacnet_scan(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        target = (payload.get("target") or "255.255.255.255").strip() or "255.255.255.255"
        port = max(1, min(65535, int(payload.get("port", BACNET_DEFAULT_PORT))))
        timeout = max(0.3, float(payload.get("timeout", 2.0)))
        low = int(payload["low_limit"]) if str(payload.get("low_limit", "")).strip().isdigit() else None
        high = int(payload["high_limit"]) if str(payload.get("high_limit", "")).strip().isdigit() else None
        enrich = bool(payload.get("enrich", True))
        self.stop_bacnet_scan()
        cancel_ev = threading.Event()
        self.bac_scan_cancel = cancel_ev
        with self._lock:
            self.bac_scan_result = BacnetScanResult(target=target, port=port, low_limit=low, high_limit=high)
            self.bac_scan_error = ""
            self.bac_scanning = True

        def _worker() -> None:
            try:
                res = discover_bacnet_devices(target=target, port=port, timeout_sec=timeout, low_limit=low, high_limit=high, enrich=enrich, stop_event=cancel_ev)
                with self._lock:
                    self.bac_scan_result = res
            except Exception as exc:
                with self._lock:
                    self.bac_scan_error = str(exc)
            finally:
                with self._lock:
                    self.bac_scanning = False

        self.bac_scan_thread = threading.Thread(target=_worker, daemon=True)
        self.bac_scan_thread.start()
        return {"ok": True}

    def get_bacnet_scan_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "scanning": self.bac_scanning,
                "error": self.bac_scan_error,
                "result": self.bac_scan_result.to_dict() if self.bac_scan_result else None,
            }

    def read_bacnet_objects(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        ip = (payload.get("ip") or "127.0.0.1").strip()
        port = max(1, min(65535, int(payload.get("port", BACNET_DEFAULT_PORT))))
        dev_id = int(payload.get("device_id", 1234))
        pts, err = bacnet_read_object_list(ip, dev_id, port=port, timeout_sec=1.5)
        if err:
            raise RuntimeError(err)
        return {"ok": True, "device_id": dev_id, "objects": [p.to_dict() for p in pts]}

    def stop_bacnet_poll(self) -> None:
        if self.bac_poll_cancel:
            self.bac_poll_cancel.set()
        if self.bac_poll_thread and self.bac_poll_thread.is_alive():
            self.bac_poll_thread.join(timeout=1.0)
        with self._lock:
            self.bac_polling = False

    def start_bacnet_poll(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        ip = (payload.get("ip") or "127.0.0.1").strip()
        port = max(1, min(65535, int(payload.get("port", BACNET_DEFAULT_PORT))))
        points = (payload.get("points") or "AI:0, AI:1, AV:0, BI:0").strip()
        interval = max(0.1, float(payload.get("interval", 1.0)))
        count = max(0, int(payload.get("count", 0)))
        timeout = max(0.2, float(payload.get("timeout", 1.5)))
        self.stop_bacnet_poll()
        cancel_ev = threading.Event()
        self.bac_poll_cancel = cancel_ev
        with self._lock:
            self.bac_poll_result = BacnetPollResult(ip=ip, port=port, points_spec=points, count=count, interval_sec=interval)
            self.bac_poll_error = ""
            self.bac_polling = True

        def _on_sample(s: BacnetPollSample) -> None:
            with self._lock:
                if self.bac_poll_result:
                    self.bac_poll_result.samples.append(s)
            vals = {k: float(v) for k, v in s.values.items() if isinstance(v, (int, float))}
            if vals:
                self._trend_feed("bacnet", vals, ts_iso=s.timestamp)

        def _worker() -> None:
            try:
                poll_bacnet_points(ip=ip, points_spec=points, port=port, interval_sec=interval, count=count, timeout_sec=timeout, stop_event=cancel_ev, on_sample=_on_sample)
            except Exception as exc:
                with self._lock:
                    self.bac_poll_error = str(exc)
            finally:
                with self._lock:
                    self.bac_polling = False

        self.bac_poll_thread = threading.Thread(target=_worker, daemon=True)
        self.bac_poll_thread.start()
        return {"ok": True}

    def get_bacnet_poll_status(self) -> Dict[str, Any]:
        with self._lock:
            res = self.bac_poll_result
            if not res:
                return {"polling": self.bac_polling, "error": self.bac_poll_error, "result": None}
            d = res.to_dict()
            d["samples"] = d["samples"][-80:]
            return {"polling": self.bac_polling, "error": self.bac_poll_error, "result": d}

    def write_bacnet_point(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        ip = (payload.get("ip") or "127.0.0.1").strip()
        port = max(1, min(65535, int(payload.get("port", BACNET_DEFAULT_PORT))))
        point = (payload.get("point") or "AV:0").strip()
        value = payload.get("value", "")
        prio_raw = str(payload.get("priority", "")).strip()
        prio = int(prio_raw) if prio_raw.isdigit() else None
        ot, inst = bacnet_parse_object_ref(point)
        ok, err, rtt = bacnet_write_property(ip, ot, inst, value, priority=prio, port=port)
        if not ok:
            raise RuntimeError(err or "WriteProperty failed")
        return {"ok": True, "point": point, "value": value, "priority": prio, "rtt_ms": rtt}

    def stop_bacnet_sim(self) -> None:
        if self.bac_sim_device:
            try:
                self.bac_sim_device.stop()
            except Exception:
                pass
            self.bac_sim_device = None

    def start_bacnet_sim(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.stop_bacnet_sim()
        pat = (payload.get("pattern") or "sine").strip().lower()
        if pat not in BACNET_SIM_PATTERNS:
            pat = "sine"
        sim = BacnetSimDevice(
            bind_host=(payload.get("bind_host") or "0.0.0.0").strip() or "0.0.0.0",
            port=max(0, min(65535, int(payload.get("port", BACNET_DEFAULT_PORT)))),
            device_id=max(0, min(4194302, int(payload.get("device_id", 1234)))),
            device_name=(payload.get("device_name") or "GBScanner-HVAC-Sim").strip(),
            pattern=pat,
            update_interval_sec=max(0.2, float(payload.get("interval", 0.8))),
        )
        sim.start()
        self.bac_sim_device = sim
        return self.get_bacnet_sim_status()

    def set_bacnet_sim_point(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        if not self.bac_sim_device:
            raise RuntimeError("BACnet Simulator is not running.")
        if payload.get("pattern"):
            self.bac_sim_device.set_pattern(str(payload["pattern"]).strip().lower())
        if payload.get("point"):
            prio_raw = str(payload.get("priority", "")).strip()
            prio = int(prio_raw) if prio_raw.isdigit() else None
            self.bac_sim_device.set_point_value(str(payload["point"]), payload.get("value"), priority=prio)
        return self.get_bacnet_sim_status()

    def get_bacnet_sim_status(self) -> Dict[str, Any]:
        sim = self.bac_sim_device
        if not sim:
            return {"running": False, "points": [], "logs": []}
        st = sim.get_stats()
        st["logs"] = sim.get_recent_logs(60)
        return st

    # --- 8. EtherNet/IP (ODVA CIP) ---

    def stop_eip_scan(self) -> None:
        if self.eip_scan_cancel:
            self.eip_scan_cancel.set()
        if self.eip_scan_thread and self.eip_scan_thread.is_alive():
            self.eip_scan_thread.join(timeout=1.0)
        with self._lock:
            self.eip_scanning = False

    def start_eip_scan(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        target = (payload.get("target") or "255.255.255.255").strip() or "255.255.255.255"
        port = max(1, min(65535, int(payload.get("port", EIP_DEFAULT_PORT))))
        timeout = max(0.3, float(payload.get("timeout", 2.0)))
        self.stop_eip_scan()
        cancel_ev = threading.Event()
        self.eip_scan_cancel = cancel_ev
        with self._lock:
            self.eip_scan_result = EipScanResult(target=target, port=port)
            self.eip_scan_error = ""
            self.eip_scanning = True

        def _worker() -> None:
            try:
                res = discover_eip_devices(target=target, port=port, timeout_sec=timeout, stop_event=cancel_ev)
                with self._lock:
                    self.eip_scan_result = res
            except Exception as exc:
                with self._lock:
                    self.eip_scan_error = str(exc)
            finally:
                with self._lock:
                    self.eip_scanning = False

        self.eip_scan_thread = threading.Thread(target=_worker, daemon=True)
        self.eip_scan_thread.start()
        return {"ok": True}

    def get_eip_scan_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "scanning": self.eip_scanning,
                "error": self.eip_scan_error,
                "result": self.eip_scan_result.to_dict() if self.eip_scan_result else None,
            }

    def stop_eip_poll(self) -> None:
        if self.eip_poll_cancel:
            self.eip_poll_cancel.set()
        if self.eip_poll_thread and self.eip_poll_thread.is_alive():
            self.eip_poll_thread.join(timeout=1.0)
        with self._lock:
            self.eip_polling = False

    def start_eip_poll(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        ip = (payload.get("ip") or "127.0.0.1").strip()
        port = max(1, min(65535, int(payload.get("port", EIP_DEFAULT_PORT))))
        mode = (payload.get("mode") or "tag").strip().lower()
        targets = (payload.get("targets") or "Temp_C, Pressure_Bar, Speed_RPM, Setpoint").strip()
        slot_raw = str(payload.get("slot", "")).strip()
        slot = int(slot_raw) if slot_raw.isdigit() else None
        interval = max(0.1, float(payload.get("interval", 1.0)))
        count = max(0, int(payload.get("count", 0)))
        timeout = max(0.2, float(payload.get("timeout", 2.0)))
        self.stop_eip_poll()
        cancel_ev = threading.Event()
        self.eip_poll_cancel = cancel_ev
        with self._lock:
            self.eip_poll_result = EipPollResult(ip=ip, port=port, mode=mode, target_spec=targets, count=count, interval_sec=interval)
            self.eip_poll_error = ""
            self.eip_polling = True

        def _on_sample(s: EipPollSample) -> None:
            with self._lock:
                if self.eip_poll_result:
                    self.eip_poll_result.samples.append(s)
            vals = {k: float(v) for k, v in s.values.items() if isinstance(v, (int, float))}
            if vals:
                self._trend_feed("eip", vals, ts_iso=s.timestamp)

        def _worker() -> None:
            try:
                poll_eip_targets(ip=ip, target_spec=targets, mode=mode, port=port, interval_sec=interval, count=count, timeout_sec=timeout, slot=slot, stop_event=cancel_ev, on_sample=_on_sample)
            except Exception as exc:
                with self._lock:
                    self.eip_poll_error = str(exc)
            finally:
                with self._lock:
                    self.eip_polling = False

        self.eip_poll_thread = threading.Thread(target=_worker, daemon=True)
        self.eip_poll_thread.start()
        return {"ok": True}

    def get_eip_poll_status(self) -> Dict[str, Any]:
        with self._lock:
            res = self.eip_poll_result
            if not res:
                return {"polling": self.eip_polling, "error": self.eip_poll_error, "result": None}
            d = res.to_dict()
            d["samples"] = d["samples"][-80:]
            return {"polling": self.eip_polling, "error": self.eip_poll_error, "result": d}

    def write_eip_target(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        ip = (payload.get("ip") or "127.0.0.1").strip()
        port = max(1, min(65535, int(payload.get("port", EIP_DEFAULT_PORT))))
        tag = (payload.get("tag") or "Setpoint").strip()
        value = payload.get("value", 0)
        dtype = (payload.get("dtype") or "REAL").strip().upper()
        slot_raw = str(payload.get("slot", "")).strip()
        slot = int(slot_raw) if slot_raw.isdigit() else None
        with EipClient(ip, port=port, slot=slot) as cli:
            ok, err = cli.write_tag(tag, value, dtype)
        if not ok:
            raise RuntimeError(err or "WriteTag failed")
        return {"ok": True, "tag": tag, "value": value, "dtype": dtype}

    def stop_eip_sim(self) -> None:
        if self.eip_sim_device:
            try:
                self.eip_sim_device.stop()
            except Exception:
                pass
            self.eip_sim_device = None

    def start_eip_sim(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.stop_eip_sim()
        pat = (payload.get("pattern") or "sine").strip().lower()
        if pat not in EIP_SIM_PATTERNS:
            pat = "sine"
        sim = EipSimDevice(
            bind_host=(payload.get("bind_host") or "0.0.0.0").strip() or "0.0.0.0",
            port=max(0, min(65535, int(payload.get("port", EIP_DEFAULT_PORT)))),
            product_name=(payload.get("product_name") or "GBScanner-EIP-Sim").strip(),
            pattern=pat,
            update_interval_sec=max(0.2, float(payload.get("interval", 0.8))),
        )
        sim.start()
        self.eip_sim_device = sim
        return self.get_eip_sim_status()

    def set_eip_sim_tag(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        if not self.eip_sim_device:
            raise RuntimeError("EtherNet/IP Simulator is not running.")
        if payload.get("pattern"):
            self.eip_sim_device.set_pattern(str(payload["pattern"]).strip().lower())
        if payload.get("tag"):
            self.eip_sim_device.set_tag_value(str(payload["tag"]), payload.get("value"), dtype=payload.get("dtype"))
        return self.get_eip_sim_status()

    def get_eip_sim_status(self) -> Dict[str, Any]:
        sim = self.eip_sim_device
        if not sim:
            return {"running": False, "tags": [], "logs": []}
        st = sim.get_stats()
        st["logs"] = sim.get_recent_logs(60)
        return st


class GBScannerWebServer:
    """Zero-dependency HTTP Web UI Server for GBScanner."""

    def __init__(
        self,
        bind_ip: str = "127.0.0.1",
        port: int = 8888,
        lang: str = "en",
        record_dir: str = DATARECORD_DIR,
    ) -> None:
        if not (0 <= port <= 65535):
            raise ValueError(f"Web UI port must be 0..65535 (got {port}).")
        self.bind_ip = (bind_ip or "127.0.0.1").strip() or "127.0.0.1"
        self.port = port
        self.state = GBScannerWebState(lang=lang, record_dir=record_dir)
        self.bound_address: Tuple[str, int] = (self.bind_ip, self.port)
        self._httpd: Optional[_WebReusableHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._running = False

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        if self._running:
            return
        state = self.state
        server_ref = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_bytes(self, code: int, body: bytes, content_type: str, extra_headers: Optional[Dict[str, str]] = None) -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _send_json(self, code: int, obj: Any) -> None:
                raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self._send_bytes(code, raw, "application/json; charset=utf-8")

            def _read_json(self) -> Dict[str, Any]:
                try:
                    clen = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    clen = 0
                if clen <= 0:
                    return {}
                raw = self.rfile.read(min(clen, 4 * 1024 * 1024))
                if not raw:
                    return {}
                data = json.loads(raw.decode("utf-8", errors="replace"))
                return data if isinstance(data, dict) else {}

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                p = parsed.path
                qs = urllib.parse.parse_qs(parsed.query)
                try:
                    if p in ("/", "/index.html"):
                        self._send_bytes(200, WEB_UI_HTML.encode("utf-8"), "text/html; charset=utf-8")
                    elif p == "/api/state":
                        self._send_json(200, state.overview())
                    elif p == "/api/scan/status":
                        self._send_json(200, state.get_scan_status())
                    elif p == "/api/ping/status":
                        self._send_json(200, state.get_ping_status())
                    elif p == "/api/modbus/poll/status":
                        self._send_json(200, state.get_modbus_poll_status())
                    elif p == "/api/modbus/scan/status":
                        self._send_json(200, state.get_modbus_scan_status())
                    elif p == "/api/modbus/sim/status":
                        bank = (qs.get("bank") or ["hr"])[0]
                        start = int((qs.get("start") or ["0"])[0])
                        cnt = int((qs.get("count") or ["24"])[0])
                        self._send_json(200, state.get_modbus_sim_status(bank=bank, start=start, count=cnt))
                    elif p == "/api/mqtt/scan/status":
                        self._send_json(200, state.get_mqtt_scan_status())
                    elif p == "/api/mqtt/client/status":
                        self._send_json(200, state.get_mqtt_client_status())
                    elif p == "/api/mqtt/broker/status":
                        self._send_json(200, state.get_mqtt_broker_status())
                    elif p == "/api/rest/client/status":
                        self._send_json(200, state.get_rest_client_status())
                    elif p == "/api/rest/server/status":
                        self._send_json(200, state.get_rest_server_status())
                    elif p == "/api/ws/server/status":
                        self._send_json(200, state.get_ws_server_status())
                    elif p == "/api/ws/client/status":
                        self._send_json(200, state.get_ws_client_status())
                    elif p == "/api/bacnet/scan/status":
                        self._send_json(200, state.get_bacnet_scan_status())
                    elif p == "/api/bacnet/poll/status":
                        self._send_json(200, state.get_bacnet_poll_status())
                    elif p == "/api/bacnet/sim/status":
                        self._send_json(200, state.get_bacnet_sim_status())
                    elif p == "/api/eip/scan/status":
                        self._send_json(200, state.get_eip_scan_status())
                    elif p == "/api/eip/poll/status":
                        self._send_json(200, state.get_eip_poll_status())
                    elif p == "/api/eip/sim/status":
                        self._send_json(200, state.get_eip_sim_status())
                    elif p == "/api/trend/data":
                        win_raw = (qs.get("window") or [None])[0]
                        win = int(win_raw) if win_raw is not None else None
                        self._send_json(200, state.get_trend_data(window=win))
                    elif p == "/api/trend/csv/list":
                        self._send_json(200, {"record_dir": os.path.abspath(state.record_dir), "files": list_trend_csv_files(state.record_dir)})
                    elif p == "/api/trend/csv/download":
                        fname = os.path.basename((qs.get("file") or [""])[0])
                        full = os.path.join(state.record_dir, fname)
                        if not fname or not os.path.isfile(full):
                            self._send_json(404, {"error": "CSV file not found."})
                            return
                        with open(full, "rb") as f:
                            data = f.read()
                        self._send_bytes(
                            200,
                            data,
                            "text/csv; charset=utf-8",
                            extra_headers={"Content-Disposition": f'attachment; filename="{fname}"'},
                        )
                    elif p == "/api/hardware/ifaces":
                        adapters = scan_network_interfaces(include_loopback=True, include_down=True)
                        self._send_json(200, {"adapters": [a.to_dict() for a in adapters]})
                    elif p == "/api/hardware/usb":
                        no_hubs = (qs.get("no_hubs") or ["0"])[0] in ("1", "true", "yes")
                        res = scan_usb_ports(include_hubs=not no_hubs)
                        self._send_json(200, res.to_dict())
                    else:
                        self._send_json(404, {"error": f"Unknown endpoint: {p}"})
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)})

            def do_POST(self) -> None:
                p = urllib.parse.urlsplit(self.path).path
                try:
                    body = self._read_json()
                    if p == "/api/lang":
                        state.lang = "vi" if str(body.get("lang", "en")).lower() == "vi" else "en"
                        self._send_json(200, {"ok": True, "lang": state.lang})
                    elif p == "/api/scan/start":
                        self._send_json(200, state.start_scan(body))
                    elif p == "/api/scan/stop":
                        state.scanner.cancel()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/scan/deep":
                        self._send_json(200, state.deep_inspect(str(body.get("ip") or "")))
                    elif p == "/api/ping/start":
                        self._send_json(200, state.start_ping(body))
                    elif p == "/api/ping/stop":
                        state.stop_ping()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/ping/clear":
                        with state._lock:
                            if state.ping_result:
                                state.ping_result.samples.clear()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/modbus/poll/start":
                        self._send_json(200, state.start_modbus_poll(body))
                    elif p == "/api/modbus/poll/stop":
                        state.stop_modbus_poll()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/modbus/scan/start":
                        self._send_json(200, state.start_modbus_scan(body))
                    elif p == "/api/modbus/scan/stop":
                        state.stop_modbus_scan()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/modbus/sim/start":
                        self._send_json(200, state.start_modbus_sim(body))
                    elif p == "/api/modbus/sim/stop":
                        state.stop_modbus_sim()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/modbus/sim/set":
                        self._send_json(200, state.set_modbus_sim_values(body))
                    elif p == "/api/mqtt/scan/start":
                        self._send_json(200, state.start_mqtt_scan(body))
                    elif p == "/api/mqtt/scan/stop":
                        state.stop_mqtt_scan()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/mqtt/client/connect":
                        self._send_json(200, state.connect_mqtt_client(body))
                    elif p == "/api/mqtt/client/disconnect":
                        state.disconnect_mqtt_client()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/mqtt/client/publish":
                        if not state.mqtt_client or not state.mqtt_client.is_connected:
                            raise ConnectionError("MQTT client is not connected.")
                        state.mqtt_client.publish(
                            str(body.get("topic") or "gbscanner/test"),
                            str(body.get("payload") or ""),
                            qos=int(body.get("qos", 0)),
                            retain=bool(body.get("retain", False)),
                            content_type=(str(body.get("content_type") or "").strip() or None),
                            message_expiry=(int(body["message_expiry"]) if body.get("message_expiry") not in (None, "", 0, "0") else None),
                            user_properties=(parse_mqtt_user_props(str(body.get("user_properties") or "")) or None),
                        )
                        self._send_json(200, {"ok": True})
                    elif p == "/api/mqtt/client/subscribe":
                        if not state.mqtt_client or not state.mqtt_client.is_connected:
                            raise ConnectionError("MQTT client is not connected.")
                        topics = parse_mqtt_topics_spec(str(body.get("topics") or "#"))
                        state.mqtt_client.subscribe(topics, qos=int(body.get("qos", 0)))
                        self._send_json(200, {"ok": True, "topics": topics})
                    elif p == "/api/mqtt/client/autopub":
                        if not state.mqtt_client or not state.mqtt_client.is_connected:
                            raise ConnectionError("MQTT client is not connected.")
                        enable = bool(body.get("enable", not state.mqtt_autopub_on))
                        if enable:
                            if state.mqtt_autopub:
                                state.mqtt_autopub.stop()
                            pat = str(body.get("pattern") or "json_sensor").lower()
                            if pat not in MQTT_SIM_PATTERNS:
                                pat = "json_sensor"
                            ap = MqttAutoPublisher(
                                client=state.mqtt_client,
                                topic=str(body.get("topic") or "gbscanner/sensor"),
                                pattern=pat,
                                payload_template=str(body.get("template") or '{"val":{val},"seq":{seq}}'),
                                min_val=float(body.get("min_val", 0.0)),
                                max_val=float(body.get("max_val", 100.0)),
                                interval_sec=max(0.2, float(body.get("interval", 1.0))),
                            )
                            ap.start()
                            ap.step()
                            state.mqtt_autopub = ap
                            state.mqtt_autopub_on = True
                        else:
                            if state.mqtt_autopub:
                                state.mqtt_autopub.stop()
                                state.mqtt_autopub = None
                            state.mqtt_autopub_on = False
                        self._send_json(200, {"ok": True, "autopub_on": state.mqtt_autopub_on})
                    elif p == "/api/mqtt/broker/start":
                        self._send_json(200, state.start_mqtt_broker(body))
                    elif p == "/api/mqtt/broker/stop":
                        state.stop_mqtt_broker()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/mqtt/broker/publish":
                        if not state.mqtt_broker or not state.mqtt_broker.is_running:
                            raise ConnectionError("Mini MQTT Broker is not running.")
                        state.mqtt_broker.publish_from_broker(
                            str(body.get("topic") or "gbscanner/broker"),
                            str(body.get("payload") or ""),
                        )
                        self._send_json(200, {"ok": True})
                    elif p == "/api/rest/client/start":
                        self._send_json(200, state.start_rest_client(body))
                    elif p == "/api/rest/client/stop":
                        state.stop_rest_client()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/rest/client/clear":
                        with state._lock:
                            state.rest_records.clear()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/rest/server/start":
                        self._send_json(200, state.start_rest_server(body))
                    elif p == "/api/rest/server/stop":
                        state.stop_rest_server()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/rest/server/route":
                        if not state.rest_server or not state.rest_server.is_running:
                            raise ConnectionError("Mock REST Server is not running.")
                        state.rest_server.set_route(
                            str(body.get("path") or "/api/custom"),
                            str(body.get("body") or '{"ok":true}'),
                            status_code=int(body.get("status_code", state.rest_server.status_code)),
                        )
                        self._send_json(200, state.get_rest_server_status())
                    elif p == "/api/ws/server/start":
                        self._send_json(200, state.start_ws_server(body))
                    elif p == "/api/ws/server/stop":
                        state.stop_ws_server()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/ws/server/broadcast":
                        if not state.ws_server or not state.ws_server.is_running:
                            raise ConnectionError("WebSocket Server is not running.")
                        cnt = state.ws_server.broadcast_text(str(body.get("text") or ""))
                        self._send_json(200, {"ok": True, "sent_to": cnt})
                    elif p == "/api/ws/server/push":
                        if not state.ws_server or not state.ws_server.is_running:
                            raise ConnectionError("WebSocket Server is not running.")
                        txt = state.ws_server.push_simulated_once()
                        self._send_json(200, {"ok": True, "payload": txt})
                    elif p == "/api/ws/client/connect":
                        self._send_json(200, state.connect_ws_client(body))
                    elif p == "/api/ws/client/disconnect":
                        state.disconnect_ws_client()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/ws/client/send":
                        if not state.ws_client or not state.ws_client.is_connected:
                            raise ConnectionError("WebSocket Client is not connected.")
                        state.ws_client.send_text(str(body.get("text") or ""))
                        self._send_json(200, {"ok": True})
                    elif p == "/api/ws/client/ping":
                        if not state.ws_client or not state.ws_client.is_connected:
                            raise ConnectionError("WebSocket Client is not connected.")
                        state.ws_client.send_ping()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/bacnet/scan/start":
                        self._send_json(200, state.start_bacnet_scan(body))
                    elif p == "/api/bacnet/scan/stop":
                        state.stop_bacnet_scan()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/bacnet/objects":
                        self._send_json(200, state.read_bacnet_objects(body))
                    elif p == "/api/bacnet/poll/start":
                        self._send_json(200, state.start_bacnet_poll(body))
                    elif p == "/api/bacnet/poll/stop":
                        state.stop_bacnet_poll()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/bacnet/write":
                        self._send_json(200, state.write_bacnet_point(body))
                    elif p == "/api/bacnet/sim/start":
                        self._send_json(200, state.start_bacnet_sim(body))
                    elif p == "/api/bacnet/sim/stop":
                        state.stop_bacnet_sim()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/bacnet/sim/set":
                        self._send_json(200, state.set_bacnet_sim_point(body))
                    elif p == "/api/eip/scan/start":
                        self._send_json(200, state.start_eip_scan(body))
                    elif p == "/api/eip/scan/stop":
                        state.stop_eip_scan()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/eip/poll/start":
                        self._send_json(200, state.start_eip_poll(body))
                    elif p == "/api/eip/poll/stop":
                        state.stop_eip_poll()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/eip/write":
                        self._send_json(200, state.write_eip_target(body))
                    elif p == "/api/eip/sim/start":
                        self._send_json(200, state.start_eip_sim(body))
                    elif p == "/api/eip/sim/stop":
                        state.stop_eip_sim()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/eip/sim/set":
                        self._send_json(200, state.set_eip_sim_tag(body))
                    elif p == "/api/trend/source":
                        src = str(body.get("source") or "modbus")
                        signed = body.get("mb_signed")
                        scale = body.get("mb_scale")
                        self._send_json(200, state.select_trend_source(src, signed=signed, scale=scale))
                    elif p == "/api/trend/record/start":
                        if state.trend_session.is_playback:
                            raise ValueError("Cannot record while viewing a static CSV file.")
                        fp = state.trend_session.start_record(record_dir=state.record_dir)
                        self._send_json(200, {"ok": True, "filepath": fp, "filename": os.path.basename(fp)})
                    elif p == "/api/trend/record/stop":
                        fp, rows = state.trend_session.stop_record()
                        self._send_json(200, {"ok": True, "filepath": fp, "filename": os.path.basename(fp) if fp else None, "rows": rows})
                    elif p == "/api/trend/clear":
                        state.trend_session.clear_samples()
                        self._send_json(200, {"ok": True})
                    elif p == "/api/trend/filter":
                        tokens = state.trend_session.set_channel_filter(str(body.get("filter") or ""))
                        self._send_json(200, {"ok": True, "filter": tokens})
                    elif p == "/api/trend/csv/load":
                        raw_path = str(body.get("path") or "").strip()
                        raw_file = str(body.get("file") or "").strip()
                        target_path = os.path.join(state.record_dir, os.path.basename(raw_file)) if raw_file else raw_path
                        session = load_trend_from_csv(target_path)
                        with state._lock:
                            if state.trend_session.is_recording:
                                state.trend_session.stop_record()
                            state.trend_source = "csv"
                            state.trend_session = session
                        self._send_json(200, state.get_trend_data(window=0))
                    elif p == "/api/shutdown":
                        self._send_json(200, {"ok": True, "message": "Shutting down GBScanner Web Server..."})
                        threading.Timer(0.15, server_ref.stop).start()
                    else:
                        self._send_json(404, {"error": f"Unknown endpoint: {p}"})
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)})

        httpd = _WebReusableHTTPServer((self.bind_ip, self.port), _Handler)
        self._httpd = httpd
        self.bound_address = (httpd.server_address[0], int(httpd.server_address[1]))
        self._running = True
        self._thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        self.state.stop_all()
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except OSError:
                pass
            self._httpd = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None


def launch_web_app(
    bind_ip: str = "127.0.0.1",
    port: int = 8888,
    lang: str = "en",
    open_browser: bool = True,
    quiet: bool = False,
) -> int:
    """Launch GBScanner Web UI with smart port reuse/fallback and browser auto-open."""
    import urllib.request
    import webbrowser

    probe_host = "127.0.0.1" if bind_ip in ("0.0.0.0", "") else bind_ip
    # If GBScanner Web UI is already running on the requested port, just open it in the browser
    if port > 0:
        try:
            url_existing = f"http://{probe_host}:{port}"
            with urllib.request.urlopen(f"{url_existing}/api/state", timeout=0.4) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                    if data.get("app_name") == __app_name__:
                        if not quiet:
                            print(f"{__app_name__} Web UI is already running at {url_existing}")
                        if open_browser:
                            try:
                                webbrowser.open(url_existing)
                            except Exception:
                                pass
                        return 0
        except Exception:
            pass

    web_srv: Optional[GBScannerWebServer] = None
    last_err: Optional[Exception] = None
    candidates = [port] + ([port + i for i in range(1, 21) if port + i <= 65535] + [0] if port > 0 else [])
    for p in candidates:
        try:
            cand = GBScannerWebServer(bind_ip=bind_ip, port=p, lang=lang)
            cand.start()
            web_srv = cand
            break
        except OSError as exc:
            last_err = exc
            continue
    if web_srv is None:
        if not quiet:
            print(f"Error: Unable to start Web UI server: {last_err}")
        return 2

    host, bound_port = web_srv.bound_address
    local_url = f"http://{'127.0.0.1' if host == '0.0.0.0' else host}:{bound_port}"
    if not quiet:
        print()
        print(f"=== {__app_name__} v{__version__} | Web UI Server ({lang.upper()}) ===")
        print(f"  Local URL : {local_url}")
        if host == "0.0.0.0":
            lan_ips = [i.ip for i in detect_local_interfaces() if not i.is_loopback]
            if lan_ips:
                print(f"  LAN URLs  : {', '.join(f'http://{ip}:{bound_port}' for ip in lan_ips[:4])}")
        print("  Click 'Stop Server' in Web UI or press Ctrl+C to stop...")
        print()

    if open_browser:
        try:
            webbrowser.open(local_url)
        except Exception:
            pass

    try:
        while web_srv.is_running:
            time.sleep(0.25)
    except KeyboardInterrupt:
        if not quiet:
            print("\nStopping GBScanner Web UI Server...")
    finally:
        web_srv.stop()
    return 0
