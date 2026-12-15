#!/usr/bin/env python3
"""GBScanner — Single-File Portable Cross-Platform Network, Interface & USB Scanner (Zero Dependencies)."""

from __future__ import annotations

# === __init__.py ===
"""GBScanner - Portable Cross-Platform Network, Interface & USB Scanner."""

__version__ = "1.1.0"
__app_name__ = "GBScanner"

# === models.py ===
"""Data models for GBScanner."""


from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class NetworkInterface:
    """Represents a detected local network interface and its IPv4 subnet."""

    name: str
    ip: str
    prefix_len: int
    cidr: str
    gateway: Optional[str] = None
    mac: Optional[str] = None
    is_loopback: bool = False

    def display_label(self) -> str:
        gw = f" | gw {self.gateway}" if self.gateway else ""
        return f"{self.name}: {self.ip}/{self.prefix_len} ({self.cidr}{gw})"


@dataclass
class NetworkAdapterStatus:
    """Detailed operational and configuration status of a local network adapter."""

    name: str
    description: Optional[str] = None
    adapter_type: str = "unknown"  # ethernet, wifi, loopback, virtual, tunnel, bridge, usb, other
    admin_state: str = "unknown"   # up, down, unknown
    oper_state: str = "unknown"    # up, down, dormant, unknown
    carrier: Optional[bool] = None
    mac: Optional[str] = None
    mtu: Optional[int] = None
    speed_mbps: Optional[int] = None
    duplex: Optional[str] = None
    ipv4: List[str] = field(default_factory=list)
    ipv6: List[str] = field(default_factory=list)
    gateway: Optional[str] = None
    dns_servers: List[str] = field(default_factory=list)
    ssid: Optional[str] = None
    rx_bytes: Optional[int] = None
    tx_bytes: Optional[int] = None
    rx_packets: Optional[int] = None
    tx_packets: Optional[int] = None
    rx_errors: Optional[int] = None
    tx_errors: Optional[int] = None
    driver: Optional[str] = None
    is_loopback: bool = False
    is_virtual: bool = False
    scanned_at: Optional[str] = None

    @property
    def is_up(self) -> bool:
        return self.oper_state.lower() == "up"

    @property
    def primary_ipv4(self) -> str:
        return self.ipv4[0] if self.ipv4 else "-"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class UsbPortInfo:
    """Represents a physical USB hub/controller port and its connection state."""

    bus: int
    port_path: str
    hub: str
    state: str = "unknown"  # connected, empty, disabled, unknown
    connect_type: Optional[str] = None
    speed_mbps: Optional[float] = None
    device_name: Optional[str] = None
    vid_pid: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class UsbDeviceInfo:
    """Represents a USB device or root hub detected on a USB bus/port."""

    bus: Optional[int] = None
    device_num: Optional[int] = None
    port_path: Optional[str] = None
    vid: Optional[str] = None
    pid: Optional[str] = None
    vendor: Optional[str] = None
    product: Optional[str] = None
    serial: Optional[str] = None
    device_class: str = "Unknown"
    usb_version: Optional[str] = None
    speed_mbps: Optional[float] = None
    speed_label: Optional[str] = None
    max_power_ma: Optional[int] = None
    power_state: Optional[str] = None
    driver: Optional[str] = None
    status: str = "connected"
    is_hub: bool = False
    attached_nodes: List[str] = field(default_factory=list)

    @property
    def vid_pid(self) -> str:
        if self.vid and self.pid:
            return f"{self.vid}:{self.pid}"
        return "-"

    @property
    def display_name(self) -> str:
        if self.product and self.vendor:
            if self.vendor.lower() in self.product.lower():
                return self.product
            return f"{self.vendor} {self.product}"
        return self.product or self.vendor or f"USB Device ({self.vid_pid})"

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["vid_pid"] = self.vid_pid
        data["display_name"] = self.display_name
        return data


@dataclass
class UsbScanResult:
    """Aggregated result of scanning USB ports and connected USB devices."""

    platform: str
    scanned_at: str
    devices: List[UsbDeviceInfo] = field(default_factory=list)
    ports: List[UsbPortInfo] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def connected_count(self) -> int:
        return sum(1 for d in self.devices if not d.is_hub)

    @property
    def hub_count(self) -> int:
        return sum(1 for d in self.devices if d.is_hub)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "platform": self.platform,
            "scanned_at": self.scanned_at,
            "connected_devices": self.connected_count,
            "hubs": self.hub_count,
            "total_usb_entries": len(self.devices),
            "total_ports_detected": len(self.ports),
            "devices": [d.to_dict() for d in self.devices],
            "ports": [p.to_dict() for p in self.ports],
            "notes": list(self.notes),
        }


@dataclass
class TlsCertInfo:
    """Extracted TLS/SSL certificate metadata."""

    subject_cn: Optional[str] = None
    issuer: Optional[str] = None
    sans: List[str] = field(default_factory=list)
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    self_signed: bool = False
    expired: bool = False


@dataclass
class HttpInfo:
    """Extracted HTTP/HTTPS response metadata."""

    scheme: str = "http"
    status_code: Optional[int] = None
    status_text: Optional[str] = None
    server: Optional[str] = None
    title: Optional[str] = None
    redirect: Optional[str] = None
    powered_by: Optional[str] = None
    auth_header: Optional[str] = None
    tls: Optional[TlsCertInfo] = None


@dataclass
class PortResult:
    """Represents an open TCP port and its captured service/banner metadata."""

    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = "unknown"
    banner: Optional[str] = None
    product: Optional[str] = None
    http: Optional[HttpInfo] = None
    note: Optional[str] = None


@dataclass
class UpnpInfo:
    """Device metadata retrieved via SSDP / UPnP XML descriptor."""

    location: Optional[str] = None
    server: Optional[str] = None
    st: Optional[str] = None
    friendly_name: Optional[str] = None
    manufacturer: Optional[str] = None
    model_name: Optional[str] = None
    model_number: Optional[str] = None
    serial_number: Optional[str] = None
    device_type: Optional[str] = None


@dataclass
class SnmpInfo:
    """Basic SNMPv1/v2c system information."""

    sys_name: Optional[str] = None
    sys_descr: Optional[str] = None
    community: str = "public"


@dataclass
class HostNode:
    """Comprehensive discovered node record."""

    ip: str
    ip_int: int
    alive: bool = False
    discovery_methods: List[str] = field(default_factory=list)
    rtt_ms: Optional[float] = None
    rtt_min_ms: Optional[float] = None
    rtt_max_ms: Optional[float] = None
    rtt_avg_ms: Optional[float] = None
    ttl: Optional[int] = None
    hop_estimate: Optional[int] = None

    mac: Optional[str] = None
    mac_randomized: bool = False
    vendor: Optional[str] = None

    hostname: Optional[str] = None
    netbios_name: Optional[str] = None
    netbios_domain: Optional[str] = None
    mdns_names: List[str] = field(default_factory=list)
    mdns_services: List[str] = field(default_factory=list)

    upnp: Optional[UpnpInfo] = None
    snmp: Optional[SnmpInfo] = None

    os_guess: str = "Unknown"
    os_confidence: str = "low"
    device_type: str = "Unknown"
    is_gateway: bool = False
    is_local_host: bool = False

    ports: List[PortResult] = field(default_factory=list)
    findings: List[str] = field(default_factory=list)
    deep_inspected: bool = False
    scanned_at: Optional[str] = None

    @property
    def primary_name(self) -> str:
        """Return the best human-friendly name available for display."""
        if self.hostname:
            return self.hostname
        if self.mdns_names:
            return self.mdns_names[0]
        if self.netbios_name:
            return self.netbios_name
        if self.upnp and self.upnp.friendly_name:
            return self.upnp.friendly_name
        if self.snmp and self.snmp.sys_name:
            return self.snmp.sys_name
        return "-"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ModbusPollSample:
    """Single poll cycle response or error from a Modbus TCP/RTU target."""

    cycle: int
    timestamp: str
    ok: bool
    rtt_ms: Optional[float] = None
    function_code: Optional[int] = None
    exception_code: Optional[int] = None
    exception_name: Optional[str] = None
    values: List[int] = field(default_factory=list)
    raw_tx_hex: Optional[str] = None
    raw_rx_hex: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ModbusPollResult:
    """Aggregated result of a Modbus TCP or Modbus RTU polling session."""

    protocol: str  # "modbus_tcp" or "modbus_rtu"
    target: str
    unit_id: int
    function_code: int
    function_name: str
    address: int
    quantity: int
    count: int
    interval_sec: float
    timeout_sec: float
    serial_params: Optional[Dict[str, Any]] = None
    samples: List[ModbusPollSample] = field(default_factory=list)

    @property
    def success_count(self) -> int:
        return sum(1 for s in self.samples if s.ok)

    @property
    def error_count(self) -> int:
        return sum(1 for s in self.samples if not s.ok)

    @property
    def avg_rtt_ms(self) -> Optional[float]:
        rtts = [s.rtt_ms for s in self.samples if s.ok and s.rtt_ms is not None]
        if not rtts:
            return None
        return round(sum(rtts) / len(rtts), 2)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "protocol": self.protocol,
            "target": self.target,
            "unit_id": self.unit_id,
            "function_code": self.function_code,
            "function_name": self.function_name,
            "address": self.address,
            "quantity": self.quantity,
            "count": self.count,
            "interval_sec": self.interval_sec,
            "timeout_sec": self.timeout_sec,
            "serial_params": dict(self.serial_params) if self.serial_params else None,
            "success_count": self.success_count,
            "error_count": self.error_count,
            "avg_rtt_ms": self.avg_rtt_ms,
            "samples": [s.to_dict() for s in self.samples],
        }


@dataclass
class ModbusSlaveEntry:
    """Represents a discovered online Modbus TCP or RTU slave."""

    protocol: str  # "modbus_tcp" or "modbus_rtu"
    target: str  # "192.168.1.10:502" or "COM3"
    unit_id: int
    online: bool = True
    status: str = "online"  # "online", "online_exception", "offline"
    ip: Optional[str] = None
    port: Optional[int] = None
    rtt_ms: Optional[float] = None
    function_code: int = 3
    address: int = 0
    values: List[int] = field(default_factory=list)
    exception_code: Optional[int] = None
    exception_name: Optional[str] = None
    raw_rx_hex: Optional[str] = None
    note: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ModbusSlaveScanProgress:
    """Live progress telemetry for a Modbus slave discovery scan."""

    total_probes: int = 0
    probed_count: int = 0
    online_count: int = 0
    elapsed_sec: float = 0.0
    current_target: str = ""
    phase: str = "idle"  # "idle", "scanning", "done", "cancelled"


@dataclass
class ModbusSlaveScanResult:
    """Aggregated result of scanning Modbus TCP or RTU online slaves."""

    protocol: str  # "modbus_tcp" or "modbus_rtu"
    target_spec: str
    unit_spec: str
    function_code: int
    address: int
    quantity: int
    timeout_sec: float
    port: Optional[int] = None
    serial_params: Optional[Dict[str, Any]] = None
    total_probes: int = 0
    probed_count: int = 0
    elapsed_sec: float = 0.0
    scanned_at: Optional[str] = None
    slaves: List[ModbusSlaveEntry] = field(default_factory=list)

    @property
    def online_count(self) -> int:
        return sum(1 for s in self.slaves if s.online)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "protocol": self.protocol,
            "target_spec": self.target_spec,
            "unit_spec": self.unit_spec,
            "port": self.port,
            "serial_params": dict(self.serial_params) if self.serial_params else None,
            "function_code": self.function_code,
            "address": self.address,
            "quantity": self.quantity,
            "timeout_sec": self.timeout_sec,
            "total_probes": self.total_probes,
            "probed_count": self.probed_count,
            "online_count": self.online_count,
            "elapsed_sec": round(self.elapsed_sec, 3),
            "scanned_at": self.scanned_at,
            "slaves": [s.to_dict() for s in self.slaves],
        }


@dataclass
class ModbusSlaveLogEntry:
    """Single incoming Modbus master request processed by the Slave Simulator."""

    seq: int
    timestamp: str
    protocol: str  # "modbus_tcp" or "modbus_rtu"
    peer: str  # "192.168.1.5:54321" or "COM3"
    unit_id: int
    function_code: int
    address: Optional[int] = None
    quantity: Optional[int] = None
    ok: bool = True
    exception_code: Optional[int] = None
    detail: str = ""
    raw_rx_hex: Optional[str] = None
    raw_tx_hex: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PingSample:
    """Single ICMP ping probe result."""

    seq: int
    timestamp: str
    ok: bool
    rtt_ms: Optional[float] = None
    ttl: Optional[int] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PingResult:
    """Aggregated result of an interactive or CLI ping session."""

    target: str
    resolved_ip: Optional[str] = None
    count: int = 4  # 0 = continuous
    interval_sec: float = 1.0
    timeout_sec: float = 1.0
    samples: List[PingSample] = field(default_factory=list)

    @property
    def sent_count(self) -> int:
        return len(self.samples)

    @property
    def received_count(self) -> int:
        return sum(1 for s in self.samples if s.ok)

    @property
    def lost_count(self) -> int:
        return self.sent_count - self.received_count

    @property
    def loss_pct(self) -> float:
        if not self.samples:
            return 0.0
        return round((self.lost_count / len(self.samples)) * 100.0, 1)

    @property
    def min_rtt_ms(self) -> Optional[float]:
        rtts = [s.rtt_ms for s in self.samples if s.ok and s.rtt_ms is not None]
        return round(min(rtts), 2) if rtts else None

    @property
    def avg_rtt_ms(self) -> Optional[float]:
        rtts = [s.rtt_ms for s in self.samples if s.ok and s.rtt_ms is not None]
        return round(sum(rtts) / len(rtts), 2) if rtts else None

    @property
    def max_rtt_ms(self) -> Optional[float]:
        rtts = [s.rtt_ms for s in self.samples if s.ok and s.rtt_ms is not None]
        return round(max(rtts), 2) if rtts else None

    @property
    def last_ttl(self) -> Optional[int]:
        for s in reversed(self.samples):
            if s.ok and s.ttl is not None:
                return s.ttl
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "resolved_ip": self.resolved_ip,
            "count": self.count,
            "interval_sec": self.interval_sec,
            "timeout_sec": self.timeout_sec,
            "sent_count": self.sent_count,
            "received_count": self.received_count,
            "lost_count": self.lost_count,
            "loss_pct": self.loss_pct,
            "min_rtt_ms": self.min_rtt_ms,
            "avg_rtt_ms": self.avg_rtt_ms,
            "max_rtt_ms": self.max_rtt_ms,
            "last_ttl": self.last_ttl,
            "samples": [s.to_dict() for s in self.samples],
        }


@dataclass
class MqttBrokerEntry:
    """Represents a discovered online MQTT broker."""

    ip: str
    port: int = 1883
    use_tls: bool = False
    online: bool = True
    auth_status: str = "anonymous"  # "anonymous", "auth_required", "auth_ok", "rejected"
    connack_code: Optional[int] = None
    connack_name: Optional[str] = None
    rtt_ms: Optional[float] = None
    sys_broker_version: Optional[str] = None
    note: Optional[str] = None

    @property
    def target(self) -> str:
        scheme = "mqtts" if self.use_tls else "mqtt"
        return f"{scheme}://{self.ip}:{self.port}"

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["target"] = self.target
        return data


@dataclass
class MqttScanProgress:
    """Live progress telemetry for an MQTT broker discovery scan."""

    total_targets: int = 0
    probed_count: int = 0
    online_count: int = 0
    elapsed_sec: float = 0.0
    current_target: str = ""
    phase: str = "idle"  # "idle", "scanning", "done", "cancelled"


@dataclass
class MqttBrokerScanResult:
    """Aggregated result of scanning MQTT brokers across an IP range."""

    target_spec: str
    port: int = 1883
    use_tls: bool = False
    timeout_sec: float = 1.0
    total_targets: int = 0
    probed_count: int = 0
    elapsed_sec: float = 0.0
    scanned_at: Optional[str] = None
    brokers: List[MqttBrokerEntry] = field(default_factory=list)

    @property
    def online_count(self) -> int:
        return sum(1 for b in self.brokers if b.online)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_spec": self.target_spec,
            "port": self.port,
            "use_tls": self.use_tls,
            "timeout_sec": self.timeout_sec,
            "total_targets": self.total_targets,
            "probed_count": self.probed_count,
            "online_count": self.online_count,
            "elapsed_sec": round(self.elapsed_sec, 3),
            "scanned_at": self.scanned_at,
            "brokers": [b.to_dict() for b in self.brokers],
        }


@dataclass
class MqttMessage:
    """Single MQTT publish message (received, published, or routed by broker)."""

    seq: int
    timestamp: str
    direction: str  # "RX", "TX", "BROKER"
    topic: str
    payload_text: str
    payload_hex: str
    payload_len: int
    qos: int = 0
    retain: bool = False
    client_id: Optional[str] = None
    peer: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class MqttBrokerClientInfo:
    """Connected client metadata tracked by MiniMqttBroker."""

    client_id: str
    peer: str
    username: Optional[str] = None
    keepalive: int = 60
    connected_at: str = ""
    subscriptions: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RestCallRecord:
    """Single HTTP/HTTPS REST API query result."""

    seq: int
    timestamp: str
    method: str
    url: str
    ok: bool
    status_code: Optional[int] = None
    reason: Optional[str] = None
    rtt_ms: Optional[float] = None
    resp_size: int = 0
    resp_headers: Dict[str, str] = field(default_factory=dict)
    resp_body: str = ""
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RestServerLogEntry:
    """Single incoming HTTP request handled by MockRestServer."""

    seq: int
    timestamp: str
    peer: str
    method: str
    path: str
    status_code: int
    req_headers: Dict[str, str] = field(default_factory=dict)
    req_body: str = ""
    resp_body: str = ""
    delay_ms: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class WsClientSessionInfo:
    """Connected WebSocket client tracked by WebSocketSimServer."""

    client_id: str
    peer: str
    path: str = "/"
    origin: Optional[str] = None
    connected_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class WsMessage:
    """Single WebSocket message (received, sent, or pushed by simulator)."""

    seq: int
    timestamp: str
    direction: str  # "RX", "TX", "PUSH", "EVENT"
    payload_text: str
    payload_len: int
    opcode: int = 1  # 1=text, 2=binary
    client_id: Optional[str] = None
    peer: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanConfig:
    """Configuration for a scan job."""

    target_spec: str
    ports: List[int]
    profile_name: str = "standard"
    timeout: float = 0.8
    ping_timeout: float = 0.8
    workers: int = 96
    do_ping: bool = True
    do_tcp_discovery: bool = True
    do_rdns: bool = True
    do_nbns: bool = True
    do_mdns: bool = True
    do_ssdp: bool = True
    do_snmp: bool = False
    do_banners: bool = True
    max_hosts_limit: int = 4096


@dataclass
class ScanProgress:
    """Live scan telemetry for UI updates."""

    phase: str = "idle"
    total_hosts: int = 0
    probed_hosts: int = 0
    alive_hosts: int = 0
    enriched_hosts: int = 0
    open_ports_total: int = 0
    elapsed_sec: float = 0.0
    current_detail: str = ""

# === oui.py ===
"""MAC address normalization, randomized-MAC detection, and offline OUI vendor lookup."""


import os
import re
from functools import lru_cache
from typing import Dict, Optional, Tuple

# Curated high-coverage offline OUI database (XX:XX:XX -> Vendor)
BUILTIN_OUI_DB: Dict[str, str] = {
    # Virtualization & Containers
    "00:05:69": "VMware",
    "00:0C:29": "VMware",
    "00:1C:14": "VMware",
    "00:50:56": "VMware",
    "00:15:5D": "Microsoft Hyper-V",
    "08:00:27": "Oracle VirtualBox",
    "0A:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU / KVM",
    "00:16:3E": "Xen Virtual",
    "00:1C:42": "Parallels",
    "02:42:AC": "Docker Container",
    "BC:24:11": "Proxmox VE",
    # Apple
    "00:03:93": "Apple",
    "00:0A:95": "Apple",
    "00:17:F2": "Apple",
    "00:1C:B3": "Apple",
    "00:23:12": "Apple",
    "00:25:00": "Apple",
    "00:26:B0": "Apple",
    "04:0C:CE": "Apple",
    "04:DB:56": "Apple",
    "10:DD:B1": "Apple",
    "14:10:9F": "Apple",
    "18:AF:61": "Apple",
    "24:A0:74": "Apple",
    "28:CF:E9": "Apple",
    "34:36:3B": "Apple",
    "38:C9:86": "Apple",
    "3C:15:C2": "Apple",
    "40:6C:8F": "Apple",
    "4C:57:CA": "Apple",
    "54:26:96": "Apple",
    "5C:95:AE": "Apple",
    "60:03:08": "Apple",
    "64:76:BA": "Apple",
    "6C:40:08": "Apple",
    "70:56:81": "Apple",
    "78:31:C1": "Apple",
    "80:E6:50": "Apple",
    "84:38:35": "Apple",
    "88:66:A5": "Apple",
    "8C:85:90": "Apple",
    "90:72:40": "Apple",
    "98:01:A7": "Apple",
    "A4:83:E7": "Apple",
    "A8:60:B6": "Apple",
    "AC:BC:32": "Apple",
    "B8:E8:56": "Apple",
    "BC:52:B7": "Apple",
    "C8:2A:14": "Apple",
    "D0:03:4B": "Apple",
    "DC:A9:04": "Apple",
    "E0:AC:CB": "Apple",
    "F0:18:98": "Apple",
    "F4:5C:89": "Apple",
    # Raspberry Pi & SBC / IoT
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "28:CD:C1": "Raspberry Pi",
    "D8:3A:DD": "Raspberry Pi",
    "2C:CF:67": "Raspberry Pi",
    "18:FE:34": "Espressif (ESP8266/ESP32)",
    "24:0A:C4": "Espressif (ESP32)",
    "24:62:AB": "Espressif (ESP32)",
    "24:6F:28": "Espressif (ESP32)",
    "30:AE:A4": "Espressif (ESP32)",
    "3C:71:BF": "Espressif (ESP32)",
    "40:F5:20": "Espressif (ESP32)",
    "48:3F:DA": "Espressif (ESP8266)",
    "4C:11:AE": "Espressif (ESP32)",
    "5C:CF:7F": "Espressif (ESP8266)",
    "60:01:94": "Espressif (ESP8266)",
    "7C:9E:BD": "Espressif (ESP32)",
    "84:0D:8E": "Espressif (ESP32)",
    "84:CC:A8": "Espressif (ESP32)",
    "94:B9:7E": "Espressif (ESP32)",
    "A0:20:A6": "Espressif (ESP8266)",
    "A4:CF:12": "Espressif (ESP32)",
    "AC:67:B2": "Espressif (ESP32)",
    "B4:E6:2D": "Espressif (ESP32)",
    "BC:DD:C2": "Espressif (ESP8266)",
    "C4:4F:33": "Espressif (ESP32)",
    "CC:50:E3": "Espressif (ESP32)",
    "D8:A0:1D": "Espressif (ESP32)",
    "EC:FA:BC": "Espressif (ESP8266)",
    "F4:CF:A2": "Espressif (ESP32)",
    "A8:61:0A": "Arduino",
    # Intel / Realtek / Broadcom / Qualcomm / MediaTek
    "00:1B:21": "Intel",
    "00:1E:64": "Intel",
    "00:21:6A": "Intel",
    "00:24:D7": "Intel",
    "18:3D:A2": "Intel",
    "34:13:E8": "Intel",
    "3C:F8:62": "Intel",
    "48:51:B7": "Intel",
    "58:91:CF": "Intel",
    "68:05:CA": "Intel",
    "7C:B2:7D": "Intel",
    "80:86:F2": "Intel",
    "8C:8D:28": "Intel",
    "94:65:9C": "Intel",
    "A0:36:9F": "Intel",
    "B4:96:91": "Intel",
    "D4:3D:7E": "Intel",
    "E4:B9:7A": "Intel",
    "F4:4D:30": "Intel",
    "00:E0:4C": "Realtek",
    "1C:1B:0D": "Realtek",
    "2C:F0:5D": "Realtek / MSI",
    "4C:ED:FB": "Realtek / ASUS",
    "52:54:99": "Realtek",
    "80:FA:5B": "Realtek / Clevo",
    "D8:CB:8A": "Realtek / MSI",
    "00:10:18": "Broadcom",
    "00:26:B9": "Dell",
    "14:FE:B5": "Dell",
    "18:03:73": "Dell",
    "24:6E:96": "Dell",
    "34:17:EB": "Dell",
    "54:9F:35": "Dell",
    "B0:83:FE": "Dell",
    "D4:BE:D9": "Dell",
    "F8:BC:12": "Dell",
    "00:1A:4B": "HP / HPE",
    "00:21:5A": "HP / HPE",
    "10:60:4B": "HP / HPE",
    "2C:44:FD": "HP / HPE",
    "3C:D9:2B": "HP / HPE",
    "6C:3B:E5": "HP / HPE",
    "94:57:A5": "HP / HPE",
    "B4:B5:2F": "HP / HPE",
    "DC:4A:3E": "HP / HPE",
    "00:21:CC": "Lenovo",
    "28:D2:44": "Lenovo",
    "48:2A:E3": "Lenovo",
    "54:EE:75": "Lenovo",
    "8C:16:45": "Lenovo",
    "98:FA:9B": "Lenovo",
    "C8:5B:76": "Lenovo",
    "E8:6A:64": "Lenovo",
    "04:D4:C4": "ASUSTek",
    "10:BF:48": "ASUSTek",
    "1C:87:2C": "ASUSTek",
    "2C:56:DC": "ASUSTek",
    "38:D5:47": "ASUSTek",
    "50:46:5D": "ASUSTek",
    "70:8B:CD": "ASUSTek",
    "AC:22:0B": "ASUSTek",
    "B0:6E:BF": "ASUSTek",
    "D4:5D:64": "ASUSTek",
    "00:D8:61": "Micro-Star (MSI)",
    "18:C0:4D": "Gigabyte",
    "40:8D:5C": "Gigabyte",
    "74:D4:35": "Gigabyte",
    "B4:2E:99": "Gigabyte",
    # Networking: Cisco, Ubiquiti, MikroTik, TP-Link, Netgear, D-Link, Aruba, Fortinet
    "00:00:0C": "Cisco",
    "00:1B:D5": "Cisco",
    "00:26:99": "Cisco",
    "38:1C:1A": "Cisco",
    "58:AC:78": "Cisco",
    "70:EA:1A": "Cisco",
    "88:1D:FC": "Cisco",
    "F4:CF:E2": "Cisco",
    "00:15:6D": "Ubiquiti",
    "04:18:D6": "Ubiquiti",
    "18:E8:29": "Ubiquiti",
    "24:5A:4C": "Ubiquiti",
    "24:A4:3C": "Ubiquiti",
    "44:D9:E7": "Ubiquiti",
    "68:72:51": "Ubiquiti",
    "68:D7:9A": "Ubiquiti",
    "74:83:C2": "Ubiquiti",
    "74:AC:B9": "Ubiquiti",
    "78:45:58": "Ubiquiti",
    "80:2A:A8": "Ubiquiti",
    "B4:FB:E4": "Ubiquiti",
    "DC:9F:DB": "Ubiquiti",
    "E0:63:DA": "Ubiquiti",
    "F0:9F:C2": "Ubiquiti",
    "FC:EC:DA": "Ubiquiti",
    "00:0C:42": "MikroTik",
    "08:55:31": "MikroTik",
    "18:FD:74": "MikroTik",
    "2C:C8:1B": "MikroTik",
    "48:8F:5A": "MikroTik",
    "48:A9:8A": "MikroTik",
    "4C:5E:0C": "MikroTik",
    "64:D1:54": "MikroTik",
    "6C:3B:6B": "MikroTik",
    "74:4D:28": "MikroTik",
    "B8:69:F4": "MikroTik",
    "C4:AD:34": "MikroTik",
    "CC:2D:E0": "MikroTik",
    "D4:01:C3": "MikroTik",
    "DC:2C:6E": "MikroTik",
    "E4:8D:8C": "MikroTik",
    "00:0A:EB": "TP-Link",
    "10:FE:ED": "TP-Link",
    "14:CC:20": "TP-Link",
    "18:A6:F7": "TP-Link",
    "1C:3B:F3": "TP-Link",
    "30:B5:C2": "TP-Link",
    "50:C7:BF": "TP-Link",
    "54:AF:97": "TP-Link",
    "60:E3:27": "TP-Link",
    "64:70:02": "TP-Link",
    "70:4F:57": "TP-Link",
    "84:16:F9": "TP-Link",
    "98:DA:C4": "TP-Link",
    "A0:F3:C1": "TP-Link",
    "AC:84:C6": "TP-Link",
    "B0:95:75": "TP-Link",
    "C0:06:C3": "TP-Link",
    "D8:07:B6": "TP-Link",
    "E8:48:B8": "TP-Link",
    "F4:F2:6D": "TP-Link",
    "00:09:5B": "Netgear",
    "00:1E:2A": "Netgear",
    "10:0C:6B": "Netgear",
    "20:4E:7F": "Netgear",
    "28:C6:8E": "Netgear",
    "44:94:FC": "Netgear",
    "6C:B0:CE": "Netgear",
    "84:1B:5E": "Netgear",
    "A0:40:A0": "Netgear",
    "C0:3F:0E": "Netgear",
    "E4:F4:C6": "Netgear",
    "00:05:5D": "D-Link",
    "1C:7E:E5": "D-Link",
    "28:10:7B": "D-Link",
    "90:94:E4": "D-Link",
    "B8:A3:86": "D-Link",
    "C8:BE:19": "D-Link",
    "00:0B:86": "Aruba / HPE",
    "24:DE:C6": "Aruba / HPE",
    "40:E3:D6": "Aruba / HPE",
    "6C:F3:7F": "Aruba / HPE",
    "9C:1C:12": "Aruba / HPE",
    "00:09:0F": "Fortinet",
    "08:5B:0E": "Fortinet",
    "70:4C:A5": "Fortinet",
    "90:6C:AC": "Fortinet",
    "00:05:85": "Juniper",
    "00:12:1E": "Juniper",
    "28:C0:DA": "Juniper",
    "40:B4:F0": "Juniper",
    "00:E0:67": "Ruijie",
    "58:69:6C": "Ruijie",
    "00:1F:A3": "Zyxel",
    "5C:E2:8C": "Zyxel",
    "B0:B2:DC": "Zyxel",
    # Mobile, Smart TV, Consumer & Smart Home
    "00:12:FB": "Samsung",
    "00:16:32": "Samsung",
    "08:D4:2B": "Samsung",
    "18:22:7E": "Samsung",
    "24:4B:81": "Samsung",
    "34:23:BA": "Samsung",
    "50:CC:F8": "Samsung",
    "5C:0A:5B": "Samsung",
    "78:47:1D": "Samsung",
    "8C:71:F8": "Samsung",
    "A0:CC:2B": "Samsung",
    "BC:14:85": "Samsung",
    "CC:07:AB": "Samsung",
    "E4:7C:F9": "Samsung",
    "F4:09:D8": "Samsung",
    "00:E0:91": "LG Electronics",
    "10:68:3F": "LG Electronics",
    "3C:BD:D8": "LG Electronics",
    "A8:23:FE": "LG Electronics",
    "00:1A:80": "Sony",
    "04:5D:4B": "Sony",
    "30:17:C8": "Sony",
    "70:9E:29": "Sony PlayStation",
    "BC:60:A7": "Sony PlayStation",
    "F8:46:1C": "Sony",
    "00:0D:3A": "Microsoft",
    "28:18:78": "Microsoft",
    "7C:ED:8D": "Microsoft Xbox",
    "98:5F:D3": "Microsoft",
    "00:1A:11": "Google",
    "3C:5A:B4": "Google",
    "54:60:09": "Google Chromecast",
    "94:EB:2C": "Google",
    "A4:77:33": "Google",
    "F4:F5:D8": "Google",
    "F4:F5:E8": "Google",
    "00:FC:8B": "Amazon",
    "0C:47:C9": "Amazon",
    "34:D2:70": "Amazon",
    "44:65:0D": "Amazon",
    "68:37:E9": "Amazon",
    "74:C2:46": "Amazon",
    "84:D6:D0": "Amazon",
    "AC:63:BE": "Amazon",
    "F0:27:2D": "Amazon",
    "00:9E:C8": "Xiaomi",
    "0C:1D:AF": "Xiaomi",
    "14:F6:5A": "Xiaomi",
    "28:6C:07": "Xiaomi",
    "34:CE:00": "Xiaomi",
    "50:8F:4C": "Xiaomi",
    "64:09:80": "Xiaomi",
    "78:11:DC": "Xiaomi",
    "8C:BE:BE": "Xiaomi",
    "9C:99:A0": "Xiaomi",
    "F8:A4:5F": "Xiaomi",
    "00:E0:FC": "Huawei",
    "04:F9:38": "Huawei",
    "20:F3:A3": "Huawei",
    "48:46:FB": "Huawei",
    "70:72:3C": "Huawei",
    "AC:E2:15": "Huawei",
    "D4:6A:A8": "Huawei",
    "F4:55:9C": "Huawei",
    "00:0E:58": "Sonos",
    "34:7E:5C": "Sonos",
    "5C:AA:FD": "Sonos",
    "78:28:CA": "Sonos",
    "94:9F:3E": "Sonos",
    "00:17:88": "Philips Hue",
    "EC:B5:FA": "Philips Hue",
    "D8:F1:5B": "Tuya / Smart Home",
    "10:D5:61": "Tuya / Smart Home",
    # NAS, Printers, IP Cameras, Industrial / PLC / EMS
    "00:11:32": "Synology",
    "90:09:D0": "Synology",
    "00:08:9B": "QNAP",
    "24:5E:BE": "QNAP",
    "00:1E:8F": "Canon",
    "18:0C:AC": "Canon",
    "00:00:48": "Epson",
    "00:26:AB": "Epson",
    "44:D2:44": "Epson",
    "00:80:77": "Brother",
    "30:05:5C": "Brother",
    "00:01:E6": "HP Printer",
    "00:24:81": "HP Printer",
    "08:00:37": "Fuji Xerox",
    "00:00:74": "Ricoh",
    "00:26:73": "Ricoh",
    "00:12:12": "Hikvision",
    "28:57:BE": "Hikvision",
    "44:19:B6": "Hikvision",
    "4C:BD:8F": "Hikvision",
    "54:C4:15": "Hikvision",
    "68:6D:BC": "Hikvision",
    "8C:E7:48": "Hikvision",
    "A4:14:37": "Hikvision",
    "BC:AD:28": "Hikvision",
    "C0:56:E3": "Hikvision",
    "C4:2F:90": "Hikvision",
    "E0:BA:AD": "Hikvision",
    "14:A7:8B": "Dahua",
    "3C:EF:8C": "Dahua",
    "4C:11:BF": "Dahua",
    "90:02:A9": "Dahua",
    "A0:BD:1D": "Dahua",
    "E0:50:8B": "Dahua",
    "00:40:8C": "Axis Communications",
    "AC:CC:8E": "Axis Communications",
    "B8:A4:4F": "Axis Communications",
    "00:0E:8C": "Siemens Industrial",
    "00:1B:1B": "Siemens Industrial",
    "08:00:06": "Siemens",
    "00:80:F4": "Schneider Electric",
    "00:00:54": "Schneider Electric (Modicon)",
    "00:0D:8D": "Schneider Electric",
    "00:D0:C9": "Advantech",
    "74:FE:48": "Advantech",
    "00:90:E8": "Moxa",
    "00:1D:9C": "Rockwell Automation",
    "00:00:BC": "Allen-Bradley / Rockwell",
    "00:15:E9": "D-Link",
    "00:1B:11": "D-Link",
    "00:30:18": "Jetway",
    "00:11:22": "Cimsys / Embedded",
}


def normalize_mac(mac: Optional[str]) -> Optional[str]:
    """Normalize a MAC address into uppercase AA:BB:CC:DD:EE:FF format."""
    if not mac:
        return None
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac.strip())
    if len(cleaned) != 12:
        return None
    if cleaned == "000000000000" or cleaned.upper() == "FFFFFFFFFFFF":
        return None
    upper = cleaned.upper()
    return ":".join(upper[i : i + 2] for i in range(0, 12, 2))


def is_locally_administered_mac(mac: Optional[str]) -> bool:
    """Return True if the MAC has the U/L bit set (often randomized/private Wi-Fi MAC)."""
    norm = normalize_mac(mac)
    if not norm:
        return False
    first_byte = int(norm[:2], 16)
    is_multicast = bool(first_byte & 0x01)
    is_local = bool(first_byte & 0x02)
    return is_local and not is_multicast


@lru_cache(maxsize=1)
def _load_system_oui_db() -> Dict[str, str]:
    """Optionally augment built-in OUI table from OS files if present (read-only)."""
    extra: Dict[str, str] = {}
    candidates = [
        "/usr/share/nmap/nmap-mac-prefixes",
        "/opt/homebrew/share/nmap/nmap-mac-prefixes",
        "/usr/local/share/nmap/nmap-mac-prefixes",
    ]
    for path in candidates:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(None, 1)
                    if len(parts) == 2 and len(parts[0]) == 6:
                        hex6 = parts[0].upper()
                        oui = f"{hex6[0:2]}:{hex6[2:4]}:{hex6[4:6]}"
                        extra.setdefault(oui, parts[1].strip())
            break
        except OSError:
            continue
    return extra


def lookup_vendor(mac: Optional[str]) -> Tuple[Optional[str], bool]:
    """Return (vendor_name, is_randomized) for a MAC address."""
    norm = normalize_mac(mac)
    if not norm:
        return None, False
    randomized = is_locally_administered_mac(norm)
    oui = norm[:8]
    vendor = BUILTIN_OUI_DB.get(oui)
    if not vendor:
        vendor = _load_system_oui_db().get(oui)
    if not vendor and randomized:
        return "Randomized / Private MAC", True
    return vendor, randomized

# === targets.py ===
"""IP target parsing, port presets, and cross-platform local interface detection."""


import ipaddress
import json
import platform
import re
import socket
import struct
import subprocess
from typing import Dict, List, Optional, Set, Tuple


# Well-known port lists by scan profile
FAST_PORTS: List[int] = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
    443, 445, 502, 554, 631, 1433, 1883, 3306, 3389,
    5432, 5900, 6379, 8000, 8080, 8443, 9100,
]

STANDARD_PORTS: List[int] = sorted(set(FAST_PORTS + [
    20, 67, 69, 81, 88, 111, 123, 137, 161, 179, 389, 427, 465,
    500, 514, 515, 548, 587, 623, 636, 873, 902, 993, 995,
    1025, 1080, 1194, 1521, 1723, 1900, 2049, 2121, 2375, 2376,
    2483, 3000, 3128, 3260, 3268, 4000, 4443, 4500, 4840, 5000,
    5001, 5060, 5222, 5353, 5357, 5672, 5901, 5985, 5986, 6000,
    6443, 7001, 7070, 7443, 8008, 8009, 8081, 8088, 8090, 8123,
    8200, 8291, 8333, 8883, 8888, 9000, 9001, 9090, 9092, 9200,
    9443, 10000, 11211, 20000, 27017, 32400, 37777, 49152, 62078,
]))

DEEP_PORTS: List[int] = sorted(set(STANDARD_PORTS + list(range(1, 1025)) + [
    1434, 1524, 1701, 1812, 2000, 2082, 2083, 2086, 2087, 2095, 2096,
    2222, 2379, 2380, 2601, 2604, 3307, 3388, 3690, 4040, 4369, 4567,
    4786, 4899, 5005, 5050, 5100, 5355, 5433, 5555, 5601, 5683, 5800,
    6080, 6380, 6514, 6667, 6881, 7000, 7002, 7180, 7547, 7777, 8001,
    8002, 8010, 8020, 8042, 8069, 8082, 8086, 8096, 8112, 8181, 8300,
    8400, 8500, 8600, 8765, 8800, 8983, 9042, 9080, 9091, 9101, 9102,
    9201, 9300, 9418, 9999, 10001, 10050, 10051, 10250, 10443, 15672,
    16992, 16993, 18080, 19132, 25565, 27018, 28017, 30000, 32768,
    44818, 47808, 50000, 50070, 51820, 55555, 61616,
]))

PORT_PRESETS: Dict[str, List[int]] = {
    "fast": FAST_PORTS,
    "standard": STANDARD_PORTS,
    "deep": DEEP_PORTS,
}


def parse_ports_spec(spec: str) -> List[int]:
    """Parse a port preset name or comma/range expression like '22,80,443,8000-8010'."""
    cleaned = spec.strip().lower()
    if cleaned in PORT_PRESETS:
        return list(PORT_PRESETS[cleaned])

    ports: Set[int] = set()
    for part in re.split(r"[\s,;]+", cleaned):
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            try:
                start = int(bounds[0])
                end = int(bounds[1])
            except ValueError as exc:
                raise ValueError(f"Invalid port range: {part}") from exc
            if start < 1 or end > 65535 or start > end:
                raise ValueError(f"Port range out of bounds (1-65535): {part}")
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(part)
            except ValueError as exc:
                raise ValueError(f"Invalid port number: {part}") from exc
            if port < 1 or port > 65535:
                raise ValueError(f"Port out of bounds (1-65535): {port}")
            ports.add(port)

    if not ports:
        raise ValueError("No valid ports specified.")
    return sorted(ports)


def parse_target_spec(spec: str, max_hosts: int = 4096) -> List[str]:
    """
    Parse target IP specification into a deduplicated, sorted list of IPv4 strings.

    Supported formats:
      - Single IP: 192.168.1.10
      - CIDR: 192.168.1.0/24
      - IP range: 192.168.1.10-192.168.1.50
      - Shorthand range: 192.168.1.10-50
      - Hostname: server.local
      - Multiple comma/space-separated targets
    """
    if not spec or not spec.strip():
        raise ValueError("Target IP range cannot be empty.")

    tokens = [t.strip() for t in re.split(r"[\s,;]+", spec.strip()) if t.strip()]
    ips: Set[int] = set()

    for token in tokens:
        if "/" in token:
            try:
                net = ipaddress.IPv4Network(token, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid CIDR target '{token}': {exc}") from exc
            # For /31 and /32 include all addresses; for larger subnets use .hosts()
            if net.prefixlen >= 31:
                candidates = list(net)
            else:
                if net.num_addresses - 2 > max_hosts:
                    raise ValueError(
                        f"Target '{token}' contains {net.num_addresses - 2} hosts, "
                        f"exceeding limit ({max_hosts}). Use a smaller subnet or raise --max-hosts."
                    )
                candidates = list(net.hosts())
            for addr in candidates:
                ips.add(int(addr))
                if len(ips) > max_hosts:
                    raise ValueError(f"Total target hosts exceed limit ({max_hosts}).")

        elif "-" in token and not re.match(r"^[a-zA-Z0-9.-]+$", token.replace("-", "")) is False and _looks_like_ip_range(token):
            left_str, right_str = token.split("-", 1)
            try:
                start_ip = ipaddress.IPv4Address(left_str.strip())
            except ValueError as exc:
                raise ValueError(f"Invalid start IP in range '{token}': {exc}") from exc

            right_clean = right_str.strip()
            if right_clean.isdigit():
                end_octet = int(right_clean)
                if not 0 <= end_octet <= 255:
                    raise ValueError(f"Invalid last octet in range '{token}'")
                octets = str(start_ip).split(".")
                octets[3] = str(end_octet)
                end_ip = ipaddress.IPv4Address(".".join(octets))
            else:
                try:
                    end_ip = ipaddress.IPv4Address(right_clean)
                except ValueError as exc:
                    raise ValueError(f"Invalid end IP in range '{token}': {exc}") from exc

            start_int = int(start_ip)
            end_int = int(end_ip)
            if end_int < start_int:
                raise ValueError(f"Range end is smaller than start in '{token}'")
            if end_int - start_int + 1 > max_hosts:
                raise ValueError(
                    f"Range '{token}' has {end_int - start_int + 1} hosts, exceeding limit ({max_hosts})."
                )
            for val in range(start_int, end_int + 1):
                ips.add(val)
                if len(ips) > max_hosts:
                    raise ValueError(f"Total target hosts exceed limit ({max_hosts}).")

        else:
            # Single IP or hostname
            try:
                addr = ipaddress.IPv4Address(token)
                ips.add(int(addr))
            except ValueError:
                try:
                    resolved = socket.gethostbyname(token)
                    addr = ipaddress.IPv4Address(resolved)
                    ips.add(int(addr))
                except (socket.gaierror, ValueError) as exc:
                    raise ValueError(f"Cannot parse or resolve target '{token}': {exc}") from exc

            if len(ips) > max_hosts:
                raise ValueError(f"Total target hosts exceed limit ({max_hosts}).")

    return [str(ipaddress.IPv4Address(val)) for val in sorted(ips)]


def _looks_like_ip_range(token: str) -> bool:
    """Check if a hyphenated token represents an IP range rather than a hostname."""
    parts = token.split("-", 1)
    try:
        ipaddress.IPv4Address(parts[0].strip())
        return True
    except ValueError:
        return False


def _run_cmd(args: List[str], timeout: float = 2.5) -> str:
    """Run an OS command safely, returning stdout or empty string."""
    try:
        proc = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="ignore",
        )
        if proc.returncode == 0:
            return proc.stdout
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def _netmask_to_prefix(mask: str) -> Optional[int]:
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return None


def _build_interface(
    name: str,
    ip: str,
    prefix: int,
    gateway: Optional[str] = None,
    mac: Optional[str] = None,
) -> Optional[NetworkInterface]:
    try:
        iface = ipaddress.IPv4Interface(f"{ip}/{prefix}")
    except ValueError:
        return None
    is_lo = iface.ip.is_loopback
    clean_mac = mac.upper() if mac and mac.replace(":", "").replace("-", "") != "000000000000" else None
    return NetworkInterface(
        name=name,
        ip=str(iface.ip),
        prefix_len=prefix,
        cidr=str(iface.network),
        gateway=gateway,
        mac=clean_mac,
        is_loopback=is_lo,
    )


def _detect_linux_interfaces() -> List[NetworkInterface]:
    interfaces: List[NetworkInterface] = []
    gateways: Dict[str, str] = {}

    # Read default routes from /proc/net/route first (zero subprocess overhead)
    try:
        with open("/proc/net/route", "r", encoding="utf-8", errors="ignore") as f:
            for line in f.readlines()[1:]:
                cols = line.strip().split()
                if len(cols) >= 3 and cols[1] == "00000000":
                    gw_hex = cols[2]
                    try:
                        gw_ip = socket.inet_ntoa(struct.pack("<L", int(gw_hex, 16)))
                        gateways[cols[0]] = gw_ip
                    except (ValueError, struct.error):
                        pass
    except OSError:
        pass

    # Prefer `ip -j addr` if available
    out = _run_cmd(["ip", "-j", "addr"])
    if out:
        try:
            data = json.loads(out)
            for item in data:
                name = item.get("ifname", "eth?")
                mac = item.get("address")
                for addr_info in item.get("addr_info", []):
                    if addr_info.get("family") == "inet":
                        ip = addr_info.get("local")
                        prefix = addr_info.get("prefixlen")
                        if ip and prefix is not None:
                            ni = _build_interface(name, ip, int(prefix), gateways.get(name), mac)
                            if ni:
                                interfaces.append(ni)
            if interfaces:
                return interfaces
        except (json.JSONDecodeError, TypeError, ValueError):
            pass

    # Fallback: `ip -o -4 addr show`
    out = _run_cmd(["ip", "-o", "-4", "addr", "show"])
    for line in out.splitlines():
        m = re.search(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
        if m:
            name, ip, prefix = m.group(1), m.group(2), int(m.group(3))
            ni = _build_interface(name, ip, prefix, gateways.get(name))
            if ni:
                interfaces.append(ni)

    return interfaces


def _detect_macos_interfaces() -> List[NetworkInterface]:
    interfaces: List[NetworkInterface] = []
    gateways: Dict[str, str] = {}

    route_out = _run_cmd(["netstat", "-rn", "-f", "inet"])
    for line in route_out.splitlines():
        cols = line.split()
        if len(cols) >= 4 and cols[0] == "default":
            gw = cols[1]
            iface_name = cols[-1]
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", gw):
                gateways[iface_name] = gw

    out = _run_cmd(["ifconfig"])
    current_iface: Optional[str] = None
    current_mac: Optional[str] = None
    for line in out.splitlines():
        m_iface = re.match(r"^([a-zA-Z0-9._-]+):\s+flags=", line)
        if m_iface:
            current_iface = m_iface.group(1)
            current_mac = None
            continue
        if not current_iface:
            continue
        m_mac = re.search(r"\bether\s+([0-9a-fA-F:]{17})", line)
        if m_mac:
            current_mac = m_mac.group(1).upper()
        m_inet = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+0x([0-9a-fA-F]+)", line)
        if m_inet:
            ip = m_inet.group(1)
            mask_int = int(m_inet.group(2), 16)
            prefix = bin(mask_int).count("1")
            ni = _build_interface(current_iface, ip, prefix, gateways.get(current_iface), current_mac)
            if ni:
                interfaces.append(ni)

    return interfaces


def _detect_windows_interfaces() -> List[NetworkInterface]:
    interfaces: List[NetworkInterface] = []
    out = _run_cmd(["ipconfig", "/all"], timeout=4.0)
    if not out:
        out = _run_cmd(["ipconfig"], timeout=4.0)

    current_name = "Adapter"
    current_ip: Optional[str] = None
    current_mask: Optional[str] = None
    current_gw: Optional[str] = None
    current_mac: Optional[str] = None

    def flush() -> None:
        if current_ip:
            prefix = _netmask_to_prefix(current_mask) if current_mask else 24
            if prefix is None:
                prefix = 24
            ni = _build_interface(current_name, current_ip, prefix, current_gw, current_mac)
            if ni:
                interfaces.append(ni)

    for raw_line in out.splitlines():
        line = raw_line.rstrip()
        if line and not line.startswith(" ") and line.endswith(":"):
            flush()
            current_name = line[:-1].strip()
            current_ip = None
            current_mask = None
            current_gw = None
            current_mac = None
            continue

        m_mac = re.search(r"(?:Physical Address|Adresse physique).*?:\s*([0-9A-Fa-f-]{17})", line)
        if m_mac:
            current_mac = m_mac.group(1).replace("-", ":").upper()

        m_ip = re.search(r"IPv4 Address.*?:\s*(\d+\.\d+\.\d+\.\d+)", line)
        if m_ip:
            current_ip = m_ip.group(1)

        m_mask = re.search(r"Subnet Mask.*?:\s*(\d+\.\d+\.\d+\.\d+)", line)
        if m_mask:
            current_mask = m_mask.group(1)

        m_gw = re.search(r"Default Gateway.*?:\s*(\d+\.\d+\.\d+\.\d+)", line)
        if m_gw:
            current_gw = m_gw.group(1)

    flush()
    return interfaces


def _fallback_primary_interface() -> List[NetworkInterface]:
    """Detect primary outbound IP via UDP socket connect (works offline on all OSes)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        local_ip = s.getsockname()[0]
    except OSError:
        local_ip = "127.0.0.1"
    finally:
        s.close()

    ni = _build_interface("default", local_ip, 24)
    return [ni] if ni else []


def detect_local_interfaces(include_loopback: bool = False) -> List[NetworkInterface]:
    """Detect local IPv4 network interfaces and subnets across Linux, macOS, and Windows."""
    sys_name = platform.system().lower()
    if sys_name == "linux":
        items = _detect_linux_interfaces()
    elif sys_name == "darwin":
        items = _detect_macos_interfaces()
    elif sys_name == "windows":
        items = _detect_windows_interfaces()
    else:
        items = []

    if not items:
        items = _fallback_primary_interface()

    if not include_loopback:
        non_lo = [i for i in items if not i.is_loopback]
        if non_lo:
            items = non_lo

    # Deduplicate by (name, ip, prefix_len)
    seen = set()
    unique: List[NetworkInterface] = []
    for item in items:
        key = (item.name, item.ip, item.prefix_len)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique

# === interfaces.py ===
"""Cross-platform zero-dependency network adapter / interface status scanner."""


import ipaddress
import json
import os
import platform
import re
import socket
import struct
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple





def format_bytes(num: Optional[int]) -> str:
    """Format byte count into a compact human-readable string."""
    if num is None:
        return "-"
    val = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(val)} B"
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{num} B"


def _read_sysfs_str(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            txt = f.read().strip()
        return txt if txt else None
    except OSError:
        return None


def _read_sysfs_int(path: str) -> Optional[int]:
    txt = _read_sysfs_str(path)
    if txt is None:
        return None
    try:
        return int(txt, 0) if txt.startswith("0x") else int(txt)
    except ValueError:
        return None


def _read_linux_gateways() -> Dict[str, str]:
    gateways: Dict[str, str] = {}
    try:
        with open("/proc/net/route", "r", encoding="utf-8", errors="ignore") as f:
            for line in f.readlines()[1:]:
                cols = line.strip().split()
                if len(cols) >= 3 and cols[1] == "00000000":
                    try:
                        gw_ip = socket.inet_ntoa(struct.pack("<L", int(cols[2], 16)))
                        gateways[cols[0]] = gw_ip
                    except (ValueError, struct.error):
                        pass
    except OSError:
        pass
    return gateways


def _read_linux_dns() -> List[str]:
    servers: List[str] = []
    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1] not in servers:
                        servers.append(parts[1])
    except OSError:
        pass
    return servers


def _parse_proc_net_dev(raw_text: str) -> Dict[str, Dict[str, int]]:
    """Parse /proc/net/dev traffic counters into {iface: stats_dict}."""
    stats: Dict[str, Dict[str, int]] = {}
    for line in raw_text.splitlines()[2:]:
        if ":" not in line:
            continue
        iface_part, data_part = line.split(":", 1)
        name = iface_part.strip()
        cols = data_part.split()
        if len(cols) >= 12:
            try:
                stats[name] = {
                    "rx_bytes": int(cols[0]),
                    "rx_packets": int(cols[1]),
                    "rx_errors": int(cols[2]),
                    "tx_bytes": int(cols[8]),
                    "tx_packets": int(cols[9]),
                    "tx_errors": int(cols[10]),
                }
            except ValueError:
                continue
    return stats


def _parse_linux_ip_json(raw_json: str) -> Dict[str, Dict[str, Any]]:
    """Parse `ip -j [-s] addr` output into normalized per-interface dicts."""
    parsed: Dict[str, Dict[str, Any]] = {}
    try:
        items = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError):
        return parsed
    if not isinstance(items, list):
        return parsed

    for item in items:
        if not isinstance(item, dict):
            continue
        name = item.get("ifname")
        if not name:
            continue
        flags = [str(f).upper() for f in item.get("flags", [])]
        ipv4: List[str] = []
        ipv6: List[str] = []
        for addr in item.get("addr_info", []):
            fam = addr.get("family")
            local = addr.get("local")
            plen = addr.get("prefixlen")
            if not local or plen is None:
                continue
            cidr_addr = f"{local}/{plen}"
            if fam == "inet":
                ipv4.append(cidr_addr)
            elif fam == "inet6":
                ipv6.append(cidr_addr)

        rx_bytes = tx_bytes = rx_packets = tx_packets = rx_errors = tx_errors = None
        stats64 = item.get("stats64") or item.get("stats") or {}
        if isinstance(stats64, dict):
            rx = stats64.get("rx", {})
            tx = stats64.get("tx", {})
            if isinstance(rx, dict):
                rx_bytes = rx.get("bytes")
                rx_packets = rx.get("packets")
                rx_errors = rx.get("errors")
            if isinstance(tx, dict):
                tx_bytes = tx.get("bytes")
                tx_packets = tx.get("packets")
                tx_errors = tx.get("errors")

        parsed[name] = {
            "flags": flags,
            "operstate": str(item.get("operstate", "unknown")).lower(),
            "mtu": item.get("mtu"),
            "mac": normalize_mac(item.get("address")),
            "link_type": item.get("link_type"),
            "ipv4": ipv4,
            "ipv6": ipv6,
            "rx_bytes": rx_bytes,
            "tx_bytes": tx_bytes,
            "rx_packets": rx_packets,
            "tx_packets": tx_packets,
            "rx_errors": rx_errors,
            "tx_errors": tx_errors,
        }
    return parsed


def _classify_linux_adapter_type(name: str, net_dir: Optional[str], is_loopback: bool) -> Tuple[str, bool, Optional[str]]:
    """Return (adapter_type, is_virtual, driver)."""
    nl = name.lower()
    if is_loopback or nl == "lo":
        return "loopback", True, None

    driver: Optional[str] = None
    has_device = False
    is_usb = False

    if net_dir and os.path.isdir(net_dir):
        dev_link = os.path.join(net_dir, "device")
        has_device = os.path.exists(dev_link)
        if has_device:
            try:
                real_dev = os.path.realpath(dev_link).lower()
                if "/usb" in real_dev:
                    is_usb = True
            except OSError:
                pass
            uevent = _read_sysfs_str(os.path.join(dev_link, "uevent"))
            if uevent:
                for line in uevent.splitlines():
                    if line.startswith("DRIVER="):
                        driver = line.split("=", 1)[1].strip() or None
                        break

        if os.path.isdir(os.path.join(net_dir, "wireless")) or os.path.isdir(os.path.join(net_dir, "phy80211")):
            return ("usb-wifi" if is_usb else "wifi"), False, driver
        if os.path.isdir(os.path.join(net_dir, "bridge")):
            return "bridge", True, driver

    if nl.startswith(("wl", "wlan", "ath", "ra")):
        return ("usb-wifi" if is_usb else "wifi"), False, driver
    if nl.startswith(("tun", "tap", "wg", "ppp", "tailscale", "zt", "nordlynx")):
        return "tunnel", True, driver
    if nl.startswith(("docker", "br-", "virbr", "veth", "cni", "flannel", "vmnet", "vboxnet")):
        return "virtual", True, driver
    if is_usb or nl.startswith(("usb", "rndis")):
        return "usb", False, driver
    if net_dir and not has_device:
        return "virtual", True, driver
    return "ethernet", False, driver


def _detect_linux_adapter_statuses(now_iso: str) -> List[NetworkAdapterStatus]:
    gateways = _read_linux_gateways()
    dns_servers = _read_linux_dns()

    ip_out = _run_cmd(["ip", "-j", "-s", "addr"])
    if not ip_out:
        ip_out = _run_cmd(["ip", "-j", "addr"])
    ip_data = _parse_linux_ip_json(ip_out) if ip_out else {}

    proc_stats: Dict[str, Dict[str, int]] = {}
    try:
        with open("/proc/net/dev", "r", encoding="utf-8", errors="ignore") as f:
            proc_stats = _parse_proc_net_dev(f.read())
    except OSError:
        pass

    sys_net_root = "/sys/class/net"
    names: List[str] = []
    if os.path.isdir(sys_net_root):
        try:
            names = sorted(os.listdir(sys_net_root))
        except OSError:
            names = []
    for k in ip_data:
        if k not in names:
            names.append(k)

    # Fallback if neither sysfs nor `ip -j` produced names
    if not names:
        out_o = _run_cmd(["ip", "-o", "addr", "show"])
        seen_names = set()
        for line in out_o.splitlines():
            m = re.match(r"^\d+:\s+(\S+)\s+", line)
            if m and m.group(1) not in seen_names:
                seen_names.add(m.group(1))
                names.append(m.group(1))

    adapters: List[NetworkAdapterStatus] = []
    for name in names:
        net_dir = os.path.join(sys_net_root, name) if os.path.isdir(os.path.join(sys_net_root, name)) else None
        ip_entry = ip_data.get(name, {})
        flags = ip_entry.get("flags", [])

        sys_flags = _read_sysfs_int(os.path.join(net_dir, "flags")) if net_dir else None
        is_loopback = ("LOOPBACK" in flags) or (bool(sys_flags & 0x8) if sys_flags is not None else name == "lo")
        admin_up = ("UP" in flags) or (bool(sys_flags & 0x1) if sys_flags is not None else False)
        admin_state = "up" if admin_up else ("down" if (flags or sys_flags is not None) else "unknown")

        oper = (_read_sysfs_str(os.path.join(net_dir, "operstate")) if net_dir else None) or ip_entry.get("operstate") or "unknown"
        oper = oper.lower()
        if oper == "unknown" and is_loopback and admin_up:
            oper = "up"

        carrier_int = _read_sysfs_int(os.path.join(net_dir, "carrier")) if net_dir else None
        carrier: Optional[bool] = None if carrier_int is None else bool(carrier_int)
        if carrier is None and oper == "up":
            carrier = True
        elif carrier is None and oper == "down":
            carrier = False

        mtu = (_read_sysfs_int(os.path.join(net_dir, "mtu")) if net_dir else None) or ip_entry.get("mtu")
        mac = ip_entry.get("mac") or normalize_mac(_read_sysfs_str(os.path.join(net_dir, "address")) if net_dir else None)

        speed = _read_sysfs_int(os.path.join(net_dir, "speed")) if net_dir else None
        if speed is not None and speed <= 0:
            speed = None
        duplex = _read_sysfs_str(os.path.join(net_dir, "duplex")) if net_dir else None
        if duplex and duplex.lower() == "unknown":
            duplex = None

        adapter_type, is_virtual, driver = _classify_linux_adapter_type(name, net_dir, is_loopback)

        ssid: Optional[str] = None
        if "wifi" in adapter_type and oper == "up":
            ssid_out = _run_cmd(["iwgetid", "-r", name], timeout=1.0).strip()
            if ssid_out:
                ssid = ssid_out

        # Traffic counters
        pstat = proc_stats.get(name, {})
        rx_bytes = ip_entry.get("rx_bytes")
        tx_bytes = ip_entry.get("tx_bytes")
        rx_packets = ip_entry.get("rx_packets")
        tx_packets = ip_entry.get("tx_packets")
        rx_errors = ip_entry.get("rx_errors")
        tx_errors = ip_entry.get("tx_errors")

        if net_dir:
            stat_dir = os.path.join(net_dir, "statistics")
            if rx_bytes is None:
                rx_bytes = _read_sysfs_int(os.path.join(stat_dir, "rx_bytes"))
            if tx_bytes is None:
                tx_bytes = _read_sysfs_int(os.path.join(stat_dir, "tx_bytes"))
            if rx_packets is None:
                rx_packets = _read_sysfs_int(os.path.join(stat_dir, "rx_packets"))
            if tx_packets is None:
                tx_packets = _read_sysfs_int(os.path.join(stat_dir, "tx_packets"))
            if rx_errors is None:
                rx_errors = _read_sysfs_int(os.path.join(stat_dir, "rx_errors"))
            if tx_errors is None:
                tx_errors = _read_sysfs_int(os.path.join(stat_dir, "tx_errors"))

        if rx_bytes is None:
            rx_bytes = pstat.get("rx_bytes")
            tx_bytes = pstat.get("tx_bytes")
            rx_packets = pstat.get("rx_packets")
            tx_packets = pstat.get("tx_packets")
            rx_errors = pstat.get("rx_errors")
            tx_errors = pstat.get("tx_errors")

        gw = gateways.get(name)
        adapter_dns = list(dns_servers) if (gw or (oper == "up" and not is_loopback and ip_entry.get("ipv4"))) else []

        adapters.append(
            NetworkAdapterStatus(
                name=name,
                description=driver,
                adapter_type=adapter_type,
                admin_state=admin_state,
                oper_state=oper,
                carrier=carrier,
                mac=mac,
                mtu=mtu,
                speed_mbps=speed,
                duplex=duplex,
                ipv4=list(ip_entry.get("ipv4", [])),
                ipv6=list(ip_entry.get("ipv6", [])),
                gateway=gw,
                dns_servers=adapter_dns,
                ssid=ssid,
                rx_bytes=rx_bytes,
                tx_bytes=tx_bytes,
                rx_packets=rx_packets,
                tx_packets=tx_packets,
                rx_errors=rx_errors,
                tx_errors=tx_errors,
                driver=driver,
                is_loopback=is_loopback,
                is_virtual=is_virtual,
                scanned_at=now_iso,
            )
        )
    return adapters


def _parse_macos_hardware_ports(out: str) -> Dict[str, str]:
    """Parse `networksetup -listallhardwareports` into {device: hardware_port_label}."""
    mapping: Dict[str, str] = {}
    cur_port: Optional[str] = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("Hardware Port:"):
            cur_port = line.split(":", 1)[1].strip()
        elif line.startswith("Device:") and cur_port:
            dev = line.split(":", 1)[1].strip()
            mapping[dev] = cur_port
            cur_port = None
    return mapping


def _parse_macos_netstat_ib(out: str) -> Dict[str, Dict[str, int]]:
    """Parse `netstat -ib` link-level byte/packet counters."""
    stats: Dict[str, Dict[str, int]] = {}
    lines = out.splitlines()
    if not lines:
        return stats
    headers = lines[0].split()
    try:
        idx_ipkts = headers.index("Ipkts")
        idx_ierrs = headers.index("Ierrs")
        idx_ibytes = headers.index("Ibytes")
        idx_opkts = headers.index("Opkts")
        idx_oerrs = headers.index("Oerrs")
        idx_obytes = headers.index("Obytes")
    except ValueError:
        return stats

    for line in lines[1:]:
        cols = line.split()
        if len(cols) <= max(idx_ibytes, idx_obytes):
            continue
        if "<Link#" not in line:
            continue
        name = cols[0].rstrip("*")
        try:
            stats[name] = {
                "rx_packets": int(cols[idx_ipkts]),
                "rx_errors": int(cols[idx_ierrs]),
                "rx_bytes": int(cols[idx_ibytes]),
                "tx_packets": int(cols[idx_opkts]),
                "tx_errors": int(cols[idx_oerrs]),
                "tx_bytes": int(cols[idx_obytes]),
            }
        except ValueError:
            continue
    return stats


def _parse_macos_ifconfig(
    out: str,
    hw_ports: Optional[Dict[str, str]] = None,
    gateways: Optional[Dict[str, str]] = None,
    stats_map: Optional[Dict[str, Dict[str, int]]] = None,
    now_iso: str = "",
) -> List[NetworkAdapterStatus]:
    """Parse `ifconfig -a` output into NetworkAdapterStatus objects."""
    hw_ports = hw_ports or {}
    gateways = gateways or {}
    stats_map = stats_map or {}
    adapters: List[NetworkAdapterStatus] = []
    cur: Optional[NetworkAdapterStatus] = None

    def flush() -> None:
        if cur is None:
            return
        if cur.oper_state == "unknown":
            if cur.is_loopback and cur.admin_state == "up":
                cur.oper_state = "up"
            elif cur.ipv4 and cur.admin_state == "up":
                cur.oper_state = "up"
            elif cur.admin_state == "down":
                cur.oper_state = "down"
        adapters.append(cur)

    for line in out.splitlines():
        m_hdr = re.match(r"^([a-zA-Z0-9._-]+):\s+flags=\d+<([^>]*)>\s*(?:mtu\s+(\d+))?", line)
        if m_hdr:
            flush()
            name = m_hdr.group(1)
            flag_set = {f.strip().upper() for f in m_hdr.group(2).split(",") if f.strip()}
            mtu = int(m_hdr.group(3)) if m_hdr.group(3) else None
            is_lo = "LOOPBACK" in flag_set or name.startswith("lo")
            admin = "up" if "UP" in flag_set else "down"
            desc = hw_ports.get(name)
            desc_l = (desc or "").lower()
            if is_lo:
                atype, is_virt = "loopback", True
            elif "wi-fi" in desc_l or "airport" in desc_l:
                atype, is_virt = "wifi", False
            elif "usb" in desc_l:
                atype, is_virt = "usb", False
            elif "bridge" in name or "bridge" in desc_l:
                atype, is_virt = "bridge", True
            elif name.startswith(("utun", "tun", "tap", "gif", "stf", "awdl", "llw")):
                atype, is_virt = ("tunnel" if "tun" in name else "virtual"), True
            else:
                atype, is_virt = "ethernet", False

            st = stats_map.get(name, {})
            cur = NetworkAdapterStatus(
                name=name,
                description=desc,
                adapter_type=atype,
                admin_state=admin,
                oper_state="unknown",
                mac=None,
                mtu=mtu,
                gateway=gateways.get(name),
                rx_bytes=st.get("rx_bytes"),
                tx_bytes=st.get("tx_bytes"),
                rx_packets=st.get("rx_packets"),
                tx_packets=st.get("tx_packets"),
                rx_errors=st.get("rx_errors"),
                tx_errors=st.get("tx_errors"),
                is_loopback=is_lo,
                is_virtual=is_virt,
                scanned_at=now_iso,
            )
            continue

        if cur is None:
            continue

        m_mac = re.search(r"\bether\s+([0-9a-fA-F:]{17})", line)
        if m_mac:
            cur.mac = normalize_mac(m_mac.group(1))

        m_inet = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+0x([0-9a-fA-F]+)", line)
        if m_inet:
            prefix = bin(int(m_inet.group(2), 16)).count("1")
            cur.ipv4.append(f"{m_inet.group(1)}/{prefix}")

        m_inet6 = re.search(r"\binet6\s+([0-9a-fA-F:]+)(?:%\S+)?\s+prefixlen\s+(\d+)", line)
        if m_inet6:
            cur.ipv6.append(f"{m_inet6.group(1)}/{m_inet6.group(2)}")

        m_status = re.search(r"^\s*status:\s*(.+)$", line)
        if m_status:
            st_val = m_status.group(1).strip().lower()
            if st_val == "active":
                cur.oper_state = "up"
                cur.carrier = True
            elif st_val == "inactive":
                cur.oper_state = "down"
                cur.carrier = False

        m_media = re.search(r"^\s*media:.*\(([^)]+)\)", line)
        if m_media:
            media_str = m_media.group(1).lower()
            m_spd = re.search(r"(\d+)\s*(?:gbase|gb)", media_str)
            if m_spd:
                cur.speed_mbps = int(m_spd.group(1)) * 1000
            else:
                m_spd_m = re.search(r"(\d+)base", media_str)
                if m_spd_m:
                    cur.speed_mbps = int(m_spd_m.group(1))
            if "full-duplex" in media_str:
                cur.duplex = "full"
            elif "half-duplex" in media_str:
                cur.duplex = "half"

    flush()
    return adapters


def _detect_macos_adapter_statuses(now_iso: str) -> List[NetworkAdapterStatus]:
    gateways: Dict[str, str] = {}
    route_out = _run_cmd(["netstat", "-rn", "-f", "inet"])
    for line in route_out.splitlines():
        cols = line.split()
        if len(cols) >= 4 and cols[0] == "default" and re.match(r"^\d+\.\d+\.\d+\.\d+$", cols[1]):
            gateways[cols[-1]] = cols[1]

    hw_ports = _parse_macos_hardware_ports(_run_cmd(["networksetup", "-listallhardwareports"]))
    stats_map = _parse_macos_netstat_ib(_run_cmd(["netstat", "-ib"]))
    ifconfig_out = _run_cmd(["ifconfig", "-a"])
    return _parse_macos_ifconfig(ifconfig_out, hw_ports, gateways, stats_map, now_iso=now_iso)


def _parse_windows_ipconfig_all(out: str, now_iso: str = "") -> List[NetworkAdapterStatus]:
    """Parse `ipconfig /all` output into NetworkAdapterStatus objects."""
    adapters: List[NetworkAdapterStatus] = []
    cur_name: Optional[str] = None
    cur_desc: Optional[str] = None
    cur_mac: Optional[str] = None
    cur_ipv4: List[str] = []
    cur_ipv6: List[str] = []
    cur_gw: Optional[str] = None
    cur_dns: List[str] = []
    media_disconnected = False
    pending_ip: Optional[str] = None
    in_dns_block = False

    def flush() -> None:
        nonlocal pending_ip
        if not cur_name:
            return
        if pending_ip and not any(x.startswith(f"{pending_ip}/") for x in cur_ipv4):
            cur_ipv4.append(f"{pending_ip}/24")
        nl = f"{cur_name} {cur_desc or ''}".lower()
        is_lo = "loopback" in nl
        if is_lo:
            atype, is_virt = "loopback", True
        elif "wi-fi" in nl or "wireless" in nl or "wlan" in nl or "802.11" in nl:
            atype, is_virt = "wifi", False
        elif "virtual" in nl or "hyper-v" in nl or "vmware" in nl or "vbox" in nl or "wsl" in nl:
            atype, is_virt = "virtual", True
        elif "tunnel" in nl or "tap-" in nl or "wireguard" in nl or "vpn" in nl:
            atype, is_virt = "tunnel", True
        elif "usb" in nl:
            atype, is_virt = "usb", False
        else:
            atype, is_virt = "ethernet", False

        oper = "down" if media_disconnected else ("up" if (cur_ipv4 or cur_ipv6) else "unknown")
        adapters.append(
            NetworkAdapterStatus(
                name=cur_name,
                description=cur_desc,
                adapter_type=atype,
                admin_state="up" if oper == "up" else "unknown",
                oper_state=oper,
                carrier=False if media_disconnected else (True if oper == "up" else None),
                mac=cur_mac,
                ipv4=list(cur_ipv4),
                ipv6=list(cur_ipv6),
                gateway=cur_gw,
                dns_servers=list(cur_dns),
                is_loopback=is_lo,
                is_virtual=is_virt,
                scanned_at=now_iso,
            )
        )
        pending_ip = None

    for raw_line in out.splitlines():
        line = raw_line.rstrip()
        if line and not line.startswith(" ") and line.endswith(":"):
            flush()
            cur_name = line[:-1].strip()
            cur_desc = None
            cur_mac = None
            cur_ipv4 = []
            cur_ipv6 = []
            cur_gw = None
            cur_dns = []
            media_disconnected = False
            pending_ip = None
            in_dns_block = False
            continue

        if not cur_name:
            continue

        if ":" not in line:
            if in_dns_block:
                ip_extra = line.strip()
                if re.match(r"^[0-9a-fA-F:.]+$", ip_extra) and ip_extra not in cur_dns:
                    cur_dns.append(ip_extra)
            continue

        in_dns_block = False
        if re.search(r"Media State.*?:\s*Media disconnected", line, re.I):
            media_disconnected = True
            continue
        m_desc = re.search(r"Description.*?:\s*(.+)$", line)
        if m_desc:
            cur_desc = m_desc.group(1).strip()
            continue
        m_mac = re.search(r"(?:Physical Address|Adresse physique).*?:\s*([0-9A-Fa-f-]{17})", line)
        if m_mac:
            cur_mac = normalize_mac(m_mac.group(1))
            continue
        m_ip = re.search(r"IPv4 Address.*?:\s*(\d+\.\d+\.\d+\.\d+)", line)
        if m_ip:
            pending_ip = m_ip.group(1)
            continue
        m_mask = re.search(r"Subnet Mask.*?:\s*(\d+\.\d+\.\d+\.\d+)", line)
        if m_mask and pending_ip:
            prefix = _netmask_to_prefix(m_mask.group(1)) or 24
            cur_ipv4.append(f"{pending_ip}/{prefix}")
            pending_ip = None
            continue
        m_ip6 = re.search(r"IPv6 Address.*?:\s*([0-9a-fA-F:]+)", line)
        if m_ip6:
            cur_ipv6.append(m_ip6.group(1))
            continue
        m_gw = re.search(r"Default Gateway.*?:\s*(\d+\.\d+\.\d+\.\d+)", line)
        if m_gw and not cur_gw:
            cur_gw = m_gw.group(1)
            continue
        m_dns = re.search(r"DNS Servers.*?:\s*([0-9a-fA-F:.]+)", line)
        if m_dns:
            in_dns_block = True
            if m_dns.group(1) not in cur_dns:
                cur_dns.append(m_dns.group(1))

    flush()
    return adapters


def _parse_link_speed_mbps(speed_text: Any) -> Optional[int]:
    if isinstance(speed_text, (int, float)) and speed_text > 0:
        return int(speed_text / 1_000_000) if speed_text > 100_000 else int(speed_text)
    if not isinstance(speed_text, str):
        return None
    m = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*(Gbps|Mbps|Kbps)", speed_text, re.I)
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2).lower()
    if unit == "gbps":
        return int(round(val * 1000))
    if unit == "mbps":
        return int(round(val))
    return max(1, int(round(val / 1000)))


def _detect_windows_adapter_statuses(now_iso: str) -> List[NetworkAdapterStatus]:
    out = _run_cmd(["ipconfig", "/all"], timeout=4.0)
    adapters = _parse_windows_ipconfig_all(out, now_iso=now_iso) if out else []

    ps_script = (
        "Get-NetAdapter | ForEach-Object { "
        "$st = $_ | Get-NetAdapterStatistics -ErrorAction SilentlyContinue; "
        "[PSCustomObject]@{ "
        "Name=$_.Name; InterfaceDescription=$_.InterfaceDescription; "
        "Status=$_.Status; AdminStatus=$_.AdminStatus; MacAddress=$_.MacAddress; "
        "LinkSpeed=$_.LinkSpeed; MediaType=$_.MediaType; DriverDescription=$_.DriverDescription; "
        "Virtual=$_.Virtual; "
        "RxBytes=if($st){$st.ReceivedBytes}else{$null}; "
        "TxBytes=if($st){$st.SentBytes}else{$null}; "
        "RxPkts=if($st){$st.ReceivedUnicastPackets}else{$null}; "
        "TxPkts=if($st){$st.SentUnicastPackets}else{$null} "
        "} } | ConvertTo-Json -Compress"
    )
    ps_out = _run_cmd(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script], timeout=5.0)
    if ps_out:
        try:
            raw = json.loads(ps_out)
            items = [raw] if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
            by_desc = {a.description.lower(): a for a in adapters if a.description}
            by_mac = {a.mac: a for a in adapters if a.mac}
            for item in items:
                if not isinstance(item, dict):
                    continue
                ps_name = str(item.get("Name") or "Adapter")
                ps_desc = str(item.get("InterfaceDescription") or "")
                ps_mac = normalize_mac(item.get("MacAddress"))
                target = by_desc.get(ps_desc.lower()) or (by_mac.get(ps_mac) if ps_mac else None)
                if target is None:
                    for a in adapters:
                        if ps_name.lower() in a.name.lower():
                            target = a
                            break
                status_str = str(item.get("Status") or "unknown").lower()
                oper = "up" if status_str == "up" else ("down" if status_str in ("disconnected", "disabled", "not present") else status_str)
                admin_str = str(item.get("AdminStatus") or "unknown").lower()
                speed = _parse_link_speed_mbps(item.get("LinkSpeed"))
                driver = item.get("DriverDescription") or None
                is_virt = bool(item.get("Virtual"))

                if target is not None:
                    target.name = ps_name
                    target.description = ps_desc or target.description
                    target.oper_state = oper
                    target.admin_state = "up" if admin_str == "up" else ("down" if admin_str == "down" else target.admin_state)
                    target.carrier = (oper == "up")
                    target.speed_mbps = speed or target.speed_mbps
                    target.driver = driver or target.driver
                    target.is_virtual = target.is_virtual or is_virt
                    target.rx_bytes = item.get("RxBytes")
                    target.tx_bytes = item.get("TxBytes")
                    target.rx_packets = item.get("RxPkts")
                    target.tx_packets = item.get("TxPkts")
                else:
                    adapters.append(
                        NetworkAdapterStatus(
                            name=ps_name,
                            description=ps_desc or None,
                            adapter_type="virtual" if is_virt else "ethernet",
                            admin_state="up" if admin_str == "up" else "down",
                            oper_state=oper,
                            carrier=(oper == "up"),
                            mac=ps_mac,
                            speed_mbps=speed,
                            driver=driver,
                            rx_bytes=item.get("RxBytes"),
                            tx_bytes=item.get("TxBytes"),
                            rx_packets=item.get("RxPkts"),
                            tx_packets=item.get("TxPkts"),
                            is_virtual=is_virt,
                            scanned_at=now_iso,
                        )
                    )
        except (json.JSONDecodeError, TypeError, ValueError):
            pass

    return adapters


def scan_network_interfaces(
    include_loopback: bool = True,
    include_down: bool = True,
) -> List[NetworkAdapterStatus]:
    """
    Scan current status of all local network adapters across Linux, macOS, and Windows.

    Collects operational/admin state, physical carrier, MAC, MTU, link speed, duplex,
    IPv4/IPv6 addresses, gateway, DNS servers, Wi-Fi SSID, driver, and RX/TX counters.
    """
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    sys_name = platform.system().lower()

    if sys_name == "linux":
        adapters = _detect_linux_adapter_statuses(now_iso)
    elif sys_name == "darwin":
        adapters = _detect_macos_adapter_statuses(now_iso)
    elif sys_name == "windows":
        adapters = _detect_windows_adapter_statuses(now_iso)
    else:
        adapters = []

    if not include_loopback:
        adapters = [a for a in adapters if not a.is_loopback]
    if not include_down:
        adapters = [a for a in adapters if a.is_up]

    adapters.sort(
        key=lambda a: (
            0 if a.is_up else 1,
            1 if (a.is_loopback or a.is_virtual) else 0,
            a.name.lower(),
        )
    )
    return adapters


def export_interfaces_json(adapters: List[NetworkAdapterStatus], path: str) -> None:
    payload = {
        "tool": "GBScanner",
        "scan_type": "network_interfaces",
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "total_adapters": len(adapters),
        "up_adapters": sum(1 for a in adapters if a.is_up),
        "adapters": [a.to_dict() for a in adapters],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def export_interfaces_markdown(adapters: List[NetworkAdapterStatus], path: str) -> None:
    lines: List[str] = [
        "# GBScanner Network Interfaces Status Report",
        "",
        f"- **Generated:** {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"- **Total Adapters:** {len(adapters)} ({sum(1 for a in adapters if a.is_up)} UP)",
        "",
        "| Interface | State | Type | MAC | Speed | IPv4 | Gateway | RX / TX |",
        "|---|---|---|---|---:|---|---|---|",
    ]
    for a in adapters:
        spd = f"{a.speed_mbps} Mbps" if a.speed_mbps else "-"
        rx_tx = f"{format_bytes(a.rx_bytes)} / {format_bytes(a.tx_bytes)}"
        lines.append(
            f"| `{a.name}` | {a.oper_state.upper()} | {a.adapter_type} | `{a.mac or '-'}` | "
            f"{spd} | `{', '.join(a.ipv4) or '-'}` | `{a.gateway or '-'}` | {rx_tx} |"
        )
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

# === usb.py ===
"""Cross-platform zero-dependency USB port and USB connection scanner."""


import json
import os
import platform
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple



# Common USB Vendor IDs (lowercase 4-hex) for offline enrichment when OS strings are absent
BUILTIN_USB_VIDS: Dict[str, str] = {
    "0403": "FTDI (Future Technology Devices)",
    "0424": "Microchip / SMSC",
    "045e": "Microsoft",
    "046d": "Logitech",
    "0483": "STMicroelectronics",
    "04b4": "Cypress Semiconductor",
    "04d8": "Microchip Technology",
    "04e8": "Samsung",
    "04f2": "Chicony Electronics",
    "05ac": "Apple",
    "05e3": "Genesys Logic",
    "067b": "Prolific Technology",
    "0781": "SanDisk",
    "090c": "Silicon Motion",
    "0930": "Toshiba",
    "0951": "Kingston Technology",
    "0b05": "ASUSTek Computer",
    "0bda": "Realtek Semiconductor",
    "0c45": "Microdia / Sonix",
    "0cf3": "Qualcomm Atheros",
    "0e8d": "MediaTek",
    "1050": "Yubico",
    "10c4": "Silicon Labs (CP210x)",
    "12d1": "Huawei",
    "1366": "SEGGER (J-Link)",
    "13d3": "IMC Networks",
    "148f": "Ralink Technology",
    "1546": "U-Blox",
    "17ef": "Lenovo",
    "18d1": "Google",
    "1a86": "QinHeng Electronics (CH340/CH341)",
    "1d6b": "Linux Foundation (Root Hub)",
    "2109": "VIA Labs",
    "2341": "Arduino",
    "2357": "TP-Link",
    "27c6": "Goodix",
    "2e8a": "Raspberry Pi",
    "303a": "Espressif Systems",
    "413c": "Dell",
    "8087": "Intel",
}

USB_CLASS_NAMES: Dict[str, str] = {
    "00": "Interface-Defined",
    "01": "Audio",
    "02": "Communications / CDC",
    "03": "HID (Keyboard/Mouse)",
    "05": "Physical",
    "06": "Image / Scanner",
    "07": "Printer",
    "08": "Mass Storage",
    "09": "USB Hub",
    "0a": "CDC-Data",
    "0b": "Smart Card",
    "0d": "Content Security",
    "0e": "Video / Camera",
    "0f": "Personal Healthcare",
    "10": "Audio/Video",
    "11": "Billboard",
    "dc": "Diagnostic",
    "e0": "Wireless / Bluetooth",
    "ef": "Miscellaneous",
    "fe": "Application Specific",
    "ff": "Vendor Specific",
}


def _read_usb_txt(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            txt = f.read().strip()
        return txt if txt else None
    except OSError:
        return None


def _format_usb_speed(speed_mbps: Optional[float]) -> Optional[str]:
    if speed_mbps is None:
        return None
    if speed_mbps >= 20000:
        return f"{int(speed_mbps // 1000)} Gbps (USB 3.2 Gen 2x2)"
    if speed_mbps >= 10000:
        return "10 Gbps (USB 3.1/3.2 Gen 2)"
    if speed_mbps >= 5000:
        return "5 Gbps (USB 3.0 SuperSpeed)"
    if speed_mbps >= 480:
        return "480 Mbps (USB 2.0 High-Speed)"
    if speed_mbps >= 12:
        return "12 Mbps (USB 1.1 Full-Speed)"
    return f"{speed_mbps:g} Mbps (USB 1.0 Low-Speed)"


def _parse_power_ma(raw: Optional[str]) -> Optional[int]:
    if not raw:
        return None
    m = re.search(r"(\d+)\s*mA", raw, re.I)
    if m:
        return int(m.group(1))
    if raw.isdigit():
        return int(raw)
    return None


def _collect_linux_usb_interface_details(dev_dir: str, dev_name: str) -> Tuple[List[str], List[str], List[str]]:
    """Collect interface classes, kernel drivers, and attached OS nodes (tty, net, block, hidraw)."""
    iface_classes: List[str] = []
    drivers: List[str] = []
    attached: List[str] = []

    try:
        entries = sorted(os.listdir(dev_dir))
    except OSError:
        return iface_classes, drivers, attached

    for entry in entries:
        if not entry.startswith(f"{dev_name}:"):
            continue
        idir = os.path.join(dev_dir, entry)
        if not os.path.isdir(idir):
            continue

        icls = _read_usb_txt(os.path.join(idir, "bInterfaceClass"))
        if icls:
            iface_classes.append(icls.lower().zfill(2))

        drv_link = os.path.join(idir, "driver")
        if os.path.islink(drv_link):
            drv_name = os.path.basename(os.path.realpath(drv_link))
            if drv_name and drv_name not in drivers:
                drivers.append(drv_name)

        # Attached TTYs (ttyUSB0, ttyACM0, ...)
        tty_dir = os.path.join(idir, "tty")
        if os.path.isdir(tty_dir):
            try:
                for t in sorted(os.listdir(tty_dir)):
                    node = f"/dev/{t}"
                    if node not in attached:
                        attached.append(node)
            except OSError:
                pass
        try:
            for sub in sorted(os.listdir(idir)):
                if sub.startswith(("ttyUSB", "ttyACM")):
                    node = f"/dev/{sub}"
                    if node not in attached:
                        attached.append(node)
        except OSError:
            pass

        # Attached network interfaces
        net_dir = os.path.join(idir, "net")
        if os.path.isdir(net_dir):
            try:
                for n in sorted(os.listdir(net_dir)):
                    tag = f"net:{n}"
                    if tag not in attached:
                        attached.append(tag)
            except OSError:
                pass

        # Attached usbmisc / hidraw
        for misc_sub in ("usbmisc", "hidraw"):
            mdir = os.path.join(idir, misc_sub)
            if os.path.isdir(mdir):
                try:
                    for m in sorted(os.listdir(mdir)):
                        node = f"/dev/{m}"
                        if node not in attached:
                            attached.append(node)
                except OSError:
                    pass

        # Attached block devices (e.g. host*/target*/*/block/sdX)
        try:
            for root_walk, dirs, _files in os.walk(idir):
                if root_walk.count(os.sep) - idir.count(os.sep) > 5:
                    dirs[:] = []
                    continue
                if os.path.basename(root_walk) == "block":
                    for bdev in sorted(dirs):
                        node = f"/dev/{bdev}"
                        if node not in attached:
                            attached.append(node)
                    dirs[:] = []
        except OSError:
            pass

    return iface_classes, drivers, attached


def _scan_linux_usb_sysfs(sys_usb_root: str = "/sys/bus/usb/devices") -> Tuple[List[UsbDeviceInfo], List[UsbPortInfo]]:
    devices: List[UsbDeviceInfo] = []
    ports: List[UsbPortInfo] = []
    if not os.path.isdir(sys_usb_root):
        return devices, ports

    try:
        entries = sorted(os.listdir(sys_usb_root))
    except OSError:
        return devices, ports

    devices_by_dir: Dict[str, UsbDeviceInfo] = {}

    for entry in entries:
        if ":" in entry:
            continue
        dev_dir = os.path.join(sys_usb_root, entry)
        if not os.path.isdir(dev_dir):
            continue

        vid_raw = _read_usb_txt(os.path.join(dev_dir, "idVendor"))
        pid_raw = _read_usb_txt(os.path.join(dev_dir, "idProduct"))
        if not vid_raw or not pid_raw:
            continue

        vid = vid_raw.lower().zfill(4)
        pid = pid_raw.lower().zfill(4)
        vendor = _read_usb_txt(os.path.join(dev_dir, "manufacturer")) or BUILTIN_USB_VIDS.get(vid)
        product = _read_usb_txt(os.path.join(dev_dir, "product"))
        serial = _read_usb_txt(os.path.join(dev_dir, "serial"))
        version = _read_usb_txt(os.path.join(dev_dir, "version"))
        if version:
            version = version.strip()

        bus_str = _read_usb_txt(os.path.join(dev_dir, "busnum"))
        dev_str = _read_usb_txt(os.path.join(dev_dir, "devnum"))
        busnum = int(bus_str) if bus_str and bus_str.isdigit() else None
        devnum = int(dev_str) if dev_str and dev_str.isdigit() else None
        devpath = _read_usb_txt(os.path.join(dev_dir, "devpath")) or entry

        spd_raw = _read_usb_txt(os.path.join(dev_dir, "speed"))
        speed_mbps: Optional[float] = None
        if spd_raw:
            try:
                speed_mbps = float(spd_raw)
            except ValueError:
                pass

        max_power = _parse_power_ma(_read_usb_txt(os.path.join(dev_dir, "bMaxPower")))
        pwr_state = _read_usb_txt(os.path.join(dev_dir, "power", "runtime_status"))
        authorized = _read_usb_txt(os.path.join(dev_dir, "authorized"))
        status = "unauthorized" if authorized == "0" else "connected"

        bdev_class = (_read_usb_txt(os.path.join(dev_dir, "bDeviceClass")) or "00").lower().zfill(2)
        iface_classes, drivers, attached = _collect_linux_usb_interface_details(dev_dir, entry)

        effective_class_code = bdev_class
        if bdev_class in ("00", "ef") and iface_classes:
            effective_class_code = iface_classes[0]
        class_name = USB_CLASS_NAMES.get(effective_class_code, f"Class 0x{effective_class_code}")
        is_hub = (bdev_class == "09") or ("09" in iface_classes)

        if "net:" in " ".join(attached) and effective_class_code in ("02", "ef", "ff"):
            class_name = "USB Network Adapter"
        elif any("/dev/tty" in a for a in attached):
            class_name = "USB Serial / CDC"

        info = UsbDeviceInfo(
            bus=busnum,
            device_num=devnum,
            port_path=entry if "-" in entry else f"root:{entry}",
            vid=vid,
            pid=pid,
            vendor=vendor,
            product=product,
            serial=serial,
            device_class=class_name,
            usb_version=version,
            speed_mbps=speed_mbps,
            speed_label=_format_usb_speed(speed_mbps),
            max_power_ma=max_power,
            power_state=pwr_state,
            driver=", ".join(drivers) if drivers else None,
            status=status,
            is_hub=is_hub,
            attached_nodes=attached,
        )
        devices.append(info)
        try:
            devices_by_dir[os.path.realpath(dev_dir)] = info
        except OSError:
            pass

    # Second pass: inspect physical hub ports (usbX-portY / N-P-portY)
    for entry in entries:
        if ":" in entry:
            continue
        dev_dir = os.path.join(sys_usb_root, entry)
        if not os.path.isdir(dev_dir):
            continue
        try:
            subdirs = sorted(os.listdir(dev_dir))
        except OSError:
            continue
        for sub in subdirs:
            if not sub.startswith(f"{entry}:"):
                continue
            idir = os.path.join(dev_dir, sub)
            try:
                port_entries = sorted(os.listdir(idir))
            except OSError:
                continue
            for p_entry in port_entries:
                if "-port" not in p_entry:
                    continue
                p_dir = os.path.join(idir, p_entry)
                if not os.path.isdir(p_dir):
                    continue
                raw_state = (_read_usb_txt(os.path.join(p_dir, "state")) or "unknown").lower()
                conn_type = _read_usb_txt(os.path.join(p_dir, "connect_type"))
                dev_link = os.path.join(p_dir, "device")
                linked_dev: Optional[UsbDeviceInfo] = None
                if os.path.exists(dev_link):
                    try:
                        linked_dev = devices_by_dir.get(os.path.realpath(dev_link))
                    except OSError:
                        pass
                state = "connected" if linked_dev else ("empty" if raw_state == "not attached" else raw_state)
                bus_str = _read_usb_txt(os.path.join(dev_dir, "busnum"))
                busnum = int(bus_str) if bus_str and bus_str.isdigit() else 0
                ports.append(
                    UsbPortInfo(
                        bus=busnum,
                        port_path=p_entry,
                        hub=entry,
                        state=state,
                        connect_type=conn_type,
                        speed_mbps=linked_dev.speed_mbps if linked_dev else None,
                        device_name=linked_dev.display_name if linked_dev else None,
                        vid_pid=linked_dev.vid_pid if linked_dev else None,
                    )
                )

    devices.sort(key=lambda d: (d.bus or 0, d.is_hub is False, d.port_path or "", d.device_num or 0))
    return devices, ports


def _parse_lsusb_output(out: str) -> List[UsbDeviceInfo]:
    """Parse fallback `lsusb` output lines: Bus 001 Device 002: ID 046d:c52b Logitech..."""
    devices: List[UsbDeviceInfo] = []
    for line in out.splitlines():
        m = re.match(
            r"^\s*Bus\s+(\d+)\s+Device\s+(\d+):\s+ID\s+([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\s*(.*)$",
            line,
        )
        if not m:
            continue
        bus = int(m.group(1))
        devnum = int(m.group(2))
        vid = m.group(3).lower()
        pid = m.group(4).lower()
        desc = m.group(5).strip() or None
        is_hub = bool(desc and "hub" in desc.lower())
        devices.append(
            UsbDeviceInfo(
                bus=bus,
                device_num=devnum,
                port_path=f"bus{bus}-dev{devnum}",
                vid=vid,
                pid=pid,
                vendor=BUILTIN_USB_VIDS.get(vid),
                product=desc,
                device_class="USB Hub" if is_hub else "Unknown",
                status="connected",
                is_hub=is_hub,
            )
        )
    return devices


def _parse_macos_speed(speed_str: Optional[str]) -> Optional[float]:
    if not speed_str:
        return None
    m = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*(Gb/s|Mb/s)", speed_str, re.I)
    if not m:
        return None
    val = float(m.group(1))
    return val * 1000.0 if m.group(2).lower().startswith("gb") else val


def _parse_macos_system_profiler_usb(raw_json: str) -> Tuple[List[UsbDeviceInfo], List[UsbPortInfo]]:
    """Parse `system_profiler SPUSBDataType -json` output recursively."""
    devices: List[UsbDeviceInfo] = []
    ports: List[UsbPortInfo] = []
    try:
        payload = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError):
        return devices, ports

    roots = payload.get("SPUSBDataType", []) if isinstance(payload, dict) else []

    def walk(items: List[Dict[str, Any]], bus_idx: int, parent_name: str) -> None:
        for item in items:
            if not isinstance(item, dict):
                continue
            name = item.get("_name") or "USB Device"
            vid_raw = str(item.get("vendor_id") or "")
            pid_raw = str(item.get("product_id") or "")
            m_vid = re.search(r"0x([0-9a-fA-F]{4})", vid_raw)
            m_pid = re.search(r"0x([0-9a-fA-F]{4})", pid_raw)
            vid = m_vid.group(1).lower() if m_vid else None
            pid = m_pid.group(1).lower() if m_pid else None
            sub_items = item.get("_items", [])
            is_hub = ("hub" in name.lower()) or bool(sub_items and not vid)

            if vid or pid or "bus" in name.lower() or "controller" in name.lower():
                speed_mbps = _parse_macos_speed(item.get("device_speed"))
                loc = item.get("location_id")
                attached: List[str] = []
                if item.get("bsd_name"):
                    attached.append(f"/dev/{item['bsd_name']}")
                for vol in item.get("volumes", []) or []:
                    if isinstance(vol, dict) and vol.get("mount_point"):
                        attached.append(str(vol["mount_point"]))

                vendor = item.get("manufacturer") or (BUILTIN_USB_VIDS.get(vid) if vid else None)
                dev = UsbDeviceInfo(
                    bus=bus_idx,
                    port_path=str(loc).split()[0] if loc else parent_name,
                    vid=vid,
                    pid=pid,
                    vendor=vendor,
                    product=name,
                    serial=item.get("serial_num"),
                    device_class="USB Hub" if is_hub else "USB Device",
                    speed_mbps=speed_mbps,
                    speed_label=_format_usb_speed(speed_mbps),
                    max_power_ma=_parse_power_ma(str(item.get("bus_power_used") or item.get("a_current_required") or "")),
                    status="connected",
                    is_hub=is_hub,
                    attached_nodes=attached,
                )
                devices.append(dev)
                if not is_hub and loc:
                    ports.append(
                        UsbPortInfo(
                            bus=bus_idx,
                            port_path=str(loc).split()[0],
                            hub=parent_name,
                            state="connected",
                            speed_mbps=speed_mbps,
                            device_name=dev.display_name,
                            vid_pid=dev.vid_pid,
                        )
                    )

            if isinstance(sub_items, list) and sub_items:
                walk(sub_items, bus_idx, name)

    for idx, controller in enumerate(roots, 1):
        if isinstance(controller, dict):
            ctrl_name = controller.get("_name") or f"USB Bus {idx}"
            sub = controller.get("_items", [])
            if isinstance(sub, list):
                walk(sub, idx, ctrl_name)

    return devices, ports


def _parse_windows_usb_json(raw_json: str) -> List[UsbDeviceInfo]:
    """Parse PowerShell Win32_PnPEntity USB JSON output."""
    devices: List[UsbDeviceInfo] = []
    try:
        raw = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError):
        return devices

    items = [raw] if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
    for item in items:
        if not isinstance(item, dict):
            continue
        dev_id = str(item.get("DeviceID") or "")
        m_vp = re.search(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})(?:\\([^\\]+))?", dev_id)
        vid = m_vp.group(1).lower() if m_vp else None
        pid = m_vp.group(2).lower() if m_vp else None
        serial = m_vp.group(3) if (m_vp and m_vp.group(3) and "&" not in m_vp.group(3)) else None

        name = item.get("Name") or item.get("Description") or "USB Device"
        pnp_class = str(item.get("PNPClass") or "USB")
        is_hub = ("hub" in name.lower()) or (pnp_class.lower() == "usb" and "root" in name.lower())
        status_raw = str(item.get("Status") or "OK").lower()
        status = "connected" if status_raw == "ok" else status_raw

        attached: List[str] = []
        m_com = re.search(r"\((COM\d+)\)", str(name))
        if m_com:
            attached.append(m_com.group(1))
        if item.get("ComPort"):
            com = str(item["ComPort"])
            if com not in attached:
                attached.append(com)

        vendor = item.get("Manufacturer") or (BUILTIN_USB_VIDS.get(vid) if vid else None)
        if vendor and vendor.startswith("("):
            vendor = BUILTIN_USB_VIDS.get(vid) if vid else vendor

        devices.append(
            UsbDeviceInfo(
                port_path=dev_id.split("\\")[-1] if "\\" in dev_id else dev_id,
                vid=vid,
                pid=pid,
                vendor=vendor,
                product=str(name),
                serial=serial,
                device_class="USB Hub" if is_hub else pnp_class,
                driver=item.get("Service") or None,
                status=status,
                is_hub=is_hub,
                attached_nodes=attached,
            )
        )
    return devices


def _parse_windows_wmic_csv(csv_text: str) -> List[UsbDeviceInfo]:
    """Parse fallback `wmic path Win32_PnPEntity ... /format:csv` output."""
    devices: List[UsbDeviceInfo] = []
    lines = [l.strip() for l in csv_text.splitlines() if l.strip()]
    if len(lines) < 2:
        return devices
    headers = [h.strip() for h in lines[0].split(",")]
    for row_line in lines[1:]:
        cols = [c.strip() for c in row_line.split(",")]
        if len(cols) != len(headers):
            continue
        row = dict(zip(headers, cols))
        dev_id = row.get("DeviceID", "")
        m_vp = re.search(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", dev_id)
        vid = m_vp.group(1).lower() if m_vp else None
        pid = m_vp.group(2).lower() if m_vp else None
        name = row.get("Name") or "USB Device"
        pnp_class = row.get("PNPClass") or "USB"
        is_hub = "hub" in name.lower()
        devices.append(
            UsbDeviceInfo(
                port_path=dev_id.split("\\")[-1] if "\\" in dev_id else dev_id,
                vid=vid,
                pid=pid,
                vendor=row.get("Manufacturer") or (BUILTIN_USB_VIDS.get(vid) if vid else None),
                product=name,
                device_class="USB Hub" if is_hub else pnp_class,
                status="connected" if row.get("Status", "").lower() == "ok" else row.get("Status", "unknown").lower(),
                is_hub=is_hub,
            )
        )
    return devices


def scan_usb_ports(include_hubs: bool = True) -> UsbScanResult:
    """
    Scan USB ports, controllers, and connected USB devices across Linux, macOS, and Windows.

    Detects VID/PID, manufacturer, product, serial, USB class, negotiated speed,
    power draw, driver, port topology, and attached OS nodes (/dev/ttyUSB*, COM*, net:*, /dev/sd*).
    """
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    sys_name = platform.system().lower()
    devices: List[UsbDeviceInfo] = []
    ports: List[UsbPortInfo] = []
    notes: List[str] = []

    if sys_name == "linux":
        devices, ports = _scan_linux_usb_sysfs()
        if not devices:
            lsusb_out = _run_cmd(["lsusb"], timeout=3.0)
            if lsusb_out:
                devices = _parse_lsusb_output(lsusb_out)
            else:
                notes.append("No USB sysfs entries (/sys/bus/usb/devices) or lsusb output available.")
    elif sys_name == "darwin":
        sp_out = _run_cmd(["system_profiler", "SPUSBDataType", "-json"], timeout=6.0)
        if sp_out:
            devices, ports = _parse_macos_system_profiler_usb(sp_out)
        else:
            notes.append("system_profiler SPUSBDataType returned no data.")
    elif sys_name == "windows":
        ps_cmd = (
            "Get-CimInstance Win32_PnPEntity -Filter \"DeviceID LIKE 'USB%'\" | "
            "Select-Object Name,Description,Manufacturer,DeviceID,PNPClass,Status,Service | "
            "ConvertTo-Json -Compress"
        )
        ps_out = _run_cmd(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd], timeout=6.0)
        if ps_out:
            devices = _parse_windows_usb_json(ps_out)
        else:
            wmic_out = _run_cmd(
                [
                    "wmic", "path", "Win32_PnPEntity",
                    "where", "DeviceID like 'USB%'",
                    "get", "DeviceID,Manufacturer,Name,PNPClass,Status",
                    "/format:csv",
                ],
                timeout=5.0,
            )
            if wmic_out:
                devices = _parse_windows_wmic_csv(wmic_out)
            else:
                notes.append("Unable to query Win32_PnPEntity USB devices via PowerShell or WMIC.")
    else:
        notes.append(f"USB scanning not implemented for platform '{platform.system()}'.")

    if not include_hubs:
        devices = [d for d in devices if not d.is_hub]

    return UsbScanResult(
        platform=platform.system() or "Unknown",
        scanned_at=now_iso,
        devices=devices,
        ports=ports,
        notes=notes,
    )


def export_usb_json(result: UsbScanResult, path: str) -> None:
    payload = {
        "tool": "GBScanner",
        "scan_type": "usb_ports",
        **result.to_dict(),
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def export_usb_markdown(result: UsbScanResult, path: str) -> None:
    lines: List[str] = [
        "# GBScanner USB Ports & Connections Report",
        "",
        f"- **Platform:** {result.platform}",
        f"- **Scanned At:** {result.scanned_at}",
        f"- **Connected Devices:** {result.connected_count} | **Hubs:** {result.hub_count} | **Physical Ports Detected:** {len(result.ports)}",
        "",
        "| Bus/Port | VID:PID | Device | Class | Speed | Power | Serial | Attached Endpoints |",
        "|---|---|---|---|---|---:|---|---|",
    ]
    for d in result.devices:
        loc = f"B{d.bus or '-'}:{d.port_path or '-'}"
        spd = d.speed_label or (f"{d.speed_mbps:g} Mbps" if d.speed_mbps else "-")
        pwr = f"{d.max_power_ma} mA" if d.max_power_ma is not None else "-"
        att = ", ".join(d.attached_nodes) or "-"
        lines.append(
            f"| `{loc}` | `{d.vid_pid}` | {d.display_name} | {d.device_class} | "
            f"{spd} | {pwr} | `{d.serial or '-'}` | `{att}` |"
        )
    if result.ports:
        lines.extend(["", "## Physical USB Ports", "", "| Port | Hub | State | Type | Connected Device |", "|---|---|---|---|---|"])
        for p in result.ports:
            lines.append(
                f"| `{p.port_path}` | `{p.hub}` | {p.state} | {p.connect_type or '-'} | {p.device_name or '-'} |"
            )
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

# === modbus.py ===
"""Zero-dependency Modbus TCP and Modbus RTU (COM/Serial) polling engine for GBScanner."""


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

# === mqtt.py ===
"""Zero-dependency MQTT 3.1.1 protocol engine for GBScanner.

Provides:
1. MQTT Broker Scanner (TCP/TLS online discovery + Anonymous / Auth check)
2. MQTT Client (Subscribe, Publish, TLS, Auth, KeepAlive + Auto-Publish IoT simulator)
3. Mini MQTT Broker Simulator (multi-client TCP broker with wildcards, Retain, QoS 0/1, LWT, Auth)
"""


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

# === rest_api.py ===
"""Zero-dependency HTTP/HTTPS REST API Client & Mock REST Server for GBScanner."""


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

# === websocket.py ===
"""Zero-dependency RFC 6455 WebSocket Server Simulator & Client for GBScanner."""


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

# === trend.py ===
"""Zero-dependency live Braille/ASCII multi-series Trend engine & CSV recorder for GBScanner."""


import csv
import json
import math
import os
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, IO, List, Optional, Tuple

TREND_RESET = "\x1b[0m"
TREND_DIM = "\x1b[2m"
TREND_GRID = "\x1b[90m"
TREND_COLORS: Tuple[str, ...] = (
    "\x1b[96m",  # Bright Cyan
    "\x1b[92m",  # Bright Green
    "\x1b[93m",  # Bright Yellow
    "\x1b[95m",  # Bright Magenta
    "\x1b[91m",  # Bright Red
    "\x1b[94m",  # Bright Blue
)
TREND_STYLES: Tuple[str, ...] = ("line", "area", "smooth", "braille")
TREND_WINDOWS: Tuple[int, ...] = (60, 120, 240, 500, 1000, 0)  # 0 = ALL
DATARECORD_DIR = "datarecord"

_TR_AREA_BLOCKS: Tuple[str, ...] = (" ", "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█")

# Braille dot bitmasks indexed by [sub_y (0..3)][sub_x (0..1)]
_TR_BRAILLE_BITS: Tuple[Tuple[int, int], ...] = (
    (0x01, 0x08),
    (0x02, 0x10),
    (0x04, 0x20),
    (0x40, 0x80),
)

_TR_KV_NUM_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_.\-]{0,31})\s*[:=]\s*([-+]?\d+(?:\.\d+)?)")


def _tr_utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _tr_fmt_num(val: float) -> str:
    if abs(val) >= 10000:
        return f"{val:.0f}"
    if abs(val) >= 100:
        return f"{val:.1f}"
    if abs(val) >= 1:
        return f"{val:.2f}"
    return f"{val:.3f}"


def _tr_flatten_json_numbers(obj: Any, prefix: str = "", depth: int = 0) -> List[Tuple[str, float]]:
    out: List[Tuple[str, float]] = []
    if depth > 2:
        return out
    if isinstance(obj, dict):
        # Put non-sequence/sensor fields before metadata keys like seq/status
        meta_keys = {"seq", "id", "index", "status", "status_code", "code"}
        ordered_keys = [k for k in obj.keys() if str(k).lower() not in meta_keys] + [
            k for k in obj.keys() if str(k).lower() in meta_keys
        ]
        for k in ordered_keys:
            v = obj[k]
            key_name = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, bool):
                continue
            if isinstance(v, (int, float)) and not math.isnan(v) and not math.isinf(v):
                out.append((key_name, float(v)))
            elif isinstance(v, dict):
                out.extend(_tr_flatten_json_numbers(v, key_name, depth + 1))
    elif isinstance(obj, list):
        for idx, v in enumerate(obj[:8]):
            if isinstance(v, bool):
                continue
            if isinstance(v, (int, float)) and not math.isnan(v) and not math.isinf(v):
                out.append((f"{prefix}[{idx}]" if prefix else f"[{idx}]", float(v)))
    return out


def extract_numeric_fields(text: str, prefix: str = "", max_fields: int = 8) -> List[Tuple[str, float]]:
    """
    Extract numeric (channel_name, float_value) pairs from scalar text, JSON payload, or key=value text.
    """
    raw = (text or "").strip()
    if not raw:
        return []

    # 1. Plain numeric scalar (e.g. "24.5", "-10")
    try:
        val = float(raw)
        if not math.isnan(val) and not math.isinf(val):
            return [(prefix or "value", val)]
    except ValueError:
        pass

    # 2. JSON object / array
    if raw.startswith(("{", "[")):
        try:
            parsed = json.loads(raw)
            items = _tr_flatten_json_numbers(parsed)
            if items:
                if prefix:
                    return [(f"{prefix}::{k}", v) for k, v in items[:max_fields]]
                return items[:max_fields]
        except Exception:
            pass

    # 3. Inline key=value or key:value tokens (e.g. "temp=25.4 hum=60")
    matches = _TR_KV_NUM_RE.findall(raw)
    if matches:
        res: List[Tuple[str, float]] = []
        seen = set()
        for k, v_s in matches:
            if k in seen:
                continue
            seen.add(k)
            try:
                v = float(v_s)
                if not math.isnan(v) and not math.isinf(v):
                    name = f"{prefix}::{k}" if prefix else k
                    res.append((name, v))
            except ValueError:
                pass
            if len(res) >= max_fields:
                break
        if res:
            return res

    return []


class TrendChannel:
    """Single live numeric time-series channel."""

    def __init__(self, name: str, color: str, max_points: int = 2000) -> None:
        self.name = name
        self.color = color
        self.points: Deque[Tuple[float, float]] = deque(maxlen=max_points)
        self.enabled: bool = True

    def append(self, mono_ts: float, value: float) -> None:
        self.points.append((mono_ts, value))

    @property
    def sample_count(self) -> int:
        return len(self.points)

    @property
    def last_value(self) -> Optional[float]:
        return self.points[-1][1] if self.points else None

    @property
    def delta(self) -> Optional[float]:
        if len(self.points) < 2:
            return None
        return self.points[-1][1] - self.points[-2][1]

    def visible_slice(self, window: int = 0, offset: int = 0) -> Tuple[List[Tuple[float, float]], int, int, int]:
        """Return (points_slice, start_idx, end_idx, total_len) for pan/zoom windowing."""
        pts_all = list(self.points)
        total = len(pts_all)
        if total == 0:
            return [], 0, 0, 0
        if window <= 0 or total <= window:
            return pts_all, 0, total, total
        max_off = max(0, total - window)
        eff_off = max(0, min(offset, max_off))
        end_i = total - eff_off
        start_i = max(0, end_i - window)
        return pts_all[start_i:end_i], start_i, end_i, total

    def stats(
        self, window: int = 0, offset: int = 0
    ) -> Tuple[Optional[float], Optional[float], Optional[float], Optional[float]]:
        """Return (last, min, avg, max) over the visible window (0 = all points)."""
        pts, _, _, _ = self.visible_slice(window=window, offset=offset)
        if not pts:
            return None, None, None, None
        vals = [v for _, v in pts]
        return vals[-1], min(vals), sum(vals) / len(vals), max(vals)


class TrendSession:
    """Thread-safe multi-series live Trend buffer + real-time CSV recorder (datarecord/) + CSV playback."""

    def __init__(
        self,
        protocol: str = "generic",
        title: str = "Live Trend",
        window_size: int = 120,
        style: str = "line",
        max_channels: int = 6,
        max_points: int = 2000,
        record_dir: str = DATARECORD_DIR,
        is_playback: bool = False,
        source_csv_path: Optional[str] = None,
    ) -> None:
        self.protocol = protocol
        self.title = title
        self.window_size = window_size if window_size in TREND_WINDOWS else 120
        self.style = style if style in TREND_STYLES else "line"
        self.max_channels = max(1, max_channels)
        self.max_points = max(200, max_points)
        self.record_dir = record_dir
        self.is_playback = is_playback
        self.source_csv_path = source_csv_path

        self.paused: bool = False
        self.view_offset: int = 0
        self.y_min_fixed: Optional[float] = None
        self.y_max_fixed: Optional[float] = None
        self.channel_filter: List[str] = []
        self.scale_factor: float = 1.0
        self.modbus_signed: bool = False

        self._lock = threading.RLock()
        self._channels: Dict[str, TrendChannel] = {}
        self._channel_order: List[str] = []
        self._total_samples: int = 0

        # CSV Recorder state
        self._recording: bool = False
        self._record_filepath: Optional[str] = None
        self._record_file: Optional[IO[str]] = None
        self._record_writer: Optional[Any] = None
        self._record_started_mono: Optional[float] = None
        self._record_cols: List[str] = []
        self._record_rows: int = 0
        self._record_cache: List[Tuple[str, float, Dict[str, float]]] = []

    @property
    def is_recording(self) -> bool:
        with self._lock:
            return self._recording

    @property
    def record_filepath(self) -> Optional[str]:
        with self._lock:
            return self._record_filepath

    @property
    def record_rows(self) -> int:
        with self._lock:
            return self._record_rows

    @property
    def record_elapsed_sec(self) -> float:
        with self._lock:
            if not self._recording or self._record_started_mono is None:
                return 0.0
            return max(0.0, time.monotonic() - self._record_started_mono)

    @property
    def total_samples(self) -> int:
        with self._lock:
            return self._total_samples

    def get_channels(self) -> List[TrendChannel]:
        with self._lock:
            return [self._channels[n] for n in self._channel_order if n in self._channels]

    def _matches_filter(self, name: str) -> bool:
        if not self.channel_filter:
            return True
        low = name.lower()
        for tok in self.channel_filter:
            t = tok.lower()
            if low == t or t in low:
                return True
            # Support short Modbus address matching: filter "0" matches "HR[0]" / "IR[0]" / "CO[0]" / "DI[0]"
            if t.isdigit() and f"[{t}]" in low:
                return True
        return False

    def set_channel_filter(self, spec: str) -> List[str]:
        raw = (spec or "").strip()
        with self._lock:
            if not raw:
                self.channel_filter = []
                for ch in self._channels.values():
                    ch.enabled = True
                return []
            tokens = [p.strip() for p in raw.replace(";", ",").split(",") if p.strip()]
            self.channel_filter = tokens
            # Keep matching existing channels enabled and hide non-matching ones
            for name, ch in self._channels.items():
                ch.enabled = self._matches_filter(name)
            return list(tokens)

    def clear_samples(self) -> None:
        with self._lock:
            self._channels.clear()
            self._channel_order.clear()
            self._total_samples = 0
            self.view_offset = 0

    def max_channel_samples(self) -> int:
        with self._lock:
            return max((ch.sample_count for ch in self._channels.values() if ch.enabled), default=0)

    def pan_view(self, delta: int) -> int:
        """Pan visible window left (delta < 0 -> older) or right (delta > 0 -> newer). Returns new offset."""
        with self._lock:
            total = self.max_channel_samples()
            if self.window_size <= 0 or total <= self.window_size:
                self.view_offset = 0
                return 0
            max_off = total - self.window_size
            # Moving left into history increases offset from right edge
            self.view_offset = max(0, min(max_off, self.view_offset - delta))
            return self.view_offset

    def pan_to_start(self) -> int:
        with self._lock:
            total = self.max_channel_samples()
            if self.window_size <= 0 or total <= self.window_size:
                self.view_offset = 0
            else:
                self.view_offset = total - self.window_size
            return self.view_offset

    def pan_to_end(self) -> int:
        with self._lock:
            self.view_offset = 0
            return 0

    def toggle_channel(self, index: int) -> Optional[str]:
        with self._lock:
            if 0 <= index < len(self._channel_order):
                ch = self._channels[self._channel_order[index]]
                ch.enabled = not ch.enabled
                return ch.name
            return None

    def set_y_bounds(self, y_min: Optional[float], y_max: Optional[float]) -> None:
        if y_min is not None and y_max is not None and y_min >= y_max:
            raise ValueError("Y min must be strictly less than Y max.")
        with self._lock:
            self.y_min_fixed = y_min
            self.y_max_fixed = y_max

    def add_sample(
        self,
        values: Dict[str, float],
        timestamp_iso: Optional[str] = None,
        mono_ts: Optional[float] = None,
    ) -> None:
        """Ingest one timestamped sample dict ({channel_name: numeric_value})."""
        if not values:
            return
        now_m = mono_ts if mono_ts is not None else time.monotonic()
        ts_iso = timestamp_iso or _tr_utc_now_iso()

        with self._lock:
            filtered: Dict[str, float] = {}
            for name, raw_val in values.items():
                if not isinstance(raw_val, (int, float)) or math.isnan(raw_val) or math.isinf(raw_val):
                    continue
                if not self._matches_filter(name):
                    continue
                if name not in self._channels:
                    if len(self._channel_order) >= self.max_channels:
                        continue
                    color = TREND_COLORS[len(self._channel_order) % len(TREND_COLORS)]
                    self._channels[name] = TrendChannel(name=name, color=color, max_points=self.max_points)
                    self._channel_order.append(name)
                filtered[name] = float(raw_val)

            if not filtered:
                return

            if not self.paused:
                for name, val in filtered.items():
                    self._channels[name].append(now_m, val)
                self._total_samples += 1

            # Always record to CSV when recording is active (even if visual display is paused)
            if self._recording:
                self._write_record_row(ts_iso, now_m, filtered)

    def start_record(self, record_dir: Optional[str] = None, filename_prefix: Optional[str] = None) -> str:
        """Start recording live trend samples into `<record_dir>/trend_<protocol>_YYYYMMDD_HHMMSS.csv`."""
        with self._lock:
            if self._recording and self._record_filepath:
                return self._record_filepath

            target_dir = (record_dir or self.record_dir or DATARECORD_DIR).strip() or DATARECORD_DIR
            os.makedirs(target_dir, exist_ok=True)
            prefix = re.sub(r"[^A-Za-z0-9_\-]+", "_", (filename_prefix or self.protocol or "trend").strip().lower())
            stamp = time.strftime("%Y%m%d_%H%M%S")
            base = os.path.join(target_dir, f"trend_{prefix}_{stamp}.csv")
            filepath = base
            suffix = 1
            while os.path.exists(filepath):
                filepath = os.path.join(target_dir, f"trend_{prefix}_{stamp}_{suffix}.csv")
                suffix += 1

            self._record_filepath = filepath
            self._record_started_mono = time.monotonic()
            self._record_rows = 0
            self._record_cache = []
            self._record_cols = [n for n in self._channel_order if self._channels[n].enabled]
            self._record_file = open(filepath, "w", encoding="utf-8", newline="")
            self._record_writer = csv.writer(self._record_file)
            if self._record_cols:
                self._record_writer.writerow(["timestamp", "elapsed_sec"] + self._record_cols)
                self._record_file.flush()
            self._recording = True
            return filepath

    def _rewrite_record_with_expanded_cols(self) -> None:
        if not self._record_filepath:
            return
        if self._record_file is not None:
            try:
                self._record_file.close()
            except OSError:
                pass
        f = open(self._record_filepath, "w", encoding="utf-8", newline="")
        w = csv.writer(f)
        w.writerow(["timestamp", "elapsed_sec"] + self._record_cols)
        for ts_iso, elapsed, vals in self._record_cache:
            row = [ts_iso, f"{elapsed:.3f}"] + [vals.get(c, "") for c in self._record_cols]
            w.writerow(row)
        f.flush()
        self._record_file = f
        self._record_writer = w

    def _write_record_row(self, ts_iso: str, now_m: float, values: Dict[str, float]) -> None:
        if not self._recording or self._record_file is None or self._record_writer is None:
            return
        elapsed = max(0.0, now_m - (self._record_started_mono or now_m))
        active_vals = {
            k: v for k, v in values.items() if k in self._channels and self._channels[k].enabled
        }
        if not active_vals:
            return

        new_cols = [k for k in active_vals.keys() if k not in self._record_cols]
        self._record_cache.append((ts_iso, elapsed, dict(active_vals)))
        self._record_rows += 1

        if new_cols:
            was_empty = len(self._record_cols) == 0
            self._record_cols.extend(new_cols)
            if was_empty and self._record_rows == 1:
                self._record_writer.writerow(["timestamp", "elapsed_sec"] + self._record_cols)
                row = [ts_iso, f"{elapsed:.3f}"] + [active_vals.get(c, "") for c in self._record_cols]
                self._record_writer.writerow(row)
                self._record_file.flush()
            else:
                self._rewrite_record_with_expanded_cols()
        else:
            row = [ts_iso, f"{elapsed:.3f}"] + [active_vals.get(c, "") for c in self._record_cols]
            self._record_writer.writerow(row)
            self._record_file.flush()

    def stop_record(self) -> Tuple[Optional[str], int]:
        """Stop recording and finalize the CSV file. Returns (filepath, row_count)."""
        with self._lock:
            if not self._recording:
                return self._record_filepath, self._record_rows
            fp = self._record_filepath
            rows = self._record_rows
            if self._record_file is not None:
                try:
                    # Write header even if 0 rows so the file is valid CSV
                    if rows == 0 and not self._record_cols:
                        self._record_writer.writerow(["timestamp", "elapsed_sec"])
                    self._record_file.flush()
                    self._record_file.close()
                except OSError:
                    pass
            self._record_file = None
            self._record_writer = None
            self._recording = False
            self._record_cache.clear()
            return fp, rows


def _tr_resample_linear(vals: List[float], target_len: int) -> List[float]:
    """Resample series to exact `target_len` columns via linear interpolation (fills full plot width smoothly)."""
    n = len(vals)
    if n == 0 or target_len <= 0:
        return []
    if n == 1:
        return [vals[0]] * target_len
    if target_len == 1:
        return [vals[-1]]
    out: List[float] = []
    scale = (n - 1) / float(target_len - 1)
    for x in range(target_len):
        pos = x * scale
        i0 = int(pos)
        i1 = min(n - 1, i0 + 1)
        frac = pos - i0
        out.append(vals[i0] + (vals[i1] - vals[i0]) * frac)
    return out


def _tr_resample_catmull_rom(vals: List[float], target_len: int) -> List[float]:
    """Smooth Catmull-Rom cubic spline interpolation across `target_len` sub-pixels."""
    n = len(vals)
    if n <= 2 or target_len <= 1:
        return _tr_resample_linear(vals, target_len)
    out: List[float] = []
    scale = (n - 1) / float(target_len - 1)
    for x in range(target_len):
        pos = x * scale
        i1 = min(n - 2, int(pos))
        t = pos - i1
        p0 = vals[max(0, i1 - 1)]
        p1 = vals[i1]
        p2 = vals[min(n - 1, i1 + 1)]
        p3 = vals[min(n - 1, i1 + 2)]
        t2 = t * t
        t3 = t2 * t
        v = 0.5 * (
            (2.0 * p1)
            + (-p0 + p2) * t
            + (2.0 * p0 - 5.0 * p1 + 4.0 * p2 - p3) * t2
            + (-p0 + 3.0 * p1 - 3.0 * p2 + p3) * t3
        )
        # Clamp overshoot strictly to local neighbors so spikes never distort axes
        lo, hi = (p1, p2) if p1 <= p2 else (p2, p1)
        v = max(lo, min(hi, v))
        out.append(v)
    return out


def _tr_draw_line_braille(
    bits: List[List[int]],
    colors: List[List[str]],
    x0: int,
    y0: int,
    x1: int,
    y1: int,
    color: str,
    px_w: int,
    px_h: int,
    thick: bool = False,
) -> None:
    """Draw a continuous Bresenham line onto a 2x4 Braille sub-pixel grid (optionally 2-dot bold)."""
    dx = abs(x1 - x0)
    dy = -abs(y1 - y0)
    sx = 1 if x0 < x1 else -1
    sy = 1 if y0 < y1 else -1
    err = dx + dy
    cx, cy = x0, y0
    while True:
        if 0 <= cx < px_w and 0 <= cy < px_h:
            bits[cy // 4][cx // 2] |= _TR_BRAILLE_BITS[cy % 4][cx % 2]
            colors[cy // 4][cx // 2] = color
            if thick:
                ny = cy + 1 if (cy + 1) < px_h else max(0, cy - 1)
                bits[ny // 4][cx // 2] |= _TR_BRAILLE_BITS[ny % 4][cx % 2]
                colors[ny // 4][cx // 2] = color
        if cx == x1 and cy == y1:
            break
        e2 = 2 * err
        if e2 >= dy:
            err += dy
            cx += sx
        if e2 <= dx:
            err += dx
            cy += sy


def _tr_compose_plot_rows(
    chars: List[List[str]],
    colors: List[List[str]],
    tick_rows: set,
    plot_w: int,
    plot_h: int,
) -> List[str]:
    """Flatten char+color 2D canvas into ANSI strings with subtle horizontal gridlines on tick rows."""
    plot_rows: List[str] = []
    for ry in range(plot_h):
        is_grid = ry in tick_rows
        row_parts: List[str] = []
        cur_col = ""
        for rx in range(plot_w):
            c = chars[ry][rx]
            col = colors[ry][rx]
            if c == " ":
                if is_grid:
                    if cur_col != TREND_GRID:
                        row_parts.append(TREND_GRID)
                        cur_col = TREND_GRID
                    row_parts.append("┄")
                else:
                    if cur_col:
                        row_parts.append(TREND_RESET)
                        cur_col = ""
                    row_parts.append(" ")
            else:
                if col != cur_col:
                    row_parts.append(col)
                    cur_col = col
                row_parts.append(c)
        if cur_col:
            row_parts.append(TREND_RESET)
        plot_rows.append("".join(row_parts))
    return plot_rows


def render_trend_chart(session: TrendSession, width: int, height: int) -> List[str]:
    """
    Render a smooth multi-series chart ('line', 'area', 'smooth', or 'braille') sized to `width` x `height`.
    """
    width = max(36, width)
    height = max(6, height)
    y_label_w = 10  # e.g. " 100.00 ┤"
    plot_w = max(12, width - y_label_w)
    plot_h = max(4, height - 2)  # bottom axis + x-label row

    channels = [ch for ch in session.get_channels() if ch.enabled]
    win = session.window_size

    # Collect visible data per channel (respecting zoom window + pan offset)
    series_data: List[Tuple[TrendChannel, List[float], List[float]]] = []
    all_vals: List[float] = []
    max_len = 0
    vis_start = 0
    vis_end = 0
    total_pts = 0
    for ch in channels:
        pts, s_i, e_i, tot = ch.visible_slice(window=win, offset=session.view_offset)
        if pts:
            ts_list = [t for t, _ in pts]
            val_list = [v for _, v in pts]
            series_data.append((ch, ts_list, val_list))
            all_vals.extend(val_list)
            if len(val_list) > max_len:
                max_len = len(val_list)
            if tot > total_pts:
                total_pts = tot
                vis_start = s_i
                vis_end = e_i

    if session.y_min_fixed is not None and session.y_max_fixed is not None:
        y_min, y_max = session.y_min_fixed, session.y_max_fixed
    elif all_vals:
        y_min, y_max = min(all_vals), max(all_vals)
        if abs(y_max - y_min) < 1e-9:
            pad = max(1.0, abs(y_min) * 0.1)
            y_min -= pad
            y_max += pad
        else:
            pad = (y_max - y_min) * 0.08
            y_min -= pad
            y_max += pad
    else:
        y_min, y_max = 0.0, 100.0

    y_span = max(1e-9, y_max - y_min)

    # Determine Y-axis tick rows upfront so faint horizontal gridlines align with labels
    tick_rows = {0, plot_h - 1}
    if plot_h >= 6:
        tick_rows.add(plot_h // 2)
    if plot_h >= 10:
        tick_rows.add(plot_h // 4)
        tick_rows.add((plot_h * 3) // 4)

    style = session.style if session.style in TREND_STYLES else "line"

    if style == "line":
        # Continuous rounded box-drawing line chart (─ │ ╭ ╮ ╰ ╯)
        chars: List[List[str]] = [[" "] * plot_w for _ in range(plot_h)]
        colors: List[List[str]] = [[""] * plot_w for _ in range(plot_h)]

        # Draw in reverse so Channel #1 always renders cleanly on top on overlaps
        for ch, _ts_list, vals in reversed(series_data):
            sampled = _tr_resample_linear(vals, plot_w)
            rows_y = [
                int(round((1.0 - max(0.0, min(1.0, (v - y_min) / y_span))) * (plot_h - 1)))
                for v in sampled
            ]
            for x in range(plot_w):
                y = rows_y[x]
                y_next = rows_y[x + 1] if (x + 1) < plot_w else y
                if y == y_next:
                    chars[y][x] = "─"
                    colors[y][x] = ch.color
                elif y_next < y:
                    # Going UP
                    chars[y][x] = "╯"
                    colors[y][x] = ch.color
                    for ry in range(y_next + 1, y):
                        chars[ry][x] = "│"
                        colors[ry][x] = ch.color
                    chars[y_next][x] = "╭"
                    colors[y_next][x] = ch.color
                else:
                    # Going DOWN
                    chars[y][x] = "╮"
                    colors[y][x] = ch.color
                    for ry in range(y + 1, y_next):
                        chars[ry][x] = "│"
                        colors[ry][x] = ch.color
                    chars[y_next][x] = "╰"
                    colors[y_next][x] = ch.color

        plot_rows = _tr_compose_plot_rows(chars, colors, tick_rows, plot_w, plot_h)

    elif style == "area":
        # High-resolution 8-sublevel filled block area chart (▁▂▃▄▅▆▇█), depth-sorted per column
        chars = [[" "] * plot_w for _ in range(plot_h)]
        colors = [[""] * plot_w for _ in range(plot_h)]
        total_sub = plot_h * 8

        col_heights: List[List[Tuple[int, str]]] = [[] for _ in range(plot_w)]
        for ch, _ts_list, vals in series_data:
            sampled = _tr_resample_linear(vals, plot_w)
            for x, v in enumerate(sampled):
                fy = max(0.0, min(1.0, (v - y_min) / y_span))
                sub_h = int(round(fy * total_sub))
                if sub_h == 0 and fy > 0.0:
                    sub_h = 1
                col_heights[x].append((sub_h, ch.color))

        for x in range(plot_w):
            # Paint tallest series first, shorter series on top so all channels remain visible
            layers = sorted(col_heights[x], key=lambda item: item[0], reverse=True)
            for sub_h, col in layers:
                if sub_h <= 0:
                    continue
                for ry in range(plot_h - 1, -1, -1):
                    row_from_bottom = (plot_h - 1) - ry
                    rem = sub_h - row_from_bottom * 8
                    if rem <= 0:
                        break
                    chars[ry][x] = "█" if rem >= 8 else _TR_AREA_BLOCKS[rem]
                    colors[ry][x] = col

        plot_rows = _tr_compose_plot_rows(chars, colors, tick_rows, plot_w, plot_h)

    else:
        # 'smooth' (Catmull-Rom 2-dot bold Braille) or 'braille' (classic 1-dot crisp Braille)
        is_smooth = style == "smooth"
        px_w = plot_w * 2
        px_h = plot_h * 4
        bits: List[List[int]] = [[0] * plot_w for _ in range(plot_h)]
        b_colors: List[List[str]] = [[""] * plot_w for _ in range(plot_h)]

        for ch, _ts_list, vals in reversed(series_data):
            if not vals:
                continue
            sampled = _tr_resample_catmull_rom(vals, px_w) if is_smooth else _tr_resample_linear(vals, px_w)
            prev_x = 0
            prev_y = int(round((1.0 - max(0.0, min(1.0, (sampled[0] - y_min) / y_span))) * (px_h - 1)))
            _tr_draw_line_braille(bits, b_colors, prev_x, prev_y, prev_x, prev_y, ch.color, px_w, px_h, thick=is_smooth)
            for px in range(1, len(sampled)):
                fy = max(0.0, min(1.0, (sampled[px] - y_min) / y_span))
                py = int(round((1.0 - fy) * (px_h - 1)))
                _tr_draw_line_braille(bits, b_colors, prev_x, prev_y, px, py, ch.color, px_w, px_h, thick=is_smooth)
                prev_x, prev_y = px, py

        chars = [
            [chr(0x2800 | bits[ry][rx]) if bits[ry][rx] else " " for rx in range(plot_w)]
            for ry in range(plot_h)
        ]
        plot_rows = _tr_compose_plot_rows(chars, b_colors, tick_rows, plot_w, plot_h)

    # Build Y-axis ticks + combine with plot rows
    lines: List[str] = []
    for ry in range(plot_h):
        if ry in tick_rows:
            frac = 1.0 - (ry / max(1, plot_h - 1))
            y_val = y_min + frac * y_span
            lbl = _tr_fmt_num(y_val)[:8].rjust(8)
            axis = f"{TREND_DIM}{lbl} ┤{TREND_RESET}"
        else:
            axis = f"{TREND_DIM}{' ' * 8} │{TREND_RESET}"
        lines.append(axis + plot_rows[ry])

    # Bottom X-axis line
    lines.append(f"{TREND_DIM}{' ' * 8} └{'─' * plot_w}{TREND_RESET}")

    # X-axis footer labels (time span or sample range)
    win_lbl = "ALL" if win <= 0 else str(win)
    if session.is_playback and total_pts > 0:
        left_lbl = f"#{vis_start + 1}"
        mid_lbl = f"rows {vis_start + 1}..{vis_end} / {total_pts} (win={win_lbl})"
        right_lbl = f"#{vis_end}"
        if series_data:
            t0 = min(ts[0] for _, ts, _ in series_data)
            t1 = max(ts[-1] for _, ts, _ in series_data)
            if t1 > t0:
                left_lbl = f"t={t0:.1f}s"
                right_lbl = f"t={t1:.1f}s"
    else:
        left_lbl = f"-{max_len} pts" if max_len else f"-{win_lbl} pts"
        mid_lbl = f"samples: {max_len}/{win_lbl}" if session.view_offset == 0 else f"rows {vis_start + 1}..{vis_end}/{total_pts}"
        right_lbl = "now" if session.view_offset == 0 else f"-{session.view_offset} pts"
        if series_data and session.view_offset == 0:
            first_ts = min(ts[0] for _, ts, _ in series_data)
            last_ts = max(ts[-1] for _, ts, _ in series_data)
            span_s = max(0.0, last_ts - first_ts)
            if span_s >= 1.0:
                left_lbl = f"-{span_s:.0f}s"

    gap1 = max(1, (plot_w - len(left_lbl) - len(mid_lbl) - len(right_lbl)) // 2)
    gap2 = max(1, plot_w - len(left_lbl) - gap1 - len(mid_lbl) - len(right_lbl))
    x_row = (" " * y_label_w) + f"{TREND_DIM}{left_lbl}{' ' * gap1}{mid_lbl}{' ' * gap2}{right_lbl}{TREND_RESET}"
    lines.append(x_row)
    return lines


_TR_CSV_SKIP_COLS = {
    "timestamp",
    "elapsed_sec",
    "elapsed",
    "time",
    "date",
    "datetime",
    "seq",
    "cycle",
    "packet",
    "index",
    "id",
}


def _tr_parse_iso_ts(raw: str) -> Optional[float]:
    s = (raw or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def list_trend_csv_files(record_dir: str = DATARECORD_DIR) -> List[Dict[str, Any]]:
    """List recorded CSV files in `record_dir` sorted newest-first."""
    target = (record_dir or DATARECORD_DIR).strip() or DATARECORD_DIR
    if not os.path.isdir(target):
        return []
    items: List[Dict[str, Any]] = []
    try:
        for name in os.listdir(target):
            if not name.lower().endswith(".csv"):
                continue
            full = os.path.join(target, name)
            if not os.path.isfile(full):
                continue
            try:
                st = os.stat(full)
                mtime = st.st_mtime
                size_b = st.st_size
            except OSError:
                continue
            items.append(
                {
                    "name": name,
                    "path": full,
                    "size_bytes": size_b,
                    "mtime": mtime,
                    "mtime_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(mtime)),
                }
            )
    except OSError:
        return []
    items.sort(key=lambda x: x["mtime"], reverse=True)
    return items


def load_trend_from_csv(filepath: str, max_channels: int = 12) -> TrendSession:
    """
    Load a recorded or exported CSV file into a playback TrendSession.
    Auto-detects numeric data columns and time axis (`elapsed_sec` or ISO `timestamp`).
    """
    path = (filepath or "").strip().strip('"').strip("'")
    if not path:
        raise ValueError("CSV file path cannot be empty.")
    if not os.path.isfile(path):
        raise ValueError(f"CSV file not found: {path}")

    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f)
        rows = list(reader)

    if len(rows) < 2:
        raise ValueError("CSV file has no data rows to plot.")

    raw_headers = [h.strip() for h in rows[0]]
    headers: List[str] = []
    seen_h: Dict[str, int] = {}
    for idx, h in enumerate(raw_headers):
        base = h or f"col_{idx + 1}"
        cnt = seen_h.get(base, 0)
        seen_h[base] = cnt + 1
        headers.append(base if cnt == 0 else f"{base}_{cnt + 1}")

    data_rows = [r for r in rows[1:] if any(c.strip() for c in r)]
    if not data_rows:
        raise ValueError("CSV file contains only empty rows.")

    elapsed_idx: Optional[int] = None
    ts_idx: Optional[int] = None
    for idx, h in enumerate(headers):
        hl = h.lower()
        if elapsed_idx is None and hl in ("elapsed_sec", "elapsed", "elapsed_s"):
            elapsed_idx = idx
        elif ts_idx is None and hl in ("timestamp", "time", "datetime"):
            ts_idx = idx

    # Discover numeric columns (skipping pure time/index columns)
    numeric_cols: List[Tuple[int, str]] = []
    for idx, h in enumerate(headers):
        if h.lower() in _TR_CSV_SKIP_COLS:
            continue
        has_num = False
        for r in data_rows[:200]:
            if idx >= len(r):
                continue
            cell = r[idx].strip()
            if not cell or cell.lower() in ("true", "false", "nan", "inf", "-inf"):
                continue
            try:
                val = float(cell)
                if not math.isnan(val) and not math.isinf(val):
                    has_num = True
                    break
            except ValueError:
                continue
        if has_num:
            numeric_cols.append((idx, h))
            if len(numeric_cols) >= max_channels:
                break

    if not numeric_cols:
        raise ValueError("No numeric data columns found in CSV file.")

    # Parse timestamps + numeric rows
    base_ts: Optional[float] = None
    parsed_rows: List[Tuple[float, str, Dict[str, float]]] = []
    for r_idx, r in enumerate(data_rows):
        t_val: Optional[float] = None
        ts_raw = r[ts_idx].strip() if (ts_idx is not None and ts_idx < len(r)) else ""
        if elapsed_idx is not None and elapsed_idx < len(r):
            try:
                t_val = float(r[elapsed_idx].strip())
            except ValueError:
                t_val = None
        if t_val is None and ts_raw:
            epoch = _tr_parse_iso_ts(ts_raw)
            if epoch is not None:
                if base_ts is None:
                    base_ts = epoch
                t_val = max(0.0, epoch - base_ts)
        if t_val is None:
            t_val = float(r_idx)

        vals: Dict[str, float] = {}
        for c_idx, c_name in numeric_cols:
            if c_idx >= len(r):
                continue
            cell = r[c_idx].strip()
            if not cell or cell.lower() in ("true", "false"):
                continue
            try:
                v = float(cell)
                if not math.isnan(v) and not math.isinf(v):
                    vals[c_name] = v
            except ValueError:
                continue
        if vals:
            parsed_rows.append((t_val, ts_raw, vals))

    if not parsed_rows:
        raise ValueError("CSV file has no valid numeric sample rows.")

    n_rows = len(parsed_rows)
    init_win = 0 if n_rows <= 500 else 240
    session = TrendSession(
        protocol="csv",
        title=f"CSV Trend: {os.path.basename(path)}",
        window_size=init_win,
        style="line",
        max_channels=max(6, len(numeric_cols)),
        max_points=max(2000, n_rows + 10),
        is_playback=True,
        source_csv_path=path,
    )
    for t_val, ts_raw, vals in parsed_rows:
        session.add_sample(vals, timestamp_iso=ts_raw or None, mono_ts=t_val)
    return session

# === probes.py ===
"""Zero-dependency network probes: Ping, ARP, rDNS, NBNS, mDNS, SSDP/UPnP, SNMP, TCP & HTTP/TLS."""


import csv
import html
import ipaddress
import json
import platform
import re
import socket
import ssl
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Set, Tuple




WELL_KNOWN_SERVICES: Dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    69: "tftp",
    80: "http",
    81: "http-alt",
    88: "kerberos",
    110: "pop3",
    111: "rpcbind",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    179: "bgp",
    389: "ldap",
    427: "svrloc",
    443: "https",
    445: "smb",
    465: "smtps",
    500: "isakmp",
    502: "modbus",
    514: "syslog",
    515: "lpd",
    548: "afp",
    554: "rtsp",
    587: "submission",
    623: "ipmi",
    631: "ipp",
    636: "ldaps",
    873: "rsync",
    902: "vmware-auth",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1194: "openvpn",
    1433: "mssql",
    1521: "oracle",
    1723: "pptp",
    1883: "mqtt",
    1900: "upnp",
    2049: "nfs",
    2222: "ssh-alt",
    2375: "docker",
    2376: "docker-tls",
    2379: "etcd",
    3000: "http-dev",
    3128: "squid-proxy",
    3260: "iscsi",
    3268: "globalcatLDAP",
    3306: "mysql",
    3389: "rdp",
    3690: "svn",
    4000: "http-alt",
    4443: "https-alt",
    4840: "opc-ua",
    5000: "upnp/http",
    5001: "synology/http",
    5060: "sip",
    5222: "xmpp",
    5353: "mdns",
    5355: "llmnr",
    5357: "wsdapi",
    5432: "postgresql",
    5555: "adb",
    5672: "amqp",
    5683: "coap",
    5900: "vnc",
    5901: "vnc-1",
    5985: "winrm",
    5986: "winrm-ssl",
    6000: "x11",
    6379: "redis",
    6443: "k8s-api",
    7001: "weblogic",
    7070: "realserver",
    7443: "https-alt",
    7547: "tr-069",
    8000: "http-alt",
    8008: "http-google",
    8009: "ajp13",
    8080: "http-proxy",
    8081: "http-alt",
    8086: "influxdb",
    8088: "http-alt",
    8090: "http-alt",
    8096: "jellyfin/emby",
    8123: "home-assistant",
    8200: "dlna/vault",
    8291: "mikrotik-winbox",
    8333: "bitcoin",
    8443: "https-alt",
    8500: "consul",
    8883: "mqtt-tls",
    8888: "http-alt",
    9000: "http-alt",
    9001: "portainer/tor",
    9090: "prometheus/http",
    9092: "kafka",
    9100: "jetdirect",
    9200: "elasticsearch",
    9443: "https-alt",
    10000: "webmin",
    10050: "zabbix-agent",
    10250: "kubelet",
    11211: "memcached",
    15672: "rabbitmq-ui",
    20000: "dnp3",
    25565: "minecraft",
    27017: "mongodb",
    32400: "plex",
    37777: "dahua-dvr",
    44818: "ethernet-ip",
    47808: "bacnet",
    51820: "wireguard",
    62078: "iphone-sync",
}

HTTPS_PORTS: Set[int] = {443, 4443, 5001, 5986, 6443, 7443, 8443, 9443, 10443}
HTTP_PORTS: Set[int] = {
    80, 81, 631, 3000, 4000, 5000, 7070, 8000, 8008, 8080,
    8081, 8086, 8088, 8090, 8096, 8123, 8200, 8888, 9000, 9090,
    9200, 10000, 15672, 32400,
}

DISCOVERY_TCP_PORTS: List[int] = [80, 443, 22, 445, 135, 139, 3389, 53, 8080, 5000, 9100, 554]


def guess_service_name(port: int) -> str:
    if port in WELL_KNOWN_SERVICES:
        return WELL_KNOWN_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def _parse_ping_output(stdout: str) -> Tuple[Optional[float], Optional[int]]:
    rtt: Optional[float] = None
    ttl: Optional[int] = None

    # RTT: "time=1.23 ms", "time=0.45ms", "time<1ms", "temps=1 ms", "Zeit=1ms"
    m_rtt = re.search(r"(?:time|temps|zeit|tiempo)\s*[=<]\s*([0-9]+(?:[.,][0-9]+)?)\s*ms", stdout, re.I)
    if m_rtt:
        val = float(m_rtt.group(1).replace(",", "."))
        if "<" in m_rtt.group(0) and val <= 1.0:
            rtt = 0.5
        else:
            rtt = val

    # TTL: "ttl=64" or "TTL=128"
    m_ttl = re.search(r"\bttl\s*=\s*(\d+)", stdout, re.I)
    if m_ttl:
        ttl = int(m_ttl.group(1))

    return rtt, ttl


def ping_host(ip: str, timeout_sec: float = 0.8) -> Tuple[bool, Optional[float], Optional[int]]:
    """Run a single cross-platform ping. Returns (alive, rtt_ms, ttl)."""
    sys_name = platform.system().lower()
    if sys_name == "windows":
        ms = max(150, int(timeout_sec * 1000))
        cmd = ["ping", "-n", "1", "-w", str(ms), ip]
        proc_timeout = timeout_sec + 1.0
    elif sys_name == "darwin":
        ms = max(150, int(timeout_sec * 1000))
        cmd = ["ping", "-n", "-c", "1", "-W", str(ms), ip]
        proc_timeout = timeout_sec + 1.0
    else:
        sec = max(1, int(round(timeout_sec)))
        cmd = ["ping", "-n", "-c", "1", "-W", str(sec), ip]
        proc_timeout = sec + 1.0

    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=proc_timeout,
            encoding="utf-8",
            errors="ignore",
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if proc.returncode == 0:
            rtt, ttl = _parse_ping_output(proc.stdout)
            if rtt is None:
                rtt = round(elapsed_ms, 2)
            return True, round(rtt, 2), ttl
    except (OSError, subprocess.SubprocessError):
        pass
    return False, None, None


def multi_ping_host(ip: str, count: int = 4, timeout_sec: float = 0.8) -> Tuple[Optional[float], Optional[float], Optional[float], Optional[int]]:
    """Run multiple pings to measure min/avg/max RTT and TTL."""
    rtts: List[float] = []
    ttl_val: Optional[int] = None
    for _ in range(count):
        ok, rtt, ttl = ping_host(ip, timeout_sec=timeout_sec)
        if ok and rtt is not None:
            rtts.append(rtt)
        if ttl is not None and ttl_val is None:
            ttl_val = ttl
    if not rtts:
        return None, None, None, ttl_val
    return round(min(rtts), 2), round(sum(rtts) / len(rtts), 2), round(max(rtts), 2), ttl_val


def resolve_ping_target(target: str) -> str:
    """Validate an IPv4 address or resolve a hostname into an IPv4 string."""
    raw = (target or "").strip()
    if not raw:
        raise ValueError("Target IP or hostname cannot be empty.")
    try:
        return str(ipaddress.IPv4Address(raw))
    except ValueError:
        pass
    try:
        resolved = socket.gethostbyname(raw)
        return str(ipaddress.IPv4Address(resolved))
    except (socket.gaierror, ValueError) as exc:
        raise ValueError(f"Cannot resolve host '{raw}': {exc}") from exc


def run_ping_session(
    target: str,
    count: int = 4,
    interval: float = 1.0,
    timeout: float = 1.0,
    on_sample: Optional[Callable[[PingSample], None]] = None,
    cancel_event: Optional[threading.Event] = None,
    ping_fn: Optional[Callable[[str, float], Tuple[bool, Optional[float], Optional[int]]]] = None,
) -> PingResult:
    """
    Run an interactive or CLI ping session against a user-entered IP or hostname.

    `count = 0` runs continuously until `cancel_event` is set or KeyboardInterrupt.
    """
    raw_target = (target or "").strip()
    if not raw_target:
        raise ValueError("Target IP or hostname cannot be empty.")
    if count < 0:
        raise ValueError("Ping count must be >= 0 (0 = continuous).")
    if interval < 0:
        raise ValueError("Ping interval must be >= 0.")
    if timeout <= 0:
        raise ValueError("Ping timeout must be > 0.")

    resolved_ip = resolve_ping_target(raw_target)
    probe_fn = ping_fn if ping_fn is not None else ping_host

    result = PingResult(
        target=raw_target,
        resolved_ip=resolved_ip,
        count=count,
        interval_sec=interval,
        timeout_sec=timeout,
    )

    seq = 0
    try:
        while count == 0 or seq < count:
            if cancel_event and cancel_event.is_set():
                break
            seq += 1
            t0 = time.monotonic()
            ok, rtt, ttl = probe_fn(resolved_ip, timeout)
            ts = datetime.now(timezone.utc).isoformat()
            sample = PingSample(
                seq=seq,
                timestamp=ts,
                ok=ok,
                rtt_ms=rtt,
                ttl=ttl,
                error=None if ok else "Request timed out",
            )
            result.samples.append(sample)
            if on_sample:
                on_sample(sample)

            if count != 0 and seq >= count:
                break
            if interval > 0:
                elapsed = time.monotonic() - t0
                wait_sec = max(0.05, interval - elapsed)
                if cancel_event:
                    if cancel_event.wait(wait_sec):
                        break
                else:
                    time.sleep(wait_sec)
    except KeyboardInterrupt:
        if cancel_event:
            cancel_event.set()

    return result


def export_ping_json(result: PingResult, filepath: str) -> None:
    payload = {
        "tool": __app_name__,
        "version": __version__,
        "scan_type": "ping",
        **result.to_dict(),
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def export_ping_csv(result: PingResult, filepath: str) -> None:
    fieldnames = ["seq", "timestamp", "ok", "rtt_ms", "ttl", "error"]
    with open(filepath, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for s in result.samples:
            writer.writerow(
                {
                    "seq": s.seq,
                    "timestamp": s.timestamp,
                    "ok": s.ok,
                    "rtt_ms": s.rtt_ms if s.rtt_ms is not None else "",
                    "ttl": s.ttl if s.ttl is not None else "",
                    "error": s.error or "",
                }
            )


def export_ping_markdown(result: PingResult, filepath: str) -> None:
    target_hdr = f"`{result.target}`"
    if result.resolved_ip and result.resolved_ip != result.target:
        target_hdr += f" (`{result.resolved_ip}`)"
    lines = [
        f"# {__app_name__} — Ping Report",
        "",
        f"- **Target**: {target_hdr}",
        f"- **Packets**: Sent `{result.sent_count}`, Received `{result.received_count}`, Lost `{result.lost_count}` (`{result.loss_pct}%` loss)",
        f"- **RTT (ms)**: min `{result.min_rtt_ms or '-'}`, avg `{result.avg_rtt_ms or '-'}`, max `{result.max_rtt_ms or '-'}`",
        "",
        "| Seq | Status | RTT (ms) | TTL | Error |",
        "|---:|---|---:|---:|---|",
    ]
    for s in result.samples:
        st = "OK" if s.ok else "TIMEOUT"
        rtt = f"{s.rtt_ms:.2f}" if s.rtt_ms is not None else "-"
        ttl = str(s.ttl) if s.ttl is not None else "-"
        err = (s.error or "-").replace("|", "\\|")
        lines.append(f"| {s.seq} | {st} | {rtt} | {ttl} | {err} |")
    lines.append("")
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def read_arp_table() -> Dict[str, str]:
    """Read OS ARP / neighbor cache into {ip: normalized_mac} across Linux, macOS, Windows."""
    arp_map: Dict[str, str] = {}
    sys_name = platform.system().lower()

    if sys_name == "linux":
        # 1) /proc/net/arp (fast, zero-subprocess)
        try:
            with open("/proc/net/arp", "r", encoding="utf-8", errors="ignore") as f:
                for line in f.readlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 4:
                        ip_str, flags, mac_str = parts[0], parts[2], parts[3]
                        if flags != "0x0":
                            norm = normalize_mac(mac_str)
                            if norm:
                                arp_map[ip_str] = norm
        except OSError:
            pass

        # 2) ip neigh show (catches REACHABLE/STALE/DELAY entries)
        try:
            proc = subprocess.run(
                ["ip", "-4", "neigh", "show"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=2.0,
                encoding="utf-8",
                errors="ignore",
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    m = re.search(r"^(\d+\.\d+\.\d+\.\d+)\s+.*\blladdr\s+([0-9a-fA-F:]{17})", line)
                    if m:
                        norm = normalize_mac(m.group(2))
                        if norm:
                            arp_map[m.group(1)] = norm
        except (OSError, subprocess.SubprocessError):
            pass

    # Fallback / macOS / Windows: arp -a
    if not arp_map or sys_name in ("darwin", "windows"):
        try:
            proc = subprocess.run(
                ["arp", "-a"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=2.5,
                encoding="utf-8",
                errors="ignore",
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+).*?([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})", line)
                    if m:
                        ip_str = m.group(1)
                        # Pad single-digit hex octets (macOS arp -a outputs e.g. 0:11:32:a:b:c)
                        octets = re.split(r"[:-]", m.group(2))
                        if len(octets) == 6:
                            padded = ":".join(o.zfill(2) for o in octets)
                            norm = normalize_mac(padded)
                            if norm:
                                arp_map[ip_str] = norm
        except (OSError, subprocess.SubprocessError):
            pass

    return arp_map


def reverse_dns(ip: str) -> Optional[str]:
    """Perform reverse DNS PTR lookup."""
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        if name and name != ip:
            return name.rstrip(".")
    except (socket.herror, socket.gaierror, OSError):
        pass
    return None


def query_nbns(ip: str, timeout_sec: float = 0.45) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """
    Send a NetBIOS Node Status (NBSTAT) UDP/137 query.
    Returns (netbios_name, workgroup_or_domain, mac_address).
    """
    # Transaction ID (0x1337), Flags (0x0000), QDCOUNT=1, AN/NS/AR=0
    header = struct.pack(">HHHHHH", 0x1337, 0x0000, 1, 0, 0, 0)
    # Wildcard '*' encoded in NetBIOS half-ASCII ("CK" + 30*'A'), QTYPE=0x0021 (NBSTAT), QCLASS=0x0001 (IN)
    nb_name = b"\x20CK" + b"A" * 30 + b"\x00"
    packet = header + nb_name + struct.pack(">HH", 0x0021, 0x0001)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout_sec)
    try:
        sock.sendto(packet, (ip, 137))
        data, _ = sock.recvfrom(1024)
    except OSError:
        return None, None, None
    finally:
        sock.close()

    if len(data) < 57:
        return None, None, None

    try:
        # Skip 12-byte header + encoded question/answer name until 0x00 terminator
        idx = 12
        while idx < len(data) and data[idx] != 0:
            length = data[idx]
            if (length & 0xC0) == 0xC0:
                idx += 2
                break
            idx += 1 + length
        else:
            idx += 1

        # Locate NUM_NAMES robustly by checking answer RR header: type=0x0021, class=0x0001
        pos = data.find(b"\x00\x21\x00\x01", 12)
        if pos == -1:
            return None, None, None
        pos2 = data.find(b"\x00\x21\x00\x01", pos + 4)
        ans_pos = pos2 if pos2 != -1 else pos
        rdata_start = ans_pos + 10
        if rdata_start >= len(data):
            return None, None, None

        num_names = data[rdata_start]
        cursor = rdata_start + 1
        host_name: Optional[str] = None
        domain_name: Optional[str] = None

        for _ in range(num_names):
            if cursor + 18 > len(data):
                break
            raw_name = data[cursor : cursor + 15].decode("ascii", errors="ignore").strip()
            suffix = data[cursor + 15]
            flags = struct.unpack(">H", data[cursor + 16 : cursor + 18])[0]
            cursor += 18
            is_group = bool(flags & 0x8000)
            if raw_name and not raw_name.startswith("__"):
                if not is_group and suffix in (0x00, 0x20) and not host_name:
                    host_name = raw_name
                elif is_group and suffix == 0x00 and not domain_name:
                    domain_name = raw_name

        mac_addr: Optional[str] = None
        if cursor + 6 <= len(data):
            mac_raw = ":".join(f"{b:02X}" for b in data[cursor : cursor + 6])
            mac_addr = normalize_mac(mac_raw)

        return host_name, domain_name, mac_addr
    except (IndexError, struct.error):
        return None, None, None


def _encode_dns_name(name: str) -> bytes:
    parts = [p.encode("ascii") for p in name.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def _decode_dns_name(data: bytes, offset: int, depth: int = 0) -> Tuple[str, int]:
    if depth > 10 or offset >= len(data):
        return "", offset
    labels: List[str] = []
    orig_offset = offset
    jumped = False
    while offset < len(data):
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                break
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                orig_offset = offset + 2
            jumped = True
            sub_name, _ = _decode_dns_name(data, ptr, depth + 1)
            if sub_name:
                labels.append(sub_name)
            break
        offset += 1
        labels.append(data[offset : offset + length].decode("utf-8", errors="ignore"))
        offset += length
    return ".".join(labels), (orig_offset if jumped else offset)


def query_mdns_unicast(ip: str, timeout_sec: float = 0.45) -> Tuple[List[str], List[str]]:
    """Query a host directly on UDP/5353 for PTR (.in-addr.arpa) and DNS-SD services."""
    rev = ipaddress.IPv4Address(ip).reverse_pointer
    header = struct.pack(">HHHHHH", 0x4242, 0x0000, 2, 0, 0, 0)
    q1 = _encode_dns_name(rev) + struct.pack(">HH", 12, 1)  # PTR
    q2 = _encode_dns_name("_services._dns-sd._udp.local") + struct.pack(">HH", 12, 1)  # PTR
    packet = header + q1 + q2

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout_sec)
    names: List[str] = []
    services: List[str] = []
    try:
        sock.sendto(packet, (ip, 5353))
        data, _ = sock.recvfrom(4096)
    except OSError:
        return names, services
    finally:
        sock.close()

    if len(data) < 12:
        return names, services

    try:
        _, _, qdcount, ancount, nscount, arcount = struct.unpack(">HHHHHH", data[:12])
        offset = 12
        for _ in range(qdcount):
            _, offset = _decode_dns_name(data, offset)
            offset += 4

        total_rr = ancount + nscount + arcount
        for _ in range(total_rr):
            if offset >= len(data):
                break
            rr_name, offset = _decode_dns_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[offset : offset + 10])
            offset += 10
            rdata_offset = offset
            offset += rdlen

            if rtype == 12:  # PTR
                target, _ = _decode_dns_name(data, rdata_offset)
                if target.endswith(".local") and not target.startswith("_"):
                    if target not in names:
                        names.append(target)
                elif "._tcp.local" in target or "._udp.local" in target:
                    if target not in services:
                        services.append(target)
            elif rtype == 1:  # A
                if rr_name.endswith(".local") and rr_name not in names:
                    names.append(rr_name)
            elif rtype == 33:  # SRV
                if rdata_offset + 6 <= len(data):
                    target, _ = _decode_dns_name(data, rdata_offset + 6)
                    if target.endswith(".local") and target not in names:
                        names.append(target)
    except (IndexError, struct.error):
        pass

    return names, services


def discover_ssdp(timeout_sec: float = 1.0) -> Dict[str, Tuple[Optional[str], Optional[str], Optional[str]]]:
    """
    Broadcast SSDP M-SEARCH on 239.255.255.250:1900.
    Returns {ip: (location_url, server_header, st_header)}.
    """
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")

    results: Dict[str, Tuple[Optional[str], Optional[str], Optional[str]]] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(0.25)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.sendto(msg, ("239.255.255.250", 1900))
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            src_ip = addr[0]
            text = data.decode("utf-8", errors="ignore")
            loc = None
            srv = None
            st = None
            for line in text.splitlines():
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                kl = k.strip().lower()
                vv = v.strip()
                if kl == "location":
                    loc = vv
                elif kl == "server":
                    srv = vv
                elif kl == "st":
                    st = vv
            if src_ip not in results or (loc and not results[src_ip][0]):
                results[src_ip] = (loc, srv, st)
    except OSError:
        pass
    finally:
        sock.close()
    return results


def fetch_upnp_xml(location: str, server: Optional[str] = None, st: Optional[str] = None, timeout_sec: float = 1.2) -> UpnpInfo:
    """Fetch and parse a UPnP XML device description URL."""
    info = UpnpInfo(location=location, server=server, st=st)
    if not location or not location.startswith(("http://", "https://")):
        return info
    try:
        req = urllib.request.Request(location, headers={"User-Agent": "GBScanner/1.1"})
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            raw = resp.read(65536).decode("utf-8", errors="ignore")
        root = ET.fromstring(raw)

        def find_tag(tag_name: str) -> Optional[str]:
            for elem in root.iter():
                local = elem.tag.split("}")[-1]
                if local == tag_name and elem.text and elem.text.strip():
                    return elem.text.strip()
            return None

        info.friendly_name = find_tag("friendlyName")
        info.manufacturer = find_tag("manufacturer")
        info.model_name = find_tag("modelName")
        info.model_number = find_tag("modelNumber")
        info.serial_number = find_tag("serialNumber")
        info.device_type = find_tag("deviceType")
    except (OSError, urllib.error.URLError, ET.ParseError, ValueError):
        pass
    return info


# --- Minimal ASN.1/BER SNMPv2c GetRequest (sysDescr & sysName) ---

def _ber_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _ber_tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(payload)) + payload


def _ber_oid(oid: Tuple[int, ...]) -> bytes:
    first = oid[0] * 40 + oid[1]
    out = bytearray([first])
    for arc in oid[2:]:
        if arc == 0:
            out.append(0)
        else:
            chunks = []
            while arc > 0:
                chunks.append(arc & 0x7F)
                arc >>= 7
            for i in range(len(chunks) - 1, -1, -1):
                b = chunks[i] | (0x80 if i > 0 else 0)
                out.append(b)
    return _ber_tlv(0x06, bytes(out))


def _build_snmp_get(community: str, oid: Tuple[int, ...], req_id: int) -> bytes:
    varbind = _ber_tlv(0x30, _ber_oid(oid) + _ber_tlv(0x05, b""))
    varbind_list = _ber_tlv(0x30, varbind)
    pdu = _ber_tlv(
        0xA0,
        _ber_tlv(0x02, req_id.to_bytes(2, "big"))
        + _ber_tlv(0x02, b"\x00")
        + _ber_tlv(0x02, b"\x00")
        + varbind_list,
    )
    msg = (
        _ber_tlv(0x02, b"\x01")  # SNMPv2c (1)
        + _ber_tlv(0x04, community.encode("ascii"))
        + pdu
    )
    return _ber_tlv(0x30, msg)


def _extract_snmp_octet_string(data: bytes) -> Optional[str]:
    """Extract the final OctetString value from a simple single-OID SNMP GetResponse."""
    def read_tlv(buf: bytes, idx: int) -> Tuple[int, bytes, int]:
        tag = buf[idx]
        idx += 1
        lbyte = buf[idx]
        idx += 1
        if lbyte & 0x80:
            n = lbyte & 0x7F
            length = int.from_bytes(buf[idx : idx + n], "big")
            idx += n
        else:
            length = lbyte
        return tag, buf[idx : idx + length], idx + length

    try:
        t, msg, _ = read_tlv(data, 0)
        if t != 0x30:
            return None
        idx = 0
        _, _, idx = read_tlv(msg, idx)  # version
        _, _, idx = read_tlv(msg, idx)  # community
        pt, pdu, _ = read_tlv(msg, idx)
        if pt != 0xA2:
            return None
        pidx = 0
        _, _, pidx = read_tlv(pdu, pidx)  # req_id
        _, err_status, pidx = read_tlv(pdu, pidx)
        if int.from_bytes(err_status, "big") != 0:
            return None
        _, _, pidx = read_tlv(pdu, pidx)  # err_index
        _, vbl, _ = read_tlv(pdu, pidx)
        _, vb, _ = read_tlv(vbl, 0)
        _, _, vidx = read_tlv(vb, 0)  # OID
        val_tag, val_bytes, _ = read_tlv(vb, vidx)
        if val_tag == 0x04:
            return val_bytes.decode("utf-8", errors="replace").strip()
    except (IndexError, ValueError):
        return None
    return None


def query_snmp_basic(ip: str, community: str = "public", timeout_sec: float = 0.6) -> Optional[SnmpInfo]:
    """Query SNMP sysDescr and sysName via UDP/161."""
    oid_descr = (1, 3, 6, 1, 2, 1, 1, 1, 0)
    oid_name = (1, 3, 6, 1, 2, 1, 1, 5, 0)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout_sec)
    sys_descr: Optional[str] = None
    sys_name: Optional[str] = None
    try:
        sock.sendto(_build_snmp_get(community, oid_descr, 101), (ip, 161))
        resp1, _ = sock.recvfrom(4096)
        sys_descr = _extract_snmp_octet_string(resp1)

        sock.sendto(_build_snmp_get(community, oid_name, 102), (ip, 161))
        resp2, _ = sock.recvfrom(4096)
        sys_name = _extract_snmp_octet_string(resp2)
    except OSError:
        pass
    finally:
        sock.close()

    if sys_descr or sys_name:
        return SnmpInfo(sys_name=sys_name, sys_descr=sys_descr, community=community)
    return None


# --- TCP Port Probe & Protocol-Aware Banner Grabbing ---

def _extract_tls_info(ssock: ssl.SSLSocket) -> TlsCertInfo:
    cert = ssock.getpeercert()
    info = TlsCertInfo()
    if not cert:
        return info

    subject = dict(x[0] for x in cert.get("subject", []) if x)
    issuer = dict(x[0] for x in cert.get("issuer", []) if x)
    info.subject_cn = subject.get("commonName") or subject.get("organizationName")
    info.issuer = issuer.get("commonName") or issuer.get("organizationName")
    info.sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"][:6]
    info.not_before = cert.get("notBefore")
    info.not_after = cert.get("notAfter")
    if info.subject_cn and info.issuer and info.subject_cn == info.issuer and subject == issuer:
        info.self_signed = True

    if info.not_after:
        try:
            exp = datetime.strptime(info.not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            if exp < datetime.now(timezone.utc):
                info.expired = True
        except ValueError:
            pass
    return info


def _probe_http(ip: str, port: int, use_tls: bool, timeout_sec: float) -> Tuple[Optional[HttpInfo], Optional[str]]:
    """Send an HTTP/1.1 GET request and parse status, headers, title, and TLS cert."""
    scheme = "https" if use_tls else "http"
    http_info = HttpInfo(scheme=scheme)
    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_sock.settimeout(timeout_sec)
    conn: socket.socket = raw_sock
    try:
        raw_sock.connect((ip, port))
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ssock = ctx.wrap_socket(raw_sock, server_hostname=ip)
            conn = ssock
            http_info.tls = _extract_tls_info(ssock)

        req = (
            f"GET / HTTP/1.1\r\n"
            f"Host: {ip}:{port}\r\n"
            f"User-Agent: GBScanner/1.1\r\n"
            f"Accept: text/html,*/*;q=0.8\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        conn.sendall(req)

        chunks: List[bytes] = []
        total = 0
        while total < 32768:
            try:
                buf = conn.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
                total += len(buf)
            except socket.timeout:
                break

        raw_resp = b"".join(chunks).decode("utf-8", errors="ignore")
        if not raw_resp:
            return http_info, None

        head, _, body = raw_resp.partition("\r\n\r\n")
        if not body and "\n\n" in raw_resp:
            head, _, body = raw_resp.partition("\n\n")

        lines = head.splitlines()
        if lines:
            m_status = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})\s*(.*)", lines[0])
            if m_status:
                http_info.status_code = int(m_status.group(1))
                http_info.status_text = m_status.group(2).strip()

        for hline in lines[1:]:
            if ":" not in hline:
                continue
            k, v = hline.split(":", 1)
            kl = k.strip().lower()
            vv = v.strip()
            if kl == "server":
                http_info.server = vv
            elif kl == "x-powered-by":
                http_info.powered_by = vv
            elif kl == "location":
                http_info.redirect = vv
            elif kl == "www-authenticate":
                http_info.auth_header = vv

        m_title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        if m_title:
            title_clean = html.unescape(re.sub(r"\s+", " ", m_title.group(1)).strip())
            http_info.title = title_clean[:120]

        summary_parts = []
        if http_info.status_code:
            summary_parts.append(f"HTTP {http_info.status_code}")
        if http_info.server:
            summary_parts.append(http_info.server)
        if http_info.title:
            summary_parts.append(f'"{http_info.title}"')
        elif http_info.redirect:
            summary_parts.append(f"-> {http_info.redirect}")
        return http_info, " | ".join(summary_parts) if summary_parts else None
    except (OSError, ssl.SSLError):
        return None, None
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _probe_mqtt(sock: socket.socket) -> Tuple[Optional[str], Optional[str]]:
    """Send MQTT 3.1.1 CONNECT packet and inspect CONNACK."""
    client_id = b"gbscan"
    var_header = b"\x00\x04MQTT\x04\x02\x00\x0a"
    payload = struct.pack(">H", len(client_id)) + client_id
    rem_len = len(var_header) + len(payload)
    pkt = bytes([0x10, rem_len]) + var_header + payload
    sock.sendall(pkt)
    resp = sock.recv(16)
    if len(resp) >= 4 and resp[0] == 0x20:
        rc = resp[3]
        if rc == 0:
            return "MQTT 3.1.1 CONNACK=0 (Anonymous access allowed)", "Anonymous MQTT broker"
        return f"MQTT 3.1.1 CONNACK rc={rc}", None
    return None, None


def _probe_redis(sock: socket.socket) -> Tuple[Optional[str], Optional[str]]:
    sock.sendall(b"*1\r\n$4\r\nPING\r\n")
    resp = sock.recv(256).decode("utf-8", errors="ignore").strip()
    if resp.startswith("+PONG"):
        return "Redis +PONG (No AUTH required)", "Unauthenticated Redis"
    if "NOAUTH" in resp or "ERR" in resp:
        return f"Redis ({resp.splitlines()[0][:60]})", None
    return None, None


def _probe_modbus(sock: socket.socket) -> Optional[str]:
    """Send minimal Modbus TCP Read Holding Registers (Unit 1, Addr 0, Qty 1)."""
    pkt = struct.pack(">HHHBBHH", 1, 0, 6, 1, 3, 0, 1)
    sock.sendall(pkt)
    resp = sock.recv(64)
    if len(resp) >= 9 and resp[2:4] == b"\x00\x00":
        fc = resp[7]
        return f"Modbus TCP active (Unit 1, FC=0x{fc:02X})"
    return None


def _probe_rtsp(sock: socket.socket, ip: str, port: int) -> Optional[str]:
    req = f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: GBScanner\r\n\r\n".encode("ascii")
    sock.sendall(req)
    resp = sock.recv(1024).decode("utf-8", errors="ignore")
    if resp.startswith("RTSP/"):
        lines = resp.splitlines()
        srv = next((l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("server:")), "")
        pub = next((l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("public:")), "")
        parts = [lines[0].strip()]
        if srv:
            parts.append(srv)
        if pub:
            parts.append(f"[{pub[:40]}]")
        return " | ".join(parts)
    return None


def probe_tcp_port(
    ip: str,
    port: int,
    timeout_sec: float = 0.65,
    grab_banner: bool = True,
) -> Optional[PortResult]:
    """Check if TCP port is open, and if so grab protocol-aware banner/metadata."""
    service = guess_service_name(port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_sec)
    try:
        err = sock.connect_ex((ip, port))
        if err != 0:
            return None
    except OSError:
        sock.close()
        return None

    result = PortResult(port=port, protocol="tcp", state="open", service=service)
    if not grab_banner:
        sock.close()
        return result

    if port in HTTPS_PORTS or port in HTTP_PORTS:
        sock.close()
        use_tls = port in HTTPS_PORTS
        http_info, banner = _probe_http(ip, port, use_tls=use_tls, timeout_sec=max(timeout_sec, 1.0))
        if http_info:
            result.http = http_info
            result.product = http_info.server
            result.banner = banner
            if http_info.tls and http_info.tls.expired:
                result.note = "Expired TLS certificate"
            elif http_info.tls and http_info.tls.self_signed:
                result.note = "Self-signed TLS certificate"
        return result

    try:
        sock.settimeout(min(timeout_sec, 0.7))
        if port == 1883:
            b, note = _probe_mqtt(sock)
            result.banner = b
            result.note = note
        elif port == 6379:
            b, note = _probe_redis(sock)
            result.banner = b
            result.note = note
        elif port == 502:
            result.banner = _probe_modbus(sock)
        elif port == 554:
            result.banner = _probe_rtsp(sock, ip, port)
        else:
            raw = b""
            try:
                raw = sock.recv(512)
            except socket.timeout:
                if port not in (22, 21, 25, 110, 143, 5900, 3306):
                    try:
                        sock.sendall(b"\r\n")
                        raw = sock.recv(512)
                    except OSError:
                        pass
            if raw:
                cleaned = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]+", " ", raw.decode("utf-8", errors="ignore")).strip()
                if cleaned:
                    first_line = cleaned.splitlines()[0][:120]
                    result.banner = first_line
                    if first_line.startswith("SSH-"):
                        result.product = first_line
                    elif first_line.startswith("RFB "):
                        result.product = f"VNC ({first_line})"
    except OSError:
        pass
    finally:
        try:
            sock.close()
        except OSError:
            pass

    if port == 23:
        result.note = "Cleartext Telnet enabled"
    elif port == 21:
        result.note = "Cleartext FTP enabled"

    return result

# === scanner.py ===
"""Core scan orchestrator, OS/device fingerprinting, deep host inspection, and exporters."""


import csv
import ipaddress
import json
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Set





def _estimate_hops(ttl: Optional[int]) -> Optional[int]:
    if ttl is None or ttl <= 0:
        return None
    for initial in (64, 128, 255):
        if ttl <= initial:
            return initial - ttl
    return None


def classify_host(node: HostNode) -> None:
    """Infer OS family, confidence, and device role from collected signals."""
    open_ports = {p.port for p in node.ports}
    banners = " ".join(
        filter(
            None,
            [
                p.banner or "" for p in node.ports
            ] + [
                p.http.server or "" for p in node.ports if p.http
            ] + [
                p.http.title or "" for p in node.ports if p.http
            ],
        )
    ).lower()
    vendor_l = (node.vendor or "").lower()
    snmp_l = (node.snmp.sys_descr or "").lower() if node.snmp else ""
    upnp_l = " ".join(
        filter(
            None,
            [
                node.upnp.friendly_name if node.upnp else None,
                node.upnp.manufacturer if node.upnp else None,
                node.upnp.model_name if node.upnp else None,
                node.upnp.device_type if node.upnp else None,
                node.upnp.server if node.upnp else None,
            ],
        )
    ).lower()
    mdns_l = " ".join(node.mdns_services).lower()

    # 1. OS Inference
    os_guess = "Unknown"
    confidence = "low"

    if "ubuntu" in banners or "ubuntu" in snmp_l:
        os_guess, confidence = "Linux (Ubuntu)", "high"
    elif "debian" in banners or "debian" in snmp_l:
        os_guess, confidence = "Linux (Debian)", "high"
    elif "alpine" in banners:
        os_guess, confidence = "Linux (Alpine)", "high"
    elif "windows" in banners or "microsoft-iis" in banners or "microsoft" in snmp_l:
        os_guess, confidence = "Windows", "high"
    elif (135 in open_ports and 445 in open_ports) or 5985 in open_ports:
        os_guess, confidence = "Windows", "high"
    elif 3389 in open_ports and (node.ttl is None or node.ttl > 64):
        os_guess, confidence = "Windows", "medium"
    elif "cups" in banners and (node.ttl is None or node.ttl <= 64):
        os_guess, confidence = "Linux / macOS (CUPS)", "medium"
    elif "routeros" in banners or "mikrotik" in vendor_l or 8291 in open_ports:
        os_guess, confidence = "MikroTik RouterOS", "high"
    elif "cisco" in snmp_l or "cisco" in vendor_l:
        os_guess, confidence = "Cisco IOS / NX-OS", "high"
    elif "synology" in vendor_l or "synology" in banners or 5001 in open_ports:
        os_guess, confidence = "Synology DSM (Linux)", "high"
    elif "qnap" in vendor_l or "qnap" in banners:
        os_guess, confidence = "QNAP QTS (Linux)", "high"
    elif "apple" in vendor_l or 62078 in open_ports or "_airplay" in mdns_l or "_companion-link" in mdns_l:
        os_guess, confidence = "Apple (macOS / iOS)", "medium"
    elif "raspberry pi" in vendor_l:
        os_guess, confidence = "Linux (Raspberry Pi OS)", "medium"
    elif "espressif" in vendor_l:
        os_guess, confidence = "Embedded / ESP RTOS", "high"
    elif 22 in open_ports and ("openssh" in banners or "dropbear" in banners):
        if "dropbear" in banners:
            os_guess, confidence = "Embedded Linux (Dropbear)", "high"
        else:
            os_guess, confidence = "Linux / Unix", "medium"
    elif node.ttl is not None:
        if node.ttl <= 64:
            os_guess, confidence = "Linux / Unix / Embedded", "low"
        elif node.ttl <= 128:
            os_guess, confidence = "Windows", "low"
        else:
            os_guess, confidence = "Network OS / BSD / Solaris", "low"

    node.os_guess = os_guess
    node.os_confidence = confidence

    # 2. Device Type Inference
    dev_type = "Host"
    if node.is_gateway:
        dev_type = "Router / Gateway"
    elif any(k in vendor_l for k in ("hikvision", "dahua", "axis")) or 554 in open_ports or 37777 in open_ports:
        dev_type = "IP Camera / NVR"
    elif any(k in vendor_l for k in ("canon", "epson", "brother", "hp printer", "fuji xerox", "ricoh")) or 9100 in open_ports or (631 in open_ports and not node.is_local_host and 3389 not in open_ports and 1883 not in open_ports):
        dev_type = "Network Printer"
    elif any(k in vendor_l for k in ("synology", "qnap")) or "nas" in upnp_l:
        dev_type = "NAS Storage"
    elif 502 in open_ports or 4840 in open_ports or 20000 in open_ports or 47808 in open_ports or any(k in vendor_l for k in ("siemens", "schneider", "advantech", "moxa", "rockwell", "allen-bradley")):
        dev_type = "Industrial / PLC / Meter"
    elif any(k in vendor_l for k in ("espressif", "arduino", "tuya", "philips hue")) or 1883 in open_ports or 8123 in open_ports:
        dev_type = "IoT / Smart Device"
    elif any(k in vendor_l for k in ("cisco", "ubiquiti", "mikrotik", "tp-link", "netgear", "d-link", "aruba", "fortinet", "juniper", "ruijie", "zyxel")) or "router" in upnp_l or "gateway" in upnp_l:
        dev_type = "Network Appliance / AP"
    elif any(k in vendor_l for k in ("vmware", "virtualbox", "qemu", "hyper-v", "xen", "parallels", "docker", "proxmox")):
        dev_type = "Virtual Machine / Container"
    elif "_googlecast" in mdns_l or "chromecast" in vendor_l or "sonos" in vendor_l or "playstation" in vendor_l or "xbox" in vendor_l or "mediarenderer" in upnp_l:
        dev_type = "Media / Smart TV / Console"
    elif any(p in open_ports for p in (80, 443, 22, 3306, 5432, 6379, 8080, 9090)) and not (3389 in open_ports and 135 in open_ports):
        if "apple" in vendor_l or "dell" in vendor_l or "lenovo" in vendor_l:
            dev_type = "Workstation / Server"
        else:
            dev_type = "Server / Service Host"
    elif "windows" in os_guess.lower():
        dev_type = "Windows PC / Server"
    elif "apple" in os_guess.lower():
        dev_type = "Apple Device"
    elif "samsung" in vendor_l or "xiaomi" in vendor_l or "huawei" in vendor_l or node.mac_randomized:
        dev_type = "Mobile / Client Device"

    node.device_type = dev_type


def collect_findings(node: HostNode) -> None:
    """Populate notable network and security observations for a host."""
    findings: List[str] = []
    if node.is_local_host:
        findings.append("This is the local scanning host")
    if node.is_gateway:
        findings.append("Default network gateway")
    if node.mac_randomized:
        findings.append("Locally-administered / randomized MAC address")

    for p in node.ports:
        if p.note:
            findings.append(f"Port {p.port}/{p.service}: {p.note}")
        if p.port == 2375:
            findings.append("Port 2375: Unencrypted Docker API exposed")
        elif p.port == 5900:
            findings.append("Port 5900: VNC remote desktop exposed")
        elif p.port == 445:
            findings.append("Port 445: SMB file sharing open")
        elif p.port == 3389:
            findings.append("Port 3389: RDP remote desktop open")

    # Deduplicate preserving order
    node.findings = list(dict.fromkeys(findings))


class IPScanner:
    """Concurrent cross-platform IP scanner with live callbacks and deep inspection."""

    def __init__(self) -> None:
        self._cancel_event = threading.Event()

    def cancel(self) -> None:
        self._cancel_event.set()

    def reset_cancel(self) -> None:
        self._cancel_event.clear()

    def scan(
        self,
        config: ScanConfig,
        on_progress: Optional[Callable[[ScanProgress], None]] = None,
        on_node_update: Optional[Callable[[HostNode], None]] = None,
    ) -> List[HostNode]:
        self.reset_cancel()
        t_start = time.monotonic()

        target_ips = parse_target_spec(config.target_spec, max_hosts=config.max_hosts_limit)
        ifaces: List[NetworkInterface] = detect_local_interfaces(include_loopback=True)
        local_ips: Set[str] = {i.ip for i in ifaces}
        local_macs: Dict[str, str] = {i.ip: i.mac for i in ifaces if i.mac}
        gateway_ips: Set[str] = {i.gateway for i in ifaces if i.gateway}

        progress = ScanProgress(
            phase="discovering",
            total_hosts=len(target_ips),
            current_detail="Probing hosts (ICMP / TCP / SSDP)...",
        )
        if on_progress:
            on_progress(progress)

        ssdp_results: Dict[str, tuple] = {}
        ssdp_thread: Optional[threading.Thread] = None
        if config.do_ssdp:
            def _run_ssdp() -> None:
                ssdp_results.update(discover_ssdp(timeout_sec=1.0))

            ssdp_thread = threading.Thread(target=_run_ssdp, daemon=True)
            ssdp_thread.start()

        nodes_by_ip: Dict[str, HostNode] = {
            ip: HostNode(
                ip=ip,
                ip_int=int(ipaddress.IPv4Address(ip)),
                is_local_host=(ip in local_ips),
                is_gateway=(ip in gateway_ips),
            )
            for ip in target_ips
        }

        def _discover_one(ip: str) -> HostNode:
            node = nodes_by_ip[ip]
            if self._cancel_event.is_set():
                return node

            if node.is_local_host:
                node.alive = True
                node.discovery_methods.append("local")
                node.rtt_ms = 0.0
                if ip in local_macs:
                    node.mac = local_macs[ip]

            if config.do_ping and not self._cancel_event.is_set():
                ok, rtt, ttl = ping_host(ip, timeout_sec=config.ping_timeout)
                if ok:
                    node.alive = True
                    node.discovery_methods.append("icmp")
                    node.rtt_ms = rtt
                    node.ttl = ttl
                    node.hop_estimate = _estimate_hops(ttl)

            if not node.alive and config.do_tcp_discovery and not self._cancel_event.is_set():
                for p in DISCOVERY_TCP_PORTS[:6]:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(min(config.timeout, 0.35))
                    t0 = time.perf_counter()
                    try:
                        if s.connect_ex((ip, p)) == 0:
                            node.alive = True
                            node.discovery_methods.append(f"tcp:{p}")
                            node.rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                            break
                    except OSError:
                        pass
                    finally:
                        s.close()

            return node

        disc_workers = min(config.workers, max(1, len(target_ips)))
        with ThreadPoolExecutor(max_workers=disc_workers) as pool:
            futs = [pool.submit(_discover_one, ip) for ip in target_ips]
            for fut in as_completed(futs):
                if self._cancel_event.is_set():
                    break
                node = fut.result()
                progress.probed_hosts += 1
                if node.alive:
                    progress.alive_hosts += 1
                    if on_node_update:
                        on_node_update(node)
                progress.elapsed_sec = round(time.monotonic() - t_start, 1)
                if on_progress:
                    on_progress(progress)

        if ssdp_thread:
            ssdp_thread.join(timeout=1.2)

        arp_map = read_arp_table()
        for ip, mac in arp_map.items():
            if ip in nodes_by_ip:
                node = nodes_by_ip[ip]
                if not node.mac:
                    node.mac = mac
                if not node.alive:
                    node.alive = True
                    node.discovery_methods.append("arp")
                    progress.alive_hosts += 1

        for ip in ssdp_results:
            if ip in nodes_by_ip and not nodes_by_ip[ip].alive:
                nodes_by_ip[ip].alive = True
                nodes_by_ip[ip].discovery_methods.append("ssdp")
                progress.alive_hosts += 1

        alive_nodes = [n for n in nodes_by_ip.values() if n.alive]
        alive_nodes.sort(key=lambda n: n.ip_int)

        if self._cancel_event.is_set():
            progress.phase = "cancelled"
            progress.elapsed_sec = round(time.monotonic() - t_start, 1)
            if on_progress:
                on_progress(progress)
            return alive_nodes

        progress.phase = "enriching"
        progress.current_detail = f"Enriching {len(alive_nodes)} alive nodes & scanning ports..."
        if on_progress:
            on_progress(progress)

        def _enrich_one(node: HostNode) -> HostNode:
            if self._cancel_event.is_set():
                return node

            if config.do_rdns:
                node.hostname = reverse_dns(node.ip)

            if config.do_nbns:
                nb_name, nb_dom, nb_mac = query_nbns(node.ip, timeout_sec=0.45)
                node.netbios_name = nb_name
                node.netbios_domain = nb_dom
                if nb_mac and not node.mac:
                    node.mac = nb_mac

            if config.do_mdns:
                m_names, m_svcs = query_mdns_unicast(node.ip, timeout_sec=0.45)
                node.mdns_names = m_names
                node.mdns_services = m_svcs

            if node.ip in ssdp_results:
                loc, srv, st = ssdp_results[node.ip]
                node.upnp = fetch_upnp_xml(loc, server=srv, st=st, timeout_sec=1.0)

            if config.do_snmp:
                node.snmp = query_snmp_basic(node.ip, timeout_sec=0.5)

            if node.mac:
                node.mac = normalize_mac(node.mac)
                vendor, is_rand = lookup_vendor(node.mac)
                node.vendor = vendor
                node.mac_randomized = is_rand

            if config.ports and not self._cancel_event.is_set():
                port_results: List[PortResult] = []
                port_workers = min(48, len(config.ports))
                with ThreadPoolExecutor(max_workers=port_workers) as ppool:
                    pfuts = [
                        ppool.submit(
                            probe_tcp_port,
                            node.ip,
                            p,
                            config.timeout,
                            config.do_banners,
                        )
                        for p in config.ports
                    ]
                    for pf in as_completed(pfuts):
                        if self._cancel_event.is_set():
                            break
                        res = pf.result()
                        if res:
                            port_results.append(res)
                port_results.sort(key=lambda r: r.port)
                node.ports = port_results

            classify_host(node)
            collect_findings(node)
            node.scanned_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
            return node

        enrich_workers = min(16, max(1, len(alive_nodes)))
        with ThreadPoolExecutor(max_workers=enrich_workers) as epool:
            efuts = [epool.submit(_enrich_one, n) for n in alive_nodes]
            for ef in as_completed(efuts):
                if self._cancel_event.is_set():
                    break
                node = ef.result()
                progress.enriched_hosts += 1
                progress.open_ports_total += len(node.ports)
                progress.elapsed_sec = round(time.monotonic() - t_start, 1)
                if on_node_update:
                    on_node_update(node)
                if on_progress:
                    on_progress(progress)

        progress.phase = "cancelled" if self._cancel_event.is_set() else "done"
        progress.elapsed_sec = round(time.monotonic() - t_start, 1)
        progress.current_detail = "Scan complete." if progress.phase == "done" else "Scan cancelled."
        if on_progress:
            on_progress(progress)

        alive_nodes.sort(key=lambda n: n.ip_int)
        return alive_nodes

    def deep_inspect_host(
        self,
        node: HostNode,
        timeout: float = 0.7,
        ports: Optional[List[int]] = None,
    ) -> HostNode:
        """Run exhaustive single-host inspection (multi-ping, SNMP, UPnP, deep port scan)."""
        scan_ports = ports if ports is not None else DEEP_PORTS

        rmin, ravg, rmax, ttl = multi_ping_host(node.ip, count=4, timeout_sec=timeout)
        if ravg is not None:
            node.rtt_min_ms = rmin
            node.rtt_avg_ms = ravg
            node.rtt_max_ms = rmax
            node.rtt_ms = ravg
        if ttl is not None and node.ttl is None:
            node.ttl = ttl
            node.hop_estimate = _estimate_hops(ttl)

        if not node.hostname:
            node.hostname = reverse_dns(node.ip)

        nb_name, nb_dom, nb_mac = query_nbns(node.ip, timeout_sec=0.6)
        if nb_name:
            node.netbios_name = nb_name
        if nb_dom:
            node.netbios_domain = nb_dom
        if nb_mac and not node.mac:
            node.mac = nb_mac

        m_names, m_svcs = query_mdns_unicast(node.ip, timeout_sec=0.6)
        if m_names:
            node.mdns_names = list(dict.fromkeys(node.mdns_names + m_names))
        if m_svcs:
            node.mdns_services = list(dict.fromkeys(node.mdns_services + m_svcs))

        if not node.snmp:
            node.snmp = query_snmp_basic(node.ip, timeout_sec=0.7)

        if not node.mac:
            arp_map = read_arp_table()
            if node.ip in arp_map:
                node.mac = arp_map[node.ip]

        if node.mac:
            node.mac = normalize_mac(node.mac)
            vendor, is_rand = lookup_vendor(node.mac)
            node.vendor = vendor
            node.mac_randomized = is_rand

        port_results: List[PortResult] = []
        with ThreadPoolExecutor(max_workers=64) as pool:
            futs = [pool.submit(probe_tcp_port, node.ip, p, timeout, True) for p in scan_ports]
            for f in as_completed(futs):
                res = f.result()
                if res:
                    port_results.append(res)
        port_results.sort(key=lambda r: r.port)
        node.ports = port_results

        classify_host(node)
        collect_findings(node)
        node.deep_inspected = True
        node.scanned_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        return node


# --- Export Helpers ---

def export_json(nodes: List[HostNode], path: str, target_spec: str = "") -> None:
    payload = {
        "tool": "GBScanner",
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": target_spec,
        "total_alive": len(nodes),
        "nodes": [n.to_dict() for n in nodes],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def export_csv(nodes: List[HostNode], path: str) -> None:
    fieldnames = [
        "ip", "primary_name", "hostname", "netbios_name", "netbios_domain",
        "mdns_names", "mac", "mac_randomized", "vendor", "rtt_ms", "ttl",
        "os_guess", "device_type", "is_gateway", "open_ports", "banners",
        "snmp_sys_descr", "upnp_model", "findings",
    ]
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for n in nodes:
            writer.writerow({
                "ip": n.ip,
                "primary_name": n.primary_name,
                "hostname": n.hostname or "",
                "netbios_name": n.netbios_name or "",
                "netbios_domain": n.netbios_domain or "",
                "mdns_names": "; ".join(n.mdns_names),
                "mac": n.mac or "",
                "mac_randomized": str(n.mac_randomized),
                "vendor": n.vendor or "",
                "rtt_ms": "" if n.rtt_ms is None else f"{n.rtt_ms:.2f}",
                "ttl": "" if n.ttl is None else str(n.ttl),
                "os_guess": n.os_guess,
                "device_type": n.device_type,
                "is_gateway": str(n.is_gateway),
                "open_ports": ",".join(f"{p.port}/{p.service}" for p in n.ports),
                "banners": " | ".join(f"{p.port}: {p.banner}" for p in n.ports if p.banner),
                "snmp_sys_descr": n.snmp.sys_descr if n.snmp and n.snmp.sys_descr else "",
                "upnp_model": (
                    f"{n.upnp.manufacturer or ''} {n.upnp.model_name or ''}".strip()
                    if n.upnp else ""
                ),
                "findings": "; ".join(n.findings),
            })


def export_markdown(nodes: List[HostNode], path: str, target_spec: str = "") -> None:
    lines: List[str] = [
        "# GBScanner Network Report",
        "",
        f"- **Target:** `{target_spec or 'N/A'}`",
        f"- **Generated:** {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"- **Alive Nodes:** {len(nodes)}",
        "",
        "| IP | Name | MAC | Vendor | RTT (ms) | OS Guess | Device Type | Open Ports |",
        "|---|---|---|---|---:|---|---|---|",
    ]
    for n in nodes:
        ports_str = ", ".join(f"{p.port}/{p.service}" for p in n.ports[:8])
        if len(n.ports) > 8:
            ports_str += f" (+{len(n.ports) - 8})"
        rtt_str = f"{n.rtt_ms:.1f}" if n.rtt_ms is not None else "-"
        lines.append(
            f"| `{n.ip}` | {n.primary_name} | `{n.mac or '-'}` | {n.vendor or '-'} | "
            f"{rtt_str} | {n.os_guess} | {n.device_type} | {ports_str or '-'} |"
        )

    lines.extend(["", "## Detailed Node Breakdown", ""])
    for n in nodes:
        lines.append(f"### {n.ip} ({n.primary_name})")
        lines.append(f"- **Device Type:** {n.device_type} | **OS:** {n.os_guess} ({n.os_confidence})")
        lines.append(f"- **MAC:** `{n.mac or '-'}` | **Vendor:** {n.vendor or '-'}")
        if n.rtt_ms is not None or n.ttl is not None:
            lines.append(f"- **Latency:** {n.rtt_ms if n.rtt_ms is not None else '-'} ms | **TTL:** {n.ttl if n.ttl is not None else '-'}")
        if n.netbios_name:
            lines.append(f"- **NetBIOS:** {n.netbios_name} (Domain: {n.netbios_domain or '-'})")
        if n.mdns_names or n.mdns_services:
            lines.append(f"- **mDNS:** names={', '.join(n.mdns_names) or '-'} | services={', '.join(n.mdns_services) or '-'}")
        if n.upnp:
            lines.append(f"- **UPnP:** {n.upnp.friendly_name or '-'} ({n.upnp.manufacturer or ''} {n.upnp.model_name or ''})")
        if n.snmp and n.snmp.sys_descr:
            lines.append(f"- **SNMP:** `{n.snmp.sys_descr}`")
        if n.ports:
            lines.append("- **Open Ports:**")
            for p in n.ports:
                extra = f" — `{p.banner}`" if p.banner else ""
                lines.append(f"  - `{p.port}/tcp` ({p.service}){extra}")
        if n.findings:
            lines.append("- **Findings:** " + "; ".join(n.findings))
        lines.append("")

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

# === tui.py ===
"""Cross-platform zero-dependency interactive ANSI TUI for GBScanner."""


import os
import re
import shutil
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple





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
    ) -> None:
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
        if key == "use_tls":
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
            "min_val": str(self.mqtt_cli_min_val),
            "max_val": str(self.mqtt_cli_max_val),
            "tick": str(self.mqtt_cli_tick),
        }

    def _mqtt_client_setup_fields(self) -> List[dict]:
        return [
            {"key": "host", "section": "1. Broker Connection", "label": "Broker Host / IP", "kind": "text", "hint": "IP or hostname (e.g. 127.0.0.1, test.mosquitto.org)"},
            {"key": "port", "section": "1. Broker Connection", "label": "TCP Port", "kind": "int", "hint": "1883 (TCP) or 8883 (TLS)"},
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
        if key == "use_tls":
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
            if key in ("ESC", "ENTER", "0"):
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
            ("1", "Network Scan", "Quét dải IP / Subnet, cổng TCP, MAC, Banner"),
            ("2", "Ping IP / Host", "Ping trực tiếp địa chỉ IP hoặc hostname tự gõ"),
            ("3", "Modbus Tools  ▸", "Sub-menu: [1] Poller  [2] Scan Slaves  [3] Slave Simulator"),
            ("4", "MQTT Tools    ▸", "Sub-menu: [1] Broker Scan  [2] Client Sub/Pub  [3] Mini Broker"),
            ("5", "REST API      ▸", "Sub-menu: [1] REST Client (HTTP/HTTPS)  [2] Mock REST Server"),
            ("6", "WebSocket     ▸", "Sub-menu: [1] WebSocket Server Sim  [2] WebSocket Client"),
            ("7", "Trend CSV Viewer", "Đọc & xem lại đồ thị Trend từ file CSV (datarecord/ hoặc tùy chọn)"),
            ("8", "Hardware & NICs ▸", "Sub-menu: [1] Network Cards  [2] USB Ports"),
            ("9", "Help / Guide", "Hướng dẫn sử dụng & danh sách chức năng"),
            ("0", "Exit", "Thoát GBScanner"),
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
            self._open_trend_csv_picker("home_menu")
        elif num == "8":
            self.hw_menu_cursor = 0
            self.mode = "hw_menu"
        elif num == "9":
            self.help_origin = "home_menu"
            self.mode = "help"
        return False

    def _hw_menu_items(self) -> List[Tuple[str, str, str]]:
        return [
            ("1", "Network Cards", "Kiểm tra trạng thái chi tiết các card mạng hiện tại (IP, MAC, Speed, RX/TX)"),
            ("2", "USB Ports", "Quét cổng USB & thiết bị kết nối (VID:PID, Driver, COM / ttyUSB)"),
            ("0", "Back to Main Menu", "Quay về Menu chính"),
        ]

    def _activate_hw_menu_choice(self, num: str) -> bool:
        if num == "0":
            self.mode = "home_menu"
        elif num == "1":
            self._refresh_adapters()
            self.mode = "interfaces"
        elif num == "2":
            self._refresh_usb()
            self.mode = "usb"
        return False

    def _handle_hw_menu_key(self, key: str) -> bool:
        items = self._hw_menu_items()
        if key in ("0", "ESC"):
            self.mode = "home_menu"
            return False
        if key in ("1", "2"):
            return self._activate_hw_menu_choice(key)
        if key == "UP":
            self.hw_menu_cursor = (self.hw_menu_cursor - 1) % len(items)
        elif key in ("DOWN", "TAB"):
            self.hw_menu_cursor = (self.hw_menu_cursor + 1) % len(items)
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
        elif key in ("ENTER", " "):
            return self._activate_home_menu_choice(items[self.home_menu_cursor][0])
        return False

    # --- REST API Key Handlers ---

    def _rest_menu_items(self) -> List[Tuple[str, str, str]]:
        srv_tag = " [RUNNING]" if (self.rest_server and self.rest_server.is_running) else ""
        return [
            ("1", "REST API Client", "Truy vấn HTTP/HTTPS (GET/POST/PUT/PATCH/DELETE, Auth, Headers, JSON)"),
            ("2", f"Mock REST Server{srv_tag}", "Giả lập HTTP API Server (CORS, JSON biến thiên, Delay, Custom Routes)"),
            ("0", "Back to Main Menu", "Quay về Menu chính"),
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
            ("1", f"WebSocket Server Sim{srv_tag}", "Giả lập WebSocket Server (ws:// / wss://) cho Web App kết nối realtime"),
            ("2", f"WebSocket Client{cli_tag}", "Kết nối tới WebSocket Server (ws:// / wss://), gửi & xem message live"),
            ("0", "Back to Main Menu", "Quay về Menu chính"),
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
            ("1", "MQTT Broker Scan", "Quét MQTT Broker online theo IP/CIDR (TCP/TLS, check Auth/Anonymous)"),
            ("2", f"MQTT Client (Sub/Pub){cli_tag}", "Subscribe topic, Publish thủ công & Auto-Publish dữ liệu cảm biến"),
            ("3", f"Mini MQTT Broker Sim{brk_tag}", "Giả lập MQTT Broker nội bộ cho thiết bị / máy khác kết nối"),
            ("0", "Back to Main Menu", "Quay về Menu chính"),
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
            ("1", "Modbus Poller (Master)", "Poll đọc thanh ghi / coil qua Modbus TCP (IP) hoặc RTU (COM)"),
            ("2", "Modbus Slave Scan", "Quét các Modbus Slave đang online theo IP/CIDR hoặc Slave ID"),
            ("3", f"Modbus Slave Simulator{sim_tag}", "Giả lập Modbus Slave (TCP / RTU) & giá trị thanh ghi cho máy khác đọc"),
            ("0", "Back to Main Menu", "Quay về Menu chính"),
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
        return [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — Hướng dẫn điều khiển bằng phím số {RESET}",
            "",
            f"  {BOLD}{FG_CYAN}Menu chính (chọn theo số hoặc ↑/↓ + Enter):{RESET}",
            "    [1] Network Scan      Quét dải IP / Subnet, cổng TCP, MAC, Banner",
            "    [2] Ping IP / Host    Ping trực tiếp địa chỉ IP hoặc hostname tự gõ",
            "    [3] Modbus Tools  ▸   Mở Sub-menu Modbus (Poller / Scan Slaves / Slave Sim)",
            "    [4] MQTT Tools    ▸   Mở Sub-menu MQTT (Broker Scan / Client Sub-Pub / Mini Broker)",
            "    [5] REST API      ▸   Mở Sub-menu REST (REST Client HTTP/HTTPS / Mock REST Server)",
            "    [6] WebSocket     ▸   Mở Sub-menu WebSocket (WS Server Sim cho Web App / WS Client)",
            "    [7] Network Cards     Xem trạng thái chi tiết các card mạng",
            "    [8] USB Ports         Quét cổng USB & thiết bị gắn kèm (COM/Serial)",
            "    [9] Help / Guide      Xem hướng dẫn này",
            "    [0] Exit / Back       Quay lại menu trước hoặc thoát ở Menu chính",
            "",
            f"  {BOLD}{FG_CYAN}Điều hướng chung trên mọi màn hình:{RESET}",
            "    [1]..[9]              Chọn chức năng tương ứng trên thanh menu bên dưới",
            "    [0] hoặc [Esc]        Quay về menu trước (không cần nhớ phím chữ cái)",
            "    ↑ / ↓  &  PgUp / PgDn Chọn dòng trong bảng & cuộn khung chi tiết",
            "    ← / →                 Đổi tùy chọn trong form cài đặt (hoặc tăng/giảm giá trị Sim)",
            "    Enter                 Xác nhận / Mở mục đang chọn",
            "    Ctrl+C                Thoát nhanh chương trình",
            "",
            f"  {DIM}Nhấn [0], [Enter], hoặc [Esc] để quay lại.{RESET}",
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

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — MAIN MENU {RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        msg_line = (
            f"{FG_BRIGHT_YELLOW}>> {self.status_message}{RESET}"
            if self.status_message and (time.monotonic() - self.status_ts) < 10.0
            else f"{DIM}Nhấn phím số [1]..[9] để mở chức năng (hoặc ↑/↓ + Enter)  |  [0] Thoát{RESET}"
        )
        keys = (
            f"{BOLD}[1]{RESET}Net {BOLD}[2]{RESET}Ping {BOLD}[3]{RESET}Modbus {BOLD}[4]{RESET}MQTT "
            f"{BOLD}[5]{RESET}REST {BOLD}[6]{RESET}WS {BOLD}[7]{RESET}Cards {BOLD}[8]{RESET}USB {BOLD}[9]{RESET}Help {BOLD}[0]{RESET}Exit"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = [
            "",
            f"  {BOLD}{FG_BRIGHT_CYAN}Chọn chức năng (gõ phím số tương ứng):{RESET}",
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
            doc.append(f"  {FG_BRIGHT_GREEN}● Modbus Slave Simulator đang chạy nền (vào [3] → [3] để xem/dừng){RESET}")
        if self.mqtt_broker and self.mqtt_broker.is_running:
            doc.append(f"  {FG_BRIGHT_GREEN}● Mini MQTT Broker đang chạy nền (vào [4] → [3] để xem/dừng){RESET}")
        if self.mqtt_client and self.mqtt_client.is_connected:
            doc.append(f"  {FG_BRIGHT_CYAN}● MQTT Client đang kết nối {self.mqtt_client.host}:{self.mqtt_client.port} (vào [4] → [2]){RESET}")
        if self.rest_server and self.rest_server.is_running:
            doc.append(f"  {FG_BRIGHT_GREEN}● Mock REST Server đang chạy :{self.rest_server.bound_address[1]} (vào [5] → [2]){RESET}")
        if self.ws_server and self.ws_server.is_running:
            doc.append(f"  {FG_BRIGHT_GREEN}● WebSocket Server Sim đang chạy :{self.ws_server.bound_address[1]} ({self.ws_server.client_count} clients, vào [6] → [1]){RESET}")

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
            else f"{DIM}Nhấn phím số [1]..[3] để chọn công cụ Modbus (hoặc ↑/↓ + Enter)  |  [0] Quay lại{RESET}"
        )
        keys = (
            f"{BOLD}[1]{RESET}Modbus Poller  {BOLD}[2]{RESET}Modbus Slave Scan  "
            f"{BOLD}[3]{RESET}Modbus Slave Sim  {BOLD}[0]{RESET}Back to Main Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = [
            "",
            f"  {BOLD}{FG_BRIGHT_CYAN}Modbus TCP & RTU (COM/Serial) — Chọn chế độ:{RESET}",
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
            else f"{DIM}Gõ trực tiếp địa chỉ IP hoặc hostname  |  ↑/↓ Chọn mục  |  ←/→ Đổi preset  |  Enter Bắt đầu{RESET}"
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
                doc.extend(["", f"  {DIM}Local Gateway gợi ý: {', '.join(gws[:3])}{RESET}"])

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
            else f"{DIM}↑/↓ Cuộn lịch sử Ping  |  [1] Đổi IP  |  [2] Chạy lại  |  [3] Dừng  |  [0] Main Menu{RESET}"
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
            else f"{DIM}Nhấn phím số [1]..[3] để chọn công cụ MQTT (hoặc ↑/↓ + Enter)  |  [0] Quay lại{RESET}"
        )
        keys = (
            f"{BOLD}[1]{RESET}Broker Scan  {BOLD}[2]{RESET}Client Sub/Pub  "
            f"{BOLD}[3]{RESET}Mini Broker Sim  {BOLD}[0]{RESET}Back to Main Menu"
        )
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = [
            "",
            f"  {BOLD}{FG_BRIGHT_CYAN}MQTT 3.1.1 (TCP & TLS/SSL) — Chọn chế độ:{RESET}",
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
            row = f"{marker} {b.target[:26]:<26} {b.auth_status.upper():<14} {rtt:>7} {info}"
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
            f"{FG_CYAN}TLS / SSL:{RESET} {'YES' if b.use_tls else 'NO'}",
        ]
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
        auto_lbl = f"{FG_BRIGHT_GREEN}ON({self.mqtt_cli_pattern}){RESET}" if self.mqtt_autopub_on else f"{DIM}OFF{RESET}"

        header = [
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — MQTT Client {RESET}  "
            f"{FG_CYAN}Broker:{RESET} {BOLD}{target_lbl}{RESET}  {st_lbl}",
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
            f"{BOLD}{FG_BRIGHT_CYAN}MSG #{m.seq} ({m.direction}){RESET}  {DIM}{m.timestamp}{RESET}",
            f"{FG_CYAN}Topic:{RESET} {BOLD}{m.topic}{RESET}",
            f"{FG_CYAN}QoS:{RESET} {m.qos}   {FG_CYAN}Retain:{RESET} {'YES' if m.retain else 'NO'}   {FG_CYAN}Size:{RESET} {m.payload_len} B",
            "",
            f"{BOLD}{FG_BRIGHT_YELLOW}Payload:{RESET}",
        ]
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
            else f"{DIM}Nhấn phím số [1]..[2] để chọn công cụ REST API (hoặc ↑/↓ + Enter)  |  [0] Quay lại{RESET}"
        )
        keys = f"{BOLD}[1]{RESET}REST API Client  {BOLD}[2]{RESET}Mock REST Server  {BOLD}[0]{RESET}Back to Main Menu"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = [
            "",
            f"  {BOLD}{FG_BRIGHT_CYAN}HTTP / HTTPS REST API — Chọn chế độ:{RESET}",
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
            else f"{DIM}Nhấn phím số [1]..[2] để chọn công cụ WebSocket (hoặc ↑/↓ + Enter)  |  [0] Quay lại{RESET}"
        )
        keys = f"{BOLD}[1]{RESET}WebSocket Server Sim  {BOLD}[2]{RESET}WebSocket Client  {BOLD}[0]{RESET}Back to Main Menu"
        footer = [f"{DIM}{'-' * cols}{RESET}", msg_line, f"{BG_DARK}{FG_BRIGHT_WHITE} {keys}{RESET}"]
        body_rows = max(8, rows - len(header) - len(footer))

        doc: List[str] = [
            "",
            f"  {BOLD}{FG_BRIGHT_CYAN}WebSocket RFC 6455 (ws:// & wss://) — Chọn chế độ:{RESET}",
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
                f"{DIM}←/→ hoặc PgUp/PgDn Cuộn thời gian  |  Home/End Đầu/Cuối  |  "
                f"↑/↓ Chọn kênh + [Enter]/[7] Ẩn/Hiện  |  [4] Zoom  |  [5] Đổi Style{RESET}"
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
            f"{BG_BLUE}{FG_BRIGHT_WHITE}{BOLD} {__app_name__} v{__version__} — Hardware & Network Interfaces {RESET}",
            f"  {DIM}Chọn chức năng bằng phím số [1]..[2] hoặc ↑/↓ + Enter · [0] Quay về Menu chính{RESET}",
            f"{DIM}{'-' * cols}{RESET}",
        ]
        body: List[str] = [
            "",
            f"  {BOLD}{FG_BRIGHT_CYAN}HARDWARE & INTERFACE INSPECTOR{RESET}",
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
            f"{BG_DARK}{FG_BRIGHT_WHITE} {BOLD}[1]{RESET}Network Cards  {BOLD}[2]{RESET}USB Ports  {BOLD}[0]{RESET}Back to Main Menu{RESET}",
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
            f"{DIM}(Hỗ trợ đọc mọi file CSV có cột số — dùng ←/→ để cuộn thời gian, [4] Zoom, [5] Style){RESET}",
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
                f"{DIM}↑/↓ Chọn file trong {self.trend_record_dir}/  |  [Enter]/[1] Mở đồ thị Trend  |  "
                f"[2] Nhập đường dẫn file CSV bất kỳ  |  [3] Làm mới{RESET}"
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
            lines.append(f"  {DIM}Chưa có file CSV nào trong thư mục '{self.trend_record_dir}/'.{RESET}")
            lines.append(f"  {DIM}Hãy mở Live Trend ở bất kỳ giao thức nào và bấm [2] Start REC để ghi, hoặc bấm [2] để nhập đường dẫn file CSV có sẵn.{RESET}")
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

# === cli.py ===
"""CLI entry point and non-interactive detailed output renderers for GBScanner."""


import argparse
import sys
import threading
import time
from typing import Any, Dict, List, Optional








def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gbscanner",
        description=f"{__app_name__} v{__version__} — Portable cross-platform IP, network card & USB scanner",
    )
    p.add_argument(
        "target",
        nargs="?",
        help="IP, CIDR (192.168.1.0/24), range (192.168.1.1-50), or comma-separated targets",
    )
    p.add_argument(
        "--list-ifaces",
        action="store_true",
        help="List detected local IPv4 network interfaces and subnets, then exit",
    )
    p.add_argument(
        "--scan-ifaces",
        "--ifaces",
        dest="scan_ifaces",
        action="store_true",
        help="Scan and report detailed status of all current network cards/interfaces",
    )
    p.add_argument(
        "--scan-usb",
        "--usb",
        dest="scan_usb",
        action="store_true",
        help="Scan USB ports and inspect connected USB devices",
    )
    p.add_argument(
        "--no-hubs",
        action="store_true",
        help="Hide USB hubs when using --scan-usb",
    )
    p.add_argument(
        "--list-com",
        action="store_true",
        help="List detected COM / serial ports for Modbus RTU, then exit",
    )
    p.add_argument(
        "--ping",
        metavar="IP_OR_HOST",
        help="Ping a specific IP address or hostname directly",
    )
    p.add_argument(
        "--ping-count",
        type=int,
        default=4,
        help="Number of ping packets to send, 0 = continuous (default: 4)",
    )
    p.add_argument(
        "--ping-interval",
        type=float,
        default=1.0,
        help="Seconds between ping packets (default: 1.0)",
    )
    p.add_argument(
        "--modbus-tcp",
        "--mb-tcp",
        dest="modbus_tcp",
        metavar="IP[:PORT]",
        help="Poll Modbus TCP device at IP (optionally IP:PORT)",
    )
    p.add_argument(
        "--modbus-rtu",
        "--mb-rtu",
        dest="modbus_rtu",
        metavar="COM_PORT",
        help="Poll Modbus RTU device on COM/serial port (e.g. COM3 or /dev/ttyUSB0)",
    )
    p.add_argument(
        "--modbus-scan-tcp",
        "--mb-scan-tcp",
        dest="modbus_scan_tcp",
        metavar="TARGET",
        help="Scan online Modbus TCP slaves across IP, CIDR (192.168.1.0/24), or range",
    )
    p.add_argument(
        "--modbus-scan-rtu",
        "--mb-scan-rtu",
        dest="modbus_scan_rtu",
        metavar="COM_PORT",
        help="Scan online Modbus RTU slaves across Slave IDs on COM/serial port",
    )
    p.add_argument(
        "--mb-units",
        metavar="SPEC",
        default=None,
        help="Unit/Slave IDs to scan (e.g. '1', '1-32', '1-247', '1,2,5-10')",
    )
    p.add_argument(
        "--modbus-sim-tcp",
        "--mb-sim-tcp",
        dest="modbus_sim_tcp",
        nargs="?",
        const="0.0.0.0",
        metavar="BIND_IP",
        help="Run Modbus TCP Slave Simulator listening on BIND_IP (default: 0.0.0.0)",
    )
    p.add_argument(
        "--modbus-sim-rtu",
        "--mb-sim-rtu",
        dest="modbus_sim_rtu",
        metavar="COM_PORT",
        help="Run Modbus RTU Slave Simulator on COM/serial port",
    )
    p.add_argument(
        "--mb-any-unit",
        action="store_true",
        help="Slave Simulator replies to requests for any Unit/Slave ID",
    )
    p.add_argument(
        "--mb-sim-pattern",
        choices=list(MODBUS_SIM_PATTERNS),
        default="static",
        help="Slave Simulator auto-update pattern (default: static)",
    )
    p.add_argument("--mb-sim-min", type=int, default=0, help="Slave Simulator min register value (default: 0)")
    p.add_argument("--mb-sim-max", type=int, default=1000, help="Slave Simulator max register value (default: 1000)")
    p.add_argument("--mb-sim-tick", type=float, default=1.0, help="Slave Simulator update interval in seconds (default: 1.0)")
    p.add_argument("--mb-sim-hr", metavar="SPEC", help="Initial Holding Registers, e.g. '0=100,1=-50,10-15=500'")
    p.add_argument("--mb-sim-ir", metavar="SPEC", help="Initial Input Registers, e.g. '0=250,1=300'")
    p.add_argument("--mb-sim-coils", metavar="SPEC", help="Initial Coils, e.g. '0=1,2=ON,4-7=1'")
    p.add_argument("--mb-sim-di", metavar="SPEC", help="Initial Discrete Inputs, e.g. '0=1,1=0'")
    p.add_argument("--mqtt-scan", metavar="TARGET", help="Scan online MQTT brokers across IP, CIDR, or range")
    p.add_argument("--mqtt-sub", metavar="HOST[:PORT]", help="Connect as MQTT client and subscribe to topics")
    p.add_argument("--mqtt-pub", metavar="HOST[:PORT]", help="Connect as MQTT client and publish message(s)")
    p.add_argument(
        "--mqtt-broker",
        nargs="?",
        const="0.0.0.0",
        metavar="BIND_IP",
        help="Run Mini MQTT Broker Simulator listening on BIND_IP (default: 0.0.0.0)",
    )
    p.add_argument("--mqtt-port", type=int, default=None, help="MQTT TCP port (default: 1883, or 8883 with --mqtt-tls)")
    p.add_argument("--mqtt-tls", action="store_true", help="Enable TLS/SSL for MQTT scan/client")
    p.add_argument("--mqtt-tls-verify", action="store_true", help="Verify broker TLS certificate")
    p.add_argument("--mqtt-client-id", default="", help="MQTT Client ID (auto-generated if empty)")
    p.add_argument("--mqtt-user", default="", help="MQTT username (client auth, scan probe, or broker auth)")
    p.add_argument("--mqtt-pass", default="", help="MQTT password")
    p.add_argument("--mqtt-keepalive", type=int, default=30, help="MQTT keepalive in seconds (default: 30)")
    p.add_argument("--mqtt-topic", default=None, help="MQTT topic(s) for subscribe (comma-separated) or publish")
    p.add_argument("--mqtt-payload", default='{"val":{val},"seq":{seq}}', help="MQTT publish payload or template")
    p.add_argument("--mqtt-qos", type=int, choices=[0, 1], default=0, help="MQTT QoS level 0 or 1 (default: 0)")
    p.add_argument("--mqtt-retain", action="store_true", help="Set MQTT retain flag when publishing")
    p.add_argument("--mqtt-pattern", choices=list(MQTT_SIM_PATTERNS), default="static", help="MQTT publish auto-sim pattern")
    p.add_argument("--mqtt-min", type=float, default=0.0, help="MQTT auto-publish min value (default: 0)")
    p.add_argument("--mqtt-max", type=float, default=100.0, help="MQTT auto-publish max value (default: 100)")
    p.add_argument("--mqtt-count", type=int, default=None, help="Message count (default: 1 for pub, 0=continuous for sub)")
    p.add_argument("--mqtt-interval", type=float, default=1.0, help="Seconds between auto-publish messages (default: 1.0)")
    p.add_argument("--mqtt-require-auth", action="store_true", help="Mini MQTT Broker requires username/password")
    p.add_argument("--rest", metavar="URL", help="Send HTTP/HTTPS REST API query to URL")
    p.add_argument("--rest-method", choices=list(REST_METHODS), default="GET", help="HTTP method for --rest (default: GET)")
    p.add_argument("--rest-header", action="append", metavar="HEADER", help="Custom header 'Key: Value' (repeatable or ';'-separated)")
    p.add_argument("--rest-body", default="", help="Request body payload for --rest")
    p.add_argument("--rest-auth", choices=list(REST_AUTH_TYPES), default="none", help="Auth mode for --rest (default: none)")
    p.add_argument("--rest-token", default="", help="Bearer token or API key value for --rest")
    p.add_argument("--rest-user", default="", help="Basic Auth username for --rest")
    p.add_argument("--rest-pass", default="", help="Basic Auth password for --rest")
    p.add_argument("--rest-apikey-header", default="X-API-Key", help="Header name for --rest-auth apikey (default: X-API-Key)")
    p.add_argument("--rest-verify-tls", action="store_true", help="Verify HTTPS TLS certificate for --rest")
    p.add_argument("--rest-count", type=int, default=1, help="Number of REST requests, 0 = continuous (default: 1)")
    p.add_argument("--rest-interval", type=float, default=1.0, help="Seconds between repeated REST queries (default: 1.0)")
    p.add_argument(
        "--rest-mock",
        nargs="?",
        const="0.0.0.0",
        metavar="BIND_IP",
        help="Run Mock REST API Server listening on BIND_IP (default: 0.0.0.0)",
    )
    p.add_argument("--rest-port", type=int, default=8080, help="Mock REST Server listen port (default: 8080)")
    p.add_argument("--rest-path", default="/api/data", help="Default Mock REST endpoint path (default: /api/data)")
    p.add_argument("--rest-strict-path", action="store_true", help="Return 404 on Mock REST paths other than --rest-path / custom routes")
    p.add_argument("--rest-status", type=int, default=200, help="Default HTTP status code for Mock REST Server (default: 200)")
    p.add_argument("--rest-pattern", choices=list(REST_MOCK_PATTERNS), default="json_sensor", help="Mock REST response pattern (default: json_sensor)")
    p.add_argument("--rest-template", default='{"ok":true,"seq":{seq},"value":{val},"ts":"{ts}"}', help="Mock REST response template")
    p.add_argument("--rest-min", type=float, default=0.0, help="Mock REST simulated min value (default: 0)")
    p.add_argument("--rest-max", type=float, default=100.0, help="Mock REST simulated max value (default: 100)")
    p.add_argument("--rest-delay-ms", type=int, default=0, help="Artificial response latency in ms for Mock REST Server (default: 0)")
    p.add_argument("--rest-no-cors", action="store_true", help="Disable CORS headers on Mock REST Server")
    p.add_argument(
        "--ws-sim",
        nargs="?",
        const="0.0.0.0",
        metavar="BIND_IP",
        help="Run WebSocket Server Simulator listening on BIND_IP (default: 0.0.0.0)",
    )
    p.add_argument("--ws-port", type=int, default=8765, help="WebSocket Server Simulator listen port (default: 8765)")
    p.add_argument("--ws-path", default="/ws", help="WebSocket endpoint path (default: /ws)")
    p.add_argument("--ws-strict-path", action="store_true", help="Reject WebSocket upgrades not matching --ws-path")
    p.add_argument("--ws-reply", choices=list(WS_REPLY_MODES), default="echo", help="WebSocket Server reply mode (default: echo)")
    p.add_argument("--ws-auto-push", action="store_true", help="Enable periodic telemetry auto-push on WebSocket Server Simulator")
    p.add_argument("--ws-pattern", choices=list(WS_SIM_PATTERNS), default="json_sensor", help="WebSocket auto-push pattern (default: json_sensor)")
    p.add_argument("--ws-template", default='{"seq":{seq},"value":{val},"ts":"{ts}"}', help="WebSocket auto-push payload template")
    p.add_argument("--ws-min", type=float, default=0.0, help="WebSocket auto-push min value (default: 0)")
    p.add_argument("--ws-max", type=float, default=100.0, help="WebSocket auto-push max value (default: 100)")
    p.add_argument("--ws-interval", type=float, default=1.0, help="WebSocket auto-push interval in seconds (default: 1.0)")
    p.add_argument("--ws-cert", default="", help="Optional TLS cert PEM file for wss:// WebSocket Server Simulator")
    p.add_argument("--ws-key", default="", help="Optional TLS key PEM file for wss:// WebSocket Server Simulator")
    p.add_argument("--ws-client", metavar="URL", help="Connect as WebSocket client to ws:// or wss:// URL")
    p.add_argument("--ws-header", action="append", metavar="HEADER", help="Custom handshake header 'Key: Value' for --ws-client")
    p.add_argument("--ws-verify-tls", action="store_true", help="Verify wss:// TLS certificate for --ws-client")
    p.add_argument("--ws-send", default=None, help="Optional text message to send immediately upon --ws-client connect")
    p.add_argument("--ws-count", type=int, default=0, help="Number of RX frames to receive before exiting --ws-client (0 = continuous)")
    p.add_argument("--trend-csv", metavar="FILE", help="Open and plot a recorded/exported CSV file in Trend Viewer")
    p.add_argument("--trend-style", choices=list(TREND_STYLES), default="line", help="Chart style for --trend-csv (default: line)")
    p.add_argument("--mb-port", type=int, default=502, help="Modbus TCP port (default: 502)")
    p.add_argument("--mb-unit", type=int, default=1, help="Modbus Unit/Slave ID (default: 1)")
    p.add_argument(
        "--mb-fc",
        type=int,
        choices=[1, 2, 3, 4],
        default=3,
        help="Modbus Function Code: 1=Coils, 2=Discrete, 3=Holding, 4=Input (default: 3)",
    )
    p.add_argument("--mb-addr", type=int, default=0, help="Modbus start register/coil address (default: 0)")
    p.add_argument("--mb-qty", type=int, default=10, help="Modbus register/coil quantity (default: 10)")
    p.add_argument("--mb-count", type=int, default=1, help="Number of poll cycles, 0 = continuous (default: 1)")
    p.add_argument("--mb-interval", type=float, default=1.0, help="Seconds between poll cycles (default: 1.0)")
    p.add_argument("--mb-baud", type=int, default=9600, help="Modbus RTU baudrate (default: 9600)")
    p.add_argument("--mb-bytesize", type=int, choices=[7, 8], default=8, help="Modbus RTU data bits (default: 8)")
    p.add_argument("--mb-parity", choices=["N", "E", "O", "n", "e", "o"], default="N", help="Modbus RTU parity (default: N)")
    p.add_argument("--mb-stopbits", type=int, choices=[1, 2], default=1, help="Modbus RTU stop bits (default: 1)")
    p.add_argument(
        "--cli",
        action="store_true",
        help="Run in non-interactive CLI mode (print detailed report to stdout)",
    )
    p.add_argument(
        "--tui",
        action="store_true",
        help="Force interactive TUI mode",
    )
    p.add_argument(
        "--profile",
        choices=["fast", "standard", "deep"],
        default="standard",
        help="Port scan preset (default: standard)",
    )
    p.add_argument(
        "--ports",
        help="Custom ports/ranges, e.g. '22,80,443,8000-8010' (overrides --profile)",
    )
    p.add_argument("--timeout", type=float, default=0.8, help="Socket/ping timeout in seconds (default: 0.8)")
    p.add_argument("--workers", type=int, default=96, help="Concurrent discovery workers (default: 96)")
    p.add_argument("--max-hosts", type=int, default=4096, help="Safety cap on host count (default: 4096)")
    p.add_argument("--snmp", action="store_true", help="Enable SNMPv2c ('public') sysDescr/sysName probe")
    p.add_argument("--no-ping", action="store_true", help="Skip ICMP ping (use TCP/ARP/SSDP discovery only)")
    p.add_argument("--no-banners", action="store_true", help="Skip protocol banner & HTTP/TLS inspection")
    p.add_argument("--deep", action="store_true", help="Run deep inspection on every alive node in CLI mode")
    p.add_argument("--json", metavar="FILE", help="Export scan results to JSON file")
    p.add_argument("--csv", metavar="FILE", help="Export scan results to CSV file")
    p.add_argument("--md", metavar="FILE", help="Export scan results to Markdown file")
    p.add_argument("--version", action="version", version=f"{__app_name__} {__version__}")
    return p


def print_interfaces() -> None:
    ifaces = detect_local_interfaces(include_loopback=True)
    if not ifaces:
        print("No local IPv4 interfaces detected.")
        return
    print(f"{'INTERFACE':<22} {'IP':<16} {'SUBNET':<19} {'GATEWAY':<16} {'MAC'}")
    print("-" * 92)
    for i in ifaces:
        print(
            f"{i.name[:21]:<22} {i.ip:<16} {i.cidr:<19} {i.gateway or '-':<16} {i.mac or '-'}"
        )


def print_adapter_status_report(adapters: List[NetworkAdapterStatus]) -> None:
    up_cnt = sum(1 for a in adapters if a.is_up)
    print()
    print(f"=== {__app_name__} v{__version__} | Network Interfaces Status | Total: {len(adapters)} ({up_cnt} UP) ===")
    if not adapters:
        print("No network adapters detected.")
        return

    print()
    print(f"{'INTERFACE':<18} {'STATE':<8} {'TYPE':<10} {'MAC':<18} {'SPEED':<10} {'IPv4':<20} {'GATEWAY'}")
    print("-" * 106)
    for a in adapters:
        spd = f"{a.speed_mbps}Mbps" if a.speed_mbps else "-"
        print(
            f"{a.name[:17]:<18} {a.oper_state.upper():<8} {a.adapter_type[:9]:<10} "
            f"{(a.mac or '-'):<18} {spd:<10} {a.primary_ipv4[:19]:<20} {a.gateway or '-'}"
        )

    print()
    print("--- Detailed Adapter Status ---")
    for a in adapters:
        flags = []
        if a.is_loopback:
            flags.append("LOOPBACK")
        if a.is_virtual:
            flags.append("VIRTUAL")
        if a.carrier is True:
            flags.append("CARRIER-OK")
        elif a.carrier is False:
            flags.append("NO-CARRIER")
        flag_str = f" [{' | '.join(flags)}]" if flags else ""
        print(f"\n[{a.name}] {a.oper_state.upper()}{flag_str}")
        print(f"  Type/Driver : {a.adapter_type} | driver={a.driver or '-'} | desc={a.description or '-'}")
        print(f"  Admin/Link  : admin={a.admin_state} | mtu={a.mtu or '-'} | speed={a.speed_mbps or '-'} Mbps | duplex={a.duplex or '-'}")
        print(f"  MAC         : {a.mac or '-'}")
        print(f"  IPv4        : {', '.join(a.ipv4) or '-'}")
        if a.ipv6:
            print(f"  IPv6        : {', '.join(a.ipv6[:4])}")
        if a.gateway or a.dns_servers or a.ssid:
            print(f"  Route/Wi-Fi : gw={a.gateway or '-'} | dns={', '.join(a.dns_servers) or '-'} | ssid={a.ssid or '-'}")
        if a.rx_bytes is not None or a.tx_bytes is not None:
            print(
                f"  Traffic     : RX {format_bytes(a.rx_bytes)} ({a.rx_packets or 0} pkts, {a.rx_errors or 0} err) | "
                f"TX {format_bytes(a.tx_bytes)} ({a.tx_packets or 0} pkts, {a.tx_errors or 0} err)"
            )


def print_usb_report(result: UsbScanResult) -> None:
    print()
    print(
        f"=== {__app_name__} v{__version__} | USB Ports & Connections ({result.platform}) | "
        f"Devices: {result.connected_count} | Hubs: {result.hub_count} | Ports: {len(result.ports)} ==="
    )
    if result.notes:
        for note in result.notes:
            print(f"Note: {note}")

    if not result.devices:
        print("No USB devices detected.")
    else:
        print()
        print(f"{'BUS/PORT':<14} {'VID:PID':<11} {'CLASS':<22} {'SPEED':<14} {'DEVICE':<32} {'ATTACHED'}")
        print("-" * 112)
        for d in result.devices:
            loc = f"B{d.bus or '-'}:{d.port_path or '-'}"
            spd = f"{d.speed_mbps:g}Mbps" if d.speed_mbps else "-"
            att = ", ".join(d.attached_nodes) or "-"
            print(
                f"{loc[:13]:<14} {d.vid_pid:<11} {d.device_class[:21]:<22} "
                f"{spd:<14} {d.display_name[:31]:<32} {att}"
            )

        print()
        print("--- Detailed USB Device Connections ---")
        for d in result.devices:
            hub_tag = " [HUB]" if d.is_hub else ""
            print(f"\n[{d.port_path or '-'}] {d.display_name}{hub_tag} ({d.vid_pid})")
            print(f"  Bus/Dev   : Bus {d.bus or '-'} Device {d.device_num or '-'} | Status: {d.status}")
            print(f"  Class     : {d.device_class} | USB v{d.usb_version or '-'} | Speed: {d.speed_label or '-'}")
            print(f"  Vendor    : {d.vendor or '-'} | Serial: {d.serial or '-'}")
            print(f"  Power/Drv : maxPower={f'{d.max_power_ma} mA' if d.max_power_ma is not None else '-'} | state={d.power_state or '-'} | driver={d.driver or '-'}")
            if d.attached_nodes:
                print(f"  Endpoints : {', '.join(d.attached_nodes)}")

    if result.ports:
        print()
        print("--- Physical USB Ports ---")
        print(f"{'PORT':<20} {'HUB':<12} {'STATE':<12} {'TYPE':<12} {'CONNECTED DEVICE'}")
        print("-" * 86)
        for p in result.ports:
            print(
                f"{p.port_path[:19]:<20} {p.hub[:11]:<12} {p.state:<12} "
                f"{(p.connect_type or '-'):<12} {p.device_name or '-'}"
            )


def print_cli_report(nodes: List[HostNode], target: str) -> None:
    print()
    print(f"=== {__app_name__} v{__version__} | Target: {target} | Alive: {len(nodes)} ===")
    if not nodes:
        print("No alive nodes found.")
        return

    print()
    print(f"{'IP':<15} {'NAME':<20} {'MAC':<18} {'VENDOR':<18} {'RTT':>7} {'TTL':>4} {'OS / ROLE':<24} {'PORTS'}")
    print("-" * 124)
    for n in nodes:
        rtt_s = f"{n.rtt_ms:.1f}ms" if n.rtt_ms is not None else "-"
        ttl_s = str(n.ttl) if n.ttl is not None else "-"
        ports_s = ",".join(str(p.port) for p in n.ports[:6])
        if len(n.ports) > 6:
            ports_s += f"+{len(n.ports) - 6}"
        role = f"{n.device_type}"
        print(
            f"{n.ip:<15} {n.primary_name[:19]:<20} {(n.mac or '-'):<18} "
            f"{(n.vendor or '-')[:17]:<18} {rtt_s:>7} {ttl_s:>4} {role[:23]:<24} {ports_s or '-'}"
        )

    print()
    print("--- Detailed Node Breakdown ---")
    for n in nodes:
        tags = []
        if n.is_gateway:
            tags.append("GATEWAY")
        if n.is_local_host:
            tags.append("LOCAL")
        if n.mac_randomized:
            tags.append("RANDOM-MAC")
        tag_str = f" [{' | '.join(tags)}]" if tags else ""
        print(f"\n[{n.ip}] {n.primary_name}{tag_str}")
        print(f"  Discovery : {', '.join(n.discovery_methods) or '-'}")
        print(f"  MAC/Vendor: {n.mac or '-'} | {n.vendor or '-'}")
        rtt_txt = f"{n.rtt_ms:.2f} ms" if n.rtt_ms is not None else "-"
        if n.rtt_avg_ms is not None:
            rtt_txt = f"min/avg/max {n.rtt_min_ms}/{n.rtt_avg_ms}/{n.rtt_max_ms} ms"
        print(f"  OS/Role   : {n.os_guess} ({n.os_confidence}) | {n.device_type} | RTT: {rtt_txt} | TTL: {n.ttl or '-'}")
        if n.hostname:
            print(f"  rDNS      : {n.hostname}")
        if n.netbios_name or n.netbios_domain:
            print(f"  NetBIOS   : {n.netbios_name or '-'} (Domain: {n.netbios_domain or '-'})")
        if n.mdns_names or n.mdns_services:
            print(f"  mDNS      : names={', '.join(n.mdns_names) or '-'} | services={', '.join(n.mdns_services[:6]) or '-'}")
        if n.upnp:
            u = n.upnp
            print(f"  UPnP      : {u.friendly_name or '-'} | {u.manufacturer or ''} {u.model_name or ''} ({u.server or '-'})")
        if n.snmp and (n.snmp.sys_name or n.snmp.sys_descr):
            print(f"  SNMP      : {n.snmp.sys_name or '-'} | {n.snmp.sys_descr or '-'}")
        if n.ports:
            print("  Open Ports:")
            for p in n.ports:
                extra = f" -> {p.banner}" if p.banner else ""
                print(f"    - {p.port:>5}/tcp  {p.service:<14}{extra}")
                if p.http and p.http.tls:
                    t = p.http.tls
                    print(f"                 TLS: CN={t.subject_cn or '-'} | Issuer={t.issuer or '-'} | Exp={t.not_after or '-'}")
                if p.note:
                    print(f"                 ! {p.note}")
        if n.findings:
            print(f"  Findings  : {'; '.join(n.findings)}")


def run_cli(args: argparse.Namespace) -> int:
    ifaces = detect_local_interfaces()
    target = args.target or (ifaces[0].cidr if ifaces else "192.168.1.0/24")

    try:
        parse_target_spec(target, max_hosts=args.max_hosts)
        ports = parse_ports_spec(args.ports) if args.ports else list(PORT_PRESETS[args.profile])
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    cfg = ScanConfig(
        target_spec=target,
        ports=ports,
        profile_name="custom" if args.ports else args.profile,
        timeout=args.timeout,
        ping_timeout=args.timeout,
        workers=args.workers,
        do_ping=not args.no_ping,
        do_snmp=args.snmp,
        do_banners=not args.no_banners,
        max_hosts_limit=args.max_hosts,
    )

    scanner = IPScanner()
    last_line = [""]

    def _progress(prog: ScanProgress) -> None:
        if not sys.stderr.isatty():
            return
        msg = (
            f"\r[{prog.phase.upper()}] probed {prog.probed_hosts}/{prog.total_hosts} | "
            f"alive {prog.alive_hosts} | enriched {prog.enriched_hosts} | {prog.elapsed_sec:.1f}s"
        )
        if msg != last_line[0]:
            sys.stderr.write(msg.ljust(80))
            sys.stderr.flush()
            last_line[0] = msg

    nodes = scanner.scan(cfg, on_progress=_progress)
    if args.deep and nodes:
        for idx, node in enumerate(nodes, 1):
            if sys.stderr.isatty():
                sys.stderr.write(f"\r[DEEP] {idx}/{len(nodes)} {node.ip}".ljust(80))
                sys.stderr.flush()
            scanner.deep_inspect_host(node, timeout=max(args.timeout, 0.7))

    if sys.stderr.isatty():
        sys.stderr.write("\r" + " " * 80 + "\r")
        sys.stderr.flush()

    print_cli_report(nodes, target)

    if args.json:
        export_json(nodes, args.json, target_spec=target)
        print(f"\nSaved JSON -> {args.json}")
    if args.csv:
        export_csv(nodes, args.csv)
        print(f"Saved CSV -> {args.csv}")
    if args.md:
        export_markdown(nodes, args.md, target_spec=target)
        print(f"Saved Markdown -> {args.md}")

    return 0


def print_com_ports() -> None:
    ports = list_serial_ports()
    if not ports:
        print("No COM / serial ports detected.")
        return
    print(f"{'PORT':<24} {'KIND':<14} {'DESCRIPTION'}")
    print("-" * 76)
    for p in ports:
        print(f"{p['port'][:23]:<24} {p['kind'][:13]:<14} {p['description']}")


def _print_modbus_sample(sample: ModbusPollSample, function_code: int, address: int) -> None:
    rtt_s = f"{sample.rtt_ms:.2f}ms" if sample.rtt_ms is not None else "-"
    if sample.ok:
        summary = format_modbus_values(function_code, address, sample.values, limit=8)
        print(f"  [#{sample.cycle:<3}] OK   {rtt_s:>8} | {summary}")
    else:
        print(f"  [#{sample.cycle:<3}] ERR  {rtt_s:>8} | {sample.error or 'Unknown error'}")


def print_modbus_summary(result: ModbusPollResult) -> None:
    print()
    print("--- Poll Summary ---")
    print(
        f"  Protocol : {'Modbus TCP' if result.protocol == 'modbus_tcp' else 'Modbus RTU'} | "
        f"Target: {result.target} | Unit: {result.unit_id}"
    )
    print(
        f"  Request  : {result.function_name} | Addr: {result.address} | Qty: {result.quantity}"
    )
    if result.serial_params:
        sp = result.serial_params
        print(
            f"  Serial   : {sp['baudrate']} {sp['bytesize']}{sp['parity']}{sp['stopbits']}"
        )
    print(
        f"  Stats    : {result.success_count}/{len(result.samples)} OK | "
        f"Errors: {result.error_count} | Avg RTT: {result.avg_rtt_ms or '-'} ms"
    )
    last_ok = next((s for s in reversed(result.samples) if s.ok and s.values), None)
    if last_ok:
        print()
        if result.function_code in (1, 2):
            print("  Latest Coils/Inputs:")
            for idx, val in enumerate(last_ok.values):
                print(f"    [{result.address + idx:>5}] = {'ON (1)' if val else 'OFF (0)'}")
        else:
            print("  Latest Registers:")
            print(f"    {'ADDR':<7} {'UINT16':>8} {'INT16':>8} {'HEX':>8}  {'BINARY'}")
            for idx, val in enumerate(last_ok.values):
                print(
                    f"    {result.address + idx:<7} {val:>8} {to_signed_16(val):>8} "
                    f"0x{val:04X}  {val:016b}"
                )


def run_modbus_cli(args: argparse.Namespace) -> int:
    is_tcp = bool(args.modbus_tcp)
    proto_title = "Modbus TCP" if is_tcp else "Modbus RTU"
    target = args.modbus_tcp if is_tcp else args.modbus_rtu
    fc_name = MODBUS_FUNCTIONS.get(args.mb_fc, f"FC {args.mb_fc}")

    print()
    print(f"=== {__app_name__} v{__version__} | {proto_title} Polling | Target: {target} ===")
    print(
        f"Unit: {args.mb_unit} | {fc_name} | Addr: {args.mb_addr} | Qty: {args.mb_qty} | "
        f"Count: {args.mb_count or 'continuous'} | Interval: {args.mb_interval}s"
    )
    if not is_tcp:
        print(
            f"Serial: {args.mb_baud} {args.mb_bytesize}{args.mb_parity.upper()}{args.mb_stopbits}"
        )
    print()

    cancel_ev = threading.Event()
    result: Optional[ModbusPollResult] = None
    try:
        if is_tcp:
            result = poll_modbus_tcp(
                ip=args.modbus_tcp,
                port=args.mb_port,
                unit_id=args.mb_unit,
                function_code=args.mb_fc,
                address=args.mb_addr,
                quantity=args.mb_qty,
                count=args.mb_count,
                interval=args.mb_interval,
                timeout=max(args.timeout, 0.2),
                on_sample=lambda s: _print_modbus_sample(s, args.mb_fc, args.mb_addr),
                cancel_event=cancel_ev,
            )
        else:
            result = poll_modbus_rtu(
                com_port=args.modbus_rtu,
                baudrate=args.mb_baud,
                bytesize=args.mb_bytesize,
                parity=args.mb_parity.upper(),
                stopbits=args.mb_stopbits,
                unit_id=args.mb_unit,
                function_code=args.mb_fc,
                address=args.mb_addr,
                quantity=args.mb_qty,
                count=args.mb_count,
                interval=args.mb_interval,
                timeout=max(args.timeout, 0.2),
                on_sample=lambda s: _print_modbus_sample(s, args.mb_fc, args.mb_addr),
                cancel_event=cancel_ev,
            )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        cancel_ev.set()
        print("\nPolling stopped by user.")

    if result is None:
        return 0

    print_modbus_summary(result)

    if args.json:
        export_modbus_json(result, args.json)
        print(f"\nSaved JSON -> {args.json}")
    if args.csv:
        export_modbus_csv(result, args.csv)
        print(f"Saved CSV -> {args.csv}")
    if args.md:
        export_modbus_markdown(result, args.md)
        print(f"Saved Markdown -> {args.md}")

    return 0 if result.error_count == 0 or result.success_count > 0 else 1


def print_modbus_scan_report(result: ModbusSlaveScanResult) -> None:
    proto_title = "Modbus TCP" if result.protocol == "modbus_tcp" else "Modbus RTU"
    print()
    print(
        f"=== {__app_name__} v{__version__} | {proto_title} Online Slave Scan | "
        f"Online: {result.online_count} ({result.probed_count}/{result.total_probes} probed in {result.elapsed_sec:.2f}s) ==="
    )
    if not result.slaves:
        print("No online Modbus slaves detected.")
        return
    print()
    print(f"{'TARGET':<22} {'UNIT':>5} {'STATUS':<17} {'RTT':>8}  {'SAMPLE / NOTE'}")
    print("-" * 92)
    for s in result.slaves:
        rtt = f"{s.rtt_ms:.2f}ms" if s.rtt_ms is not None else "-"
        if s.values:
            info = format_modbus_values(s.function_code, s.address, s.values, limit=6)
        elif s.note:
            info = s.note
        else:
            info = "-"
        print(f"{s.target[:21]:<22} {s.unit_id:>5} {s.status.upper():<17} {rtt:>8}  {info}")


def run_modbus_scan_cli(args: argparse.Namespace) -> int:
    is_tcp = bool(args.modbus_scan_tcp)
    proto_title = "Modbus TCP" if is_tcp else "Modbus RTU"
    target = args.modbus_scan_tcp if is_tcp else args.modbus_scan_rtu

    if args.mb_units:
        unit_spec = args.mb_units
    elif not is_tcp:
        unit_spec = "1-32"
    else:
        # Multi-IP subnet defaults to Unit 1; single IP defaults to 1-32
        is_multi = any(ch in target for ch in ("/", "-", ",", " "))
        unit_spec = "1" if is_multi else "1-32"

    print()
    print(f"=== {__app_name__} v{__version__} | {proto_title} Online Slave Scanner ===")
    print(
        f"Target: {target}"
        + (f" | Port: {args.mb_port}" if is_tcp else f" | Serial: {args.mb_baud} {args.mb_bytesize}{args.mb_parity.upper()}{args.mb_stopbits}")
        + f" | Unit IDs: {unit_spec} | Probe: FC{args.mb_fc:02d}@{args.mb_addr}"
    )

    cancel_ev = threading.Event()
    last_line = [""]

    def _on_progress(prog: ModbusSlaveScanProgress) -> None:
        if not sys.stderr.isatty():
            return
        msg = (
            f"\r[SCAN] {prog.probed_count}/{prog.total_probes} | "
            f"online: {prog.online_count} | {prog.elapsed_sec:.1f}s | {prog.current_target[:28]}"
        )
        if msg != last_line[0]:
            sys.stderr.write(msg.ljust(86))
            sys.stderr.flush()
            last_line[0] = msg

    def _on_found(entry: ModbusSlaveEntry) -> None:
        if sys.stderr.isatty():
            sys.stderr.write("\r" + " " * 86 + "\r")
            sys.stderr.flush()
            last_line[0] = ""
        rtt_s = f"{entry.rtt_ms:.2f}ms" if entry.rtt_ms is not None else "-"
        info = (
            format_modbus_values(entry.function_code, entry.address, entry.values, limit=4)
            if entry.values
            else (entry.note or entry.status)
        )
        print(f"  [ONLINE] {entry.target:<21} Unit={entry.unit_id:<3} RTT={rtt_s:>8} | {info}")

    try:
        if is_tcp:
            result = scan_modbus_tcp_slaves(
                target_spec=args.modbus_scan_tcp,
                port=args.mb_port,
                unit_spec=unit_spec,
                function_code=args.mb_fc,
                address=args.mb_addr,
                quantity=1,
                timeout=max(args.timeout, 0.15),
                workers=min(args.workers, 64),
                max_hosts=args.max_hosts,
                on_found=_on_found,
                on_progress=_on_progress,
                cancel_event=cancel_ev,
            )
        else:
            result = scan_modbus_rtu_slaves(
                com_port=args.modbus_scan_rtu,
                baudrate=args.mb_baud,
                bytesize=args.mb_bytesize,
                parity=args.mb_parity.upper(),
                stopbits=args.mb_stopbits,
                unit_spec=unit_spec,
                function_code=args.mb_fc,
                address=args.mb_addr,
                quantity=1,
                timeout=max(args.timeout, 0.15),
                on_found=_on_found,
                on_progress=_on_progress,
                cancel_event=cancel_ev,
            )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if sys.stderr.isatty():
        sys.stderr.write("\r" + " " * 86 + "\r")
        sys.stderr.flush()

    print_modbus_scan_report(result)

    if args.json:
        export_modbus_scan_json(result, args.json)
        print(f"\nSaved JSON -> {args.json}")
    if args.csv:
        export_modbus_scan_csv(result, args.csv)
        print(f"Saved CSV -> {args.csv}")
    if args.md:
        export_modbus_scan_markdown(result, args.md)
        print(f"Saved Markdown -> {args.md}")

    return 0


def run_modbus_sim_cli(args: argparse.Namespace) -> int:
    is_tcp = args.modbus_sim_tcp is not None
    proto_title = "Modbus TCP" if is_tcp else "Modbus RTU"

    store = ModbusDataStore()
    try:
        if args.mb_sim_hr:
            store.apply_assignments("hr", parse_register_assignments(args.mb_sim_hr, is_coil=False))
        if args.mb_sim_ir:
            store.apply_assignments("ir", parse_register_assignments(args.mb_sim_ir, is_coil=False))
        if args.mb_sim_coils:
            store.apply_assignments("co", parse_register_assignments(args.mb_sim_coils, is_coil=True))
        if args.mb_sim_di:
            store.apply_assignments("di", parse_register_assignments(args.mb_sim_di, is_coil=True))

        gen = ModbusValueGenerator(
            datastore=store,
            pattern=args.mb_sim_pattern,
            start_addr=args.mb_addr,
            count=max(1, args.mb_qty),
            min_val=args.mb_sim_min,
            max_val=args.mb_sim_max,
            interval_sec=args.mb_sim_tick,
        )

        def _on_req(entry: ModbusSlaveLogEntry) -> None:
            ts = entry.timestamp.split("T")[-1][:8] if "T" in entry.timestamp else entry.timestamp[:8]
            st = "OK" if entry.ok else f"EXC 0x{entry.exception_code:02X}"
            print(
                f"  [#{entry.seq:<4} {ts}] {entry.peer:<21} Unit={entry.unit_id:<3} "
                f"FC{entry.function_code:02d} {st:<8} | {entry.detail}"
            )

        if is_tcp:
            server: Any = ModbusTcpSlaveServer(
                bind_ip=args.modbus_sim_tcp,
                port=args.mb_port,
                unit_id=args.mb_unit,
                accept_any_unit=args.mb_any_unit,
                datastore=store,
                generator=gen,
                on_request=_on_req,
            )
        else:
            server = ModbusRtuSlaveServer(
                com_port=args.modbus_sim_rtu,
                baudrate=args.mb_baud,
                bytesize=args.mb_bytesize,
                parity=args.mb_parity.upper(),
                stopbits=args.mb_stopbits,
                unit_id=args.mb_unit,
                accept_any_unit=args.mb_any_unit,
                datastore=store,
                generator=gen,
                on_request=_on_req,
            )
        server.start()
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print()
    print(f"=== {__app_name__} v{__version__} | {proto_title} Slave Simulator ===")
    if is_tcp:
        host, port = server.bound_address
        print(f"  Listening : {host}:{port} | Unit ID: {args.mb_unit}{' (accept any)' if args.mb_any_unit else ''}")
        if host == "0.0.0.0":
            lan_ips = [i.ip for i in detect_local_interfaces() if not i.is_loopback]
            if lan_ips:
                print(f"  LAN Reach : {', '.join(f'{ip}:{port}' for ip in lan_ips[:4])}")
    else:
        print(
            f"  Listening : {args.modbus_sim_rtu} ({args.mb_baud} {args.mb_bytesize}{args.mb_parity.upper()}{args.mb_stopbits}) | "
            f"Slave ID: {args.mb_unit}{' (accept any)' if args.mb_any_unit else ''}"
        )
    print(
        f"  Simulator : pattern={args.mb_sim_pattern} | range={args.mb_addr}..{args.mb_addr + max(1, args.mb_qty) - 1} | "
        f"min={args.mb_sim_min} max={args.mb_sim_max} tick={args.mb_sim_tick}s"
    )
    print("  Supported : FC01/02/03/04 (Read), FC05/06/15/16 (Write)")
    print("  Press Ctrl+C to stop...")
    print()

    try:
        while server.is_running:
            time.sleep(0.25)
        if server.last_error:
            print(f"Slave simulator stopped with error: {server.last_error}", file=sys.stderr)
            return 1
    except KeyboardInterrupt:
        print("\nStopping Modbus Slave Simulator...")
    finally:
        server.stop()
    return 0


def run_ping_cli(args: argparse.Namespace) -> int:
    target = args.ping
    print()
    print(f"=== {__app_name__} v{__version__} | Ping | Target: {target} ===")
    print(
        f"Count: {args.ping_count or 'continuous'} | Interval: {args.ping_interval}s | Timeout: {max(args.timeout, 0.2)}s"
    )
    print()

    cancel_ev = threading.Event()
    result: Optional[PingResult] = None

    def _on_sample(s: PingSample) -> None:
        if s.ok:
            rtt_s = f"{s.rtt_ms:.2f}ms" if s.rtt_ms is not None else "-"
            ttl_s = f"TTL={s.ttl}" if s.ttl is not None else "TTL=-"
            print(f"  [#{s.seq:<3}] REPLY    time={rtt_s:<10} {ttl_s}")
        else:
            print(f"  [#{s.seq:<3}] TIMEOUT  {s.error or 'Request timed out'}")

    try:
        result = run_ping_session(
            target=target,
            count=args.ping_count,
            interval=args.ping_interval,
            timeout=max(args.timeout, 0.2),
            on_sample=_on_sample,
            cancel_event=cancel_ev,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        cancel_ev.set()
        print("\nPing stopped by user.")

    if result is None:
        return 0

    print()
    print("--- Ping Statistics ---")
    disp = f"{result.target} ({result.resolved_ip})" if (result.resolved_ip and result.resolved_ip != result.target) else result.target
    print(f"  Target  : {disp}")
    print(
        f"  Packets : Sent={result.sent_count}, Received={result.received_count}, "
        f"Lost={result.lost_count} ({result.loss_pct:.1f}% loss)"
    )
    print(
        f"  RTT(ms) : min={result.min_rtt_ms if result.min_rtt_ms is not None else '-'} / "
        f"avg={result.avg_rtt_ms if result.avg_rtt_ms is not None else '-'} / "
        f"max={result.max_rtt_ms if result.max_rtt_ms is not None else '-'}"
    )

    if args.json:
        export_ping_json(result, args.json)
        print(f"\nSaved JSON -> {args.json}")
    if args.csv:
        export_ping_csv(result, args.csv)
        print(f"Saved CSV -> {args.csv}")
    if args.md:
        export_ping_markdown(result, args.md)
        print(f"Saved Markdown -> {args.md}")

    return 0 if result.received_count > 0 else 1


def _resolve_mqtt_port(args: argparse.Namespace) -> int:
    if args.mqtt_port is not None:
        return args.mqtt_port
    return 8883 if args.mqtt_tls else 1883


def run_mqtt_scan_cli(args: argparse.Namespace) -> int:
    port = _resolve_mqtt_port(args)
    print()
    print(f"=== {__app_name__} v{__version__} | MQTT Broker Scanner ===")
    print(f"Target: {args.mqtt_scan} | Port: {port} | TLS: {'ON' if args.mqtt_tls else 'OFF'}")

    cancel_ev = threading.Event()

    def _on_found(b: MqttBrokerEntry) -> None:
        rtt_s = f"{b.rtt_ms:.2f}ms" if b.rtt_ms is not None else "-"
        info = b.sys_broker_version or b.note or "-"
        print(f"  [ONLINE] {b.target:<26} {b.auth_status.upper():<14} RTT={rtt_s:>8} | {info}")

    try:
        res = scan_mqtt_brokers(
            target_spec=args.mqtt_scan,
            port=port,
            use_tls=args.mqtt_tls,
            tls_verify=args.mqtt_tls_verify,
            username=args.mqtt_user or None,
            password=args.mqtt_pass or None,
            timeout=max(args.timeout, 0.2),
            workers=min(args.workers, 64),
            max_hosts=args.max_hosts,
            on_found=_on_found,
            cancel_event=cancel_ev,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print()
    print(
        f"=== MQTT Broker Scan Complete | Online: {res.online_count} "
        f"({res.probed_count}/{res.total_targets} probed in {res.elapsed_sec:.2f}s) ==="
    )
    if args.json:
        export_mqtt_scan_json(res, args.json)
        print(f"Saved JSON -> {args.json}")
    if args.csv:
        export_mqtt_scan_csv(res, args.csv)
        print(f"Saved CSV -> {args.csv}")
    if args.md:
        export_mqtt_scan_markdown(res, args.md)
        print(f"Saved Markdown -> {args.md}")
    return 0


def run_mqtt_sub_cli(args: argparse.Namespace) -> int:
    port = _resolve_mqtt_port(args)
    topics = parse_mqtt_topics_spec(args.mqtt_topic or "#")
    max_cnt = args.mqtt_count if args.mqtt_count is not None else 0
    done_ev = threading.Event()
    rx_seen = [0]

    def _on_msg(m: MqttMessage) -> None:
        if m.direction != "RX":
            return
        rx_seen[0] += 1
        ts = m.timestamp.split("T")[-1][:8] if "T" in m.timestamp else m.timestamp[:8]
        ret = " [R]" if m.retain else ""
        print(f"  [#{m.seq:<4} {ts}] Q{m.qos}{ret} {m.topic} => {m.payload_text}")
        if max_cnt > 0 and rx_seen[0] >= max_cnt:
            done_ev.set()

    try:
        client = MqttClient(
            host=args.mqtt_sub,
            port=port,
            client_id=args.mqtt_client_id,
            username=args.mqtt_user or None,
            password=args.mqtt_pass or None,
            keepalive=args.mqtt_keepalive,
            use_tls=args.mqtt_tls,
            tls_verify=args.mqtt_tls_verify,
            timeout=max(args.timeout, 2.0),
            on_message=_on_msg,
        )
        client.connect()
        client.subscribe(topics, qos=args.mqtt_qos)
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print()
    print(f"=== {__app_name__} v{__version__} | MQTT Subscribe | {client.host}:{client.port} ===")
    print(f"  Client ID : {client.client_id} | Topics: {', '.join(topics)} | QoS: {args.mqtt_qos}")
    print("  Press Ctrl+C to stop...")
    print()

    try:
        while client.is_connected and not done_ev.is_set():
            done_ev.wait(0.2)
    except KeyboardInterrupt:
        print("\nStopping MQTT subscriber...")
    finally:
        msgs = client.get_messages(500)
        client.disconnect()

    if args.json:
        export_mqtt_messages_json(msgs, args.json)
        print(f"Saved JSON -> {args.json}")
    if args.csv:
        export_mqtt_messages_csv(msgs, args.csv)
        print(f"Saved CSV -> {args.csv}")
    if args.md:
        export_mqtt_messages_markdown(msgs, args.md)
        print(f"Saved Markdown -> {args.md}")
    return 0


def run_mqtt_pub_cli(args: argparse.Namespace) -> int:
    port = _resolve_mqtt_port(args)
    topic = (args.mqtt_topic or "gbscanner/test").strip()
    count = args.mqtt_count if args.mqtt_count is not None else 1

    try:
        client = MqttClient(
            host=args.mqtt_pub,
            port=port,
            client_id=args.mqtt_client_id,
            username=args.mqtt_user or None,
            password=args.mqtt_pass or None,
            keepalive=args.mqtt_keepalive,
            use_tls=args.mqtt_tls,
            tls_verify=args.mqtt_tls_verify,
            timeout=max(args.timeout, 2.0),
        )
        client.connect()
        pub = MqttAutoPublisher(
            client=client,
            topic=topic,
            pattern=args.mqtt_pattern,
            payload_template=args.mqtt_payload,
            min_val=args.mqtt_min,
            max_val=args.mqtt_max,
            interval_sec=max(0.05, args.mqtt_interval),
            qos=args.mqtt_qos,
            retain=args.mqtt_retain,
        )
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print()
    print(f"=== {__app_name__} v{__version__} | MQTT Publish | {client.host}:{client.port} ===")
    print(f"  Topic: {topic} | Pattern: {args.mqtt_pattern} | Count: {count or 'continuous'} | QoS: {args.mqtt_qos} | Retain: {args.mqtt_retain}")
    print()

    sent = 0
    try:
        while count == 0 or sent < count:
            msg = pub.step()
            sent += 1
            if msg:
                print(f"  [#{sent:<4}] TX {msg.topic} => {msg.payload_text}")
            if count != 0 and sent >= count:
                break
            if args.mqtt_interval > 0:
                time.sleep(args.mqtt_interval)
    except KeyboardInterrupt:
        print("\nStopped MQTT publisher.")
    finally:
        msgs = client.get_messages(500)
        client.disconnect()

    if args.json:
        export_mqtt_messages_json(msgs, args.json)
        print(f"Saved JSON -> {args.json}")
    if args.csv:
        export_mqtt_messages_csv(msgs, args.csv)
        print(f"Saved CSV -> {args.csv}")
    if args.md:
        export_mqtt_messages_markdown(msgs, args.md)
        print(f"Saved Markdown -> {args.md}")
    return 0


def run_mqtt_broker_cli(args: argparse.Namespace) -> int:
    port = args.mqtt_port if args.mqtt_port is not None else 1883
    allow_anon = not args.mqtt_require_auth

    def _on_msg(m: MqttMessage) -> None:
        ts = m.timestamp.split("T")[-1][:8] if "T" in m.timestamp else m.timestamp[:8]
        ret = " [R]" if m.retain else ""
        print(f"  [#{m.seq:<4} {ts}] {m.client_id or '-':<14} Q{m.qos}{ret} {m.topic} => {m.payload_text}")

    def _on_cli(ev: str, cid: str) -> None:
        print(f"  [CLIENT {ev.upper()}] {cid}")

    try:
        brk = MiniMqttBroker(
            bind_ip=args.mqtt_broker,
            port=port,
            allow_anonymous=allow_anon,
            username=args.mqtt_user,
            password=args.mqtt_pass,
            on_message=_on_msg,
            on_client_change=_on_cli,
        )
        brk.start()
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    host, bound_port = brk.bound_address
    print()
    print(f"=== {__app_name__} v{__version__} | Mini MQTT Broker Simulator ===")
    print(f"  Listening : {host}:{bound_port} | Auth: {'Anonymous Allowed' if allow_anon else 'Username/Password Required'}")
    if host == "0.0.0.0":
        lan_ips = [i.ip for i in detect_local_interfaces() if not i.is_loopback]
        if lan_ips:
            print(f"  LAN Reach : {', '.join(f'{ip}:{bound_port}' for ip in lan_ips[:4])}")
    print("  Supported : MQTT 3.1.1, QoS 0/1, Wildcards (+, #), Retain, LWT")
    print("  Press Ctrl+C to stop...")
    print()

    try:
        while brk.is_running:
            time.sleep(0.25)
    except KeyboardInterrupt:
        print("\nStopping Mini MQTT Broker...")
    finally:
        msgs = brk.get_messages(500)
        brk.stop()

    if args.json:
        export_mqtt_messages_json(msgs, args.json)
        print(f"Saved JSON -> {args.json}")
    if args.csv:
        export_mqtt_messages_csv(msgs, args.csv)
        print(f"Saved CSV -> {args.csv}")
    if args.md:
        export_mqtt_messages_markdown(msgs, args.md)
        print(f"Saved Markdown -> {args.md}")
    return 0


def _merge_header_args(raw_list: Optional[List[str]]) -> Dict[str, str]:
    merged: Dict[str, str] = {}
    if not raw_list:
        return merged
    for spec in raw_list:
        merged.update(parse_rest_headers_spec(spec))
    return merged


def run_rest_client_cli(args: argparse.Namespace) -> int:
    try:
        headers = _merge_header_args(args.rest_header)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print()
    print(f"=== {__app_name__} v{__version__} | REST API Client | {args.rest_method} {args.rest} ===")
    print(
        f"  Auth: {args.rest_auth} | Verify TLS: {'ON' if args.rest_verify_tls else 'OFF'} | "
        f"Count: {args.rest_count or 'continuous'} | Interval: {args.rest_interval}s"
    )
    print()

    cancel_ev = threading.Event()

    def _on_rec(rec: RestCallRecord) -> None:
        if rec.status_code is not None:
            st = f"{rec.status_code} {rec.reason or ''}".strip()
            rtt = f"{rec.rtt_ms:.2f}ms" if rec.rtt_ms is not None else "-"
            print(f"  [#{rec.seq:<3}] {rec.method} {st:<16} {rtt:>9} | {rec.resp_size} B | {rec.url}")
            if rec.resp_body:
                body_preview = rec.resp_body.strip()
                if len(body_preview) > 2000:
                    body_preview = body_preview[:2000] + "\n... (truncated)"
                print(body_preview)
        else:
            print(f"  [#{rec.seq:<3}] ERR  {rec.error or 'Request failed'}")

    try:
        records = poll_rest_api(
            url=args.rest,
            method=args.rest_method,
            headers=headers,
            body=args.rest_body,
            auth_type=args.rest_auth,
            auth_token=args.rest_token,
            auth_user=args.rest_user,
            auth_pass=args.rest_pass,
            api_key_header=args.rest_apikey_header,
            timeout=max(args.timeout, 0.5),
            verify_tls=args.rest_verify_tls,
            count=args.rest_count,
            interval=args.rest_interval,
            on_record=_on_rec,
            cancel_event=cancel_ev,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        cancel_ev.set()
        print("\nREST polling stopped by user.")
        records = []

    if args.json:
        export_rest_history_json(records, args.json)
        print(f"\nSaved JSON -> {args.json}")
    if args.csv:
        export_rest_history_csv(records, args.csv)
        print(f"Saved CSV -> {args.csv}")
    if args.md:
        export_rest_history_markdown(records, args.md)
        print(f"Saved Markdown -> {args.md}")

    return 0 if any(r.ok for r in records) or not records else 1


def run_rest_mock_cli(args: argparse.Namespace) -> int:
    def _on_req(entry: RestServerLogEntry) -> None:
        ts = entry.timestamp.split("T")[-1][:8] if "T" in entry.timestamp else entry.timestamp[:8]
        print(
            f"  [#{entry.seq:<4} {ts}] {entry.client_ip:<15} {entry.method:<7} "
            f"{entry.path:<26} -> {entry.status_code} ({entry.resp_size} B)"
        )

    try:
        srv = MockRestServer(
            bind_ip=args.rest_mock,
            port=args.rest_port,
            endpoint_path=args.rest_path,
            allow_any_path=not args.rest_strict_path,
            status_code=args.rest_status,
            response_template=args.rest_template,
            pattern=args.rest_pattern,
            min_val=args.rest_min,
            max_val=args.rest_max,
            delay_ms=args.rest_delay_ms,
            cors_enabled=not args.rest_no_cors,
            on_request=_on_req,
        )
        srv.start()
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    host, bound_port = srv.bound_address
    print()
    print(f"=== {__app_name__} v{__version__} | Mock REST API Server ===")
    print(
        f"  Listening : http://{host}:{bound_port}{srv.endpoint_path} "
        f"({'ANY path' if srv.allow_any_path else 'STRICT path'})"
    )
    if host == "0.0.0.0":
        lan_ips = [i.ip for i in detect_local_interfaces() if not i.is_loopback]
        if lan_ips:
            print(f"  LAN Reach : {', '.join(f'http://{ip}:{bound_port}{srv.endpoint_path}' for ip in lan_ips[:3])}")
    print(
        f"  Config    : status={srv.status_code} | pattern={srv.pattern} | "
        f"delay={srv.delay_ms}ms | CORS={'ON' if srv.cors_enabled else 'OFF'}"
    )
    print("  Press Ctrl+C to stop...")
    print()

    try:
        while srv.is_running:
            time.sleep(0.25)
    except KeyboardInterrupt:
        print("\nStopping Mock REST Server...")
    finally:
        logs = srv.get_logs(500)
        srv.stop()

    if args.json:
        export_rest_server_logs_json(logs, args.json)
        print(f"Saved JSON -> {args.json}")
    if args.csv:
        export_rest_server_logs_csv(logs, args.csv)
        print(f"Saved CSV -> {args.csv}")
    if args.md:
        export_rest_server_logs_markdown(logs, args.md)
        print(f"Saved Markdown -> {args.md}")
    return 0


def run_ws_sim_cli(args: argparse.Namespace) -> int:
    def _on_msg(m: WsMessage) -> None:
        ts = m.timestamp.split("T")[-1][:8] if "T" in m.timestamp else m.timestamp[:8]
        cid = m.client_id or "-"
        print(f"  [#{m.seq:<4} {ts}] {m.direction:<3} {cid:<12} | {m.payload_text}")

    def _on_cli(ev: str, cid: str) -> None:
        print(f"  [CLIENT {ev.upper()}] {cid}")

    try:
        srv = WebSocketSimServer(
            bind_ip=args.ws_sim,
            port=args.ws_port,
            path=args.ws_path,
            accept_any_path=not args.ws_strict_path,
            reply_mode=args.ws_reply,
            pattern=args.ws_pattern,
            payload_template=args.ws_template,
            min_val=args.ws_min,
            max_val=args.ws_max,
            interval_sec=args.ws_interval,
            auto_push=args.ws_auto_push,
            certfile=args.ws_cert,
            keyfile=args.ws_key,
            on_message=_on_msg,
            on_client_change=_on_cli,
        )
        srv.start()
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    host, bound_port = srv.bound_address
    scheme = "wss" if srv.use_tls else "ws"
    print()
    print(f"=== {__app_name__} v{__version__} | WebSocket Server Simulator ===")
    print(
        f"  Listening : {scheme}://{host}:{bound_port}{srv.path} "
        f"({'ANY path' if srv.accept_any_path else 'STRICT path'})"
    )
    if host == "0.0.0.0":
        lan_ips = [i.ip for i in detect_local_interfaces() if not i.is_loopback]
        if lan_ips:
            print(f"  LAN Reach : {', '.join(f'{scheme}://{ip}:{bound_port}{srv.path}' for ip in lan_ips[:3])}")
    print(
        f"  Config    : reply={srv.reply_mode} | auto_push={'ON' if srv.auto_push else 'OFF'} | "
        f"pattern={srv.pattern} | interval={srv.interval_sec}s"
    )
    print("  Press Ctrl+C to stop...")
    print()

    try:
        while srv.is_running:
            time.sleep(0.25)
    except KeyboardInterrupt:
        print("\nStopping WebSocket Server Simulator...")
    finally:
        msgs = srv.get_messages(500)
        srv.stop()

    if args.json:
        export_ws_messages_json(msgs, args.json)
        print(f"Saved JSON -> {args.json}")
    if args.csv:
        export_ws_messages_csv(msgs, args.csv)
        print(f"Saved CSV -> {args.csv}")
    if args.md:
        export_ws_messages_markdown(msgs, args.md)
        print(f"Saved Markdown -> {args.md}")
    return 0


def run_ws_client_cli(args: argparse.Namespace) -> int:
    try:
        headers = _merge_header_args(args.ws_header)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    max_cnt = max(0, args.ws_count)
    done_ev = threading.Event()
    rx_seen = [0]

    def _on_msg(m: WsMessage) -> None:
        ts = m.timestamp.split("T")[-1][:8] if "T" in m.timestamp else m.timestamp[:8]
        print(f"  [#{m.seq:<4} {ts}] {m.direction:<3} ({m.payload_len} B) | {m.payload_text}")
        if m.direction == "RX":
            rx_seen[0] += 1
            if max_cnt > 0 and rx_seen[0] >= max_cnt:
                done_ev.set()

    try:
        client = WebSocketClient(
            url=args.ws_client,
            headers=headers,
            verify_tls=args.ws_verify_tls,
            timeout=max(args.timeout, 2.0),
            on_message=_on_msg,
        )
        client.connect()
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print()
    print(f"=== {__app_name__} v{__version__} | WebSocket Client | {client.url} ===")
    print(f"  Verify TLS: {'ON' if args.ws_verify_tls else 'OFF'} | RX limit: {max_cnt or 'continuous'}")
    print("  Press Ctrl+C to disconnect...")
    print()

    try:
        if args.ws_send is not None:
            client.send_text(args.ws_send)
        while client.is_connected and not done_ev.is_set():
            done_ev.wait(0.2)
    except KeyboardInterrupt:
        print("\nDisconnecting WebSocket client...")
    finally:
        msgs = client.get_messages(500)
        client.close()

    if args.json:
        export_ws_messages_json(msgs, args.json)
        print(f"Saved JSON -> {args.json}")
    if args.csv:
        export_ws_messages_csv(msgs, args.csv)
        print(f"Saved CSV -> {args.csv}")
    if args.md:
        export_ws_messages_markdown(msgs, args.md)
        print(f"Saved Markdown -> {args.md}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_ifaces:
        print_interfaces()
        return 0

    if args.list_com:
        print_com_ports()
        return 0

    if args.ping:
        return run_ping_cli(args)

    modbus_modes = [
        bool(args.modbus_tcp),
        bool(args.modbus_rtu),
        bool(args.modbus_scan_tcp),
        bool(args.modbus_scan_rtu),
        args.modbus_sim_tcp is not None,
        bool(args.modbus_sim_rtu),
    ]
    if sum(modbus_modes) > 1:
        print("Error: Specify only one Modbus mode (--modbus-tcp/rtu, --modbus-scan-tcp/rtu, or --modbus-sim-tcp/rtu).", file=sys.stderr)
        return 2

    if args.modbus_tcp or args.modbus_rtu:
        return run_modbus_cli(args)

    if args.modbus_scan_tcp or args.modbus_scan_rtu:
        return run_modbus_scan_cli(args)

    if args.modbus_sim_tcp is not None or args.modbus_sim_rtu:
        return run_modbus_sim_cli(args)

    mqtt_modes = [
        bool(args.mqtt_scan),
        bool(args.mqtt_sub),
        bool(args.mqtt_pub),
        args.mqtt_broker is not None,
    ]
    if sum(mqtt_modes) > 1:
        print("Error: Specify only one MQTT mode (--mqtt-scan, --mqtt-sub, --mqtt-pub, or --mqtt-broker).", file=sys.stderr)
        return 2

    if args.mqtt_scan:
        return run_mqtt_scan_cli(args)

    if args.mqtt_sub:
        return run_mqtt_sub_cli(args)

    if args.mqtt_pub:
        return run_mqtt_pub_cli(args)

    if args.mqtt_broker is not None:
        return run_mqtt_broker_cli(args)

    rest_modes = [
        bool(args.rest),
        args.rest_mock is not None,
    ]
    if sum(rest_modes) > 1:
        print("Error: Specify only one REST mode (--rest or --rest-mock).", file=sys.stderr)
        return 2

    if args.rest:
        return run_rest_client_cli(args)

    if args.rest_mock is not None:
        return run_rest_mock_cli(args)

    ws_modes = [
        args.ws_sim is not None,
        bool(args.ws_client),
    ]
    if sum(ws_modes) > 1:
        print("Error: Specify only one WebSocket mode (--ws-sim or --ws-client).", file=sys.stderr)
        return 2

    if args.ws_sim is not None:
        return run_ws_sim_cli(args)

    if args.ws_client:
        return run_ws_client_cli(args)

    if args.trend_csv:
        try:
            session = load_trend_from_csv(args.trend_csv)
            session.style = args.trend_style
        except (ValueError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        use_cli_trend = args.cli or not (sys.stdin.isatty() and sys.stdout.isatty())
        if use_cli_trend and not args.tui:
            print()
            print(f"=== {__app_name__} v{__version__} | {session.title} | Samples: {session.total_samples} ===")
            print()
            chart_lines = render_trend_chart(session, width=100, height=16)
            for ln in chart_lines:
                print(ln if sys.stdout.isatty() else strip_ansi(ln))
            print()
            print(f"{'CHANNEL':<30} {'LAST':>10} {'MIN':>10} {'AVG':>10} {'MAX':>10} {'PTS':>7}")
            print("-" * 82)
            for ch in session.get_channels():
                lv, mn, av, mx = ch.stats(0)
                print(
                    f"{ch.name[:29]:<30} "
                    f"{(f'{lv:.2f}' if lv is not None else '-'):>10} "
                    f"{(f'{mn:.2f}' if mn is not None else '-'):>10} "
                    f"{(f'{av:.2f}' if av is not None else '-'):>10} "
                    f"{(f'{mx:.2f}' if mx is not None else '-'):>10} "
                    f"{ch.sample_count:>7}"
                )
            return 0

        tui = ScannerTUI(
            initial_target=None,
            initial_profile=args.profile,
            timeout=args.timeout,
            workers=args.workers,
            do_snmp=args.snmp,
            initial_trend_csv=args.trend_csv,
        )
        if tui.trend_session is not None:
            tui.trend_session.style = args.trend_style
        tui.run()
        return 0

    if args.scan_ifaces:
        adapters = scan_network_interfaces(include_loopback=True, include_down=True)
        print_adapter_status_report(adapters)
        if args.json:
            export_interfaces_json(adapters, args.json)
            print(f"\nSaved JSON -> {args.json}")
        if args.md:
            export_interfaces_markdown(adapters, args.md)
            print(f"Saved Markdown -> {args.md}")
        return 0

    if args.scan_usb:
        usb_res = scan_usb_ports(include_hubs=not args.no_hubs)
        print_usb_report(usb_res)
        if args.json:
            export_usb_json(usb_res, args.json)
            print(f"\nSaved JSON -> {args.json}")
        if args.md:
            export_usb_markdown(usb_res, args.md)
            print(f"Saved Markdown -> {args.md}")
        return 0

    custom_ports: Optional[List[int]] = None
    if args.ports:
        try:
            custom_ports = parse_ports_spec(args.ports)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    has_export_flag = bool(args.json or args.csv or args.md)
    use_cli = args.cli or (has_export_flag and not args.tui) or not (sys.stdin.isatty() and sys.stdout.isatty())

    if use_cli and not args.tui:
        return run_cli(args)

    tui = ScannerTUI(
        initial_target=args.target,
        initial_profile=args.profile,
        custom_ports=custom_ports,
        timeout=args.timeout,
        workers=args.workers,
        do_snmp=args.snmp,
    )
    tui.run()
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
