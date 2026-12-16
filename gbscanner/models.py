"""Data models for GBScanner."""

from __future__ import annotations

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
        data = asdict(self)
        data["is_up"] = self.is_up
        return data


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
    protocol_version: str = "3.1.1"
    capabilities: Dict[str, Any] = field(default_factory=dict)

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
    protocol_version: str = "3.1.1"
    properties: Dict[str, Any] = field(default_factory=dict)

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
    protocol_version: str = "3.1.1"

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
class BacnetDeviceEntry:
    """Discovered BACnet/IP controller (I-Am + optional device metadata)."""

    ip: str
    port: int = 47808
    device_id: int = 0
    max_apdu: int = 1476
    segmentation: int = 3
    vendor_id: int = 0
    vendor_name: str = ""
    object_name: str = ""
    model_name: str = ""
    firmware: str = ""
    rtt_ms: Optional[float] = None

    @property
    def target(self) -> str:
        return f"{self.ip}:{self.port}"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["target"] = self.target
        return d


@dataclass
class BacnetScanResult:
    """Aggregated result of BACnet/IP Who-Is discovery."""

    target: str
    port: int = 47808
    low_limit: Optional[int] = None
    high_limit: Optional[int] = None
    elapsed_sec: float = 0.0
    scanned_at: Optional[str] = None
    devices: List[BacnetDeviceEntry] = field(default_factory=list)

    @property
    def online_count(self) -> int:
        return len(self.devices)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "port": self.port,
            "low_limit": self.low_limit,
            "high_limit": self.high_limit,
            "online_count": self.online_count,
            "elapsed_sec": round(self.elapsed_sec, 3),
            "scanned_at": self.scanned_at,
            "devices": [d.to_dict() for d in self.devices],
        }


@dataclass
class BacnetObjectPoint:
    """Single BACnet object/point discovered on a device."""

    object_type: int
    object_type_name: str
    instance: int
    object_name: str = ""
    present_value: Any = None
    units: str = ""
    status_flags: str = ""

    @property
    def key(self) -> str:
        return f"{self.object_type_name}:{self.instance}"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["key"] = self.key
        return d


@dataclass
class BacnetPollSample:
    """Single BACnet/IP poll cycle across one or more points."""

    seq: int
    timestamp: str
    ok: bool
    rtt_ms: Optional[float] = None
    values: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class BacnetPollResult:
    """Aggregated BACnet/IP polling session."""

    ip: str
    port: int = 47808
    points_spec: str = ""
    count: int = 0
    interval_sec: float = 1.0
    samples: List[BacnetPollSample] = field(default_factory=list)

    @property
    def success_count(self) -> int:
        return sum(1 for s in self.samples if s.ok)

    @property
    def error_count(self) -> int:
        return sum(1 for s in self.samples if not s.ok)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "port": self.port,
            "points_spec": self.points_spec,
            "count": self.count,
            "interval_sec": self.interval_sec,
            "success_count": self.success_count,
            "error_count": self.error_count,
            "samples": [s.to_dict() for s in self.samples],
        }


@dataclass
class EipDeviceEntry:
    """Discovered EtherNet/IP (ODVA CIP) device via ListIdentity."""

    ip: str
    port: int = 44818
    vendor_id: int = 0
    vendor_name: str = ""
    device_type: int = 0
    device_type_name: str = ""
    product_code: int = 0
    revision: str = ""
    status: int = 0
    serial_hex: str = ""
    product_name: str = ""
    state: int = 0
    rtt_ms: Optional[float] = None

    @property
    def target(self) -> str:
        return f"{self.ip}:{self.port}"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["target"] = self.target
        return d


@dataclass
class EipScanResult:
    """Aggregated result of EtherNet/IP ListIdentity discovery."""

    target: str
    port: int = 44818
    elapsed_sec: float = 0.0
    scanned_at: Optional[str] = None
    devices: List[EipDeviceEntry] = field(default_factory=list)

    @property
    def online_count(self) -> int:
        return len(self.devices)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "port": self.port,
            "online_count": self.online_count,
            "elapsed_sec": round(self.elapsed_sec, 3),
            "scanned_at": self.scanned_at,
            "devices": [d.to_dict() for d in self.devices],
        }


@dataclass
class EipPollSample:
    """Single EtherNet/IP poll cycle across tags or CIP attributes."""

    seq: int
    timestamp: str
    ok: bool
    rtt_ms: Optional[float] = None
    values: Dict[str, Any] = field(default_factory=dict)
    raw_hex: Dict[str, str] = field(default_factory=dict)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class EipPollResult:
    """Aggregated EtherNet/IP tag/CIP polling session."""

    ip: str
    port: int = 44818
    mode: str = "tag"  # "tag" or "cip"
    target_spec: str = ""
    count: int = 0
    interval_sec: float = 1.0
    samples: List[EipPollSample] = field(default_factory=list)

    @property
    def success_count(self) -> int:
        return sum(1 for s in self.samples if s.ok)

    @property
    def error_count(self) -> int:
        return sum(1 for s in self.samples if not s.ok)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "port": self.port,
            "mode": self.mode,
            "target_spec": self.target_spec,
            "count": self.count,
            "interval_sec": self.interval_sec,
            "success_count": self.success_count,
            "error_count": self.error_count,
            "samples": [s.to_dict() for s in self.samples],
        }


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
