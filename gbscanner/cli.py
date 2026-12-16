"""CLI entry point and non-interactive detailed output renderers for GBScanner."""

from __future__ import annotations

import argparse
import sys
import threading
import time
from typing import Any, Dict, List, Optional

from . import __app_name__, __version__
from .bacnet import (
    BACNET_DEFAULT_PORT,
    BACNET_SIM_PATTERNS,
    BacnetSimDevice,
    bacnet_parse_object_ref,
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
    parse_register_assignments,
    poll_modbus_rtu,
    poll_modbus_tcp,
    scan_modbus_rtu_slaves,
    scan_modbus_tcp_slaves,
    to_signed_16,
)
from .models import (
    HostNode,
    ModbusPollResult,
    ModbusPollSample,
    ModbusSlaveEntry,
    ModbusSlaveLogEntry,
    ModbusSlaveScanProgress,
    ModbusSlaveScanResult,
    MqttBrokerEntry,
    MqttBrokerScanResult,
    MqttMessage,
    MqttScanProgress,
    NetworkAdapterStatus,
    PingResult,
    PingSample,
    RestCallRecord,
    RestServerLogEntry,
    ScanConfig,
    ScanProgress,
    UsbScanResult,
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
from .probes import export_ping_csv, export_ping_json, export_ping_markdown, run_ping_session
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
    parse_rest_headers_spec,
    poll_rest_api,
)
from .scanner import IPScanner, export_csv, export_json, export_markdown
from .targets import PORT_PRESETS, detect_local_interfaces, parse_ports_spec, parse_target_spec
from .trend import TREND_STYLES, load_trend_from_csv, render_trend_chart
from .tui import ScannerTUI, strip_ansi
from .usb import export_usb_json, export_usb_markdown, scan_usb_ports
from .web_server import GBScannerWebServer
from .websocket import (
    WS_REPLY_MODES,
    WS_SIM_PATTERNS,
    WebSocketClient,
    WebSocketSimServer,
    export_ws_messages_csv,
    export_ws_messages_json,
    export_ws_messages_markdown,
)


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
    p.add_argument("--mqtt-version", choices=list(MQTT_VERSIONS), default="auto", help="MQTT protocol version: auto (5.0 -> 3.1.1), 5.0, or 3.1.1")
    p.add_argument("--mqtt-content-type", default="", help="MQTT 5.0 Content-Type property for publish (e.g. application/json)")
    p.add_argument("--mqtt-msg-expiry", type=int, default=0, help="MQTT 5.0 Message Expiry Interval in seconds (default: 0)")
    p.add_argument("--mqtt-user-prop", default="", help="MQTT 5.0 User Properties as 'key=val, key2=val2'")
    p.add_argument("--bacnet-scan", nargs="?", const="255.255.255.255", metavar="TARGET", help="Discover BACnet/IP devices via Who-Is (default: 255.255.255.255)")
    p.add_argument("--bacnet-poll", metavar="IP", help="Poll BACnet/IP points present-value from device IP")
    p.add_argument("--bacnet-write", metavar="IP", help="WriteProperty to BACnet/IP device IP (use --bacnet-point & --bacnet-value)")
    p.add_argument("--bacnet-sim", nargs="?", const="0.0.0.0", metavar="BIND_IP", help="Run BACnet/IP virtual HVAC/BMS controller simulator")
    p.add_argument("--bacnet-port", type=int, default=BACNET_DEFAULT_PORT, help=f"BACnet/IP UDP port (default: {BACNET_DEFAULT_PORT})")
    p.add_argument("--bacnet-id", type=int, default=1234, help="BACnet Simulator Device Instance ID (default: 1234)")
    p.add_argument("--bacnet-name", default="GBScanner-HVAC-Sim", help="BACnet Simulator Device Name")
    p.add_argument("--bacnet-low", type=int, default=None, help="Optional Who-Is low device instance limit")
    p.add_argument("--bacnet-high", type=int, default=None, help="Optional Who-Is high device instance limit")
    p.add_argument("--bacnet-points", default="AI:0, AI:1, AV:0, BI:0", help="Comma-separated BACnet points (e.g. AI:0, AV:0, BI:0)")
    p.add_argument("--bacnet-point", default="AV:0", help="Target BACnet point for --bacnet-write (e.g. AV:0)")
    p.add_argument("--bacnet-value", default="21.0", help="Value for --bacnet-write (use 'null' to relinquish)")
    p.add_argument("--bacnet-priority", type=int, default=None, help="Optional BACnet WriteProperty priority (1..16)")
    p.add_argument("--bacnet-pattern", choices=list(BACNET_SIM_PATTERNS), default="sine", help="BACnet Simulator waveform pattern")
    p.add_argument("--bacnet-count", type=int, default=5, help="Poll cycles for --bacnet-poll (0 = continuous, default: 5)")
    p.add_argument("--bacnet-interval", type=float, default=1.0, help="Seconds between --bacnet-poll cycles")
    p.add_argument("--eip-scan", nargs="?", const="255.255.255.255", metavar="TARGET", help="Discover EtherNet/IP devices via UDP ListIdentity")
    p.add_argument("--eip-poll", metavar="IP", help="Poll EtherNet/IP tags or CIP attributes from PLC IP")
    p.add_argument("--eip-write", metavar="IP", help="WriteTag to EtherNet/IP PLC IP (use --eip-tag & --eip-value)")
    p.add_argument("--eip-sim", nargs="?", const="0.0.0.0", metavar="BIND_IP", help="Run EtherNet/IP dual UDP+TCP virtual PLC simulator")
    p.add_argument("--eip-port", type=int, default=EIP_DEFAULT_PORT, help=f"EtherNet/IP TCP/UDP port (default: {EIP_DEFAULT_PORT})")
    p.add_argument("--eip-mode", choices=["tag", "cip"], default="tag", help="EtherNet/IP poll mode: tag or cip (default: tag)")
    p.add_argument("--eip-targets", default="Temp_C, Pressure_Bar, Speed_RPM, Setpoint", help="Comma-separated Logix tag names or CIP paths (class/inst/attr)")
    p.add_argument("--eip-slot", type=int, default=None, help="Optional ControlLogix backplane CPU slot")
    p.add_argument("--eip-tag", default="Setpoint", help="Tag name for --eip-write")
    p.add_argument("--eip-value", default="50.0", help="Value for --eip-write")
    p.add_argument("--eip-dtype", choices=list(CIP_TYPE_CODES.keys()), default="REAL", help="CIP data type for --eip-write (default: REAL)")
    p.add_argument("--eip-name", default="GBScanner-EIP-Sim", help="EtherNet/IP Simulator Product Name")
    p.add_argument("--eip-pattern", choices=list(EIP_SIM_PATTERNS), default="sine", help="EtherNet/IP Simulator waveform pattern")
    p.add_argument("--eip-count", type=int, default=5, help="Poll cycles for --eip-poll (0 = continuous, default: 5)")
    p.add_argument("--eip-interval", type=float, default=1.0, help="Seconds between --eip-poll cycles")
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
    p.add_argument(
        "--web",
        nargs="?",
        const="127.0.0.1",
        metavar="BIND_IP",
        help="Launch the Web UI server in browser (default: 127.0.0.1; use 0.0.0.0 for LAN access)",
    )
    p.add_argument("--web-port", type=int, default=8888, help="Web UI HTTP port (default: 8888)")
    p.add_argument("--web-open", action="store_true", help="Automatically open the Web UI URL in the default browser")
    p.add_argument("--lang", choices=["en", "vi"], default="en", help="UI language for TUI and Web UI: en or vi (default: en)")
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
        print(f"  [ONLINE] {b.target:<26} v{b.protocol_version:<5} {b.auth_status.upper():<14} RTT={rtt_s:>8} | {info}")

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
            version=args.mqtt_version,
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
            version=args.mqtt_version,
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
            version=args.mqtt_version,
            content_type=args.mqtt_content_type,
            message_expiry=args.mqtt_msg_expiry,
            user_properties=parse_mqtt_user_props(args.mqtt_user_prop),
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


def run_bacnet_scan_cli(args: argparse.Namespace) -> int:
    print(f"\n=== {__app_name__} v{__version__} | BACnet/IP Discovery ({args.bacnet_scan}:{args.bacnet_port}) ===")
    res = discover_bacnet_devices(
        target=args.bacnet_scan,
        port=args.bacnet_port,
        timeout_sec=max(args.timeout, 1.0),
        low_limit=args.bacnet_low,
        high_limit=args.bacnet_high,
        enrich=True,
    )
    if not res.devices:
        print("No BACnet/IP devices replied.")
    else:
        print(f"{'DEV ID':<8} {'IP:PORT':<22} {'NAME':<22} {'VENDOR':<26} {'MODEL':<18} {'RTT'}")
        print("-" * 106)
        for d in res.devices:
            print(f"{d.device_id:<8} {d.target:<22} {(d.object_name or '-')[:21]:<22} {d.vendor_name[:25]:<26} {(d.model_name or '-')[:17]:<18} {d.rtt_ms or '-'}ms")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(export_bacnet_scan_json(res))
        print(f"Saved JSON -> {args.json}")
    if args.csv:
        with open(args.csv, "w", encoding="utf-8") as fh:
            fh.write(export_bacnet_scan_csv(res))
        print(f"Saved CSV -> {args.csv}")
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(export_bacnet_scan_markdown(res))
        print(f"Saved Markdown -> {args.md}")
    return 0


def run_bacnet_poll_cli(args: argparse.Namespace) -> int:
    print(f"\n=== {__app_name__} v{__version__} | BACnet/IP Poller ({args.bacnet_poll}:{args.bacnet_port}) ===")
    print(f"  Points: {args.bacnet_points} | Cycles: {args.bacnet_count or 'continuous'} | Interval: {args.bacnet_interval}s\n")

    def _on_s(s: Any) -> None:
        vals = ", ".join(f"{k}={v}" for k, v in s.values.items()) if s.values else (s.error or "-")
        print(f"  [#{s.seq:<4} {s.timestamp}] {'OK ' if s.ok else 'ERR'} ({s.rtt_ms or 0:.1f}ms) {vals}")

    try:
        res = poll_bacnet_points(
            ip=args.bacnet_poll,
            points_spec=args.bacnet_points,
            port=args.bacnet_port,
            interval_sec=args.bacnet_interval,
            count=args.bacnet_count,
            timeout_sec=max(args.timeout, 1.0),
            on_sample=_on_s,
        )
    except KeyboardInterrupt:
        return 0
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(export_bacnet_poll_json(res))
    if args.csv:
        with open(args.csv, "w", encoding="utf-8") as fh:
            fh.write(export_bacnet_poll_csv(res))
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(export_bacnet_poll_markdown(res))
    return 0


def run_bacnet_write_cli(args: argparse.Namespace) -> int:
    try:
        ot, inst = bacnet_parse_object_ref(args.bacnet_point)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    ok, err, rtt = bacnet_write_property(
        args.bacnet_write, ot, inst, args.bacnet_value, priority=args.bacnet_priority, port=args.bacnet_port, timeout_sec=max(args.timeout, 1.0)
    )
    if ok:
        print(f"BACnet WriteProperty OK: {args.bacnet_point}={args.bacnet_value} (prio={args.bacnet_priority or 'default'}, {rtt:.1f}ms)")
        return 0
    print(f"BACnet WriteProperty FAILED: {err}", file=sys.stderr)
    return 1


def run_bacnet_sim_cli(args: argparse.Namespace) -> int:
    sim = BacnetSimDevice(
        bind_host=args.bacnet_sim,
        port=args.bacnet_port,
        device_id=args.bacnet_id,
        device_name=args.bacnet_name,
        pattern=args.bacnet_pattern,
    )
    sim.start()
    print(f"\n=== {__app_name__} v{__version__} | BACnet/IP Simulator ===")
    print(f"  Listening : UDP {sim.bind_host}:{sim.bound_port} | Device ID: {sim.device_id} ({sim.device_name}) | Pattern: {sim.pattern}")
    print("  Press Ctrl+C to stop...")
    try:
        while sim.is_running:
            time.sleep(0.25)
    except KeyboardInterrupt:
        print("\nStopping BACnet/IP Simulator...")
    finally:
        sim.stop()
    return 0


def run_eip_scan_cli(args: argparse.Namespace) -> int:
    print(f"\n=== {__app_name__} v{__version__} | EtherNet/IP ListIdentity ({args.eip_scan}:{args.eip_port}) ===")
    res = discover_eip_devices(target=args.eip_scan, port=args.eip_port, timeout_sec=max(args.timeout, 1.0))
    if not res.devices:
        print("No EtherNet/IP devices replied.")
    else:
        print(f"{'IP:PORT':<22} {'PRODUCT':<22} {'VENDOR':<28} {'REV':<6} {'SERIAL':<12} {'RTT'}")
        print("-" * 100)
        for d in res.devices:
            print(f"{d.target:<22} {(d.product_name or '-')[:21]:<22} {d.vendor_name[:27]:<28} {d.revision:<6} {d.serial_hex:<12} {d.rtt_ms or '-'}ms")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(export_eip_scan_json(res))
        print(f"Saved JSON -> {args.json}")
    if args.csv:
        with open(args.csv, "w", encoding="utf-8") as fh:
            fh.write(export_eip_scan_csv(res))
        print(f"Saved CSV -> {args.csv}")
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(export_eip_scan_markdown(res))
        print(f"Saved Markdown -> {args.md}")
    return 0


def run_eip_poll_cli(args: argparse.Namespace) -> int:
    print(f"\n=== {__app_name__} v{__version__} | EtherNet/IP Poller ({args.eip_poll}:{args.eip_port} mode={args.eip_mode}) ===")
    print(f"  Targets: {args.eip_targets} | Cycles: {args.eip_count or 'continuous'} | Interval: {args.eip_interval}s\n")

    def _on_s(s: Any) -> None:
        vals = ", ".join(f"{k}={v}" for k, v in s.values.items()) if s.values else (s.error or "-")
        print(f"  [#{s.seq:<4} {s.timestamp}] {'OK ' if s.ok else 'ERR'} ({s.rtt_ms or 0:.1f}ms) {vals}")

    try:
        res = poll_eip_targets(
            ip=args.eip_poll,
            target_spec=args.eip_targets,
            mode=args.eip_mode,
            port=args.eip_port,
            interval_sec=args.eip_interval,
            count=args.eip_count,
            timeout_sec=max(args.timeout, 1.5),
            slot=args.eip_slot,
            on_sample=_on_s,
        )
    except KeyboardInterrupt:
        return 0
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(export_eip_poll_json(res))
    if args.csv:
        with open(args.csv, "w", encoding="utf-8") as fh:
            fh.write(export_eip_poll_csv(res))
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(export_eip_poll_markdown(res))
    return 0


def run_eip_write_cli(args: argparse.Namespace) -> int:
    try:
        with EipClient(args.eip_write, port=args.eip_port, timeout_sec=max(args.timeout, 1.5), slot=args.eip_slot) as cli:
            ok, err = cli.write_tag(args.eip_tag, args.eip_value, args.eip_dtype)
    except Exception as exc:
        print(f"EtherNet/IP WriteTag FAILED: {exc}", file=sys.stderr)
        return 1
    if ok:
        print(f"EtherNet/IP WriteTag OK: {args.eip_tag}={args.eip_value} ({args.eip_dtype})")
        return 0
    print(f"EtherNet/IP WriteTag FAILED: {err}", file=sys.stderr)
    return 1


def run_eip_sim_cli(args: argparse.Namespace) -> int:
    sim = EipSimDevice(
        bind_host=args.eip_sim,
        port=args.eip_port,
        product_name=args.eip_name,
        pattern=args.eip_pattern,
    )
    sim.start()
    print(f"\n=== {__app_name__} v{__version__} | EtherNet/IP PLC Simulator ===")
    print(f"  Listening : TCP+UDP {sim.bind_host}:{sim.bound_port} | Product: {sim.product_name} | Pattern: {sim.pattern}")
    print("  Press Ctrl+C to stop...")
    try:
        while sim.is_running:
            time.sleep(0.25)
    except KeyboardInterrupt:
        print("\nStopping EtherNet/IP Simulator...")
    finally:
        sim.stop()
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

    if args.bacnet_scan is not None:
        return run_bacnet_scan_cli(args)

    if args.bacnet_poll:
        return run_bacnet_poll_cli(args)

    if args.bacnet_write:
        return run_bacnet_write_cli(args)

    if args.bacnet_sim is not None:
        return run_bacnet_sim_cli(args)

    if args.eip_scan is not None:
        return run_eip_scan_cli(args)

    if args.eip_poll:
        return run_eip_poll_cli(args)

    if args.eip_write:
        return run_eip_write_cli(args)

    if args.eip_sim is not None:
        return run_eip_sim_cli(args)

    if args.web is not None:
        try:
            web_srv = GBScannerWebServer(
                bind_ip=args.web,
                port=args.web_port,
                lang=args.lang,
            )
            web_srv.start()
        except (ValueError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        host, bound_port = web_srv.bound_address
        local_url = f"http://{'127.0.0.1' if host == '0.0.0.0' else host}:{bound_port}"
        print()
        print(f"=== {__app_name__} v{__version__} | Web UI Server ({args.lang.upper()}) ===")
        print(f"  Local URL : {local_url}")
        if host == "0.0.0.0":
            lan_ips = [i.ip for i in detect_local_interfaces() if not i.is_loopback]
            if lan_ips:
                print(f"  LAN URLs  : {', '.join(f'http://{ip}:{bound_port}' for ip in lan_ips[:4])}")
        print("  Press Ctrl+C to stop...")
        print()

        if args.web_open:
            try:
                import webbrowser

                webbrowser.open(local_url)
            except Exception:
                pass

        try:
            while web_srv.is_running:
                time.sleep(0.25)
        except KeyboardInterrupt:
            print("\nStopping GBScanner Web UI Server...")
        finally:
            web_srv.stop()
        return 0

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
            lang=args.lang,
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
        lang=args.lang,
    )
    tui.run()
    return 0
