"""Unit and integration tests for GBScanner."""

from __future__ import annotations

import csv
import http.server
import json
import os
import queue
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from gbscanner import __app_name__
from gbscanner.cli import build_parser
from gbscanner.interfaces import (
    _parse_linux_ip_json,
    _parse_macos_hardware_ports,
    _parse_macos_ifconfig,
    _parse_proc_net_dev,
    _parse_windows_ipconfig_all,
    export_interfaces_json,
    export_interfaces_markdown,
    format_bytes,
    scan_network_interfaces,
)
from gbscanner.modbus import (
    ModbusDataStore,
    ModbusRtuSlaveServer,
    ModbusTcpSlaveServer,
    ModbusValueGenerator,
    build_rtu_adu,
    build_tcp_adu,
    export_modbus_csv,
    export_modbus_json,
    export_modbus_markdown,
    export_modbus_scan_csv,
    export_modbus_scan_json,
    export_modbus_scan_markdown,
    list_serial_ports,
    modbus_crc16,
    parse_ip_port,
    parse_register_assignments,
    parse_unit_ids_spec,
    poll_modbus_rtu,
    poll_modbus_tcp,
    scan_modbus_rtu_slaves,
    scan_modbus_tcp_slaves,
    to_signed_16,
    verify_rtu_adu,
)
from gbscanner.models import HostNode, ModbusPollSample, PortResult, ScanConfig, SnmpInfo
from gbscanner.mqtt import (
    MiniMqttBroker,
    MqttAutoPublisher,
    MqttClient,
    export_mqtt_messages_csv,
    export_mqtt_messages_json,
    export_mqtt_messages_markdown,
    export_mqtt_scan_csv,
    export_mqtt_scan_json,
    export_mqtt_scan_markdown,
    mqtt_build_connect,
    mqtt_build_publish,
    mqtt_encode_remaining_length,
    mqtt_parse_connect,
    mqtt_parse_publish,
    mqtt_topic_matches,
    scan_mqtt_brokers,
)
from gbscanner.oui import is_locally_administered_mac, lookup_vendor, normalize_mac
from gbscanner.probes import (
    _ber_tlv,
    _build_snmp_get,
    _decode_dns_name,
    _encode_dns_name,
    _extract_snmp_octet_string,
    _parse_ping_output,
    export_ping_csv,
    export_ping_json,
    export_ping_markdown,
    probe_tcp_port,
    resolve_ping_target,
    run_ping_session,
)
from gbscanner.rest_api import (
    MockRestServer,
    export_rest_history_csv,
    export_rest_history_json,
    export_rest_history_markdown,
    export_rest_server_logs_csv,
    export_rest_server_logs_json,
    export_rest_server_logs_markdown,
    parse_rest_headers_spec,
    poll_rest_api,
    send_rest_request,
)
from gbscanner.scanner import IPScanner, classify_host, collect_findings, export_csv, export_json, export_markdown
from gbscanner.targets import detect_local_interfaces, parse_ports_spec, parse_target_spec
from gbscanner.trend import (
    TrendSession,
    extract_numeric_fields,
    list_trend_csv_files,
    load_trend_from_csv,
    render_trend_chart,
)
from gbscanner.tui import ScannerTUI, _decode_posix_escape_seq, strip_ansi, visible_len
from gbscanner.usb import (
    _parse_lsusb_output,
    _parse_macos_system_profiler_usb,
    _parse_windows_usb_json,
    _parse_windows_wmic_csv,
    _scan_linux_usb_sysfs,
    export_usb_json,
    export_usb_markdown,
    scan_usb_ports,
)
from gbscanner.web_server import GBScannerWebServer
from gbscanner.websocket import (
    WebSocketClient,
    WebSocketSimServer,
    export_ws_messages_csv,
    export_ws_messages_json,
    export_ws_messages_markdown,
    ws_build_frame,
    ws_compute_accept_key,
)


class TestAppIdentity(unittest.TestCase):
    def test_app_name_is_gbscanner(self) -> None:
        self.assertEqual(__app_name__, "GBScanner")
        parser = build_parser()
        self.assertEqual(parser.prog, "gbscanner")


class TestTargetParsing(unittest.TestCase):
    def test_cidr_parsing(self) -> None:
        ips = parse_target_spec("192.168.10.0/30")
        self.assertEqual(ips, ["192.168.10.1", "192.168.10.2"])

    def test_shorthand_range(self) -> None:
        ips = parse_target_spec("10.0.0.5-8")
        self.assertEqual(ips, ["10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8"])

    def test_explicit_range_and_multi(self) -> None:
        ips = parse_target_spec("172.16.0.10-172.16.0.12, 172.16.0.1")
        self.assertEqual(ips, ["172.16.0.1", "172.16.0.10", "172.16.0.11", "172.16.0.12"])

    def test_invalid_range_rejected(self) -> None:
        with self.assertRaises(ValueError):
            parse_target_spec("192.168.1.20-10")
        with self.assertRaises(ValueError):
            parse_target_spec("10.0.0.0/8", max_hosts=100)

    def test_port_parsing(self) -> None:
        self.assertEqual(parse_ports_spec("22,80,8000-8002"), [22, 80, 8000, 8001, 8002])
        self.assertIn(443, parse_ports_spec("fast"))
        with self.assertRaises(ValueError):
            parse_ports_spec("99999")


class TestMacAndOui(unittest.TestCase):
    def test_mac_normalization_and_vendor(self) -> None:
        self.assertEqual(normalize_mac("b8-27-eb-11-22-33"), "B8:27:EB:11:22:33")
        self.assertIsNone(normalize_mac("00:00:00:00:00:00"))
        vendor, rand = lookup_vendor("B8:27:EB:01:02:03")
        self.assertEqual(vendor, "Raspberry Pi")
        self.assertFalse(rand)

    def test_randomized_mac_detection(self) -> None:
        self.assertTrue(is_locally_administered_mac("DE:AD:BE:EF:00:01"))
        self.assertFalse(is_locally_administered_mac("00:11:32:AA:BB:CC"))


class TestProtocolParsers(unittest.TestCase):
    def test_ping_parser_cross_platform(self) -> None:
        linux_out = "64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=1.42 ms"
        rtt, ttl = _parse_ping_output(linux_out)
        self.assertEqual(rtt, 1.42)
        self.assertEqual(ttl, 64)

        win_out = "Reply from 10.0.0.1: bytes=32 time<1ms TTL=128"
        rtt_w, ttl_w = _parse_ping_output(win_out)
        self.assertEqual(rtt_w, 0.5)
        self.assertEqual(ttl_w, 128)

    def test_dns_name_encode_decode(self) -> None:
        raw = _encode_dns_name("printer.local")
        decoded, end = _decode_dns_name(raw, 0)
        self.assertEqual(decoded, "printer.local")
        self.assertEqual(end, len(raw))

    def test_snmp_ber_roundtrip(self) -> None:
        pkt = _build_snmp_get("public", (1, 3, 6, 1, 2, 1, 1, 1, 0), 1)
        self.assertTrue(pkt.startswith(b"\x30"))
        vb = _ber_tlv(0x30, _ber_tlv(0x06, b"\x2b\x06") + _ber_tlv(0x04, b"Linux Router"))
        vbl = _ber_tlv(0x30, vb)
        pdu = _ber_tlv(0xA2, _ber_tlv(0x02, b"\x01") + _ber_tlv(0x02, b"\x00") + _ber_tlv(0x02, b"\x00") + vbl)
        resp = _ber_tlv(0x30, _ber_tlv(0x02, b"\x01") + _ber_tlv(0x04, b"public") + pdu)
        self.assertEqual(_extract_snmp_octet_string(resp), "Linux Router")


class TestNetworkInterfaceStatusScanner(unittest.TestCase):
    def test_format_bytes(self) -> None:
        self.assertEqual(format_bytes(None), "-")
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(2048), "2.00 KB")

    def test_parse_linux_ip_json_and_proc_net_dev(self) -> None:
        sample_json = json.dumps([
            {
                "ifname": "eth0",
                "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
                "mtu": 1500,
                "operstate": "UP",
                "address": "00:1b:21:aa:bb:cc",
                "addr_info": [
                    {"family": "inet", "local": "192.168.1.50", "prefixlen": 24},
                    {"family": "inet6", "local": "fe80::1", "prefixlen": 64},
                ],
                "stats64": {
                    "rx": {"bytes": 123456, "packets": 100, "errors": 0},
                    "tx": {"bytes": 654321, "packets": 200, "errors": 1},
                },
            }
        ])
        parsed = _parse_linux_ip_json(sample_json)
        self.assertIn("eth0", parsed)
        self.assertEqual(parsed["eth0"]["operstate"], "up")
        self.assertEqual(parsed["eth0"]["ipv4"], ["192.168.1.50/24"])
        self.assertEqual(parsed["eth0"]["rx_bytes"], 123456)
        self.assertEqual(parsed["eth0"]["tx_errors"], 1)

        proc_text = (
            "Inter-|   Receive                                                |  Transmit\n"
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
            "  eth0: 1000 10 0 0 0 0 0 0 2000 20 1 0 0 0 0 0\n"
        )
        pstats = _parse_proc_net_dev(proc_text)
        self.assertEqual(pstats["eth0"]["rx_bytes"], 1000)
        self.assertEqual(pstats["eth0"]["tx_errors"], 1)

    def test_parse_macos_ifconfig_and_hw_ports(self) -> None:
        hw = _parse_macos_hardware_ports(
            "Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: a4:83:e7:11:22:33\n"
        )
        self.assertEqual(hw["en0"], "Wi-Fi")
        ifc = (
            "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            "\tether a4:83:e7:11:22:33\n"
            "\tinet 192.168.1.25 netmask 0xffffff00 broadcast 192.168.1.255\n"
            "\tmedia: autoselect (1000baseT <full-duplex>)\n"
            "\tstatus: active\n"
        )
        adapters = _parse_macos_ifconfig(ifc, hw_ports=hw, gateways={"en0": "192.168.1.1"})
        self.assertEqual(len(adapters), 1)
        self.assertTrue(adapters[0].is_up)
        self.assertEqual(adapters[0].adapter_type, "wifi")
        self.assertEqual(adapters[0].speed_mbps, 1000)
        self.assertEqual(adapters[0].duplex, "full")
        self.assertEqual(adapters[0].gateway, "192.168.1.1")

    def test_parse_windows_ipconfig_all(self) -> None:
        win_out = (
            "Ethernet adapter Ethernet:\n\n"
            "   Media State . . . . . . . . . . . : Media disconnected\n"
            "   Description . . . . . . . . . . . : Realtek PCIe GbE Family Controller\n"
            "   Physical Address. . . . . . . . . : 00-E0-4C-11-22-33\n\n"
            "Wireless LAN adapter Wi-Fi:\n\n"
            "   Description . . . . . . . . . . . : Intel(R) Wi-Fi 6 AX201\n"
            "   Physical Address. . . . . . . . . : 18-3D-A2-44-55-66\n"
            "   IPv4 Address. . . . . . . . . . . : 192.168.1.88(Preferred)\n"
            "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n"
            "   Default Gateway . . . . . . . . . : 192.168.1.1\n"
            "   DNS Servers . . . . . . . . . . . : 1.1.1.1\n"
            "                                       8.8.8.8\n"
        )
        adapters = _parse_windows_ipconfig_all(win_out)
        self.assertEqual(len(adapters), 2)
        self.assertEqual(adapters[0].oper_state, "down")
        self.assertEqual(adapters[1].oper_state, "up")
        self.assertEqual(adapters[1].adapter_type, "wifi")
        self.assertEqual(adapters[1].ipv4, ["192.168.1.88/24"])
        self.assertEqual(adapters[1].dns_servers, ["1.1.1.1", "8.8.8.8"])

    def test_live_scan_network_interfaces_and_exports(self) -> None:
        adapters = scan_network_interfaces(include_loopback=True, include_down=True)
        self.assertTrue(len(adapters) >= 1)
        with tempfile.TemporaryDirectory() as tmp:
            jpath = os.path.join(tmp, "ifaces.json")
            mpath = os.path.join(tmp, "ifaces.md")
            export_interfaces_json(adapters, jpath)
            export_interfaces_markdown(adapters, mpath)
            with open(jpath, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(data["tool"], "GBScanner")
            self.assertEqual(data["total_adapters"], len(adapters))
            self.assertTrue(os.path.getsize(mpath) > 30)


class TestUsbPortScanner(unittest.TestCase):
    def test_linux_usb_sysfs_mock(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            # Root hub usb1
            hub_dir = os.path.join(root, "usb1")
            os.makedirs(os.path.join(hub_dir, "1-0:1.0", "usb1-port1"))
            os.makedirs(os.path.join(hub_dir, "1-0:1.0", "usb1-port2"))
            for fname, val in {
                "idVendor": "1d6b",
                "idProduct": "0002",
                "manufacturer": "Linux Foundation",
                "product": "xHCI Host Controller",
                "bDeviceClass": "09",
                "busnum": "1",
                "devnum": "1",
                "speed": "480",
                "version": "2.00",
            }.items():
                with open(os.path.join(hub_dir, fname), "w", encoding="utf-8") as f:
                    f.write(val + "\n")

            # Connected serial device 1-1
            dev_dir = os.path.join(root, "1-1")
            tty_dir = os.path.join(dev_dir, "1-1:1.0", "tty", "ttyUSB0")
            os.makedirs(tty_dir)
            for fname, val in {
                "idVendor": "1a86",
                "idProduct": "7523",
                "product": "USB Serial CH340",
                "serial": "SER123",
                "bDeviceClass": "ff",
                "busnum": "1",
                "devnum": "3",
                "speed": "12",
                "version": "1.10",
                "bMaxPower": "98mA",
            }.items():
                with open(os.path.join(dev_dir, fname), "w", encoding="utf-8") as f:
                    f.write(val + "\n")
            with open(os.path.join(dev_dir, "1-1:1.0", "bInterfaceClass"), "w", encoding="utf-8") as f:
                f.write("ff\n")

            with open(os.path.join(hub_dir, "1-0:1.0", "usb1-port1", "state"), "w", encoding="utf-8") as f:
                f.write("configured\n")
            os.symlink(dev_dir, os.path.join(hub_dir, "1-0:1.0", "usb1-port1", "device"))
            with open(os.path.join(hub_dir, "1-0:1.0", "usb1-port2", "state"), "w", encoding="utf-8") as f:
                f.write("not attached\n")

            devices, ports = _scan_linux_usb_sysfs(root)
            self.assertEqual(len(devices), 2)
            serial_dev = [d for d in devices if not d.is_hub][0]
            self.assertEqual(serial_dev.vid_pid, "1a86:7523")
            self.assertIn("/dev/ttyUSB0", serial_dev.attached_nodes)
            self.assertEqual(serial_dev.max_power_ma, 98)
            self.assertEqual(len(ports), 2)
            p1 = [p for p in ports if p.port_path == "usb1-port1"][0]
            p2 = [p for p in ports if p.port_path == "usb1-port2"][0]
            self.assertEqual(p1.state, "connected")
            self.assertEqual(p2.state, "empty")

    def test_lsusb_macos_and_windows_parsers(self) -> None:
        lsusb_devs = _parse_lsusb_output("Bus 001 Device 004: ID 046d:c52b Logitech Unifying Receiver\n")
        self.assertEqual(len(lsusb_devs), 1)
        self.assertEqual(lsusb_devs[0].vid_pid, "046d:c52b")

        mac_json = json.dumps({
            "SPUSBDataType": [{
                "_name": "USB31Bus",
                "_items": [{
                    "_name": "SanDisk Ultra",
                    "vendor_id": "0x0781",
                    "product_id": "0x5581",
                    "manufacturer": "SanDisk",
                    "serial_num": "ABC999",
                    "device_speed": "5 Gb/s",
                    "location_id": "0x02100000 / 1",
                    "bsd_name": "disk2",
                }],
            }]
        })
        m_devs, m_ports = _parse_macos_system_profiler_usb(mac_json)
        self.assertEqual(len(m_devs), 1)
        self.assertEqual(m_devs[0].speed_mbps, 5000.0)
        self.assertIn("/dev/disk2", m_devs[0].attached_nodes)
        self.assertEqual(len(m_ports), 1)

        win_json = json.dumps([
            {
                "Name": "USB-SERIAL CH340 (COM4)",
                "Manufacturer": "wch.cn",
                "DeviceID": "USB\\VID_1A86&PID_7523\\6&12345&0&2",
                "PNPClass": "Ports",
                "Status": "OK",
                "Service": "CH341SER",
            }
        ])
        w_devs = _parse_windows_usb_json(win_json)
        self.assertEqual(len(w_devs), 1)
        self.assertEqual(w_devs[0].vid_pid, "1a86:7523")
        self.assertIn("COM4", w_devs[0].attached_nodes)

        wmic_csv = "Node,DeviceID,Manufacturer,Name,PNPClass,Status\nPC,USB\\VID_046D&PID_C52B\\123,Logitech,USB Receiver,HIDClass,OK\n"
        wmic_devs = _parse_windows_wmic_csv(wmic_csv)
        self.assertEqual(len(wmic_devs), 1)
        self.assertEqual(wmic_devs[0].vid_pid, "046d:c52b")

    def test_live_scan_usb_ports_and_exports(self) -> None:
        res = scan_usb_ports(include_hubs=True)
        self.assertIsNotNone(res.scanned_at)
        with tempfile.TemporaryDirectory() as tmp:
            jpath = os.path.join(tmp, "usb.json")
            mpath = os.path.join(tmp, "usb.md")
            export_usb_json(res, jpath)
            export_usb_markdown(res, mpath)
            with open(jpath, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(data["tool"], "GBScanner")
            self.assertEqual(data["scan_type"], "usb_ports")
            self.assertTrue(os.path.getsize(mpath) > 30)


class TestClassifierAndLocalHttpScan(unittest.TestCase):
    def test_classify_and_findings(self) -> None:
        node = HostNode(
            ip="192.168.1.50",
            ip_int=3232235826,
            alive=True,
            ttl=64,
            vendor="Hikvision",
            ports=[
                PortResult(port=23, service="telnet", note="Cleartext Telnet enabled"),
                PortResult(port=554, service="rtsp", banner="RTSP/1.0 200 OK"),
            ],
        )
        classify_host(node)
        collect_findings(node)
        self.assertEqual(node.device_type, "IP Camera / NVR")
        self.assertTrue(any("Telnet" in f for f in node.findings))

    def test_live_loopback_http_probe_and_exports(self) -> None:
        class QuietHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = b"<html><head><title>GBScanner Test Node</title></head><body>ok</body></html>"
                self.send_response(200)
                self.send_header("Server", "GBTestServer/1.0")
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args) -> None:
                return

        class ReusableTCPServer(socketserver.TCPServer):
            allow_reuse_address = True

        with ReusableTCPServer(("127.0.0.1", 0), QuietHandler) as httpd:
            port = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                res = probe_tcp_port("127.0.0.1", port, timeout_sec=1.0, grab_banner=True)
                self.assertIsNotNone(res)
                self.assertEqual(res.state, "open")

                scanner = IPScanner()
                cfg = ScanConfig(
                    target_spec="127.0.0.1",
                    ports=[port],
                    profile_name="custom",
                    timeout=0.5,
                    ping_timeout=0.5,
                    do_ping=False,
                    do_tcp_discovery=True,
                    do_ssdp=False,
                    do_nbns=False,
                    do_mdns=False,
                )
                nodes = scanner.scan(cfg)
                self.assertEqual(len(nodes), 1)
                self.assertEqual(nodes[0].ip, "127.0.0.1")
                self.assertEqual(nodes[0].ports[0].port, port)

                with tempfile.TemporaryDirectory() as tmp:
                    jpath = os.path.join(tmp, "out.json")
                    cpath = os.path.join(tmp, "out.csv")
                    mpath = os.path.join(tmp, "out.md")
                    export_json(nodes, jpath, target_spec="127.0.0.1")
                    export_csv(nodes, cpath)
                    export_markdown(nodes, mpath, target_spec="127.0.0.1")

                    with open(jpath, "r", encoding="utf-8") as jf:
                        data = json.load(jf)
                    self.assertEqual(data["tool"], "GBScanner")
                    self.assertEqual(data["total_alive"], 1)
                    self.assertTrue(os.path.getsize(cpath) > 20)
                    self.assertTrue(os.path.getsize(mpath) > 40)
            finally:
                httpd.shutdown()

    def test_interface_detection(self) -> None:
        ifaces = detect_local_interfaces(include_loopback=True)
        self.assertTrue(len(ifaces) >= 1)

    def test_tui_frame_rendering_all_modes(self) -> None:
        tui = ScannerTUI(initial_target="192.168.1.0/24")
        tui.nodes = [
            HostNode(
                ip="192.168.1.1",
                ip_int=3232235777,
                alive=True,
                discovery_methods=["icmp", "arp"],
                rtt_ms=1.2,
                ttl=64,
                mac="B8:27:EB:11:22:33",
                vendor="Raspberry Pi",
                hostname="gw.lan",
                os_guess="Linux (Raspberry Pi OS)",
                os_confidence="medium",
                device_type="Router / Gateway",
                is_gateway=True,
                snmp=SnmpInfo(sys_name="gw", sys_descr="Linux gw 6.1"),
                ports=[PortResult(port=80, service="http", banner="HTTP 200 | nginx")],
                findings=["Default network gateway"],
            )
        ]
        tui._refresh_adapters()
        tui._refresh_usb()
        tui.mb_result = poll_modbus_rtu(
            com_port="COM1",
            count=1,
            interval=0.0,
            transport=type(
                "_DummyT",
                (),
                {
                    "exchange": lambda _s, adu, _e, _t: build_rtu_adu(1, b"\x03\x04\x00\x64\xff\x9c"),
                    "close": lambda _s: None,
                },
            )(),
            quantity=2,
        )
        for mode in (
            "home_menu",
            "modbus_menu",
            "mqtt_menu",
            "rest_menu",
            "ws_menu",
            "range_picker",
            "main",
            "interfaces",
            "usb",
            "ping",
            "ping_setup",
            "modbus",
            "modbus_setup",
            "modbus_scan",
            "modbus_scan_setup",
            "modbus_sim",
            "modbus_sim_setup",
            "mqtt_scan",
            "mqtt_scan_setup",
            "mqtt_client",
            "mqtt_client_setup",
            "mqtt_broker",
            "mqtt_broker_setup",
            "rest_client",
            "rest_client_setup",
            "rest_server",
            "rest_server_setup",
            "ws_server",
            "ws_server_setup",
            "ws_client",
            "ws_client_setup",
            "trend",
            "trend_csv_picker",
            "hw_menu",
            "help",
            "export",
            "custom_ports",
            "filter",
        ):
            tui.mode = mode
            for cols, rows in ((140, 40), (80, 24)):
                lines = tui._build_frame(cols, rows)
                self.assertTrue(len(lines) <= rows)
                for line in lines:
                    self.assertIsInstance(visible_len(line), int)
        # Also verify RTU layout of modbus_setup
        tui.mode = "modbus_setup"
        tui.mb_proto = "rtu"
        for cols, rows in ((140, 40), (80, 24)):
            lines = tui._build_frame(cols, rows)
            self.assertTrue(len(lines) <= rows)


class TestModbusPolling(unittest.TestCase):
    def test_crc16_and_rtu_framing(self) -> None:
        # Standard Modbus RTU request: Unit=1, FC=3, Addr=0, Qty=10 -> CRC 0xCDC5 (bytes C5 CD)
        adu = build_rtu_adu(1, b"\x03\x00\x00\x00\x0a")
        self.assertEqual(adu, bytes.fromhex("01030000000ac5cd"))
        self.assertEqual(modbus_crc16(adu[:-2]), 0xCDC5)
        self.assertTrue(verify_rtu_adu(adu))
        self.assertFalse(verify_rtu_adu(adu[:-1] + b"\x00"))
        self.assertEqual(to_signed_16(0xFFFF), -1)
        self.assertEqual(to_signed_16(0x0064), 100)
        self.assertEqual(parse_ip_port("192.168.1.10:1502"), ("192.168.1.10", 1502))
        self.assertEqual(parse_ip_port("192.168.1.10"), ("192.168.1.10", 502))

    def test_poll_modbus_tcp_live_loopback_and_exports(self) -> None:
        class ModbusTCPHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                while True:
                    mbap = self.request.recv(7)
                    if len(mbap) < 7:
                        break
                    tx_id, _proto, length, unit_id = struct.unpack(">HHHB", mbap)
                    pdu = self.request.recv(length - 1)
                    if len(pdu) < 5:
                        break
                    fc, addr, qty = struct.unpack(">BHH", pdu[:5])
                    if addr == 999:
                        resp_pdu = struct.pack(">BB", fc | 0x80, 0x02)  # Illegal Data Address
                    elif fc == 1:
                        # 10 coils: bits 0, 2, 8 -> byte0=0b00000101 (0x05), byte1=0b00000001 (0x01)
                        resp_pdu = struct.pack(">BBBB", 1, 2, 0x05, 0x01)
                    else:
                        regs = [100 + addr + i for i in range(qty)]
                        resp_pdu = struct.pack(f">BB{qty}H", fc, qty * 2, *regs)
                    resp = struct.pack(">HHHB", tx_id, 0, 1 + len(resp_pdu), unit_id) + resp_pdu
                    self.request.sendall(resp)

        class ReusableTCPServer(socketserver.TCPServer):
            allow_reuse_address = True

        with ReusableTCPServer(("127.0.0.1", 0), ModbusTCPHandler) as srv:
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                res = poll_modbus_tcp(
                    ip="127.0.0.1",
                    port=port,
                    unit_id=1,
                    function_code=3,
                    address=10,
                    quantity=3,
                    count=2,
                    interval=0.0,
                    timeout=1.0,
                )
                self.assertEqual(res.protocol, "modbus_tcp")
                self.assertEqual(res.success_count, 2)
                self.assertEqual(res.error_count, 0)
                self.assertEqual(res.samples[0].values, [110, 111, 112])
                self.assertEqual(res.samples[1].values, [110, 111, 112])

                coils_res = poll_modbus_tcp(
                    ip=f"127.0.0.1:{port}",
                    unit_id=1,
                    function_code=1,
                    address=0,
                    quantity=10,
                    count=1,
                    interval=0.0,
                    timeout=1.0,
                )
                self.assertEqual(coils_res.success_count, 1)
                self.assertEqual(coils_res.samples[0].values, [1, 0, 1, 0, 0, 0, 0, 0, 1, 0])

                exc_res = poll_modbus_tcp(
                    ip="127.0.0.1",
                    port=port,
                    unit_id=1,
                    function_code=3,
                    address=999,
                    quantity=1,
                    count=1,
                    interval=0.0,
                    timeout=1.0,
                )
                self.assertEqual(exc_res.error_count, 1)
                self.assertEqual(exc_res.samples[0].exception_code, 2)

                with tempfile.TemporaryDirectory() as tmp:
                    jpath = os.path.join(tmp, "mb.json")
                    cpath = os.path.join(tmp, "mb.csv")
                    mpath = os.path.join(tmp, "mb.md")
                    export_modbus_json(res, jpath)
                    export_modbus_csv(res, cpath)
                    export_modbus_markdown(res, mpath)
                    with open(jpath, "r", encoding="utf-8") as jf:
                        data = json.load(jf)
                    self.assertEqual(data["scan_type"], "modbus_tcp")
                    self.assertEqual(data["success_count"], 2)
                    self.assertTrue(os.path.getsize(cpath) > 20)
                    self.assertTrue(os.path.getsize(mpath) > 30)
            finally:
                srv.shutdown()

    def test_poll_modbus_rtu_transport_and_errors(self) -> None:
        class MockSerialTransport:
            def __init__(self, responses) -> None:
                self.responses = list(responses)
                self.sent = []
                self.closed = False

            def exchange(self, adu: bytes, expected_len: int, timeout: float) -> bytes:
                self.sent.append(adu)
                return self.responses.pop(0)

            def close(self) -> None:
                self.closed = True

        # Cycle 1: valid FC 4 response (2 input registers: 250, 65531)
        ok_resp = build_rtu_adu(5, struct.pack(">BB2H", 4, 4, 250, 65531))
        # Cycle 2: corrupted CRC
        bad_crc = ok_resp[:-1] + bytes([ok_resp[-1] ^ 0xFF])
        # Cycle 3: timeout (empty)
        mock_t = MockSerialTransport([ok_resp, bad_crc, b""])

        res = poll_modbus_rtu(
            com_port="COM4",
            baudrate=19200,
            bytesize=8,
            parity="E",
            stopbits=1,
            unit_id=5,
            function_code=4,
            address=0,
            quantity=2,
            count=3,
            interval=0.0,
            timeout=0.5,
            transport=mock_t,
        )
        self.assertEqual(res.protocol, "modbus_rtu")
        self.assertEqual(res.target, "COM4")
        self.assertEqual(res.serial_params["baudrate"], 19200)
        self.assertEqual(res.serial_params["parity"], "E")
        self.assertEqual(res.success_count, 1)
        self.assertEqual(res.error_count, 2)
        self.assertEqual(res.samples[0].values, [250, 65531])
        self.assertIn("CRC-16", res.samples[1].error or "")
        self.assertIn("Timeout", res.samples[2].error or "")

    def test_poll_modbus_rtu_posix_pty_roundtrip(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX PTY test")
        import pty

        master_fd, slave_fd = pty.openpty()
        slave_path = os.ttyname(slave_fd)
        stop_ev = threading.Event()

        def _slave_responder() -> None:
            buf = bytearray()
            while not stop_ev.is_set():
                try:
                    import select as _sel

                    r, _, _ = _sel.select([master_fd], [], [], 0.05)
                    if not r:
                        continue
                    chunk = os.read(master_fd, 64)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if len(buf) >= 8 and verify_rtu_adu(bytes(buf[:8])):
                        unit = buf[0]
                        fc = buf[1]
                        resp = build_rtu_adu(unit, struct.pack(">BB2H", fc, 4, 1234, 5678))
                        os.write(master_fd, resp)
                        buf.clear()
                except OSError:
                    break

        t = threading.Thread(target=_slave_responder, daemon=True)
        t.start()
        try:
            res = poll_modbus_rtu(
                com_port=slave_path,
                baudrate=9600,
                unit_id=2,
                function_code=3,
                address=0,
                quantity=2,
                count=1,
                interval=0.0,
                timeout=1.0,
            )
            self.assertEqual(res.success_count, 1)
            self.assertEqual(res.samples[0].values, [1234, 5678])
        finally:
            stop_ev.set()
            t.join(timeout=1.0)
            os.close(master_fd)
            os.close(slave_fd)

    def test_cli_modbus_flags_and_serial_discovery(self) -> None:
        parser = build_parser()
        args_tcp = parser.parse_args(["--modbus-tcp", "192.168.1.50:502", "--mb-unit", "2", "--mb-fc", "4", "--mb-count", "3"])
        self.assertEqual(args_tcp.modbus_tcp, "192.168.1.50:502")
        self.assertEqual(args_tcp.mb_unit, 2)
        self.assertEqual(args_tcp.mb_fc, 4)
        self.assertEqual(args_tcp.mb_count, 3)

        args_rtu = parser.parse_args(["--modbus-rtu", "COM3", "--mb-baud", "115200", "--mb-parity", "E"])
        self.assertEqual(args_rtu.modbus_rtu, "COM3")
        self.assertEqual(args_rtu.mb_baud, 115200)
        self.assertEqual(args_rtu.mb_parity, "E")

        ports = list_serial_ports()
        self.assertIsInstance(ports, list)

    def test_tui_modbus_setup_menu_flow(self) -> None:
        tui = ScannerTUI()
        self.assertEqual(tui.mode, "home_menu")
        # Navigate via numeric menus: [3] Modbus Tools -> [1] Modbus Poller
        tui._handle_key("3", 30)
        self.assertEqual(tui.mode, "modbus_menu")
        tui._handle_key("1", 30)
        self.assertEqual(tui.mode, "modbus_setup")
        self.assertEqual(tui.mb_proto, "tcp")

        # Cycle protocol -> RTU and verify COM/Baud/Parity fields appear
        tui._handle_modbus_setup_key("RIGHT")
        self.assertEqual(tui.mb_proto, "rtu")
        rtu_keys = [f["key"] for f in tui._modbus_setup_fields()]
        self.assertIn("com_port", rtu_keys)
        self.assertIn("baudrate", rtu_keys)
        self.assertIn("parity", rtu_keys)
        self.assertIn("unit_id", rtu_keys)
        self.assertIn("function_code", rtu_keys)
        self.assertIn("address", rtu_keys)
        self.assertIn("quantity", rtu_keys)
        self.assertIn("start", rtu_keys)

        # Switch back to TCP
        tui._handle_modbus_setup_key("LEFT")
        self.assertEqual(tui.mb_proto, "tcp")
        tcp_keys = [f["key"] for f in tui._modbus_setup_fields()]
        self.assertIn("master_ip", tcp_keys)
        self.assertIn("master_port", tcp_keys)
        self.assertIn("tcp_ip", tcp_keys)
        self.assertIn("tcp_port", tcp_keys)

        # Validation error should keep user in modbus_setup
        tui.mb_form["quantity"] = "999"
        self.assertFalse(tui._commit_modbus_setup())
        self.assertEqual(tui.mode, "modbus_setup")
        self.assertIn("Setup error", tui.status_message)

        # Valid commit against live loopback server via Start Polling button
        class QuickModbusHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                mbap = self.request.recv(7)
                if len(mbap) < 7:
                    return
                tx_id, _p, length, unit_id = struct.unpack(">HHHB", mbap)
                pdu = self.request.recv(length - 1)
                fc, _addr, qty = struct.unpack(">BHH", pdu[:5])
                regs = [42 + i for i in range(qty)]
                rp = struct.pack(f">BB{qty}H", fc, qty * 2, *regs)
                self.request.sendall(struct.pack(">HHHB", tx_id, 0, 1 + len(rp), unit_id) + rp)

        class ReusableTCPServer(socketserver.TCPServer):
            allow_reuse_address = True

        with ReusableTCPServer(("127.0.0.1", 0), QuickModbusHandler) as srv:
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                tui.mb_form["tcp_ip"] = "127.0.0.1"
                tui.mb_form["tcp_port"] = str(port)
                tui.mb_form["unit_id"] = "1"
                tui.mb_form["address"] = "0"
                tui.mb_form["quantity"] = "2"
                tui.mb_form["count"] = "1"
                tui.mb_form["interval"] = "0"
                # Jump cursor to Start Polling action row and press ENTER
                fields = tui._modbus_setup_fields()
                tui.mb_setup_cursor = len(fields) - 1
                tui._handle_modbus_setup_key("ENTER")
                self.assertEqual(tui.mode, "modbus")
                if tui.mb_thread:
                    tui.mb_thread.join(timeout=2.0)
                self.assertIsNotNone(tui.mb_result)
                self.assertEqual(tui.mb_result.success_count, 1)
                self.assertEqual(tui.mb_result.samples[0].values, [42, 43])
            finally:
                tui._stop_modbus_poll()
                srv.shutdown()

    def test_tui_modbus_125_registers_visible_without_scroll(self) -> None:
        tui = ScannerTUI(initial_target="127.0.0.1")
        tui.mb_proto = "tcp"
        tui.mb_fc = 3
        tui.mb_addr = 0
        tui.mb_qty = 125
        vals = [1000 + i for i in range(125)]
        tui.mb_result = poll_modbus_rtu(
            com_port="COM1",
            count=1,
            interval=0.0,
            quantity=125,
            transport=type(
                "_Dummy125",
                (),
                {
                    "exchange": lambda _s, _a, _e, _t: build_rtu_adu(1, struct.pack(">BB125H", 3, 250, *vals)),
                    "close": lambda _s: None,
                },
            )(),
        )
        tui.mode = "modbus"
        for cols, rows in ((120, 32), (80, 24)):
            tui.mb_detail_scroll = 0
            from gbscanner.tui import strip_ansi
            rendered = "\n".join(strip_ansi(l) for l in tui._build_frame(cols, rows))
            # First register (1000) and 125th register (1124) must both be visible on screen
            self.assertIn("1000", rendered)
            self.assertIn("1124", rendered)
            self.assertIn("00120:", rendered)

        # Verify cycling all 5 data decode views via numeric key [4]
        seen_views = set()
        for _ in range(5):
            tui._handle_modbus_key("4")
            seen_views.add(tui.MODBUS_VIEW_MODES[tui.mb_view_idx])
            tui._build_frame(120, 32)
        self.assertEqual(seen_views, {"uint16", "int16", "hex", "dec_hex", "detail"})


class TestModbusSlaveScanAndSimulator(unittest.TestCase):
    def test_parse_unit_ids_and_register_assignments(self) -> None:
        self.assertEqual(parse_unit_ids_spec("1,2,5-7,10", is_rtu=True), [1, 2, 5, 6, 7, 10])
        self.assertEqual(parse_unit_ids_spec("255", is_rtu=False), [255])
        with self.assertRaises(ValueError):
            parse_unit_ids_spec("248", is_rtu=True)
        with self.assertRaises(ValueError):
            parse_unit_ids_spec("10-5", is_rtu=False)

        regs = parse_register_assignments("0=100,1=-50,2=0x00FF,10-12=777", is_coil=False)
        self.assertEqual(regs, {0: 100, 1: 65486, 2: 255, 10: 777, 11: 777, 12: 777})

        coils = parse_register_assignments("0=ON,1=0,3-4=true", is_coil=True)
        self.assertEqual(coils, {0: 1, 1: 0, 3: 1, 4: 1})

    def test_modbus_datastore_all_read_write_fcs(self) -> None:
        ds = ModbusDataStore(max_address=100)
        ds.set_holding_register(0, 1234)
        ds.set_input_register(2, 4321)
        ds.set_coil(1, 1)
        ds.set_discrete_input(3, 1)

        # FC01 Read Coils
        resp, fc, addr, qty, exc, _ = ds.handle_pdu(struct.pack(">BHH", 1, 0, 4))
        self.assertIsNone(exc)
        self.assertEqual(resp, struct.pack(">BBB", 1, 1, 0b00000010))

        # FC02 Read Discrete Inputs
        resp, fc, addr, qty, exc, _ = ds.handle_pdu(struct.pack(">BHH", 2, 0, 4))
        self.assertIsNone(exc)
        self.assertEqual(resp, struct.pack(">BBB", 2, 1, 0b00001000))

        # FC03 Read Holding Registers
        resp, fc, addr, qty, exc, _ = ds.handle_pdu(struct.pack(">BHH", 3, 0, 2))
        self.assertIsNone(exc)
        self.assertEqual(resp, struct.pack(">BBHH", 3, 4, 1234, 0))

        # FC04 Read Input Registers
        resp, fc, addr, qty, exc, _ = ds.handle_pdu(struct.pack(">BHH", 4, 2, 1))
        self.assertIsNone(exc)
        self.assertEqual(resp, struct.pack(">BBH", 4, 2, 4321))

        # FC05 Write Single Coil
        resp, fc, addr, qty, exc, _ = ds.handle_pdu(struct.pack(">BHH", 5, 5, 0xFF00))
        self.assertIsNone(exc)
        self.assertEqual(ds.get_coils(5, 1), [1])

        # FC06 Write Single Register
        resp, fc, addr, qty, exc, _ = ds.handle_pdu(struct.pack(">BHH", 6, 10, 5555))
        self.assertIsNone(exc)
        self.assertEqual(ds.get_holding_registers(10, 1), [5555])

        # FC15 Write Multiple Coils (bits: 1,0,1,1 -> 0b00001101 = 0x0D)
        resp, fc, addr, qty, exc, _ = ds.handle_pdu(struct.pack(">BHHBB", 15, 20, 4, 1, 0x0D))
        self.assertIsNone(exc)
        self.assertEqual(ds.get_coils(20, 4), [1, 0, 1, 1])

        # FC16 Write Multiple Registers
        resp, fc, addr, qty, exc, _ = ds.handle_pdu(struct.pack(">BHHB2H", 16, 30, 2, 4, 111, 222))
        self.assertIsNone(exc)
        self.assertEqual(ds.get_holding_registers(30, 2), [111, 222])

        # Exceptions: 0x01 unsupported FC, 0x02 out of bounds, 0x03 bad coil value
        _, _, _, _, exc1, _ = ds.handle_pdu(struct.pack(">BHH", 99, 0, 1))
        self.assertEqual(exc1, 0x01)
        _, _, _, _, exc2, _ = ds.handle_pdu(struct.pack(">BHH", 3, 95, 10))
        self.assertEqual(exc2, 0x02)
        _, _, _, _, exc3, _ = ds.handle_pdu(struct.pack(">BHH", 5, 0, 0x1234))
        self.assertEqual(exc3, 0x03)

    def test_modbus_value_generator_patterns(self) -> None:
        for pat in ("increment", "sine", "random", "ramp"):
            ds = ModbusDataStore()
            gen = ModbusValueGenerator(ds, pattern=pat, start_addr=10, count=5, min_val=100, max_val=200, interval_sec=0.5)
            gen.step()
            vals = ds.get_holding_registers(10, 5)
            self.assertEqual(len(vals), 5)
            for v in vals:
                self.assertTrue(100 <= v <= 200, f"pattern={pat} generated {v}")

    def test_tcp_slave_simulator_live_scan_poll_write_and_exports(self) -> None:
        ds = ModbusDataStore()
        ds.apply_assignments("hr", {0: 1001, 1: 2002, 2: 65531})
        ds.apply_assignments("ir", {0: 3003, 1: 4004})
        ds.apply_assignments("co", {0: 1, 2: 1})
        ds.apply_assignments("di", {1: 1, 3: 1})

        srv = ModbusTcpSlaveServer(bind_ip="127.0.0.1", port=0, unit_id=5, datastore=ds)
        srv.start()
        try:
            port = srv.bound_address[1]
            self.assertTrue(srv.is_running)

            # 1. Scan Unit IDs 1-8 on 127.0.0.1 -> should find ONLY Unit 5 online
            scan_res = scan_modbus_tcp_slaves(
                target_spec="127.0.0.1",
                port=port,
                unit_spec="1-8",
                function_code=3,
                address=0,
                quantity=1,
                timeout=0.5,
            )
            self.assertEqual(scan_res.online_count, 1)
            self.assertEqual(scan_res.slaves[0].unit_id, 5)
            self.assertEqual(scan_res.slaves[0].status, "online")
            self.assertEqual(scan_res.slaves[0].values, [1001])

            # 2. Poll all 4 read FCs against the running TCP Slave Simulator
            hr_res = poll_modbus_tcp("127.0.0.1", port=port, unit_id=5, function_code=3, address=0, quantity=3, count=1, interval=0.0)
            self.assertEqual(hr_res.success_count, 1)
            self.assertEqual(hr_res.samples[0].values, [1001, 2002, 65531])

            ir_res = poll_modbus_tcp("127.0.0.1", port=port, unit_id=5, function_code=4, address=0, quantity=2, count=1, interval=0.0)
            self.assertEqual(ir_res.samples[0].values, [3003, 4004])

            co_res = poll_modbus_tcp("127.0.0.1", port=port, unit_id=5, function_code=1, address=0, quantity=4, count=1, interval=0.0)
            self.assertEqual(co_res.samples[0].values, [1, 0, 1, 0])

            di_res = poll_modbus_tcp("127.0.0.1", port=port, unit_id=5, function_code=2, address=0, quantity=4, count=1, interval=0.0)
            self.assertEqual(di_res.samples[0].values, [0, 1, 0, 1])

            # 3. External master writes HR[0]=7777 via FC06 over TCP socket
            with socket.create_connection(("127.0.0.1", port), timeout=1.0) as s:
                tx = build_tcp_adu(99, 5, struct.pack(">BHH", 6, 0, 7777))
                s.sendall(tx)
                rx = s.recv(64)
                self.assertEqual(rx, tx)
            self.assertEqual(ds.get_holding_registers(0, 1), [7777])
            self.assertTrue(srv.request_count >= 5)

            # 4. Export slave scan report (JSON, CSV, MD)
            with tempfile.TemporaryDirectory() as tmp:
                jpath = os.path.join(tmp, "slaves.json")
                cpath = os.path.join(tmp, "slaves.csv")
                mpath = os.path.join(tmp, "slaves.md")
                export_modbus_scan_json(scan_res, jpath)
                export_modbus_scan_csv(scan_res, cpath)
                export_modbus_scan_markdown(scan_res, mpath)
                with open(jpath, "r", encoding="utf-8") as jf:
                    data = json.load(jf)
                self.assertEqual(data["online_count"], 1)
                self.assertEqual(data["slaves"][0]["unit_id"], 5)
                self.assertTrue(os.path.getsize(cpath) > 20)
                self.assertTrue(os.path.getsize(mpath) > 30)
        finally:
            srv.stop()

    def test_rtu_slave_simulator_and_rtu_slave_scan_virtual_bus(self) -> None:
        # Pair of in-memory queues emulating an RS-485 serial bus between master and slave
        m2s: "queue.Queue[bytes]" = queue.Queue()
        s2m: "queue.Queue[bytes]" = queue.Queue()

        class SlaveEndTransport:
            def read_frame(self, timeout: float = 0.15) -> bytes:
                try:
                    return m2s.get(timeout=timeout)
                except queue.Empty:
                    return b""

            def write_frame(self, adu: bytes, timeout: float = 1.0) -> None:
                s2m.put(adu)

            def close(self) -> None:
                return

        class MasterEndTransport:
            def exchange(self, adu: bytes, expected_len: int, timeout: float) -> bytes:
                while not s2m.empty():
                    try:
                        s2m.get_nowait()
                    except queue.Empty:
                        break
                m2s.put(adu)
                try:
                    return s2m.get(timeout=timeout)
                except queue.Empty:
                    return b""

            def close(self) -> None:
                return

        ds = ModbusDataStore(max_address=50)
        ds.apply_assignments("hr", {0: 4242, 1: 8484})
        rtu_srv = ModbusRtuSlaveServer(
            com_port="COM9",
            baudrate=9600,
            unit_id=7,
            datastore=ds,
            transport=SlaveEndTransport(),
        )
        master_t = MasterEndTransport()
        rtu_srv.start()
        try:
            # 1. Scan Slave IDs 5..9 -> ONLY ID 7 should be detected online
            scan_res = scan_modbus_rtu_slaves(
                com_port="COM9",
                unit_spec="5-9",
                function_code=3,
                address=0,
                quantity=1,
                timeout=0.08,
                inter_delay=0.0,
                transport=master_t,
            )
            self.assertEqual(scan_res.protocol, "modbus_rtu")
            self.assertEqual(scan_res.online_count, 1)
            self.assertEqual(scan_res.slaves[0].unit_id, 7)
            self.assertEqual(scan_res.slaves[0].values, [4242])

            # 2. Scan an out-of-range register (addr=99 > max_address=50) -> slave replies Exception 0x02 -> STILL ONLINE!
            exc_scan = scan_modbus_rtu_slaves(
                com_port="COM9",
                unit_spec="7",
                function_code=3,
                address=99,
                quantity=1,
                timeout=0.15,
                inter_delay=0.0,
                transport=master_t,
            )
            self.assertEqual(exc_scan.online_count, 1)
            self.assertEqual(exc_scan.slaves[0].status, "online_exception")
            self.assertEqual(exc_scan.slaves[0].exception_code, 2)

            # 3. Poll RTU Slave Simulator directly
            poll_res = poll_modbus_rtu(
                com_port="COM9",
                unit_id=7,
                function_code=3,
                address=0,
                quantity=2,
                count=1,
                interval=0.0,
                timeout=0.5,
                transport=master_t,
            )
            self.assertEqual(poll_res.success_count, 1)
            self.assertEqual(poll_res.samples[0].values, [4242, 8484])

            # 4. Broadcast write (Unit 0, FC06) updates HR[0]=9999 silently without reply
            bcast = build_rtu_adu(0, struct.pack(">BHH", 6, 0, 9999))
            reply = master_t.exchange(bcast, 8, 0.1)
            self.assertEqual(reply, b"")
            time.sleep(0.05)
            self.assertEqual(ds.get_holding_registers(0, 1), [9999])
        finally:
            rtu_srv.stop()

    def test_cli_modbus_scan_and_sim_flags(self) -> None:
        parser = build_parser()
        a_scan = parser.parse_args(["--modbus-scan-tcp", "192.168.1.0/24", "--mb-port", "1502", "--mb-units", "1-10"])
        self.assertEqual(a_scan.modbus_scan_tcp, "192.168.1.0/24")
        self.assertEqual(a_scan.mb_port, 1502)
        self.assertEqual(a_scan.mb_units, "1-10")

        a_rscan = parser.parse_args(["--modbus-scan-rtu", "COM4", "--mb-baud", "19200", "--mb-units", "1-32"])
        self.assertEqual(a_rscan.modbus_scan_rtu, "COM4")
        self.assertEqual(a_rscan.mb_baud, 19200)
        self.assertEqual(a_rscan.mb_units, "1-32")

        a_sim = parser.parse_args([
            "--modbus-sim-tcp",
            "--mb-port", "1502",
            "--mb-unit", "3",
            "--mb-any-unit",
            "--mb-sim-pattern", "sine",
            "--mb-sim-hr", "0=100,1=200",
            "--mb-sim-coils", "0=1",
        ])
        self.assertEqual(a_sim.modbus_sim_tcp, "0.0.0.0")
        self.assertEqual(a_sim.mb_port, 1502)
        self.assertEqual(a_sim.mb_unit, 3)
        self.assertTrue(a_sim.mb_any_unit)
        self.assertEqual(a_sim.mb_sim_pattern, "sine")
        self.assertEqual(a_sim.mb_sim_hr, "0=100,1=200")
        self.assertEqual(a_sim.mb_sim_coils, "0=1")

    def test_tui_modbus_sim_live_edit_and_scan_flow(self) -> None:
        tui = ScannerTUI()
        # Navigate via numeric menus: [3] Modbus Tools -> [3] Slave Simulator
        tui._handle_key("3", 30)
        self.assertEqual(tui.mode, "modbus_menu")
        tui._handle_key("3", 30)
        self.assertEqual(tui.mode, "modbus_sim_setup")
        tui.mb_sim_form["bind_ip"] = "127.0.0.1"
        tui.mb_sim_form["tcp_port"] = "0"
        tui.mb_sim_form["unit_id"] = "3"
        fields = tui._modbus_sim_setup_fields()
        tui.mb_sim_setup_cursor = len(fields) - 1
        tui._handle_modbus_sim_setup_key("ENTER")
        self.assertEqual(tui.mode, "modbus_sim")
        self.assertIsNotNone(tui.mb_sim_server)
        self.assertTrue(tui.mb_sim_server.is_running)

        try:
            sim_port = tui.mb_sim_server.bound_address[1]
            # Edit HR[0] to 1234 live in TUI via numeric key [4]
            tui._handle_modbus_sim_key("4")
            self.assertTrue(tui.mb_sim_editing)
            tui.mb_sim_edit_buf = "1234"
            tui._handle_modbus_sim_key("ENTER")
            self.assertFalse(tui.mb_sim_editing)
            # Increment HR[0] via RIGHT arrow -> 1235
            tui._handle_modbus_sim_key("RIGHT")

            # External master polls the TUI simulator -> reads 1235!
            polled = poll_modbus_tcp("127.0.0.1", port=sim_port, unit_id=3, function_code=3, address=0, quantity=1, count=1, interval=0.0)
            self.assertEqual(polled.success_count, 1)
            self.assertEqual(polled.samples[0].values, [1235])

            # Render simulator frame with live logs
            frame = tui._build_frame(120, 32)
            self.assertTrue(len(frame) <= 32)

            # Open Slave Scanner setup cleanly via numeric menu while keeping simulator running for scan
            tui._open_modbus_scan_view("modbus_menu")
            self.assertEqual(tui.mode, "modbus_scan_setup")
            tui.mb_scan_form["target_spec"] = "127.0.0.1"
            tui.mb_scan_form["tcp_port"] = str(sim_port)
            tui.mb_scan_form["unit_spec"] = "1-5"
            sfields = tui._modbus_scan_setup_fields()
            tui.mb_scan_setup_cursor = len(sfields) - 1
            tui._handle_modbus_scan_setup_key("ENTER")
            self.assertEqual(tui.mode, "modbus_scan")
            if tui.mb_scan_thread:
                tui.mb_scan_thread.join(timeout=3.0)
            self.assertIsNotNone(tui.mb_scan_result)
            self.assertEqual(tui.mb_scan_result.online_count, 1)
            self.assertEqual(tui.mb_scan_result.slaves[0].unit_id, 3)

            # Press [4] on discovered slave -> loads directly into Modbus Poller setup!
            tui._handle_modbus_scan_key("4")
            self.assertEqual(tui.mode, "modbus_setup")
            self.assertEqual(tui.mb_unit, 3)
            self.assertEqual(tui.mb_tcp_port, sim_port)
        finally:
            tui._stop_all_background()


class TestNumericMenuAndPing(unittest.TestCase):
    def test_numeric_main_and_sub_menus_ignore_letters(self) -> None:
        tui = ScannerTUI()
        self.assertEqual(tui.mode, "home_menu")

        # Letter hotkeys must NOT navigate or quit
        for ch in ("q", "M", "S", "G", "c", "u", "n", "p", "r"):
            quit_flag = tui._handle_key(ch, 30)
            self.assertFalse(quit_flag)
            self.assertEqual(tui.mode, "home_menu")

        # [1] -> range_picker, ESC -> home_menu
        tui._handle_key("1", 30)
        self.assertEqual(tui.mode, "range_picker")
        tui._handle_key("ESC", 30)
        self.assertEqual(tui.mode, "home_menu")

        # [2] -> ping_setup, ESC -> home_menu
        tui._handle_key("2", 30)
        self.assertEqual(tui.mode, "ping_setup")
        tui._handle_key("ESC", 30)
        self.assertEqual(tui.mode, "home_menu")

        # [3] -> modbus_menu -> [2] modbus_scan_setup -> ESC -> modbus_menu -> [0] -> home_menu
        tui._handle_key("3", 30)
        self.assertEqual(tui.mode, "modbus_menu")
        tui._handle_key("2", 30)
        self.assertEqual(tui.mode, "modbus_scan_setup")
        tui._handle_key("ESC", 30)
        self.assertEqual(tui.mode, "modbus_menu")
        tui._handle_key("0", 30)
        self.assertEqual(tui.mode, "home_menu")

        # [4] -> mqtt_menu -> [1] mqtt_scan_setup -> ESC -> mqtt_menu -> [0] -> home_menu
        tui._handle_key("4", 30)
        self.assertEqual(tui.mode, "mqtt_menu")
        tui._handle_key("1", 30)
        self.assertEqual(tui.mode, "mqtt_scan_setup")
        tui._handle_key("ESC", 30)
        self.assertEqual(tui.mode, "mqtt_menu")
        tui._handle_key("0", 30)
        self.assertEqual(tui.mode, "home_menu")

        # [5] -> rest_menu -> [1] rest_client_setup -> ESC -> rest_menu -> [0] -> home_menu
        tui._handle_key("5", 30)
        self.assertEqual(tui.mode, "rest_menu")
        tui._handle_key("1", 30)
        self.assertEqual(tui.mode, "rest_client_setup")
        tui._handle_key("ESC", 30)
        self.assertEqual(tui.mode, "rest_menu")
        tui._handle_key("0", 30)
        self.assertEqual(tui.mode, "home_menu")

        # [6] -> ws_menu -> [1] ws_server_setup -> ESC -> ws_menu -> [0] -> home_menu
        tui._handle_key("6", 30)
        self.assertEqual(tui.mode, "ws_menu")
        tui._handle_key("1", 30)
        self.assertEqual(tui.mode, "ws_server_setup")
        tui._handle_key("ESC", 30)
        self.assertEqual(tui.mode, "ws_menu")
        tui._handle_key("0", 30)
        self.assertEqual(tui.mode, "home_menu")

        # [7] -> bacnet_menu -> [0] -> home_menu
        tui._handle_key("7", 30)
        self.assertEqual(tui.mode, "bacnet_menu")
        tui._handle_key("0", 30)
        self.assertEqual(tui.mode, "home_menu")

        # [8] -> eip_menu -> [0] -> home_menu
        tui._handle_key("8", 30)
        self.assertEqual(tui.mode, "eip_menu")
        tui._handle_key("0", 30)
        self.assertEqual(tui.mode, "home_menu")

        # [9] -> hw_menu (System & Tools) -> [1] trend_csv_picker -> [0] hw_menu -> [4] help -> [0] hw_menu -> [0] home_menu
        tui._handle_key("9", 30)
        self.assertEqual(tui.mode, "hw_menu")
        tui._handle_key("1", 30)
        self.assertEqual(tui.mode, "trend_csv_picker")
        tui._handle_key("0", 30)
        self.assertEqual(tui.mode, "hw_menu")
        tui._handle_key("4", 30)
        self.assertEqual(tui.mode, "help")
        tui._handle_key("0", 30)
        self.assertEqual(tui.mode, "hw_menu")
        tui._handle_key("0", 30)
        self.assertEqual(tui.mode, "home_menu")

        # [0] on home_menu quits cleanly
        self.assertTrue(tui._handle_key("0", 30))

    def test_ping_session_stats_exports_and_cli_flags(self) -> None:
        replies = iter([(True, 1.25, 64), (False, None, None), (True, 2.75, 64)])
        res = run_ping_session(
            target="127.0.0.1",
            count=3,
            interval=0.0,
            timeout=0.5,
            ping_fn=lambda _ip, _to: next(replies),
        )
        self.assertEqual(res.resolved_ip, "127.0.0.1")
        self.assertEqual(res.sent_count, 3)
        self.assertEqual(res.received_count, 2)
        self.assertEqual(res.lost_count, 1)
        self.assertAlmostEqual(res.loss_pct, 33.3, places=1)
        self.assertEqual(res.min_rtt_ms, 1.25)
        self.assertEqual(res.avg_rtt_ms, 2.0)
        self.assertEqual(res.max_rtt_ms, 2.75)
        self.assertEqual(res.last_ttl, 64)

        with tempfile.TemporaryDirectory() as tmp:
            jpath = os.path.join(tmp, "ping.json")
            cpath = os.path.join(tmp, "ping.csv")
            mpath = os.path.join(tmp, "ping.md")
            export_ping_json(res, jpath)
            export_ping_csv(res, cpath)
            export_ping_markdown(res, mpath)
            with open(jpath, "r", encoding="utf-8") as jf:
                data = json.load(jf)
            self.assertEqual(data["scan_type"], "ping")
            self.assertEqual(data["received_count"], 2)
            self.assertTrue(os.path.getsize(cpath) > 20)
            self.assertTrue(os.path.getsize(mpath) > 30)

        parser = build_parser()
        args = parser.parse_args(["--ping", "8.8.8.8", "--ping-count", "5", "--ping-interval", "0.5"])
        self.assertEqual(args.ping, "8.8.8.8")
        self.assertEqual(args.ping_count, 5)
        self.assertEqual(args.ping_interval, 0.5)

    def test_tui_ping_custom_ip_live_loopback(self) -> None:
        tui = ScannerTUI()
        tui._handle_key("2", 30)
        self.assertEqual(tui.mode, "ping_setup")
        tui.ping_form["target"] = "127.0.0.1"
        tui.ping_form["count"] = "2"
        tui.ping_form["interval"] = "0"
        tui.ping_form["timeout"] = "1.0"
        fields = tui._ping_setup_fields()
        tui.ping_setup_cursor = len(fields) - 1
        tui._handle_ping_setup_key("ENTER")
        self.assertEqual(tui.mode, "ping")
        try:
            if tui.ping_thread:
                tui.ping_thread.join(timeout=5.0)
            self.assertIsNotNone(tui.ping_result)
            self.assertEqual(tui.ping_result.sent_count, 2)
            self.assertGreaterEqual(tui.ping_result.received_count, 1)
            frame = tui._build_frame(120, 30)
            self.assertTrue(len(frame) <= 30)
            # Press [0] -> return to home_menu
            tui._handle_key("0", 30)
            self.assertEqual(tui.mode, "home_menu")
        finally:
            tui._stop_all_background()


class TestMqttSuite(unittest.TestCase):
    def test_mqtt_codec_and_wildcard_matching(self) -> None:
        self.assertEqual(mqtt_encode_remaining_length(0), b"\x00")
        self.assertEqual(mqtt_encode_remaining_length(127), b"\x7f")
        self.assertEqual(mqtt_encode_remaining_length(128), b"\x80\x01")
        self.assertEqual(mqtt_encode_remaining_length(16384), b"\x80\x80\x01")

        conn_pkt = mqtt_build_connect("cli-1", keepalive=45, username="alice", password="pw")
        parsed_conn = mqtt_parse_connect(conn_pkt[2:])
        self.assertEqual(parsed_conn["client_id"], "cli-1")
        self.assertEqual(parsed_conn["keepalive"], 45)
        self.assertEqual(parsed_conn["username"], "alice")
        self.assertEqual(parsed_conn["password"], "pw")

        pub_pkt = mqtt_build_publish("factory/temp", b"24.5", qos=1, retain=True, packet_id=7)
        topic, payload, qos, retain, pid = mqtt_parse_publish(pub_pkt[0] & 0x0F, pub_pkt[2:])
        self.assertEqual(topic, "factory/temp")
        self.assertEqual(payload, b"24.5")
        self.assertEqual(qos, 1)
        self.assertTrue(retain)
        self.assertEqual(pid, 7)

        # MQTT 3.1.1 wildcard matching rules
        self.assertTrue(mqtt_topic_matches("#", "a/b/c"))
        self.assertTrue(mqtt_topic_matches("factory/+/temp", "factory/line1/temp"))
        self.assertFalse(mqtt_topic_matches("factory/+/temp", "factory/line1/line2/temp"))
        self.assertTrue(mqtt_topic_matches("sport/#", "sport"))
        self.assertTrue(mqtt_topic_matches("sport/#", "sport/tennis/p1"))
        self.assertFalse(mqtt_topic_matches("#", "$SYS/broker/version"))
        self.assertFalse(mqtt_topic_matches("+/broker/version", "$SYS/broker/version"))
        self.assertTrue(mqtt_topic_matches("$SYS/#", "$SYS/broker/version"))

    def test_mini_broker_scan_client_sub_pub_retain_auth_and_exports(self) -> None:
        # 1. Anonymous Mini Broker live test
        brk = MiniMqttBroker(bind_ip="127.0.0.1", port=0, allow_anonymous=True)
        brk.start()
        try:
            port = brk.bound_address[1]
            self.assertTrue(brk.is_running)

            # Scan finds broker as anonymous + reads $SYS/broker/version
            scan_res = scan_mqtt_brokers("127.0.0.1", port=port, timeout=1.0, check_sys=True)
            self.assertEqual(scan_res.online_count, 1)
            self.assertEqual(scan_res.brokers[0].auth_status, "anonymous")
            self.assertIn("MiniBroker", scan_res.brokers[0].sys_broker_version or "")

            # Subscriber + Publisher clients
            rx_evt = threading.Event()
            rx_msgs = []
            sub = MqttClient("127.0.0.1", port=port, client_id="sub-1", on_message=lambda m: (rx_msgs.append(m), rx_evt.set()) if m.direction == "RX" else None)
            pub = MqttClient("127.0.0.1", port=port, client_id="pub-1")
            sub.connect()
            pub.connect()
            try:
                sub.subscribe(["factory/+/temp"], qos=1)
                time.sleep(0.08)
                pub.publish("factory/line1/temp", '{"val":28.4}', qos=1, retain=True)
                self.assertTrue(rx_evt.wait(timeout=2.0))
                self.assertEqual(rx_msgs[0].topic, "factory/line1/temp")
                self.assertEqual(rx_msgs[0].payload_text, '{"val":28.4}')

                # Auto-publisher json_sensor step
                ap = MqttAutoPublisher(pub, topic="factory/line2/temp", pattern="json_sensor", interval_sec=1.0)
                sent_m = ap.step()
                self.assertIsNotNone(sent_m)
                self.assertIn("temp_c", sent_m.payload_text)

                # New client receives retained message immediately on subscribe
                ret_evt = threading.Event()
                ret_msgs = []
                sub2 = MqttClient("127.0.0.1", port=port, client_id="sub-2", on_message=lambda m: (ret_msgs.append(m), ret_evt.set()) if m.direction == "RX" else None)
                sub2.connect()
                try:
                    sub2.subscribe(["factory/line1/temp"], qos=0)
                    self.assertTrue(ret_evt.wait(timeout=2.0))
                    self.assertTrue(ret_msgs[0].retain)
                    self.assertEqual(ret_msgs[0].payload_text, '{"val":28.4}')
                finally:
                    sub2.disconnect()

                # Exports (scan + messages)
                with tempfile.TemporaryDirectory() as tmp:
                    sj = os.path.join(tmp, "ms.json")
                    sc = os.path.join(tmp, "ms.csv")
                    sm = os.path.join(tmp, "ms.md")
                    export_mqtt_scan_json(scan_res, sj)
                    export_mqtt_scan_csv(scan_res, sc)
                    export_mqtt_scan_markdown(scan_res, sm)
                    with open(sj, "r", encoding="utf-8") as f:
                        self.assertEqual(json.load(f)["online_count"], 1)
                    self.assertTrue(os.path.getsize(sc) > 20)
                    self.assertTrue(os.path.getsize(sm) > 30)

                    mj = os.path.join(tmp, "mm.json")
                    mc = os.path.join(tmp, "mm.csv")
                    mm = os.path.join(tmp, "mm.md")
                    export_mqtt_messages_json(brk.get_messages(), mj)
                    export_mqtt_messages_csv(brk.get_messages(), mc)
                    export_mqtt_messages_markdown(brk.get_messages(), mm)
                    with open(mj, "r", encoding="utf-8") as f:
                        self.assertGreaterEqual(json.load(f)["total_messages"], 2)
                    self.assertTrue(os.path.getsize(mc) > 20)
                    self.assertTrue(os.path.getsize(mm) > 30)
            finally:
                pub.disconnect()
                sub.disconnect()
        finally:
            brk.stop()

        # 2. Auth-Required Mini Broker test
        auth_brk = MiniMqttBroker(bind_ip="127.0.0.1", port=0, allow_anonymous=False, username="admin", password="secret")
        auth_brk.start()
        try:
            aport = auth_brk.bound_address[1]
            s_anon = scan_mqtt_brokers("127.0.0.1", port=aport, timeout=1.0)
            self.assertEqual(s_anon.online_count, 1)
            self.assertEqual(s_anon.brokers[0].auth_status, "auth_required")

            s_ok = scan_mqtt_brokers("127.0.0.1", port=aport, username="admin", password="secret", timeout=1.0)
            self.assertEqual(s_ok.brokers[0].auth_status, "auth_ok")

            bad_cli = MqttClient("127.0.0.1", port=aport, username="admin", password="wrong")
            with self.assertRaises(ConnectionError):
                bad_cli.connect()

            good_cli = MqttClient("127.0.0.1", port=aport, username="admin", password="secret")
            good_cli.connect()
            self.assertTrue(good_cli.is_connected)
            good_cli.disconnect()
        finally:
            auth_brk.stop()

    def test_cli_mqtt_flags(self) -> None:
        parser = build_parser()
        a1 = parser.parse_args(["--mqtt-scan", "192.168.1.0/24", "--mqtt-tls", "--mqtt-port", "8883"])
        self.assertEqual(a1.mqtt_scan, "192.168.1.0/24")
        self.assertTrue(a1.mqtt_tls)
        self.assertEqual(a1.mqtt_port, 8883)

        a2 = parser.parse_args([
            "--mqtt-pub", "127.0.0.1:1883",
            "--mqtt-topic", "sensor/1",
            "--mqtt-pattern", "sine",
            "--mqtt-qos", "1",
            "--mqtt-retain",
            "--mqtt-count", "3",
        ])
        self.assertEqual(a2.mqtt_pub, "127.0.0.1:1883")
        self.assertEqual(a2.mqtt_topic, "sensor/1")
        self.assertEqual(a2.mqtt_pattern, "sine")
        self.assertEqual(a2.mqtt_qos, 1)
        self.assertTrue(a2.mqtt_retain)
        self.assertEqual(a2.mqtt_count, 3)

        a3 = parser.parse_args(["--mqtt-broker", "--mqtt-port", "1884", "--mqtt-require-auth", "--mqtt-user", "u", "--mqtt-pass", "p"])
        self.assertEqual(a3.mqtt_broker, "0.0.0.0")
        self.assertEqual(a3.mqtt_port, 1884)
        self.assertTrue(a3.mqtt_require_auth)

    def test_tui_mqtt_numeric_menu_end_to_end(self) -> None:
        tui = ScannerTUI()
        try:
            # Main Menu [4] -> MQTT Menu -> [3] Mini Broker Setup -> Start on 127.0.0.1:0
            tui._handle_key("4", 30)
            self.assertEqual(tui.mode, "mqtt_menu")
            tui._handle_key("3", 30)
            self.assertEqual(tui.mode, "mqtt_broker_setup")
            tui.mqtt_brk_form["bind_ip"] = "127.0.0.1"
            tui.mqtt_brk_form["port"] = "0"
            bfields = tui._mqtt_broker_setup_fields()
            tui.mqtt_brk_setup_cursor = len(bfields) - 1
            tui._handle_mqtt_broker_setup_key("ENTER")
            self.assertEqual(tui.mode, "mqtt_broker")
            self.assertIsNotNone(tui.mqtt_broker)
            self.assertTrue(tui.mqtt_broker.is_running)
            bport = tui.mqtt_broker.bound_address[1]

            # Back to MQTT Menu via [0] (broker stays running in background!)
            tui._handle_key("0", 30)
            self.assertEqual(tui.mode, "mqtt_menu")

            # [1] MQTT Broker Scan -> scan 127.0.0.1:bport
            tui._handle_key("1", 30)
            self.assertEqual(tui.mode, "mqtt_scan_setup")
            tui.mqtt_scan_form["target_spec"] = "127.0.0.1"
            tui.mqtt_scan_form["port"] = str(bport)
            sfields = tui._mqtt_scan_setup_fields()
            tui.mqtt_scan_setup_cursor = len(sfields) - 1
            tui._handle_mqtt_scan_setup_key("ENTER")
            self.assertEqual(tui.mode, "mqtt_scan")
            if tui.mqtt_scan_thread:
                tui.mqtt_scan_thread.join(timeout=3.0)
            self.assertIsNotNone(tui.mqtt_scan_result)
            self.assertEqual(tui.mqtt_scan_result.online_count, 1)

            # [4] Connect Client directly from scan result -> mqtt_client_setup -> Connect
            tui._handle_key("4", 30)
            self.assertEqual(tui.mode, "mqtt_client_setup")
            self.assertEqual(tui.mqtt_cli_port, bport)
            cfields = tui._mqtt_client_setup_fields()
            tui.mqtt_cli_setup_cursor = len(cfields) - 1
            tui._handle_mqtt_client_setup_key("ENTER")
            self.assertEqual(tui.mode, "mqtt_client")
            self.assertIsNotNone(tui.mqtt_client)
            self.assertTrue(tui.mqtt_client.is_connected)

            # Publish inline via [4] -> topic=payload
            tui._handle_key("4", 30)
            self.assertEqual(tui.mqtt_cli_prompt, "publish")
            tui.mqtt_cli_prompt_buf = "factory/btn=PRESSED"
            tui._handle_mqtt_client_key("ENTER")
            time.sleep(0.15)
            msgs = tui.mqtt_client.get_messages()
            self.assertTrue(any(m.topic == "factory/btn" and m.payload_text == "PRESSED" and m.direction == "RX" for m in msgs))

            # Toggle Auto-Publish ON via [6] and render both mqtt_client & mqtt_broker frames
            tui._handle_key("6", 30)
            self.assertTrue(tui.mqtt_autopub_on)
            self.assertTrue(len(tui._build_frame(120, 32)) <= 32)
            tui.mode = "mqtt_broker"
            self.assertTrue(len(tui._build_frame(120, 32)) <= 32)
        finally:
            tui._stop_all_background()


class TestRestAndWebSocketSuite(unittest.TestCase):
    def test_rest_mock_server_and_client_all_methods_cors_auth_exports(self) -> None:
        self.assertEqual(parse_rest_headers_spec("X-A: 1; X-B: hello"), {"X-A": "1", "X-B": "hello"})
        self.assertEqual(parse_rest_headers_spec('{"X-Json":"ok"}'), {"X-Json": "ok"})

        srv = MockRestServer(
            bind_ip="127.0.0.1",
            port=0,
            endpoint_path="/api/data",
            allow_any_path=False,
            status_code=200,
            pattern="json_sensor",
            cors_enabled=True,
        )
        srv.set_route("/api/custom", '{"custom":true,"seq":{seq}}', status_code=201)
        srv.start()
        try:
            port = srv.bound_address[1]
            self.assertTrue(srv.is_running)

            # 1. GET default endpoint with Bearer auth
            r1 = send_rest_request(
                url=f"http://127.0.0.1:{port}/api/data",
                method="GET",
                auth_type="bearer",
                auth_token="tok123",
                timeout=2.0,
            )
            self.assertTrue(r1.ok)
            self.assertEqual(r1.status_code, 200)
            self.assertEqual(r1.resp_headers.get("Access-Control-Allow-Origin"), "*")
            body1 = json.loads(r1.resp_body)
            self.assertIn("temp_c", body1)

            # 2. Custom route returns 201 + custom JSON
            r2 = send_rest_request(
                url=f"http://127.0.0.1:{port}/api/custom",
                method="GET",
                auth_type="apikey",
                auth_token="k-999",
                api_key_header="X-My-Key",
                timeout=2.0,
            )
            self.assertTrue(r2.ok)
            self.assertEqual(r2.status_code, 201)
            self.assertTrue(json.loads(r2.resp_body)["custom"])

            # 3. Strict path 404 on unknown route
            r3 = send_rest_request(url=f"http://127.0.0.1:{port}/unknown", method="GET", timeout=2.0)
            self.assertFalse(r3.ok)
            self.assertEqual(r3.status_code, 404)

            # 4. OPTIONS CORS preflight returns 204
            r4 = send_rest_request(url=f"http://127.0.0.1:{port}/api/data", method="OPTIONS", timeout=2.0)
            self.assertEqual(r4.status_code, 204)
            self.assertEqual(r4.resp_headers.get("Access-Control-Allow-Origin"), "*")

            # 5. Switch to echo pattern & POST JSON with Basic auth
            srv.pattern = "echo"
            r5 = send_rest_request(
                url=f"http://127.0.0.1:{port}/api/data",
                method="POST",
                body='{"cmd":"start"}',
                auth_type="basic",
                auth_user="admin",
                auth_pass="pw",
                timeout=2.0,
            )
            self.assertEqual(r5.status_code, 200)
            echo_obj = json.loads(r5.resp_body)
            self.assertEqual(echo_obj["method"], "POST")
            self.assertEqual(echo_obj["body"], {"cmd": "start"})
            self.assertTrue(any(k.lower() == "authorization" and v.startswith("Basic ") for k, v in echo_obj["headers"].items()))

            # 6. Poll 2 times
            recs = poll_rest_api(f"http://127.0.0.1:{port}/api/data", count=2, interval=0.0, timeout=2.0)
            self.assertEqual(len(recs), 2)

            # 7. Exports (client history + server logs)
            logs = srv.get_logs()
            self.assertGreaterEqual(len(logs), 5)
            with tempfile.TemporaryDirectory() as tmp:
                cj = os.path.join(tmp, "rc.json")
                cc = os.path.join(tmp, "rc.csv")
                cm = os.path.join(tmp, "rc.md")
                export_rest_history_json([r1, r2, r5], cj)
                export_rest_history_csv([r1, r2, r5], cc)
                export_rest_history_markdown([r1, r2, r5], cm)
                with open(cj, "r", encoding="utf-8") as f:
                    self.assertEqual(json.load(f)["total_calls"], 3)
                self.assertTrue(os.path.getsize(cc) > 20)
                self.assertTrue(os.path.getsize(cm) > 30)

                sj = os.path.join(tmp, "rs.json")
                sc = os.path.join(tmp, "rs.csv")
                sm = os.path.join(tmp, "rs.md")
                export_rest_server_logs_json(logs, sj)
                export_rest_server_logs_csv(logs, sc)
                export_rest_server_logs_markdown(logs, sm)
                with open(sj, "r", encoding="utf-8") as f:
                    self.assertGreaterEqual(json.load(f)["total_requests"], 5)
                self.assertTrue(os.path.getsize(sc) > 20)
                self.assertTrue(os.path.getsize(sm) > 30)
        finally:
            srv.stop()

    def test_websocket_codec_and_live_server_client_roundtrip(self) -> None:
        # RFC 6455 Section 1.3 official test vector
        self.assertEqual(
            ws_compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        )
        raw_frame = ws_build_frame(b"hello", mask=False)
        self.assertEqual(raw_frame, b"\x81\x05hello")

        srv = WebSocketSimServer(
            bind_ip="127.0.0.1",
            port=0,
            path="/ws",
            accept_any_path=False,
            reply_mode="echo",
            pattern="json_sensor",
        )
        srv.start()
        try:
            port = srv.bound_address[1]
            self.assertTrue(srv.is_running)

            # Wrong path must fail handshake (404) when accept_any_path=False
            bad_cli = WebSocketClient(f"ws://127.0.0.1:{port}/wrong", timeout=2.0)
            with self.assertRaises(ConnectionError):
                bad_cli.connect()

            # Connect 2 clients to /ws
            rx1_ev = threading.Event()
            rx2_ev = threading.Event()
            rx1_msgs = []
            rx2_msgs = []

            c1 = WebSocketClient(
                f"ws://127.0.0.1:{port}/ws",
                timeout=2.0,
                on_message=lambda m: (rx1_msgs.append(m), rx1_ev.set()) if m.direction == "RX" else None,
            )
            c2 = WebSocketClient(
                f"ws://127.0.0.1:{port}/ws",
                timeout=2.0,
                on_message=lambda m: (rx2_msgs.append(m), rx2_ev.set()) if m.direction == "RX" else None,
            )
            c1.connect()
            c2.connect()
            try:
                time.sleep(0.08)
                self.assertEqual(srv.client_count, 2)

                # 1. Echo mode
                c1.send_text("hello-ws")
                self.assertTrue(rx1_ev.wait(timeout=2.0))
                self.assertEqual(rx1_msgs[-1].payload_text, "hello-ws")

                # 2. ack_json mode
                srv.reply_mode = "ack_json"
                rx1_ev.clear()
                c1.send_text("cmd-1")
                self.assertTrue(rx1_ev.wait(timeout=2.0))
                ack_obj = json.loads(rx1_msgs[-1].payload_text)
                self.assertEqual(ack_obj["ack"], True)
                self.assertEqual(ack_obj["received"], "cmd-1")

                # 3. broadcast mode (c1 sends -> c2 receives)
                srv.reply_mode = "broadcast"
                rx2_ev.clear()
                c1.send_text("bcast-msg")
                self.assertTrue(rx2_ev.wait(timeout=2.0))
                self.assertEqual(rx2_msgs[-1].payload_text, "bcast-msg")

                # 4. push_simulated_once reaches both clients
                rx1_ev.clear()
                rx2_ev.clear()
                pushed = srv.push_simulated_once()
                self.assertIn("temp_c", pushed)
                self.assertTrue(rx1_ev.wait(timeout=2.0))
                self.assertTrue(rx2_ev.wait(timeout=2.0))
                self.assertIn("temp_c", rx2_msgs[-1].payload_text)

                # 5. PING -> PONG does not break connection
                c1.send_ping(b"hb")
                time.sleep(0.08)
                self.assertTrue(c1.is_connected)

                # 6. Export WS messages (JSON/CSV/MD)
                with tempfile.TemporaryDirectory() as tmp:
                    wj = os.path.join(tmp, "ws.json")
                    wc = os.path.join(tmp, "ws.csv")
                    wm = os.path.join(tmp, "ws.md")
                    export_ws_messages_json(srv.get_messages(), wj)
                    export_ws_messages_csv(srv.get_messages(), wc)
                    export_ws_messages_markdown(srv.get_messages(), wm)
                    with open(wj, "r", encoding="utf-8") as f:
                        self.assertGreaterEqual(json.load(f)["total_messages"], 4)
                    self.assertTrue(os.path.getsize(wc) > 20)
                    self.assertTrue(os.path.getsize(wm) > 30)
            finally:
                c1.close()
                c2.close()
        finally:
            srv.stop()

    def test_cli_rest_and_ws_flags(self) -> None:
        parser = build_parser()
        a1 = parser.parse_args([
            "--rest", "http://127.0.0.1:8080/api/data",
            "--rest-method", "POST",
            "--rest-auth", "bearer",
            "--rest-token", "abc",
            "--rest-header", "X-Test: 1",
            "--rest-body", '{"x":1}',
            "--rest-count", "3",
        ])
        self.assertEqual(a1.rest, "http://127.0.0.1:8080/api/data")
        self.assertEqual(a1.rest_method, "POST")
        self.assertEqual(a1.rest_auth, "bearer")
        self.assertEqual(a1.rest_token, "abc")
        self.assertEqual(a1.rest_header, ["X-Test: 1"])
        self.assertEqual(a1.rest_count, 3)

        a2 = parser.parse_args([
            "--rest-mock",
            "--rest-port", "9090",
            "--rest-path", "/v1/telemetry",
            "--rest-status", "201",
            "--rest-pattern", "sine",
            "--rest-delay-ms", "25",
            "--rest-strict-path",
        ])
        self.assertEqual(a2.rest_mock, "0.0.0.0")
        self.assertEqual(a2.rest_port, 9090)
        self.assertEqual(a2.rest_path, "/v1/telemetry")
        self.assertEqual(a2.rest_status, 201)
        self.assertEqual(a2.rest_pattern, "sine")
        self.assertEqual(a2.rest_delay_ms, 25)
        self.assertTrue(a2.rest_strict_path)

        a3 = parser.parse_args([
            "--ws-sim",
            "--ws-port", "8766",
            "--ws-path", "/stream",
            "--ws-reply", "ack_json",
            "--ws-auto-push",
            "--ws-pattern", "increment",
        ])
        self.assertEqual(a3.ws_sim, "0.0.0.0")
        self.assertEqual(a3.ws_port, 8766)
        self.assertEqual(a3.ws_path, "/stream")
        self.assertEqual(a3.ws_reply, "ack_json")
        self.assertTrue(a3.ws_auto_push)
        self.assertEqual(a3.ws_pattern, "increment")

        a4 = parser.parse_args([
            "--ws-client", "ws://127.0.0.1:8766/stream",
            "--ws-send", "ping",
            "--ws-count", "2",
        ])
        self.assertEqual(a4.ws_client, "ws://127.0.0.1:8766/stream")
        self.assertEqual(a4.ws_send, "ping")
        self.assertEqual(a4.ws_count, 2)

    def test_tui_rest_and_ws_numeric_flows(self) -> None:
        tui = ScannerTUI()
        try:
            # --- REST API menu [5] -> [2] Mock REST Server -> start on 127.0.0.1:0 ---
            tui._handle_key("5", 30)
            self.assertEqual(tui.mode, "rest_menu")
            tui._handle_key("2", 30)
            self.assertEqual(tui.mode, "rest_server_setup")
            tui.rest_srv_form["bind_ip"] = "127.0.0.1"
            tui.rest_srv_form["port"] = "0"
            rfields = tui._rest_server_setup_fields()
            tui.rest_srv_setup_cursor = len(rfields) - 1
            tui._handle_rest_server_setup_key("ENTER")
            self.assertEqual(tui.mode, "rest_server")
            self.assertIsNotNone(tui.rest_server)
            self.assertTrue(tui.rest_server.is_running)
            rport = tui.rest_server.bound_address[1]

            # Back to rest_menu via [0] (server keeps running in background), then [1] REST Client
            tui._handle_key("0", 30)
            self.assertEqual(tui.mode, "rest_menu")
            tui._handle_key("1", 30)
            self.assertEqual(tui.mode, "rest_client_setup")
            tui.rest_form["url"] = f"http://127.0.0.1:{rport}/api/data"
            tui.rest_form["count"] = "1"
            tui.rest_form["interval"] = "0"
            cfields = tui._rest_client_setup_fields()
            tui.rest_setup_cursor = len(cfields) - 1
            tui._handle_rest_client_setup_key("ENTER")
            self.assertEqual(tui.mode, "rest_client")
            if tui.rest_thread:
                tui.rest_thread.join(timeout=3.0)
            self.assertEqual(len(tui.rest_records), 1)
            self.assertEqual(tui.rest_records[0].status_code, 200)
            self.assertTrue(len(tui._build_frame(120, 32)) <= 32)

            # Return to Main Menu: [0] -> rest_menu -> [0] -> home_menu
            tui._handle_key("0", 30)
            tui._handle_key("0", 30)
            self.assertEqual(tui.mode, "home_menu")

            # --- WebSocket menu [6] -> [1] WS Server Sim -> start on 127.0.0.1:0 ---
            tui._handle_key("6", 30)
            self.assertEqual(tui.mode, "ws_menu")
            tui._handle_key("1", 30)
            self.assertEqual(tui.mode, "ws_server_setup")
            tui.ws_srv_form["bind_ip"] = "127.0.0.1"
            tui.ws_srv_form["port"] = "0"
            wfields = tui._ws_server_setup_fields()
            tui.ws_srv_setup_cursor = len(wfields) - 1
            tui._handle_ws_server_setup_key("ENTER")
            self.assertEqual(tui.mode, "ws_server")
            self.assertIsNotNone(tui.ws_server)
            self.assertTrue(tui.ws_server.is_running)
            wport = tui.ws_server.bound_address[1]

            # Back to ws_menu via [0], then [2] WS Client -> connect & send message
            tui._handle_key("0", 30)
            self.assertEqual(tui.mode, "ws_menu")
            tui._handle_key("2", 30)
            self.assertEqual(tui.mode, "ws_client_setup")
            tui.ws_cli_form["url"] = f"ws://127.0.0.1:{wport}/ws"
            wcfields = tui._ws_client_setup_fields()
            tui.ws_cli_setup_cursor = len(wcfields) - 1
            tui._handle_ws_client_setup_key("ENTER")
            self.assertEqual(tui.mode, "ws_client")
            self.assertIsNotNone(tui.ws_client)
            self.assertTrue(tui.ws_client.is_connected)

            # Inline send via [4]
            tui._handle_key("4", 30)
            self.assertTrue(tui.ws_cli_prompt)
            tui.ws_cli_prompt_buf = "hello-from-tui"
            tui._handle_ws_client_key("ENTER")
            time.sleep(0.15)
            msgs = tui.ws_client.get_messages()
            self.assertTrue(any(m.direction == "RX" and m.payload_text == "hello-from-tui" for m in msgs))

            # Render both ws_client and ws_server frames
            self.assertTrue(len(tui._build_frame(120, 32)) <= 32)
            tui.mode = "ws_server"
            self.assertTrue(len(tui._build_frame(120, 32)) <= 32)
            tui.mode = "home_menu"
            self.assertTrue(len(tui._build_frame(120, 32)) <= 32)
        finally:
            tui._stop_all_background()


class TestTrendAndLinuxTerminal(unittest.TestCase):
    def test_extract_numeric_fields_scalar_json_and_kv(self) -> None:
        self.assertEqual(extract_numeric_fields("24.5", prefix="sensor/t"), [("sensor/t", 24.5)])
        js = '{"ok":true,"seq":3,"temp_c":26.4,"hum_pct":58,"meta":{"v":3.3}}'
        fields = dict(extract_numeric_fields(js, prefix="line1"))
        self.assertNotIn("line1::ok", fields)
        self.assertAlmostEqual(fields["line1::temp_c"], 26.4)
        self.assertAlmostEqual(fields["line1::hum_pct"], 58.0)
        self.assertAlmostEqual(fields["line1::meta.v"], 3.3)
        kv = dict(extract_numeric_fields("temp=21.5 pressure=101.3"))
        self.assertAlmostEqual(kv["temp"], 21.5)
        self.assertAlmostEqual(kv["pressure"], 101.3)

    def test_trend_session_braille_ascii_filter_and_csv_datarecord(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rec_dir = os.path.join(tmp, "datarecord")
            ts = TrendSession(protocol="modbus", title="Test Modbus Trend", window_size=60, record_dir=rec_dir)
            ts.add_sample({"HR[0]": 10.0, "HR[1]": 20.0})
            ts.add_sample({"HR[0]": 15.0, "HR[1]": 25.0})

            # Start CSV recording into datarecord/
            csv_path = ts.start_record(record_dir=rec_dir)
            self.assertTrue(ts.is_recording)
            self.assertTrue(os.path.isdir(rec_dir))
            self.assertTrue(csv_path.startswith(rec_dir))

            ts.add_sample({"HR[0]": 18.0, "HR[1]": 28.0})
            # Add a brand new dynamic channel mid-recording -> header must expand cleanly!
            ts.add_sample({"HR[0]": 22.0, "HR[1]": 31.0, "HR[2]": 99.5})

            # Render all 4 smooth styles: line, area, smooth, braille
            l_lines = render_trend_chart(ts, width=80, height=12)
            self.assertEqual(len(l_lines), 12)
            self.assertTrue(any(any(ch in "─│╭╮╰╯" for ch in ln) for ln in l_lines))
            self.assertTrue(any("┄" in ln for ln in l_lines))

            ts.style = "area"
            a_lines = render_trend_chart(ts, width=80, height=12)
            self.assertEqual(len(a_lines), 12)
            self.assertTrue(any(any(ch in "▁▂▃▄▅▆▇█" for ch in ln) for ln in a_lines))

            ts.style = "smooth"
            s_lines = render_trend_chart(ts, width=80, height=12)
            self.assertEqual(len(s_lines), 12)
            self.assertTrue(any(any(0x2800 <= ord(ch) <= 0x28FF for ch in ln) for ln in s_lines))

            ts.style = "braille"
            b_lines = render_trend_chart(ts, width=80, height=12)
            self.assertEqual(len(b_lines), 12)
            self.assertTrue(any(any(0x2800 <= ord(ch) <= 0x28FF for ch in ln) for ln in b_lines))

            # Stop recording & validate CSV content
            saved_path, row_cnt = ts.stop_record()
            self.assertFalse(ts.is_recording)
            self.assertEqual(saved_path, csv_path)
            self.assertEqual(row_cnt, 2)
            with open(csv_path, "r", encoding="utf-8") as f:
                rows = list(csv.reader(f))
            self.assertEqual(rows[0], ["timestamp", "elapsed_sec", "HR[0]", "HR[1]", "HR[2]"])
            self.assertEqual(len(rows), 3)  # header + 2 recorded rows
            self.assertEqual(float(rows[1][2]), 18.0)
            self.assertEqual(rows[1][4], "")
            self.assertEqual(float(rows[2][4]), 99.5)

            # Channel filter & Y-bounds
            ts.set_channel_filter("0,2")
            chs = {c.name: c.enabled for c in ts.get_channels()}
            self.assertTrue(chs["HR[0]"])
            self.assertFalse(chs["HR[1]"])
            self.assertTrue(chs["HR[2]"])
            ts.set_y_bounds(0.0, 100.0)
            self.assertEqual((ts.y_min_fixed, ts.y_max_fixed), (0.0, 100.0))

    def test_tui_trend_across_all_protocols_and_csv_record(self) -> None:
        tui = ScannerTUI()
        with tempfile.TemporaryDirectory() as tmp:
            tui.trend_record_dir = os.path.join(tmp, "datarecord")
            try:
                # 1. Ping -> [5] Trend
                tui.ping_result = run_ping_session(
                    target="127.0.0.1",
                    count=2,
                    interval=0.0,
                    ping_fn=lambda _ip, _t: (True, 1.5, 64),
                )
                tui.mode = "ping"
                tui._handle_key("5", 30)
                self.assertEqual(tui.mode, "trend")
                self.assertEqual(tui.trend_source, "ping")
                self.assertTrue(any(c.name == "RTT (ms)" for c in tui.trend_session.get_channels()))

                # 2. Modbus Poller -> [8] Trend + live Start/Stop REC ([2]) + Scale ([8])
                tui.mb_proto = "tcp"
                tui.mb_fc = 3
                tui.mb_addr = 0
                tui.mb_result = poll_modbus_rtu(
                    com_port="COM1",
                    count=2,
                    interval=0.0,
                    quantity=2,
                    transport=type(
                        "_DummyTr",
                        (),
                        {
                            "exchange": lambda _s, _a, _e, _t: build_rtu_adu(1, struct.pack(">BB2H", 3, 4, 250, 65526)),
                            "close": lambda _s: None,
                        },
                    )(),
                )
                tui.mode = "modbus"
                tui._handle_key("8", 30)
                self.assertEqual(tui.mode, "trend")
                self.assertEqual(tui.trend_source, "modbus")
                self.assertEqual(len(tui.trend_session.get_channels()), 2)

                # Start recording via [2], feed a live Modbus sample, then Stop recording via [2]
                tui._handle_key("2", 30)
                self.assertTrue(tui.trend_session.is_recording)
                tui._feed_trend_modbus_sample(
                    ModbusPollSample(cycle=3, timestamp="2026-12-15T01:00:00Z", ok=True, rtt_ms=1.0, values=[265, 65520]),
                    fc=3,
                    addr=0,
                )
                rec_path = tui.trend_session.record_filepath
                tui._handle_key("2", 30)
                self.assertFalse(tui.trend_session.is_recording)
                self.assertTrue(rec_path and os.path.isfile(rec_path))
                self.assertTrue(os.path.getsize(rec_path) > 25)

                # Cycle Modbus decode/scale via [8] (UINT16 -> INT16), Style via [5] (line -> area), Window via [4]
                tui._handle_key("8", 30)
                self.assertAlmostEqual(tui.trend_session.get_channels()[1].last_value, -10.0)
                self.assertEqual(tui.trend_session.style, "line")
                tui._handle_key("5", 30)
                self.assertEqual(tui.trend_session.style, "area")
                tui._handle_key("4", 30)
                self.assertEqual(tui.trend_session.window_size, 240)
                tui._handle_key("4", 30)
                self.assertEqual(tui.trend_session.window_size, 500)
                tui._handle_key("4", 30)
                self.assertEqual(tui.trend_session.window_size, 1000)
                self.assertTrue(len(tui._build_frame(140, 36)) <= 36)
                self.assertTrue(len(tui._build_frame(80, 24)) <= 24)

                # 3. Verify Trend key entry on remaining protocols: modbus_sim, mqtt_client, mqtt_broker, rest_client, rest_server, ws_client, ws_server
                for src_mode, key in (
                    ("modbus_sim", "9"),
                    ("mqtt_client", "7"),
                    ("mqtt_broker", "7"),
                    ("rest_client", "5"),
                    ("rest_server", "7"),
                    ("ws_client", "6"),
                    ("ws_server", "8"),
                ):
                    tui.mode = src_mode
                    tui._handle_key(key, 30)
                    self.assertEqual(tui.mode, "trend", f"{src_mode} key {key} should open trend")
                    self.assertEqual(tui.trend_source, src_mode)
                    self.assertTrue(len(tui._build_frame(120, 30)) <= 30)
                    # [0] returns to origin screen
                    tui._handle_key("0", 30)
                    self.assertEqual(tui.mode, src_mode)
            finally:
                tui._stop_all_background()

    def test_posix_escape_sequence_and_numpad_decoding(self) -> None:
        self.assertEqual(_decode_posix_escape_seq("[A"), "UP")
        self.assertEqual(_decode_posix_escape_seq("OA"), "UP")
        self.assertEqual(_decode_posix_escape_seq("[B"), "DOWN")
        self.assertEqual(_decode_posix_escape_seq("[C"), "RIGHT")
        self.assertEqual(_decode_posix_escape_seq("[D"), "LEFT")
        self.assertEqual(_decode_posix_escape_seq("[7~"), "HOME")
        self.assertEqual(_decode_posix_escape_seq("[8~"), "END")
        self.assertEqual(_decode_posix_escape_seq("OH"), "HOME")
        self.assertEqual(_decode_posix_escape_seq("OF"), "END")
        # Linux Application Keypad (Numpad) digits & Enter
        for seq, expected in (("Op", "0"), ("Oq", "1"), ("Or", "2"), ("Os", "3"), ("Oy", "9"), ("OM", "ENTER")):
            self.assertEqual(_decode_posix_escape_seq(seq), expected)
        self.assertEqual(_decode_posix_escape_seq(""), "ESC")

    def test_trend_csv_loader_pan_zoom_tui_picker_and_cli_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rec_dir = os.path.join(tmp, "datarecord")
            rec_s = TrendSession(protocol="modbus", title="Rec", record_dir=rec_dir)
            csv_path = rec_s.start_record(record_dir=rec_dir)
            for i in range(150):
                rec_s.add_sample(
                    {"HR[0]": 20.0 + (i % 30), "HR[1]": 50.0 + (i % 15)},
                    mono_ts=float(i) * 0.5,
                )
            _, saved_rows = rec_s.stop_record()
            self.assertEqual(saved_rows, 150)

            # Discover CSV files in datarecord/
            found = list_trend_csv_files(rec_dir)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["path"], csv_path)

            # Load into playback TrendSession
            loaded = load_trend_from_csv(csv_path)
            self.assertTrue(loaded.is_playback)
            self.assertEqual(loaded.total_samples, 150)
            self.assertEqual([c.name for c in loaded.get_channels()], ["HR[0]", "HR[1]"])

            # Zoom to 60 and pan left/right/home/end
            loaded.window_size = 60
            off1 = loaded.pan_view(-20)
            self.assertEqual(off1, 20)
            off2 = loaded.pan_to_start()
            self.assertEqual(off2, 90)
            off3 = loaded.pan_to_end()
            self.assertEqual(off3, 0)

            # TUI Main Menu [9] System & Tools -> [1] trend_csv_picker -> ENTER -> opens playback Trend
            tui = ScannerTUI()
            tui.trend_record_dir = rec_dir
            try:
                tui._handle_key("9", 30)
                self.assertEqual(tui.mode, "hw_menu")
                tui._handle_key("1", 30)
                self.assertEqual(tui.mode, "trend_csv_picker")
                self.assertEqual(len(tui.trend_csv_files), 1)
                self.assertTrue(len(tui._build_frame(120, 30)) <= 30)

                tui._handle_key("ENTER", 30)
                self.assertEqual(tui.mode, "trend")
                self.assertTrue(tui.trend_session.is_playback)
                self.assertEqual(tui.trend_session.total_samples, 150)

                # Zoom to 60 via [4], pan left via LEFT, then Fit ALL via [3]
                tui.trend_session.window_size = 60
                tui._handle_key("LEFT", 30)
                self.assertGreater(tui.trend_session.view_offset, 0)
                tui._handle_key("3", 30)
                self.assertEqual(tui.trend_session.window_size, 0)
                self.assertEqual(tui.trend_session.view_offset, 0)
                self.assertTrue(len(tui._build_frame(120, 30)) <= 30)

                # Custom path prompt via [2] (OpenCSV) -> [2] (Custom Path)
                tui._handle_key("2", 30)
                self.assertEqual(tui.mode, "trend_csv_picker")
                tui._handle_key("2", 30)
                self.assertTrue(tui.trend_csv_prompt)
                tui.trend_csv_prompt_buf = csv_path
                tui._handle_key("ENTER", 30)
                self.assertEqual(tui.mode, "trend")
                self.assertEqual(tui.trend_session.source_csv_path, csv_path)
            finally:
                tui._stop_all_background()

        # Verify CLI --trend-csv & --trend-style flags
        parser = build_parser()
        args = parser.parse_args(["--trend-csv", "datarecord/sample.csv", "--trend-style", "area"])
        self.assertEqual(args.trend_csv, "datarecord/sample.csv")
        self.assertEqual(args.trend_style, "area")


class TestWebUiAndBilingual(unittest.TestCase):
    def test_tui_bilingual_en_vi_switching(self) -> None:
        tui = ScannerTUI()
        self.assertEqual(tui.lang, "en")
        en_frame = "\n".join(strip_ansi(l) for l in tui._build_frame(120, 32))
        self.assertIn("Select a tool", en_frame)
        self.assertIn("LANG: EN", en_frame)

        # Toggle EN -> VI via RIGHT arrow on home_menu
        tui._handle_key("RIGHT", 32)
        self.assertEqual(tui.lang, "vi")
        vi_frame = "\n".join(strip_ansi(l) for l in tui._build_frame(120, 32))
        self.assertIn("Chọn chức năng", vi_frame)
        self.assertIn("LANG: VI", vi_frame)

        # Open System & Tools [9] -> Help [4] and toggle VI -> EN via [1]
        tui._handle_key("9", 32)
        self.assertEqual(tui.mode, "hw_menu")
        tui._handle_key("4", 32)
        self.assertEqual(tui.mode, "help")
        tui._handle_key("1", 32)
        self.assertEqual(tui.lang, "en")
        help_en = "\n".join(strip_ansi(l) for l in tui._build_frame(120, 32))
        self.assertIn("English (EN)", help_en)

        tui_vi = ScannerTUI(lang="vi")
        self.assertEqual(tui_vi.lang, "vi")

    def test_web_server_html_api_protocols_trend_csv_and_cli_flags(self) -> None:
        parser = build_parser()
        a = parser.parse_args(["--web", "0.0.0.0", "--web-port", "9090", "--web-open", "--lang", "vi"])
        self.assertEqual(a.web, "0.0.0.0")
        self.assertEqual(a.web_port, 9090)
        self.assertTrue(a.web_open)
        self.assertEqual(a.lang, "vi")

        a_def = parser.parse_args(["--web"])
        self.assertEqual(a_def.web, "127.0.0.1")
        self.assertEqual(a_def.lang, "en")

        with tempfile.TemporaryDirectory() as tmp:
            rec_dir = os.path.join(tmp, "datarecord")
            srv = GBScannerWebServer(bind_ip="127.0.0.1", port=0, lang="en", record_dir=rec_dir)
            srv.start()
            try:
                port = srv.bound_address[1]
                base = f"http://127.0.0.1:{port}"

                # 1. Serve HTML SPA
                r_html = send_rest_request(f"{base}/", method="GET", timeout=3.0)
                self.assertEqual(r_html.status_code, 200)
                self.assertIn("<canvas", r_html.resp_body)
                self.assertIn("btn-lang-en", r_html.resp_body)
                self.assertIn("btn-lang-vi", r_html.resp_body)

                # 2. State + Language API
                st = json.loads(send_rest_request(f"{base}/api/state", method="GET", timeout=3.0).resp_body)
                self.assertEqual(st["lang"], "en")
                r_lang = send_rest_request(f"{base}/api/lang", method="POST", body='{"lang":"vi"}', timeout=3.0)
                self.assertEqual(json.loads(r_lang.resp_body)["lang"], "vi")

                # 3. Start Mock REST Server via Web API & query via REST Client API
                r_rs = send_rest_request(
                    f"{base}/api/rest/server/start",
                    method="POST",
                    body='{"bind_ip":"127.0.0.1","port":0,"path":"/api/demo","pattern":"json_sensor"}',
                    timeout=3.0,
                )
                rs_info = json.loads(r_rs.resp_body)
                self.assertTrue(rs_info["running"])
                mock_port = rs_info["bound_address"][1]

                send_rest_request(
                    f"{base}/api/rest/client/start",
                    method="POST",
                    body=json.dumps({"method": "GET", "url": f"http://127.0.0.1:{mock_port}/api/demo", "count": 1}),
                    timeout=3.0,
                )
                time.sleep(0.25)
                rc_st = json.loads(send_rest_request(f"{base}/api/rest/client/status", method="GET", timeout=3.0).resp_body)
                self.assertGreaterEqual(len(rc_st["records"]), 1)
                self.assertEqual(rc_st["records"][0]["status_code"], 200)

                # 4. Start Modbus Sim + Scan Modbus Slaves + Record Trend CSV + List & Reload CSV via Web API
                r_sim = send_rest_request(
                    f"{base}/api/modbus/sim/start",
                    method="POST",
                    body='{"protocol":"tcp","bind_ip":"127.0.0.1","port":0,"pattern":"sine","tick":0.1}',
                    timeout=3.0,
                )
                sim_info = json.loads(r_sim.resp_body)
                self.assertTrue(sim_info["running"])
                sim_port = sim_info["bound_address"][1]

                r_mbs = send_rest_request(
                    f"{base}/api/modbus/scan/start",
                    method="POST",
                    body=json.dumps({"protocol": "tcp", "target": "127.0.0.1", "port": sim_port, "unit_spec": "1-3", "timeout": 0.4}),
                    timeout=3.0,
                )
                self.assertEqual(r_mbs.status_code, 200)
                mbs_st = {}
                for _ in range(30):
                    mbs_st = json.loads(send_rest_request(f"{base}/api/modbus/scan/status", method="GET", timeout=3.0).resp_body)
                    if not mbs_st.get("scanning") and mbs_st.get("result"):
                        break
                    time.sleep(0.08)
                self.assertEqual(mbs_st.get("error", ""), "")
                self.assertGreaterEqual(mbs_st["result"]["online_count"], 1)
                self.assertEqual(mbs_st["result"]["slaves"][0]["unit_id"], 1)
                send_rest_request(f"{base}/api/trend/source", method="POST", body='{"source":"modbus_sim"}', timeout=3.0)
                r_rec = send_rest_request(f"{base}/api/trend/record/start", method="POST", body="{}", timeout=3.0)
                rec_fname = json.loads(r_rec.resp_body)["filename"]
                self.assertTrue(rec_fname.endswith(".csv"))
                time.sleep(0.4)
                send_rest_request(f"{base}/api/trend/data", method="GET", timeout=3.0)
                r_stop = send_rest_request(f"{base}/api/trend/record/stop", method="POST", body="{}", timeout=3.0)
                self.assertGreaterEqual(json.loads(r_stop.resp_body)["rows"], 1)

                csv_list = json.loads(send_rest_request(f"{base}/api/trend/csv/list", method="GET", timeout=3.0).resp_body)
                self.assertEqual(len(csv_list["files"]), 1)
                r_load = send_rest_request(
                    f"{base}/api/trend/csv/load",
                    method="POST",
                    body=json.dumps({"file": rec_fname}),
                    timeout=3.0,
                )
                loaded_d = json.loads(r_load.resp_body)
                self.assertTrue(loaded_d["is_playback"])
                self.assertGreaterEqual(loaded_d["total_samples"], 1)

                # 5. Hardware interfaces endpoint
                hw = json.loads(send_rest_request(f"{base}/api/hardware/ifaces", method="GET", timeout=5.0).resp_body)
                self.assertIn("adapters", hw)
            finally:
                srv.stop()


class TestMqtt5BacnetAndEipSuite(unittest.TestCase):
    def test_mqtt5_dual_broker_properties_and_cli_flags(self) -> None:
        from gbscanner.mqtt import MiniMqttBroker, MqttClient, parse_mqtt_user_props, probe_mqtt_broker

        parser = build_parser()
        a = parser.parse_args([
            "--mqtt-pub", "127.0.0.1",
            "--mqtt-version", "5.0",
            "--mqtt-content-type", "application/json",
            "--mqtt-msg-expiry", "120",
            "--mqtt-user-prop", "site=A1, unit=C",
        ])
        self.assertEqual(a.mqtt_version, "5.0")
        self.assertEqual(a.mqtt_content_type, "application/json")
        self.assertEqual(a.mqtt_msg_expiry, 120)
        self.assertEqual(parse_mqtt_user_props(a.mqtt_user_prop), [("site", "A1"), ("unit", "C")])

        brk = MiniMqttBroker("127.0.0.1", 0)
        brk.start()
        try:
            # Auto probe detects MQTT 5.0 + capabilities
            entry = probe_mqtt_broker("127.0.0.1", brk.port, version="auto", timeout=1.0)
            self.assertIsNotNone(entry)
            self.assertEqual(entry.protocol_version, "5.0")
            self.assertIn("topic_alias_max", entry.capabilities)

            # Dual clients: one MQTT 5.0 + one MQTT 3.1.1 talking through same MiniMqttBroker
            rx5 = []
            rx3 = []
            c5 = MqttClient("127.0.0.1", brk.port, version="5.0", on_message=lambda m: rx5.append(m))
            c3 = MqttClient("127.0.0.1", brk.port, version="3.1.1", on_message=lambda m: rx3.append(m))
            c5.connect()
            c3.connect()
            try:
                self.assertEqual(c5.version_label, "5.0")
                self.assertEqual(c3.version_label, "3.1.1")
                c5.subscribe("plant/#")
                c3.subscribe("plant/#")
                time.sleep(0.08)

                c5.publish(
                    "plant/temp",
                    '{"t":45.2}',
                    content_type="application/json",
                    message_expiry=60,
                    user_properties=[("site", "A1"), ("unit", "degC")],
                )
                time.sleep(0.15)
                rx5_in = [m for m in rx5 if m.direction == "RX"]
                rx3_in = [m for m in rx3 if m.direction == "RX"]
                self.assertTrue(rx5_in)
                self.assertTrue(rx3_in)
                self.assertEqual(rx5_in[0].protocol_version, "5.0")
                self.assertEqual(rx5_in[0].properties.get("content_type"), "application/json")
                self.assertIn(("site", "A1"), rx5_in[0].properties.get("user_properties", []))
                self.assertEqual(rx3_in[0].payload_text, '{"t":45.2}')
            finally:
                c5.disconnect()
                c3.disconnect()
        finally:
            brk.stop()

    def test_bacnet_ip_sim_discovery_objects_priority_write_poll_and_exports(self) -> None:
        from gbscanner.bacnet import (
            BacnetSimDevice,
            bacnet_read_object_list,
            bacnet_read_property,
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

        parser = build_parser()
        a = parser.parse_args(["--bacnet-poll", "127.0.0.1", "--bacnet-points", "AI:0,AV:0", "--bacnet-port", "47809"])
        self.assertEqual(a.bacnet_poll, "127.0.0.1")
        self.assertEqual(a.bacnet_port, 47809)

        sim = BacnetSimDevice(bind_host="127.0.0.1", port=0, device_id=3456, device_name="UnitTest-AHU", pattern="static")
        sim.start()
        try:
            scan = discover_bacnet_devices("127.0.0.1", port=sim.bound_port, timeout_sec=0.8)
            self.assertEqual(scan.online_count, 1)
            self.assertEqual(scan.devices[0].device_id, 3456)
            self.assertEqual(scan.devices[0].object_name, "UnitTest-AHU")
            self.assertIn("UnitTest-AHU", export_bacnet_scan_json(scan))
            self.assertIn("3456", export_bacnet_scan_csv(scan))
            self.assertIn("UnitTest-AHU", export_bacnet_scan_markdown(scan))

            objs, err = bacnet_read_object_list("127.0.0.1", 3456, port=sim.bound_port)
            self.assertIsNone(err)
            self.assertGreaterEqual(len(objs), 9)

            # WriteProperty at Priority 8 then Relinquish with Null
            ok, err, _ = bacnet_write_property("127.0.0.1", 2, 0, 27.5, priority=8, port=sim.bound_port)
            self.assertTrue(ok, err)
            ok, val, _, _ = bacnet_read_property("127.0.0.1", 2, 0, 85, port=sim.bound_port)
            self.assertTrue(ok)
            self.assertAlmostEqual(val, 27.5, places=2)

            ok, err, _ = bacnet_write_property("127.0.0.1", 2, 0, "null", priority=8, port=sim.bound_port)
            self.assertTrue(ok, err)
            ok, val2, _, _ = bacnet_read_property("127.0.0.1", 2, 0, 85, port=sim.bound_port)
            self.assertTrue(ok)
            self.assertAlmostEqual(val2, 21.0, places=2)

            poll = poll_bacnet_points("127.0.0.1", "AI:0, AV:0, BI:0", port=sim.bound_port, count=2, interval_sec=0.05)
            self.assertEqual(poll.success_count, 2)
            self.assertIn("AI:0", export_bacnet_poll_json(poll))
            self.assertIn("AI:0", export_bacnet_poll_csv(poll))
            self.assertIn("AI:0", export_bacnet_poll_markdown(poll))
        finally:
            sim.stop()

    def test_ethernet_ip_sim_discovery_cip_tag_write_poll_and_web_api(self) -> None:
        from gbscanner.ethernet_ip import (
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

        parser = build_parser()
        a = parser.parse_args(["--eip-poll", "127.0.0.1", "--eip-mode", "cip", "--eip-targets", "4/100/3", "--eip-slot", "0"])
        self.assertEqual(a.eip_mode, "cip")
        self.assertEqual(a.eip_slot, 0)

        sim = EipSimDevice(bind_host="127.0.0.1", port=0, product_name="UnitTest-Logix", pattern="static")
        sim.start()
        try:
            scan = discover_eip_devices("127.0.0.1", port=sim.bound_port, timeout_sec=0.8)
            self.assertEqual(scan.online_count, 1)
            self.assertEqual(scan.devices[0].product_name, "UnitTest-Logix")
            self.assertIn("UnitTest-Logix", export_eip_scan_json(scan))
            self.assertIn("UnitTest-Logix", export_eip_scan_csv(scan))
            self.assertIn("UnitTest-Logix", export_eip_scan_markdown(scan))

            with EipClient("127.0.0.1", port=sim.bound_port, slot=0) as cli:
                ok, raw, err = cli.get_attribute_single(1, 1, 7)
                self.assertTrue(ok, err)
                self.assertIn(b"UnitTest-Logix", raw)
                ok, err = cli.set_attribute_single(4, 150, 3, b"\x01\x02\x03\x04")
                self.assertTrue(ok, err)
                ok, out_b, err = cli.get_attribute_single(4, 150, 3)
                self.assertTrue(ok, err)
                self.assertEqual(out_b, b"\x01\x02\x03\x04")

                ok, err = cli.write_tag("Setpoint", 88.5, "REAL")
                self.assertTrue(ok, err)
                ok, val, dt, _, err = cli.read_tag("Setpoint")
                self.assertTrue(ok, err)
                self.assertEqual(dt, "REAL")
                self.assertAlmostEqual(val, 88.5, places=2)

            p_tag = poll_eip_targets("127.0.0.1", "Temp_C, Setpoint, Run_Cmd", mode="tag", port=sim.bound_port, count=2, interval_sec=0.05)
            self.assertEqual(p_tag.success_count, 2)
            p_cip = poll_eip_targets("127.0.0.1", "4/100/3, 1/1/1", mode="cip", port=sim.bound_port, count=1, interval_sec=0.05)
            self.assertEqual(p_cip.success_count, 1)
            self.assertIn("Temp_C", export_eip_poll_json(p_tag))
            self.assertIn("Temp_C", export_eip_poll_csv(p_tag))
            self.assertIn("Temp_C", export_eip_poll_markdown(p_tag))
        finally:
            sim.stop()

        # Verify Web UI endpoints for BACnet/IP, EtherNet/IP & MQTT 5.0
        with tempfile.TemporaryDirectory() as tmp:
            srv = GBScannerWebServer(bind_ip="127.0.0.1", port=0, lang="en", record_dir=os.path.join(tmp, "datarecord"))
            srv.start()
            base = f"http://127.0.0.1:{srv.bound_address[1]}"
            try:
                html = send_rest_request(f"{base}/", method="GET", timeout=3.0).resp_body
                self.assertIn("tab-bacnet", html)
                self.assertIn("tab-eip", html)
                self.assertIn("MQTT 5.0", html)

                # Start BACnet Sim via Web API & write point
                bs_r = json.loads(send_rest_request(f"{base}/api/bacnet/sim/start", method="POST", body=json.dumps({"bind_host": "127.0.0.1", "port": 0, "device_id": 777, "pattern": "static"}), timeout=3.0).resp_body)
                self.assertTrue(bs_r["running"])
                bport = bs_r["port"]
                bw_r = json.loads(send_rest_request(f"{base}/api/bacnet/write", method="POST", body=json.dumps({"ip": "127.0.0.1", "port": bport, "point": "AV:0", "value": 29.0, "priority": 8}), timeout=3.0).resp_body)
                self.assertTrue(bw_r["ok"])
                objs_r = json.loads(send_rest_request(f"{base}/api/bacnet/objects", method="POST", body=json.dumps({"ip": "127.0.0.1", "port": bport, "device_id": 777}), timeout=3.0).resp_body)
                self.assertGreaterEqual(len(objs_r["objects"]), 9)

                # Start EIP Sim via Web API & write tag
                es_r = json.loads(send_rest_request(f"{base}/api/eip/sim/start", method="POST", body=json.dumps({"bind_host": "127.0.0.1", "port": 0, "pattern": "static"}), timeout=3.0).resp_body)
                self.assertTrue(es_r["running"])
                eport = es_r["port"]
                ew_r = json.loads(send_rest_request(f"{base}/api/eip/write", method="POST", body=json.dumps({"ip": "127.0.0.1", "port": eport, "tag": "Setpoint", "value": 64.5, "dtype": "REAL"}), timeout=3.0).resp_body)
                self.assertTrue(ew_r["ok"])
                est = json.loads(send_rest_request(f"{base}/api/eip/sim/status", method="GET", timeout=3.0).resp_body)
                sp = next(t for t in est["tags"] if t["name"] == "Setpoint")
                self.assertAlmostEqual(sp["value"], 64.5, places=2)
            finally:
                srv.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
