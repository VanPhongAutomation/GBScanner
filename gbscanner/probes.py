"""Zero-dependency network probes: Ping, ARP, rDNS, NBNS, mDNS, SSDP/UPnP, SNMP, TCP & HTTP/TLS."""

from __future__ import annotations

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

from . import __app_name__, __version__
from .models import HttpInfo, PingResult, PingSample, PortResult, SnmpInfo, TlsCertInfo, UpnpInfo
from .oui import normalize_mac


def _probe_win_no_window_kwargs() -> Dict[str, object]:
    """Prevent flashing CMD windows when running ping/arp from windowless Windows executables."""
    if platform.system() != "Windows":
        return {}
    kw: Dict[str, object] = {
        "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
    }
    if hasattr(subprocess, "STARTUPINFO"):
        si = subprocess.STARTUPINFO()
        si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 0x00000001)
        si.wShowWindow = 0  # SW_HIDE
        kw["startupinfo"] = si
    return kw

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
            **_probe_win_no_window_kwargs(),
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
                **_probe_win_no_window_kwargs(),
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
                **_probe_win_no_window_kwargs(),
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
