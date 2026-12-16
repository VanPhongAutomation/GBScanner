"""IP target parsing, port presets, and cross-platform local interface detection."""

from __future__ import annotations

import ipaddress
import json
import platform
import re
import socket
import struct
import subprocess
from typing import Dict, List, Optional, Set, Tuple

from .models import NetworkInterface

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


def _target_win_no_window_kwargs() -> Dict[str, object]:
    """Prevent flashing CMD windows when running subprocesses from windowless Windows executables."""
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
            **_target_win_no_window_kwargs(),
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
