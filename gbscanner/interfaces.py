"""Cross-platform zero-dependency network adapter / interface status scanner."""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import socket
import struct
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .models import NetworkAdapterStatus
from .oui import normalize_mac
from .targets import _netmask_to_prefix, _run_cmd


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
