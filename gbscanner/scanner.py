"""Core scan orchestrator, OS/device fingerprinting, deep host inspection, and exporters."""

from __future__ import annotations

import csv
import ipaddress
import json
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Set

from .models import HostNode, NetworkInterface, PortResult, ScanConfig, ScanProgress
from .oui import lookup_vendor, normalize_mac
from .probes import (
    DISCOVERY_TCP_PORTS,
    discover_ssdp,
    fetch_upnp_xml,
    multi_ping_host,
    ping_host,
    probe_tcp_port,
    query_mdns_unicast,
    query_nbns,
    query_snmp_basic,
    read_arp_table,
    reverse_dns,
)
from .targets import DEEP_PORTS, detect_local_interfaces, parse_target_spec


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
