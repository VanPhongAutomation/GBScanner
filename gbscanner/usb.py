"""Cross-platform zero-dependency USB port and USB connection scanner."""

from __future__ import annotations

import json
import os
import platform
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .models import UsbDeviceInfo, UsbPortInfo, UsbScanResult
from .targets import _run_cmd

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
