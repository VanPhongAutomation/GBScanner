# GBScanner

**GBScanner** là ứng dụng terminal (TUI + CLI) quét IP, kiểm tra trạng thái card mạng và quét cổng USB/thiết bị kết nối USB, thiết kế **100% zero-dependency** (chỉ dùng thư viện chuẩn Python 3.8+) để chạy **portable trên mọi nền tảng** (Windows, macOS, Linux, WSL, Termux).

## Tính năng chính

### 1. Chọn dải IP linh hoạt
- **Tự động nhận diện card mạng & subnet nội bộ** (Linux `ip`/`/proc/net/route`, macOS `ifconfig`/`netstat`, Windows `ipconfig`) kèm Default Gateway & MAC.
- Hỗ trợ mọi định dạng target:
  - CIDR: `192.168.1.0/24`, `10.0.0.0/22`
  - Dải IP đầy đủ hoặc viết gọn: `192.168.1.1-192.168.1.50`, `192.168.1.10-50`
  - IP đơn / Hostname / Nhiều target cách nhau bởi dấu phẩy: `192.168.1.1, 192.168.1.10-30`

### 2. Thu thập thông tin node tối đa
- **Host Discovery đa tầng**: ICMP Ping (RTT + TTL + ước lượng hop), TCP Wakeup Probe (bắt được host chặn ping), đọc bảng ARP/Neighbor (`ip neigh`, `/proc/net/arp`, `arp -a`), và SSDP Multicast (`239.255.255.250:1900`).
- **Layer 2 & Phần cứng**: Địa chỉ MAC, phát hiện MAC ngẫu nhiên/private (`Locally Administered`), tra cứu hãng sản xuất (**built-in offline OUI database**).
- **Nhận diện tên & giao thức nội bộ**:
  - Reverse DNS (`PTR`)
  - NetBIOS Name Service (`NBNS` UDP/137): tên máy Windows/Samba & Workgroup/Domain
  - mDNS / Bonjour (`UDP/5353`): tên `.local` & dịch vụ quảng bá (`_ssh`, `_http`, `_ipp`, `_airplay`, ...)
  - SSDP / UPnP XML: tên thân thiện (`friendlyName`), hãng, model, serial number
  - SNMP v2c (`public`, tùy chọn `--snmp` hoặc phím `m`): `sysName` & `sysDescr`
- **Quét cổng TCP & Phân tích Banner chuyên sâu**:
  - 3 profile: `fast` (~26 cổng trọng yếu), `standard` (~100+ cổng), `deep` (~1150 cổng) hoặc custom port range (`22,80,443,8000-8100`).
  - **HTTP / HTTPS**: Status code, `Server`, `X-Powered-By`, Redirect, `<title>` trang web, và **chi tiết chứng chỉ TLS/SSL** (Subject CN, Issuer, SANs, ngày hết hạn, cảnh báo self-signed/expired).
  - **Protocol probes**: SSH, FTP, SMTP, RTSP (camera), Modbus TCP (PLC/Meter), MQTT (kiểm tra anonymous broker), Redis (kiểm tra `PING` không cần auth), VNC, JetDirect.
- **Tự động suy luận OS, Vai trò thiết bị** (`Router/Gateway`, `NAS`, `IP Camera/NVR`, `Network Printer`, `Industrial/PLC`, `IoT/ESP`, `VM/Container`, ...) & **Cảnh báo bảo mật cơ bản**.
- **Deep Inspect (`[i]` / `--deep`)**: Đo ping nhiều lần (min/avg/max RTT), kích hoạt toàn bộ probe + quét ~200+ cổng phổ biến.

### 3. Quét trạng thái các card mạng hiện tại (`scan_network_interfaces`)
- Kiểm tra toàn bộ card mạng đang có trên máy (bao gồm card đang `UP`, `DOWN` / mất link, `wifi`, `ethernet`, `usb`, `bridge`, `tunnel`, `loopback`).
- Thu thập: trạng thái `admin_state` / `oper_state`, `carrier`, loại card, driver/description, MAC, MTU, tốc độ link (`speed_mbps`) & duplex, Wi-Fi SSID (Linux), danh sách IPv4/IPv6, Gateway, DNS servers, và lưu lượng RX/TX (bytes, packets, errors).
- Hỗ trợ xem trực tiếp trong TUI (phím `c` hoặc `C` ở màn hình chọn dải) hoặc CLI (`--scan-ifaces` / `--ifaces`) và xuất `JSON` / `Markdown`.

### 4. Quét USB port & kiểm tra kết nối trên USB (`scan_usb_ports`)
- Quét các cổng USB vật lý (hub/root hub ports: `connected` / `empty`) và toàn bộ thiết bị đang kết nối qua USB.
- Thu thập: Bus/Device/Port path, `VID:PID`, hãng sản xuất (kết hợp **built-in USB VID table**), tên thiết bị, số serial, USB class (`HID`, `Mass Storage`, `USB Serial / CDC`, `USB Network Adapter`, `Video / Camera`, `USB Hub`, ...), phiên bản USB & tốc độ (`1.5 Mbps` đến `20 Gbps`), công suất cấp nguồn (`mA`), driver, và các endpoint OS gắn kèm (`/dev/ttyUSB0`, `/dev/ttyACM0`, `COM3`, `net:eth1`, `/dev/sdX`).
- Hỗ trợ xem trực tiếp trong TUI (phím `u` hoặc `U` ở màn hình chọn dải) hoặc CLI (`--scan-usb` / `--usb`, kèm `--no-hubs` để ẩn hub) và xuất `JSON` / `Markdown`.

### 5. Công cụ Modbus toàn diện (TCP & RTU / COM)
- **Modbus Master Poller (`[M]` / `--modbus-tcp` / `--modbus-rtu`)**:
  - Poll thiết bị Modbus TCP (IP/Port) và Modbus RTU (COM/Serial, không cần `pyserial`) với FC01..FC04, chế độ xem bảng giải mã `UINT16 / INT16 / HEX / DEC+HEX / DETAIL` và xuất `JSON / CSV / Markdown`.
- **Quét Online Modbus Slaves (`[S]` / `[F2]` / `--modbus-scan-tcp` / `--modbus-scan-rtu`)**:
  - **Modbus TCP**: quét đa luồng theo dải IP / CIDR (`192.168.1.0/24`, `192.168.1.1-50`) và/hoặc dải Unit ID (`1-32`, `1-247`) để phát hiện nhanh các slave đang online.
  - **Modbus RTU**: quét tuần tự dải Slave ID (`1-247`) trên cổng COM/Serial.
  - Nhận diện chính xác cả slave trả về dữ liệu hợp lệ lẫn slave phản hồi Modbus Exception nội bộ (ngoại trừ `0x0A/0x0B` Gateway offline); nhấn `[Enter]` trên slave tìm được trong TUI để chuyển ngay sang Poll.
- **Giả lập Modbus Slave (`[G]` / `[F3]` / `--modbus-sim-tcp` / `--modbus-sim-rtu`)**:
  - Giả lập **Modbus TCP Server** (bind `0.0.0.0` cho phép máy khác trong mạng LAN kết nối đọc/ghi cùng lúc nhiều client) và **Modbus RTU Slave** (lắng nghe trên cổng COM/Serial).
  - Hỗ trợ đầy đủ **FC01, FC02, FC03, FC04 (Read)** và **FC05, FC06, FC15, FC16 (Write)** cho 4 vùng nhớ (`HR`, `IR`, `Coils`, `DI`).
  - Cho phép **gán giá trị tĩnh** trực tiếp trong TUI hoặc CLI (`--mb-sim-hr`, `--mb-sim-ir`, `--mb-sim-coils`, `--mb-sim-di`), đồng thời hỗ trợ **tự động sinh dữ liệu biến thiên** (`static`, `increment`, `sine`, `random`, `ramp`) và xem log request theo thời gian thực.

### 6. Công cụ MQTT 3.1.1 & MQTT 5.0 toàn diện (`[4] MQTT Tools ▸`)
- **Hỗ trợ cả MQTT 3.1.1 và MQTT 5.0 (`--mqtt-version auto|5.0|3.1.1`)**:
  - Chế độ `auto` tự động đàm phán MQTT 5.0 và đọc **Broker Capabilities** (`Topic Alias Max`, `Max QoS`, `Retain`, `Wildcard`), tự động fallback về MQTT 3.1.1 nếu broker cũ hơn.
  - Hỗ trợ thuộc tính **MQTT 5.0 Properties**: `Content-Type` (`--mqtt-content-type`), `Message Expiry Interval` (`--mqtt-msg-expiry`), `User Properties` (`--mqtt-user-prop "site=A1, unit=C"`), `Topic Alias`, và `Session Expiry`.
- **MQTT Broker Scanner (`[4] → [1]` / `--mqtt-scan`)**:
  - Quét các MQTT Broker online theo dải IP / CIDR trên cổng TCP (`1883`) hoặc TLS/SSL (`8883`), hiển thị phiên bản `v5.0`/`v3.1.1`, kiểm tra chế độ **Anonymous** hay **Auth Required**, tự đọc `$SYS/broker/version` và xuất `JSON / CSV / Markdown`.
- **MQTT Client Sub / Pub & IoT Auto-Publisher (`[4] → [2]` / `--mqtt-sub` / `--mqtt-pub`)**:
  - Tùy chỉnh đầy đủ Host, Port, Version (`auto/5.0/3.1.1`), TLS/SSL, Verify Cert, Client ID, Username/Password, KeepAlive, Subscribe Topics (wildcard `+` / `#`), QoS 0/1, Retain, và MQTT 5.0 Properties.
  - Xem live stream RX/TX (tự định dạng JSON + hiển thị 5.0 Properties), lọc topic, Publish thủ công hoặc bật **Auto-Publish** theo pattern (`static`, `increment`, `sine`, `random`, `json_sensor`).
- **Dual-Protocol Mini MQTT Broker Simulator (`[4] → [3]` / `--mqtt-broker`)**:
  - Giả lập MQTT Broker đa client hỗ trợ đồng thời cả **MQTT 3.1.1 lẫn MQTT 5.0** ngay trên máy (`0.0.0.0:1883`) với wildcard `+`/`#`, `QoS 0/1`, `Retain`, `Last Will (LWT)`, `Topic Alias`, và chuyển tiếp 5.0 Properties giữa các client.

### 6b. Công cụ BACnet/IP (`[7] BACnet/IP ▸` — UDP/47808 ASHRAE 135 Annex J)
- **Device Discovery (`[7] → [1]` / `--bacnet-scan`)**: Gửi `Who-Is` Broadcast/Unicast nhận phản hồi `I-Am` (Device ID, Vendor, Max APDU, RTT), tự đọc tên thiết bị/Model/Firmware và duyệt toàn bộ `object-list` (`AI/AO/AV/BI/BO/BV/MSI/MSO/MSV`).
- **Point Poller & Writer (`[7] → [2]` / `--bacnet-poll` / `--bacnet-write`)**: Đọc liên tục `present-value` nhiều điểm (VD: `AI:0, AI:1, AV:0, BI:0`), hỗ trợ **WriteProperty** kèm **Priority Array (1..16)** và **Relinquish (`null`)**, tích hợp trực tiếp **Live Trend + ghi CSV**.
- **BACnet/IP Device Simulator (`[7] → [3]` / `--bacnet-sim`)**: Giả lập bộ điều khiển HVAC/BMS ảo trên UDP 47808 trả lời `Who-Is/I-Am`, `ReadProperty`, `WriteProperty` (hỗ trợ đầy đủ Priority Array 16 mức & sóng `sine/static/increment/random`).

### 6c. Công cụ EtherNet/IP (`[8] EtherNet/IP ▸` — TCP/UDP 44818 ODVA CIP)
- **Device Discovery (`[8] → [1]` / `--eip-scan`)**: Quét Broadcast/Unicast UDP 44818 `ListIdentity` phát hiện PLC/Adapter (Product Name, Vendor, Device Type, Revision, Serial Hex, RTT).
- **Tag / CIP Poller & Writer (`[8] → [2]` / `--eip-poll` / `--eip-write`)**:
  - Chế độ **`TAG` (Logix Symbolic)**: Đọc/ghi trực tiếp tag tượng trưng (`ReadTag 0x4C` / `WriteTag 0x4D`, hỗ trợ `REAL`, `DINT`, `INT`, `BOOL`, `STRING`, đường dẫn có dấu `.` / `[index]` và tùy chọn `--eip-slot` cho ControlLogix/CompactLogix).
  - Chế độ **`CIP` (Explicit Messaging)**: Đọc/ghi bất kỳ đối tượng CIP nào theo `Class/Instance/Attribute` (VD: `4/100/3`, `1/1/1`), tích hợp **Live Trend + ghi CSV**.
- **EtherNet/IP PLC Simulator (`[8] → [3]` / `--eip-sim`)**: Giả lập PLC ảo chạy song song UDP (`ListIdentity`) + TCP (`RegisterSession`, CIP Identity `0x01`, Assembly `0x04`, và các Logix Tag mẫu `Temp_C`, `Pressure_Bar`, `Speed_RPM`, `Counter`, `Setpoint`, `Run_Cmd`).

### 6d. Giao diện Web UI (`--web`) & Đa ngôn ngữ EN / VI (`--lang en|vi`)
- Chạy `python -m gbscanner --web --web-port 8888 --web-open` để mở Dashboard Web UI dark-mode hiện đại trên trình duyệt (100% zero-dependency, tích hợp toàn bộ giao thức + đồ thị Canvas mượt bắt điểm chuẩn xác + chuyển ngôn ngữ `EN / VI`).

### 7. Công cụ REST API (`[5] REST API ▸`)
- **REST API Client (`[5] → [1]` / `--rest`)**:
  - Truy vấn HTTP/HTTPS với đầy đủ phương thức `GET / POST / PUT / PATCH / DELETE / HEAD / OPTIONS`, tùy chỉnh Headers, Body (JSON/text), Auth (`none`, `bearer`, `basic`, `apikey`), bật/tắt TLS verify, chạy lặp định kỳ (`Count`, `Interval`), xem JSON pretty-print & Headers, lưu lịch sử và xuất `JSON / CSV / Markdown`.
- **Mock REST Server (`[5] → [2]` / `--rest-mock`)**:
  - Giả lập REST API Server đa luồng hỗ trợ sẵn **CORS** (tự phản hồi `OPTIONS 204`) để Web App (`fetch` / `axios`) gọi vào trực tiếp mà không cần backend thật.
  - Tùy chỉnh Bind IP/Port, Endpoint Path (hoặc mở mọi đường dẫn), HTTP Status Code (`200/201/400/404/500/...`), mẫu dữ liệu tự biến thiên (`json_sensor`, `static`, `increment`, `sine`, `random`, `echo`), template `{val}`, `{seq}`, `{ts}`, `{method}`, `{path}`, độ trễ giả lập (`Delay ms`), thêm custom route trực tiếp lúc đang chạy và xem live request log.

### 8. Công cụ WebSocket RFC 6455 (`[6] WebSocket ▸`)
- **WebSocket Server Simulator (`[6] → [1]` / `--ws-sim`)**:
  - Giả lập WebSocket Server đa client (`ws://`, và hỗ trợ `wss://` nếu truyền cert/key PEM) để Web App (`new WebSocket(...)`) kết nối trực tiếp.
  - Tùy chỉnh Bind IP/Port/Path, chế độ phản hồi (`echo`, `ack_json`, `broadcast`, `off`), bật/tắt **Auto-Push** đẩy dữ liệu telemetry định kỳ (`json_sensor`, `static`, `increment`, `sine`, `random`), gửi Broadcast thủ công tới toàn bộ Web App đang kết nối và theo dõi live clients + traffic log.
- **WebSocket Client (`[6] → [2]` / `--ws-client`)**:
  - Kết nối tới bất kỳ WebSocket server `ws://` hoặc `wss://` nào, tùy chỉnh handshake headers và TLS verify, xem live RX/TX frames, gửi tin nhắn trực tiếp, gửi PING kiểm tra kết nối và xuất log `JSON / CSV / Markdown`.

### 9. Biểu đồ Live Trend & Ghi dữ liệu CSV (`datarecord/`) cho mọi giao thức
- Hỗ trợ hiển thị **đồ thị thời gian thực đa kênh (nhiều màu ANSI)** ngay trong TUI cho toàn bộ các giao thức:
  - **Ping (`[5] Trend`)**: Vẽ live RTT (ms).
  - **Modbus Poller (`[8] Trend`) & Modbus Slave Simulator (`[9] Trend`)**: Vẽ cùng lúc nhiều thanh ghi / coil (`HR`, `IR`, `CO`, `DI`), chuyển đổi giải mã `UINT16 / INT16` & hệ số scale (`×1`, `×0.1`, `×0.01`).
  - **MQTT Client (`[7] Trend`) & Mini MQTT Broker (`[7] Trend`)**: Tự động trích xuất số thuần hoặc các trường số trong JSON theo từng topic (`topic::key`).
  - **REST API Client (`[5] Trend`) & Mock REST Server (`[7] Trend`)**: Vẽ RTT & các trường số JSON trả về / gửi lên.
  - **WebSocket Client (`[6] Trend`) & WebSocket Server Simulator (`[8] Trend`)**: Vẽ trực tiếp dữ liệu telemetry theo từng frame WebSocket.
- **4 chế độ hiển thị mượt (`[5] Style`)**:
  - **`LINE` (mặc định)**: Đường liền nét bo góc (`─ │ ╭ ╮ ╰ ╯`) nối kín không khe hở + lưới ngang mờ (`┄`).
  - **`AREA`**: Đồ thị miền tô đặc siêu mịn (`▁▂▃▄▅▆▇█`, 8 nấc/dòng) kiểu btop, tự xếp lớp độ sâu nhiều kênh.
  - **`SMOOTH`**: Đường cong nội suy Catmull-Rom Braille nét dày 2-dot liền mịn.
  - **`BRAILLE`**: Braille nét mảnh độ phân giải cao.
  - Tự động co giãn lấp đầy chiều ngang ngay từ các mẫu đầu, chọn/lọc kênh (`[1]`), cửa sổ mẫu `60/120/240/500/1000/ALL` (`[4]`), trục Y Auto hoặc cố định `min,max` (`[6]`), Pause/Resume (`[3]`), và cuộn thời gian (`←/→`, `PgUp/PgDn`, `Home/End`).
- **Ghi dữ liệu CSV (`[2] Start/Stop REC`)**: Bắt đầu và kết thúc ghi chuỗi dữ liệu thực tế ra file CSV (`trend_<protocol>_YYYYMMDD_HHMMSS.csv`) tự động lưu trong thư mục **`datarecord/`**.
- **Đọc lại Trend từ file CSV (`[7] Trend CSV Viewer` hoặc `--trend-csv FILE`)**: Tự động liệt kê các file `.csv` trong thư mục `datarecord/` (hoặc mở bất kỳ file `.csv` nào có cột số), hỗ trợ Pan (`←/→`, `PgUp/PgDn`) & Zoom (`60..1000/ALL`) toàn bộ dữ liệu lịch sử.

### 10. Giao diện Web UI hiện đại (`--web`) & Đa ngôn ngữ (`EN / VI`)
- **Song ngữ Anh / Việt (`EN / VI`)**: Hỗ trợ tiếng Anh (mặc định) và tiếng Việt trên cả TUI (bấm `←`/`→` ở Main Menu, `[9]` Help hoặc `--lang en|vi`) lẫn Web UI (nút chuyển `EN / VI` góc phải).
- **Web UI chạy trên trình duyệt (`--web`)**: Tích hợp sẵn Web Server 0-dependency và giao diện Dark-mode SPA hiện đại, đầy đủ 100% tính năng (Network Scan, Ping, Modbus Poller/Scan/Sim, MQTT Client/Broker/Scan, REST Client/Mock Server, WebSocket Server/Client, Live Trend Canvas 60fps có tooltip rê chuột + Record/Upload/Download CSV `datarecord/`, Network Cards & USB Ports). Hỗ trợ bind `0.0.0.0` để điều khiển từ xa qua laptop / điện thoại trong mạng LAN.

### 11. Portable đa nền tảng & tối ưu Terminal Linux
- Tối ưu đọc phím trên Linux/macOS bằng cấu hình `termios` non-canonical trực tiếp (`TCSANOW`, tắt `ICANON/ECHO/IEXTEN/ISIG/IXON`), tự phục hồi sau `SIGCONT`, hỗ trợ **Numpad** và đọc đa byte UTF-8, tách `stdin=DEVNULL` cho các tiến trình con — bấm số vào thẳng chức năng không cần nhấn Enter.
- Chạy trực tiếp trên **Windows**, **macOS**, **Linux** với Python 3.8+ mà **không cần `pip install`**.
- Toàn bộ file chạy đã được build sẵn **ngay ở thư mục gốc** (không dùng thư mục `dist/`):
  - **Bản Web UI (Double-click mở thẳng trình duyệt)**: `GBScanner_web.exe` (Windows, **không cần cài Python**), `GBScanner_web.pyw` (Windows/Linux/macOS, cần Python 3.8+), `GBScanner_web.command` (macOS), `GBScanner_web.sh` (Linux).
  - **Bản Terminal (TUI & CLI)**: `GBScanner_terminal.exe` (Windows, **không cần cài Python**), `GBScanner_terminal.py` (Windows/Linux/macOS, cần Python 3.8+).

## Cài đặt & Sử dụng

### Cách 1: Double-click mở thẳng trên trình duyệt (`GBScanner_web`) — *Khuyên dùng*
| File ở thư mục gốc | Nền tảng | Yêu cầu | Cách chạy |
|---|---|---|---|
| **`GBScanner_web.exe`** | Windows 10/11 | **Không cần cài Python** | Double-click mở thẳng trình duyệt (chạy ngầm, không hiện cửa sổ đen) |
| **`GBScanner_web.pyw`** | Windows / Linux / macOS | Python 3.8+ (0 thư viện ngoài) | Double-click trên Windows hoặc `python3 GBScanner_web.pyw` |
| **`GBScanner_web.command`** | macOS | Python 3.8+ | Double-click trong Finder |
| **`GBScanner_web.sh`** | Linux | Python 3.8+ | `./GBScanner_web.sh` (hoặc double-click Run) |

- Tự động phát hiện nếu GBScanner Web đang chạy ở cổng `8888` thì mở lại tab sẵn có (không tạo tiến trình trùng); nếu cổng `8888` bị app khác chiếm sẽ tự chuyển sang cổng trống (`8889..`).
- Nhấn nút **`⏻ Stop`** ở góc phải trên cùng giao diện Web UI để tắt server gọn gàng.

### Cách 2: Chạy bản Terminal TUI / CLI (`GBScanner_terminal`)
| File ở thư mục gốc | Nền tảng | Yêu cầu | Cách chạy |
|---|---|---|---|
| **`GBScanner_terminal.exe`** | Windows 10/11 | **Không cần cài Python** | Double-click mở TUI hoặc chạy trong PowerShell/CMD với các cờ CLI |
| **`GBScanner_terminal.py`** | Windows / Linux / macOS | Python 3.8+ (0 thư viện ngoài) | `python3 GBScanner_terminal.py` (hoặc `python GBScanner_terminal.py`) |

```bash
# Chạy TUI tương tác (file đơn portable hoặc từ mã nguồn):
python3 GBScanner_terminal.py
python3 GBScanner_terminal.py 192.168.1.0/24
# Hoặc trên Windows (không cần cài Python):
.\GBScanner_terminal.exe
```

### Tự build lại toàn bộ file chạy (sau khi sửa mã nguồn)
```bash
# Build các file portable .py / .pyw / .command / .sh ngay tại thư mục gốc:
python3 build_portable.py

# Build cả file portable lẫn file .exe độc lập (cần pyinstaller trên máy build):
python build_portable.py --exe
```

### Chạy chế độ CLI (script / pipe / xuất báo cáo)
*(Có thể thay `python3 GBScanner_terminal.py` bằng `.\GBScanner_terminal.exe` trên Windows hoặc `python3 gbscanner.py`)*
```bash
# Liệt kê card mạng & subnet IPv4 hiện có
python3 GBScanner_terminal.py --list-ifaces

# Quét trạng thái chi tiết toàn bộ card mạng hiện tại & xuất báo cáo
python3 GBScanner_terminal.py --scan-ifaces --json ifaces.json --md ifaces.md

# Quét USB port & kiểm tra kết nối thiết bị trên USB
python3 GBScanner_terminal.py --scan-usb --json usb.json --md usb.md
python3 GBScanner_terminal.py --scan-usb --no-hubs

# Quét dải IP ở chế độ CLI với SNMP và xuất báo cáo
python3 GBScanner_terminal.py 192.168.1.0/24 --cli --profile standard --snmp --json report.json --md report.md

# Ping trực tiếp địa chỉ IP / hostname (hoặc chạy liên tục với --ping-count 0)
python3 GBScanner_terminal.py --ping 8.8.8.8 --ping-count 4 --ping-interval 1.0
python3 GBScanner_terminal.py --ping 192.168.1.1 --ping-count 0 --json ping.json

# Quét nhanh một dải nhỏ với cổng tùy chỉnh
python3 GBScanner_terminal.py 192.168.1.1-50 --cli --ports 22,80,443,502,1883,3389,8080

# Quét & giả lập Modbus TCP / RTU
python3 GBScanner_terminal.py --modbus-scan-tcp 192.168.1.0/24 --mb-port 502 --mb-units 1 --json mb_slaves.json
python3 GBScanner_terminal.py --modbus-scan-rtu COM3 --mb-baud 9600 --mb-units 1-32
python3 GBScanner_terminal.py --modbus-sim-tcp 0.0.0.0 --mb-port 502 --mb-unit 1 --mb-sim-pattern sine --mb-qty 20

# MQTT 3.1.1 & MQTT 5.0 (Broker Scan, Sub/Pub kèm Properties, Dual Mini Broker)
python3 GBScanner_terminal.py --mqtt-scan 192.168.1.0/24 --mqtt-version auto --json mqtt_brokers.json
python3 GBScanner_terminal.py --mqtt-sub 192.168.1.50 --mqtt-version 5.0 --mqtt-topic "factory/#"
python3 GBScanner_terminal.py --mqtt-pub 192.168.1.50 --mqtt-version 5.0 --mqtt-topic "factory/temp" --mqtt-content-type application/json --mqtt-msg-expiry 60 --mqtt-user-prop "site=A1,unit=C"
python3 GBScanner_terminal.py --mqtt-broker 0.0.0.0 --mqtt-port 1883

# BACnet/IP (UDP 47808 — Discovery Who-Is, Poll, WriteProperty + Priority, Simulator)
python3 GBScanner_terminal.py --bacnet-sim 0.0.0.0 --bacnet-port 47808 --bacnet-id 1234
python3 GBScanner_terminal.py --bacnet-scan 255.255.255.255 --json bacnet_devices.json
python3 GBScanner_terminal.py --bacnet-poll 127.0.0.1 --bacnet-points "AI:0,AI:1,AV:0,BI:0" --bacnet-count 5
python3 GBScanner_terminal.py --bacnet-write 127.0.0.1 --bacnet-point AV:0 --bacnet-value 24.5 --bacnet-priority 8

# EtherNet/IP (ODVA CIP 44818 — ListIdentity, Logix Tag/CIP Poll & Write, PLC Simulator)
python3 GBScanner_terminal.py --eip-sim 0.0.0.0 --eip-port 44818
python3 GBScanner_terminal.py --eip-scan 255.255.255.255 --json eip_devices.json
python3 GBScanner_terminal.py --eip-poll 127.0.0.1 --eip-mode tag --eip-targets "Temp_C,Pressure_Bar,Setpoint" --eip-count 5
python3 GBScanner_terminal.py --eip-write 127.0.0.1 --eip-tag Setpoint --eip-value 60.5 --eip-dtype REAL

# REST API Client / Mock Server & WebSocket Server Sim / Client
python3 GBScanner_terminal.py --rest http://127.0.0.1:8080/api/data --rest-method GET --rest-count 3
python3 GBScanner_terminal.py --rest-mock 0.0.0.0 --rest-port 8080 --rest-path /api/data --rest-pattern json_sensor
python3 GBScanner_terminal.py --ws-sim 0.0.0.0 --ws-port 8765 --ws-path /ws --ws-auto-push
python3 GBScanner_terminal.py --ws-client ws://127.0.0.1:8765/ws --ws-send '{"cmd":"ping"}' --ws-count 3

# Mở & vẽ lại đồ thị Trend từ file CSV đã ghi
python3 GBScanner_terminal.py --trend-csv datarecord/trend_modbus_20261215_090000.csv

# Khởi chạy bản Web UI từ dòng lệnh (bind LAN 0.0.0.0 hoặc chọn ngôn ngữ EN/VI)
python3 GBScanner_terminal.py --web 0.0.0.0 --web-port 8888 --web-open --lang vi
```

## Điều khiển bằng Menu số trong TUI (không cần phím chữ cái)

| Phím | Chức năng |
|---|---|
| `1`..`9` ở **Main Menu** | `[1]` Network Scan · `[2]` Ping IP/Host · `[3]` Modbus Tools ▸ · `[4]` MQTT Tools ▸ · `[5]` REST API ▸ · `[6]` WebSocket ▸ · `[7]` BACnet/IP ▸ · `[8]` EtherNet/IP ▸ · `[9]` System & Tools ▸ |
| `1`..`3` ở **Modbus Sub-menu** | `[1]` Modbus Poller · `[2]` Modbus Slave Scan · `[3]` Modbus Slave Simulator |
| `1`..`3` ở **MQTT Sub-menu** | `[1]` MQTT Broker Scan · `[2]` MQTT Client (3.1.1 & 5.0) · `[3]` Dual Mini MQTT Broker |
| `1`..`2` ở **REST API Sub-menu** | `[1]` REST API Client · `[2]` Mock REST Server |
| `1`..`2` ở **WebSocket Sub-menu** | `[1]` WebSocket Server Simulator · `[2]` WebSocket Client |
| `1`..`3` ở **BACnet/IP Sub-menu** | `[1]` Device Discovery (Who-Is) · `[2]` Read / Poll / Write Points · `[3]` BACnet Device Simulator |
| `1`..`3` ở **EtherNet/IP Sub-menu** | `[1]` Device Discovery (ListIdentity) · `[2]` Tag / CIP Poller & Write · `[3]` EtherNet/IP PLC Simulator |
| `1`..`4` ở **System & Tools** | `[1]` Trend CSV Viewer · `[2]` Network Cards · `[3]` USB Ports · `[4]` Help / Language (EN / VI) |
| `1`..`9` ở **Live Trend / CSV View** | `[1]` Lọc kênh · `[2]` Start/Stop REC CSV (hoặc OpenCSV) · `[3]` Pause (hoặc FitALL) · `[4]` Window (`60..1000/ALL`) · `[5]` Style (`LINE/AREA/SMOOTH/BRAILLE`) · `[6]` Y-Scale · `[7]` Bật/tắt kênh · `[8]` Scale/All ON · `[9]` Clear/Reload · `←/→` Pan |
| `0` hoặc `Esc` | Quay lại menu trước (hoặc thoát ở Main Menu) |
| `↑` / `↓`, `PgUp` / `PgDn` | Chọn mục trong danh sách & cuộn khung chi tiết |
| `←` / `→` | Đổi ngôn ngữ `EN / VI` ở Main Menu, đổi tùy chọn cài đặt, tăng/giảm giá trị Sim |
| `Enter` / `Ctrl+C` | Xác nhận / Thoát nhanh chương trình |

## Kiểm thử

```bash
python3 -m unittest discover -s tests -v
```
