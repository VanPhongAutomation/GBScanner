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
- Có sẵn script đóng gói thành **1 file duy nhất** (`dist/gbscanner.py` và `dist/gbscanner.pyz`) để copy mang đi bất kỳ đâu.

## Cài đặt & Sử dụng

### Chạy TUI tương tác (khuyên dùng)
```bash
python3 gbscanner.py
# Hoặc chỉ định ngay dải IP:
python3 gbscanner.py 192.168.1.0/24
```

### Chạy bằng 1 file portable duy nhất (sau khi build)
```bash
python3 build_portable.py
python3 dist/gbscanner.py
# Hoặc trên Windows:
python dist\gbscanner.py
```

### Chạy chế độ CLI (script / pipe / xuất báo cáo)
```bash
# Liệt kê card mạng & subnet IPv4 hiện có
python3 gbscanner.py --list-ifaces

# Quét trạng thái chi tiết toàn bộ card mạng hiện tại & xuất báo cáo
python3 gbscanner.py --scan-ifaces --json ifaces.json --md ifaces.md

# Quét USB port & kiểm tra kết nối thiết bị trên USB
python3 gbscanner.py --scan-usb --json usb.json --md usb.md
python3 gbscanner.py --scan-usb --no-hubs

# Quét dải IP ở chế độ CLI với SNMP và xuất báo cáo
python3 gbscanner.py 192.168.1.0/24 --cli --profile standard --snmp --json report.json --md report.md

# Ping trực tiếp địa chỉ IP / hostname (hoặc chạy liên tục với --ping-count 0)
python3 gbscanner.py --ping 8.8.8.8 --ping-count 4 --ping-interval 1.0
python3 gbscanner.py --ping 192.168.1.1 --ping-count 0 --json ping.json

# Quét nhanh một dải nhỏ với cổng tùy chỉnh
python3 gbscanner.py 192.168.1.1-50 --cli --ports 22,80,443,502,1883,3389,8080

# Quét các Modbus TCP Slave đang online trong subnet (hoặc theo dải Unit ID)
python3 gbscanner.py --modbus-scan-tcp 192.168.1.0/24 --mb-port 502 --mb-units 1 --json mb_slaves.json
python3 gbscanner.py --modbus-scan-tcp 192.168.1.50 --mb-port 502 --mb-units 1-32

# Quét các Modbus RTU Slave đang online trên cổng COM theo dải Slave ID
python3 gbscanner.py --modbus-scan-rtu COM3 --mb-baud 9600 --mb-units 1-32

# Giả lập Modbus TCP Slave (bind 0.0.0.0:502 cho máy khác kết nối đọc/ghi)
python3 gbscanner.py --modbus-sim-tcp 0.0.0.0 --mb-port 502 --mb-unit 1 --mb-sim-hr "0=100,1=250,2=-50,10-15=500" --mb-sim-coils "0=1,2=1"
# Giả lập Modbus TCP Slave với sóng sine tự động biến thiên
python3 gbscanner.py --modbus-sim-tcp 0.0.0.0 --mb-port 1502 --mb-unit 1 --mb-sim-pattern sine --mb-qty 20 --mb-sim-min 0 --mb-sim-max 1000

# Giả lập Modbus RTU Slave trên cổng COM
python3 gbscanner.py --modbus-sim-rtu COM4 --mb-baud 9600 --mb-unit 1 --mb-sim-pattern increment --mb-qty 10

# Quét các MQTT Broker online trong mạng LAN (TCP 1883 hoặc thêm --mqtt-tls cho 8883)
python3 gbscanner.py --mqtt-scan 192.168.1.0/24 --mqtt-port 1883 --json mqtt_brokers.json

# Kết nối MQTT Client: Subscribe tất cả topic hoặc Publish / Auto-Publish
python3 gbscanner.py --mqtt-sub 192.168.1.50 --mqtt-port 1883 --mqtt-topic "factory/#"
python3 gbscanner.py --mqtt-pub 192.168.1.50 --mqtt-topic "factory/temp" --mqtt-pattern json_sensor --mqtt-count 5 --mqtt-interval 1.0

# Chạy Mini MQTT Broker Simulator (cho phép máy/thiết bị khác kết nối thật)
python3 gbscanner.py --mqtt-broker 0.0.0.0 --mqtt-port 1883
python3 gbscanner.py --mqtt-broker 0.0.0.0 --mqtt-port 1883 --mqtt-require-auth --mqtt-user admin --mqtt-pass secret

# Truy vấn REST API (GET/POST, Bearer/Basic/APIKey Auth, lặp polling, xuất báo cáo)
python3 gbscanner.py --rest http://127.0.0.1:8080/api/data --rest-method GET --rest-count 3 --rest-interval 1.0 --json rest.json
python3 gbscanner.py --rest https://api.example.com/v1/items --rest-method POST --rest-auth bearer --rest-token MY_TOKEN --rest-body '{"name":"sensor1"}'

# Chạy Mock REST Server (hỗ trợ CORS cho Web App kết nối test)
python3 gbscanner.py --rest-mock 0.0.0.0 --rest-port 8080 --rest-path /api/data --rest-pattern json_sensor --rest-delay-ms 50

# Chạy WebSocket Server Simulator (cho Web App kết nối qua new WebSocket("ws://<IP>:8765/ws"))
python3 gbscanner.py --ws-sim 0.0.0.0 --ws-port 8765 --ws-path /ws --ws-reply echo --ws-auto-push --ws-pattern json_sensor --ws-interval 1.0

# Kết nối WebSocket Client tới ws:// hoặc wss:// server
python3 gbscanner.py --ws-client ws://127.0.0.1:8765/ws --ws-send '{"cmd":"ping"}' --ws-count 3

# Mở & vẽ lại đồ thị Trend từ file CSV đã ghi (TUI tương tác hoặc thêm --cli để in ra terminal)
python3 gbscanner.py --trend-csv datarecord/trend_modbus_20261215_090000.csv
python3 gbscanner.py --trend-csv datarecord/trend_modbus_20261215_090000.csv --cli --trend-style area

# Khởi chạy bản Web UI hiện đại trên trình duyệt (local hoặc LAN 0.0.0.0)
python3 gbscanner.py --web --web-port 8888 --web-open
python3 gbscanner.py --web 0.0.0.0 --web-port 8888 --lang en

# Chạy TUI với ngôn ngữ tiếng Anh hoặc tiếng Việt
python3 gbscanner.py --lang en
python3 gbscanner.py --lang vi
```

## Điều khiển bằng Menu số trong TUI (không cần phím chữ cái)

| Phím | Chức năng |
|---|---|
| `1`..`9` ở **Main Menu** | `[1]` Network Scan · `[2]` Ping IP/Host · `[3]` Modbus Tools ▸ · `[4]` MQTT Tools ▸ · `[5]` REST API ▸ · `[6]` WebSocket ▸ · `[7]` Trend CSV Viewer · `[8]` Hardware & NICs ▸ · `[9]` Help |
| `1`..`3` ở **Modbus Sub-menu** | `[1]` Modbus Poller · `[2]` Modbus Slave Scan · `[3]` Modbus Slave Simulator |
| `1`..`3` ở **MQTT Sub-menu** | `[1]` MQTT Broker Scan · `[2]` MQTT Client (Sub/Pub) · `[3]` Mini MQTT Broker Simulator |
| `1`..`2` ở **REST API Sub-menu** | `[1]` REST API Client · `[2]` Mock REST Server |
| `1`..`2` ở **WebSocket Sub-menu** | `[1]` WebSocket Server Simulator · `[2]` WebSocket Client |
| `1`..`2` ở **Hardware Sub-menu** | `[1]` Network Cards · `[2]` USB Ports |
| `1`..`9` ở **Live Trend / CSV View** | `[1]` Lọc kênh · `[2]` Start/Stop REC CSV (hoặc OpenCSV) · `[3]` Pause (hoặc FitALL) · `[4]` Window (`60..1000/ALL`) · `[5]` Style (`LINE/AREA/SMOOTH/BRAILLE`) · `[6]` Y-Scale · `[7]` Bật/tắt kênh · `[8]` Scale/All ON · `[9]` Clear/Reload · `←/→` Pan |
| `1`..`9` ở các màn hình con | Chọn trực tiếp chức năng theo đúng số hiển thị trên thanh menu bên dưới |
| `0` hoặc `Esc` | Quay lại menu trước (hoặc thoát ở Main Menu) |
| `↑` / `↓`, `PgUp` / `PgDn` | Chọn mục trong danh sách & cuộn khung chi tiết |
| `←` / `→` | Đổi tùy chọn trong form cài đặt (hoặc giảm/tăng giá trị thanh ghi trong Modbus Sim) |
| `Enter` | Xác nhận / Mở mục đang chọn |
| `Ctrl+C` | Thoát nhanh chương trình |

## Kiểm thử

```bash
python3 -m unittest discover -s tests -v
```
