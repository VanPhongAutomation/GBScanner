"""Self-contained modern HTML5/CSS3/JS Web UI SPA for GBScanner (zero external dependencies)."""

from __future__ import annotations

WEB_UI_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>GBScanner — Network, Industrial &amp; Protocol Diagnostic Suite</title>
<style>
:root{
  --bg:#070d19;--bg2:#0d1526;--card:#111c33;--card2:#162340;--border:#223252;
  --text:#e6edf7;--muted:#8aa0c2;--accent:#38bdf8;--accent2:#818cf8;
  --green:#34d399;--yellow:#fbbf24;--red:#f87171;--pink:#f472b6;
  --radius:14px;--shadow:0 12px 32px rgba(0,0,0,.38);
  --mono:'JetBrains Mono','Cascadia Code','Fira Code',ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  --sans:'Inter',system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%;background:radial-gradient(circle at 12% 0%,#122344 0%,#070d19 52%);color:var(--text);font-family:var(--sans);font-size:14px;overflow:hidden}
.app{display:grid;grid-template-columns:248px 1fr;grid-template-rows:60px 1fr;height:100vh}
/* Header */
header{grid-column:1/3;display:flex;align-items:center;justify-content:space-between;padding:0 20px;background:rgba(13,21,38,.88);backdrop-filter:blur(14px);border-bottom:1px solid var(--border);z-index:20}
.brand{display:flex;align-items:center;gap:12px}
.logo{width:34px;height:34px;border-radius:10px;background:linear-gradient(135deg,#38bdf8,#6366f1);display:grid;place-items:center;font-weight:800;color:#051022;box-shadow:0 0 22px rgba(56,189,248,.35);font-size:15px}
.brand h1{font-size:16px;font-weight:700;letter-spacing:.3px}
.brand span{font-size:11px;color:var(--accent);background:rgba(56,189,248,.12);border:1px solid rgba(56,189,248,.3);padding:2px 8px;border-radius:999px;font-family:var(--mono)}
.hdr-right{display:flex;align-items:center;gap:12px}
.pill-status{display:flex;align-items:center;gap:6px;padding:5px 11px;border-radius:999px;background:rgba(17,28,51,.9);border:1px solid var(--border);font-size:12px;color:var(--muted);font-family:var(--mono)}
.dot{width:8px;height:8px;border-radius:50%;background:#475569;display:inline-block}
.dot.on{background:var(--green);box-shadow:0 0 10px var(--green)}
.dot.rec{background:var(--red);box-shadow:0 0 10px var(--red);animation:pulse 1s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}
.lang-toggle{display:flex;background:#0a1222;border:1px solid var(--border);border-radius:999px;padding:2px}
.lang-toggle button{border:0;background:transparent;color:var(--muted);padding:4px 11px;border-radius:999px;cursor:pointer;font-weight:600;font-size:12px;transition:.18s}
.lang-toggle button.active{background:linear-gradient(135deg,#38bdf8,#6366f1);color:#041022}
/* Sidebar */
aside{background:rgba(11,18,34,.82);border-right:1px solid var(--border);padding:14px 10px;overflow-y:auto;display:flex;flex-direction:column;gap:4px}
.nav-sec{font-size:10px;text-transform:uppercase;letter-spacing:1.1px;color:#627799;padding:10px 12px 4px;font-weight:700}
.nav-btn{display:flex;align-items:center;justify-content:space-between;width:100%;border:1px solid transparent;background:transparent;color:var(--muted);padding:10px 12px;border-radius:10px;cursor:pointer;font-size:13px;font-weight:500;text-align:left;transition:.16s}
.nav-btn:hover{background:rgba(56,189,248,.08);color:var(--text)}
.nav-btn.active{background:linear-gradient(90deg,rgba(56,189,248,.18),rgba(99,102,241,.10));border-color:rgba(56,189,248,.35);color:#fff;font-weight:600}
.nav-left{display:flex;align-items:center;gap:10px}
.nav-ico{width:20px;text-align:center;font-size:15px}
/* Main content */
main{overflow-y:auto;padding:20px 24px 36px;display:flex;flex-direction:column;gap:16px}
.panel{display:none;flex-direction:column;gap:16px}
.panel.active{display:flex}
.card{background:linear-gradient(180deg,rgba(19,31,56,.92),rgba(14,23,42,.92));border:1px solid var(--border);border-radius:var(--radius);padding:16px 18px;box-shadow:var(--shadow)}
.card-hdr{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px;flex-wrap:wrap}
.card-title{font-size:15px;font-weight:700;display:flex;align-items:center;gap:8px}
.subtabs{display:flex;gap:8px;flex-wrap:wrap}
.subtab{border:1px solid var(--border);background:var(--bg2);color:var(--muted);padding:7px 14px;border-radius:9px;cursor:pointer;font-weight:600;font-size:12.5px;transition:.16s}
.subtab.active{background:rgba(56,189,248,.16);border-color:var(--accent);color:#fff}
.subpane{display:none;flex-direction:column;gap:14px}
.subpane.active{display:flex}
/* Forms & Controls */
.grid{display:grid;gap:12px}
.g2{grid-template-columns:repeat(auto-fit,minmax(220px,1fr))}
.g3{grid-template-columns:repeat(auto-fit,minmax(175px,1fr))}
.g4{grid-template-columns:repeat(auto-fit,minmax(140px,1fr))}
.split{display:grid;grid-template-columns:1.2fr 1fr;gap:16px}
@media(max-width:1040px){.app{grid-template-columns:1fr}.split{grid-template-columns:1fr}aside{display:none}}
label.fld{display:flex;flex-direction:column;gap:5px;font-size:11.5px;color:var(--muted);font-weight:600}
input,select,textarea{background:#091120;border:1px solid var(--border);color:var(--text);padding:8px 10px;border-radius:8px;font-family:var(--mono);font-size:12.5px;outline:none;transition:.15s;width:100%}
input:focus,select:focus,textarea:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(56,189,248,.14)}
textarea{min-height:68px;resize:vertical}
.row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.btn{border:1px solid var(--border);background:#162542;color:#e6edf7;padding:8px 14px;border-radius:9px;cursor:pointer;font-weight:600;font-size:12.5px;display:inline-flex;align-items:center;gap:6px;transition:.16s}
.btn:hover{filter:brightness(1.12);transform:translateY(-1px)}
.btn.primary{background:linear-gradient(135deg,#0ea5e9,#6366f1);border-color:transparent;color:#fff;box-shadow:0 4px 16px rgba(14,165,233,.28)}
.btn.success{background:rgba(16,185,129,.18);border-color:rgba(52,211,153,.45);color:var(--green)}
.btn.danger{background:rgba(239,68,68,.18);border-color:rgba(248,113,113,.45);color:var(--red)}
.btn.warn{background:rgba(245,158,11,.18);border-color:rgba(251,191,36,.45);color:var(--yellow)}
.btn.sm{padding:5px 10px;font-size:11.5px;border-radius:7px}
.chip{background:#0b1529;border:1px solid var(--border);color:var(--accent);padding:4px 10px;border-radius:999px;font-size:11.5px;font-family:var(--mono);cursor:pointer}
.chip:hover{border-color:var(--accent);background:rgba(56,189,248,.12)}
/* KPI & Badges */
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px}
.kpi{background:#0a1324;border:1px solid var(--border);border-radius:11px;padding:11px 13px}
.kpi .k{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px}
.kpi .v{font-size:20px;font-weight:700;font-family:var(--mono);margin-top:4px;color:#fff}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;font-family:var(--mono)}
.b-ok{background:rgba(52,211,153,.15);color:var(--green);border:1px solid rgba(52,211,153,.35)}
.b-err{background:rgba(248,113,113,.15);color:var(--red);border:1px solid rgba(248,113,113,.35)}
.b-warn{background:rgba(251,191,36,.15);color:var(--yellow);border:1px solid rgba(251,191,36,.35)}
.b-info{background:rgba(56,189,248,.15);color:var(--accent);border:1px solid rgba(56,189,248,.35)}
/* Tables & Logs */
.tbl-wrap{overflow:auto;max-height:360px;border:1px solid var(--border);border-radius:10px;background:#08101f}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th{position:sticky;top:0;background:#101b33;color:var(--muted);text-align:left;padding:9px 10px;font-size:11px;text-transform:uppercase;letter-spacing:.6px;border-bottom:1px solid var(--border)}
td{padding:8px 10px;border-bottom:1px solid rgba(34,50,82,.5);font-family:var(--mono);vertical-align:top}
tr:hover td{background:rgba(56,189,248,.06)}
pre.code{background:#070e1c;border:1px solid var(--border);border-radius:10px;padding:12px;font-family:var(--mono);font-size:12px;color:#cbd5e1;overflow:auto;max-height:320px;white-space:pre-wrap;word-break:break-word}
.progress{height:7px;background:#091120;border-radius:999px;overflow:hidden;border:1px solid var(--border)}
.progress>div{height:100%;background:linear-gradient(90deg,#38bdf8,#34d399);width:0%;transition:width .25s}
/* Canvas Trend */
.chart-box{position:relative;background:#070e1c;border:1px solid var(--border);border-radius:12px;padding:10px;height:360px}
canvas.trend-canvas{width:100%;height:100%;display:block;cursor:crosshair}
.tooltip{position:absolute;pointer-events:none;background:rgba(9,17,34,.94);border:1px solid rgba(56,189,248,.45);border-radius:9px;padding:8px 10px;font-family:var(--mono);font-size:11.5px;color:#fff;box-shadow:0 8px 24px rgba(0,0,0,.5);display:none;z-index:10;min-width:165px}
.dropzone{border:1.5px dashed var(--border);border-radius:10px;padding:12px;text-align:center;color:var(--muted);font-size:12px;cursor:pointer;transition:.16s}
.dropzone:hover,.dropzone.drag{border-color:var(--accent);background:rgba(56,189,248,.07);color:#fff}
.toast{position:fixed;bottom:18px;right:20px;background:#101c36;border:1px solid var(--accent);color:#fff;padding:10px 16px;border-radius:10px;box-shadow:var(--shadow);font-size:13px;z-index:999;opacity:0;transform:translateY(10px);transition:.22s;pointer-events:none}
.toast.show{opacity:1;transform:translateY(0)}
.reg-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(125px,1fr));gap:8px}
.reg-cell{background:#091120;border:1px solid var(--border);border-radius:9px;padding:8px 10px;font-family:var(--mono)}
.reg-cell .a{font-size:11px;color:var(--muted)}
.reg-cell .v{font-size:16px;font-weight:700;color:var(--accent);margin-top:2px}
.reg-cell .h{font-size:10.5px;color:#7c93b8}
</style>
</head>
<body>
<div class="app">
  <header>
    <div class="brand">
      <div class="logo">GB</div>
      <div>
        <h1>GBScanner <span id="hdr-ver">v1.1.0</span></h1>
      </div>
    </div>
    <div class="hdr-right">
      <div class="pill-status"><span class="dot on" id="hdr-live-dot"></span><span id="hdr-ip">Local Ready</span></div>
      <div class="pill-status" id="hdr-rec-pill" style="display:none"><span class="dot rec"></span><span id="hdr-rec-txt">REC</span></div>
      <div class="lang-toggle">
        <button id="btn-lang-en" class="active" onclick="setLang('en')">EN</button>
        <button id="btn-lang-vi" onclick="setLang('vi')">VI</button>
      </div>
      <button class="btn danger sm" id="btn-shutdown" onclick="shutdownServer()" title="Stop GBScanner Web Server">⏻ <span data-i18n="btn_quit_srv">Stop</span></button>
    </div>
  </header>

  <aside>
    <div class="nav-sec" data-i18n="sec_network">Network</div>
    <button class="nav-btn active" data-tab="scan" onclick="openTab('scan')"><span class="nav-left"><span class="nav-ico">🌐</span><span data-i18n="nav_scan">Network Scan</span></span><span class="dot" id="dot-scan"></span></button>
    <button class="nav-btn" data-tab="ping" onclick="openTab('ping')"><span class="nav-left"><span class="nav-ico">📡</span><span data-i18n="nav_ping">Ping Monitor</span></span><span class="dot" id="dot-ping"></span></button>

    <div class="nav-sec" data-i18n="sec_industrial">Industrial &amp; IoT</div>
    <button class="nav-btn" data-tab="modbus" onclick="openTab('modbus')"><span class="nav-left"><span class="nav-ico">🏭</span><span data-i18n="nav_modbus">Modbus TCP / RTU</span></span><span class="dot" id="dot-modbus"></span></button>
    <button class="nav-btn" data-tab="mqtt" onclick="openTab('mqtt')"><span class="nav-left"><span class="nav-ico">📨</span><span data-i18n="nav_mqtt">MQTT 3.1.1 / 5.0</span></span><span class="dot" id="dot-mqtt"></span></button>
    <button class="nav-btn" data-tab="bacnet" onclick="openTab('bacnet')"><span class="nav-left"><span class="nav-ico">🏢</span><span data-i18n="nav_bacnet">BACnet/IP</span></span><span class="dot" id="dot-bacnet"></span></button>
    <button class="nav-btn" data-tab="eip" onclick="openTab('eip')"><span class="nav-left"><span class="nav-ico">⚙️</span><span data-i18n="nav_eip">EtherNet/IP</span></span><span class="dot" id="dot-eip"></span></button>

    <div class="nav-sec" data-i18n="sec_web">Web Protocols</div>
    <button class="nav-btn" data-tab="rest" onclick="openTab('rest')"><span class="nav-left"><span class="nav-ico">⚡</span><span data-i18n="nav_rest">REST API</span></span><span class="dot" id="dot-rest"></span></button>
    <button class="nav-btn" data-tab="ws" onclick="openTab('ws')"><span class="nav-left"><span class="nav-ico">🔌</span><span data-i18n="nav_ws">WebSocket</span></span><span class="dot" id="dot-ws"></span></button>

    <div class="nav-sec" data-i18n="sec_analytics">Analytics &amp; System</div>
    <button class="nav-btn" data-tab="trend" onclick="openTab('trend')"><span class="nav-left"><span class="nav-ico">📈</span><span data-i18n="nav_trend">Live Trend &amp; CSV</span></span><span class="dot" id="dot-trend"></span></button>
    <button class="nav-btn" data-tab="hw" onclick="openTab('hw')"><span class="nav-left"><span class="nav-ico">🖥️</span><span data-i18n="nav_hw">Hardware &amp; NICs</span></span><span class="dot"></span></button>
  </aside>

  <main>
    <!-- 1. NETWORK SCAN -->
    <section class="panel active" id="tab-scan">
      <div class="card">
        <div class="card-hdr">
          <div class="card-title">🌐 <span data-i18n="nav_scan">Network Scan</span></div>
          <div class="row" id="scan-subnets"></div>
        </div>
        <div class="grid g4">
          <label class="fld"><span data-i18n="lbl_target">Target IP / CIDR / Range</span><input id="scan-target" placeholder="192.168.1.0/24" /></label>
          <label class="fld"><span data-i18n="lbl_profile">Port Profile</span><select id="scan-profile"><option value="fast">Fast (~26 ports)</option><option value="standard" selected>Standard (~100+ ports)</option><option value="deep">Deep (~1150 ports)</option></select></label>
          <label class="fld"><span data-i18n="lbl_custom_ports">Custom Ports (optional)</span><input id="scan-ports" placeholder="22,80,443,502,1883,8080" /></label>
          <label class="fld"><span data-i18n="lbl_timeout">Timeout (s)</span><input id="scan-timeout" type="number" step="0.1" value="0.8" /></label>
        </div>
        <div class="row" style="margin-top:12px">
          <button class="btn primary" onclick="startScan()">▶ <span data-i18n="btn_start_scan">Start Scan</span></button>
          <button class="btn danger" onclick="postApi('/api/scan/stop')">■ <span data-i18n="btn_stop">Stop</span></button>
          <label class="row" style="font-size:12px;color:var(--muted)"><input type="checkbox" id="scan-snmp" style="width:auto" /> SNMP v2c (public)</label>
          <input id="scan-filter" placeholder="Filter IP / MAC / Vendor / Port..." style="max-width:260px;margin-left:auto" oninput="renderScanTable()" />
        </div>
        <div style="margin-top:12px">
          <div class="progress"><div id="scan-bar"></div></div>
          <div style="font-size:11.5px;color:var(--muted);margin-top:5px;font-family:var(--mono)" id="scan-prog-txt">Ready</div>
        </div>
      </div>
      <div class="split">
        <div class="card">
          <div class="card-hdr"><div class="card-title"><span data-i18n="lbl_discovered_hosts">Discovered Hosts</span> <span class="badge b-info" id="scan-count">0</span></div></div>
          <div class="tbl-wrap"><table><thead><tr><th>IP</th><th>Name</th><th>MAC / Vendor</th><th>RTT</th><th>Role / OS</th><th>Ports</th></tr></thead><tbody id="scan-tbody"></tbody></table></div>
        </div>
        <div class="card">
          <div class="card-hdr">
            <div class="card-title" id="scan-det-title" data-i18n="lbl_host_detail">Host Inspector</div>
            <button class="btn sm primary" id="btn-deep" style="display:none" onclick="deepInspectSelected()">🔍 Deep Inspect</button>
          </div>
          <pre class="code" id="scan-detail">Select a host row to inspect open ports, HTTP/TLS certificates, NetBIOS, mDNS, UPnP &amp; security findings.</pre>
        </div>
      </div>
    </section>

    <!-- 2. PING -->
    <section class="panel" id="tab-ping">
      <div class="card">
        <div class="card-hdr">
          <div class="card-title">📡 <span data-i18n="nav_ping">Ping Monitor</span></div>
          <button class="btn sm success" onclick="jumpTrend('ping')">📈 <span data-i18n="btn_open_trend">Open in Live Trend</span></button>
        </div>
        <div class="grid g4">
          <label class="fld"><span data-i18n="lbl_ip_host">IP / Hostname</span><input id="ping-target" value="8.8.8.8" /></label>
          <label class="fld"><span data-i18n="lbl_count_zero">Count (0 = Continuous)</span><input id="ping-count" type="number" value="0" /></label>
          <label class="fld"><span data-i18n="lbl_interval">Interval (s)</span><input id="ping-interval" type="number" step="0.1" value="1.0" /></label>
          <label class="fld"><span data-i18n="lbl_timeout">Timeout (s)</span><input id="ping-timeout" type="number" step="0.1" value="1.0" /></label>
        </div>
        <div class="row" style="margin-top:12px">
          <button class="btn primary" onclick="startPing()">▶ <span data-i18n="btn_start">Start</span></button>
          <button class="btn danger" onclick="postApi('/api/ping/stop')">■ <span data-i18n="btn_stop">Stop</span></button>
          <button class="btn" onclick="postApi('/api/ping/clear')">🗑 <span data-i18n="btn_clear">Clear</span></button>
        </div>
      </div>
      <div class="kpis">
        <div class="kpi"><div class="k">Sent / Recv</div><div class="v" id="pk-sr">0 / 0</div></div>
        <div class="kpi"><div class="k">Loss</div><div class="v" id="pk-loss">0%</div></div>
        <div class="kpi"><div class="k">Min RTT</div><div class="v" id="pk-min">-</div></div>
        <div class="kpi"><div class="k">Avg RTT</div><div class="v" id="pk-avg">-</div></div>
        <div class="kpi"><div class="k">Max RTT</div><div class="v" id="pk-max">-</div></div>
      </div>
      <div class="card">
        <div class="tbl-wrap"><table><thead><tr><th>#</th><th>Time</th><th>Status</th><th>RTT (ms)</th><th>TTL</th><th>Detail</th></tr></thead><tbody id="ping-tbody"></tbody></table></div>
      </div>
    </section>

    <!-- 3. MODBUS -->
    <section class="panel" id="tab-modbus">
      <div class="card">
        <div class="card-hdr">
          <div class="card-title">🏭 <span data-i18n="nav_modbus">Modbus TCP / RTU</span></div>
          <div class="subtabs">
            <button class="subtab active" onclick="openSub('modbus','poll',this)">Master Poller</button>
            <button class="subtab" onclick="openSub('modbus','scan',this)">Slave Scanner</button>
            <button class="subtab" onclick="openSub('modbus','sim',this)">Slave Simulator</button>
          </div>
        </div>

        <!-- Modbus Poller -->
        <div class="subpane active" id="sub-modbus-poll">
          <div class="grid g4">
            <label class="fld">Protocol<select id="mb-proto" onchange="toggleMbProto('mb')"><option value="tcp">Modbus TCP</option><option value="rtu">Modbus RTU (COM)</option></select></label>
            <label class="fld mb-tcp-f">Slave IP<input id="mb-ip" value="127.0.0.1" /></label>
            <label class="fld mb-tcp-f">TCP Port<input id="mb-port" type="number" value="502" /></label>
            <label class="fld mb-rtu-f" style="display:none">COM / Serial Port<input id="mb-com" value="COM3" /></label>
            <label class="fld mb-rtu-f" style="display:none">Baudrate<input id="mb-baud" type="number" value="9600" /></label>
            <label class="fld">Unit ID<input id="mb-unit" type="number" value="1" /></label>
            <label class="fld">Function Code<select id="mb-fc"><option value="3" selected>FC03 Holding Reg</option><option value="4">FC04 Input Reg</option><option value="1">FC01 Coils</option><option value="2">FC02 Discrete In</option></select></label>
            <label class="fld">Start Addr<input id="mb-addr" type="number" value="0" /></label>
            <label class="fld">Quantity<input id="mb-qty" type="number" value="12" /></label>
            <label class="fld">Count (0=Cont)<input id="mb-count" type="number" value="0" /></label>
            <label class="fld">Interval (s)<input id="mb-interval" type="number" step="0.1" value="1.0" /></label>
          </div>
          <div class="row">
            <button class="btn primary" onclick="startMbPoll()">▶ Start Poll</button>
            <button class="btn danger" onclick="postApi('/api/modbus/poll/stop')">■ Stop</button>
            <button class="btn success" onclick="jumpTrend('modbus')">📈 Live Trend</button>
            <span id="mb-poll-stat" class="badge b-info" style="margin-left:auto">IDLE</span>
          </div>
          <div class="reg-grid" id="mb-reg-grid"></div>
        </div>

        <!-- Modbus Scanner -->
        <div class="subpane" id="sub-modbus-scan">
          <div class="grid g4">
            <label class="fld">Protocol<select id="mbs-proto"><option value="tcp">Modbus TCP</option><option value="rtu">Modbus RTU</option></select></label>
            <label class="fld">Target IP/CIDR or COM<input id="mbs-target" value="127.0.0.1" /></label>
            <label class="fld">TCP Port<input id="mbs-port" type="number" value="502" /></label>
            <label class="fld">Unit IDs<input id="mbs-units" value="1-32" /></label>
          </div>
          <div class="row">
            <button class="btn primary" onclick="startMbScan()">▶ Scan Online Slaves</button>
            <button class="btn danger" onclick="postApi('/api/modbus/scan/stop')">■ Stop</button>
            <span id="mbs-prog" style="font-family:var(--mono);font-size:12px;color:var(--muted)">Ready</span>
          </div>
          <div class="tbl-wrap"><table><thead><tr><th>Target</th><th>Unit</th><th>Status</th><th>RTT</th><th>Sample</th><th>Action</th></tr></thead><tbody id="mbs-tbody"></tbody></table></div>
        </div>

        <!-- Modbus Simulator -->
        <div class="subpane" id="sub-modbus-sim">
          <div class="grid g4">
            <label class="fld">Protocol<select id="mbsim-proto"><option value="tcp">Modbus TCP Server</option><option value="rtu">Modbus RTU Slave</option></select></label>
            <label class="fld">Bind IP / COM<input id="mbsim-bind" value="0.0.0.0" /></label>
            <label class="fld">Port<input id="mbsim-port" type="number" value="1502" /></label>
            <label class="fld">Unit ID<input id="mbsim-unit" type="number" value="1" /></label>
            <label class="fld">Auto Pattern<select id="mbsim-pat"><option value="static">static</option><option value="sine" selected>sine</option><option value="increment">increment</option><option value="random">random</option><option value="ramp">ramp</option></select></label>
            <label class="fld">Min / Max<div class="row"><input id="mbsim-min" type="number" value="0" style="width:46%" /><input id="mbsim-max" type="number" value="1000" style="width:46%" /></div></label>
            <label class="fld">Tick (s)<input id="mbsim-tick" type="number" step="0.1" value="1.0" /></label>
            <label class="fld">Set Registers (e.g. 0=100,1=250)<div class="row"><input id="mbsim-set" placeholder="0=500,1=250" /><button class="btn sm" onclick="setMbSimVals()">Set</button></div></label>
          </div>
          <div class="row">
            <button class="btn primary" onclick="startMbSim()">▶ Start Simulator</button>
            <button class="btn danger" onclick="postApi('/api/modbus/sim/stop')">■ Stop</button>
            <button class="btn success" onclick="jumpTrend('modbus_sim')">📈 Live Trend</button>
            <span id="mbsim-stat" class="badge b-warn" style="margin-left:auto">STOPPED</span>
          </div>
          <div class="reg-grid" id="mbsim-grid"></div>
        </div>
      </div>
    </section>

    <!-- 4. MQTT -->
    <section class="panel" id="tab-mqtt">
      <div class="card">
        <div class="card-hdr">
          <div class="card-title">📨 <span data-i18n="nav_mqtt">MQTT 3.1.1</span></div>
          <div class="subtabs">
            <button class="subtab active" onclick="openSub('mqtt','client',this)">Client Sub / Pub</button>
            <button class="subtab" onclick="openSub('mqtt','broker',this)">Mini Broker Sim</button>
            <button class="subtab" onclick="openSub('mqtt','scan',this)">Broker Scanner</button>
          </div>
        </div>

        <!-- MQTT Client -->
        <div class="subpane active" id="sub-mqtt-client">
          <div class="grid g5">
            <label class="fld">Broker Host<input id="mqc-host" value="127.0.0.1" /></label>
            <label class="fld">Port<input id="mqc-port" type="number" value="1883" /></label>
            <label class="fld">MQTT Version<select id="mqc-ver"><option value="auto">Auto (5.0 → 3.1.1)</option><option value="5.0">MQTT 5.0</option><option value="3.1.1">MQTT 3.1.1</option></select></label>
            <label class="fld">Subscribe Topics<input id="mqc-topics" value="#" /></label>
            <label class="fld">User / Pass<div class="row"><input id="mqc-user" placeholder="user" style="width:46%" /><input id="mqc-pass" type="password" placeholder="pass" style="width:46%" /></div></label>
          </div>
          <div class="row">
            <button class="btn primary" onclick="connectMqtt()">🔌 Connect</button>
            <button class="btn danger" onclick="postApi('/api/mqtt/client/disconnect')">■ Disconnect</button>
            <button class="btn warn" onclick="toggleMqttAutoPub()">⚡ Toggle Auto-Pub (json_sensor)</button>
            <button class="btn success" onclick="jumpTrend('mqtt_client')">📈 Live Trend</button>
            <span id="mqc-stat" class="badge b-warn" style="margin-left:auto">DISCONNECTED</span>
          </div>
          <div class="row">
            <input id="mqc-pub-topic" value="factory/line1/temp" style="max-width:190px" placeholder="Topic" />
            <input id="mqc-pub-payload" value='{"temp_c":26.4,"hum_pct":58.2}' placeholder="Payload (text or JSON)" />
            <input id="mqc-pub-ct" style="max-width:140px" placeholder="v5 Content-Type" />
            <input id="mqc-pub-uprops" style="max-width:155px" placeholder="v5 k=v, k2=v2" />
            <button class="btn primary" onclick="publishMqtt()">Publish</button>
          </div>
          <div class="tbl-wrap"><table><thead><tr><th>#</th><th>Ver</th><th>Dir</th><th>Time</th><th>Topic</th><th>Payload / v5 Props</th></tr></thead><tbody id="mqc-tbody"></tbody></table></div>
        </div>

        <!-- Mini Broker -->
        <div class="subpane" id="sub-mqtt-broker">
          <div class="grid g4">
            <label class="fld">Bind IP<input id="mqb-bind" value="0.0.0.0" /></label>
            <label class="fld">Listen Port<input id="mqb-port" type="number" value="1883" /></label>
            <label class="fld">Auth Mode<select id="mqb-anon"><option value="1">Allow Anonymous (v3.1.1 + v5.0)</option><option value="0">Require User/Pass</option></select></label>
            <label class="fld">User / Pass<div class="row"><input id="mqb-user" placeholder="admin" style="width:46%" /><input id="mqb-pass" type="password" placeholder="secret" style="width:46%" /></div></label>
          </div>
          <div class="row">
            <button class="btn primary" onclick="startMqttBroker()">▶ Start Dual Mini Broker (3.1.1 + 5.0)</button>
            <button class="btn danger" onclick="postApi('/api/mqtt/broker/stop')">■ Stop</button>
            <button class="btn success" onclick="jumpTrend('mqtt_broker')">📈 Live Trend</button>
            <span id="mqb-stat" class="badge b-warn" style="margin-left:auto">STOPPED</span>
          </div>
          <div class="tbl-wrap"><table><thead><tr><th>#</th><th>Time</th><th>Client</th><th>Topic</th><th>Payload</th></tr></thead><tbody id="mqb-tbody"></tbody></table></div>
        </div>

        <!-- MQTT Scan -->
        <div class="subpane" id="sub-mqtt-scan">
          <div class="grid g4">
            <label class="fld">Target IP / CIDR<input id="mqs-target" value="127.0.0.1" /></label>
            <label class="fld">Port<input id="mqs-port" type="number" value="1883" /></label>
            <label class="fld">Protocol Version<select id="mqs-ver"><option value="auto">Auto (5.0 → 3.1.1)</option><option value="5.0">MQTT 5.0</option><option value="3.1.1">MQTT 3.1.1</option></select></label>
            <label class="fld">Timeout (s)<input id="mqs-timeout" type="number" step="0.1" value="0.8" /></label>
          </div>
          <div class="row">
            <button class="btn primary" onclick="startMqttScan()">▶ Scan Brokers</button>
            <button class="btn danger" onclick="postApi('/api/mqtt/scan/stop')">■ Stop</button>
          </div>
          <div class="tbl-wrap"><table><thead><tr><th>Target</th><th>Version</th><th>Auth</th><th>RTT</th><th>$SYS / Capabilities</th></tr></thead><tbody id="mqs-tbody"></tbody></table></div>
        </div>
      </div>
    </section>

    <!-- 5. REST API -->
    <section class="panel" id="tab-rest">
      <div class="card">
        <div class="card-hdr">
          <div class="card-title">⚡ <span data-i18n="nav_rest">REST API</span></div>
          <div class="subtabs">
            <button class="subtab active" onclick="openSub('rest','client',this)">REST Client</button>
            <button class="subtab" onclick="openSub('rest','server',this)">Mock REST Server</button>
          </div>
        </div>
        <div class="subpane active" id="sub-rest-client">
          <div class="row">
            <select id="rc-method" style="max-width:110px"><option>GET</option><option>POST</option><option>PUT</option><option>PATCH</option><option>DELETE</option><option>HEAD</option><option>OPTIONS</option></select>
            <input id="rc-url" value="http://127.0.0.1:8080/api/data" />
            <button class="btn primary" onclick="sendRest()">▶ Send</button>
            <button class="btn danger" onclick="postApi('/api/rest/client/stop')">■ Stop</button>
            <button class="btn success" onclick="jumpTrend('rest_client')">📈 Trend</button>
          </div>
          <div class="grid g4">
            <label class="fld">Auth<select id="rc-auth"><option value="none">None</option><option value="bearer">Bearer Token</option><option value="basic">Basic Auth</option><option value="apikey">API Key</option></select></label>
            <label class="fld">Token / Key<input id="rc-token" placeholder="Optional token" /></label>
            <label class="fld">Count (0=Poll)<input id="rc-count" type="number" value="1" /></label>
            <label class="fld">Interval (s)<input id="rc-interval" type="number" step="0.1" value="1.0" /></label>
          </div>
          <div class="grid g2">
            <label class="fld">Custom Headers (Key: Value; ...)<input id="rc-headers" placeholder="Accept: application/json" /></label>
            <label class="fld">Request Body (JSON / Text)<input id="rc-body" placeholder='{"cmd":"status"}' /></label>
          </div>
          <div class="split">
            <div class="tbl-wrap"><table><thead><tr><th>#</th><th>Method</th><th>Status</th><th>RTT</th><th>Size</th></tr></thead><tbody id="rc-tbody"></tbody></table></div>
            <pre class="code" id="rc-preview">Response body &amp; headers will appear here.</pre>
          </div>
        </div>

        <div class="subpane" id="sub-rest-server">
          <div class="grid g4">
            <label class="fld">Bind IP<input id="rs-bind" value="0.0.0.0" /></label>
            <label class="fld">Port<input id="rs-port" type="number" value="8080" /></label>
            <label class="fld">Default Path<input id="rs-path" value="/api/data" /></label>
            <label class="fld">Pattern<select id="rs-pat"><option value="json_sensor" selected>json_sensor</option><option value="static">static</option><option value="increment">increment</option><option value="sine">sine</option><option value="random">random</option><option value="echo">echo</option></select></label>
            <label class="fld">HTTP Status<input id="rs-status" type="number" value="200" /></label>
            <label class="fld">Delay (ms)<input id="rs-delay" type="number" value="0" /></label>
            <label class="fld">Custom Route Path<input id="rs-rpath" placeholder="/api/custom" /></label>
            <label class="fld">Custom Route JSON<div class="row"><input id="rs-rbody" placeholder='{"ok":true}' /><button class="btn sm" onclick="addRestRoute()">Add</button></div></label>
          </div>
          <div class="row">
            <button class="btn primary" onclick="startRestServer()">▶ Start Mock Server</button>
            <button class="btn danger" onclick="postApi('/api/rest/server/stop')">■ Stop</button>
            <button class="btn success" onclick="jumpTrend('rest_server')">📈 Live Trend</button>
            <span id="rs-stat" class="badge b-warn" style="margin-left:auto">STOPPED</span>
          </div>
          <div class="tbl-wrap"><table><thead><tr><th>#</th><th>Time</th><th>Client</th><th>Method</th><th>Path</th><th>Status</th></tr></thead><tbody id="rs-tbody"></tbody></table></div>
        </div>
      </div>
    </section>

    <!-- 6. WEBSOCKET -->
    <section class="panel" id="tab-ws">
      <div class="card">
        <div class="card-hdr">
          <div class="card-title">🔌 <span data-i18n="nav_ws">WebSocket</span></div>
          <div class="subtabs">
            <button class="subtab active" onclick="openSub('ws','server',this)">Server Simulator</button>
            <button class="subtab" onclick="openSub('ws','client',this)">WebSocket Client</button>
          </div>
        </div>
        <div class="subpane active" id="sub-ws-server">
          <div class="grid g4">
            <label class="fld">Bind IP<input id="wss-bind" value="0.0.0.0" /></label>
            <label class="fld">Port<input id="wss-port" type="number" value="8765" /></label>
            <label class="fld">Path<input id="wss-path" value="/ws" /></label>
            <label class="fld">Reply Mode<select id="wss-reply"><option value="echo">echo</option><option value="ack_json">ack_json</option><option value="broadcast">broadcast</option><option value="off">off</option></select></label>
            <label class="fld">Auto-Push Pattern<select id="wss-pat"><option value="json_sensor">json_sensor</option><option value="sine">sine</option><option value="increment">increment</option><option value="random">random</option><option value="static">static</option></select></label>
            <label class="fld">Interval (s)<input id="wss-int" type="number" step="0.1" value="1.0" /></label>
            <label class="fld">Auto-Push<select id="wss-auto"><option value="1">ON</option><option value="0">OFF</option></select></label>
            <label class="fld">Broadcast Text<div class="row"><input id="wss-bcast" placeholder='{"msg":"hello"}' /><button class="btn sm" onclick="wsBroadcast()">Send</button></div></label>
          </div>
          <div class="row">
            <button class="btn primary" onclick="startWsServer()">▶ Start WS Server</button>
            <button class="btn danger" onclick="postApi('/api/ws/server/stop')">■ Stop</button>
            <button class="btn" onclick="postApi('/api/ws/server/push')">⚡ Push 1 Frame</button>
            <button class="btn success" onclick="jumpTrend('ws_server')">📈 Live Trend</button>
            <span id="wss-stat" class="badge b-warn" style="margin-left:auto">STOPPED</span>
          </div>
          <div class="tbl-wrap"><table><thead><tr><th>#</th><th>Time</th><th>Dir</th><th>Client</th><th>Payload</th></tr></thead><tbody id="wss-tbody"></tbody></table></div>
        </div>

        <div class="subpane" id="sub-ws-client">
          <div class="row">
            <input id="wsc-url" value="ws://127.0.0.1:8765/ws" />
            <button class="btn primary" onclick="connectWsClient()">🔌 Connect</button>
            <button class="btn danger" onclick="postApi('/api/ws/client/disconnect')">■ Disconnect</button>
            <button class="btn" onclick="postApi('/api/ws/client/ping')">PING</button>
            <button class="btn success" onclick="jumpTrend('ws_client')">📈 Trend</button>
            <span id="wsc-stat" class="badge b-warn">DISCONNECTED</span>
          </div>
          <div class="row">
            <input id="wsc-send" placeholder='Type message or JSON to send...' />
            <button class="btn primary" onclick="sendWsClient()">Send Frame</button>
          </div>
          <div class="tbl-wrap"><table><thead><tr><th>#</th><th>Time</th><th>Dir</th><th>Size</th><th>Payload</th></tr></thead><tbody id="wsc-tbody"></tbody></table></div>
        </div>
      </div>
    </section>

    <!-- 6b. BACNET/IP -->
    <section class="panel" id="tab-bacnet">
      <div class="card">
        <div class="card-hdr">
          <div class="card-title">🏢 <span data-i18n="nav_bacnet">BACnet/IP</span> <span class="badge b-info">UDP 47808 · ASHRAE 135</span></div>
          <div class="subtabs">
            <button class="subtab active" onclick="openSub('bac','scan',this)">Who-Is Discovery</button>
            <button class="subtab" onclick="openSub('bac','poll',this)">Point Poller &amp; Write</button>
            <button class="subtab" onclick="openSub('bac','sim',this)">Device Simulator</button>
          </div>
        </div>
        <div class="subpane active" id="sub-bac-scan">
          <div class="grid g4">
            <label class="fld">Broadcast / IP<input id="bacs-target" value="255.255.255.255" /></label>
            <label class="fld">UDP Port<input id="bacs-port" type="number" value="47808" /></label>
            <label class="fld">Timeout (s)<input id="bacs-timeout" type="number" step="0.2" value="2.0" /></label>
            <label class="fld">Device ID Range<div class="row"><input id="bacs-low" placeholder="Low" style="width:46%" /><input id="bacs-high" placeholder="High" style="width:46%" /></div></label>
          </div>
          <div class="row">
            <button class="btn primary" onclick="startBacScan()">▶ Who-Is Discovery</button>
            <button class="btn danger" onclick="postApi('/api/bacnet/scan/stop')">■ Stop</button>
            <span id="bacs-stat" class="badge b-info" style="margin-left:auto">IDLE</span>
          </div>
          <div class="tbl-wrap"><table><thead><tr><th>Dev ID</th><th>IP:Port</th><th>Name</th><th>Vendor</th><th>Model</th><th>RTT</th><th>Action</th></tr></thead><tbody id="bacs-tbody"></tbody></table></div>
          <div id="bacs-objs" style="margin-top:10px"></div>
        </div>
        <div class="subpane" id="sub-bac-poll">
          <div class="grid g4">
            <label class="fld">Device IP<input id="bacp-ip" value="127.0.0.1" /></label>
            <label class="fld">UDP Port<input id="bacp-port" type="number" value="47808" /></label>
            <label class="fld">Points (AI:0, AV:0, BI:0)<input id="bacp-pts" value="AI:0, AI:1, AV:0, BI:0" /></label>
            <label class="fld">Interval (s)<input id="bacp-int" type="number" step="0.1" value="1.0" /></label>
          </div>
          <div class="row">
            <button class="btn primary" onclick="startBacPoll()">▶ Start Poll</button>
            <button class="btn danger" onclick="postApi('/api/bacnet/poll/stop')">■ Stop</button>
            <button class="btn success" onclick="jumpTrend('bacnet')">📈 Live Trend</button>
            <span id="bacp-stat" class="badge b-warn" style="margin-left:auto">IDLE</span>
          </div>
          <div class="row">
            <input id="bacw-pt" value="AV:0" style="max-width:110px" placeholder="AV:0" />
            <input id="bacw-val" value="23.5" style="max-width:140px" placeholder="Value or null" />
            <input id="bacw-prio" value="8" style="max-width:95px" placeholder="Prio 1-16" />
            <button class="btn warn" onclick="writeBacPoint()">✎ WriteProperty (or Relinquish)</button>
          </div>
          <div class="reg-grid" id="bacp-grid"></div>
          <div class="tbl-wrap" style="margin-top:10px"><table><thead><tr><th>#</th><th>Time</th><th>OK</th><th>RTT</th><th>Values</th></tr></thead><tbody id="bacp-tbody"></tbody></table></div>
        </div>
        <div class="subpane" id="sub-bac-sim">
          <div class="grid g5">
            <label class="fld">Bind IP<input id="bacsim-bind" value="0.0.0.0" /></label>
            <label class="fld">UDP Port<input id="bacsim-port" type="number" value="47808" /></label>
            <label class="fld">Device ID<input id="bacsim-id" type="number" value="1234" /></label>
            <label class="fld">Device Name<input id="bacsim-name" value="GBScanner-HVAC-Sim" /></label>
            <label class="fld">Waveform<select id="bacsim-pat"><option value="sine">Sine</option><option value="static">Static</option><option value="increment">Increment</option><option value="random">Random</option></select></label>
          </div>
          <div class="row">
            <button class="btn primary" onclick="startBacSim()">▶ Start BACnet Sim</button>
            <button class="btn danger" onclick="postApi('/api/bacnet/sim/stop')">■ Stop</button>
            <button class="btn success" onclick="jumpTrend('bacnet_sim')">📈 Live Trend</button>
            <span id="bacsim-stat" class="badge b-warn" style="margin-left:auto">STOPPED</span>
          </div>
          <div class="row">
            <input id="bacsim-pt" value="AV:0" style="max-width:110px" placeholder="AV:0" />
            <input id="bacsim-val" value="25.0" style="max-width:140px" placeholder="New Value" />
            <button class="btn warn" onclick="setBacSimPoint()">Update Point</button>
          </div>
          <div class="tbl-wrap"><table><thead><tr><th>Point</th><th>Name</th><th>Value</th><th>Units</th><th>Mode / Priority</th></tr></thead><tbody id="bacsim-tbody"></tbody></table></div>
        </div>
      </div>
    </section>

    <!-- 6c. ETHERNET/IP (ODVA CIP) -->
    <section class="panel" id="tab-eip">
      <div class="card">
        <div class="card-hdr">
          <div class="card-title">⚙️ <span data-i18n="nav_eip">EtherNet/IP</span> <span class="badge b-info">TCP/UDP 44818 · ODVA CIP</span></div>
          <div class="subtabs">
            <button class="subtab active" onclick="openSub('eip','scan',this)">ListIdentity Scan</button>
            <button class="subtab" onclick="openSub('eip','poll',this)">Tag / CIP Poller &amp; Write</button>
            <button class="subtab" onclick="openSub('eip','sim',this)">PLC Simulator</button>
          </div>
        </div>
        <div class="subpane active" id="sub-eip-scan">
          <div class="grid g3">
            <label class="fld">Broadcast / IP<input id="eips-target" value="255.255.255.255" /></label>
            <label class="fld">UDP Port<input id="eips-port" type="number" value="44818" /></label>
            <label class="fld">Timeout (s)<input id="eips-timeout" type="number" step="0.2" value="2.0" /></label>
          </div>
          <div class="row">
            <button class="btn primary" onclick="startEipScan()">▶ ListIdentity Scan</button>
            <button class="btn danger" onclick="postApi('/api/eip/scan/stop')">■ Stop</button>
            <span id="eips-stat" class="badge b-info" style="margin-left:auto">IDLE</span>
          </div>
          <div class="tbl-wrap"><table><thead><tr><th>IP:Port</th><th>Product</th><th>Vendor</th><th>Type</th><th>Rev</th><th>Serial</th><th>Action</th></tr></thead><tbody id="eips-tbody"></tbody></table></div>
        </div>
        <div class="subpane" id="sub-eip-poll">
          <div class="grid g5">
            <label class="fld">PLC IP<input id="eipp-ip" value="127.0.0.1" /></label>
            <label class="fld">TCP Port<input id="eipp-port" type="number" value="44818" /></label>
            <label class="fld">Mode<select id="eipp-mode"><option value="tag">TAG (Logix Symbolic)</option><option value="cip">CIP (Class/Inst/Attr)</option></select></label>
            <label class="fld">Tags / CIP Paths<input id="eipp-targets" value="Temp_C, Pressure_Bar, Speed_RPM, Setpoint" /></label>
            <label class="fld">Slot / Int(s)<div class="row"><input id="eipp-slot" placeholder="Slot" style="width:45%" /><input id="eipp-int" type="number" step="0.1" value="1.0" style="width:48%" /></div></label>
          </div>
          <div class="row">
            <button class="btn primary" onclick="startEipPoll()">▶ Start Poll</button>
            <button class="btn danger" onclick="postApi('/api/eip/poll/stop')">■ Stop</button>
            <button class="btn success" onclick="jumpTrend('eip')">📈 Live Trend</button>
            <span id="eipp-stat" class="badge b-warn" style="margin-left:auto">IDLE</span>
          </div>
          <div class="row">
            <input id="eipw-tag" value="Setpoint" style="max-width:150px" placeholder="Tag Name" />
            <input id="eipw-val" value="60.5" style="max-width:130px" placeholder="Value" />
            <select id="eipw-type" style="max-width:110px"><option>REAL</option><option>DINT</option><option>INT</option><option>BOOL</option><option>STRING</option></select>
            <button class="btn warn" onclick="writeEipTag()">✎ WriteTag</button>
          </div>
          <div class="reg-grid" id="eipp-grid"></div>
          <div class="tbl-wrap" style="margin-top:10px"><table><thead><tr><th>#</th><th>Time</th><th>OK</th><th>RTT</th><th>Values</th></tr></thead><tbody id="eipp-tbody"></tbody></table></div>
        </div>
        <div class="subpane" id="sub-eip-sim">
          <div class="grid g4">
            <label class="fld">Bind IP<input id="eipsim-bind" value="0.0.0.0" /></label>
            <label class="fld">TCP/UDP Port<input id="eipsim-port" type="number" value="44818" /></label>
            <label class="fld">Product Name<input id="eipsim-name" value="GBScanner-EIP-Sim" /></label>
            <label class="fld">Waveform<select id="eipsim-pat"><option value="sine">Sine</option><option value="static">Static</option><option value="increment">Increment</option><option value="random">Random</option></select></label>
          </div>
          <div class="row">
            <button class="btn primary" onclick="startEipSim()">▶ Start PLC Sim</button>
            <button class="btn danger" onclick="postApi('/api/eip/sim/stop')">■ Stop</button>
            <button class="btn success" onclick="jumpTrend('eip_sim')">📈 Live Trend</button>
            <span id="eipsim-stat" class="badge b-warn" style="margin-left:auto">STOPPED</span>
          </div>
          <div class="row">
            <input id="eipsim-tag" value="Setpoint" style="max-width:150px" placeholder="Tag Name" />
            <input id="eipsim-val" value="55.0" style="max-width:140px" placeholder="New Value" />
            <button class="btn warn" onclick="setEipSimTag()">Update Tag</button>
          </div>
          <div class="tbl-wrap"><table><thead><tr><th>Tag Name</th><th>CIP Type</th><th>Value</th></tr></thead><tbody id="eipsim-tbody"></tbody></table></div>
        </div>
      </div>
    </section>

    <!-- 7. LIVE TREND & CSV -->
    <section class="panel" id="tab-trend">
      <div class="card">
        <div class="card-hdr">
          <div class="card-title">📈 <span id="tr-title">Live Trend &amp; CSV Recorder</span></div>
          <div class="row">
            <select id="tr-source" style="width:175px" onchange="changeTrendSource()">
              <option value="modbus">Modbus Poller</option>
              <option value="modbus_sim">Modbus Slave Sim</option>
              <option value="mqtt_client">MQTT Client</option>
              <option value="mqtt_broker">Mini MQTT Broker</option>
              <option value="ping">Ping RTT</option>
              <option value="rest_client">REST Client</option>
              <option value="rest_server">Mock REST Server</option>
              <option value="ws_client">WebSocket Client</option>
              <option value="ws_server">WebSocket Server</option>
              <option value="bacnet">BACnet/IP Poller</option>
              <option value="bacnet_sim">BACnet/IP Simulator</option>
              <option value="eip">EtherNet/IP Poller</option>
              <option value="eip_sim">EtherNet/IP Simulator</option>
            </select>
            <select id="tr-style" style="width:118px" onchange="drawTrendCanvas()">
              <option value="smooth" selected>Smooth Curve</option>
              <option value="area">Gradient Area</option>
              <option value="line">Sharp Line</option>
            </select>
            <select id="tr-win" style="width:115px" onchange="refreshTrend()">
              <option value="60">60 pts</option>
              <option value="120" selected>120 pts</option>
              <option value="240">240 pts</option>
              <option value="500">500 pts</option>
              <option value="1000">1000 pts</option>
              <option value="0">ALL</option>
            </select>
            <button class="btn danger" id="btn-rec" onclick="toggleRecord()">● <span data-i18n="btn_start_rec">Start REC (CSV)</span></button>
            <button class="btn" id="btn-tr-pause" onclick="toggleTrendPause()">⏸ Pause</button>
            <button class="btn" onclick="clearTrend()">🗑 Clear</button>
          </div>
        </div>
        <div class="chart-box">
          <canvas class="trend-canvas" id="trend-canvas"></canvas>
          <div class="tooltip" id="tr-tooltip"></div>
        </div>
        <div class="row" style="margin-top:10px;justify-content:space-between">
          <div class="row">
            <input id="tr-filter" placeholder="Filter channels (e.g. 0,1 or temp_c)" style="width:240px" />
            <button class="btn sm" onclick="applyTrendFilter()">Apply Filter</button>
            <label class="row" style="font-size:12px;color:var(--muted)"><input type="checkbox" id="tr-signed" style="width:auto" onchange="changeTrendSource()" /> INT16</label>
            <select id="tr-scale" style="width:86px" onchange="changeTrendSource()"><option value="1">×1</option><option value="0.1">×0.1</option><option value="0.01">×0.01</option></select>
          </div>
          <div style="font-size:11.5px;color:var(--muted);font-family:var(--mono)" id="tr-meta">Hover chart for values · Click channel below to show/hide</div>
        </div>
        <div class="tbl-wrap" style="margin-top:10px;max-height:200px">
          <table><thead><tr><th>Show</th><th>Channel</th><th>Last</th><th>Min</th><th>Avg</th><th>Max</th><th>Samples</th></tr></thead><tbody id="tr-legend"></tbody></table>
        </div>
      </div>

      <div class="card">
        <div class="card-hdr">
          <div class="card-title">📂 <span data-i18n="lbl_csv_viewer">Recorded CSV Files (datarecord/)</span></div>
          <div class="row">
            <button class="btn sm" onclick="refreshCsvList()">↻ Refresh</button>
            <label class="btn sm primary" style="cursor:pointer">⬆ Upload Local CSV<input type="file" accept=".csv,text/csv" style="display:none" onchange="uploadLocalCsv(event)" /></label>
          </div>
        </div>
        <div class="tbl-wrap" style="max-height:210px">
          <table><thead><tr><th>Filename</th><th>Size</th><th>Modified</th><th>Actions</th></tr></thead><tbody id="csv-tbody"></tbody></table>
        </div>
      </div>
    </section>

    <!-- 8. HARDWARE & NICS -->
    <section class="panel" id="tab-hw">
      <div class="card">
        <div class="card-hdr">
          <div class="card-title">🖥️ <span data-i18n="nav_hw">Hardware &amp; NICs</span></div>
          <div class="row">
            <div class="subtabs">
              <button class="subtab active" onclick="openSub('hw','nic',this)">Network Cards</button>
              <button class="subtab" onclick="openSub('hw','usb',this)">USB Ports &amp; COM</button>
            </div>
            <button class="btn sm primary" onclick="refreshHardware()">↻ Refresh</button>
          </div>
        </div>
        <div class="subpane active" id="sub-hw-nic">
          <div class="tbl-wrap" style="max-height:480px"><table><thead><tr><th>Interface</th><th>State</th><th>Type</th><th>MAC</th><th>Speed</th><th>IPv4</th><th>Gateway / DNS</th></tr></thead><tbody id="nic-tbody"></tbody></table></div>
        </div>
        <div class="subpane" id="sub-hw-usb">
          <div class="tbl-wrap" style="max-height:480px"><table><thead><tr><th>Bus / Port</th><th>VID:PID</th><th>Class</th><th>Speed</th><th>Device</th><th>Endpoints (COM/tty)</th></tr></thead><tbody id="usb-tbody"></tbody></table></div>
        </div>
      </div>
    </section>
  </main>
</div>
<div class="toast" id="toast"></div>

<script>
const COLORS=['#38bdf8','#34d399','#fbbf24','#f472b6','#f87171','#818cf8','#2dd4bf','#fb923c'];
const I18N={
  en:{
    sec_network:'Network',sec_industrial:'Industrial & IoT',sec_web:'Web Protocols',sec_analytics:'Analytics & System',
    nav_scan:'Network Scan',nav_ping:'Ping Monitor',nav_modbus:'Modbus TCP / RTU',nav_mqtt:'MQTT 3.1.1 / 5.0',
    nav_bacnet:'BACnet/IP',nav_eip:'EtherNet/IP',
    nav_rest:'REST API',nav_ws:'WebSocket',nav_trend:'Live Trend & CSV',nav_hw:'Hardware & NICs',
    lbl_target:'Target IP / CIDR / Range',lbl_profile:'Port Profile',lbl_custom_ports:'Custom Ports (optional)',
    lbl_timeout:'Timeout (s)',btn_start_scan:'Start Scan',btn_stop:'Stop',btn_start:'Start',btn_clear:'Clear',
    lbl_discovered_hosts:'Discovered Hosts',lbl_host_detail:'Host Inspector',lbl_ip_host:'IP / Hostname',
    lbl_count_zero:'Count (0 = Continuous)',lbl_interval:'Interval (s)',btn_open_trend:'Open in Live Trend',
    btn_start_rec:'Start REC (CSV)',btn_stop_rec:'Stop REC',lbl_csv_viewer:'Recorded CSV Files (datarecord/)',
    btn_quit_srv:'Stop'
  },
  vi:{
    sec_network:'Mạng & Quét IP',sec_industrial:'Công nghiệp & IoT',sec_web:'Giao thức Web',sec_analytics:'Phân tích & Phần cứng',
    nav_scan:'Quét Mạng (LAN)',nav_ping:'Ping IP / Host',nav_modbus:'Modbus TCP / RTU',nav_mqtt:'MQTT 3.1.1 / 5.0',
    nav_bacnet:'BACnet/IP (BMS)',nav_eip:'EtherNet/IP (CIP)',
    nav_rest:'REST API',nav_ws:'WebSocket',nav_trend:'Đồ thị Trend & CSV',nav_hw:'Card Mạng & USB',
    lbl_target:'Dải IP / CIDR / Range',lbl_profile:'Bộ cổng quét',lbl_custom_ports:'Cổng tùy chọn',
    lbl_timeout:'Timeout (giây)',btn_start_scan:'Bắt đầu quét',btn_stop:'Dừng',btn_start:'Chạy',btn_clear:'Xóa',
    lbl_discovered_hosts:'Thiết bị phát hiện',lbl_host_detail:'Chi tiết thiết bị',lbl_ip_host:'Địa chỉ IP / Hostname',
    lbl_count_zero:'Số gói (0 = Liên tục)',lbl_interval:'Chu kỳ (giây)',btn_open_trend:'Mở đồ thị Live Trend',
    btn_start_rec:'Ghi CSV (REC)',btn_stop_rec:'Dừng ghi CSV',lbl_csv_viewer:'Danh sách file CSV đã ghi (datarecord/)',
    btn_quit_srv:'Tắt App'
  }
};
let curLang='en', curTab='scan', scanNodes=[], selHostIp=null, restRecords=[];
let trendData=null, trendPaused=false, hiddenChannels=new Set(), localCsvOverride=null, hoverX=null;

function esc(s){return String(s??'').replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));}
function toast(msg,isErr=false){
  const el=document.getElementById('toast');
  el.textContent=msg;el.style.borderColor=isErr?'#f87171':'#38bdf8';
  el.classList.add('show');clearTimeout(window._tmo);
  window._tmo=setTimeout(()=>el.classList.remove('show'),3200);
}
async function getApi(url){
  const r=await fetch(url);const d=await r.json();
  if(!r.ok)throw new Error(d.error||'Request failed');return d;
}
async function postApi(url,body={}){
  try{
    const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'Action failed');
    return d;
  }catch(e){toast(e.message,true);throw e;}
}
function setLang(l){
  curLang=l==='vi'?'vi':'en';
  document.getElementById('btn-lang-en').classList.toggle('active',curLang==='en');
  document.getElementById('btn-lang-vi').classList.toggle('active',curLang==='vi');
  const dict=I18N[curLang];
  document.querySelectorAll('[data-i18n]').forEach(el=>{const k=el.getAttribute('data-i18n');if(dict[k])el.textContent=dict[k];});
  postApi('/api/lang',{lang:curLang}).catch(()=>{});
}
function openTab(tab){
  curTab=tab;
  document.querySelectorAll('.panel').forEach(p=>p.classList.toggle('active',p.id==='tab-'+tab));
  document.querySelectorAll('.nav-btn').forEach(b=>b.classList.toggle('active',b.dataset.tab===tab));
  if(tab==='trend'){refreshTrend();refreshCsvList();setTimeout(drawTrendCanvas,50);}
  if(tab==='hw'){refreshHardware();}
}
function openSub(group,name,btn){
  btn.parentElement.querySelectorAll('.subtab').forEach(b=>b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll(`[id^="sub-${group}-"]`).forEach(p=>p.classList.toggle('active',p.id===`sub-${group}-${name}`));
}
function toggleMbProto(p){
  const isRtu=document.getElementById(p+'-proto').value==='rtu';
  document.querySelectorAll('.'+p+'-tcp-f').forEach(e=>e.style.display=isRtu?'none':'flex');
  document.querySelectorAll('.'+p+'-rtu-f').forEach(e=>e.style.display=isRtu?'flex':'none');
}

/* 1. Network Scan */
async function startScan(){
  const d=await postApi('/api/scan/start',{
    target:document.getElementById('scan-target').value,
    profile:document.getElementById('scan-profile').value,
    ports:document.getElementById('scan-ports').value,
    timeout:parseFloat(document.getElementById('scan-timeout').value||0.8),
    snmp:document.getElementById('scan-snmp').checked
  });
  toast(`Scanning ${d.target} (${d.total_hosts} hosts)...`);
}
function renderScanTable(){
  const q=(document.getElementById('scan-filter').value||'').toLowerCase();
  const rows=scanNodes.filter(n=>!q||JSON.stringify(n).toLowerCase().includes(q));
  document.getElementById('scan-count').textContent=rows.length;
  document.getElementById('scan-tbody').innerHTML=rows.map(n=>{
    const ports=(n.ports||[]).slice(0,6).map(p=>p.port).join(',');
    const more=(n.ports||[]).length>6?`+${n.ports.length-6}`:'';
    return `<tr style="cursor:pointer" onclick="selectHost('${esc(n.ip)}')">
      <td><b>${esc(n.ip)}</b></td><td>${esc(n.primary_name||n.hostname||'-')}</td>
      <td>${esc(n.mac||'-')}<br><span style="color:var(--muted);font-size:11px">${esc(n.vendor||'')}</span></td>
      <td>${n.rtt_ms!=null?n.rtt_ms.toFixed(1)+'ms':'-'}</td>
      <td>${esc(n.device_type||'-')}<br><span style="color:var(--muted);font-size:11px">${esc(n.os_guess||'')}</span></td>
      <td>${esc(ports+more||'-')}</td></tr>`;
  }).join('');
}
function selectHost(ip){
  selHostIp=ip;
  const n=scanNodes.find(x=>x.ip===ip);if(!n)return;
  document.getElementById('scan-det-title').textContent=`Host: ${n.ip} (${n.primary_name||'-'})`;
  document.getElementById('btn-deep').style.display='inline-flex';
  document.getElementById('scan-detail').textContent=JSON.stringify(n,null,2);
}
async function deepInspectSelected(){
  if(!selHostIp)return;
  toast(`Deep inspecting ${selHostIp}...`);
  const d=await postApi('/api/scan/deep',{ip:selHostIp});
  if(d.node){document.getElementById('scan-detail').textContent=JSON.stringify(d.node,null,2);toast('Deep inspect complete');}
}

/* 2. Ping */
async function startPing(){
  await postApi('/api/ping/start',{
    target:document.getElementById('ping-target').value,
    count:parseInt(document.getElementById('ping-count').value||0,10),
    interval:parseFloat(document.getElementById('ping-interval').value||1),
    timeout:parseFloat(document.getElementById('ping-timeout').value||1)
  });
  toast('Ping started');
}

/* 3. Modbus */
async function startMbPoll(){
  await postApi('/api/modbus/poll/start',{
    protocol:document.getElementById('mb-proto').value,
    ip:document.getElementById('mb-ip').value,
    port:parseInt(document.getElementById('mb-port').value||502,10),
    com_port:document.getElementById('mb-com').value,
    baudrate:parseInt(document.getElementById('mb-baud').value||9600,10),
    unit_id:parseInt(document.getElementById('mb-unit').value||1,10),
    fc:parseInt(document.getElementById('mb-fc').value||3,10),
    address:parseInt(document.getElementById('mb-addr').value||0,10),
    quantity:parseInt(document.getElementById('mb-qty').value||10,10),
    count:parseInt(document.getElementById('mb-count').value||0,10),
    interval:parseFloat(document.getElementById('mb-interval').value||1)
  });
  toast('Modbus polling started');
}
async function startMbScan(){
  const p=document.getElementById('mbs-proto').value;
  await postApi('/api/modbus/scan/start',{
    protocol:p,target:document.getElementById('mbs-target').value,com_port:document.getElementById('mbs-target').value,
    port:parseInt(document.getElementById('mbs-port').value||502,10),unit_spec:document.getElementById('mbs-units').value
  });
  toast('Modbus slave scan started');
}
function loadScannedSlave(ip,port,unit){
  document.getElementById('mb-ip').value=ip;document.getElementById('mb-port').value=port;document.getElementById('mb-unit').value=unit;
  openSub('modbus','poll',document.querySelector('#tab-modbus .subtab'));
  toast(`Loaded ${ip}:${port} Unit ${unit} into Poller`);
}
async function startMbSim(){
  const d=await postApi('/api/modbus/sim/start',{
    protocol:document.getElementById('mbsim-proto').value,
    bind_ip:document.getElementById('mbsim-bind').value,com_port:document.getElementById('mbsim-bind').value,
    port:parseInt(document.getElementById('mbsim-port').value||1502,10),
    unit_id:parseInt(document.getElementById('mbsim-unit').value||1,10),
    pattern:document.getElementById('mbsim-pat').value,
    min_val:parseInt(document.getElementById('mbsim-min').value||0,10),
    max_val:parseInt(document.getElementById('mbsim-max').value||1000,10),
    tick:parseFloat(document.getElementById('mbsim-tick').value||1)
  });
  toast(`Modbus Simulator running (${d.bound_address?d.bound_address.join(':'):'RTU'})`);
}
async function setMbSimVals(){
  await postApi('/api/modbus/sim/set',{bank:'hr',spec:document.getElementById('mbsim-set').value});
  toast('Updated Holding Registers');
}

/* 4. MQTT */
async function connectMqtt(){
  const d=await postApi('/api/mqtt/client/connect',{
    host:document.getElementById('mqc-host').value,port:parseInt(document.getElementById('mqc-port').value||1883,10),
    version:document.getElementById('mqc-ver').value,
    topics:document.getElementById('mqc-topics').value,username:document.getElementById('mqc-user').value,password:document.getElementById('mqc-pass').value,
    content_type:document.getElementById('mqc-pub-ct').value,user_properties:document.getElementById('mqc-pub-uprops').value
  });
  toast(`MQTT ${d.protocol_version||''} Client connected`);
}
async function publishMqtt(){
  await postApi('/api/mqtt/client/publish',{
    topic:document.getElementById('mqc-pub-topic').value,payload:document.getElementById('mqc-pub-payload').value,
    content_type:document.getElementById('mqc-pub-ct').value,user_properties:document.getElementById('mqc-pub-uprops').value
  });
  toast('Published MQTT message');
}
async function toggleMqttAutoPub(){
  const d=await postApi('/api/mqtt/client/autopub',{topic:document.getElementById('mqc-pub-topic').value,pattern:'json_sensor',interval:1.0});
  toast(d.autopub_on?'Auto-Publish ON':'Auto-Publish OFF');
}
async function startMqttBroker(){
  const d=await postApi('/api/mqtt/broker/start',{
    bind_ip:document.getElementById('mqb-bind').value,port:parseInt(document.getElementById('mqb-port').value||1883,10),
    allow_anonymous:document.getElementById('mqb-anon').value==='1',
    username:document.getElementById('mqb-user').value,password:document.getElementById('mqb-pass').value
  });
  toast(`Mini MQTT Dual Broker (3.1.1+5.0) on ${d.bound_address.join(':')}`);
}
async function startMqttScan(){
  await postApi('/api/mqtt/scan/start',{
    target:document.getElementById('mqs-target').value,port:parseInt(document.getElementById('mqs-port').value||1883,10),
    version:document.getElementById('mqs-ver').value,
    timeout:parseFloat(document.getElementById('mqs-timeout').value||0.8)
  });
  toast('MQTT Broker scan started');
}

/* 4b. BACnet/IP */
async function startBacScan(){
  await postApi('/api/bacnet/scan/start',{
    target:document.getElementById('bacs-target').value,port:parseInt(document.getElementById('bacs-port').value||47808,10),
    timeout:parseFloat(document.getElementById('bacs-timeout').value||2.0),
    low_limit:document.getElementById('bacs-low').value,high_limit:document.getElementById('bacs-high').value
  });
  toast('BACnet/IP Who-Is discovery started');
}
async function loadBacObjects(ip,port,devId){
  const d=await postApi('/api/bacnet/objects',{ip,port,device_id:devId});
  const rows=(d.objects||[]).map(o=>`<tr><td><b>${esc(o.key)}</b></td><td>${esc(o.object_name||'-')}</td><td>${esc(o.present_value??'-')}</td><td>${esc(o.units||'')}</td></tr>`).join('');
  document.getElementById('bacs-objs').innerHTML=`<div class="card-title" style="margin-bottom:6px">Objects of Device ${devId} (${d.objects.length})</div><div class="tbl-wrap"><table><thead><tr><th>Object</th><th>Name</th><th>Present-Value</th><th>Units</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}
function loadBacToPoll(ip,port){
  document.getElementById('bacp-ip').value=ip;document.getElementById('bacp-port').value=port;
  openSub('bac','poll',document.querySelectorAll('#tab-bacnet .subtab')[1]);
}
async function startBacPoll(){
  await postApi('/api/bacnet/poll/start',{
    ip:document.getElementById('bacp-ip').value,port:parseInt(document.getElementById('bacp-port').value||47808,10),
    points:document.getElementById('bacp-pts').value,interval:parseFloat(document.getElementById('bacp-int').value||1.0)
  });
  toast('BACnet/IP polling started');
}
async function writeBacPoint(){
  const d=await postApi('/api/bacnet/write',{
    ip:document.getElementById('bacp-ip').value,port:parseInt(document.getElementById('bacp-port').value||47808,10),
    point:document.getElementById('bacw-pt').value,value:document.getElementById('bacw-val').value,priority:document.getElementById('bacw-prio').value
  });
  toast(`WriteProperty ${d.point}=${d.value} OK (${d.rtt_ms}ms)`);
}
async function startBacSim(){
  const d=await postApi('/api/bacnet/sim/start',{
    bind_host:document.getElementById('bacsim-bind').value,port:parseInt(document.getElementById('bacsim-port').value||47808,10),
    device_id:parseInt(document.getElementById('bacsim-id').value||1234,10),device_name:document.getElementById('bacsim-name').value,
    pattern:document.getElementById('bacsim-pat').value
  });
  toast(`BACnet Simulator Dev ${d.device_id} listening on UDP :${d.port}`);
}
async function setBacSimPoint(){
  await postApi('/api/bacnet/sim/set',{point:document.getElementById('bacsim-pt').value,value:document.getElementById('bacsim-val').value});
  toast('Updated BACnet simulator point');
}

/* 4c. EtherNet/IP */
async function startEipScan(){
  await postApi('/api/eip/scan/start',{
    target:document.getElementById('eips-target').value,port:parseInt(document.getElementById('eips-port').value||44818,10),
    timeout:parseFloat(document.getElementById('eips-timeout').value||2.0)
  });
  toast('EtherNet/IP ListIdentity scan started');
}
function loadEipToPoll(ip,port){
  document.getElementById('eipp-ip').value=ip;document.getElementById('eipp-port').value=port;
  openSub('eip','poll',document.querySelectorAll('#tab-eip .subtab')[1]);
}
async function startEipPoll(){
  await postApi('/api/eip/poll/start',{
    ip:document.getElementById('eipp-ip').value,port:parseInt(document.getElementById('eipp-port').value||44818,10),
    mode:document.getElementById('eipp-mode').value,targets:document.getElementById('eipp-targets').value,
    slot:document.getElementById('eipp-slot').value,interval:parseFloat(document.getElementById('eipp-int').value||1.0)
  });
  toast('EtherNet/IP polling started');
}
async function writeEipTag(){
  const d=await postApi('/api/eip/write',{
    ip:document.getElementById('eipp-ip').value,port:parseInt(document.getElementById('eipp-port').value||44818,10),
    tag:document.getElementById('eipw-tag').value,value:document.getElementById('eipw-val').value,
    dtype:document.getElementById('eipw-type').value,slot:document.getElementById('eipp-slot').value
  });
  toast(`WriteTag ${d.tag}=${d.value} (${d.dtype}) OK`);
}
async function startEipSim(){
  const d=await postApi('/api/eip/sim/start',{
    bind_host:document.getElementById('eipsim-bind').value,port:parseInt(document.getElementById('eipsim-port').value||44818,10),
    product_name:document.getElementById('eipsim-name').value,pattern:document.getElementById('eipsim-pat').value
  });
  toast(`EtherNet/IP PLC Sim listening on TCP+UDP :${d.port}`);
}
async function setEipSimTag(){
  await postApi('/api/eip/sim/set',{tag:document.getElementById('eipsim-tag').value,value:document.getElementById('eipsim-val').value});
  toast('Updated EtherNet/IP simulator tag');
}

/* 5. REST */
async function sendRest(){
  await postApi('/api/rest/client/start',{
    method:document.getElementById('rc-method').value,url:document.getElementById('rc-url').value,
    auth_type:document.getElementById('rc-auth').value,auth_token:document.getElementById('rc-token').value,
    headers:document.getElementById('rc-headers').value,body:document.getElementById('rc-body').value,
    count:parseInt(document.getElementById('rc-count').value||1,10),interval:parseFloat(document.getElementById('rc-interval').value||1)
  });
}
function showRestRec(i){
  const r=restRecords[i];if(!r)return;
  let body=r.resp_body||'';
  try{body=JSON.stringify(JSON.parse(body),null,2);}catch(_){}
  document.getElementById('rc-preview').textContent=`${r.method} ${r.url}\nStatus: ${r.status_code||'ERR'} ${r.reason||r.error||''} (${r.rtt_ms||'-'} ms)\n\nHeaders:\n${JSON.stringify(r.resp_headers||{},null,2)}\n\nBody:\n${body}`;
}
async function startRestServer(){
  const d=await postApi('/api/rest/server/start',{
    bind_ip:document.getElementById('rs-bind').value,port:parseInt(document.getElementById('rs-port').value||8080,10),
    path:document.getElementById('rs-path').value,pattern:document.getElementById('rs-pat').value,
    status_code:parseInt(document.getElementById('rs-status').value||200,10),delay_ms:parseInt(document.getElementById('rs-delay').value||0,10)
  });
  toast(`Mock REST Server listening on http://${d.bound_address.join(':')}${d.path}`);
}
async function addRestRoute(){
  await postApi('/api/rest/server/route',{path:document.getElementById('rs-rpath').value,body:document.getElementById('rs-rbody').value});
  toast('Custom mock route added');
}

/* 6. WebSocket */
async function startWsServer(){
  const d=await postApi('/api/ws/server/start',{
    bind_ip:document.getElementById('wss-bind').value,port:parseInt(document.getElementById('wss-port').value||8765,10),
    path:document.getElementById('wss-path').value,reply_mode:document.getElementById('wss-reply').value,
    pattern:document.getElementById('wss-pat').value,interval:parseFloat(document.getElementById('wss-int').value||1),
    auto_push:document.getElementById('wss-auto').value==='1'
  });
  toast(`WebSocket Simulator listening on ws://${d.bound_address.join(':')}${d.path}`);
}
async function wsBroadcast(){
  const d=await postApi('/api/ws/server/broadcast',{text:document.getElementById('wss-bcast').value});
  toast(`Broadcast sent to ${d.sent_to} client(s)`);
}
async function connectWsClient(){
  await postApi('/api/ws/client/connect',{url:document.getElementById('wsc-url').value});
  toast('WebSocket Client connected');
}
async function sendWsClient(){
  const inp=document.getElementById('wsc-send');
  if(!inp.value)return;
  await postApi('/api/ws/client/send',{text:inp.value});
  inp.value='';
}

/* 7. Live Trend & CSV Canvas */
async function jumpTrend(src){
  localCsvOverride=null;
  document.getElementById('tr-source').value=src;
  openTab('trend');
  await changeTrendSource();
}
async function changeTrendSource(){
  localCsvOverride=null;hiddenChannels.clear();
  const src=document.getElementById('tr-source').value;
  trendData=await postApi('/api/trend/source',{
    source:src,mb_signed:document.getElementById('tr-signed').checked,
    mb_scale:parseFloat(document.getElementById('tr-scale').value||1)
  });
  renderTrendMetaAndLegend();drawTrendCanvas();
}
async function refreshTrend(){
  if(localCsvOverride||trendPaused)return;
  const win=document.getElementById('tr-win').value;
  trendData=await getApi(`/api/trend/data?window=${win}`);
  renderTrendMetaAndLegend();drawTrendCanvas();
}
async function toggleRecord(){
  if(!trendData)return;
  if(trendData.recording){
    const d=await postApi('/api/trend/record/stop');
    toast(`Saved ${d.rows} rows -> datarecord/${d.filename||''}`);
    refreshCsvList();
  }else{
    const d=await postApi('/api/trend/record/start');
    toast(`Recording CSV -> datarecord/${d.filename}`);
  }
  refreshTrend();
}
function toggleTrendPause(){
  trendPaused=!trendPaused;
  document.getElementById('btn-tr-pause').textContent=trendPaused?'▶ Resume':'⏸ Pause';
}
async function clearTrend(){
  localCsvOverride=null;
  await postApi('/api/trend/clear');
  refreshTrend();
}
async function applyTrendFilter(){
  await postApi('/api/trend/filter',{filter:document.getElementById('tr-filter').value});
  refreshTrend();
}
async function refreshCsvList(){
  const d=await getApi('/api/trend/csv/list');
  document.getElementById('csv-tbody').innerHTML=(d.files||[]).map(f=>`<tr>
    <td><b>${esc(f.name)}</b></td><td>${(f.size_bytes/1024).toFixed(1)} KB</td><td>${esc(f.mtime_str)}</td>
    <td><button class="btn sm primary" onclick="loadServerCsv('${esc(f.name)}')">📈 Plot</button>
    <a class="btn sm" style="text-decoration:none" href="/api/trend/csv/download?file=${encodeURIComponent(f.name)}">⬇ CSV</a></td></tr>`).join('')
    ||`<tr><td colspan="4" style="color:var(--muted);text-align:center">No CSV files recorded in datarecord/ yet.</td></tr>`;
}
async function loadServerCsv(name){
  localCsvOverride=null;hiddenChannels.clear();
  document.getElementById('tr-win').value='0';
  trendData=await postApi('/api/trend/csv/load',{file:name});
  renderTrendMetaAndLegend();drawTrendCanvas();
  toast(`Loaded ${name} (${trendData.total_samples} rows)`);
}
function uploadLocalCsv(ev){
  const file=ev.target.files&&ev.target.files[0];if(!file)return;
  const rd=new FileReader();
  rd.onload=()=>{
    const lines=String(rd.result||'').replace(/^\uFEFF/,'').split(/\r?\n/).filter(l=>l.trim());
    if(lines.length<2){toast('Empty CSV file',true);return;}
    const hdr=lines[0].split(',').map(s=>s.trim());
    const skip=new Set(['timestamp','elapsed_sec','elapsed','time','date','seq','cycle','index']);
    const cols=[];
    hdr.forEach((h,i)=>{if(!skip.has(h.toLowerCase()))cols.push({i,name:h||('col_'+i),pts:[]});});
    for(let r=1;r<lines.length;r++){
      const cells=lines[r].split(',');
      cols.forEach(c=>{const v=parseFloat((cells[c.i]||'').trim());if(!isNaN(v)&&isFinite(v))c.pts.push([r-1,v]);});
    }
    const valid=cols.filter(c=>c.pts.length>0).slice(0,8);
    if(!valid.length){toast('No numeric columns found in CSV',true);return;}
    localCsvOverride={
      source:'csv',title:'Local CSV: '+file.name,is_playback:true,recording:false,total_samples:lines.length-1,
      channels:valid.map(c=>{
        const vs=c.pts.map(p=>p[1]);
        return {name:c.name,enabled:true,count:vs.length,last:vs[vs.length-1],min:Math.min(...vs),avg:vs.reduce((a,b)=>a+b,0)/vs.length,max:Math.max(...vs),points:c.pts};
      })
    };
    trendData=localCsvOverride;hiddenChannels.clear();
    renderTrendMetaAndLegend();drawTrendCanvas();
    toast(`Plotted local CSV ${file.name} (${valid.length} channels)`);
  };
  rd.readAsText(file);
}
function toggleChVis(name){
  if(hiddenChannels.has(name))hiddenChannels.delete(name);else hiddenChannels.add(name);
  renderTrendMetaAndLegend();drawTrendCanvas();
}
function renderTrendMetaAndLegend(){
  if(!trendData)return;
  document.getElementById('tr-title').textContent=trendData.title||'Live Trend';
  const recBtn=document.getElementById('btn-rec');
  if(trendData.recording){
    recBtn.className='btn danger';
    recBtn.innerHTML=`■ ${I18N[curLang].btn_stop_rec} (${trendData.record_rows} rows · ${trendData.record_elapsed_sec}s)`;
  }else{
    recBtn.className='btn warn';
    recBtn.innerHTML=`● ${I18N[curLang].btn_start_rec}`;
  }
  const chs=trendData.channels||[];
  document.getElementById('tr-legend').innerHTML=chs.map((c,i)=>{
    const col=COLORS[i%COLORS.length];
    const vis=!hiddenChannels.has(c.name)&&c.enabled;
    return `<tr style="cursor:pointer;opacity:${vis?1:.45}" onclick="toggleChVis('${esc(c.name)}')">
      <td><span style="display:inline-block;width:11px;height:11px;border-radius:50%;background:${vis?col:'#475569'}"></span></td>
      <td><b>${esc(c.name)}</b></td>
      <td>${c.last!=null?c.last.toFixed(2):'-'}</td><td>${c.min!=null?c.min.toFixed(2):'-'}</td>
      <td>${c.avg!=null?c.avg.toFixed(2):'-'}</td><td>${c.max!=null?c.max.toFixed(2):'-'}</td>
      <td>${c.count}</td></tr>`;
  }).join('')||`<tr><td colspan="7" style="color:var(--muted);text-align:center">Waiting for numeric samples...</td></tr>`;
}
function traceSmoothPath(ctx,xy){
  const n=xy.length;
  ctx.moveTo(xy[0][0],xy[0][1]);
  if(n===1)return;
  if(n===2){ctx.lineTo(xy[1][0],xy[1][1]);return;}
  // Monotone Cubic Hermite Spline (Fritsch-Carlson): passes EXACTLY through every data point with zero overshoot
  const dx=[],m=[];
  for(let i=0;i<n-1;i++){
    const d=Math.max(1e-6,xy[i+1][0]-xy[i][0]);
    dx.push(d);
    m.push((xy[i+1][1]-xy[i][1])/d);
  }
  const t=new Array(n);
  t[0]=m[0];
  t[n-1]=m[n-2];
  for(let i=1;i<n-1;i++){
    if(m[i-1]*m[i]<=0){t[i]=0;}
    else{
      const w1=2*dx[i]+dx[i-1], w2=dx[i]+2*dx[i-1];
      t[i]=(w1+w2)/(w1/m[i-1]+w2/m[i]);
    }
  }
  for(let i=0;i<n-1;i++){
    const h=dx[i]/3;
    ctx.bezierCurveTo(
      xy[i][0]+h, xy[i][1]+t[i]*h,
      xy[i+1][0]-h, xy[i+1][1]-t[i+1]*h,
      xy[i+1][0], xy[i+1][1]
    );
  }
}
function drawTrendCanvas(){
  const cv=document.getElementById('trend-canvas');if(!cv)return;
  const crect=cv.getBoundingClientRect();
  const dpr=window.devicePixelRatio||1;
  const W=Math.max(300,Math.round(crect.width||(cv.parentElement.clientWidth-20)));
  const H=Math.max(180,Math.round(crect.height||(cv.parentElement.clientHeight-20)));
  if(cv.width!==Math.floor(W*dpr)||cv.height!==Math.floor(H*dpr)){cv.width=Math.floor(W*dpr);cv.height=Math.floor(H*dpr);}
  const ctx=cv.getContext('2d');ctx.setTransform(dpr,0,0,dpr,0,0);
  ctx.clearRect(0,0,W,H);

  const pad={l:58,r:18,t:16,b:28}, pw=W-pad.l-pad.r, ph=H-pad.t-pad.b;
  const chs=(trendData&&trendData.channels||[]).map((c,i)=>({...c,color:COLORS[i%COLORS.length]})).filter(c=>c.enabled&&!hiddenChannels.has(c.name)&&c.points&&c.points.length>0);

  let yMin=0,yMax=100,maxN=0;
  if(chs.length){
    const vals=chs.flatMap(c=>c.points.map(p=>p[1]));
    yMin=Math.min(...vals);yMax=Math.max(...vals);
    if(Math.abs(yMax-yMin)<1e-9){const p=Math.max(1,Math.abs(yMin)*0.1);yMin-=p;yMax+=p;}
    else{const p=(yMax-yMin)*0.08;yMin-=p;yMax+=p;}
    maxN=Math.max(...chs.map(c=>c.points.length));
  }
  const ySpan=Math.max(1e-9,yMax-yMin);

  // Horizontal grid + Y labels
  ctx.font='11px var(--mono)';ctx.textAlign='right';ctx.textBaseline='middle';
  for(let g=0;g<=4;g++){
    const f=g/4, y=pad.t+f*ph, v=yMax-f*ySpan;
    ctx.strokeStyle='rgba(56,189,248,0.10)';ctx.lineWidth=1;ctx.setLineDash([4,4]);
    ctx.beginPath();ctx.moveTo(pad.l,y);ctx.lineTo(W-pad.r,y);ctx.stroke();
    ctx.setLineDash([]);ctx.fillStyle='#8aa0c2';ctx.fillText(v.toFixed(Math.abs(v)>=100?1:2),pad.l-8,y);
  }
  ctx.strokeStyle='#273b63';ctx.beginPath();ctx.moveTo(pad.l,pad.t);ctx.lineTo(pad.l,pad.t+ph);ctx.lineTo(W-pad.r,pad.t+ph);ctx.stroke();

  if(!chs.length){
    ctx.fillStyle='#64748b';ctx.textAlign='center';ctx.font='13px var(--sans)';
    ctx.fillText('Waiting for data... Start a protocol or open a CSV file below.',pad.l+pw/2,pad.t+ph/2);
    document.getElementById('tr-tooltip').style.display='none';
    return;
  }

  const style=document.getElementById('tr-style').value;
  const seriesXY=chs.map(c=>{
    const pts=c.points, n=pts.length;
    const xy=pts.map((p,idx)=>[pad.l+(n>1?(idx/(n-1))*pw:pw), pad.t+(1-((p[1]-yMin)/ySpan))*ph]);
    ctx.beginPath();
    if((style==='smooth'||style==='area')&&xy.length>2){
      traceSmoothPath(ctx,xy);
    }else{
      ctx.moveTo(xy[0][0],xy[0][1]);
      for(let i=1;i<xy.length;i++)ctx.lineTo(xy[i][0],xy[i][1]);
    }
    ctx.strokeStyle=c.color;ctx.lineWidth=2.2;ctx.lineJoin='round';ctx.stroke();

    if(style==='area'&&xy.length>1){
      ctx.lineTo(xy[xy.length-1][0],pad.t+ph);ctx.lineTo(xy[0][0],pad.t+ph);ctx.closePath();
      const grd=ctx.createLinearGradient(0,pad.t,0,pad.t+ph);
      grd.addColorStop(0,c.color+'55');grd.addColorStop(1,c.color+'04');
      ctx.fillStyle=grd;ctx.fill();
    }
    return {c,xy};
  });

  // Hover crosshair + snapped exact-point markers + tooltip
  const tip=document.getElementById('tr-tooltip');
  if(hoverX!==null&&hoverX>=pad.l-12&&hoverX<=W-pad.r+12&&maxN>0){
    const ratio=Math.max(0,Math.min(1,(hoverX-pad.l)/pw));
    const snapIdx=Math.round(ratio*(maxN-1));
    const snapX=pad.l+(maxN>1?(snapIdx/(maxN-1))*pw:pw);
    ctx.strokeStyle='rgba(226,232,240,0.38)';ctx.lineWidth=1;ctx.setLineDash([3,3]);
    ctx.beginPath();ctx.moveTo(snapX,pad.t);ctx.lineTo(snapX,pad.t+ph);ctx.stroke();ctx.setLineDash([]);
    let html=`<div style="color:#94a3b8;margin-bottom:4px">Sample #${snapIdx+1} / ${maxN}</div>`;
    seriesXY.forEach(({c,xy})=>{
      const idx=Math.min(c.points.length-1,Math.round(ratio*(c.points.length-1)));
      const v=c.points[idx][1];
      const ptX=xy[idx][0], ptY=xy[idx][1];
      // Outer glow ring + exact anchor dot locked dead-center on curve
      ctx.fillStyle=c.color+'38';ctx.beginPath();ctx.arc(ptX,ptY,8,0,Math.PI*2);ctx.fill();
      ctx.fillStyle='#070e1c';ctx.beginPath();ctx.arc(ptX,ptY,5,0,Math.PI*2);ctx.fill();
      ctx.fillStyle=c.color;ctx.beginPath();ctx.arc(ptX,ptY,3.6,0,Math.PI*2);ctx.fill();
      html+=`<div style="display:flex;justify-content:space-between;gap:12px"><span style="color:${c.color}">● ${esc(c.name)}</span><b>${v.toFixed(2)}</b></div>`;
    });
    tip.innerHTML=html;tip.style.display='block';
    const tipW=tip.offsetWidth||180;
    const tipLeft=(snapX+16+tipW>W)?Math.max(pad.l,snapX-tipW-14):(snapX+14);
    tip.style.left=tipLeft+'px';tip.style.top='16px';
  }else{tip.style.display='none';}
}
document.getElementById('trend-canvas').addEventListener('mousemove',e=>{
  const r=e.target.getBoundingClientRect();hoverX=e.clientX-r.left;drawTrendCanvas();
});
document.getElementById('trend-canvas').addEventListener('mouseleave',()=>{hoverX=null;drawTrendCanvas();});
window.addEventListener('resize',()=>{if(curTab==='trend')drawTrendCanvas();});

/* 8. Hardware */
async function refreshHardware(){
  try{
    const ni=await getApi('/api/hardware/ifaces');
    document.getElementById('nic-tbody').innerHTML=(ni.adapters||[]).map(a=>{
      const st=String(a.oper_state||'unknown').toUpperCase();
      const isUp=a.is_up===true||st==='UP';
      const isDown=st==='DOWN'||st==='DORMANT'||st==='NOTPRESENT';
      const cls=isUp?'b-ok':(isDown?'b-err':'b-warn');
      return `<tr>
      <td><b>${esc(a.name)}</b></td><td><span class="badge ${cls}">${esc(st)}</span></td>
      <td>${esc(a.adapter_type||'-')}</td><td>${esc(a.mac||'-')}</td><td>${a.speed_mbps?a.speed_mbps+' Mbps':'-'}</td>
      <td>${esc((a.ipv4||[]).join(', ')||'-')}</td><td>${esc(a.gateway||'-')}</td></tr>`;
    }).join('');
    const us=await getApi('/api/hardware/usb');
    document.getElementById('usb-tbody').innerHTML=(us.devices||[]).map(d=>`<tr>
      <td>B${esc(d.bus||'-')}:${esc(d.port_path||'-')}</td><td>${esc(d.vid_pid||'-')}</td><td>${esc(d.device_class||'-')}</td>
      <td>${esc(d.speed_label||'-')}</td><td><b>${esc(d.display_name||'-')}</b></td><td>${esc((d.attached_nodes||[]).join(', ')||'-')}</td></tr>`).join('');
  }catch(e){toast(e.message,true);}
}

/* Live Polling Loop */
async function pollLoop(){
  try{
    const st=await getApi('/api/state');
    document.getElementById('hdr-ver').textContent='v'+st.version;
    if(st.interfaces&&st.interfaces.length){
      document.getElementById('hdr-ip').textContent=st.interfaces[0].ip;
      const box=document.getElementById('scan-subnets');
      if(!box.dataset.loaded){
        box.dataset.loaded='1';
        if(!document.getElementById('scan-target').value)document.getElementById('scan-target').value=st.interfaces[0].cidr;
        box.innerHTML=st.interfaces.slice(0,4).map(i=>`<span class="chip" onclick="document.getElementById('scan-target').value='${esc(i.cidr)}'">${esc(i.name)}: ${esc(i.cidr)}</span>`).join('');
      }
    }
    const r=st.running||{};
    document.getElementById('dot-scan').className='dot'+(r.scan?' on':'');
    document.getElementById('dot-ping').className='dot'+(r.ping?' on':'');
    document.getElementById('dot-modbus').className='dot'+((r.modbus_poll||r.modbus_scan||r.modbus_sim)?' on':'');
    document.getElementById('dot-mqtt').className='dot'+((r.mqtt_scan||r.mqtt_client||r.mqtt_broker)?' on':'');
    document.getElementById('dot-bacnet').className='dot'+((r.bacnet_scan||r.bacnet_poll||r.bacnet_sim)?' on':'');
    document.getElementById('dot-eip').className='dot'+((r.eip_scan||r.eip_poll||r.eip_sim)?' on':'');
    document.getElementById('dot-rest').className='dot'+((r.rest_client||r.rest_server)?' on':'');
    document.getElementById('dot-ws').className='dot'+((r.ws_server||r.ws_client)?' on':'');
    document.getElementById('dot-trend').className='dot'+(r.trend_recording?' rec':'');
    document.getElementById('hdr-rec-pill').style.display=r.trend_recording?'flex':'none';

    if(curTab==='scan'){
      const s=await getApi('/api/scan/status');
      scanNodes=s.nodes||[];renderScanTable();
      const p=s.progress||{};const pct=p.total_hosts?Math.min(100,Math.round((p.probed_hosts/p.total_hosts)*100)):0;
      document.getElementById('scan-bar').style.width=(s.scanning?pct:(scanNodes.length?100:0))+'%';
      document.getElementById('scan-prog-txt').textContent=`Phase: ${(p.phase||'idle').toUpperCase()} | Probed: ${p.probed_hosts||0}/${p.total_hosts||0} | Alive: ${scanNodes.length}`;
    }else if(curTab==='ping'){
      const p=await getApi('/api/ping/status');
      if(p.result){
        const pr=p.result;
        document.getElementById('pk-sr').textContent=`${pr.sent_count} / ${pr.received_count}`;
        document.getElementById('pk-loss').textContent=`${(pr.loss_pct||0).toFixed(1)}%`;
        document.getElementById('pk-min').textContent=pr.min_rtt_ms!=null?pr.min_rtt_ms+' ms':'-';
        document.getElementById('pk-avg').textContent=pr.avg_rtt_ms!=null?pr.avg_rtt_ms+' ms':'-';
        document.getElementById('pk-max').textContent=pr.max_rtt_ms!=null?pr.max_rtt_ms+' ms':'-';
        document.getElementById('ping-tbody').innerHTML=(pr.samples||[]).slice(-40).reverse().map(s=>`<tr>
          <td>#${s.seq}</td><td>${esc((s.timestamp||'').slice(11,19))}</td>
          <td><span class="badge ${s.ok?'b-ok':'b-err'}">${s.ok?'REPLY':'TIMEOUT'}</span></td>
          <td>${s.rtt_ms!=null?s.rtt_ms.toFixed(2):'-'}</td><td>${s.ttl??'-'}</td><td>${esc(s.error||'OK')}</td></tr>`).join('');
      }
    }else if(curTab==='modbus'){
      const mp=await getApi('/api/modbus/poll/status');
      document.getElementById('mb-poll-stat').textContent=mp.polling?'POLLING':'IDLE';
      if(mp.result&&mp.result.samples&&mp.result.samples.length){
        const last=mp.result.samples[mp.result.samples.length-1];
        if(last.ok&&last.values){
          document.getElementById('mb-reg-grid').innerHTML=last.values.map((v,i)=>{
            const s16=v>=32768?v-65536:v;
            return `<div class="reg-cell"><div class="a">ADDR ${mp.result.address+i}</div><div class="v">${v}</div><div class="h">i16:${s16} · 0x${v.toString(16).toUpperCase().padStart(4,'0')}</div></div>`;
          }).join('');
        }
      }
      const ms=await getApi('/api/modbus/scan/status');
      document.getElementById('mbs-prog').textContent=`${ms.scanning?'SCANNING':'DONE'} | ${ms.progress.probed_count||0}/${ms.progress.total_probes||0} | Online: ${ms.result?ms.result.online_count:0}`;
      if(ms.result){
        document.getElementById('mbs-tbody').innerHTML=(ms.result.slaves||[]).map(sl=>{
          const [ip,pt]=sl.target.includes(':')?sl.target.split(':'):[sl.target,'502'];
          return `<tr><td>${esc(sl.target)}</td><td>${sl.unit_id}</td><td><span class="badge b-ok">${esc(sl.status)}</span></td><td>${sl.rtt_ms!=null?sl.rtt_ms+'ms':'-'}</td><td>${esc((sl.values||[]).join(','))}</td><td><button class="btn sm" onclick="loadScannedSlave('${esc(ip)}',${pt},${sl.unit_id})">Poll</button></td></tr>`;
        }).join('');
      }
      const sim=await getApi('/api/modbus/sim/status');
      const sb=document.getElementById('mbsim-stat');
      sb.textContent=sim.running?`RUNNING ${sim.bound_address?sim.bound_address.join(':'):''} (${sim.request_count} reqs)`:'STOPPED';
      sb.className='badge '+(sim.running?'b-ok':'b-warn');
      document.getElementById('mbsim-grid').innerHTML=(sim.values||[]).map((v,i)=>`<div class="reg-cell"><div class="a">HR[${sim.start+i}]</div><div class="v">${v}</div><div class="h">0x${v.toString(16).toUpperCase().padStart(4,'0')}</div></div>`).join('');
    }else if(curTab==='mqtt'){
      const mc=await getApi('/api/mqtt/client/status');
      const mb1=document.getElementById('mqc-stat');
      mb1.textContent=mc.connected?`CONNECTED v${mc.protocol_version||''} ${mc.host}:${mc.port} (RX:${mc.rx_count} TX:${mc.tx_count})`:'DISCONNECTED';
      mb1.className='badge '+(mc.connected?'b-ok':'b-warn');
      document.getElementById('mqc-tbody').innerHTML=(mc.messages||[]).slice(-50).reverse().map(m=>{
        const pr=m.properties&&Object.keys(m.properties).length?` <span style="color:var(--muted);font-size:11px">[${esc(JSON.stringify(m.properties))}]</span>`:'';
        return `<tr><td>#${m.seq}</td><td><span class="badge b-info">v${esc(m.protocol_version||'3.1.1')}</span></td><td><span class="badge ${m.direction==='RX'?'b-ok':'b-info'}">${esc(m.direction)}</span></td><td>${esc((m.timestamp||'').slice(11,19))}</td><td>${esc(m.topic)}</td><td>${esc(m.payload_text)}${pr}</td></tr>`;
      }).join('');
      const brk=await getApi('/api/mqtt/broker/status');
      const mb2=document.getElementById('mqb-stat');
      mb2.textContent=brk.running?`LISTENING ${brk.bound_address.join(':')} (${brk.clients.length} clients)`:'STOPPED';
      mb2.className='badge '+(brk.running?'b-ok':'b-warn');
      document.getElementById('mqb-tbody').innerHTML=(brk.messages||[]).slice(-50).reverse().map(m=>`<tr><td>#${m.seq}</td><td>${esc((m.timestamp||'').slice(11,19))}</td><td>${esc(m.client_id||'-')}</td><td>${esc(m.topic)}</td><td>${esc(m.payload_text)}</td></tr>`).join('');
      const mqs=await getApi('/api/mqtt/scan/status');
      if(mqs.result){
        document.getElementById('mqs-tbody').innerHTML=(mqs.result.brokers||[]).map(b=>{
          const extra=b.sys_broker_version||(b.capabilities&&Object.keys(b.capabilities).length?JSON.stringify(b.capabilities):'')||b.note||'-';
          return `<tr><td>${esc(b.target)}</td><td><span class="badge b-info">v${esc(b.protocol_version||'3.1.1')}</span></td><td><span class="badge ${b.auth_status==='anonymous'?'b-ok':'b-warn'}">${esc(b.auth_status)}</span></td><td>${b.rtt_ms!=null?b.rtt_ms+'ms':'-'}</td><td>${esc(extra)}</td></tr>`;
        }).join('');
      }
    }else if(curTab==='bacnet'){
      const bs=await getApi('/api/bacnet/scan/status');
      document.getElementById('bacs-stat').textContent=bs.scanning?'SCANNING...':(bs.result?`FOUND ${bs.result.online_count}`:'IDLE');
      if(bs.result){
        document.getElementById('bacs-tbody').innerHTML=(bs.result.devices||[]).map(d=>`<tr>
          <td><b>${d.device_id}</b></td><td>${esc(d.target)}</td><td>${esc(d.object_name||'-')}</td><td>${esc(d.vendor_name)}</td><td>${esc(d.model_name||'-')}</td><td>${d.rtt_ms!=null?d.rtt_ms+'ms':'-'}</td>
          <td><button class="btn sm" onclick="loadBacObjects('${esc(d.ip)}',${d.port},${d.device_id})">Objects</button> <button class="btn sm primary" onclick="loadBacToPoll('${esc(d.ip)}',${d.port})">Poll</button></td></tr>`).join('');
      }
      const bp=await getApi('/api/bacnet/poll/status');
      const bpEl=document.getElementById('bacp-stat');
      bpEl.textContent=bp.polling?'POLLING':'IDLE';bpEl.className='badge '+(bp.polling?'b-ok':'b-warn');
      if(bp.result&&bp.result.samples&&bp.result.samples.length){
        const last=bp.result.samples[bp.result.samples.length-1];
        document.getElementById('bacp-grid').innerHTML=Object.entries(last.values||{}).map(([k,v])=>`<div class="reg-cell"><div class="a">${esc(k)}</div><div class="v">${esc(v)}</div></div>`).join('');
        document.getElementById('bacp-tbody').innerHTML=bp.result.samples.slice(-30).reverse().map(s=>`<tr><td>#${s.seq}</td><td>${esc(s.timestamp)}</td><td><span class="badge ${s.ok?'b-ok':'b-err'}">${s.ok?'OK':'ERR'}</span></td><td>${s.rtt_ms||'-'}ms</td><td>${esc(Object.entries(s.values||{}).map(([k,v])=>k+'='+v).join(', ')||s.error||'-')}</td></tr>`).join('');
      }
      const bsim=await getApi('/api/bacnet/sim/status');
      const bsimEl=document.getElementById('bacsim-stat');
      bsimEl.textContent=bsim.running?`RUNNING Dev ${bsim.device_id} :${bsim.port} (${bsim.requests||0} reqs)`:'STOPPED';
      bsimEl.className='badge '+(bsim.running?'b-ok':'b-warn');
      document.getElementById('bacsim-tbody').innerHTML=(bsim.points||[]).map(p=>`<tr><td><b>${esc(p.key)}</b></td><td>${esc(p.name)}</td><td><b>${esc(p.value)}</b></td><td>${esc(p.units||'')}</td><td>${p.active_priority?'Override P'+p.active_priority:(p.writable?'Writable':'Read-Only')}</td></tr>`).join('');
    }else if(curTab==='eip'){
      const es=await getApi('/api/eip/scan/status');
      document.getElementById('eips-stat').textContent=es.scanning?'SCANNING...':(es.result?`FOUND ${es.result.online_count}`:'IDLE');
      if(es.result){
        document.getElementById('eips-tbody').innerHTML=(es.result.devices||[]).map(d=>`<tr>
          <td><b>${esc(d.target)}</b></td><td>${esc(d.product_name||'-')}</td><td>${esc(d.vendor_name)}</td><td>${esc(d.device_type_name)}</td><td>${esc(d.revision)}</td><td><code>${esc(d.serial_hex)}</code></td>
          <td><button class="btn sm primary" onclick="loadEipToPoll('${esc(d.ip)}',${d.port})">Poll</button></td></tr>`).join('');
      }
      const ep=await getApi('/api/eip/poll/status');
      const epEl=document.getElementById('eipp-stat');
      epEl.textContent=ep.polling?'POLLING':'IDLE';epEl.className='badge '+(ep.polling?'b-ok':'b-warn');
      if(ep.result&&ep.result.samples&&ep.result.samples.length){
        const last=ep.result.samples[ep.result.samples.length-1];
        document.getElementById('eipp-grid').innerHTML=Object.entries(last.values||{}).map(([k,v])=>`<div class="reg-cell"><div class="a">${esc(k)}</div><div class="v">${esc(v)}</div></div>`).join('');
        document.getElementById('eipp-tbody').innerHTML=ep.result.samples.slice(-30).reverse().map(s=>`<tr><td>#${s.seq}</td><td>${esc(s.timestamp)}</td><td><span class="badge ${s.ok?'b-ok':'b-err'}">${s.ok?'OK':'ERR'}</span></td><td>${s.rtt_ms||'-'}ms</td><td>${esc(Object.entries(s.values||{}).map(([k,v])=>k+'='+v).join(', ')||s.error||'-')}</td></tr>`).join('');
      }
      const esim=await getApi('/api/eip/sim/status');
      const esimEl=document.getElementById('eipsim-stat');
      esimEl.textContent=esim.running?`RUNNING ${esim.product_name} :${esim.port} (${esim.requests||0} reqs)`:'STOPPED';
      esimEl.className='badge '+(esim.running?'b-ok':'b-warn');
      document.getElementById('eipsim-tbody').innerHTML=(esim.tags||[]).map(t=>`<tr><td><b>${esc(t.name)}</b></td><td><span class="badge b-info">${esc(t.type)}</span></td><td><b>${esc(t.value)}</b></td></tr>`).join('');
    }else if(curTab==='rest'){
      const rc=await getApi('/api/rest/client/status');
      restRecords=(rc.records||[]).slice().reverse();
      document.getElementById('rc-tbody').innerHTML=restRecords.map((x,i)=>`<tr style="cursor:pointer" onclick="showRestRec(${i})"><td>#${x.seq}</td><td>${esc(x.method)}</td><td><span class="badge ${x.ok?'b-ok':'b-err'}">${x.status_code||'ERR'}</span></td><td>${x.rtt_ms!=null?x.rtt_ms+'ms':'-'}</td><td>${x.resp_size}B</td></tr>`).join('');
      const rs=await getApi('/api/rest/server/status');
      const rsb=document.getElementById('rs-stat');
      rsb.textContent=rs.running?`LISTENING http://${rs.bound_address.join(':')}${rs.path} (${rs.request_count} reqs)`:'STOPPED';
      rsb.className='badge '+(rs.running?'b-ok':'b-warn');
      document.getElementById('rs-tbody').innerHTML=(rs.logs||[]).slice(-50).reverse().map(e=>`<tr><td>#${e.seq}</td><td>${esc((e.timestamp||'').slice(11,19))}</td><td>${esc(e.client_ip)}</td><td>${esc(e.method)}</td><td>${esc(e.path)}</td><td><span class="badge b-ok">${e.status_code}</span></td></tr>`).join('');
    }else if(curTab==='ws'){
      const wss=await getApi('/api/ws/server/status');
      const wsb=document.getElementById('wss-stat');
      wsb.textContent=wss.running?`LISTENING ws://${wss.bound_address.join(':')}${wss.path} (${wss.clients.length} clients)`:'STOPPED';
      wsb.className='badge '+(wss.running?'b-ok':'b-warn');
      document.getElementById('wss-tbody').innerHTML=(wss.messages||[]).slice(-50).reverse().map(m=>`<tr><td>#${m.seq}</td><td>${esc((m.timestamp||'').slice(11,19))}</td><td><span class="badge ${m.direction==='RX'?'b-ok':'b-info'}">${esc(m.direction)}</span></td><td>${esc(m.client_id||'-')}</td><td>${esc(m.payload_text)}</td></tr>`).join('');
      const wsc=await getApi('/api/ws/client/status');
      const wcb=document.getElementById('wsc-stat');
      wcb.textContent=wsc.connected?`CONNECTED (RX:${wsc.rx_count} TX:${wsc.tx_count})`:'DISCONNECTED';
      wcb.className='badge '+(wsc.connected?'b-ok':'b-warn');
      document.getElementById('wsc-tbody').innerHTML=(wsc.messages||[]).slice(-50).reverse().map(m=>`<tr><td>#${m.seq}</td><td>${esc((m.timestamp||'').slice(11,19))}</td><td><span class="badge ${m.direction==='RX'?'b-ok':'b-info'}">${esc(m.direction)}</span></td><td>${m.payload_len}B</td><td>${esc(m.payload_text)}</td></tr>`).join('');
    }else if(curTab==='trend'){
      await refreshTrend();
    }
  }catch(_){}
}

let pollTimerId=null;
async function shutdownServer(){
  const msg=curLang==='vi'?'Dừng GBScanner Web Server ngay bây giờ?':'Stop GBScanner Web Server now?';
  if(!confirm(msg))return;
  if(pollTimerId)clearInterval(pollTimerId);
  try{await fetch('/api/shutdown',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});}catch(_){}
  document.body.innerHTML=`<div style="display:flex;height:100vh;align-items:center;justify-content:center;flex-direction:column;gap:14px;background:#0a0f1c;color:#e2e8f0;font-family:system-ui,sans-serif">
    <div style="font-size:44px">⏻</div>
    <h2 style="margin:0">${curLang==='vi'?'GBScanner Web Server đã dừng':'GBScanner Web Server Stopped'}</h2>
    <p style="color:#94a3b8;margin:0">${curLang==='vi'?'Bạn có thể đóng tab trình duyệt này an toàn.':'You can safely close this browser tab.'}</p>
  </div>`;
}
(async()=>{
  try{const st=await getApi('/api/state');setLang(st.lang||'en');}catch(_){}
  await pollLoop();
  pollTimerId=setInterval(pollLoop,900);
})();
</script>
</body>
</html>
"""
