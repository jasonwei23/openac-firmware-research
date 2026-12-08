"""Read-only web dashboard for the AC runtime.

The dashboard shows what the AC knows: device identity, per-radio counters,
recent events and associated stations. Data comes from the control plane when a
real AP reports it. With ``--demo`` the same structures are filled with
synthetic samples so the page can be inspected without hardware, and the page
says so explicitly -- the numbers are never presented as vendor readings.

Standard library only: ``http.server`` for the server, inline CSS/JS and inline
SVG for the charts, so the page works offline and pulls nothing from a CDN.
"""
import json
import random
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HISTORY = 40
MAX_EVENTS = 40
MAX_STATIONS = 64

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>OpenAC</title>
<style>
:root { color-scheme: dark; --bg:#12151a; --panel:#1b1f26; --line:#2a3038;
        --text:#e6e9ee; --muted:#8b94a3; --accent:#3fb950; --warn:#d29922; }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text);
       font:13px/1.5 ui-sans-serif,-apple-system,"Segoe UI",Roboto,sans-serif; }
header { display:flex; align-items:center; gap:12px; padding:12px 18px;
         border-bottom:1px solid var(--line); }
header h1 { font-size:15px; margin:0; font-weight:600; }
.badge { margin-left:auto; font-size:12px; padding:2px 8px; border-radius:999px;
         border:1px solid var(--line); color:var(--muted); }
.badge.on { color:var(--accent); border-color:var(--accent); }
.badge.demo { color:var(--warn); border-color:var(--warn); }
main { display:grid; gap:14px; padding:14px 18px; grid-template-columns:1fr 1fr; }
.panel { background:var(--panel); border:1px solid var(--line); border-radius:8px;
         padding:12px 14px; min-width:0; overflow-x:auto; }
.panel.wide { grid-column:1 / -1; }
.panel h2 { font-size:12px; text-transform:uppercase; letter-spacing:.04em;
            color:var(--muted); margin:0 0 10px; font-weight:600; }
.cards { display:grid; grid-template-columns:repeat(4,1fr); gap:10px; }
.card { background:var(--panel); border:1px solid var(--line); border-radius:8px;
        padding:10px 12px; }
.card b { display:block; font-size:18px; font-weight:600; }
.card span { color:var(--muted); font-size:11px; text-transform:uppercase; }
table { width:100%; border-collapse:collapse; font-variant-numeric:tabular-nums; }
th,td { text-align:left; padding:5px 6px; border-bottom:1px solid var(--line);
        font-size:12px; white-space:nowrap; }
th { color:var(--muted); font-weight:500; }
td.num, th.num { text-align:right; }
.muted { color:var(--muted); }
.events { list-style:none; margin:0; padding:0; max-height:180px; overflow:auto; }
.events li { padding:4px 0; border-bottom:1px dashed var(--line); font-size:12px; }
.events time { color:var(--muted); margin-right:8px; }
note { display:block; color:var(--warn); font-size:12px; margin-top:8px; }
#stamp { color:var(--muted); font-size:11px; }
</style>
</head>
<body>
<header>
  <h1>OpenAC</h1>
  <span class="badge" id="state">connecting</span>
  <span class="badge" id="demo" hidden>demo data, no AP</span>
</header>
<main>
  <div class="panel wide">
    <div style="display:flex;align-items:baseline;gap:10px">
      <b id="dev-name">-</b>
      <span class="muted" id="dev-line">-</span>
      <span id="stamp" style="margin-left:auto"></span>
    </div>
    <div class="cards" style="margin-top:10px">
      <div class="card"><span>Uptime</span><b id="c-uptime">-</b></div>
      <div class="card"><span>Stations</span><b id="c-clients">-</b></div>
      <div class="card"><span>CPU</span><b id="c-cpu">-</b></div>
      <div class="card"><span>Memory</span><b id="c-mem">-</b></div>
    </div>
  </div>

  <div class="panel wide">
    <h2>Radios</h2>
    <table><thead><tr>
      <th>Radio</th><th>Channel</th><th>Mode</th><th class="num">Bandwidth</th>
      <th class="num">Power</th><th class="num">Stations</th><th class="num">Util</th>
      <th class="num">Interference</th><th class="num">Noise</th><th class="num">Retries</th>
      <th class="num">Tx/Rx</th>
    </tr></thead><tbody id="radios"></tbody></table>
  </div>

  <div class="panel"><h2>Channel utilization %</h2><div id="chart-util"></div></div>
  <div class="panel"><h2>Noise dBm</h2><div id="chart-noise"></div></div>
  <div class="panel"><h2>Retries %</h2><div id="chart-retry"></div></div>
  <div class="panel"><h2>Events</h2><ul class="events" id="events"></ul></div>

  <div class="panel wide">
    <h2>Stations</h2>
    <table><thead><tr>
      <th>MAC</th><th>SSID</th><th>Band</th><th class="num">RSSI</th>
      <th class="num">Tx</th><th class="num">Rx</th>
    </tr></thead><tbody id="stations"></tbody></table>
  </div>
</main>
<script>
const COLORS = ["#58a6ff", "#d29922", "#3fb950", "#f778ba"];

function chart(el, series, unit, invert) {
  const w = 300, h = 110, pad = 4;
  const values = series.flatMap(s => s.points);
  if (!values.length) { el.innerHTML = '<p class="muted">no samples yet</p>'; return; }
  let lo = Math.min(...values), hi = Math.max(...values);
  if (lo === hi) { lo -= 1; hi += 1; }
  const x = i => pad + i * (w - 2 * pad) / Math.max(1, series[0].points.length - 1);
  const y = v => invert
      ? pad + (v - lo) * (h - 2 * pad) / (hi - lo)
      : h - pad - (v - lo) * (h - 2 * pad) / (hi - lo);
  let svg = `<svg viewBox="0 0 ${w} ${h}" width="100%" height="${h}">`;
  svg += `<line x1="${pad}" y1="${h-pad}" x2="${w-pad}" y2="${h-pad}" stroke="#2a3038"/>`;
  series.forEach((s, k) => {
    const pts = s.points.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
    svg += `<polyline fill="none" stroke="${COLORS[k % COLORS.length]}" stroke-width="1.6" points="${pts}"/>`;
  });
  svg += `</svg><div class="muted">${series.map((s, k) =>
      `<span style="color:${COLORS[k % COLORS.length]}">&#9632;</span> ${s.label}`).join(" &nbsp; ")} ${unit}</div>`;
  el.innerHTML = svg;
}

function fmtUptime(sec) {
  if (sec == null) return "-";
  const m = Math.floor(sec / 60), hh = Math.floor(m / 60);
  return hh ? `${hh}h ${m % 60}m` : `${m}m ${sec % 60}s`;
}
const row = cells => "<tr>" + cells.join("") + "</tr>";
const cell = (v, cls) => `<td${cls ? ` class="${cls}"` : ""}>${v}</td>`;

async function refresh() {
  let data;
  try { data = await (await fetch("api/state", {cache: "no-store"})).json(); }
  catch (e) { document.getElementById("state").textContent = "offline"; return; }
  const state = document.getElementById("state");
  state.textContent = data.device.online ? "online" : "no AP";
  state.className = "badge" + (data.device.online ? " on" : "");
  const demo = document.getElementById("demo");
  demo.hidden = !data.demo;

  const d = data.device;
  document.getElementById("dev-name").textContent = d.name || "OpenAC";
  document.getElementById("dev-line").textContent =
      [d.model, d.firmware, d.mac, d.ip].filter(Boolean).join("  ") || "no device yet";
  document.getElementById("c-uptime").textContent = fmtUptime(d.uptime_seconds);
  document.getElementById("c-clients").textContent = d.clients ?? "-";
  document.getElementById("c-cpu").textContent = d.cpu_percent != null ? d.cpu_percent + "%" : "-";
  document.getElementById("c-mem").textContent = d.mem_percent != null ? d.mem_percent + "%" : "-";
  document.getElementById("stamp").textContent = new Date().toLocaleTimeString();

  document.getElementById("radios").innerHTML = data.radios.map(r => row([
    cell(r.band + " (" + r.id + ")"), cell(r.channel), cell(r.mode),
    cell(r.bandwidth_mhz + " MHz", "num"), cell(r.tx_power_dbm + " dBm", "num"),
    cell(r.clients, "num"), cell(r.utilization_percent + "%", "num"),
    cell(r.interference_percent + "%", "num"), cell(r.noise_dbm, "num"),
    cell(r.retries_percent + "%", "num"),
    cell(`${r.tx_mbps} / ${r.rx_mbps} Mbps`, "num")
  ])).join("") || row([`<td colspan="11" class="muted">no radios reported</td>`]);

  document.getElementById("stations").innerHTML = data.stations.map(s => row([
    cell(s.mac), cell(s.ssid), cell(s.band), cell(s.rssi_dbm + " dBm", "num"),
    cell(s.tx_mbps + " Mbps", "num"), cell(s.rx_mbps + " Mbps", "num")
  ])).join("") || row([`<td colspan="6" class="muted">no stations associated</td>`]);

  document.getElementById("events").innerHTML = data.events.map(e =>
    `<li><time>${e.time}</time>${e.text}</li>`).join("") ||
    '<li class="muted">no events yet</li>';

  const series = key => data.radios.map(r => ({label: r.band + " (" + r.id + ")",
                                               points: r.history[key] || []}));
  chart(document.getElementById("chart-util"), series("utilization"), "%", false);
  chart(document.getElementById("chart-noise"), series("noise"), "dBm", true);
  chart(document.getElementById("chart-retry"), series("retries"), "%", false);
}
refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
"""


class Telemetry:
    """Snapshot store shared by the control plane and the dashboard."""

    def __init__(self):
        self.lock = threading.Lock()
        self.demo = False
        self.device = dict(name='OpenAC', model=None, firmware=None, mac=None, ip=None,
                           online=False, uptime_seconds=None, clients=0,
                           cpu_percent=None, mem_percent=None)
        self.radios = []
        self.stations = []
        self.events = []

    # --- updates -------------------------------------------------------

    def event(self, text, when=None):
        with self.lock:
            self.events.insert(0, dict(time=(when or time.strftime('%H:%M:%S')), text=text))
            del self.events[MAX_EVENTS:]

    def set_device(self, **fields):
        with self.lock:
            self.device.update({k: v for k, v in fields.items() if k in self.device})

    def set_radio(self, radio_id, band, **fields):
        with self.lock:
            for radio in self.radios:
                if radio['id'] == radio_id:
                    radio.update(fields)
                    return radio
            radio = dict(id=radio_id, band=band, channel='-', mode='-', bandwidth_mhz=0,
                         tx_power_dbm=0, clients=0, utilization_percent=0,
                         interference_percent=0, noise_dbm=0, retries_percent=0,
                         tx_mbps=0, rx_mbps=0,
                         history=dict(utilization=[], noise=[], retries=[]))
            radio.update(fields)
            self.radios.append(radio)
            return radio

    def push_history(self, radio, key, value):
        series = radio.setdefault('history', {}).setdefault(key, [])
        series.append(value)
        del series[:-HISTORY]

    def set_stations(self, stations):
        with self.lock:
            self.stations = list(stations)[:MAX_STATIONS]

    # --- read ----------------------------------------------------------

    def snapshot(self):
        with self.lock:
            return dict(demo=self.demo,
                        device=dict(self.device),
                        radios=[dict(radio) for radio in self.radios],
                        stations=[dict(station) for station in self.stations],
                        events=list(self.events))

    # --- synthetic data ------------------------------------------------

    def fill_demo(self, seed=7):
        """Fill plausible samples. Everything here is made up and labelled so."""
        rng = random.Random(seed)
        self.demo = True
        self.set_device(name='OpenAC (demo)', model='simulated AP', firmware='-',
                        mac='02:00:5e:00:53:01', ip='192.0.2.10', online=True,
                        uptime_seconds=3671, clients=6, cpu_percent=8, mem_percent=40)
        bands = {1: '2.4G', 2: '5G'}
        for radio_id, band in bands.items():
            channel = 6 if radio_id == 1 else 149
            utilization = rng.randint(15, 30)
            noise = -92 + rng.randint(0, 6)
            retries = rng.randint(1, 4)
            radio = self.set_radio(radio_id, band, channel=channel,
                                   mode='11ax', bandwidth_mhz=20 if radio_id == 1 else 80,
                                   tx_power_dbm=18 if radio_id == 1 else 25,
                                   clients=4 if radio_id == 1 else 2,
                                   utilization_percent=utilization,
                                   interference_percent=rng.randint(2, 8),
                                   noise_dbm=noise, retries_percent=retries,
                                   tx_mbps=5.1 if radio_id == 1 else 2.3,
                                   rx_mbps=1.3 if radio_id == 1 else 0.6)
            for step in range(HISTORY):
                utilization = max(5, min(90, utilization + rng.randint(-6, 6)))
                noise = max(-99, min(-85, noise + rng.randint(-1, 1)))
                retries = max(0, min(12, retries + rng.randint(-1, 1)))
                radio['history']['utilization'].append(utilization)
                radio['history']['noise'].append(noise)
                radio['history']['retries'].append(retries)
            self.set_radio(radio_id, band, utilization_percent=utilization,
                           noise_dbm=noise, retries_percent=retries)
        ssids = ['Office', 'Office-iot', 'Guest']
        stations = []
        for index in range(6):
            radio_id = 1 if index < 4 else 2
            stations.append(dict(mac='02:00:5e:00:53:%02x' % (0x11 + index),
                                 ssid=ssids[index % len(ssids)],
                                 band=bands[radio_id],
                                 rssi_dbm=-40 - rng.randint(0, 20),
                                 tx_mbps=round(rng.uniform(0.2, 2.5), 1),
                                 rx_mbps=round(rng.uniform(0.1, 1.0), 1)))
        self.set_stations(stations)
        self.event('demo data generated; no AP is connected')


class _Handler(BaseHTTPRequestHandler):
    server_version = 'OpenAC'
    telemetry = None

    def do_GET(self):
        if self.path in ('/', '/index.html'):
            body = PAGE.encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path in ('/api/state', '/api/state.json'):
            body = json.dumps(self.telemetry.snapshot()).encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_error(404)

    def log_message(self, *args):
        pass


def serve_dashboard(telemetry, port=8080, host='127.0.0.1'):
    """Start the dashboard in a background thread; returns (server, thread)."""
    handler = type('Handler', (_Handler,), {'telemetry': telemetry})
    server = ThreadingHTTPServer((host, port), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread
