/* OpenAC console: no framework, no build step. Everything the page shows comes
   from two places - the stored configuration (GET /api/config) and a
   server-sent stream of what the controller sees (/api/events). */

const state = {
  config: null,
  saved: null,
  live: null,
  view: "overview",
  dirty: false,
};

const titles = {
  overview: ["概览", "接入点、无线终端与配置进度"],
  services: ["无线服务", "一个 SSID 是一条服务：加密方式、频段、限速都在这里"],
  radios: ["射频", "信道、功率、带宽，以及弱信号剔除的门槛"],
  profiles: ["分组与策略", "按位置或用途给 AP 分配无线服务、信道和功率"],
  aps: ["接入点", "只有加入并完成配置的 AP 才会显示为在线"],
  clients: ["客户端", "AP 上报的关联状态、信号与漫游"],
  freeauth: ["免认证策略", "放行指定流量，不再需要认证；当前仅保存，v0.6 才下发"],
  defences: ["安全防护", "DHCP 与 ARP 防护、广播抑制；当前仅保存，尚未下发"],
  diagnostics: ["诊断", "AP 真的发了什么：报文种类、次数和内容"],
  system: ["系统", "设备身份、接入控制、漫游与负载均衡"],
};

/* ---------- tiny DOM helpers ---------- */

function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (value !== undefined && value !== null) node.setAttribute(key, value);
  }
  for (const child of [].concat(children)) {
    if (child === null || child === undefined) continue;
    node.append(child.nodeType ? child : document.createTextNode(String(child)));
  }
  return node;
}

function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];

/* ---------- api ---------- */

function encodeLogin(user, password) {
  return btoa(String.fromCharCode(...new TextEncoder().encode(user + ":" + password)));
}

function credentials() {
  return sessionStorage.getItem("openac_auth") || "";
}

function setCredentials(value) { sessionStorage.setItem("openac_auth", value); }

async function request(method, path, body) {
  const headers = { Authorization: "Basic " + credentials() };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status === 401) {
    showLogin("登录凭据已失效，请重新登录");
    throw new Error("需要登录");
  }
  const text = await response.text();
  const payload = text ? JSON.parse(text) : {};
  if (!response.ok) throw new Error(payload.error || `请求失败 (${response.status})`);
  return payload;
}

const api = {
  status: () => request("GET", "/api/status"),
  config: () => request("GET", "/api/config"),
  save: (config) => request("PUT", "/api/config", config),
  apply: () => request("POST", "/api/apply"),
  restart: () => request("POST", "/api/engine/restart"),
  kick: (mac) => request("POST", `/api/clients/${encodeURIComponent(mac)}/kick`),
  wire: () => request("GET", "/api/wire"),
};

/* ---------- toasts and login ---------- */

function toast(message, kind = "") {
  const node = el("div", { class: `toast ${kind}`, text: message });
  $("#toasts").append(node);
  setTimeout(() => node.remove(), kind === "error" ? 7000 : 3500);
}

function showLogin(message = "输入控制器账号") {
  if ($("#login")) return;
  const user = el("input", { type: "text", value: "admin", autocomplete: "username" });
  const pass = el("input", { type: "password", autocomplete: "current-password" });
  const submit = () => {
    const token = encodeLogin(user.value, pass.value);
    setCredentials(token);
    api.status().then(() => { $("#login").remove(); boot(); })
      .catch((error) => { $("#login .login-error").textContent = error.message; });
  };
  pass.addEventListener("keydown", (event) => { if (event.key === "Enter") submit(); });
  const box = el("div", { class: "modal-backdrop open", id: "login" }, [
    el("div", { class: "modal", style: "width:min(380px,100%)" }, [
      el("div", { class: "panel-head" }, [el("h2", { text: "OpenAC 登录" })]),
      el("p", { class: "login-error hint", text: message }),
      el("div", { class: "form-grid" }, [
        el("label", {}, ["账号", user]),
        el("label", {}, ["密码", pass]),
      ]),
      el("div", { class: "row end" }, [el("button", { class: "btn primary", onclick: submit }, ["登录"])]),
    ]),
  ]);
  document.body.append(box);
  pass.focus();
}

/* ---------- boot ---------- */

async function boot() {
  try {
    state.live = null;
    state.config = await api.config();
    state.saved = JSON.parse(JSON.stringify(state.config));
    state.dirty = false;
    $("#apply-btn").disabled = false;
    renderAll();
    subscribe();
    refresh();
  } catch (error) {
    if (error.message !== "需要登录") toast(error.message, "error");
  }
}

async function subscribe() {
  window.__events?.abort();
  const controller = new AbortController();
  window.__events = controller;
  try {
    const response = await fetch("/api/events", {
      signal: controller.signal, headers: { Authorization: "Basic " + credentials() },
    });
    if (response.status === 401) { showLogin("请重新登录"); return; }
    if (!response.ok) throw new Error(String(response.status));
    const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
    let buffer = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += value;
      const frames = buffer.split("\n\n");
      buffer = frames.pop();
      for (const frame of frames) {
        if (!frame.startsWith("data: ")) continue;
        state.live = { ...state.live, ...JSON.parse(frame.slice(6)) };
        renderLive();
      }
    }
  } catch (error) {
    if (controller.signal.aborted) return;
  }
  if (controller !== window.__events) return;
  $("#engine-pill").className = "engine-pill warn";
  $("#engine-text").textContent = "连接中断，正在重连";
  setTimeout(() => { if (controller === window.__events && credentials()) subscribe(); }, 2000);
}

setInterval(() => {
  if (!state.live) return;
}, 1000);

async function refresh() {
  try {
    const status = await api.status();
    state.live = status;
    renderLive();
  } catch (error) {
    if (error.message !== "需要登录") toast(error.message, "error");
  }
}

/* ---------- navigation ---------- */

$$(".nav-item").forEach((button) => {
  button.addEventListener("click", () => {
    state.view = button.dataset.view;
    $$(".nav-item").forEach((other) => other.classList.toggle("active", other === button));
    $$(".view").forEach((view) => view.classList.toggle("active", view.dataset.view === state.view));
    const [title, sub] = titles[state.view];
    $("#page-title").textContent = title;
    $("#page-sub").textContent = sub;
    renderAll();
  });
});

/* ---------- config edits ---------- */

function mutate(fn) {
  fn(state.config);
  state.dirty = JSON.stringify(state.config) !== JSON.stringify(state.saved);
  $("#apply-btn").disabled = state.dirty;
  updateStatusChip();
  renderAll();
}

/// The header used to show a bare version number, which said nothing about
/// whether the APs had it. This says what the operator needs to know.
function updateStatusChip() {
  const chip = $("#version-chip");
  if (!chip) return;
  const live = state.live || {};
  if (state.dirty) {
    chip.textContent = "有未保存的修改";
    chip.className = "chip warn";
    return;
  }
  if (live.pending_apply) {
    chip.textContent = `已保存，待下发 v${state.config.version}`;
    chip.className = "chip warn";
    return;
  }
  const confirmed = (live.config && live.config.version) || state.config.version;
  chip.textContent = `AP 已确认 v${confirmed}`;
  chip.className = "chip muted";
}

function field(label, input, wide = false) {
  return el("label", { class: wide ? "wide" : "" }, [label, input]);
}

function textInput(value, onChange, options = {}) {
  const input = el("input", { type: options.secret ? "password" : "text", value: value ?? "" });
  if (options.placeholder) input.placeholder = options.placeholder;
  input.addEventListener("change", () => onChange(input.value));
  return input;
}

function numberInput(value, onChange, options = {}) {
  const input = el("input", {
    type: "number",
    value: value ?? 0,
    min: options.min ?? undefined,
    max: options.max ?? undefined,
    step: options.step ?? 1,
  });
  input.addEventListener("change", () => onChange(Number(input.value)));
  return input;
}

function selectInput(value, options, onChange) {
  const select = el("select", {});
  for (const [key, label] of options) {
    const option = el("option", { value: key }, [label]);
    if (String(key) === String(value)) option.selected = true;
    select.append(option);
  }
  select.addEventListener("change", () => onChange(select.value));
  return select;
}

function toggle(checked, onChange) {
  const input = el("input", { type: "checkbox", class: "sw-input" });
  input.checked = !!checked;
  input.addEventListener("change", () => onChange(input.checked));
  return el("span", { class: "sw" }, [input, el("span", { class: "sw-track" })]);
}

/* ---------- live rendering ---------- */

function renderLive() {
  const live = state.live;
  if (!live) return;
  const engine = live.engine || { phase: "stopped", running: false };
  const pill = $("#engine-pill");
  pill.className = "engine-pill " + (engine.running ? "ok" : engine.phase === "error" ? "warn" : "");
  $("#engine-text").textContent = engine.running
    ? `引擎 ${engine.phase} · ${(live.aps || []).length} AP`
    : `引擎 ${engine.phase}`;
  if (!state.dirty && live.stored_version && live.stored_version !== state.saved.version) {
    $("#version-chip").textContent = "别的页面改过配置，请还原";
    $("#version-chip").className = "chip warn";
    $("#apply-btn").disabled = true;
  } else {
    updateStatusChip();
  }
  if (live.config) $("#ac-chip").textContent = `${live.config.ac.name} · ${live.config.ac.ipv4}`;
  const cards = $("#stat-cards");
  if (cards) {
    const clients = (live.clients || []).length;
    const aps = live.aps || [];
    const running = aps.filter((ap) => ap.state === "running" || ap.state === "run").length;
    const counters = live.counters || {};
    const ready = engine.running && !engine.message?.includes("no private key");
    const weak = live.clients.filter(c => c.rssi < -75).length;
    const confirmed = aps.filter(a => ["confirmed","verified"].includes(a.push_state) && a.target_version === state.saved.version).length;
    const notice = $("#notice");
    notice.hidden = ready;
    notice.textContent = engine.running ? "DTLS 身份未就绪，请检查系统中的证书和私钥路径。" : engine.message || "正在启动协议引擎";
    $("#ap-hint").textContent = running + " / " + aps.length + " 在线";
    clear(cards);
    cards.append(
      card("在线接入点", `${running}`, `共 ${aps.length}`),
      card("在线客户端", `${clients}`, clients ? "来自 AP 上报" : "暂无"),
      card("弱信号终端", String(weak), "低于 −75 dBm"),
      card("配置确认", confirmed + " / " + aps.length, "v" + state.saved.version),
      card("运行时间", duration(live.uptime || 0), `发现 ${counters.discovery_requests || 0} 次`),
    );
  }
  renderMap();
  renderAps();
  renderClients();
  renderLog();
  renderEnginePanel();
}

function card(label, value, hint) {
  return el("div", { class: "card" }, [
    el("div", { class: "label", text: label }),
    el("div", { class: "value" }, [value, hint ? el("small", { text: hint }) : null]),
  ]);
}

function duration(seconds) {
  if (seconds < 60) return `${seconds} 秒`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} 分钟`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} 小时`;
  return `${Math.floor(seconds / 86400)} 天`;
}

/// Seconds since an absolute epoch stamp, clamped at zero for clock skew.
function elapsed(since) {
  if (!since) return 0;
  return Math.max(0, Math.floor(Date.now() / 1000 - since));
}

$("#band-filter").addEventListener("change", renderMap);
function renderMap() {
  const map = $("#map");
  const band = $("#band-filter").value;
  const aps = (state.live?.aps || []).filter(ap => ap.state === "running");
  if (!aps.length) {
    map.replaceChildren(el("div", {class:"waiting"}, [
      el("i",{class:"i-wifi"}), el("strong",{text:"等待接入点上线"}),
      el("button",{class:"link",onclick:()=>$('.nav-item[data-view="system"]').click()},["查看引擎状态 ›"])
    ]));
    return;
  }
  const colors = {"2.4G":"#2879cf", "5G":"#ef8541"};
  const nodes = aps.map(ap => {
    const clients = state.live.clients.filter(c=>c.ap_mac===ap.mac && (!band || c.band===band));
    const orbit = el("div",{class:"orbit"});
    const rings = [0,0,0];
    for (const client of clients) {
      const ring = client.rssi < -75 ? 2 : client.rssi < -60 ? 1 : 0;
      const angle = rings[ring]++ * 2.39996 + ring;
      const radius = [25,35,45][ring];
      const dot = el("span", {class:"station",title:`${client.mac} · ${client.band || "未知"} · ${client.rssi} dBm`});
      dot.style.background = colors[client.band] || "#8090a3";
      dot.style.left = (50 + radius * Math.cos(angle)) + "%";
      dot.style.top = (50 + radius * Math.sin(angle)) + "%";
      orbit.append(dot);
    }
    orbit.append(el("div",{class:"hub"},[el("strong",{text:clients.length}),"终端"]));
    return el("div",{class:"cluster"},[orbit,el("strong",{text:deviceFor(ap.mac)?.name || ap.name || ap.ip || ap.mac})]);
  });
  map.replaceChildren(...nodes);
}

function renderAps() {
  const live = state.live || {};
  const aps = live.aps || [];
  const grid = $("#ap-list");
  if (grid) {
    clear(grid);
    if (!aps.length) {
      grid.append(el("div", { class: "empty", text: "还没有 AP 加入。AP 与控制器同网段时会自动发现。" }));
    }
    for (const ap of aps) {
      const radios = (ap.radios || []).map((radio) =>
        el("div", { class: "band-row" }, [
          el("span", { class: "muted", text: `${radio.band} ch${radio.channel}` }),
          el("span", { text: radio.power_dbm ? radio.power_dbm + " dBm" : "—" }),
          el("span", { text: `${radio.clients} 客户端` }),
        ]),
      );
      grid.append(el("div", { class: "ap-card" }, [
        el("header", {}, [
          el("div", {}, [
            el("div", { text: deviceFor(ap.mac)?.name || ap.name || ap.model || "接入点" }),
            el("div", { class: "mac", text: ap.mac }),
          ]),
          el("span", { class: `state ${ap.state}`, text: stateName(ap.state) }),
        ]),
        ap.push_total && ap.state === "running" ? el("progress", { max: ap.push_total, value: ap.push_done, "aria-label": "已确认步骤" }) : null,
        ...(radios.length ? radios : [el("div", { class: "muted", text: "等待射频上报" })]),
        el("div", { class: "band-row" }, [
          el("span", { class: "muted", text: ap.ip || "未分配地址" }),
          el("span", { class: "muted", text: pushName(ap) }),
        ]),
      ]));
    }
  }
  const table = $("#aps-table")?.querySelector("tbody");
  if (table) {
    clear(table);
    if (!aps.length) table.append(el("tr", {}, [el("td", { colspan: 9 }, [el("div", { class: "empty", text: "暂无接入点" })])]));
    for (const ap of aps) {
      table.append(el("tr", {}, [
        el("td", {}, [el("button", {class:"btn small", text: deviceFor(ap.mac)?.name || ap.mac, title:ap.mac + " · 编辑策略", onclick:()=>editProfile("devices",deviceFor(ap.mac),ap.mac)})]),
        el("td", { text: ap.ip || "—" }),
        el("td", { text: ap.model || "—" }),
        el("td", {}, [el("span", { class: `state ${ap.state}`, text: stateName(ap.state) })]),
        el("td", { class: "muted", text: (ap.radios || []).map((r) => `${r.band} ch${r.channel}`).join("，") || "—" }),
        el("td", { text: ap.clients ?? 0 }),
        el("td", { class: "muted", text: pushName(ap) }),
        el("td", { text: ap.joins }),
        el("td", { text: duration(elapsed(ap.last_seen)) + "前" }),
      ]));
    }
    $("#aps-hint").textContent = `${aps.length} 台`;
  }
}

function stateName(state) {
  return ({ discovering: "发现中", joined: "已加入", configuring: "配置中", configured: "已配置", running: "运行中", run: "运行中", offline: "离线" })[state] || state;
}

function pushName(ap) {
  if (ap.state === "offline") return "离线";
  const label = { pushing:"下发中", confirmed:"设备已确认", verified:"SSID 上报一致", mismatch:"SSID 上报不一致" };
  const phase = label[ap.push_state] || ap.push_state || "等待下发";
  return ap.target_version ? `v${ap.target_version} · ${phase} ${ap.push_done}/${ap.push_total}` : phase;
}

$("#client-filter").addEventListener("change", renderClients);
function renderClients() {
  const table = $("#clients-table")?.querySelector("tbody");
  if (!table) return;
  const filter = $("#client-filter").value;
  const clients = (state.live?.clients || []).filter(c =>
    filter === "weak" ? c.rssi < -75 : filter === "roamed" ? c.roams > 0 : true);
  clear(table);
  if (!clients.length) {
    table.append(el("tr", {}, [el("td", { colspan: 10 }, [el("div", { class: "empty", text: "暂无在线客户端" })])]));
  }
  const rates = clients.some((client) => client.rate_kbps);
  for (const client of clients) {
    const strength = Math.max(0, Math.min(100, (client.rssi + 95) * 2));
    table.append(el("tr", {}, [
      el("td", { class: "mono", text: client.mac }),
      el("td", { text: client.ip || "—" }),
      el("td", { text: client.ssid || "—", title: client.ssid ? "" : "该射频上有多个 SSID，无法从上报推断" }),
      el("td", { class: "mono muted", text: client.ap_mac || "—" }),
      el("td", { text: client.band || "—" }),
      el("td", {}, [el("span", { class: "signal" }, [
        el("span", { class: "bar" }, [el("span", { style: `width:${strength}%` })]),
        el("span", { text: `${client.rssi} dBm` }),
      ])]),
      el("td", { class: "num" }, [
        client.rate_kbps
          ? el("span", { text: mbps(client.rate_kbps), title: "私有 82 上报的协商速率" })
          : el("span", { class: "muted", text: "—", title: "AP 未上报（统计间隔 120 秒）" }),
      ]),
      el("td", { text: client.roams }),
      el("td", { class: "muted", text: duration(elapsed(client.online_s)) }),
      el("td", {}, [el("button", { class: "btn small ghost", text: "踢下线", title: "让这台终端重新关联", onclick: () => kick(client.mac) })]),
    ]));
  }
  const hint = $("#clients-hint");
  if (hint) hint.textContent = rates ? `${clients.length} 台` : `${clients.length} 台 · 速率待 AP 上报`;
}

/// kbit/s as the console shows a link rate.
function mbps(kbps) {
  return kbps >= 1000 ? `${(kbps / 1000).toFixed(1)} Mbps` : `${kbps} kbps`;
}

async function kick(mac) {
  if (!confirm(`让 ${mac} 重新关联？它会短暂断线。`)) return;
  try {
    await api.kick(mac);
    toast(`${mac} 已要求重新关联`, "ok");
  } catch (error) {
    toast(error.message, "error");
  }
}

function renderLog() {
  const box = $("#log-box");
  if (!box) return;
  const lines = (state.live?.log || []).filter(line => line.at > (state.clearedAt || 0));
  clear(box);
  for (const line of lines) {
    box.append(el("div", { class: line.level, text: `${clock(line.at)}  ${line.text}` }));
  }
}

function clock(seconds) {
  const date = new Date(seconds * 1000);
  return `${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}:${String(date.getSeconds()).padStart(2, "0")}`;
}

function renderEnginePanel() {
  const box = $("#engine-kv");
  if (!box) return;
  const live = state.live || {};
  const engine = live.engine || {};
  const counters = live.counters || {};
  clear(box);
  const rows = [
    ["状态", engine.running ? `${engine.phase} (${engine.bind})` : engine.phase],
    ["提示", engine.message || "—"],
    ["发现请求", counters.discovery_requests ?? 0],
    ["加入请求", counters.join_requests ?? 0],
    ["配置下发", counters.configuration_updates ?? 0],
    ["事件", counters.events ?? 0],
    ["错误", counters.errors ?? 0],
  ];
  for (const [key, value] of rows) box.append(el("dt", { text: key }), el("dd", { text: String(value) }));
}

/* ---------- static forms ---------- */

function renderAll() {
  if (!state.config) return;
  renderProfiles();
  renderServices();
  renderRadios();
  renderFreeAuth();
  renderDefences();
  renderDiagnostics();
  renderSystem();
  renderLive();
}

/// The diagnostic table: what the APs actually sent, by kind. Filled from
/// `/api/wire`, which only exists on the controller, so a failed call leaves
/// the table saying so rather than showing an empty list.
async function renderDiagnostics() {
  const body = $("#wire-table")?.querySelector("tbody");
  if (!body) return;
  if (!state.wire) {
    try {
      state.wire = await api.wire();
      state.wireAt = Date.now();
    } catch (error) {
      if (String(error.message).includes("404")) {
        state.wire = { kinds: [] };
        state.wireAt = Date.now();
      } else {
        body.innerHTML = "";
        body.append(el("tr", {}, [el("td", { colspan: 6 }, [el("div", { class: "empty", text: error.message })])]));
        return;
      }
    }
  }
  const kinds = state.wire.kinds || [];
  clear(body);
  if (!kinds.length) {
    body.append(el("tr", {}, [el("td", { colspan: 6 }, [el("div", { class: "empty", text: "还没有收到 AP 的上报" })])]));
  }
  for (const kind of kinds) {
    body.append(el("tr", {}, [
      el("td", { class: "mono", text: kind.label }),
      el("td", { class: "num", text: kind.count }),
      el("td", { class: "num muted", text: kind.bytes }),
      el("td", { class: "num muted", text: kind.last_len }),
      el("td", { class: "muted", text: kind.last_at ? clock(kind.last_at) : "—" }),
      el("td", { class: "mono muted hex", text: kind.last_hex || "—" }),
    ]));
  }
  const hint = $("#wire-hint");
  if (hint) {
    const stamp = state.wireAt ? clock(Math.floor(state.wireAt / 1000)) : "—";
    hint.textContent = `${kinds.length} 种 · 采样于 ${stamp}`;
  }
}

function renderServices() {
  const body = $("#service-table")?.querySelector("tbody");
  if (!body) return;
  clear(body);
  const services = state.config.services || [];
  if (!services.length) {
    body.append(el("tr", {}, [el("td", { colspan: 7 }, [el("div", { class: "empty", text: "还没有无线服务" })])]));
  }
  for (const service of services) {
    const bands = [service.band_2g ? "2.4G" : null, service.band_5g ? "5G" : null].filter(Boolean).join(" / ");
    body.append(el("tr", {}, [
      el("td", {}, [
        el("div", { text: service.ssid || "(空)" }),
        service.hidden ? el("span", { class: "badge", text: "隐藏" }) : null,
      ]),
      el("td", { class: "muted", text: securityName(service.security) }),
      el("td", { text: bands }),
      el("td", { class: "muted", text: service.vlan ?? "—" }),
      el("td", { class: "muted", text: limitText(service) }),
      el("td", {}, [toggle(service.enabled, (value) => mutate(() => { service.enabled = value; }))]),
      el("td", {}, [
        el("button", { class: "btn small ghost", onclick: () => editService(service) }, ["编辑"]),
        " ",
        el("button", { class: "btn small danger", onclick: () => removeService(service) }, ["删除"]),
      ]),
    ]));
  }
  $("#service-hint").textContent = `${services.length} / 16`;
}

function securityName(mode) {
  return ({
    open: "开放", wpa: "WPA/WPA2-PSK", wpa2: "WPA2-PSK",
    wpa3: "WPA2/WPA3-SAE", enterprise: "WPA/WPA2-企业",
  })[mode] || mode;
}

function limitText(service) {
  const parts = [];
  if (service.vlan) parts.push(`VLAN ${service.vlan}`);
  if (service.client_limit) parts.push(`${service.client_limit} 客户端`);
  if (service.limit_up_kbps || service.limit_down_kbps) parts.push("限速");
  return parts.join("，") || "—";
}

function channelList(id) {
  return id === 2
      ? [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165]
      : [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
}

function deviceFor(mac) {
  return state.config.devices.find(d => d.mac === mac);
}

function renderProfiles() {
  const {groups, devices, services, radios} = state.config;
  for (const [kind, list] of [["groups", groups], ["devices", devices]]) {
    const box = $("#" + kind);
    clear(box);
    const device = kind === "devices";
    if (!list.length) box.append(el("div", {class:"empty", text:device ? "未指定策略的 AP 使用全局配置" : "新建分组可让多台 AP 共用配置"}));
    for (const item of list) {
      const parent = device ? groups.find(g => g.name === item.group) : null;
      const ids = item.policy.services ?? parent?.policy.services;
      const names = services.filter(s => s.enabled && (!ids || ids.includes(s.id))).map(s => s.ssid);
      const bands = radios.map(r => {
        const local = item.policy.radios.find(t => t.id === r.id);
        const base = parent?.policy.radios.find(t => t.id === r.id);
        return el("span", {class:"tuning", text: r.band + " · " + (r.enabled ?
          "CH " + (local?.channel ?? base?.channel ?? r.channel) + " / " + (local?.tx_power_dbm ?? base?.tx_power_dbm ?? r.tx_power_dbm) + " dBm" : "已关闭")});
      });
      const members = devices.filter(d => d.group === item.name).length;
      const remove = () => {
        if (!device && members) return toast("请先移出组内 AP", "error");
        if (confirm("删除此策略并恢复继承？")) mutate(() => list.splice(list.indexOf(item), 1));
      };
      box.append(el("div", {class:"profile-row"}, [
        el("div", {}, [el("strong",{text:item.name || item.mac}), el("div",{class:"muted",
          text:device ? item.mac + " · " + (item.group || "全局") : members + " 台 AP"})]),
        el("div", {}, [el("div",{text:names.join(" · ") || "不发布无线服务"}),...bands]),
        el("div",{class:"row"},[
          el("button",{class:"btn small",text:"编辑",onclick:()=>editProfile(kind,item)}),
          el("button",{class:"btn small danger",text:"删除",onclick:remove})
        ])
      ]));
    }
  }
}

function editProfile(kind, original, mac = "") {
  const device = kind === "devices";
  const {groups, devices, services, radios} = state.config;
  const draft = original ? JSON.parse(JSON.stringify(original)) : {name:"", policy:{radios:[], services:null}};
  if (device && !original) Object.assign(draft, {mac, group:""});
  const policy = draft.policy;
  openModal(device ? "单台 AP 策略" : "分组策略", body => {
    body.append(field(device ? "AP 别名" : "分组名称", textInput(draft.name, v => draft.name = v.trim())));
    if (device) {
      const input = textInput(draft.mac, v => draft.mac = v.trim().toLowerCase().replaceAll("-", ":"), {placeholder:"02:00:00:00:00:01"});
      input.readOnly = !!original;
      body.append(field("AP MAC", input), field("所属分组", selectInput(draft.group,
        [["","继承全局"], ...groups.map(g => [g.name,g.name])], v => draft.group = v), true));
    }
    policy.radios = radios.map(r => policy.radios.find(t => t.id === r.id) || {id:r.id});
    for (const t of policy.radios) {
      const band = t.id === 1 ? "2.4 GHz" : "5 GHz";
      const options = values => [["","继承"], ...values.map(v => [v,String(v)])];
      body.append(field(band + " 信道", selectInput(t.channel ?? "", options(channelList(t.id)), v => t.channel = Number(v) || null)),
        field(band + " 功率 (dBm)", selectInput(t.tx_power_dbm ?? "", options(Array.from({length:30}, (_,i)=>i+1)), v => t.tx_power_dbm = Number(v) || null)));
    }
    const choices = el("div", {class:"wide policy-choices"});
    const refreshChoices = () => {
      clear(choices);
      if (policy.services == null) return;
      choices.append(el("div",{class:"muted",text:"不勾选任何服务会移除该范围内所有受管 SSID。"}));
      for (const s of services) {
        const input = el("input", {type:"checkbox", onchange:() => {
          policy.services = policy.services.filter(id => id !== s.id);
          if (input.checked) policy.services.push(s.id);
        }});
        input.checked = policy.services.includes(s.id);
        choices.append(el("label",{},[input, s.ssid + (s.enabled ? "" : "（全局停用）")]));
      }
    };
    body.append(field("无线服务", selectInput(policy.services == null ? "inherit" : "custom",
      [["inherit","继承"],["custom","指定服务"]], v => {
        policy.services = v === "inherit" ? null : [...(groups.find(g=>g.name===draft.group)?.policy.services ?? services.map(s=>s.id))];
        refreshChoices();
      }),true),choices);
    refreshChoices();
  }, () => {
    if (device ? !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(draft.mac) || devices.some(d=>d!==original && d.mac===draft.mac)
               : !draft.name || groups.some(g=>g!==original && g.name===draft.name)) {
      toast(device ? "请填写有效且未分配的 MAC" : "分组名称不能为空或重复","error");
      return false;
    }
    policy.radios = policy.radios.filter(t=>t.channel || t.tx_power_dbm);
    mutate(config => {
      if (!device && original) devices.filter(d=>d.group===original.name).forEach(d=>d.group=draft.name);
      if (original) config[kind][config[kind].indexOf(original)] = draft;
      else config[kind].push(draft);
    });
  });
}
$("#add-group").onclick = () => editProfile("groups");
$("#add-device").onclick = () => editProfile("devices");

function renderRadios() {
  const box = $("#radio-cards");
  if (!box) return;
  clear(box);
  const roam = state.config.roam;
  for (const radio of state.config.radios) {
    const channels = channelList(radio.id);
    const two = radio.band !== "5g";
    const kickOn = two ? roam.band2_low_rssi_kick : roam.band5_low_rssi_kick;
    const kickFloor = two ? roam.band2_low_rssi_dbm : roam.band5_low_rssi_dbm;
    const trigger = two ? roam.band2_trigger_dbm : roam.band5_trigger_dbm;
    box.append(el("div", { class: "card" }, [
      el("div", { class: "label", text: two ? "2.4 GHz" : "5 GHz" }),
      el("div", { class: "value" }, [`${radio.channel}`, el("small", { text: `信道 · ${radio.tx_power_dbm} dBm` })]),
      el("div", { class: "form-grid", style: "margin-top:12px" }, [
        field("信道", selectInput(radio.channel, channels.map((c) => [c, String(c)]), (value) => mutate(() => { radio.channel = Number(value); }))),
        field("带宽", selectInput(radio.width_mhz, [[20, "20 MHz"], [40, "40 MHz"], [80, "80 MHz"], [160, "160 MHz"]], (value) => mutate(() => { radio.width_mhz = Number(value); }))),
        field("发射功率 (dBm)", numberInput(radio.tx_power_dbm, (value) => mutate(() => { radio.tx_power_dbm = value; }), { min: 1, max: 30 })),
        field("射频启用", toggle(radio.enabled, (value) => mutate(() => { radio.enabled = value; }))),
      ]),
      el("div", { class: "section-title", text: "弱信号剔除" }),
      el("div", { class: "hint", text: "低于门槛的终端会被要求重新关联；漫游触发值决定什么时候考虑让它换 AP。" }),
      el("div", { class: "form-grid" }, [
        field("启用剔除", toggle(kickOn, (value) => mutate(() => {
          if (two) roam.band2_low_rssi_kick = value; else roam.band5_low_rssi_kick = value;
        }))),
        field("剔除门槛 (dBm)", numberInput(kickFloor, (value) => mutate(() => {
          if (two) roam.band2_low_rssi_dbm = value; else roam.band5_low_rssi_dbm = value;
        }), { min: -95, max: 0 })),
        field("漫游触发 (dBm)", numberInput(trigger, (value) => mutate(() => {
          if (two) roam.band2_trigger_dbm = value; else roam.band5_trigger_dbm = value;
        }), { min: -95, max: 0 })),
      ]),
    ]));
  }
  const grid = $("#rate-grid");
  if (!grid) return;
  clear(grid);
  const rates = state.config.rates;
  for (const [key, label] of [
    ["rate_11a_base", "11a 基本速率"], ["rate_11a_supp", "11a 支持速率"],
    ["rate_11b_base", "11b 基本速率"], ["rate_11b_supp", "11b 支持速率"],
    ["rate_11g_base", "11g 基本速率"], ["rate_11g_supp", "11g 支持速率"],
  ]) {
    grid.append(field(label, textInput((rates[key] || []).join(" "), (value) => mutate(() => {
      rates[key] = value.split(/\s+/).filter(Boolean);
    }), { placeholder: "用空格分隔，例如 12 24 48" })));
  }
  grid.append(field("11a 组播速率", textInput(rates.rate_11a_mult, (value) => mutate(() => { rates.rate_11a_mult = value; }))));
  grid.append(field("11b 组播速率", textInput(rates.rate_11b_mult, (value) => mutate(() => { rates.rate_11b_mult = value; }))));
  grid.append(field("11g 组播速率", textInput(rates.rate_11g_mult, (value) => mutate(() => { rates.rate_11g_mult = value; }))));
  grid.append(field("关闭 11n", toggle(rates.disable_11n, (value) => mutate(() => { rates.disable_11n = value; }))));
  grid.append(field("关闭 11ac", toggle(rates.disable_11ac, (value) => mutate(() => { rates.disable_11ac = value; }))));
  grid.append(field("关闭 11ax", toggle(rates.disable_11ax, (value) => mutate(() => { rates.disable_11ax = value; }))));
}

function renderFreeAuth() {
  const body = $("#freeauth-table")?.querySelector("tbody");
  if (!body) return;
  clear(body);
  const rows = state.config.free_auth || [];
  for (const [index, row] of rows.entries()) {
    body.append(el("tr", {}, [
      el("td", { text: row.name }),
      el("td", { class: "muted", text: row.match_type === "mac" ? "按终端 MAC" : "按五元组" }),
      el("td", { class: "mono muted", text: row.match_type === "mac" ? (row.src_mac || "任意") : (row.src_ip_set || "任意来源地址") }),
      el("td", { class: "mono muted", text: row.dst_ip_set || "任意目的地址" }),
      el("td", { class: "mono muted", text: row.match_type === "mac" ? "—" : `${row.src_port || "任意"} → ${row.dst_port || "任意"}` }),
      el("td", { class: "muted", text: row.match_type === "mac" ? "—" : row.protocol.toUpperCase() }),
      el("td", {}, [toggle(row.enable, (value) => mutate(() => { row.enable = value; }))]),
      el("td", {}, [
        el("button", { class: "btn small ghost", onclick: () => editFreeAuth(row) }, ["编辑"]),
        " ",
        el("button", { class: "btn small danger", onclick: () => mutate(() => { state.config.free_auth.splice(index, 1); }) }, ["删除"]),
      ]),
    ]));
  }
  if (!rows.length) body.append(el("tr", {}, [el("td", { colspan: 8 }, [el("div", { class: "empty", text: "没有策略：所有终端都要先通过认证（或使用免密码 SSID）" })])]));
}

function renderDefences() {
  const config = state.config;
  if (!config) return;
  const dhcp = $("#dhcp-table").querySelector("tbody");
  clear(dhcp);
  for (const [index, server] of config.defences.dhcp_servers.entries()) {
    dhcp.append(el("tr", {}, [
      el("td", { text: server.name }),
      el("td", { class: "muted", text: server.kind }),
      el("td", { class: "mono", text: server.address }),
      el("td", {}, [el("button", { class: "btn small danger", onclick: () => mutate(() => { config.defences.dhcp_servers.splice(index, 1); }) }, ["删除"])]),
    ]));
  }
  if (!config.defences.dhcp_servers.length) dhcp.append(el("tr", {}, [el("td", { colspan: 4 }, [el("div", { class: "empty", text: "未配置" })])]));
  const arp = $("#arp-table").querySelector("tbody");
  clear(arp);
  for (const [index, entry] of config.defences.arp_entries.entries()) {
    arp.append(el("tr", {}, [
      el("td", { text: entry.name }),
      el("td", { class: "mono", text: entry.ip }),
      el("td", { class: "mono muted", text: entry.mac }),
      el("td", {}, [el("button", { class: "btn small danger", onclick: () => mutate(() => { config.defences.arp_entries.splice(index, 1); }) }, ["删除"])]),
    ]));
  }
  if (!config.defences.arp_entries.length) arp.append(el("tr", {}, [el("td", { colspan: 4 }, [el("div", { class: "empty", text: "未配置" })])]));
  const dhcpToggle = $("#dhcp-enabled");
  dhcpToggle.onchange = () => mutate(() => { config.defences.dhcp_enabled = dhcpToggle.checked; });
  dhcpToggle.checked = config.defences.dhcp_enabled;
  const arpToggle = $("#arp-enabled");
  arpToggle.onchange = () => mutate(() => { config.defences.arp_enabled = arpToggle.checked; });
  arpToggle.checked = config.defences.arp_enabled;
  const radio = config.radios[0] || {};
  const storm = $("#storm-rate");
  if (storm) {
    storm.value = config.defences.storm_rate_pps ?? 0;
    storm.onchange = () => mutate(() => { config.defences.storm_rate_pps = Number(storm.value); });
  }
  const keepalive = $("#keepalive");
  if (keepalive) {
    keepalive.value = config.defences.keepalive_seconds ?? 300;
    keepalive.onchange = () => mutate(() => { config.defences.keepalive_seconds = Number(keepalive.value); });
  }
}

function renderSystem() {
  const config = state.config;
  if (!config) return;
  const ac = $("#ac-form");
  clear(ac);
  ac.append(
    field("控制器名称", textInput(config.ac.name, (value) => mutate(() => { config.ac.name = value; }))),
    field("AC MAC", textInput(config.ac.mac, (value) => mutate(() => { config.ac.mac = value; }))),
    field("控制器地址（接管时与原 AC 相同）", textInput(config.ac.ipv4, (value) => mutate(() => { config.ac.ipv4 = value; }))),
    field("CAPWAP 端口", numberInput(config.ac.port, (value) => mutate(() => { config.ac.port = value; }), { min: 1024, max: 65535 })),
    field("管理页面端口", numberInput(config.ac.http_port, (value) => mutate(() => { config.ac.http_port = value; }), { min: 1, max: 65535 })),
    field("绑定网卡", textInput(config.ac.bind_device || "", (value) => mutate(() => { config.ac.bind_device = value || null; }), { placeholder: "例如 brac0，留空表示不绑定" })),
  );
  const auth = $("#auth-form");
  clear(auth);
  auth.append(
    field("管理员账号", textInput(config.ac.admin_user, (value) => mutate(() => { config.ac.admin_user = value; }))),
    field("管理员密码", textInput(config.ac.admin_password, (value) => mutate(() => { config.ac.admin_password = value; }), {secret: true})),
    field("AP 配置校验和", textInput(config.push.checksum, (value) => mutate(() => { config.push.checksum = value; }), { placeholder: "32 个十六进制字符" }), true),
  );
  const roam = $("#roam-form");
  clear(roam);
  roam.append(
    field("智能漫游", toggle(config.roam.enabled, (value) => mutate(() => { config.roam.enabled = value; }))),
    field("频段引导", toggle(config.roam.band_navigation, (value) => mutate(() => { config.roam.band_navigation = value; }))),
    field("2.4G 触发 (dBm)", numberInput(config.roam.band2_trigger_dbm, (value) => mutate(() => { config.roam.band2_trigger_dbm = value; }), { min: -95, max: 0 })),
    field("5G 触发 (dBm)", numberInput(config.roam.band5_trigger_dbm, (value) => mutate(() => { config.roam.band5_trigger_dbm = value; }), { min: -95, max: 0 })),
    field("802.11k", toggle(config.roam.feature_11k, (value) => mutate(() => { config.roam.feature_11k = value; }))),
    field("802.11v", toggle(config.roam.feature_11v, (value) => mutate(() => { config.roam.feature_11v = value; }))),
    field("802.11r", toggle(config.roam.feature_11r, (value) => mutate(() => { config.roam.feature_11r = value; }))),
    field("负载均衡", toggle(config.balance.enabled, (value) => mutate(() => { config.balance.enabled = value; }))),
    field("客户端门限", numberInput(config.balance.user_threshold, (value) => mutate(() => { config.balance.user_threshold = value; }), { min: 1, max: 200 })),
    field("可迁移信号下限 (dBm)", numberInput(config.balance.rssi_threshold_dbm, (value) => mutate(() => { config.balance.rssi_threshold_dbm = value; }), { min: -95, max: 0 })),
    field("黑名单时长 (分钟)", numberInput(config.roam.blacklist_minutes, (value) => mutate(() => { config.roam.blacklist_minutes = value; }), { min: 1, max: 60 })),
  );
  const led = $("#led-form");
  if (led) {
    clear(led);
    led.append(
      field("面板指示灯", toggle(config.led.enabled, (value) => mutate(() => { config.led.enabled = value; }))),
    );
  }
  const stats = $("#stats-form");
  if (stats) {
    clear(stats);
    if (!config.statistics) config.statistics = { enabled: true, interval_seconds: 120 };
    stats.append(
      field("上报统计", toggle(config.statistics.enabled, (value) => mutate(() => { config.statistics.enabled = value; }))),
      field("上报间隔 (秒)", numberInput(config.statistics.interval_seconds, (value) => mutate(() => { config.statistics.interval_seconds = value; }), { min: 5, max: 3600 })),
    );
  }
}

/* ---------- modals ---------- */

function openModal(title, builder, onOk) {
  $("#modal-title").textContent = title;
  const body = $("#modal-body");
  clear(body);
  builder(body);
  $("#modal-backdrop").classList.add("open");
  const close = () => $("#modal-backdrop").classList.remove("open");
  $("#modal-close").onclick = close;
  $("#modal-cancel").onclick = close;
  $("#modal-ok").onclick = () => { if (onOk() !== false) close(); };
}

function editService(service) {
  const draft = JSON.parse(JSON.stringify(service));
  openModal(service.ssid ? `编辑 ${service.ssid}` : "新增无线服务", (body) => {
    body.append(
      field("SSID", textInput(draft.ssid, (value) => { draft.ssid = value; }, { placeholder: "1-32 个字符" })),
      field("加密方式", selectInput(draft.security, [
        ["open", "开放"], ["wpa", "WPA/WPA2-PSK"], ["wpa2", "WPA2-PSK"],
        ["wpa3", "WPA2/WPA3-SAE"], ["enterprise", "WPA/WPA2-企业"],
      ], (value) => { draft.security = value; })),
      field("密钥", textInput(draft.psk, (value) => { draft.psk = value; }, { secret: true, placeholder: "8-63 个字符，开放网络留空" })),
      field("VLAN", numberInput(draft.vlan ?? 0, (value) => { draft.vlan = value ? value : null; }, { min: 0, max: 4094 })),
      field("2.4 GHz", toggle(draft.band_2g, (value) => { draft.band_2g = value; })),
      field("5 GHz", toggle(draft.band_5g, (value) => { draft.band_5g = value; })),
      field("隐藏 SSID", toggle(draft.hidden, (value) => { draft.hidden = value; })),
      field("客户端上限", numberInput(draft.client_limit, (value) => { draft.client_limit = value; }, { min: 0, max: 500 })),
      field("上行限速 (kbps)", numberInput(draft.limit_up_kbps, (value) => { draft.limit_up_kbps = value; }, { min: 0, max: 10000000, step: 100 })),
      field("下行限速 (kbps)", numberInput(draft.limit_down_kbps, (value) => { draft.limit_down_kbps = value; }, { min: 0, max: 10000000, step: 100 })),
      field("认证服务器地址", textInput(draft.radius.address, (value) => { draft.radius.address = value; }, { placeholder: "企业级认证时填写" })),
      field("共享密钥", textInput(draft.radius.secret, (value) => { draft.radius.secret = value; }, {secret: true})),
    );
  }, () => {
    mutate(() => {
      const index = state.config.services.findIndex((item) => item.id === draft.id);
      if (index >= 0) state.config.services[index] = draft;
      else state.config.services.push(draft);
    });
  });
}

function removeService(service) {
  if (!confirm(`删除无线服务 ${service.ssid}？`)) return;
  mutate(() => {
    for (const {policy} of [...state.config.groups, ...state.config.devices]) {
      if (policy.services) policy.services = policy.services.filter(id => id !== service.id);
    }
    state.config.services = state.config.services.filter((item) => item.id !== service.id);
  });
}

function editFreeAuth(row) {
  const draft = JSON.parse(JSON.stringify(row));
  openModal(row.name ? `编辑 ${row.name}` : "新增免认证策略", (body) => {
    body.append(
      field("名称", textInput(draft.name, (value) => { draft.name = value; })),
      field("匹配方式", selectInput(draft.match_type, [["quintuple", "五元组"], ["mac", "MAC"]], (value) => { draft.match_type = value; })),
      field("源地址/掩码", textInput(draft.src_ip_set, (value) => { draft.src_ip_set = value; }, { placeholder: "10.0.0.0/8，留空为任意" })),
      field("目的地址/掩码", textInput(draft.dst_ip_set, (value) => { draft.dst_ip_set = value; }, { placeholder: "192.168.1.0/24，留空为任意" })),
      field("源 MAC", textInput(draft.src_mac, (value) => { draft.src_mac = value; }, { placeholder: "MAC 方式时填写" })),
      field("源端口", textInput(draft.src_port, (value) => { draft.src_port = value; }, { placeholder: "例如 68-68" })),
      field("目的端口", textInput(draft.dst_port, (value) => { draft.dst_port = value; }, { placeholder: "例如 53-53" })),
      field("协议", selectInput(draft.protocol, [["udp", "UDP"], ["tcp", "TCP"]], (value) => { draft.protocol = value; })),
      field("启用", toggle(draft.enable, (value) => { draft.enable = value; })),
    );
  }, () => {
    if (!draft.name) { toast("策略需要名称", "error"); return false; }
    mutate(() => {
      const index = state.config.free_auth.findIndex((item) => item.name === row.name);
      if (index >= 0) state.config.free_auth[index] = draft;
      else state.config.free_auth.push(draft);
    });
  });
}

/* ---------- actions ---------- */

$("#save-btn").onclick = async () => {
  try {
    const snapshot = structuredClone(state.config);
    $("#save-btn").disabled = true;
    const result = await api.save(snapshot);
    snapshot.version = result.version;
    if (state.live) state.live.stored_version = result.version;
    if (snapshot.ac.admin_user !== state.saved.ac.admin_user || snapshot.ac.admin_password !== state.saved.ac.admin_password) {
      setCredentials(encodeLogin(snapshot.ac.admin_user, snapshot.ac.admin_password));
      subscribe();
    }
    state.config.version = result.version;
    state.saved = snapshot;
    mutate(() => {});
    toast("配置已保存，点击下发同步到接入点", "ok");
  } catch (error) {
    toast(error.message, "error");
  } finally {
    $("#save-btn").disabled = false;
  }
};

$("#apply-btn").onclick = async () => {
  try {
    if (state.dirty) return;
    await api.apply();
    toast("配置已排队，请查看接入点进度", "ok");
  } catch (error) {
    toast(error.message, "error");
  }
};

$("#reload-btn").onclick = async () => {
  if (state.dirty && !confirm("丢弃未保存的修改？")) return;
  await boot();
  toast("已还原为已保存的配置");
};

$("#add-service").onclick = () => {
  const draft = {
    id: Array.from({length:255}, (_,i)=>i+1).find(id=>!state.config.services.some(s=>s.id===id) && !state.saved.services.some(s=>s.id===id)),
    ssid: "", enabled: true, hidden: false, band_2g: true, band_5g: true,
    security: "wpa2", psk: "", radius: { address: "", port: 1812, accounting_port: 0, secret: "" },
    vlan: null, client_limit: 0, limit_up_kbps: 0, limit_down_kbps: 0,
  };
  editService(draft);
};

$("#add-freeauth").onclick = () => editFreeAuth({
  name: "", match_type: "quintuple", src_ip_set: "", dst_ip_set: "", src_mac: "",
  src_port: "", dst_port: "", protocol: "udp", enable: true,
});

$("#add-dhcp").onclick = () => {
  const name = prompt("名称");
  if (!name) return;
  const address = prompt("服务器地址（IP 或 MAC）");
  if (!address) return;
  mutate(() => {
    state.config.defences.dhcp_servers.push({
      name, address, kind: address.includes(":") || address.includes("-") ? "mac" : "ip",
    });
  });
};

$("#add-arp").onclick = () => {
  const name = prompt("名称");
  if (!name) return;
  const ip = prompt("IP 地址");
  if (!ip) return;
  const mac = prompt("MAC 地址");
  if (!mac) return;
  mutate(() => { state.config.defences.arp_entries.push({ name, ip, mac }); });
};

$("#restart-engine").onclick = async () => {
  try {
    await api.restart();
    toast("协议引擎正在重启");
  } catch (error) {
    toast(error.message, "error");
  }
};

$("#download-config").onclick = () => {
  const blob = new Blob([JSON.stringify(state.config, null, 2)], { type: "application/json" });
  const link = el("a", { href: URL.createObjectURL(blob), download: "openac-config.json" });
  document.body.append(link);
  link.click();
  link.remove();
};

$("#log-clear").onclick = () => {
  state.clearedAt = state.live?.log[0]?.at || 0;
  renderLog();
};

window.addEventListener("beforeunload", (event) => {
  if (state.dirty) { event.preventDefault(); event.returnValue = ""; }
});

if (credentials()) boot(); else showLogin();
