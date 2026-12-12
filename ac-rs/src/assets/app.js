/* OpenAC console: no framework, no build step. The page edits one draft of the
   saved configuration and renders the controller's live snapshot separately.
   One navigation table drives the sidebar, tabs, titles and URL hash. */

const state = {
  config: null,
  saved: null,
  live: null,
  view: "overview",
  dirty: false,
  scopes: new Set(),
  saving: false,
  confirmedScope: false,
  lastSavePush: true,
  wire: null,
  wireAt: 0,
  historyFallback: false,
  historyCursors: [0],
  historyQuery: null,
  previousSummary: null,
};

const VIEWS = {
  overview: { root: "status", label: "运行状态", sub: "接入点、无线终端与配置进度", editable: false },
  clients: { root: "status", label: "客户端状态", sub: "来自 AP 的关联和客户端统计上报", editable: false },
  apstatus: { root: "status", label: "AP 状态", sub: "只读查看接入点和配置结果", editable: false },
  aps: { root: "ap", label: "AP 列表", sub: "分配分组、无线服务和射频参数", editable: true },
  profiles: { root: "ap", label: "分组与策略", sub: "单台优先，其次分组，最后全局", editable: true },
  batch: { root: "ap", label: "批量配置", sub: "为多台 AP 分配分组、别名和无线服务", editable: true },
  roam: { root: "ap", label: "智能漫游与负载均衡", sub: "802.11k/v/r、漫游阈值和控制器侧均衡", editable: true },
  radios: { root: "radio", label: "射频设置", sub: "全局信道、功率和接入信号阈值", editable: true },
  reports: { root: "radio", label: "射频状态", sub: "按 AP 核对目标值和上报值", editable: false },
  rates: { root: "radio", label: "高级速率设置", sub: "实验功能，默认沿用原厂速率模板", editable: true },
  services: { root: "wlan", label: "服务列表", sub: "一个 SSID 就是一条服务", editable: true },
  freeauth: { root: "auth", label: "免认证策略", sub: "放行指定流量或终端 MAC", editable: true },
  defences: { root: "security", label: "安全防护", sub: "DHCP、ARP、广播风暴抑制和客户端保活", editable: true },
  system: { root: "tools", label: "系统信息", sub: "版本、管理账号、控制器设置和统计上报", editable: true },
  backup: { root: "tools", label: "备份与恢复", sub: "恢复上次无线设置或导出配置", editable: false },
  logs: { root: "tools", label: "系统日志", sub: "查询终端事件和系统记录", editable: false },
  diagnostics: { root: "tools", label: "报文诊断", sub: "查看收发的报文类型和脱敏样本", editable: false },
  maintenance: { root: "tools", label: "维护", sub: "协议引擎、指示灯和下发参数", editable: true },
};

const ROOTS = [
  ["status", "系统状态", "i-grid"],
  ["ap", "AP 管理", "i-router"],
  ["radio", "射频管理", "i-signal"],
  ["wlan", "无线服务", "i-wifi"],
  ["auth", "认证管理", "i-key"],
  ["security", "安全管理", "i-shield"],
  ["tools", "系统工具", "i-cog"],
];

const SCOPE_LABELS = {
  services: "无线服务",
  radios: "射频设置",
  rates: "速率设置",
  manage_rates: "速率下发开关",
  roam: "漫游参数",
  manage_roam: "漫游下发开关",
  balance: "负载均衡",
  groups: "分组策略",
  devices: "单台 AP 策略",
  free_auth: "免认证策略",
  manage_free_auth: "免认证下发开关",
  defences: "安全防护",
  manage_defences: "防护下发开关",
  statistics: "统计上报",
  led: "指示灯",
  ac: "控制器与管理账号",
  push: "下发策略",
};

const VIEW_SCOPES = {
  overview: [],
  clients: [],
  apstatus: [],
  aps: ["devices"],
  profiles: ["groups", "devices"],
  batch: ["devices"],
  roam: ["roam", "manage_roam", "balance"],
  radios: ["radios"],
  reports: [],
  rates: ["rates", "manage_rates"],
  services: ["services", "groups", "devices"],
  freeauth: ["free_auth", "manage_free_auth"],
  defences: ["defences", "manage_defences"],
  system: ["ac", "statistics"],
  backup: [],
  logs: [],
  diagnostics: [],
  maintenance: ["led", "push"],
};

/* ---------- tiny DOM helpers ---------- */

function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key === "html") node.innerHTML = value;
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
function clone(value) { return value === undefined ? undefined : JSON.parse(JSON.stringify(value)); }
const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];

/* ---------- api ---------- */

function encodeLogin(user, password) {
  return btoa(String.fromCharCode(...new TextEncoder().encode(user + ":" + password)));
}
function credentials() { return sessionStorage.getItem("openac_auth") || ""; }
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
    const error = new Error("需要登录");
    error.status = 401;
    throw error;
  }
  const text = await response.text();
  let payload = {};
  try { payload = text ? JSON.parse(text) : {}; } catch (_) { payload = { error: text }; }
  if (!response.ok) {
    const error = new Error(payload.error || `请求失败 (${response.status})`);
    error.status = response.status;
    error.payload = payload;
    throw error;
  }
  return payload;
}

const api = {
  status: () => request("GET", "/api/status"),
  config: () => request("GET", "/api/config"),
  saveAndApply: (config) => request("POST", "/api/config/apply", config),
  applySaved: (push = true) => request("POST", "/api/apply", { version: state.saved.version, push }),
  previous: () => request("GET", "/api/config/previous"),
  retry: (ap) => request("POST", "/api/aps/retry", { mac: ap.mac, version: ap.target_version, retry_id: ap.retry_id }),
  restart: () => request("POST", "/api/engine/restart"),
  kick: (mac) => request("POST", `/api/clients/${mac}/kick`),
  wire: () => request("GET", "/api/wire"),
  log: (limit = 200) => request("GET", `/api/log?limit=${limit}`),
};

/* ---------- toasts, login and modals ---------- */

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
    setCredentials(encodeLogin(user.value, pass.value));
    api.status().then(() => { $("#login").remove(); boot(); })
      .catch((error) => { const hint = $("#login .login-error"); if (hint) hint.textContent = error.message; });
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

function closeModal() { $("#modal-backdrop").classList.remove("open"); }

function openModal(title, builder, onOk, okText = "加入待保存更改") {
  $("#modal-ok").hidden = false;
  $("#modal-cancel").hidden = false;
  $("#modal-ok").disabled = false;
  $("#modal-ok").textContent = okText;
  $("#modal-title").textContent = title;
  const body = $("#modal-body");
  clear(body);
  builder(body);
  $("#modal-backdrop").classList.add("open");
  $("#modal-close").onclick = closeModal;
  $("#modal-cancel").onclick = closeModal;
  $("#modal-ok").onclick = () => { if (onOk() !== false) closeModal(); };
}

function choiceModal(title, message, actions) {
  $("#modal-ok").hidden = true;
  $("#modal-cancel").hidden = true;
  $("#modal-title").textContent = title;
  const body = $("#modal-body");
  clear(body);
  body.append(el("p", { class: "wide", text: message }));
  const row = el("div", { class: "wide row end" });
  for (const action of actions) {
    row.append(el("button", {
      class: `btn ${action.class || ""}`,
      text: action.text,
      onclick: () => { closeModal(); if (action.action) action.action(); },
    }));
  }
  body.append(row);
  $("#modal-backdrop").classList.add("open");
  $("#modal-close").onclick = closeModal;
}

function confirmChoice(title, message, confirmText, onConfirm, danger = false) {
  choiceModal(title, message, [
    { text: "取消", class: "ghost" },
    { text: confirmText, class: danger ? "danger" : "primary", action: onConfirm },
  ]);
}

/* ---------- form controls ---------- */

function field(label, input, wide = false) {
  return el("label", { class: wide ? "wide" : "" }, [label, input]);
}

function textInput(value, onChange, options = {}) {
  const input = el("input", {
    type: options.secret ? "password" : "text",
    value: value ?? "",
    placeholder: options.placeholder || null,
    autocomplete: options.secret ? "new-password" : null,
  });
  input.addEventListener("change", () => onChange(input.value));
  return input;
}

function numberInput(value, onChange, options = {}) {
  const input = el("input", {
    type: "number",
    value: value ?? 0,
    min: options.min ?? null,
    max: options.max ?? null,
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

function readOnlyNote(text) {
  return el("div", { class: "read-only", text, title: text });
}

function managedSelect(key, help) {
  const active = !!state.config[key];
  const box = el("div", { class: "managed-choice" });
  box.append(
    selectInput(active ? "custom" : "default", [["default", "使用默认参数"], ["custom", "使用自定义参数"]],
      (value) => mutate((config) => { config[key] = value === "custom"; }, true)),
    el("span", { class: "hint", text: active ? help.custom : help.default }),
  );
  return box;
}

/* ---------- navigation ---------- */

function buildNavigation() {
  const nav = $("#nav");
  clear(nav);
  for (const [root, label, icon] of ROOTS) {
    const first = Object.keys(VIEWS).find((key) => VIEWS[key].root === root) || "overview";
    nav.append(el("button", {
      class: "nav-item", "data-view": root,
      onclick: () => navigate(first),
    }, [el("i", { class: icon }), label]));
  }
}

function navigate(view, options = {}) {
  if (!VIEWS[view]) view = "overview";
  if (!options.force && state.view !== view && state.dirty) {
    askNavigation(view);
    return;
  }
  state.view = view;
  if (options.push !== false && location.hash !== `#/${view}`) {
    history.pushState(null, "", `#/${view}`);
  }
  renderNavigation();
  renderView(view);
  renderActionBar();
  if (view === "logs") loadHistory();
}

function askNavigation(target) {
  choiceModal("有未保存的修改", "离开当前页面不会自动保存。请选择如何处理这些修改。", [
    { text: "继续编辑", class: "ghost" },
    { text: "放弃修改并离开", class: "danger", action: () => { revertAll(); navigate(target, { force: true }); } },
    { text: "保存并应用", class: "primary", action: async () => { if (await saveAndApply()) navigate(target, { force: true }); } },
  ]);
}

function renderNavigation() {
  const view = VIEWS[state.view];
  for (const button of $$(".nav-item")) {
    button.classList.toggle("active", button.dataset.view === view.root);
  }
  $("#page-title").textContent = view.label;
  $("#page-sub").textContent = view.sub;
  document.title = `OpenAC · ${view.label}`;
  const tabs = $("#subnav");
  clear(tabs);
  const keys = Object.keys(VIEWS).filter((key) => VIEWS[key].root === view.root);
  if (keys.length > 1) {
    for (const key of keys) {
      tabs.append(el("button", {
        "data-view": key,
        "aria-pressed": String(key === state.view),
        text: VIEWS[key].label,
        onclick: () => navigate(key),
      }));
    }
  }
  $$(".view").forEach((section) => section.classList.toggle("active", section.dataset.view === state.view));
}

function parseHash() {
  const match = location.hash.match(/^#\/?([a-z0-9-]+)$/i);
  return match && VIEWS[match[1]] ? match[1] : "overview";
}

/* ---------- draft, scopes and save ---------- */

function cleanConfig(config) {
  const copy = clone(config);
  delete copy.version;
  delete copy.retired;
  return copy;
}

function recomputeDirty() {
  if (!state.config || !state.saved) { state.dirty = false; state.scopes = new Set(); return; }
  const current = cleanConfig(state.config);
  const saved = cleanConfig(state.saved);
  const keys = new Set([...Object.keys(current), ...Object.keys(saved)]);
  const changed = new Set();
  for (const key of keys) {
    if (JSON.stringify(current[key]) !== JSON.stringify(saved[key])) changed.add(key);
  }
  state.scopes = changed;
  state.dirty = changed.size > 0;
}

function mutate(fn, rerender = false) {
  fn(state.config);
  recomputeDirty();
  updateStatusChip();
  renderActionBar();
  updateIssueChip();
  if (rerender) renderView(state.view);
  else renderLiveOnly();
}

function revertScopes(scopes) {
  const related = new Set();
  for (const scope of scopes) {
    related.add(scope);
    if (scope === "services") { related.add("groups"); related.add("devices"); }
    if (scope === "groups") related.add("devices");
  }
  for (const key of related) {
    if (Object.prototype.hasOwnProperty.call(state.saved, key)) state.config[key] = clone(state.saved[key]);
    else delete state.config[key];
  }
  state.config.version = state.saved.version;
  recomputeDirty();
  renderAll();
}

function revertAll() {
  state.config = clone(state.saved);
  recomputeDirty();
  renderAll();
}

function renderActionBar() {
  const editable = !!VIEWS[state.view]?.editable;
  const bar = $("#action-bar");
  bar.hidden = !(editable && state.dirty) || state.saving;
  $("#save-btn").disabled = state.saving;
  $("#cancel-btn").disabled = state.saving;
  const retry = $("#retry-apply-btn");
  retry.hidden = !(state.live?.pending_apply && !state.dirty && ["aps", "system", "maintenance"].includes(state.view));
  retry.disabled = state.saving;
}

function scopeText(scopes) {
  return scopes.map((key) => SCOPE_LABELS[key] || key).join("、");
}

async function saveAndApply() {
  if (state.saving) return false;
  if (!state.dirty) {
    if (state.live?.pending_apply) return await retryApply();
    toast("没有需要保存的修改");
    return false;
  }
  const scopes = [...state.scopes];
  if (scopes.length > 1 && !state.confirmedScope) {
    choiceModal(
      "确认修改范围",
      `本次会一起保存：${scopeText(scopes)}。这些修改将作为一个事务校验并提交。`,
      [
        { text: "返回检查", class: "ghost" },
        { text: "确认并保存", class: "primary", action: () => { state.confirmedScope = true; saveAndApply(); } },
      ],
    );
    return false;
  }
  state.confirmedScope = false;
  state.saving = true;
  renderActionBar();
  updateStatusChip();
  const snapshot = clone(state.config);
  try {
    const result = await api.saveAndApply(snapshot);
    if (!result.changed) {
      state.saved.version = result.version;
      state.config.version = result.version;
      recomputeDirty();
      toast("没有需要保存的修改");
      return true;
    }
    const credentialsChanged = snapshot.ac.admin_user !== state.saved.ac.admin_user
      || snapshot.ac.admin_password !== state.saved.ac.admin_password;
    snapshot.version = result.version;
    state.config.version = result.version;
    state.saved = clone(snapshot);
    state.lastSavePush = !!(result.push || result.pending_wire);
    recomputeDirty();
    if (credentialsChanged) {
      setCredentials(encodeLogin(snapshot.ac.admin_user, snapshot.ac.admin_password));
      subscribe();
    }
    if (result.applied) {
      toast(result.push
        ? "已保存并提交，等待 AP 应答"
        : result.pending_wire
          ? "已保存；引擎将补发未完成的无线修改"
          : "已保存；仅管理设置变化，无需重新下发 AP", "ok");
    } else {
      toast(`已保存，应用失败：${result.error || "协议引擎忙"}。可点击“重试应用”。`, "error");
    }
    hideConflict();
    renderAll();
    return true;
  } catch (error) {
    if (error.status === 409) showConflict(error.message);
    else toast(error.message, "error");
    return false;
  } finally {
    state.saving = false;
    renderActionBar();
    updateStatusChip();
  }
}

async function retryApply() {
  if (state.saving) return false;
  state.saving = true;
  renderActionBar();
  try {
    await api.applySaved(state.lastSavePush);
    toast(state.lastSavePush ? "已重新提交保存的配置，等待 AP 应答" : "已把管理设置交给协议引擎", "ok");
    return true;
  } catch (error) {
    toast(error.message, "error");
    return false;
  } finally {
    state.saving = false;
    renderActionBar();
    updateStatusChip();
  }
}

function showConflict(message) {
  const banner = $("#conflict-banner");
  banner.hidden = false;
  clear(banner);
  banner.append(
    el("span", { text: message || "配置已在其他页面更新。你的修改仍保留在浏览器中。" }),
    el("button", { class: "link", text: "重新加载服务器版本", onclick: () => reloadServer() }),
  );
}
function hideConflict() { $("#conflict-banner").hidden = true; }
async function reloadServer() {
  if (state.dirty) {
    choiceModal("重新加载", "服务器上的配置已更新。重新加载会丢弃当前草稿。", [
      { text: "保留我的修改", class: "ghost" },
      { text: "丢弃草稿并重新加载", class: "danger", action: () => { state.dirty = false; boot(); } },
    ]);
    return;
  }
  await boot();
}

/* ---------- live status ---------- */

function duration(seconds) {
  if (seconds < 60) return `${seconds} 秒`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} 分钟`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} 小时`;
  return `${Math.floor(seconds / 86400)} 天`;
}
function elapsed(since) { return since ? Math.max(0, Math.floor(Date.now() / 1000 - since)) : 0; }
function clock(seconds) {
  const date = new Date(seconds * 1000);
  return `${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}:${String(date.getSeconds()).padStart(2, "0")}`;
}
function mbps(kbps) { return kbps >= 1000 ? `${(kbps / 1000).toFixed(1)} Mbps` : `${kbps} kbps`; }
function stateName(value) {
  return ({ discovering: "发现中", joined: "已加入", configuring: "配置中", configured: "已配置", running: "运行中", run: "运行中", offline: "离线" })[value] || value || "未知";
}

function phaseName(value) {
  return ({ demo: "演示", test: "测试模式", stopped: "已停止", listening: "监听中", error: "错误" })[value] || value || "未知";
}
function pushLabel(ap) {
  if (ap.state === "offline") return "离线待同步";
  const label = {
    pushing: "等待 AP 应答",
    confirmed: "AP 已应答",
    verified: "上报一致",
    mismatch: "上报不一致",
    paused: "部分失败",
    failed: "部分失败",
  }[ap.push_state] || "等待下发";
  if (ap.push_state === "pushing" && ap.push_total) return `${label} ${ap.push_done}/${ap.push_total}`;
  return label;
}

function onlineAps() { return (state.live?.aps || []).filter((ap) => ap.state === "running" || ap.state === "run"); }

function updateStatusChip() {
  const chip = $("#status-chip");
  if (!chip) return;
  if (state.saving) { chip.textContent = "正在应用…"; chip.className = "chip warn"; return; }
  if (state.dirty) { chip.textContent = "未保存的修改"; chip.className = "chip warn"; return; }
  const live = state.live;
  if (!live) { chip.textContent = "正在加载"; chip.className = "chip muted"; return; }
  if (live.pending_apply) { chip.textContent = "已保存，等待应用"; chip.className = "chip warn"; return; }
  const aps = live.aps || [];
  const online = onlineAps();
  const version = state.saved?.version;
  const confirmed = online.filter((ap) => ap.confirmed_version === version && ["confirmed", "verified"].includes(ap.push_state)).length;
  const verified = online.filter((ap) => ap.push_state === "verified").length;
  const mismatch = online.filter((ap) => ap.push_state === "mismatch").length;
  const failed = online.filter((ap) => ["paused", "failed"].includes(ap.push_state)).length;
  const pushing = online.filter((ap) => ap.push_state === "pushing").length;
  const offline = aps.filter((ap) => ap.state === "offline").length;
  if (!aps.length) { chip.textContent = "等待 AP 上线"; chip.className = "chip warn"; return; }
  if (!online.length) { chip.textContent = `等待 AP 上线 · ${offline} 台离线`; chip.className = "chip warn"; return; }
  if (mismatch) { chip.textContent = `上报不一致 · ${mismatch} 台`; chip.className = "chip warn"; return; }
  if (failed) { chip.textContent = `部分失败 · ${failed} 台`; chip.className = "chip warn"; return; }
  if (verified === online.length && !pushing) {
    chip.textContent = `上报一致 ${verified}/${online.length}${offline ? ` · ${offline} 台离线` : ""}`;
    chip.className = "chip ok";
    return;
  }
  if (confirmed === online.length && !pushing) {
    chip.textContent = `AP 已应答 ${confirmed}/${online.length}${offline ? ` · ${offline} 台离线` : ""}`;
    chip.className = "chip ok";
    return;
  }
  chip.textContent = `已提交，等待 AP 应答 ${confirmed}/${online.length}${offline ? ` · ${offline} 台离线` : ""}`;
  chip.className = "chip warn";
}

function issuesList() {
  const live = state.live;
  if (!live) return [];
  const issues = [];
  const aps = live.aps || [];
  const online = onlineAps();
  const mismatch = online.filter((ap) => ap.push_state === "mismatch");
  const failed = online.filter((ap) => ["paused", "failed"].includes(ap.push_state));
  const pushing = online.filter((ap) => ap.push_state === "pushing");
  const offline = aps.filter((ap) => ap.state === "offline");
  if (mismatch.length) issues.push({ text: `${mismatch.length} 台 AP 上报的 SSID 与目标不一致`, view: "aps" });
  if (failed.length) issues.push({ text: `${failed.length} 台 AP 的配置下发失败，可重试失败步骤`, view: "aps" });
  if (pushing.length) issues.push({ text: `${pushing.length} 台 AP 正在等待应答`, view: "aps" });
  if (offline.length) issues.push({ text: `${offline.length} 台 AP 离线，将在重新加入后同步`, view: "aps" });
  if (live.pending_apply) issues.push({ text: "配置已保存但尚未提交给协议引擎", view: "maintenance" });
  for (const problem of live.problems || []) issues.push({ text: `配置校验：${problem}`, view: "system" });
  return issues;
}

function updateIssueChip() {
  const chip = $("#issue-chip");
  const issues = issuesList();
  chip.hidden = !issues.length;
  if (issues.length) {
    chip.textContent = `${issues.length} 项待处理`;
    chip.onclick = () => navigate(issues[0].view);
  }
}

function renderLiveOnly() {
  const live = state.live;
  if (!live) return;
  const engine = live.engine || { phase: "stopped", running: false };
  $("#engine-pill").className = "engine-pill " + (engine.running ? "ok" : engine.phase === "error" ? "warn" : "");
  $("#engine-text").textContent = engine.running ? `引擎 ${phaseName(engine.phase)} · ${(live.aps || []).length} AP` : `引擎 ${phaseName(engine.phase)}`;
  const build = live.build || {};
  $("#build-info").textContent = build.release ? `OpenAC ${build.release} · ${build.sha || ""}` : "OpenAC";
  const notice = $("#notice");
  const identityProblem = engine.message && /证书|私钥|no private key|identity/i.test(engine.message);
  notice.hidden = !identityProblem;
  notice.textContent = identityProblem ? "DTLS 身份未就绪，请检查证书和私钥路径。" : "";
  updateStatusChip();
  updateIssueChip();
  renderActionBar();
  if (state.view === "overview") renderOverviewLive();
  if (state.view === "clients") renderClients();
  if (state.view === "apstatus") renderApStatus();
  if (state.view === "aps") renderApsTable();
  if (state.view === "reports") renderReports();
  if (state.view === "maintenance") renderEngineKv();
  if (state.view === "system") renderSystemInfo();
  if (state.view === "diagnostics") updateWireHint();
}

let liveTimer = null;
function scheduleLive() {
  if (liveTimer) return;
  liveTimer = setTimeout(() => { liveTimer = null; renderLiveOnly(); }, 400);
}

async function subscribe() {
  window.__events?.abort();
  const controller = new AbortController();
  window.__events = controller;
  try {
    const response = await fetch("/api/events", {
      signal: controller.signal,
      headers: { Authorization: "Basic " + credentials() },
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
        const update = JSON.parse(frame.slice(6));
        state.live = { ...state.live, ...update };
        if (update.stored_version && state.saved && update.stored_version > state.saved.version && !state.saving) {
          showConflict("其他页面已保存了更新的配置。你的修改仍保留在此页面。");
        }
        scheduleLive();
      }
    }
  } catch (_) {
    if (controller.signal.aborted) return;
  }
  if (controller !== window.__events) return;
  $("#engine-pill").className = "engine-pill warn";
  $("#engine-text").textContent = "连接中断，正在重连";
  setTimeout(() => { if (controller === window.__events && credentials()) subscribe(); }, 2000);
}

async function refresh() {
  try {
    const status = await api.status();
    state.live = status;
    if (status.stored_version > (state.saved?.version || 0) && !state.saving) {
      showConflict("其他页面已保存了更新的配置。");
    }
    renderLiveOnly();
  } catch (error) {
    if (error.status !== 401) toast(error.message, "error");
  }
}

/* ---------- planned values shared by every page ---------- */

function planFor(mac) {
  const config = state.config;
  const plan = { radios: clone(config.radios), services: null };
  const device = config.devices.find((item) => item.mac === mac);
  if (!device) return plan;
  const group = config.groups.find((item) => item.name === device.group);
  for (const policy of [group?.policy, device.policy]) {
    if (!policy) continue;
    if (policy.services != null) plan.services = [...policy.services];
    for (const tuning of policy.radios || []) {
      const radio = plan.radios.find((item) => item.id === tuning.id);
      if (!radio) continue;
      if (tuning.channel != null) radio.channel = tuning.channel;
      if (tuning.tx_power_dbm != null) radio.tx_power_dbm = tuning.tx_power_dbm;
      if (tuning.width != null) radio.width = tuning.width;
    }
  }
  return plan;
}

function radioSource(mac, radioId, field) {
  const device = state.config.devices.find((item) => item.mac === mac);
  const group = state.config.groups.find((item) => item.name === device?.group);
  if (device?.policy.radios.find((item) => item.id === radioId)?.[field] != null) return "单台";
  if (group?.policy.radios.find((item) => item.id === radioId)?.[field] != null) return "分组";
  return "全局";
}

function serviceSource(mac) {
  const device = state.config.devices.find((item) => item.mac === mac);
  const group = state.config.groups.find((item) => item.name === device?.group);
  if (device?.policy.services != null) return "单台";
  if (group?.policy.services != null) return "分组";
  return "全局";
}

function effectiveServices(mac) {
  const plan = planFor(mac);
  return state.config.services.filter((service) => service.enabled
    && (!plan.services || plan.services.includes(service.id))
    && plan.radios.some((radio) => radio.enabled
      && ((radio.band === "5g" && service.band_5g) || (radio.band !== "5g" && service.band_2g))));
}

function apTitle(ap, fallback) {
  const named = deviceFor(ap.mac)?.name || ap.name;
  const trimmed = typeof named === "string" ? named.trim() : "";
  if (trimmed && trimmed.toLowerCase() !== String(ap.mac || "").toLowerCase()) return trimmed;
  return ap.model || fallback;
}
function apLabel(ap) { return apTitle(ap, ap.mac); }
function apCardName(ap) { return apTitle(ap, "接入点"); }
function deviceFor(mac) { return state.config.devices.find((item) => item.mac === mac); }

function serviceScope(service) {
  const macs = new Set([...state.config.devices.map((item) => item.mac), ...(state.live?.aps || []).map((ap) => ap.mac)]);
  const aps = [];
  const groups = new Set();
  for (const mac of macs) {
    const plan = planFor(mac);
    if (plan.services && !plan.services.includes(service.id)) continue;
    aps.push(mac);
    const group = deviceFor(mac)?.group;
    if (group) groups.add(group);
  }
  return { aps, groups: [...groups] };
}

/* ---------- overview ---------- */

function card(label, value, hint) {
  return el("div", { class: "card" }, [
    el("div", { class: "label", text: label }),
    el("div", { class: "value" }, [value, hint ? el("small", { text: hint }) : null]),
  ]);
}

function renderOverview() {
  renderOverviewLive();
}

function renderOverviewLive() {
  const live = state.live;
  const cards = $("#stat-cards");
  if (!live || !cards) return;
  const aps = live.aps || [];
  const online = onlineAps();
  const clients = live.clients || [];
  const weak = clients.filter((client) => client.rssi < -75).length;
  const issues = issuesList();
  clear(cards);
  cards.append(
    card("在线接入点", `${online.length}`, `共 ${aps.length} 台`),
    card("在线客户端", `${clients.length}`, clients.length ? "来自 AP 上报" : "暂无"),
    card("弱信号终端", String(weak), "低于 −75 dBm"),
    card("配置异常", String(issues.filter((issue) => issue.view === "aps").length), "离线、失败或上报不一致"),
    card("运行时间", duration(live.uptime || 0), `事件 ${live.log_count ?? 0} 条`),
  );
  const panel = $("#overview-issues");
  panel.hidden = !issues.length;
  clear(panel);
  if (issues.length) {
    panel.append(el("div", { class: "panel-head" }, [el("h2", { text: "待处理" }), el("span", { class: "hint", text: `${issues.length} 项` })]));
    const list = el("div", { class: "issue-list" });
    for (const issue of issues) {
      list.append(el("div", { class: "issue-row" }, [
        el("span", { text: issue.text }),
        el("button", { class: "link", text: "处理 ›", onclick: () => navigate(issue.view) }),
      ]));
    }
    panel.append(list);
  }
  $("#ap-hint").textContent = `${online.length} / ${aps.length} 在线`;
  renderMap();
  renderApCards();
}

$("#band-filter").addEventListener("change", renderMap);
function renderMap() {
  const map = $("#map");
  if (!map) return;
  const band = $("#band-filter").value;
  const aps = onlineAps();
  if (!aps.length) {
    map.replaceChildren(el("div", { class: "waiting" }, [
      el("i", { class: "i-wifi" }),
      el("strong", { text: "等待接入点上线" }),
      el("button", { class: "link", text: "查看协议引擎 ›", onclick: () => navigate("maintenance") }),
    ]));
    return;
  }
  const colors = { "2.4G": "#2879cf", "5G": "#ef8541" };
  const clients = state.live?.clients || [];
  const nodes = aps.map((ap) => {
    const members = clients.filter((client) => client.ap_mac === ap.mac && (!band || client.band === band));
    const orbit = el("div", { class: "orbit" });
    const rings = [0, 0, 0];
    for (const client of members) {
      const ring = client.rssi < -75 ? 2 : client.rssi < -60 ? 1 : 0;
      const angle = rings[ring]++ * 2.39996 + ring;
      const radius = [25, 35, 45][ring];
      const dot = el("span", { class: "station", title: `${client.mac} · ${client.band || "未知"} · ${client.rssi} dBm` });
      dot.style.background = colors[client.band] || "#8090a3";
      dot.style.left = `${50 + radius * Math.cos(angle)}%`;
      dot.style.top = `${50 + radius * Math.sin(angle)}%`;
      orbit.append(dot);
    }
    orbit.append(el("div", { class: "hub" }, [el("strong", { text: String(members.length) }), "终端"]));
    return el("div", { class: "cluster" }, [orbit, el("strong", { text: apLabel(ap) })]);
  });
  map.replaceChildren(...nodes);
}

function renderApCards() {
  const grid = $("#ap-list");
  if (!grid) return;
  const aps = state.live?.aps || [];
  clear(grid);
  if (!aps.length) {
    grid.append(el("div", { class: "empty", text: "还没有 AP 加入。AP 与控制器同网段时会自动发现。" }));
    return;
  }
  for (const ap of aps) {
    const radios = (ap.radios || []).map((radio) => el("div", { class: "band-row" }, [
      el("span", { class: "muted", text: `${radio.band} CH ${radio.channel}` }),
      el("span", { text: radio.power_dbm ? `${radio.power_dbm} dBm` : "—" }),
      el("span", { text: `${radio.clients} 客户端` }),
    ]));
    const cardName = apCardName(ap);
    grid.append(el("div", { class: "ap-card" }, [
      el("header", {}, [
        el("div", {}, [
          el("div", { text: cardName }),
          cardName !== ap.mac ? el("div", { class: "mac", text: ap.mac }) : null,
        ]),
        el("span", { class: `state ${ap.state}`, text: stateName(ap.state) }),
      ]),
      el("div", { class: "band-row" }, [
        el("span", { class: "muted", text: ap.ip || "未分配地址" }),
        el("span", { class: "muted", text: pushLabel(ap) }),
      ]),
      ...(radios.length ? radios : [el("div", { class: "muted", text: "等待射频上报" })]),
    ]));
  }
}

/* ---------- clients and AP tables ---------- */

$("#client-filter").addEventListener("change", renderClients);
function renderClients() {
  const table = $("#clients-table")?.querySelector("tbody");
  if (!table) return;
  const filter = $("#client-filter").value;
  const clients = (state.live?.clients || []).filter((client) => filter === "weak" ? client.rssi < -75
    : filter === "roamed" ? client.roams > 0 : !filter || client.band === filter);
  clear(table);
  if (!clients.length) table.append(el("tr", {}, [el("td", { colspan: 10 }, [el("div", { class: "empty", text: "暂无在线客户端" })])]));
  for (const client of clients) {
    const strength = Math.max(0, Math.min(100, (client.rssi + 95) * 2));
    table.append(el("tr", {}, [
      el("td", { class: "mono", text: client.mac }),
      el("td", { text: client.ip || "—" }),
      el("td", { text: client.ssid_inferred ? `${client.ssid}（推断）` : client.ssid || "—", title: "仅当所属 AP 在该频段近期上报唯一 SSID 时推断" }),
      el("td", { class: "mono muted", text: client.ap_mac || "—" }),
      el("td", { text: client.band || "—" }),
      el("td", {}, [el("span", { class: "signal" }, [
        el("span", { class: "bar" }, [el("span", { style: `width:${strength}%` })]),
        el("span", { text: `${client.rssi} dBm` }),
      ])]),
      el("td", { class: "num" }, [client.rate_kbps
        ? el("span", { text: mbps(client.rate_kbps), title: "私有 82 上报的协商速率" })
        : el("span", { class: "muted", text: "—", title: "暂无协商速率上报" })]),
      el("td", { text: client.roams }),
      el("td", { class: "muted", text: duration(elapsed(client.online_s)) }),
      el("td", {}, [
        el("button", { class: "btn small ghost", text: "历史", title: "在系统日志中按 MAC 查询", onclick: () => openClientHistory(client.mac) }),
        el("button", { class: "btn small ghost", text: "踢下线", title: "让这台终端重新关联", onclick: () => kick(client.mac) }),
      ]),
    ]));
  }
  const hint = $("#clients-hint");
  if (hint) hint.textContent = `${clients.length} 台`;
}

async function kick(mac) {
  confirmChoice("终端重新关联", `让 ${mac} 重新关联？它会短暂断线。`, "重新关联", async () => {
    try {
      await api.kick(mac);
      toast(`${mac} 已要求重新关联`, "ok");
    } catch (error) { toast(error.message, "error"); }
  });
}

function openClientHistory(mac) {
  if (state.dirty) { toast("请先保存或取消修改，再查看历史", "error"); return; }
  navigate("logs", { force: true });
  $("#history-filter").elements.search.value = mac;
  $("#history-filter").elements.kind.value = "client";
  loadHistory([0], { hours: Number($("#history-filter").elements.hours.value), kind: "client", search: mac });
}

async function retryStep(ap) {
  if (state.dirty || state.live?.pending_apply || ap.target_version !== state.saved.version) return;
  confirmChoice(
    "重试失败步骤",
    `仅重试 ${ap.mac} 的「${ap.push_operation || "失败步骤"}」。若上次应答丢失，AP 可能已执行该操作。`,
    "重试",
    async () => {
      try {
        await api.retry(ap);
        toast("已重试，请查看 AP 应答", "ok");
        await refresh();
      } catch (error) { toast(error.message, "error"); }
    },
  );
}

function apActions(ap, editable) {
  if (!editable) return el("button", { class: "link", text: "转到 AP 列表", onclick: () => navigate("aps") });
  const row = el("div", { class: "row tight" });
  if (ap.retry_id) {
    const button = el("button", {
      class: "btn small", text: "重试失败步骤",
      disabled: (state.dirty || state.live?.pending_apply || ap.target_version !== state.saved.version) ? "disabled" : null,
      onclick: () => retryStep(ap),
    });
    row.append(button);
  }
  if (ap.push_state === "mismatch") row.append(el("button", { class: "link", text: "查看射频状态", onclick: () => navigate("reports") }));
  return row;
}

function apsTableRows(body, editable) {
  const aps = state.live?.aps || [];
  clear(body);
  if (!aps.length) {
    body.append(el("tr", {}, [el("td", { colspan: editable ? 10 : 9 }, [el("div", { class: "empty", text: "暂无接入点" })])]));
    return;
  }
  for (const ap of aps) {
    const plan = planFor(ap.mac);
    const services = effectiveServices(ap.mac);
    const radios = plan.radios.filter((radio) => radio.enabled)
      .map((radio) => {
        const names = services.filter((service) => radio.band === "5g" ? service.band_5g : service.band_2g)
          .map((service) => service.ssid);
        return `${radio.band === "5g" ? "5G" : "2.4G"} CH ${radio.channel} / ${radio.tx_power_dbm} dBm（${names.join("、") || "无服务"}）`;
      }).join(" · ") || "射频关闭";
    const nameCell = editable
      ? el("button", { class: "btn small", text: apLabel(ap), title: `${ap.mac} · 编辑策略`, onclick: () => editProfile("devices", deviceFor(ap.mac), ap.mac) })
      : el("div", {}, [el("strong", { text: apCardName(ap) }), apCardName(ap) !== ap.mac ? el("div", { class: "muted mono", text: ap.mac }) : null]);
    const progress = el("div", {}, [
      el("div", { text: pushLabel(ap) }),
      ap.push_state === "pushing" && ap.push_operation ? el("small", { class: "muted", text: ap.push_operation }) : null,
      ap.removal_warnings && ap.push_state !== "verified" ? el("div", { class: "report-note", text: `${ap.removal_warnings} 次旧服务清理未确认（该 ID 通常原本不存在）` }) : null,
      apActions(ap, editable),
    ]);
    body.append(el("tr", {}, [
      el("td", {}, [nameCell]),
      el("td", { text: ap.ip || "—" }),
      el("td", { text: ap.model || "—" }),
      el("td", {}, [el("span", { class: `state ${ap.state}`, text: stateName(ap.state) })]),
      el("td", { class: "muted", text: deviceFor(ap.mac)?.group || "未分组" }),
      el("td", { class: "muted", text: radios }),
      el("td", { text: ap.clients ?? 0 }),
      el("td", {}, [progress]),
      el("td", { text: ap.joins ?? 0 }),
      el("td", { class: "muted", text: `${duration(elapsed(ap.last_seen))}前` }),
    ]));
  }
}

function renderApsTable() {
  const body = $("#aps-table")?.querySelector("tbody");
  if (body) apsTableRows(body, true);
  const hint = $("#aps-hint");
  if (hint) hint.textContent = `${(state.live?.aps || []).length} 台`;
}

function renderApStatus() {
  const body = $("#apstatus-table")?.querySelector("tbody");
  if (!body) return;
  apsTableRows(body, false);
  const hint = $("#apstatus-hint");
  if (hint) hint.textContent = `${(state.live?.aps || []).length} 台`;
}

/* ---------- services ---------- */

function securityName(mode) {
  return ({ open: "开放", wpa: "WPA/WPA2-PSK", wpa2: "WPA2-PSK", wpa3: "WPA2/WPA3-SAE", enterprise: "WPA/WPA2-企业" })[mode] || mode;
}

function renderServices() {
  const body = $("#service-table")?.querySelector("tbody");
  if (!body || !state.config) return;
  clear(body);
  const services = state.config.services || [];
  if (!services.length) body.append(el("tr", {}, [el("td", { colspan: 7 }, [el("div", { class: "empty", text: "还没有无线服务" })])]));
  for (const service of services) {
    const bands = [service.band_2g ? "2.4G" : null, service.band_5g ? "5G" : null].filter(Boolean).join(" / ") || "未选择";
    const scope = serviceScope(service);
    body.append(el("tr", {}, [
      el("td", {}, [el("div", { text: service.ssid || "(空)" }), service.hidden ? el("span", { class: "badge", text: "隐藏" }) : null]),
      el("td", { class: "muted", text: securityName(service.security) }),
      el("td", { text: bands }),
      el("td", { class: "muted", text: service.vlan ?? "—" }),
      el("td", {}, [
        el("div", { text: scope.aps.length ? `${scope.aps.length} 台 AP` : "尚无 AP" }),
        el("div", { class: "muted", text: scope.groups.length ? `分组：${scope.groups.join("、")}` : "全局 / 未分组" }),
      ]),
      el("td", {}, [toggle(service.enabled, (value) => mutate(() => { service.enabled = value; }, true))]),
      el("td", {}, [
        el("button", { class: "btn small ghost", onclick: () => editService(service) }, ["编辑"]),
        el("button", { class: "btn small danger", onclick: () => removeService(service) }, ["删除"]),
      ]),
    ]));
  }
  $("#add-service").disabled = services.length >= 4;
  $("#service-hint").textContent = `${services.length} / 4`;
}

function editService(service) {
  if (!state.config) return;
  const draft = clone(service);
  const original = state.config.services.find((item) => item.id === service.id);
  openModal(original ? `编辑 ${service.ssid || "无线服务"}` : "新增无线服务", (body) => {
    const auth = el("div", { class: "form-grid wide" });
    const renderAuth = () => {
      clear(auth);
      if (draft.security !== "open") {
        auth.append(field("密钥", textInput(draft.psk, (value) => { draft.psk = value; }, { secret: true, placeholder: "8-63 个字符" })));
      }
      auth.hidden = !auth.children.length;
    };
    renderAuth();
    const scope = el("div", { class: "wide scope-preview" });
    const renderScope = () => {
      clear(scope);
      if (!draft.ssid) { scope.append(el("span", { class: "hint", text: "填写 SSID 后显示部署范围。" })); return; }
      const virtual = { ...draft };
      const previous = state.config.services;
      const index = previous.findIndex((item) => item.id === service.id);
      if (index >= 0) state.config.services[index] = virtual;
      const info = serviceScope(virtual);
      if (index >= 0) state.config.services[index] = original;
      scope.append(el("strong", { text: "部署范围" }));
      scope.append(el("div", { class: "hint", text: info.aps.length ? `${info.aps.length} 台 AP${info.groups.length ? `，分组：${info.groups.join("、")}` : ""}` : "尚无已发现的 AP；服务会按全局策略应用。" }));
      scope.append(el("div", { class: "hint", text: "修改 SSID 或密钥会先移除旧绑定，再重新添加；终端会短暂断线。" }));
    };
    const advanced = el("details", { class: "wide advanced" }, [
      el("summary", { text: "高级：VLAN、隐藏 SSID 和限速" }),
      el("div", { class: "form-grid" }, [
        field("VLAN", numberInput(draft.vlan ?? 0, (value) => { draft.vlan = value ? value : null; }, { min: 0, max: 4094 })),
        field("隐藏 SSID", toggle(draft.hidden, (value) => { draft.hidden = value; })),
        field("上行限速 (kbps)", numberInput(draft.limit_up_kbps, (value) => { draft.limit_up_kbps = value; }, { min: 0, max: 10000000, step: 100 })),
        field("下行限速 (kbps)", numberInput(draft.limit_down_kbps, (value) => { draft.limit_down_kbps = value; }, { min: 0, max: 10000000, step: 100 })),
      ]),
      el("p", { class: "hint", text: "客户端上限当前固件没有可用的下发字段，因此不在正常设置中提供；配置文件中的旧值会保留。" }),
    ]);
    body.append(
      field("SSID", textInput(draft.ssid, (value) => { draft.ssid = value.trim(); renderScope(); }, { placeholder: "1-32 个字符" })),
      field("加密方式", selectInput(draft.security, [
        ["open", "开放"], ["wpa", "WPA/WPA2-PSK"], ["wpa2", "WPA2-PSK"], ["wpa3", "WPA2/WPA3-SAE"],
      ], (value) => { draft.security = value; renderAuth(); }), true),
      auth,
      field("工作频段", selectInput(draft.band_2g && draft.band_5g ? "both" : draft.band_5g ? "5" : draft.band_2g ? "2" : "",
        [["", "请选择频段"], ["both", "双频 · 2.4 GHz + 5 GHz"], ["2", "仅 2.4 GHz"], ["5", "仅 5 GHz"]], (value) => {
          draft.band_2g = value === "both" || value === "2";
          draft.band_5g = value === "both" || value === "5";
          renderScope();
        }), true),
      field("启用服务", toggle(draft.enabled, (value) => { draft.enabled = value; })),
      scope,
      advanced,
    );
    renderScope();
  }, () => {
    if (!draft.ssid.trim()) { toast("请填写 SSID", "error"); return false; }
    if (!draft.band_2g && !draft.band_5g) { toast("请选择至少一个频段", "error"); return false; }
    if (draft.security !== "open" && (draft.psk.length < 8 || draft.psk.length > 63)) {
      toast("密钥需要 8 到 63 个字符", "error");
      return false;
    }
    mutate((config) => {
      const index = config.services.findIndex((item) => item.id === draft.id);
      if (index >= 0) config.services[index] = draft;
      else config.services.push(draft);
    }, true);
  });
}

function removeService(service) {
  const affected = state.config.devices.filter((device) => {
    const plan = planFor(device.mac);
    return plan.services?.includes(service.id);
  }).length + state.config.groups.filter((group) => group.policy.services?.includes(service.id)).length;
  confirmChoice(
    "删除无线服务",
    `删除 ${service.ssid}？${affected ? `会同时移除 ${affected} 处分组或单台引用。` : ""}若这是某台 AP 的唯一受管 SSID，该 AP 将停止广播受管无线网络。`,
    "删除",
    () => mutate((config) => {
      for (const { policy } of [...config.groups, ...config.devices]) {
        if (policy.services) policy.services = policy.services.filter((id) => id !== service.id);
      }
      config.services = config.services.filter((item) => item.id !== service.id);
    }, true),
    true,
  );
}

/* ---------- radios, reports and rates ---------- */

function channelList(id) {
  return id === 2
    ? [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165]
    : [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
}

function renderRadios() {
  const box = $("#radio-cards");
  if (!box || !state.config) return;
  clear(box);
  for (const radio of state.config.radios) {
    const channels = channelList(radio.id);
    const width = widthControl(radio.width);
    box.append(el("div", { class: "card" }, [
      el("div", { class: "label", text: radio.band === "5g" ? "5 GHz" : "2.4 GHz" }),
      el("div", { class: "value" }, [`${radio.channel}`, el("small", { text: `信道 · ${radio.tx_power_dbm} dBm` })]),
      el("div", { class: "form-grid", style: "margin-top:12px" }, [
        field("信道", selectInput(radio.channel, channels.map((channel) => [channel, String(channel)]), (value) => mutate(() => { radio.channel = Number(value); }, true))),
        field("信道频宽", width),
        field("发射功率 (dBm)", numberInput(radio.tx_power_dbm, (value) => mutate(() => { radio.tx_power_dbm = value; }), { min: 1, max: 30 })),
        field("接入信号阈值 (dBm，0 关闭)", numberInput(radio.rssi_kick_dbm, (value) => mutate(() => { radio.rssi_kick_dbm = value; }), { min: -95, max: 0 })),
        field("射频启用", toggle(radio.enabled, (value) => mutate(() => { radio.enabled = value; }, true))),
      ]),
      el("div", { class: "section-title", text: "说明" }),
      el("div", { class: "hint", text: "接入信号阈值只影响 AP 是否接受弱信号终端，独立于智能漫游和负载均衡。" }),
      el("div", { class: "hint", text: "信道频宽当前只提供自动：原厂表单有固定档位，但 CAPWAP 载荷始终使用自动选择器，固定档位尚未通过空口验证，因此不下发。" }),
    ]));
  }
}

function widthControl(value) {
  const select = selectInput(value ?? "auto", [["auto", "自动（由 AP 决定）"]], () => {});
  select.disabled = true;
  select.title = "固定档位尚未通过空口验证，暂不提供";
  return select;
}

function widthLabel(value) {
  return value === "auto" || value == null ? "自动" : String(value);
}

$("#report-band").onchange = renderReports;
function renderReports() {
  const body = $("#report-table tbody");
  if (!body || !state.config) return;
  clear(body);
  const filter = $("#report-band").value;
  for (const ap of state.live?.aps || []) {
    const plan = planFor(ap.mac);
    for (const radio of plan.radios) {
      if (filter && Number(filter) !== radio.id) continue;
      const services = state.config.services.filter((service) => service.enabled
        && (!plan.services || plan.services.includes(service.id))
        && (radio.id === 1 ? service.band_2g : service.band_5g));
      const actual = (ap.radios || []).find((item) => item.id === radio.id);
      const expected = radio.enabled ? services.map((service) => service.ssid) : [];
      const reported = actual?.bssids || [];
      const missing = expected.filter((name) => !reported.includes(name));
      const extra = reported.filter((name) => !expected.includes(name));
      const checks = [];
      if (ap.state !== "running" && ap.state !== "run") checks.push(stateName(ap.state));
      else if (state.dirty || ap.confirmed_version !== state.saved.version) checks.push("目标待确认");
      else if (ap.push_state === "mismatch") checks.push("上报不一致");
      else if (!ap.services_seen) checks.push("等待服务上报");
      else if (elapsed(ap.services_seen) >= 300) checks.push("服务上报已过期");
      else {
        if (missing.length) checks.push(`缺少 ${missing.join("、")}`);
        if (extra.length) checks.push(`多出 ${extra.join("、")}`);
        if (!checks.length) checks.push(expected.length ? "SSID 一致" : "无服务");
      }
      if (radio.enabled && services.some((service) => service.hidden)) checks.push("含隐藏 SSID");
      if (radio.enabled && !actual?.channel) checks.push("无信道上报");
      if (radio.enabled && actual?.channel && actual.channel !== radio.channel) checks.push("信道不同");
      if (!radio.enabled) checks.push("目标关闭");
      const format = (channel, dbm) => `CH ${channel} / ${dbm || "—"} dBm`;
      body.append(el("tr", {}, [
        el("td", {}, [
          el("button", { class: "link", text: apLabel(ap), onclick: () => editProfile("devices", deviceFor(ap.mac), ap.mac) }),
          el("div", { class: "muted", text: `${deviceFor(ap.mac)?.group || "全局"} · ${radioSource(ap.mac, radio.id, "channel")}信道 / ${radioSource(ap.mac, radio.id, "tx_power_dbm")}功率` }),
        ]),
        el("td", { text: radio.id === 1 ? "2.4 GHz" : "5 GHz" }),
        el("td", {}, [
          el("div", { text: radio.enabled ? format(radio.channel, radio.tx_power_dbm) : "已关闭" }),
          el("div", { class: "muted", text: `频宽 ${widthLabel(radio.width)}（${radioSource(ap.mac, radio.id, "width")}）` }),
        ]),
        el("td", { text: radio.enabled ? services.map((service) => service.ssid + (service.hidden ? "（隐藏）" : "")).join("、") || "未分配" : "—" }),
        el("td", {}, [
          el("div", { text: actual?.channel ? format(actual.channel, actual.power_dbm) : stateName(ap.state) }),
          el("div", { class: "muted", text: `频宽 ${actual?.width_mhz ? `${actual.width_mhz} MHz` : "未上报"}` }),
        ]),
        el("td", {}, [reported.join("、") || (ap.services_seen ? "空" : "—"), el("div", { class: "muted", text: ap.services_seen ? `${duration(elapsed(ap.services_seen))}前` : "" })]),
        el("td", { class: checks.length === 1 && checks[0] === "SSID 一致" ? "report-ok" : "report-check", text: checks.join(" · ") }),
        el("td", {}, [pushLabel(ap)]),
      ]));
    }
  }
  if (!body.children.length) body.append(el("tr", {}, [el("td", { colspan: 8, class: "empty", text: "暂无 AP 上报" })]));
}

function renderRates() {
  const managed = $("#rates-managed");
  if (!managed || !state.config) return;
  clear(managed);
  managed.append(managedSelect("manage_rates", {
    default: "当前沿用原厂速率模板，自定义值仅保存。",
    custom: "保存并应用后，速率参数会随系统模板下发。",
  }));
  const grid = $("#rate-grid");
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
  for (const [key, label] of [["rate_11a_mult", "11a 组播速率"], ["rate_11b_mult", "11b 组播速率"], ["rate_11g_mult", "11g 组播速率"]]) {
    grid.append(field(label, textInput(rates[key], (value) => mutate(() => { rates[key] = value; }))));
  }
  grid.append(field("清零 11n 掩码", toggle(rates.disable_11n, (value) => mutate(() => { rates.disable_11n = value; }))));
  grid.append(field("清零 11ac 掩码", toggle(rates.disable_11ac, (value) => mutate(() => { rates.disable_11ac = value; }))));
  grid.append(field("清零 11ax 掩码", toggle(rates.disable_11ax, (value) => mutate(() => { rates.disable_11ax = value; }))));
}

/* ---------- profiles and batch ---------- */

function renderProfiles() {
  if (!state.config) return;
  const { groups, devices, services, radios } = state.config;
  for (const [kind, list] of [["groups", groups], ["devices", devices]]) {
    const box = $(`#${kind}`);
    clear(box);
    const isDevice = kind === "devices";
    if (!list.length) box.append(el("div", { class: "empty", text: isDevice ? "未指定策略的 AP 使用分组或全局配置" : "新建分组可让多台 AP 共用配置" }));
    for (const item of list) {
      const parent = isDevice ? groups.find((group) => group.name === item.group) : null;
      const policy = item.policy || { radios: [] };
      const tunings = policy.radios || [];
      const ids = policy.services ?? parent?.policy.services;
      const names = services.filter((service) => service.enabled && (!ids || ids.includes(service.id))).map((service) => service.ssid);
      const bands = radios.map((radio) => {
        const local = tunings.find((tuning) => tuning.id === radio.id);
        const base = parent?.policy.radios.find((tuning) => tuning.id === radio.id);
        return el("span", { class: "tuning", text: `${radio.band} · ${radio.enabled ? `CH ${local?.channel ?? base?.channel ?? radio.channel} / ${local?.tx_power_dbm ?? base?.tx_power_dbm ?? radio.tx_power_dbm} dBm / 频宽 ${widthLabel(local?.width ?? base?.width ?? radio.width)}` : "已关闭"}` });
      });
      const members = devices.filter((device) => device.group === item.name).length;
      const remove = () => {
        if (!isDevice && members) return toast("请先移出组内 AP", "error");
        confirmChoice("删除策略", "删除此策略并恢复继承？", "删除", () => mutate(() => list.splice(list.indexOf(item), 1), true), true);
      };
      box.append(el("div", { class: "profile-row" }, [
        el("div", {}, [el("strong", { text: item.name || item.mac }), el("div", { class: "muted", text: isDevice ? `${item.mac} · ${item.group || "全局"}` : `${members} 台 AP` })]),
        el("div", {}, [el("div", { text: names.join(" · ") || "不发布无线服务" }), ...bands]),
        el("div", { class: "row" }, [
          el("button", { class: "btn small", text: "编辑", onclick: () => editProfile(kind, item) }),
          el("button", { class: "btn small danger", text: "删除", onclick: remove }),
        ]),
      ]));
    }
  }
}

function editProfile(kind, original, mac = "") {
  const isDevice = kind === "devices";
  const { groups, devices, services, radios } = state.config;
  const draft = original ? clone(original) : { name: "", policy: { radios: [], services: null } };
  if (isDevice && !original) Object.assign(draft, { mac, group: "" });
  const policy = draft.policy;
  openModal(isDevice ? "单台 AP 策略" : "分组策略", (body) => {
    body.append(field(isDevice ? "AP 别名" : "分组名称", textInput(draft.name, (value) => { draft.name = value.trim(); })));
    if (isDevice) {
      const input = textInput(draft.mac, (value) => { draft.mac = value.trim().toLowerCase().replaceAll("-", ":"); }, { placeholder: "02:00:00:00:00:01" });
      input.readOnly = !!original;
      body.append(field("AP MAC", input), field("所属分组", selectInput(draft.group,
        [["", "继承全局"], ...groups.map((group) => [group.name, group.name])], (value) => { draft.group = value; }), true));
    }
    for (const radio of radios) {
      const tuning = policy.radios.find((item) => item.id === radio.id) || { id: radio.id };
      if (!policy.radios.includes(tuning)) policy.radios.push(tuning);
      const band = radio.id === 1 ? "2.4 GHz" : "5 GHz";
      const base = isDevice ? groups.find((group) => group.name === draft.group)?.policy.radios.find((item) => item.id === radio.id) : null;
      const inheritedChannel = base?.channel ?? radio.channel;
      const inheritedPower = base?.tx_power_dbm ?? radio.tx_power_dbm;
      const inheritedWidth = base?.width ?? radio.width ?? "auto";
      body.append(
        field(`${band} 信道`, selectInput(tuning.channel ?? "", [["", `继承（${inheritedChannel}）`], ...channelList(radio.id).map((channel) => [channel, String(channel)])], (value) => { tuning.channel = value ? Number(value) : null; })),
        field(`${band} 信道频宽`, selectInput(tuning.width ?? "", [["", `继承（${widthLabel(inheritedWidth)}）`], ["auto", "自动（AP 决定）"]], (value) => { tuning.width = value ? value : null; })),
        field(`${band} 功率 (dBm)`, selectInput(tuning.tx_power_dbm ?? "", [["", `继承（${inheritedPower}）`], ...Array.from({ length: 30 }, (_, index) => [index + 1, String(index + 1)])], (value) => { tuning.tx_power_dbm = value ? Number(value) : null; })),
      );
    }
    const choices = el("div", { class: "wide policy-choices" });
    const refreshChoices = () => {
      clear(choices);
      if (policy.services == null) return;
      choices.append(el("div", { class: "muted", text: "不勾选任何服务会移除该范围内所有受管 SSID。" }));
      for (const service of services) {
        const input = el("input", { type: "checkbox", onchange: () => {
          policy.services = policy.services.filter((id) => id !== service.id);
          if (input.checked) policy.services.push(service.id);
        } });
        input.checked = policy.services.includes(service.id);
        choices.append(el("label", {}, [input, service.ssid + (service.enabled ? "" : "（全局停用）")]));
      }
    };
    body.append(field("无线服务", selectInput(policy.services == null ? "inherit" : "custom",
      [["inherit", "继承上级"], ["custom", "指定服务"]], (value) => {
        policy.services = value === "inherit" ? null
          : [...(groups.find((group) => group.name === draft.group)?.policy.services ?? services.map((service) => service.id))];
        refreshChoices();
      }), true), choices);
    refreshChoices();
  }, () => {
    if (isDevice ? !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(draft.mac) || devices.some((device) => device !== original && device.mac === draft.mac)
      : !draft.name || groups.some((group) => group !== original && group.name === draft.name)) {
      toast(isDevice ? "请填写有效且未分配的 MAC" : "分组名称不能为空或重复", "error");
      return false;
    }
    policy.radios = policy.radios.filter((tuning) => tuning.channel != null || tuning.tx_power_dbm != null);
    mutate((config) => {
      if (!isDevice && original) config.devices.filter((device) => device.group === original.name).forEach((device) => { device.group = draft.name; });
      const list = config[kind];
      const index = list.indexOf(original);
      if (index >= 0) list[index] = draft;
      else list.push(draft);
    }, true);
  });
}
$("#add-group").onclick = () => editProfile("groups");
$("#add-device").onclick = () => editProfile("devices");

const batchSelected = new Set();
let batchKey = "";
let batchPending = false;

function resetBatch() {
  batchSelected.clear();
  $("#batch-prefix").value = $("#batch-search").value = "";
  $("#batch-radio").value = $("#batch-services").value = "keep";
  $("#batch-choices").hidden = true;
  batchKey = "";
}

function batchOptions() {
  const options = [["*", "全部分组"], ["", "未分组"], ...state.config.groups.map((group) => [`g${group.name}`, group.name])];
  for (const id of ["batch-filter", "batch-group"]) {
    const select = $(`#${id}`);
    const old = select.value;
    select.replaceChildren(...options.map(([value, text]) => el("option", {
      value,
      text: id === "batch-group" && value === "*" ? "保留原分组" : id === "batch-group" && !value ? "移出分组" : text,
    })));
    if (select.dataset.ready && options.some(([value]) => value === old)) select.value = old;
    select.dataset.ready = "yes";
  }
  const box = $("#batch-choices");
  const checked = new Set([...box.querySelectorAll(":checked")].map((input) => input.value));
  box.replaceChildren(...state.config.services.map((service) => {
    const input = el("input", { type: "checkbox", value: service.id });
    input.checked = checked.has(String(service.id));
    return el("label", {}, [input, service.ssid + (service.enabled ? "" : "（停用）")]);
  }));
}

function renderBatch() {
  if (batchPending) return;
  const devices = new Map(state.config.devices.map((device) => [device.mac, device]));
  const live = new Map((state.live?.aps || []).map((ap) => [ap.mac, ap]));
  const filter = $("#batch-filter").value;
  const search = $("#batch-search").value.trim().toLowerCase();
  const rows = [];
  for (const mac of [...new Set([...devices.keys(), ...live.keys()])].sort()) {
    const device = devices.get(mac);
    const ap = live.get(mac);
    const name = device?.name || ap?.name || "";
    if (filter !== "*" && filter !== (device?.group ? `g${device.group}` : "")) continue;
    if (![mac, name, ap?.ip || ""].some((text) => text.toLowerCase().includes(search))) continue;
    const overrides = [];
    if (device?.policy.services != null) overrides.push("服务");
    if (device?.policy.radios.some((tuning) => tuning.channel != null)) overrides.push("信道");
    if (device?.policy.radios.some((tuning) => tuning.width != null)) overrides.push("频宽");
    if (device?.policy.radios.some((tuning) => tuning.tx_power_dbm != null)) overrides.push("功率");
    rows.push([mac, name, ap?.ip || "—", stateName(ap?.state || "offline"), device?.group || "未分组", overrides.join("、") || "无"]);
  }
  const visible = new Set(rows.map((row) => row[0]));
  for (const mac of batchSelected) if (!visible.has(mac)) batchSelected.delete(mac);
  const count = batchSelected.size;
  const all = $("#batch-all");
  all.disabled = !rows.length || rows.length > 256;
  all.checked = !!count && count === rows.length;
  all.indeterminate = !!count && count < rows.length;
  $("#batch-count").textContent = `已选 ${count} / ${rows.length} 台${rows.length > 256 ? " · 请缩小筛选范围后全选" : ""}`;
  $("#batch-preview").disabled = !count || count > 256;
  const key = JSON.stringify([rows, [...batchSelected]]);
  if (key === batchKey) return;
  batchKey = key;
  all.onchange = () => {
    batchSelected.clear();
    if (all.checked) for (const mac of visible) batchSelected.add(mac);
    renderBatch();
  };
  const body = $("#batch-table tbody");
  clear(body);
  if (!rows.length) body.append(el("tr", {}, [el("td", { colspan: 6, class: "empty", text: "没有匹配的 AP，可在「分组与策略」添加离线 AP" })]));
  for (const [mac, name, ...values] of rows) {
    const input = el("input", { type: "checkbox", "aria-label": `选择 ${mac}` });
    input.checked = batchSelected.has(mac);
    input.onchange = () => {
      if (input.checked) batchSelected.add(mac); else batchSelected.delete(mac);
      renderBatch();
    };
    body.append(el("tr", { class: input.checked ? "selected" : "" }, [
      el("td", {}, [input]),
      el("td", {}, [name, el("div", { class: "muted", text: mac })]),
      ...values.map((text) => el("td", { text })),
    ]));
  }
}
$("#batch-clear").onclick = () => { batchSelected.clear(); renderBatch(); };
$("#batch-search").oninput = $("#batch-filter").onchange = renderBatch;
$("#batch-services").onchange = () => { $("#batch-choices").hidden = $("#batch-services").value !== "set"; };

function batchSummary(device, plan) {
  const lines = [el("strong", { text: `${device?.name || "未命名"} · ${device?.group || "未分组"}` })];
  const parent = state.config.groups.find((group) => group.name === device?.group)?.policy;
  const source = (local, group) => local != null ? "单台" : group != null ? "分组" : "全局";
  for (const radio of plan.radios) {
    const band = radio.band === "5g" ? "5 GHz" : "2.4 GHz";
    const local = device?.policy.radios.find((tuning) => tuning.id === radio.id);
    const base = parent?.radios.find((tuning) => tuning.id === radio.id);
    lines.push(el("div", { class: "batch-band", text: `${band} · ${radio.enabled ? `信道 ${radio.channel}（${source(local?.channel, base?.channel)}） · 频宽 ${widthLabel(radio.width)} · ${radio.power} dBm（${source(local?.tx_power_dbm, base?.tx_power_dbm)}）` : "停用"}` }));
    if (radio.enabled) lines.push(el("div", { class: "muted", text: `服务 · ${radio.ssids.join("、") || "无服务"}` }));
  }
  return el("div", {}, lines);
}

$("#batch-preview").onclick = async () => {
  const group = $("#batch-group").value;
  const services = $("#batch-services").value;
  const ids = $$("#batch-choices input:checked").map((input) => Number(input.value));
  if (services === "set" && !ids.length) return toast("请至少选择一项无线服务", "error");
  const snapshot = JSON.stringify(state.config);
  const payload = {
    config: state.config,
    macs: [...batchSelected],
    group: group === "*" ? null : group.slice(1),
    prefix: $("#batch-prefix").value.trim() || null,
    inherit_radios: $("#batch-radio").value === "inherit",
    services: services === "set" ? { set: ids } : services,
  };
  const active = $$(".view[data-view=batch] :is(button,input,select):enabled");
  active.forEach((control) => { control.disabled = true; });
  batchPending = true;
  try {
    const { rows, devices } = await request("POST", "/api/aps/preview", payload);
    if (state.view !== "batch" || snapshot !== JSON.stringify(state.config)) return;
    const empty = rows.filter((row) => row.after.empty).length;
    const accept = el("input", { type: "checkbox", id: "batch-accept" });
    openModal(`核对变更 · ${rows.length} 台 AP`, (body) => {
      body.append(el("p", { class: "wide hint", text: "仅列出配置变化的设备。括号内标明配置来源，离线 AP 再次加入时同步。" }));
      for (const row of rows) {
        body.append(el("div", { class: "wide batch-diff" }, [
          el("strong", { text: row.device.mac + (row.after.empty ? " · 无可用 SSID" : "") }),
          el("div", { class: "batch-pair" }, [batchSummary(row.original, row.before), batchSummary(row.device, row.after)]),
        ]));
      }
      if (empty) body.append(el("label", { class: "wide batch-warning" }, [accept, `确认 ${empty} 台 AP 将没有受管无线服务`]));
    }, () => {
      if (snapshot !== JSON.stringify(state.config) || (state.live?.stored_version && state.live.stored_version !== state.config.version)) {
        toast("配置已变化，请重新核对", "error");
        return false;
      }
      if (empty && !accept.checked) { toast("请先确认无服务的 AP", "error"); return false; }
      resetBatch();
      $("#batch-filter").value = $("#batch-group").value = "*";
      clear($("#batch-choices"));
      mutate((config) => { config.devices = devices; }, true);
      toast(`已修改 ${rows.length} 台 AP 的草稿，请保存并应用`, "ok");
    }, "写入草稿");
    $("#modal-ok").disabled = !!empty;
    accept.onchange = () => { $("#modal-ok").disabled = !accept.checked; };
  } catch (error) {
    toast(error.message, "error");
  } finally {
    batchPending = false;
    active.forEach((control) => { control.disabled = false; });
    renderBatch();
  }
};

/* ---------- roaming, defences and free auth ---------- */

function renderRoam() {
  const managed = $("#roam-managed");
  if (!managed || !state.config) return;
  clear(managed);
  managed.append(managedSelect("manage_roam", {
    default: "当前沿用原厂漫游模板，以下参数仅保存。",
    custom: "保存并应用后，802.11k/v/r 与阈值会随系统模板下发。",
  }));
  const roam = state.config.roam;
  const form = $("#roam-form");
  clear(form);
  form.append(
    field("启用 802.11k/v/r", toggle(roam.enabled, (value) => mutate(() => { roam.enabled = value; }, true))),
    field("802.11k", toggle(roam.feature_11k, (value) => mutate(() => { roam.feature_11k = value; }, true))),
    field("802.11v", toggle(roam.feature_11v, (value) => mutate(() => { roam.feature_11v = value; }, true))),
    field("802.11r", toggle(roam.feature_11r, (value) => mutate(() => { roam.feature_11r = value; }, true))),
    field("频段引导", readOnlyNote("当前版本未实现强制频段引导；该字段仅保留在配置中，不下发。"), true),
  );
  for (const [two, label] of [[true, "2.4 GHz"], [false, "5 GHz"]]) {
    const trigger = two ? roam.band2_trigger_dbm : roam.band5_trigger_dbm;
    const floor = two ? roam.band2_low_rssi_dbm : roam.band5_low_rssi_dbm;
    const kick = two ? roam.band2_low_rssi_kick : roam.band5_low_rssi_kick;
    form.append(
      field(`${label} 漫游触发 (dBm)`, numberInput(trigger, (value) => mutate(() => { if (two) roam.band2_trigger_dbm = value; else roam.band5_trigger_dbm = value; }), { min: -95, max: -1 })),
      field(`${label} 弱信号剔除`, toggle(kick, (value) => mutate(() => { if (two) roam.band2_low_rssi_kick = value; else roam.band5_low_rssi_kick = value; }, true))),
      field(`${label} 剔除门槛 (dBm)`, numberInput(floor, (value) => mutate(() => { if (two) roam.band2_low_rssi_dbm = value; else roam.band5_low_rssi_dbm = value; }), { min: -95, max: 0 })),
    );
  }
  const advanced = el("details", { class: "wide advanced" }, [
    el("summary", { text: "高级：漫游计数、差异阈值和黑名单" }),
    el("div", { class: "form-grid" }, [
      field("漫游计数", numberInput(roam.roam_count, (value) => mutate(() => { roam.roam_count = value; }), { min: 1, max: 10 })),
      field("默认漫游计数", numberInput(roam.default_roam_count, (value) => mutate(() => { roam.default_roam_count = value; }), { min: 1, max: 10 })),
      field("信号差异 (dB)", numberInput(roam.difference_db, (value) => mutate(() => { roam.difference_db = value; }), { min: 1, max: 30 })),
      field("黑名单时长 (分钟)", numberInput(roam.blacklist_minutes, (value) => mutate(() => { roam.blacklist_minutes = value; }), { min: 1, max: 60 })),
    ]),
  ]);
  form.append(advanced);

  const balance = state.config.balance;
  const balanceForm = $("#balance-form");
  clear(balanceForm);
  balanceForm.append(
    field("启用负载均衡", toggle(balance.enabled, (value) => mutate(() => { balance.enabled = value; }, true))),
    field("客户端门限", numberInput(balance.user_threshold, (value) => mutate(() => { balance.user_threshold = value; }), { min: 1, max: 200 })),
    field("可迁移信号下限 (dBm)", numberInput(balance.rssi_threshold_dbm, (value) => mutate(() => { balance.rssi_threshold_dbm = value; }), { min: -95, max: 0 })),
  );
}

function renderFreeAuth() {
  const managed = $("#freeauth-managed");
  if (!managed || !state.config) return;
  clear(managed);
  managed.append(managedSelect("manage_free_auth", {
    default: "当前沿用原厂免认证表，以下规则仅保存。",
    custom: "保存并应用后替换两张免认证规则表。",
  }));
  const body = $("#freeauth-table")?.querySelector("tbody");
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
      el("td", {}, [toggle(row.enable, (value) => mutate(() => { row.enable = value; }, true))]),
      el("td", {}, [
        el("button", { class: "btn small ghost", onclick: () => editFreeAuth(row) }, ["编辑"]),
        el("button", { class: "btn small danger", onclick: () => removeFreeAuth(row) }, ["删除"]),
      ]),
    ]));
  }
  if (!rows.length) body.append(el("tr", {}, [el("td", { colspan: 8 }, [el("div", { class: "empty", text: "没有策略：所有终端都要先通过认证（或使用免密码 SSID）" })])]));
}

function editFreeAuth(row) {
  const draft = clone(row);
  const original = state.config.free_auth.find((item) => item.name === row.name);
  openModal(original ? `编辑 ${row.name}` : "新增免认证策略", (body) => {
    body.append(
      field("名称", textInput(draft.name, (value) => { draft.name = value.trim(); })),
      field("匹配方式", selectInput(draft.match_type, [["quintuple", "五元组"], ["mac", "MAC"]], (value) => { draft.match_type = value; })),
      field("源地址/掩码", textInput(draft.src_ip_set, (value) => { draft.src_ip_set = value.trim(); }, { placeholder: "10.0.0.0/8，留空为任意" })),
      field("目的地址/掩码", textInput(draft.dst_ip_set, (value) => { draft.dst_ip_set = value.trim(); }, { placeholder: "192.168.1.0/24，留空为任意" })),
      field("源 MAC", textInput(draft.src_mac, (value) => { draft.src_mac = value.trim(); }, { placeholder: "MAC 方式时填写" })),
      field("源端口", textInput(draft.src_port, (value) => { draft.src_port = value.trim(); }, { placeholder: "例如 68-68" })),
      field("目的端口", textInput(draft.dst_port, (value) => { draft.dst_port = value.trim(); }, { placeholder: "例如 53-53" })),
      field("协议", selectInput(draft.protocol, [["udp", "UDP"], ["tcp", "TCP"]], (value) => { draft.protocol = value; })),
      field("启用", toggle(draft.enable, (value) => { draft.enable = value; })),
    );
  }, () => {
    if (!draft.name) { toast("策略需要名称", "error"); return false; }
    if (draft.match_type === "mac" && !/^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$/.test(draft.src_mac)) {
      toast("MAC 规则需要有效的源 MAC", "error");
      return false;
    }
    mutate((config) => {
      const index = config.free_auth.findIndex((item) => item.name === row.name);
      if (index >= 0) config.free_auth[index] = draft;
      else config.free_auth.push(draft);
    }, true);
  });
}

function removeFreeAuth(row) {
  confirmChoice("删除免认证策略", `删除 ${row.name}？`, "删除", () => mutate((config) => {
    config.free_auth = config.free_auth.filter((item) => item !== row);
  }, true), true);
}

function renderDefences() {
  const managed = $("#defences-managed");
  if (!managed || !state.config) return;
  clear(managed);
  managed.append(managedSelect("manage_defences", {
    default: "当前沿用原厂防护模板，以下参数仅保存。",
    custom: "保存并应用后，白名单、绑定、风暴抑制和保活随系统模板下发。",
  }));
  const config = state.config;
  const dhcp = $("#dhcp-table tbody");
  clear(dhcp);
  for (const [index, server] of config.defences.dhcp_servers.entries()) {
    dhcp.append(el("tr", {}, [
      el("td", { text: server.name }),
      el("td", { class: "muted", text: server.kind === "mac" ? "MAC" : "IP" }),
      el("td", { class: "mono", text: server.address }),
      el("td", {}, [
        el("button", { class: "btn small ghost", onclick: () => editDhcp(index) }, ["编辑"]),
        el("button", { class: "btn small danger", onclick: () => mutate(() => { config.defences.dhcp_servers.splice(index, 1); }, true) }, ["删除"]),
      ]),
    ]));
  }
  if (!config.defences.dhcp_servers.length) dhcp.append(el("tr", {}, [el("td", { colspan: 4 }, [el("div", { class: "empty", text: "未配置" })])]));
  const arp = $("#arp-table tbody");
  clear(arp);
  for (const [index, entry] of config.defences.arp_entries.entries()) {
    arp.append(el("tr", {}, [
      el("td", { text: entry.name }),
      el("td", { class: "mono", text: entry.ip }),
      el("td", { class: "mono muted", text: entry.mac }),
      el("td", {}, [
        el("button", { class: "btn small ghost", onclick: () => editArp(index) }, ["编辑"]),
        el("button", { class: "btn small danger", onclick: () => mutate(() => { config.defences.arp_entries.splice(index, 1); }, true) }, ["删除"]),
      ]),
    ]));
  }
  if (!config.defences.arp_entries.length) arp.append(el("tr", {}, [el("td", { colspan: 4 }, [el("div", { class: "empty", text: "未配置" })])]));
  const dhcpToggle = $("#dhcp-enabled");
  dhcpToggle.onchange = () => mutate(() => { config.defences.dhcp_enabled = dhcpToggle.checked; }, true);
  dhcpToggle.checked = config.defences.dhcp_enabled;
  const arpToggle = $("#arp-enabled");
  arpToggle.onchange = () => mutate(() => { config.defences.arp_enabled = arpToggle.checked; }, true);
  arpToggle.checked = config.defences.arp_enabled;
  const storm = $("#storm-rate");
  storm.value = config.defences.storm_kbps ?? 0;
  storm.onchange = () => mutate(() => { config.defences.storm_kbps = Number(storm.value); });
  const keepalive = $("#keepalive");
  keepalive.value = config.defences.keepalive_seconds ?? 0;
  keepalive.onchange = () => mutate(() => { config.defences.keepalive_seconds = Number(keepalive.value); });
}

function editDhcp(index) {
  const existing = index >= 0 ? state.config.defences.dhcp_servers[index] : null;
  const draft = existing ? clone(existing) : { name: "", kind: "ip", address: "" };
  openModal(existing ? "编辑 DHCP 服务器" : "新增 DHCP 服务器", (body) => {
    body.append(
      field("名称", textInput(draft.name, (value) => { draft.name = value.trim(); })),
      field("类型", selectInput(draft.kind, [["ip", "IP 地址"], ["mac", "MAC 地址"]], (value) => { draft.kind = value; })),
      field("地址", textInput(draft.address, (value) => { draft.address = value.trim(); }, { placeholder: draft.kind === "mac" ? "aa:bb:cc:dd:ee:ff" : "192.168.1.1" }), true),
    );
  }, () => {
    const validIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(draft.address);
    const validMac = /^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$/.test(draft.address);
    if (!draft.name || (draft.kind === "mac" ? !validMac : !validIp)) { toast("请填写名称和有效的地址", "error"); return false; }
    mutate((config) => {
      if (index >= 0) config.defences.dhcp_servers[index] = draft;
      else config.defences.dhcp_servers.push(draft);
    }, true);
  });
}

function editArp(index) {
  const existing = index >= 0 ? state.config.defences.arp_entries[index] : null;
  const draft = existing ? clone(existing) : { name: "", ip: "", mac: "" };
  openModal(existing ? "编辑 ARP 绑定" : "新增 ARP 绑定", (body) => {
    body.append(
      field("名称", textInput(draft.name, (value) => { draft.name = value.trim(); })),
      field("IP 地址", textInput(draft.ip, (value) => { draft.ip = value.trim(); }, { placeholder: "192.168.1.1" })),
      field("MAC 地址", textInput(draft.mac, (value) => { draft.mac = value.trim(); }, { placeholder: "aa:bb:cc:dd:ee:ff" })),
    );
  }, () => {
    if (!draft.name || !/^(\d{1,3}\.){3}\d{1,3}$/.test(draft.ip) || !/^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$/.test(draft.mac)) {
      toast("请填写名称、有效 IP 和 MAC", "error");
      return false;
    }
    mutate((config) => {
      if (index >= 0) config.defences.arp_entries[index] = draft;
      else config.defences.arp_entries.push(draft);
    }, true);
  });
}
$("#add-dhcp").onclick = () => editDhcp(-1);
$("#add-arp").onclick = () => editArp(-1);

/* ---------- system, backup, logs and diagnostics ---------- */

function renderSystem() {
  renderSystemInfo();
  const config = state.config;
  if (!config) return;
  const auth = $("#auth-form");
  clear(auth);
  auth.append(
    field("管理员账号", textInput(config.ac.admin_user, (value) => { if (value.trim()) mutate(() => { config.ac.admin_user = value.trim(); }); })),
    (() => {
      const input = el("input", { type: "password", autocomplete: "new-password", placeholder: "留空表示不修改" });
      input.addEventListener("change", () => { if (input.value) mutate(() => { config.ac.admin_password = input.value; }); });
      return field("新密码", input);
    })(),
  );
  const ac = $("#ac-form");
  clear(ac);
  ac.append(
    field("控制器名称", textInput(config.ac.name, (value) => mutate(() => { config.ac.name = value; }))),
    field("AC MAC", textInput(config.ac.mac, (value) => mutate(() => { config.ac.mac = value; }))),
    field("控制器地址（接管时与原 AC 相同）", textInput(config.ac.ipv4, (value) => mutate(() => { config.ac.ipv4 = value; }))),
    field("CAPWAP 端口", numberInput(config.ac.port, (value) => mutate(() => { config.ac.port = value; }), { min: 1024, max: 65535 })),
  );
  const advanced = $("#ac-advanced");
  clear(advanced);
  advanced.append(
    field("管理页面端口", numberInput(config.ac.http_port, (value) => mutate(() => { config.ac.http_port = value; }), { min: 1, max: 65535 })),
    field("绑定网卡", textInput(config.ac.bind_device || "", (value) => mutate(() => { config.ac.bind_device = value || null; }), { placeholder: "例如 brac0，留空表示不绑定" })),
    field("当前实际监听", readOnlyNote(state.live?.listen || "—"), true),
  );
  const stats = $("#stats-form");
  clear(stats);
  stats.append(
    field("上报统计", toggle(config.statistics.enabled, (value) => mutate(() => { config.statistics.enabled = value; }, true))),
    field("上报间隔 (秒)", numberInput(config.statistics.interval_seconds, (value) => mutate(() => { config.statistics.interval_seconds = value; }), { min: 5, max: 3600 })),
  );
}

function renderSystemInfo() {
  const box = $("#system-info");
  if (!box) return;
  const live = state.live || {};
  const build = live.build || {};
  const engine = live.engine || {};
  clear(box);
  for (const [key, value] of [
    ["程序版本", build.release || "—"],
    ["构建", build.sha || "—"],
    ["协议引擎", engine.running ? `${phaseName(engine.phase)}${engine.bind ? ` (${engine.bind})` : ""}` : phaseName(engine.phase)],
    ["管理地址", live.listen || "—"],
    ["配置文件", live.config_path || "—"],
    ["运行时间", live.uptime != null ? duration(live.uptime) : "—"],
  ]) {
    box.append(el("dt", { text: key }), el("dd", { text: String(value) }));
  }
}

function renderBackup() {
  const summary = $("#previous-summary");
  if (summary) summary.textContent = "正在检查上一版…";
  api.previous().then(({ previous, current_version }) => {
    state.previousSummary = { previous, current_version };
    const services = previous.services.map((service) => service.ssid).join("、") || "无";
    summary.textContent = `上一版可用：${previous.services.length} 个无线服务（${services}），${previous.groups.length} 个分组，${previous.devices.length} 台单台策略。控制器身份和管理账号将保留当前值。`;
  }).catch((error) => {
    state.previousSummary = null;
    summary.textContent = `暂无上一版：${error.message}`;
  });
}

$("#load-previous").onclick = async () => {
  try {
    const { previous, current_version } = await api.previous();
    if (state.saved.version !== current_version) throw new Error("配置已更新，请重新加载");
    const changed = Object.keys(SCOPE_LABELS).filter((key) => {
      if (!(key in previous) || !(key in state.saved)) return false;
      return JSON.stringify(previous[key]) !== JSON.stringify(state.saved[key]);
    }).map((key) => SCOPE_LABELS[key]);
    openModal("恢复上一次保存的无线设置", (body) => {
      body.append(el("p", { class: "wide", text: changed.length ? `将恢复：${changed.join("、")}。` : "上一版与当前保存值相同。" }));
      body.append(el("p", { class: "wide hint", text: "无线密钥会随无线设置一起恢复；控制器身份、管理员账号、证书和下发策略保持当前值。载入后只修改草稿，点击保存并应用后才会生效。" }));
    }, () => {
      if (state.saved.version !== current_version || state.live?.stored_version !== current_version) {
        toast("配置已更新，请重新加载", "error");
        return false;
      }
      previous.version = current_version;
      mutate(() => { state.config = previous; }, true);
      toast("已载入上一版草稿，请核对后保存并应用");
      navigate("services", { force: true });
    }, "载入为草稿");
  } catch (error) { toast(error.message, "error"); }
};

function exportName(prefix) {
  const date = new Date();
  const pad = (value) => String(value).padStart(2, "0");
  return `${prefix}-${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}-${pad(date.getHours())}${pad(date.getMinutes())}.json`;
}

async function download(path, filename) {
  const response = await fetch(path, { headers: { Authorization: `Basic ${credentials()}` } });
  if (response.status === 401) { showLogin("登录凭据已失效，请重新登录"); throw new Error("需要登录"); }
  if (!response.ok) {
    let message = `导出失败 (${response.status})`;
    try { const payload = await response.json(); if (payload.error) message = payload.error; } catch (_) {}
    throw new Error(message);
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = el("a", { href: url, download: filename });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

$("#export-redacted").onclick = async () => {
  try {
    await download("/api/config/export?kind=redacted", exportName("openac-config-redacted"));
    toast("已导出脱敏配置；该文件不能用于恢复", "ok");
  } catch (error) { toast(error.message, "error"); }
};

$("#export-full").onclick = () => {
  confirmChoice(
    "导出完整备份",
    "完整备份包含明文无线密钥、管理员密码和证书路径。请保存在受控位置，不要提交到版本库或发送到聊天工具。",
    "确认导出",
    async () => {
      try {
        await download("/api/config/export?kind=full&confirm=1", exportName("openac-backup-full"));
        toast("已导出完整备份，请妥善保管", "ok");
      } catch (error) { toast(error.message, "error"); }
    },
    true,
  );
};

const eventFilter = $("#history-filter");
const eventLabels = { join: "接入", leave: "离线", roam: "漫游", info: "信息", warn: "警告", error: "错误" };
let historyRequest = 0;

async function loadHistory(cursors = [0], filter = null) {
  const serial = ++historyRequest;
  const prev = $("#history-prev"), next = $("#history-next");
  const status = $("#history-status"), body = $("#history-table tbody");
  const query = filter || {
    hours: Number(eventFilter.elements.hours.value),
    kind: eventFilter.elements.kind.value,
    search: eventFilter.elements.search.value.trim(),
  };
  clear(body);
  prev.disabled = next.disabled = true;
  status.textContent = "正在查询…";
  $("#log-fallback").hidden = true;
  state.historyCursors = cursors;
  state.historyQuery = query;
  try {
    const { rows, more, dropped } = await request("POST", "/api/history/query", { ...query, before: cursors.at(-1) });
    if (serial !== historyRequest) return;
    state.historyFallback = false;
    for (const row of rows) {
      const time = new Date(row.at * 1000).toLocaleString("zh-CN", { hour12: false });
      const label = el("span", { class: `badge event-${row.kind}`, text: eventLabels[row.kind] || row.kind });
      body.append(el("tr", {}, [time, label, row.client || "—", row.ap || "—", row.detail].map((value) => el("td", {}, [value]))));
    }
    status.textContent = (rows.length ? `第 ${cursors.length} 页 · ${rows.length} 条` : "没有符合条件的记录")
      + (dropped ? ` · 本次运行有 ${dropped} 条记录未写入` : "");
    prev.disabled = cursors.length === 1;
    next.disabled = !more;
    prev.onclick = () => loadHistory(cursors.slice(0, -1), query);
    next.onclick = () => loadHistory([...cursors, rows.at(-1).id], query);
  } catch (error) {
    if (serial !== historyRequest) return;
    await loadLogFallback(error.message, query);
  }
}

async function loadLogFallback(reason, query) {
  const status = $("#history-status"), body = $("#history-table tbody");
  state.historyFallback = true;
  $("#log-fallback").hidden = false;
  $("#log-fallback").textContent = `历史数据库不可用（${reason}）。以下为本次运行的内存记录，重启后丢失。`;
  try {
    const data = await api.log(300);
    clear(body);
    const rows = (data.log || []).filter((row) => {
      if (query.kind && query.kind !== "client" && row.level !== query.kind) return false;
      if (query.search && !row.text.toLowerCase().includes(query.search.toLowerCase())) return false;
      const hours = Number(query.hours || 24);
      return row.at >= Date.now() / 1000 - hours * 3600;
    });
    for (const row of rows) {
      const time = new Date(row.at * 1000).toLocaleString("zh-CN", { hour12: false });
      const label = el("span", { class: `badge event-${row.level}`, text: eventLabels[row.level] || row.level });
      body.append(el("tr", {}, [time, label, "—", "—", row.text].map((value) => el("td", {}, [value]))));
    }
    if (!rows.length) body.append(el("tr", {}, [el("td", { colspan: 5 }, [el("div", { class: "empty", text: "没有符合条件的临时记录" })])]));
    status.textContent = `${rows.length} 条临时记录 · 本次进程共 ${data.count || rows.length} 条`;
    $("#history-prev").disabled = true;
    $("#history-next").disabled = true;
  } catch (error) {
    status.textContent = `历史不可用，内存日志也无法读取：${error.message}`;
  }
}

eventFilter.onsubmit = (event) => { event.preventDefault(); loadHistory(); };
eventFilter.onreset = () => setTimeout(() => loadHistory(), 0);

$("#refresh-wire").onclick = () => { state.wire = null; renderDiagnostics(); };

function updateWireHint() {
  const hint = $("#wire-hint");
  if (!hint) return;
  const kinds = state.wire?.kinds || [];
  hint.textContent = state.wireAt ? `${kinds.length} 种 · 采样于 ${clock(Math.floor(state.wireAt / 1000))}` : "";
}

async function renderDiagnostics() {
  const body = $("#wire-table")?.querySelector("tbody");
  if (!body) return;
  if (!state.wire) {
    try {
      state.wire = await api.wire();
      state.wireAt = Date.now();
    } catch (error) {
      clear(body);
      body.append(el("tr", {}, [el("td", { colspan: 6 }, [el("div", { class: "empty", text: error.message })])]));
      return;
    }
  }
  const kinds = state.wire.kinds || [];
  clear(body);
  if (!kinds.length) body.append(el("tr", {}, [el("td", { colspan: 6 }, [el("div", { class: "empty", text: "还没有收到 AP 的报文" })])]));
  for (const kind of kinds) {
    body.append(el("tr", {}, [
      el("td", { class: "mono", text: kind.label }),
      el("td", { class: "num", text: kind.count }),
      el("td", { class: "num muted", text: kind.bytes }),
      el("td", { class: "num muted", text: kind.last_len }),
      el("td", { class: "muted", text: kind.last_at ? clock(kind.last_at) : "—" }),
      el("td", { class: "mono muted hex", text: kind.redacted ? "已隐去（可能包含凭据）" : (kind.last_hex || "—") }),
    ]));
  }
  updateWireHint();
}

function renderEngineKv() {
  const box = $("#engine-kv");
  if (!box) return;
  const live = state.live || {};
  const engine = live.engine || {};
  const counters = live.counters || {};
  clear(box);
  for (const [key, value] of [
    ["状态", engine.running ? `${phaseName(engine.phase)}${engine.bind ? ` (${engine.bind})` : ""}` : phaseName(engine.phase)],
    ["提示", engine.message || "—"],
    ["已保存状态", live.pending_apply ? "有修改尚未提交给引擎" : "引擎已接收当前保存值"],
    ["发现请求", counters.discovery_requests ?? 0],
    ["加入请求", counters.join_requests ?? 0],
    ["配置下发", counters.configuration_updates ?? 0],
    ["事件", counters.events ?? 0],
    ["错误", counters.errors ?? 0],
  ]) box.append(el("dt", { text: key }), el("dd", { text: String(value) }));
}

function renderMaintenance() {
  renderEngineKv();
  const config = state.config;
  if (!config) return;
  const led = $("#led-form");
  clear(led);
  led.append(field("面板指示灯", toggle(config.led.enabled, (value) => mutate(() => { config.led.enabled = value; }))));
  const push = $("#push-form");
  clear(push);
  push.append(
    field("AP 配置校验和", textInput(config.push.checksum, (value) => mutate(() => { config.push.checksum = value; }), { placeholder: "32 个十六进制字符" }), true),
    field("私钥路径", textInput(config.push.key, (value) => mutate(() => { config.push.key = value; }), { placeholder: "/etc/openac/vendor_key.pem" })),
    field("证书路径", textInput(config.push.certificate, (value) => mutate(() => { config.push.certificate = value; }), { placeholder: "/etc/openac/vendor_cert.pem" })),
    field("发现模板", textInput(config.push.discovery_template, (value) => mutate(() => { config.push.discovery_template = value; }))),
    field("加入模板", textInput(config.push.join_template, (value) => mutate(() => { config.push.join_template = value; }))),
    field("状态模板", textInput(config.push.status_template, (value) => mutate(() => { config.push.status_template = value; }))),
  );
}

$("#restart-engine").onclick = () => confirmChoice("重启协议引擎", "AP 会重新握手，管理页面保持运行。", "重启", async () => {
  try {
    await api.restart();
    toast("协议引擎正在重启");
  } catch (error) { toast(error.message, "error"); }
});

$("#resync-all").onclick = () => {
  if (state.dirty) { toast("请先保存或取消修改，再重新同步", "error"); return; }
  confirmChoice("重新同步所有 AP", "会向所有在线 AP 重新下发当前已保存配置，可能导致短暂断线。", "重新同步", async () => {
    try {
      await api.applySaved();
      toast("已提交重新同步，等待 AP 应答", "ok");
    } catch (error) { toast(error.message, "error"); }
  });
};

/* ---------- view dispatch ---------- */

function renderView(view) {
  if (!state.config) return;
  switch (view) {
    case "overview": renderOverview(); break;
    case "clients": renderClients(); break;
    case "apstatus": renderApStatus(); break;
    case "aps": renderApsTable(); break;
    case "profiles": renderProfiles(); break;
    case "batch": batchOptions(); renderBatch(); break;
    case "roam": renderRoam(); break;
    case "radios": renderRadios(); break;
    case "reports": renderReports(); break;
    case "rates": renderRates(); break;
    case "services": renderServices(); break;
    case "freeauth": renderFreeAuth(); break;
    case "defences": renderDefences(); break;
    case "system": renderSystem(); break;
    case "backup": renderBackup(); break;
    case "logs": break;
    case "diagnostics": renderDiagnostics(); break;
    case "maintenance": renderMaintenance(); break;
    default: break;
  }
  renderLiveOnly();
}

function renderAll() {
  if (!state.config) return;
  renderNavigation();
  renderView(state.view);
  renderLiveOnly();
}

/* ---------- boot ---------- */

async function boot() {
  try {
    state.live = null;
    state.config = await api.config();
    state.saved = clone(state.config);
    state.dirty = false;
    state.scopes = new Set();
    state.confirmedScope = false;
    state.wire = null;
    state.historyFallback = false;
    hideConflict();
    resetBatch();
    renderAll();
    subscribe();
    await refresh();
  } catch (error) {
    if (error.status !== 401) toast(error.message, "error");
  }
}

$("#save-btn").onclick = () => saveAndApply();
$("#cancel-btn").onclick = () => {
  revertScopes(VIEW_SCOPES[state.view] || []);
  toast(state.dirty ? "已取消本页修改，其他页面的修改仍在草稿中" : "已取消本页修改");
};
$("#retry-apply-btn").onclick = () => retryApply();
$("#add-service").onclick = () => {
  const id = [1, 2, 3, 0].find((candidate) => !state.config.services.some((service) => service.id === candidate));
  editService({
    id, ssid: "", enabled: true, hidden: false, band_2g: true, band_5g: true,
    security: "wpa2", psk: "", radius: { address: "", port: 1812, accounting_port: 0, secret: "" },
    vlan: null, client_limit: 0, limit_up_kbps: 0, limit_down_kbps: 0,
  });
};
$("#add-freeauth").onclick = () => editFreeAuth({
  name: "", match_type: "quintuple", src_ip_set: "", dst_ip_set: "", src_mac: "",
  src_port: "", dst_port: "", protocol: "udp", enable: true,
});
window.addEventListener("beforeunload", (event) => {
  if (state.dirty) { event.preventDefault(); event.returnValue = ""; }
});
window.addEventListener("popstate", () => {
  const target = parseHash();
  if (state.dirty && target !== state.view) {
    history.pushState(null, "", `#/${state.view}`);
    askNavigation(target);
    return;
  }
  navigate(target, { push: false, force: true });
});

buildNavigation();
navigate(parseHash(), { push: false, force: true });
if (credentials()) boot(); else showLogin();
