const UI_TOKEN = document.querySelector('meta[name="riglink-ui-token"]')?.content || "";

let state = {
  overview: null,
  host: null,
  update: null,
  workstation: null,
  jobs: null,
  auditEntries: null,
  peerStatuses: {},
  speedTest: null,
  wsTarget: "",
  txTarget: "",
  lcTarget: "",
  devSearch: "",
  devFilter: "all",
  probedFP: "",
  currentLogJobID: "",
  lastDiagPrompt: "",
};
let hostTimer = null;
let updatePollTimer = null;

// Dual-pane file transfer UI state
const txState = {
  initialized: false,
  pollTimer: null,
  lastActiveCount: 0,
  lastTransferPayload: null,
  dragSide: "",
  local: {
    path: "", parent: "", history: [], entries: [], selected: new Set(),
    filter: "", sortKey: "name", sortDir: 1, showHidden: false,
    homeDir: "", desktopDir: "", drives: [], allowedRoots: [], accessMode: "full_host",
    pickerOpen: false, pickerTab: "home", expanded: new Set(), treeCache: {}, treeLoading: new Set(),
  },
  remote: {
    path: "", parent: "", history: [], entries: [], selected: new Set(),
    filter: "", sortKey: "name", sortDir: 1, showHidden: false,
    homeDir: "", desktopDir: "", drives: [], allowedRoots: [], accessMode: "full_host",
    pickerOpen: false, pickerTab: "home", expanded: new Set(), treeCache: {}, treeLoading: new Set(),
  },
};

// Custom modal promise controllers
let modalResolve = null;
let conflictResolve = null;

function openConflictModal(itemName) {
  return new Promise((resolve) => {
    conflictResolve = resolve;
    document.getElementById("conflict-title").textContent = t("conflict_modal_title");
    document.getElementById("conflict-msg").textContent = t("conflict_modal_msg", { name: itemName });
    const chk = document.getElementById("conflict-apply-all");
    if (chk) chk.checked = false;
    document.getElementById("conflict-btn-skip").textContent = t("conflict_btn_skip");
    document.getElementById("conflict-btn-overwrite").textContent = t("conflict_btn_overwrite");
    document.getElementById("conflict-btn-rename").textContent = t("conflict_btn_rename");
    document.getElementById("conflict-backdrop").classList.remove("hidden");
    setTimeout(() => {
      document.getElementById("conflict-btn-overwrite")?.focus();
    }, 10);
  });
}

function resolveConflictModal(action) {
  const chk = document.getElementById("conflict-apply-all");
  const applyAll = !!(chk && chk.checked);
  document.getElementById("conflict-backdrop").classList.add("hidden");
  const r = conflictResolve;
  conflictResolve = null;
  if (r) {
    r(action ? { action, applyAll } : null);
  }
}

function openModal({ title, badge, badgeClass, bodyHTML, inputValue, inputPlaceholder, okText, okDanger, focusCancel }) {
  return new Promise((resolve) => {
    modalResolve = resolve;
    document.getElementById("modal-title").textContent = title || t("modal_confirm");
    const badgeEl = document.getElementById("modal-badge");
    if (badge) {
      badgeEl.textContent = badge;
      badgeEl.className = "tag " + (badgeClass || "tag-muted");
      badgeEl.classList.remove("hidden");
    } else {
      badgeEl.classList.add("hidden");
    }
    document.getElementById("modal-body").innerHTML = bodyHTML || "";
    const inpWrap = document.getElementById("modal-input-wrap");
    const inp = document.getElementById("modal-input");
    if (inputValue !== undefined) {
      inpWrap.classList.remove("hidden");
      inp.value = inputValue;
      inp.placeholder = inputPlaceholder || "";
    } else {
      inpWrap.classList.add("hidden");
      inp.value = "";
    }
    const btnCancel = document.getElementById("modal-btn-cancel");
    const btnOk = document.getElementById("modal-btn-ok");
    btnCancel.textContent = t("modal_cancel");
    btnOk.textContent = okText || t("modal_confirm");
    btnOk.className = (okDanger ? "btn-danger" : "btn-primary") + " btn-sm";

    document.getElementById("modal-backdrop").classList.remove("hidden");
    setTimeout(() => {
      if (inputValue !== undefined) {
        inp.focus();
        inp.select();
      } else if (focusCancel) {
        btnCancel.focus();
      } else {
        btnOk.focus();
      }
    }, 10);
  });
}

function closeModal(val) {
  document.getElementById("modal-backdrop").classList.add("hidden");
  const r = modalResolve;
  modalResolve = null;
  if (r) r(val);
}

function confirmModal() {
  const inpWrap = document.getElementById("modal-input-wrap");
  if (!inpWrap.classList.contains("hidden")) {
    closeModal(document.getElementById("modal-input").value);
  } else {
    closeModal(true);
  }
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    closeCtxMenu();
    closeDirPickers();
    if (conflictResolve) resolveConflictModal(null);
    if (modalResolve) closeModal(null);
  } else if (e.key === "Enter" && modalResolve && !document.getElementById("modal-input-wrap").classList.contains("hidden")) {
    e.preventDefault();
    confirmModal();
  }
});

async function api(path, options = {}) {
  const headers = Object.assign(
    { "X-RigLink-UI-Token": UI_TOKEN },
    options.body ? { "Content-Type": "application/json" } : {},
    options.headers || {}
  );
  const res = await fetch(path, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.data = data;
    throw err;
  }
  return data;
}

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.add("hidden"), 2800);
}

function setFooter(text, dotColor = "") {
  document.getElementById("footer-text").textContent = text;
  document.getElementById("footer-dot").className = "dot" + (dotColor ? " " + dotColor : "");
}

function copyStr(str, msg) {
  if (!str) {
    toast(t("toast_nothing_copy"));
    return;
  }
  navigator.clipboard.writeText(str).then(
    () => toast(msg || t("toast_copied")),
    () => toast(t("toast_copy_fail"))
  );
}

function copyElement(id, msg) {
  const el = document.getElementById(id);
  copyStr(el ? el.textContent : "", msg);
}

function renderOTPCells(code, active) {
  const digits = active && code && code.length === 6 ? code.split("") : ["-", "-", "-", "-", "-", "-"];
  const cls = active && code && code.length === 6 ? "otp-cell" : "otp-cell muted";
  return digits.slice(0, 3).map((d) => `<span class="${cls}">${esc(d)}</span>`).join("") +
    `<span class="otp-gap"></span>` +
    digits.slice(3, 6).map((d) => `<span class="${cls}">${esc(d)}</span>`).join("");
}

// --- Bilingual Language Switcher ---
async function setLanguage(pref, persist = true) {
  langPref = (pref === "auto" || pref === "en" || pref === "zh-CN") ? pref : "zh-CN";
  currentLang = resolveLangPref(langPref);
  try { localStorage.setItem("riglink_lang", langPref); } catch {}
  const langSel = document.getElementById("pref-language");
  if (langSel) langSel.value = langPref;
  applyStaticI18n();
  renderOverviewDynamic();
  renderHostDynamic(false);
  renderUpdateState();
  if (state.workstation) renderWorkstationDynamic(state.workstation);
  if (state.jobs) renderJobsDynamic(state.jobs);
  if (state.auditEntries) renderAuditLogs(state.auditEntries);
  if (state.speedTest) renderSpeedTestCard(state.speedTest);
  if (txState.initialized) {
    renderTxRows("local");
    renderTxRows("remote");
    updateSendButtons();
    if (txState.lastTransferPayload) renderTransferQueue(txState.lastTransferPayload);
  }
  if (persist) {
    api("/ui/api/prefs", { method: "POST", body: JSON.stringify({ language: langPref }) })
      .then((p) => { if (state.overview) state.overview.prefs = p; })
      .catch(() => {});
  }
}

async function saveLanguagePref(pref) {
  await setLanguage(pref, true);
  toast(t("toast_pref_saved"));
}

// --- Navigation ---
function switchTab(tab) {
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
  if (tab === "devices") {
    loadOverview();
  } else if (tab === "workstation") {
    refreshWorkstation(false);
    refreshJobs();
  } else if (tab === "transfer") {
    initTransferTab();
  } else if (tab === "security") {
    refreshHostState(true);
    refreshUpdateState();
    refreshAuditLogs();
  } else if (tab === "mcp") {
    loadOverview();
  }
}

document.querySelectorAll(".nav-btn").forEach((b) => {
  b.addEventListener("click", () => switchTab(b.dataset.tab));
});

// --- Overview & Host Status ---
async function loadOverview() {
  try {
    const data = await api("/ui/api/overview");
    state.overview = data;
    if (data.prefs?.language && !window.__riglinkLangBooted) {
      window.__riglinkLangBooted = true;
      langPref = (data.prefs.language === "auto" || data.prefs.language === "en" || data.prefs.language === "zh-CN")
        ? data.prefs.language
        : "auto";
      currentLang = resolveLangPref(langPref);
      try { localStorage.setItem("riglink_lang", langPref); } catch {}
      applyStaticI18n();
    }
    if (data.version) {
      const verEl = document.getElementById("sb-version");
      if (verEl) verEl.textContent = data.version;
    }
    renderOverviewDynamic();
  } catch (e) {
    setFooter(t("toast_op_fail", { err: e.message }), "rose");
  }
}

function renderOverviewDynamic() {
  const data = state.overview;
  if (!data) return;

  const ips = data.local_ips || [];
  const primaryV4 = ips.find((x) => !x.includes(":")) || "";
  const primaryV6 = ips.find((x) => x.includes(":")) || "";
  const shownIPs = [primaryV4, primaryV6 ? t("footer_ipv6_ready") : ""].filter(Boolean).join(" · ");
  const footerIPsEl = document.getElementById("footer-ips");
  footerIPsEl.textContent = shownIPs;
  footerIPsEl.title = ips.join("\n");

  const warnEl = document.getElementById("global-warn");
  if (data.net_warnings && data.net_warnings.length > 0) {
    warnEl.textContent = t("proxy_warn_prefix") + data.net_warnings[0];
    warnEl.classList.remove("hidden");
  } else {
    warnEl.classList.add("hidden");
  }

  const peerCount = document.getElementById("nav-peer-count");
  const mcpTag = document.getElementById("mcp-status-tag");
  const peers = data.peers || [];
  const enabledPeers = peers.filter((p) => p.enabled !== false);

  // Sync desktop preferences controls
  if (data.prefs) {
    const langSel = document.getElementById("pref-language");
    if (langSel) langSel.value = data.prefs.language || langPref || "auto";
    const closeSw = document.getElementById("pref-close-tray");
    if (closeSw) closeSw.checked = (data.prefs.close_action || "tray") === "tray";
    const launchSw = document.getElementById("pref-launch-login");
    if (launchSw) launchSw.checked = !!data.prefs.launch_at_login;
    const launchWrap = document.getElementById("pref-launch-login-wrap");
    if (launchWrap && data.autostart_supported === false) launchWrap.classList.add("hidden");
    const asChk = document.getElementById("pref-autostart-host");
    if (asChk) asChk.checked = !!data.prefs.autostart_host;
  }

  peerCount.textContent = `${enabledPeers.length}/${peers.length}`;
  peerCount.classList.toggle("ok", enabledPeers.length > 0);

  if (data.peer && data.peer.paired && enabledPeers.length > 0) {
    const displayHost = data.peer.display || data.peer.host_name;
    mcpTag.textContent = enabledPeers.length > 1
      ? t("mcp_status_multi", { n: enabledPeers.length })
      : t("mcp_status_ready", { host: displayHost });
    mcpTag.className = "tag tag-green";
    setFooter(t("footer_paired", { host: displayHost }), "green");
  } else if (peers.length > 0) {
    mcpTag.textContent = t("mcp_status_disabled");
    mcpTag.className = "tag tag-amber";
    setFooter(t("footer_all_disabled"), "amber");
  } else {
    mcpTag.textContent = t("mcp_status_unpaired");
    mcpTag.className = "tag tag-amber";
    setFooter(t("footer_ready"));
  }

  renderDevicesGrid(peers);
  syncTargetSelectors(enabledPeers, data.active_peer_id || "");

  document.getElementById("mcp-json").textContent = data.mcp_json || "";
  document.getElementById("mcp-exe-path").textContent = data.exe_path || "";
}

function syncTargetSelectors(enabledPeers, activeID) {
  const validIDs = new Set((enabledPeers || []).map((p) => p.id));
  const fallbackID = validIDs.has(activeID) ? activeID : ((enabledPeers && enabledPeers[0]?.id) || "");
  if (!state.wsTarget || !validIDs.has(state.wsTarget)) state.wsTarget = fallbackID;
  if (!state.txTarget || !validIDs.has(state.txTarget)) state.txTarget = fallbackID;
  if (!state.lcTarget || !validIDs.has(state.lcTarget)) state.lcTarget = fallbackID;

  const multi = (enabledPeers || []).length > 1;
  const optsHTML = (enabledPeers || []).map((p) => `<option value="${esc(p.id)}">${esc(p.display || p.host_name)}</option>`).join("");

  [
    { el: document.getElementById("ws-target-select"), val: state.wsTarget },
    { el: document.getElementById("tx-remote-target"), val: state.txTarget },
    { el: document.getElementById("lc-target-select"), val: state.lcTarget },
  ].forEach(({ el, val }) => {
    if (!el) return;
    el.innerHTML = optsHTML;
    if (val) el.value = val;
    el.classList.toggle("hidden", !multi);
  });
  const txRemoteName = document.getElementById("tx-remote-name");
  if (txRemoteName) txRemoteName.classList.toggle("hidden", multi);
}

function openAddDevice() {
  switchTab("connect");
  setTimeout(() => document.getElementById("connect-input")?.focus(), 40);
}

function onDevSearch(val) {
  state.devSearch = (val || "").trim().toLowerCase();
  renderDevicesGrid(state.overview?.peers || []);
}

function setDevFilter(filter) {
  state.devFilter = filter || "all";
  document.querySelectorAll("#tab-devices .seg-tab").forEach((b) => {
    b.classList.toggle("active", b.dataset.devfilter === state.devFilter);
  });
  renderDevicesGrid(state.overview?.peers || []);
}

function openPeerInTab(id, tab) {
  if (tab === "workstation") {
    state.wsTarget = id;
    switchTab("workstation");
  } else if (tab === "transfer") {
    state.txTarget = id;
    txState.remote.path = "";
    txState.remote.history = [];
    txState.remote.selected.clear();
    switchTab("transfer");
  } else if (tab === "linkcheck") {
    state.lcTarget = id;
    document.getElementById("lc-speed-card")?.classList.add("hidden");
    switchTab("linkcheck");
    runLinkCheck(false);
  }
}

function renderDevicesGrid(peers) {
  const grid = document.getElementById("dev-grid");
  if (!grid) return;
  if (!peers || !peers.length) {
    grid.innerHTML = `
      <div class="dev-empty-card">
        <div>${esc(t("dev_empty"))}</div>
        <button class="btn-primary btn-sm" onclick="openAddDevice()">${esc(t("btn_add_first_device"))}</button>
      </div>
    `;
    return;
  }

  const q = state.devSearch || "";
  const f = state.devFilter || "all";
  const filtered = peers.filter((p) => {
    const enabled = p.enabled !== false;
    const st = state.peerStatuses[p.id];
    if (f === "enabled" && !enabled) return false;
    if (f === "online" && !(enabled && st && st.online)) return false;
    if (q) {
      const hay = [p.display, p.alias, p.host_name, p.device_id, p.cert_short, ...(p.endpoints || [])].join(" ").toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (!filtered.length) {
    grid.innerHTML = `<div class="dev-empty-card"><div>${esc(t("dev_empty_filter"))}</div></div>`;
    return;
  }

  grid.innerHTML = filtered.map((p) => {
    const enabled = p.enabled !== false;
    const isDefault = enabled && !!p.active;
    const st = state.peerStatuses[p.id];
    const primaryEP = (st && st.endpoint) || (p.endpoints && p.endpoints[0]) || "";
    const metaParts = [p.device_id, p.cert_short];
    if (p.alias && p.host_name && p.alias !== p.host_name) metaParts.push(p.host_name);
    if (primaryEP) metaParts.push(primaryEP);

    let statusCls = "";
    let dotCls = "";
    let statusTxt = "";
    if (!enabled) {
      dotCls = "";
      statusTxt = t("dev_status_disabled");
    } else if (st && st.online) {
      statusCls = "ok";
      dotCls = "green";
      statusTxt = t("dev_status_online", { rtt: (st.rtt_ms || 0).toFixed(1) });
    } else if (st && st.online === false && st.enabled !== false) {
      statusCls = "bad";
      dotCls = "rose";
      statusTxt = t("dev_status_offline");
    } else {
      dotCls = "amber";
      statusTxt = t("dev_status_ready");
    }

    return `
      <div class="dev-card ${enabled ? "" : "is-disabled"}">
        <div class="dev-card-top">
          <div class="dev-card-head-left">
            <span class="dev-card-title" title="${esc(p.display || p.host_name)}">${esc(p.display || p.host_name)}</span>
            ${isDefault ? `<span class="tag tag-green">${esc(t("dev_default_tag"))}</span>` : ""}
          </div>
          <div class="dev-card-head-right">
            <button class="dev-icon-btn ${isDefault ? "starred" : ""}" onclick="activatePeerByID('${esc(p.id)}')" title="${esc(t("dev_set_default_title"))}">${isDefault ? "★" : "☆"}</button>
            <label class="dev-power-pill" title="${esc(enabled ? t("dev_enabled_state") : t("dev_disabled_state"))}">
              <span class="dev-power-lbl">${esc(enabled ? t("dev_enabled_state") : t("dev_disabled_state"))}</span>
              <span class="sw"><input type="checkbox" ${enabled ? "checked" : ""} onchange="togglePeerEnabled('${esc(p.id)}', this.checked)" /><span class="sw-track"></span></span>
            </label>
            <button class="dev-icon-btn del" onclick="removeSavedPeer('${esc(p.id)}')" title="${esc(t("dev_remove_title"))}">✕</button>
          </div>
        </div>
        <div class="dev-card-body">
          <div class="dev-card-meta" title="${esc(metaParts.join(" · "))}">${esc(metaParts.join(" · "))}</div>
          <div class="dev-card-status ${statusCls} mt-6">
            <span class="dot ${dotCls}"></span>
            <span>${esc(statusTxt)}</span>
          </div>
        </div>
        <div class="dev-card-actions">
          <button class="btn-outline btn-xs" ${enabled ? "" : "disabled"} onclick="openPeerInTab('${esc(p.id)}', 'workstation')">${esc(t("dev_btn_ws"))}</button>
          <button class="btn-outline btn-xs" ${enabled ? "" : "disabled"} onclick="openPeerInTab('${esc(p.id)}', 'transfer')">${esc(t("dev_btn_tx"))}</button>
          <button class="btn-outline btn-xs" ${enabled ? "" : "disabled"} onclick="openPeerInTab('${esc(p.id)}', 'linkcheck')">${esc(t("dev_btn_lc"))}</button>
          <button class="btn-ghost btn-xs" style="margin-left:auto" onclick="renamePeerAliasByID('${esc(p.id)}')">${esc(t("dev_btn_edit"))}</button>
        </div>
      </div>
    `;
  }).join("");
}

async function togglePeerEnabled(id, enabled) {
  const peer = (state.overview?.peers || []).find((p) => p.id === id);
  const display = peer ? (peer.display || peer.host_name) : id;
  try {
    await api("/ui/api/peers/toggle", { method: "POST", body: JSON.stringify({ id, enabled: !!enabled }) });
    if (!enabled) {
      delete state.peerStatuses[id];
    }
    toast(enabled ? t("toast_peer_enabled", { host: display }) : t("toast_peer_disabled", { host: display }));
    await loadOverview();
    if (enabled) probeAllPeers(true);
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
    await loadOverview();
  }
}

function peerDisplayByID(id) {
  const p = (state.overview?.peers || []).find((x) => x.id === id);
  return p ? (p.display || p.host_name) : (state.overview?.peer?.display || state.overview?.peer?.host_name || t("tx_remote"));
}

function onWSTargetChange(id) {
  state.wsTarget = id;
  closeJobLogs();
  refreshWorkstation(false);
  refreshJobs();
}

function onTxTargetChange(id) {
  state.txTarget = id;
  txState.remote.path = "";
  txState.remote.history = [];
  txState.remote.selected.clear();
  txState.remote.expanded.clear();
  txState.remote.treeCache = {};
  txState.remote.treeLoading.clear();
  closeDirPickers();
  loadSideRoots("remote");
}

function onLCTargetChange(id) {
  state.lcTarget = id;
  document.getElementById("lc-speed-card")?.classList.add("hidden");
  runLinkCheck(false);
}

async function activatePeerByID(id) {
  const peer = (state.overview?.peers || []).find((p) => p.id === id);
  const display = peer ? (peer.display || peer.host_name) : id;
  try {
    await api("/ui/api/peers/activate", { method: "POST", body: JSON.stringify({ id }) });
    state.wsTarget = id;
    state.txTarget = id;
    state.lcTarget = id;
    txState.initialized = false;
    txState.remote.path = "";
    state.workstation = null;
    state.jobs = null;
    toast(t("toast_peer_switched", { host: display }));
    await loadOverview();
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

async function renamePeerAliasByID(id) {
  const peer = (state.overview?.peers || []).find((p) => p.id === id) || state.overview?.peer;
  const hostName = peer?.host_name || id;
  const currentAlias = peer?.alias || "";
  const val = await openModal({
    title: t("modal_alias_title"),
    bodyHTML: esc(t("modal_alias_desc", { host: hostName })),
    inputValue: currentAlias,
    inputPlaceholder: hostName,
    okText: t("modal_confirm"),
  });
  if (val === null) return;
  try {
    await api("/ui/api/peers/rename", { method: "POST", body: JSON.stringify({ id, alias: val.trim() }) });
    toast(t("toast_peer_aliased"));
    await loadOverview();
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

async function removeSavedPeer(id) {
  const peer = (state.overview?.peers || []).find((p) => p.id === id);
  const display = peer ? (peer.display || peer.host_name) : id;
  const ok = await openModal({
    title: t("dev_remove_title"),
    bodyHTML: esc(t("confirm_remove_peer", { host: display })),
    okText: t("btn_remove_peer"),
    okDanger: true,
    focusCancel: true,
  });
  if (!ok) return;
  try {
    await api("/ui/api/peers/remove", { method: "POST", body: JSON.stringify({ id }) });
    delete state.peerStatuses[id];
    toast(t("toast_peer_removed", { host: display }));
    await loadOverview();
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

async function probeAllPeers(silent = false) {
  try {
    const d = await api("/ui/api/peers/probe-all", { method: "POST" });
    for (const s of d.statuses || []) {
      state.peerStatuses[s.id] = s;
    }
    renderOverviewDynamic();
  } catch (e) {
    if (!silent) toast(t("toast_op_fail", { err: e.message }));
  }
}

async function refreshHostState(populateForm = false) {
  try {
    const d = await api("/ui/api/host/state");
    state.host = d;
    renderHostDynamic(populateForm);

    const running = !!d.running;
    if (running && !hostTimer) {
      hostTimer = setInterval(() => refreshHostState(false), 3000);
    } else if (!running && hostTimer) {
      clearInterval(hostTimer);
      hostTimer = null;
    }
  } catch (e) {
    console.error(e);
  }
}

function renderHostDynamic(populateForm = false) {
  const d = state.host;
  if (!d) return;
  const running = !!d.running;

  document.getElementById("sb-host-dot").className = "dot " + (running ? "green" : "");
  document.getElementById("sb-host-label").textContent = running ? t("sb_host_on") : t("sb_host_off");
  const sbBtn = document.getElementById("sb-host-toggle");
  sbBtn.className = "host-chip" + (running ? " on" : "");

  const tag = document.getElementById("host-state-tag");
  tag.textContent = running ? t("sb_host_on") : t("sb_host_off");
  tag.className = "tag " + (running ? "tag-green" : "tag-muted");

  const mainBtn = document.getElementById("btn-host-main");
  mainBtn.textContent = running ? t("btn_host_disable") : t("btn_host_enable");
  mainBtn.className = running ? "btn-danger btn-xs" : "btn-primary btn-xs";

  document.getElementById("btn-copy-code").disabled = !(running && d.pairing_active);
  document.getElementById("btn-rotate-code").disabled = !running;
  document.getElementById("btn-copy-ticket").disabled = !(running && d.ticket);

  if (running) {
    document.getElementById("host-code-display").innerHTML = renderOTPCells(d.pairing_code, !!d.pairing_active);
    document.getElementById("host-ttl-txt").textContent = d.pairing_active
      ? t("host_ttl_remaining", { sec: d.pairing_expires_in_s })
      : t("host_ttl_click_refresh");
    document.getElementById("host-fp-line").textContent = d.cert_short || "-";
    const eps = (d.endpoints || []).filter((x) => !x.startsWith("127.0.0.1:"));
    const epText = (eps.length ? eps : d.endpoints || []).slice(0, 3).join("  |  ");
    const epEl = document.getElementById("host-ep-line");
    epEl.textContent = epText || "-";
    epEl.title = (d.endpoints || []).join("\n");
  } else {
    document.getElementById("host-code-display").innerHTML = renderOTPCells("", false);
    document.getElementById("host-ttl-txt").textContent = "";
    document.getElementById("host-fp-line").textContent = t("host_fp_placeholder");
    document.getElementById("host-ep-line").textContent = t("host_ep_placeholder");
  }

  const devs = d.paired_devices || [];
  document.getElementById("sec-dev-count").textContent = t("sec_dev_count", { n: devs.length });
  document.getElementById("sec-devices-list").innerHTML = devs.length
    ? devs.map((dev) => `
        <div class="list-row">
          <div>
            <div class="row-gap">
              <strong>${esc(dev.device_name)}</strong>
              ${dev.suspended ? `<span class="tag tag-amber">${esc(t("tag_suspended"))}</span>` : ""}
            </div>
            <div class="muted-inline mono">${esc(dev.client_id)} · ${esc((dev.paired_at || "").slice(0, 16).replace("T", " "))}</div>
          </div>
          <div class="row-gap">
            <button class="btn-outline btn-xs" onclick="toggleSuspendDevice('${esc(dev.client_id)}', ${!dev.suspended})">${esc(dev.suspended ? t("btn_unsuspend") : t("btn_suspend"))}</button>
            <button class="btn-danger btn-xs" onclick="revokeDevice('${esc(dev.client_id)}')">${esc(t("btn_revoke"))}</button>
          </div>
        </div>
      `).join("")
    : `<div class="empty-inline">${esc(t("sec_devices_empty"))}</div>`;

  document.getElementById("sec-host-logs").textContent = (d.logs && d.logs.length)
    ? d.logs.join("\n")
    : (running ? t("sec_logs_waiting") : t("sec_logs_off"));

  document.getElementById("cfg-roots-chips").innerHTML = (d.roots_status || []).map((r) => `
    <span class="chip"><span class="dot ${r.exists ? "green" : "amber"}"></span><span class="mono">${esc(r.path)}</span></span>
  `).join("");

  if (populateForm && d.config) {
    const c = d.config;
    document.getElementById("cfg-access-mode").value = c.access_mode || "scoped";
    document.getElementById("cfg-shell").value = c.default_shell || "powershell";
    document.getElementById("cfg-roots").value = (c.allowed_roots || []).join("\n");
    document.getElementById("cfg-listen").value = c.listen_addr || ":8787";
    document.getElementById("cfg-udp").value = c.udp_discovery_port ?? 8788;
    document.getElementById("cfg-vram").value = c.min_free_vram_mb || 512;
    document.getElementById("cfg-coord-url").value = c.coord_url || "";
    document.getElementById("cfg-coord-secret").value = c.coord_secret || "";
    document.getElementById("cfg-relay-url").value = c.relay_url || "";
    document.getElementById("cfg-enable-shell").checked = !!c.enable_shell;
    document.getElementById("cfg-p2p").checked = !!c.p2p_enabled;
    syncRootsVisibility();
  }
}

function syncRootsVisibility() {
  const mode = document.getElementById("cfg-access-mode")?.value || "scoped";
  const wrap = document.getElementById("cfg-roots-wrap");
  if (wrap) wrap.classList.toggle("hidden", mode === "full_host");
}

function switchSecLogTab(tab) {
  const isAudit = tab !== "runtime";
  document.querySelectorAll("#tab-security .seg-tab").forEach((b) => {
    b.classList.toggle("active", b.dataset.logtab === (isAudit ? "audit" : "runtime"));
  });
  document.getElementById("sec-panel-audit")?.classList.toggle("hidden", !isAudit);
  document.getElementById("sec-panel-runtime")?.classList.toggle("hidden", isAudit);
  document.getElementById("sec-audit-actions")?.classList.toggle("hidden", !isAudit);
  document.getElementById("sec-runtime-actions")?.classList.toggle("hidden", isAudit);
}

async function toggleHostQuick() {
  const running = !!state.host?.running;
  try {
    if (running) {
      await api("/ui/api/host/stop", { method: "POST" });
      toast(t("toast_host_stopped"));
    } else {
      await api("/ui/api/host/start", { method: "POST" });
      toast(t("toast_host_started"));
    }
    await refreshHostState(true);
    await loadOverview();
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

async function rotatePairingCode() {
  try {
    await api("/ui/api/host/rotate-code", { method: "POST" });
    toast(t("toast_code_rotated"));
    refreshHostState(false);
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

function copyHostCode() {
  copyStr(state.host?.pairing_code || "", t("toast_copied_code"));
}

function copyHostTicket() {
  copyStr(state.host?.ticket || "", t("toast_copied_ticket"));
}

function copyFirewallCmd() {
  copyStr(state.host?.firewall_cmd || "", t("toast_copied_fw"));
}

// --- Built-in Auto-Update Engine UI ---
async function refreshUpdateState() {
  try {
    const d = await api("/ui/api/update/state");
    state.update = d;
    renderUpdateState();
    manageUpdatePoll(d);
  } catch (e) {
    console.error(e);
  }
}

async function checkForUpdates(isAuto = false) {
  if (!isAuto) {
    const stEl = document.getElementById("upd-status-txt");
    if (stEl) stEl.textContent = t("upd_status_checking");
  }
  try {
    const d = await api("/ui/api/update/check", { method: "POST", body: JSON.stringify({ auto: isAuto }) });
    state.update = d;
    renderUpdateState();
    manageUpdatePoll(d);
  } catch (e) {
    if (!isAuto) toast(t("toast_op_fail", { err: e.message }));
  }
}

async function applyUpdate() {
  try {
    const d = await api("/ui/api/update/apply", { method: "POST" });
    state.update = d;
    renderUpdateState();
    manageUpdatePoll(d);
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

async function relaunchApp() {
  toast(t("toast_relaunching"));
  try {
    await api("/ui/api/update/relaunch", { method: "POST" });
  } catch {}
}

async function saveAutoUpdatePref(enabled) {
  try {
    const p = await api("/ui/api/prefs", { method: "POST", body: JSON.stringify({ auto_check_updates: !!enabled }) });
    if (state.overview) state.overview.prefs = p;
    if (state.update) state.update.auto_check_updates = !!enabled;
    toast(t("toast_pref_saved"));
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

async function saveCloseActionPref(action) {
  try {
    const p = await api("/ui/api/prefs", { method: "POST", body: JSON.stringify({ close_action: action }) });
    if (state.overview) state.overview.prefs = p;
    toast(t("toast_pref_saved"));
  } catch (e) {
    const sw = document.getElementById("pref-close-tray");
    if (sw) sw.checked = action !== "tray";
    toast(t("toast_op_fail", { err: e.message }));
  }
}

async function saveLaunchAtLoginPref(enabled) {
  try {
    const p = await api("/ui/api/prefs", { method: "POST", body: JSON.stringify({ launch_at_login: !!enabled }) });
    if (state.overview) state.overview.prefs = p;
    toast(t("toast_pref_saved"));
  } catch (e) {
    const chk = document.getElementById("pref-launch-login");
    if (chk) chk.checked = !enabled;
    toast(t("toast_op_fail", { err: e.message }));
  }
}

async function saveAutoStartHostPref(enabled) {
  try {
    const p = await api("/ui/api/prefs", { method: "POST", body: JSON.stringify({ autostart_host: !!enabled }) });
    if (state.overview) state.overview.prefs = p;
    toast(t("toast_pref_saved"));
  } catch (e) {
    const chk = document.getElementById("pref-autostart-host");
    if (chk) chk.checked = !enabled;
    toast(t("toast_op_fail", { err: e.message }));
  }
}

function openUpdatesCard(startDownload = false) {
  switchTab("security");
  const card = document.getElementById("sec-updates-card");
  if (card) card.scrollIntoView({ behavior: "smooth", block: "nearest" });
  if (startDownload && state.update?.check?.has_update) {
    applyUpdate();
  } else if (!state.update || state.update.status === "idle") {
    checkForUpdates(false);
  }
}

function manageUpdatePoll(d) {
  if (d && d.status === "downloading") {
    if (!updatePollTimer) updatePollTimer = setInterval(refreshUpdateState, 400);
  } else if (updatePollTimer) {
    clearInterval(updatePollTimer);
    updatePollTimer = null;
  }
}

function renderUpdateState() {
  const d = state.update;
  if (!d) return;

  const curVer = d.current_version || state.overview?.version || "v0.1.0";
  const kindEl = document.getElementById("upd-install-kind");
  const verEl = document.getElementById("upd-cur-ver");
  const stEl = document.getElementById("upd-status-txt");
  const autoChk = document.getElementById("pref-auto-update");
  const progWrap = document.getElementById("upd-progress-wrap");
  const progBar = document.getElementById("upd-progress-bar");
  const btnCheck = document.getElementById("btn-upd-check");
  const btnApply = document.getElementById("btn-upd-apply");
  const btnRelaunch = document.getElementById("btn-upd-relaunch");
  const notesLink = document.getElementById("upd-notes-link");
  const sbDot = document.getElementById("sb-update-dot");
  const banner = document.getElementById("update-banner");
  const bannerTxt = document.getElementById("update-banner-txt");
  const bannerNotes = document.getElementById("update-banner-notes");

  if (kindEl) kindEl.textContent = d.install_kind === "installer" ? t("upd_kind_installer") : t("upd_kind_portable");
  if (verEl) verEl.textContent = curVer;
  if (autoChk) autoChk.checked = !!d.auto_check_updates;

  const hasUpdate = !!d.check?.has_update;
  const latest = d.check?.latest_version || "";
  const notesUrl = d.check?.notes_url || d.releases_url || "";
  const assetSize = d.check?.asset?.sizeBytes ? fmtBytes(d.check.asset.sizeBytes) : "-";

  if (sbDot) sbDot.classList.toggle("hidden", !(hasUpdate && d.status !== "ready"));
  if (banner) {
    const showBanner = hasUpdate && d.status === "available";
    banner.classList.toggle("hidden", !showBanner);
    if (showBanner && bannerTxt) {
      bannerTxt.textContent = t("upd_banner_text", { latest, current: curVer });
      if (bannerNotes && notesUrl) bannerNotes.href = notesUrl;
    }
  }

  if (notesLink) {
    notesLink.href = notesUrl || "#";
    notesLink.classList.toggle("hidden", !notesUrl);
  }
  if (progWrap) progWrap.classList.toggle("hidden", d.status !== "downloading");
  if (progBar) progBar.style.width = `${d.progress_pct || 0}%`;

  if (btnCheck) btnCheck.disabled = d.status === "checking" || d.status === "downloading";
  if (btnApply) btnApply.classList.toggle("hidden", !(hasUpdate && (d.status === "available" || d.status === "error")));
  if (btnRelaunch) btnRelaunch.classList.toggle("hidden", !(d.status === "ready" && d.apply?.mode === "portable"));

  if (!stEl) return;
  switch (d.status) {
    case "checking":
      stEl.textContent = t("upd_status_checking");
      break;
    case "up_to_date":
      stEl.textContent = t("upd_status_up_to_date", { ver: curVer });
      break;
    case "available":
      stEl.textContent = t("upd_status_available", { latest, current: curVer, size: assetSize });
      break;
    case "downloading":
      stEl.textContent = t("upd_status_downloading", { pct: d.progress_pct || 0 });
      break;
    case "ready":
      stEl.textContent = d.apply?.mode === "installer"
        ? t("upd_status_ready_installer", { ver: d.apply?.new_version || latest })
        : t("upd_status_ready_portable", { ver: d.apply?.new_version || latest });
      break;
    case "error":
      stEl.textContent = t("upd_status_error", { err: d.error || "unknown" });
      break;
    default:
      stEl.textContent = t("upd_status_idle", { ver: curVer });
  }
}

// --- Controller: Unified Ticket / IP Connect & LAN Scan ---
function toggleLanPopover() {
  const el = document.getElementById("lan-drawer");
  const willShow = el.classList.contains("hidden");
  el.classList.toggle("hidden");
  if (willShow) scanLAN();
}

function toggleCoordInline() {
  document.getElementById("coord-inline").classList.toggle("hidden");
}

async function scanLAN() {
  const list = document.getElementById("lan-list");
  list.innerHTML = `<div class="empty-inline">${esc(t("lan_scanning"))}</div>`;
  try {
    const data = await api("/ui/api/discover");
    const hosts = data.hosts || [];
    if (!hosts.length) {
      list.innerHTML = `<div class="empty-inline">${esc(t("lan_none"))}</div>`;
      return;
    }
    list.innerHTML = hosts.map((h) => {
      const ep = (h.endpoints && h.endpoints[0]) || "";
      return `
        <div class="lan-row">
          <div>
            <strong>${esc(h.host_name)}</strong>
            <span class="muted-inline mono"> · ${esc(ep)} · ${esc(h.cert_sha256_short)}</span>
          </div>
          <button class="btn-primary btn-xs" onclick="pickHost('${esc(ep)}')">${esc(t("btn_fill"))}</button>
        </div>
      `;
    }).join("");
  } catch (e) {
    list.innerHTML = `<div class="empty-inline">${esc(e.message)}</div>`;
  }
}

function pickHost(ep) {
  document.getElementById("connect-input").value = ep;
  document.getElementById("lan-drawer").classList.add("hidden");
  probeCertOnly();
  document.getElementById("connect-code").focus();
}

async function lookupCoordDevices() {
  const coord_url = document.getElementById("pair-coord-url").value.trim();
  const coord_secret = document.getElementById("pair-coord-secret").value.trim();
  const list = document.getElementById("coord-list");
  if (!coord_url) return toast(t("toast_need_coord_url"));
  list.innerHTML = `<div class="empty-inline">${esc(t("coord_loading"))}</div>`;
  try {
    const data = await api("/ui/api/coord/devices", {
      method: "POST",
      body: JSON.stringify({ coord_url, coord_secret }),
    });
    const devs = data.devices || [];
    if (!devs.length) {
      list.innerHTML = `<div class="empty-inline">${esc(t("coord_none"))}</div>`;
      return;
    }
    list.innerHTML = devs.map((d) => {
      const ep = (d.candidates && d.candidates[0]) || "";
      return `
        <div class="lan-row">
          <span><strong>${esc(d.host_name)}</strong> <span class="muted-inline mono">${esc(ep)}</span></span>
          <button class="btn-outline btn-xs" onclick="pickHost('${esc(ep)}')">${esc(t("btn_fill"))}</button>
        </div>
      `;
    }).join("");
  } catch (e) {
    list.innerHTML = `<div class="empty-inline">${esc(e.message)}</div>`;
  }
}

function onConnectInputChange() {
  state.probedFP = "";
  const val = document.getElementById("connect-input").value.trim();
  const codeInput = document.getElementById("connect-code");
  if (val.toLowerCase().startsWith("riglink://")) {
    try {
      const u = new URL(val.replace(/^riglink:\/\//i, "https://"));
      const code = u.searchParams.get("code") || "";
      if (code) codeInput.value = code;
    } catch {}
  }
}

async function probeCertOnly() {
  const raw = document.getElementById("connect-input").value.trim();
  const box = document.getElementById("probe-inline");
  if (!raw) return toast(t("toast_need_connect_input"));
  box.className = "inline-feedback strip-ok";
  box.textContent = t("probe_probing");
  box.classList.remove("hidden");

  const payload = raw.toLowerCase().startsWith("riglink://") ? { ticket: raw } : { endpoint: raw };
  try {
    const d = await api("/ui/api/probe", { method: "POST", body: JSON.stringify(payload) });
    if (d.from_ticket) {
      state.probedFP = d.ticket.cert_sha256;
      document.getElementById("connect-code").value = d.ticket.code || "";
      box.className = "inline-feedback strip-ok";
      box.innerHTML = esc(t("probe_ticket_ok", { fp: d.ticket.cert_short })) + (d.subnet_warning ? `<br/>${esc(d.subnet_warning)}` : "");
    } else {
      state.probedFP = d.cert_sha256;
      box.className = "inline-feedback strip-ok";
      box.innerHTML = esc(t("probe_cert_ok", { fp: d.cert_short }));
    }
  } catch (e) {
    box.className = "inline-feedback strip-err";
    box.innerHTML = esc(e.message) + (e.data?.subnet_warning ? `<br/>${esc(e.data.subnet_warning)}` : "");
  }
}

async function connectAndPair() {
  const raw = document.getElementById("connect-input").value.trim();
  const code = document.getElementById("connect-code").value.trim();
  const coord_url = document.getElementById("pair-coord-url").value.trim();
  const coord_secret = document.getElementById("pair-coord-secret").value.trim();
  const relay_url = document.getElementById("pair-relay-url").value.trim();
  if (!raw) return toast(t("toast_need_connect_input"));

  const btn = document.getElementById("btn-connect-pair");
  const fb = document.getElementById("pair-feedback");
  btn.disabled = true;
  setFooter(t("footer_pairing"), "amber");
  fb.classList.remove("hidden");
  fb.innerHTML = `<div class="empty-inline">${esc(t("pair_working"))}</div>`;

  const body = raw.toLowerCase().startsWith("riglink://")
    ? { ticket: raw, code, coord_secret, relay_url }
    : { endpoint: raw, cert_sha256: state.probedFP, code, coord_url, coord_secret, relay_url };

  try {
    const d = await api("/ui/api/pair", { method: "POST", body: JSON.stringify(body) });
    const steps = (d.smoke_steps || []).map((st) => `
      <span class="chip"><span class="dot ${st.OK ? "green" : "rose"}"></span><b>${esc(st.Name)}</b><span>${esc(st.Detail)}</span></span>
    `).join("");
    fb.innerHTML = `
      <div class="${d.smoke_ok ? "strip-ok" : "strip-warn"}" style="margin-bottom:8px">
        <strong>${esc(d.smoke_ok ? t("pair_ok_all") : t("pair_ok_partial"))}</strong>
        · ${esc(d.host_name)} · <code>${esc(d.cert_short)}</code>
      </div>
      <div class="chip-wrap">${steps}</div>
    `;
    toast(t("toast_pair_ok"));
    await loadOverview();
  } catch (e) {
    let warn = e.data?.subnet_warning ? `<div class="strip-warn mt-8" style="margin-bottom:0">${esc(e.data.subnet_warning)}</div>` : "";
    fb.innerHTML = `<div class="strip-err" style="margin-bottom:0"><strong>${esc(t("pair_fail_prefix"))}</strong>${esc(e.message)}</div>${warn}`;
    setFooter(t("footer_pair_fail"), "rose");
  } finally {
    btn.disabled = false;
  }
}

async function unpairPeer() {
  const ok = await openModal({
    title: t("btn_unpair"),
    bodyHTML: esc(t("confirm_unpair")),
    okText: t("btn_unpair"),
    okDanger: true,
    focusCancel: true,
  });
  if (!ok) return;
  await api("/ui/api/peer", { method: "DELETE" });
  toast(t("toast_unpaired"));
  loadOverview();
}

// --- Tab 2: Workstation & GPU ---
async function refreshWorkstation(refreshEnvs) {
  const errEl = document.getElementById("ws-err");
  errEl.classList.add("hidden");
  setFooter(t("footer_ws_loading"), "amber");
  try {
    const q = new URLSearchParams({ refresh_envs: refreshEnvs ? "true" : "false" });
    if (state.wsTarget) q.set("target", state.wsTarget);
    const data = await api(`/ui/api/remote/host-info?${q.toString()}`);
    state.workstation = data;
    renderWorkstationDynamic(data);
    setFooter(t("footer_ws_ok", { host: data.target_name || data.host_info.host_name, ep: data.route?.endpoint || "" }), "green");
  } catch (e) {
    errEl.textContent = e.message;
    errEl.classList.remove("hidden");
    setFooter(t("footer_ws_fail"), "rose");
  }
}

function toggleWSEnvDrawer() {
  const drawer = document.getElementById("ws-env-drawer");
  const btn = document.getElementById("ws-env-toggle");
  const caret = document.getElementById("ws-env-caret");
  if (!drawer) return;
  const opening = drawer.classList.contains("hidden");
  drawer.classList.toggle("hidden", !opening);
  if (btn) btn.classList.toggle("open", opening);
  if (caret) caret.textContent = opening ? "▴" : "▾";
}

function syncJobGPUSelectState() {
  const mode = document.getElementById("job-vram-mode")?.value || "exclusive";
  const isCPU = mode === "cpu_only";
  const gpus = state.workstation?.host_info?.gpu?.gpus || [];
  const gpuWrap = document.getElementById("job-gpu-wrap");
  const vramWrap = document.getElementById("job-vram-wrap");
  if (gpuWrap) gpuWrap.classList.toggle("hidden", isCPU || gpus.length <= 1);
  if (vramWrap) vramWrap.classList.toggle("hidden", isCPU);
}

function renderWorkstationDynamic(data) {
  const info = data.host_info;
  if (!info) return;
  document.getElementById("ws-title").textContent = info.host_name;
  document.getElementById("ws-subtitle").textContent = `${data.route?.path_type || "-"} · ${data.route?.endpoint || "-"} · ${info.os}/${info.arch}${info.version ? " · " + info.version : ""}`;
  document.getElementById("ws-mode-tag").textContent = info.access_mode;

  // 1. CPU Utilization
  const cpuPct = Math.max(0, Math.min(100, Number(info.cpu_percent) || 0));
  document.getElementById("ws-cpu-threads").textContent = t("ws_cpu_threads", { cpu: info.num_cpu || 0 });
  document.getElementById("ws-cpu-pct").textContent = `${cpuPct.toFixed(1)}%`;
  const cpuBar = document.getElementById("ws-cpu-bar");
  cpuBar.style.width = `${cpuPct}%`;
  cpuBar.className = "bar-fill " + (cpuPct >= 85 ? "rose" : cpuPct >= 60 ? "amber" : "sky");

  // 2. RAM Usage
  const ramUsedMB = Math.max(0, (info.memory_total_mb || 0) - (info.memory_avail_mb || 0));
  const ramPct = info.memory_total_mb ? Math.round((ramUsedMB * 100) / info.memory_total_mb) : 0;
  document.getElementById("ws-ram-pct").textContent = `${ramPct}%`;
  document.getElementById("ws-ram-val").textContent = `${(ramUsedMB / 1024).toFixed(1)} / ${((info.memory_total_mb || 0) / 1024).toFixed(1)} GB`;
  document.getElementById("ws-ram-sub").textContent = t("ws_ram_avail", { avail: ((info.memory_avail_mb || 0) / 1024).toFixed(1) });
  const ramBar = document.getElementById("ws-ram-bar");
  ramBar.style.width = `${ramPct}%`;
  ramBar.className = "bar-fill " + (ramPct >= 90 ? "rose" : ramPct >= 75 ? "amber" : "sky");

  // 3. Disks & Toolchains
  document.getElementById("ws-disks").innerHTML = (info.disks || []).map((d) => {
    const used = Math.max(0, d.total_gb - d.free_gb);
    const pct = d.total_gb > 0 ? Math.round((used * 100) / d.total_gb) : 0;
    return `
      <div class="disk-row">
        <span class="drv">${esc(d.path)}</span>
        <div class="bar-track"><div class="bar-fill ${pct > 85 ? "amber" : "sky"}" style="width:${pct}%"></div></div>
        <span class="val">${esc(t("ws_disk_free", { free: d.free_gb.toFixed(1), total: d.total_gb.toFixed(1) }))}</span>
      </div>
    `;
  }).join("");

  const envs = info.envs || [];
  document.getElementById("ws-env-summary").textContent = t("ws_env_summary", { n: envs.length });
  document.getElementById("ws-envs").innerHTML = envs.map((e) => `
    <span class="chip" title="${esc(e.path)}"><b>${esc(e.name)}</b><span>${esc(e.version || e.kind)}</span></span>
  `).join("");
  const condaList = document.getElementById("conda-env-datalist");
  if (condaList) {
    condaList.innerHTML = envs
      .filter((e) => e.kind === "conda" || e.kind === "venv")
      .map((e) => `<option value="${esc(e.name.replace(/^conda:/, ""))}"></option>`)
      .join("");
  }

  // 4. Multi-NVIDIA GPU Grid + Job GPU Selector
  const gpu = info.gpu || {};
  const gpus = (gpu.available && Array.isArray(gpu.gpus)) ? gpu.gpus : [];
  const countTag = document.getElementById("ws-gpu-count-tag");
  const totalSummary = document.getElementById("ws-gpu-total-summary");
  const gpuGrid = document.getElementById("ws-gpu-grid");

  if (gpus.length > 0) {
    countTag.textContent = t("ws_gpu_count", { n: gpus.length });
    countTag.className = "tag tag-green";
    if (gpus.length > 1) {
      const sumFree = gpus.reduce((a, g) => a + (g.memory_free_mb || 0), 0);
      const sumTotal = gpus.reduce((a, g) => a + (g.memory_total_mb || 0), 0);
      totalSummary.textContent = t("ws_gpu_total_free", { free: sumFree, total: sumTotal });
    } else {
      totalSummary.textContent = "";
    }
    gpuGrid.classList.toggle("single", gpus.length === 1);
    gpuGrid.innerHTML = gpus.map((g, i) => {
      const idx = g.index ?? i;
      const shortName = (g.name || "NVIDIA GPU").replace(/^NVIDIA\s+GeForce\s+/i, "").replace(/^NVIDIA\s+/i, "");
      const pct = g.memory_total_mb ? Math.round((g.memory_used_mb * 100) / g.memory_total_mb) : 0;
      const barCls = pct > 85 ? "rose" : pct > 65 ? "amber" : "";
      const utilCls = (g.util_percent || 0) >= 85 ? "tag-amber" : "tag-green";
      const procs = g.processes || [];
      const desktopCount = g.desktop_process_count || 0;
      let procHTML = procs.length
        ? `<div class="chip-wrap">` + procs.map((p) => `<span class="chip" title="PID ${esc(p.pid || 0)}"><b>${esc(p.process_name)}</b><span>${p.used_mb > 0 ? `${p.used_mb} MB` : `PID ${esc(p.pid || 0)} · WDDM`}</span></span>`).join("") + `</div>`
        : `<div class="muted-inline">${esc(t("ws_gpu_no_cuda"))}</div>`;
      if (desktopCount > 0) {
        procHTML += `<div class="muted-inline mt-6">${esc(t("ws_gpu_folded", { n: desktopCount }))}</div>`;
      }
      return `
        <div class="gpu-card">
          <div class="gpu-card-head">
            <div class="gpu-card-title">
              <span class="gpu-idx-pill">GPU ${esc(idx)}</span>
              <strong title="${esc(g.name || "")}">${esc(shortName)}</strong>
              <span class="tag ${utilCls}">${esc(t("ws_gpu_util", { pct: g.util_percent || 0 }))}</span>
            </div>
            <span class="mono muted-inline">${g.memory_used_mb || 0} / ${g.memory_total_mb || 0} MB</span>
          </div>
          <div class="bar-track mt-10"><div class="bar-fill ${barCls}" style="width:${pct}%"></div></div>
          <div class="bar-caption">
            <span>${esc(t("ws_gpu_used", { used: g.memory_used_mb || 0, pct }))}</span>
            <span>${esc(t("ws_gpu_free", { free: g.memory_free_mb || 0 }))}</span>
          </div>
          <div class="gpu-procs-area">${procHTML}</div>
        </div>
      `;
    }).join("");
  } else {
    countTag.textContent = "CPU";
    countTag.className = "tag tag-muted";
    totalSummary.textContent = "";
    gpuGrid.classList.add("single");
    gpuGrid.innerHTML = `
      <div class="card compact-card">
        <div class="row-gap"><strong>${esc(t("ws_gpu_none"))}</strong><span class="muted-inline">${esc(gpu.note || "")}</span></div>
      </div>
    `;
  }

  // Populate multi-GPU dropdown for job submission
  const gpuSel = document.getElementById("job-gpu-index");
  if (gpuSel) {
    const prev = gpuSel.value;
    gpuSel.innerHTML = `<option value="">${esc(t("job_gpu_auto"))}</option>` +
      gpus.map((g, i) => {
        const idx = g.index ?? i;
        const shortName = (g.name || "GPU").replace(/^NVIDIA\s+GeForce\s+/i, "").replace(/^NVIDIA\s+/i, "");
        return `<option value="${idx}">GPU ${idx} · ${esc(shortName)} (${g.memory_free_mb || 0} MB)</option>`;
      }).join("");
    if (prev && [...gpuSel.options].some((o) => o.value === prev)) {
      gpuSel.value = prev;
    }
  }
  syncJobGPUSelectState();
}

async function refreshJobs() {
  const el = document.getElementById("jobs-list");
  try {
    const q = state.wsTarget ? `?target=${encodeURIComponent(state.wsTarget)}` : "";
    const data = await api(`/ui/api/remote/jobs${q}`);
    state.jobs = data.jobs || [];
    renderJobsDynamic(state.jobs);
  } catch (e) {
    el.innerHTML = `<div class="empty-inline">${esc(e.message)}</div>`;
  }
}

function renderJobsDynamic(jobs) {
  const el = document.getElementById("jobs-list");
  document.getElementById("jobs-count-tag").textContent = t("jobs_count", { n: jobs.length });
  if (!jobs.length) {
    el.innerHTML = `<div class="empty-inline">${esc(t("jobs_empty"))}</div>`;
    return;
  }
  el.innerHTML = jobs.slice(0, 12).map((j) => {
    const cls = j.state === "succeeded" ? "tag-green" : j.state === "running" ? "tag-sky" : (j.state === "queued" || j.state === "waiting_gpu") ? "tag-amber" : "tag-rose";
    const canKill = j.state === "running" || j.state === "queued" || j.state === "waiting_gpu";
    const gpuTagIdx = j.vram_mode !== "cpu_only" ? (j.assigned_gpu ?? j.gpu_index) : null;
    const gpuTag = (gpuTagIdx !== null && gpuTagIdx !== undefined)
      ? ` <span class="tag tag-sky mono">GPU ${esc(gpuTagIdx)}</span>`
      : "";
    return `
      <div class="list-row">
        <div style="flex:1;min-width:220px">
          <span class="tag ${cls}">${esc(j.state)}</span>
          <span class="tag tag-muted">${esc(j.vram_mode)}</span>${gpuTag}
          <span class="mono" style="margin-left:6px">${esc(j.command.length > 64 ? j.command.slice(0, 64) + "…" : j.command)}</span>
          ${j.wait_reason ? `<div class="muted-inline mt-6">⏳ ${esc(j.wait_reason)}</div>` : ""}
        </div>
        <div class="row-gap">
          <button class="btn-outline btn-xs" onclick="openJobLogs('${esc(j.job_id)}')">${esc(t("btn_logs"))}</button>
          ${canKill ? `<button class="btn-danger btn-xs" onclick="killJob('${esc(j.job_id)}')">${esc(t("btn_kill"))}</button>` : ""}
        </div>
      </div>
    `;
  }).join("");
}

async function submitJob() {
  const command = document.getElementById("job-cmd").value.trim();
  if (!command) return toast(t("toast_need_cmd"));
  const vramMode = document.getElementById("job-vram-mode").value;
  const payload = {
    target: state.wsTarget || "",
    command,
    cwd: document.getElementById("job-cwd").value.trim(),
    conda_env: (document.getElementById("job-conda")?.value || "").trim(),
    vram_mode: vramMode,
    required_vram_mb: parseInt(document.getElementById("job-vram-mb").value || "0", 10) || 0,
  };
  const gpuVal = document.getElementById("job-gpu-index")?.value;
  if (vramMode !== "cpu_only" && gpuVal !== undefined && gpuVal !== "") {
    payload.gpu_index = parseInt(gpuVal, 10);
  }
  try {
    const m = await api("/ui/api/remote/jobs/start", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    document.getElementById("job-cmd").value = "";
    toast(t("toast_job_submitted", { id: m.job_id }));
    refreshJobs();
    openJobLogs(m.job_id);
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

async function killJob(id) {
  try {
    const r = await api("/ui/api/remote/jobs/kill", { method: "POST", body: JSON.stringify({ target: state.wsTarget || "", job_id: id }) });
    toast(r.message || t("toast_job_killed"));
    refreshJobs();
    refreshWorkstation(false);
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

function openJobLogs(id) {
  state.currentLogJobID = id;
  document.getElementById("log-card").classList.remove("hidden");
  reloadJobLogs();
}

function closeJobLogs() {
  state.currentLogJobID = "";
  document.getElementById("log-card").classList.add("hidden");
}

async function reloadJobLogs() {
  if (!state.currentLogJobID) return;
  const q = new URLSearchParams({
    job_id: state.currentLogJobID,
    mode: document.getElementById("log-mode").value,
    offset_line: document.getElementById("log-offset").value || "1",
    lines: document.getElementById("log-lines").value || "80",
    limit_lines: document.getElementById("log-lines").value || "80",
  });
  if (state.wsTarget) q.set("target", state.wsTarget);
  try {
    const d = await api(`/ui/api/remote/jobs/logs?${q.toString()}`);
    document.getElementById("log-title").textContent = d.job_id;
    document.getElementById("log-meta").textContent = t("log_meta", {
      state: d.state,
      start: d.start_line,
      end: d.end_line,
      total: d.total_lines,
    });
    document.getElementById("log-pre").textContent = d.log || t("log_empty");
  } catch (e) {
    document.getElementById("log-pre").textContent = e.message;
  }
}

// --- Tab 3: Link Check ---
async function runLinkCheck(smoke) {
  const out = document.getElementById("lc-result");
  out.innerHTML = `<div class="empty-inline">${esc(smoke ? t("lc_running_smoke") : t("lc_running"))}</div>`;
  setFooter(t("footer_lc_running"), "amber");
  try {
    const d = await api("/ui/api/link-check", { method: "POST", body: JSON.stringify({ smoke, target: state.lcTarget || "" }) });
    state.lastDiagPrompt = d.ai_diag_prompt || "";
    const route = d.route || {};
    const cands = route.candidates || [];
    const okCands = cands.filter((c) => c.reachable);
    const badCands = cands.filter((c) => !c.reachable);

    const renderCand = (c) => `
      <div class="list-row">
        <span class="mono">${esc(c.address)}</span>
        <span>${c.reachable
          ? `<span class="tag tag-green">${esc(t("lc_reachable"))}</span> <span class="mono">${c.avg_rtt_ms.toFixed(1)} ms · ${esc(t("lc_loss", { pct: c.loss_pct.toFixed(0) }))}</span>`
          : `<span class="tag tag-rose">${esc(t("lc_timeout"))}</span>`}</span>
      </div>
    `;

    const formatNetWarn = (w) => {
      if (!w || typeof w === "string") return w || "";
      switch (w.code) {
        case "tun_active":
          return t(w.fake_ip ? "warn_tun_active_fakeip" : "warn_tun_active", { adapters: w.adapters || "TUN" });
        case "tun_hijack":
          return t("warn_tun_hijack", { endpoint: w.endpoint || "-", egress: w.egress || w.adapters || "TUN", rtt: (w.rtt_ms || 0).toFixed(1) });
        case "high_rtt":
          return t("warn_high_rtt", { endpoint: w.endpoint || "-", rtt: (w.rtt_ms || 0).toFixed(1) });
        case "proxy_env":
          return t("warn_proxy_env", { vars: w.vars || "" });
        default:
          return w.message || "";
      }
    };
    const detailList = Array.isArray(route.warning_details) ? route.warning_details : [];
    const detailMsgs = new Set(detailList.map((d) => d.message || ""));
    const warnTexts = [
      ...detailList.map(formatNetWarn).filter(Boolean),
      ...(route.warnings || []).filter((raw) => raw && !detailMsgs.has(raw)),
    ];
    const warns = warnTexts.map((w) => `<div class="strip-warn mt-10">${esc(w)}</div>`).join("");
    const smokeChips = (d.smoke_steps || []).length
      ? `<div class="chip-wrap mt-10">` + d.smoke_steps.map((s) => `<span class="chip"><span class="dot ${s.OK ? "green" : "rose"}"></span><b>${esc(s.Name)}</b><span>${esc(s.Detail)}</span></span>`).join("") + `</div>`
      : "";

    let egressBadge = "";
    if (!d.connect_error && route.bypassed_tun && route.egress_interface) {
      egressBadge = ` <span class="tag tag-green">${esc(t("lc_bypass_tun", { iface: route.egress_interface }))}</span>`;
    } else if (!d.connect_error && route.egress_interface) {
      egressBadge = ` <span class="tag tag-muted">${esc(t("lc_egress_nic", { iface: route.egress_interface }))}</span>`;
    }

    out.innerHTML = `
      <div class="kpi-grid">
        <div class="kpi"><div class="kpi-k">${esc(t("lc_kpi_path"))}</div><div class="kpi-v">${d.connect_error ? `<span class="tag tag-rose">${esc(t("lc_unreachable"))}</span>` : `<span class="tag tag-green">${esc(route.path_type)}</span>${egressBadge}`}</div></div>
        <div class="kpi"><div class="kpi-k">${esc(t("lc_kpi_rtt"))}</div><div class="kpi-v mono">${d.connect_error ? "-" : `${route.avg_rtt_ms.toFixed(1)} ms · ±${(route.jitter_ms || 0).toFixed(1)} ms · ${route.loss_pct.toFixed(0)}%`}</div></div>
        <div class="kpi"><div class="kpi-k">${esc(t("lc_kpi_tls"))}</div><div class="kpi-v">${d.tls_verified ? `<span class="tag tag-green">${esc(t("lc_tls_locked"))}</span> <span class="mono">${esc(d.cert_short)}</span>` : `<span class="tag tag-rose">${esc(t("lc_tls_fail"))}</span>`}</div></div>
        <div class="kpi"><div class="kpi-k">${esc(t("lc_kpi_auth"))}</div><div class="kpi-v">${d.auth_ok ? `<span class="tag tag-green">${esc(t("lc_auth_ok"))}</span>` : `<span class="tag tag-rose">${esc(t("lc_auth_fail"))}</span>`}</div></div>
      </div>
      ${warns || `<div class="strip-ok mt-10">${esc(t("lc_healthy"))}</div>`}
      ${smokeChips}
      <div class="list-stack mt-12">${okCands.slice(0, 4).map(renderCand).join("")}</div>
      ${badCands.length ? `<details class="mini-details mt-10"><summary>${esc(t("lc_more_bad", { n: badCands.length }))}</summary><div class="list-stack mt-6">${badCands.map(renderCand).join("")}</div></details>` : ""}
    `;
    setFooter(d.connect_error ? t("lc_unreachable") : t("footer_lc_ok", { rtt: route.avg_rtt_ms.toFixed(1) }), d.connect_error ? "rose" : "green");
  } catch (e) {
    out.innerHTML = `<div class="strip-err">${esc(e.message)}</div>`;
    setFooter(t("footer_lc_fail"), "rose");
  }
}

async function runLinkSpeedTest() {
  const card = document.getElementById("lc-speed-card");
  const btn = document.getElementById("btn-lc-speed");
  card.classList.remove("hidden");
  card.innerHTML = `<div class="empty-inline">${esc(t("lc_speed_running"))}</div>`;
  if (btn) btn.disabled = true;
  setFooter(t("lc_speed_running"), "amber");
  try {
    const res = await api("/ui/api/link-speedtest", { method: "POST", body: JSON.stringify({ target: state.lcTarget || "" }) });
    state.speedTest = res;
    renderSpeedTestCard(res);
    setFooter(`${fmtSpeed(res.download_bytes_per_sec)} ↓ · ${fmtSpeed(res.upload_bytes_per_sec)} ↑`, "green");
  } catch (e) {
    card.innerHTML = `<div class="strip-err">${esc(e.message)}</div>`;
    setFooter(t("footer_lc_fail"), "rose");
  } finally {
    if (btn) btn.disabled = false;
  }
}

function renderSpeedTestCard(res) {
  const card = document.getElementById("lc-speed-card");
  if (!card || !res) return;
  card.classList.remove("hidden");
  card.innerHTML = `
    <div class="card-top">
      <div class="card-title-row">
        <h2>${esc(t("lc_speed_title"))}</h2>
        <span class="tag tag-green">${esc(res.path_type || "-")}</span>
      </div>
      <span class="mono muted-inline">${esc(res.endpoint || "")}</span>
    </div>
    <div class="speed-grid mt-10">
      <div class="speed-tile">
        <div class="speed-tile-k"><span>${esc(t("lc_speed_dl"))}</span><span>↓</span></div>
        <div class="speed-tile-v">${esc(fmtSpeed(res.download_bytes_per_sec))}</div>
        <div class="speed-tile-sub">${esc(fmtBytes(res.download_bytes))} · ${(res.download_ms / 1000).toFixed(2)}s</div>
      </div>
      <div class="speed-tile">
        <div class="speed-tile-k"><span>${esc(t("lc_speed_ul"))}</span><span>↑</span></div>
        <div class="speed-tile-v">${esc(fmtSpeed(res.upload_bytes_per_sec))}</div>
        <div class="speed-tile-sub">${esc(fmtBytes(res.upload_bytes))} · ${(res.upload_ms / 1000).toFixed(2)}s</div>
      </div>
    </div>
    <div class="chip-wrap mt-8">
      <span class="chip"><b>Min RTT</b><span class="mono">${(res.rtt_min_ms || 0).toFixed(1)} ms</span></span>
      <span class="chip"><b>Avg RTT</b><span class="mono">${(res.rtt_avg_ms || 0).toFixed(1)} ms</span></span>
      <span class="chip"><b>P95 RTT</b><span class="mono">${(res.rtt_p95_ms || 0).toFixed(1)} ms</span></span>
      <span class="chip"><b>${esc(t("lc_jitter", { ms: (res.jitter_ms || 0).toFixed(1) }))}</b></span>
    </div>
  `;
}

function copyQuickDiag() {
  if (state.lastDiagPrompt) {
    copyStr(state.lastDiagPrompt, t("toast_copied_diag"));
    return;
  }
  const ov = state.overview || {};
  const txt = `RigLink Diagnostics\nLocal: ${ov.local_hostname || "-"}\nLocal IPs: ${(ov.local_ips || []).join(", ")}\nPeer: ${ov.peer?.paired ? ov.peer.host_name + " (" + (ov.peer.endpoints || []).join(", ") + ")" : "unpaired"}`;
  copyStr(txt, t("toast_copied_summary"));
}

// --- Tab 4: Security & Host Config ---
async function saveHostConfig(restart) {
  const roots = document.getElementById("cfg-roots").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  const cfg = {
    access_mode: document.getElementById("cfg-access-mode").value,
    default_shell: document.getElementById("cfg-shell").value,
    allowed_roots: roots,
    listen_addr: document.getElementById("cfg-listen").value.trim() || ":8787",
    udp_discovery_port: parseInt(document.getElementById("cfg-udp").value || "8788", 10),
    min_free_vram_mb: parseInt(document.getElementById("cfg-vram").value || "512", 10),
    coord_url: document.getElementById("cfg-coord-url").value.trim(),
    coord_secret: document.getElementById("cfg-coord-secret").value.trim(),
    relay_url: document.getElementById("cfg-relay-url").value.trim(),
    enable_shell: document.getElementById("cfg-enable-shell").checked,
    p2p_enabled: document.getElementById("cfg-p2p").checked,
    allow_public_relay: false,
  };
  try {
    await api("/ui/api/host/config", { method: "POST", body: JSON.stringify({ config: cfg, restart }) });
    toast(t("toast_cfg_saved"));
    refreshHostState(true);
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

async function revokeDevice(clientID) {
  const ok = await openModal({
    title: t("btn_revoke"),
    bodyHTML: esc(t("confirm_revoke", { id: clientID })),
    okText: t("btn_revoke"),
    okDanger: true,
    focusCancel: true,
  });
  if (!ok) return;
  try {
    await api("/ui/api/host/devices/revoke", { method: "POST", body: JSON.stringify({ client_id: clientID }) });
    toast(t("toast_revoked"));
    refreshHostState(false);
    refreshAuditLogs();
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

async function toggleSuspendDevice(clientID, suspended) {
  try {
    await api("/ui/api/host/devices/suspend", { method: "POST", body: JSON.stringify({ client_id: clientID, suspended }) });
    toast(suspended ? t("toast_suspended") : t("toast_unsuspended"));
    refreshHostState(false);
    refreshAuditLogs();
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

async function refreshAuditLogs() {
  try {
    const d = await api("/ui/api/host/audit?limit=50");
    state.auditEntries = d.entries || [];
    renderAuditLogs(state.auditEntries);
  } catch (e) {
    console.error(e);
  }
}

function renderAuditLogs(entries) {
  const box = document.getElementById("sec-audit-list");
  if (!box) return;
  if (!entries || !entries.length) {
    box.innerHTML = `<div class="empty-inline">${esc(t("sec_audit_empty"))}</div>`;
    return;
  }
  box.innerHTML = entries.map((e) => {
    const ts = (e.time || "").slice(11, 19);
    const who = e.client_name || e.client_id || "host";
    return `
      <div class="audit-row" title="${esc(e.detail || "")}">
        <div class="audit-main">
          <span class="dot ${e.ok ? "green" : "rose"}"></span>
          <span class="mono muted-inline">${esc(ts)}</span>
          <span class="tag tag-muted">${esc(e.action)}</span>
          <span class="audit-target">${esc(e.target || e.detail || "")}</span>
        </div>
        <span class="muted-inline">${esc(who)}</span>
      </div>
    `;
  }).join("");
}

async function clearAuditLogs() {
  try {
    await api("/ui/api/host/audit", { method: "DELETE" });
    state.auditEntries = [];
    renderAuditLogs([]);
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

// --- Dual-Pane File Transfer (UU 远程 style) ---
const SVG_FOLDER = `<svg width="16" height="16" viewBox="0 0 24 24" fill="#f5b83d" stroke="#d99a1e" stroke-width="1.3"><path d="M3 6a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6z"/></svg>`;
const SVG_FILE = `<svg width="15" height="15" viewBox="0 0 24 24" fill="#f8fafc" stroke="#94a3b8" stroke-width="1.6"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>`;

function fmtBytes(n) {
  if (!n || n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return v.toFixed(i === 0 ? 0 : 2) + " " + units[i];
}

// Pure byte-based speed formatter scaling down cleanly: GB/s -> MB/s -> KB/s -> B/s.
function fmtSpeed(bytesPerSec) {
  const v = Number(bytesPerSec) || 0;
  if (v <= 0) return "";
  if (v >= 1024 * 1024 * 1024) return (v / (1024 * 1024 * 1024)).toFixed(2) + " GB/s";
  if (v >= 1024 * 1024) return (v / (1024 * 1024)).toFixed(2) + " MB/s";
  if (v >= 1024) return (v / 1024).toFixed(1) + " KB/s";
  return Math.round(v) + " B/s";
}

function fmtDate(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return "-";
  const pad = (x) => String(x).padStart(2, "0");
  return `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

async function initTransferTab() {
  document.getElementById("tx-local-name").textContent = state.overview?.local_hostname || t("tx_local");
  document.getElementById("tx-remote-name").textContent = state.overview?.peer?.display || state.overview?.peer?.host_name || t("tx_unconnected");

  await Promise.all([
    loadSideRoots("local"),
    loadSideRoots("remote"),
    refreshTransfers(),
  ]);
  txState.initialized = true;
}

async function loadSideRoots(side) {
  const rows = document.getElementById(`tx-${side}-rows`);
  const st = txState[side];
  try {
    const endpoint = side === "local"
      ? "/ui/api/local/roots"
      : `/ui/api/remote/fs/roots${state.txTarget ? `?target=${encodeURIComponent(state.txTarget)}` : ""}`;
    const d = await api(endpoint);
    if (side === "remote" && (d.target_name || d.host_name)) {
      document.getElementById("tx-remote-name").textContent = d.target_name || d.host_name;
    }
    const presets = d.presets || [];
    st.homeDir = d.home_dir || "";
    st.desktopDir = d.desktop_dir || "";
    st.drives = d.drives || [];
    st.allowedRoots = d.allowed_roots || [];
    st.accessMode = d.access_mode || "full_host";
    st.treeCache = {};
    st.expanded.clear();
    if (st.homeDir) {
      st.pickerTab = "home";
      st.expanded.add(normPathKey(st.homeDir));
    } else if (st.allowedRoots.length > 0) {
      st.pickerTab = "home";
      st.expanded.add(normPathKey(st.allowedRoots[0].path));
    } else {
      st.pickerTab = "drives";
    }
    updateDirPickerTabs(side);
    const target = st.path || d.default_path || (presets[0] && presets[0].path) || "";
    if (target) {
      await txNavigate(side, target, false);
    } else {
      rows.innerHTML = `<div class="empty-inline" style="padding:18px;text-align:center">${esc(t("tx_enter_path"))}</div>`;
    }
  } catch (e) {
    rows.innerHTML = `<div class="empty-inline" style="padding:18px;text-align:center;color:var(--rose)">${esc(e.message)}</div>`;
  }
}

function normPathKey(p) {
  const s = String(p || "").trim();
  if (!s) return "";
  if (/^[a-zA-Z]:[\\/]?$/.test(s)) return s.slice(0, 2).toLowerCase() + "\\";
  return s.replace(/[\\/]+$/, "").toLowerCase();
}

function closeDirPickers() {
  ["local", "remote"].forEach((side) => {
    txState[side].pickerOpen = false;
    document.getElementById(`tx-${side}-popover`)?.classList.add("hidden");
    document.getElementById(`tx-${side}-picker-btn`)?.classList.remove("open");
  });
}

function updateDirPickerTabs(side) {
  const st = txState[side];
  const tabsEl = document.getElementById(`tx-${side}-pop-tabs`);
  if (!tabsEl) return;
  const scopedOnly = st.accessMode === "scoped" && st.allowedRoots.length > 0 && !st.homeDir;
  if (scopedOnly) {
    tabsEl.innerHTML = `<button type="button" class="dir-pop-tab active" data-tab="home" onclick="switchDirPickerTab('${side}','home')">${esc(t("tx_picker_allowed"))}</button>`;
    st.pickerTab = "home";
    return;
  }
  const hasHome = !!st.homeDir;
  const hasDrives = st.drives.length > 0;
  if (!hasHome && hasDrives) st.pickerTab = "drives";
  tabsEl.innerHTML =
    (hasHome ? `<button type="button" class="dir-pop-tab ${st.pickerTab === "home" ? "active" : ""}" data-tab="home" onclick="switchDirPickerTab('${side}','home')">${esc(t("tx_picker_home"))}</button>` : "") +
    (hasDrives ? `<button type="button" class="dir-pop-tab ${st.pickerTab === "drives" ? "active" : ""}" data-tab="drives" onclick="switchDirPickerTab('${side}','drives')">${esc(t("tx_picker_drives"))}</button>` : "");
}

async function toggleDirPicker(ev, side) {
  if (ev) ev.stopPropagation();
  closeCtxMenu();
  const st = txState[side];
  const wasOpen = st.pickerOpen;
  closeDirPickers();
  if (wasOpen) return;

  st.pickerOpen = true;
  document.getElementById(`tx-${side}-popover`)?.classList.remove("hidden");
  document.getElementById(`tx-${side}-picker-btn`)?.classList.add("open");
  const chk = document.getElementById(`tx-${side}-show-hidden`);
  if (chk) chk.checked = !!st.showHidden;

  updateDirPickerTabs(side);
  renderDirPicker(side);

  // Preload expanded root folders lazily on first open.
  const roots = getPickerRootNodes(side);
  for (const r of roots) {
    const key = normPathKey(r.path);
    if (st.expanded.has(key) && !st.treeCache[key]) {
      fetchDirTreeChildren(side, r.path);
    }
  }
}

function switchDirPickerTab(side, tab) {
  const st = txState[side];
  st.pickerTab = tab;
  updateDirPickerTabs(side);
  renderDirPicker(side);
  const roots = getPickerRootNodes(side);
  for (const r of roots) {
    const key = normPathKey(r.path);
    if (st.expanded.has(key) && !st.treeCache[key]) {
      fetchDirTreeChildren(side, r.path);
    }
  }
}

function getPickerRootNodes(side) {
  const st = txState[side];
  if (st.accessMode === "scoped" && st.allowedRoots.length > 0 && !st.homeDir) {
    return st.allowedRoots.map((r) => ({ label: r.label || r.path, path: r.path, sub: r.path }));
  }
  if (st.pickerTab === "drives") {
    return st.drives.map((d) => ({ label: d.label || d.path, path: d.path, sub: d.path }));
  }
  if (st.homeDir) {
    return [{ label: t("tx_picker_home"), path: st.homeDir, sub: "" }];
  }
  return st.drives.map((d) => ({ label: d.label || d.path, path: d.path, sub: d.path }));
}

async function fetchDirTreeChildren(side, dirPath) {
  const st = txState[side];
  const key = normPathKey(dirPath);
  if (!key || st.treeLoading.has(key)) return;
  st.treeLoading.add(key);
  renderDirPicker(side);
  try {
    const base = side === "local" ? "/ui/api/local/list" : "/ui/api/remote/fs/list";
    const qs = new URLSearchParams({ path: dirPath });
    if (side === "remote" && state.txTarget) qs.set("target", state.txTarget);
    const d = await api(`${base}?${qs.toString()}`);
    const dirs = (d.entries || [])
      .filter((e) => e.type === "dir")
      .map((e) => ({ name: e.name, path: e.path, hidden: !!e.hidden }));
    st.treeCache[key] = dirs;
  } catch (e) {
    st.treeCache[key] = [];
  } finally {
    st.treeLoading.delete(key);
    if (st.pickerOpen) renderDirPicker(side);
  }
}

function toggleDirTreeNode(ev, side, encodedPath) {
  if (ev) ev.stopPropagation();
  const dirPath = decodeURIComponent(encodedPath);
  const st = txState[side];
  const key = normPathKey(dirPath);
  if (st.expanded.has(key)) {
    st.expanded.delete(key);
    renderDirPicker(side);
    return;
  }
  st.expanded.add(key);
  renderDirPicker(side);
  if (!st.treeCache[key]) {
    fetchDirTreeChildren(side, dirPath);
  }
}

function selectDirTreeNode(side, encodedPath) {
  const dirPath = decodeURIComponent(encodedPath);
  closeDirPickers();
  txNavigate(side, dirPath, true);
}

function toggleShowHidden(side, checked) {
  const st = txState[side];
  st.showHidden = !!checked;
  if (!st.showHidden) {
    const visibleSet = new Set(getVisibleEntries(side).map(({ e }) => e.path));
    for (const p of [...st.selected]) {
      if (!visibleSet.has(p)) st.selected.delete(p);
    }
    updateSendButtons();
  }
  renderTxRows(side);
  if (st.pickerOpen) renderDirPicker(side);
}

const SVG_CHEVRON_R = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M9 6l6 6-6 6"/></svg>`;

function renderDirPicker(side) {
  const st = txState[side];
  const treeEl = document.getElementById(`tx-${side}-pop-tree`);
  if (!treeEl) return;
  const curKey = normPathKey(st.path);
  const roots = getPickerRootNodes(side);
  if (!roots.length) {
    treeEl.innerHTML = `<div class="dir-node-hint">${esc(t("tx_picker_empty"))}</div>`;
    return;
  }

  const lines = [];
  const renderNode = (label, path, depth, sub) => {
    const key = normPathKey(path);
    const isExp = st.expanded.has(key);
    const isCur = curKey && curKey === key;
    const enc = encodeURIComponent(path);
    const pad = 8 + depth * 18;
    lines.push(`
      <div class="dir-node ${isCur ? "active" : ""}" style="padding-left:${pad}px" title="${esc(path)}" onclick="selectDirTreeNode('${side}','${enc}')">
        <button type="button" class="dir-node-exp ${isExp ? "open" : ""}" onclick="toggleDirTreeNode(event,'${side}','${enc}')" aria-label="Toggle">${SVG_CHEVRON_R}</button>
        <span class="dir-node-lbl">${esc(label)}</span>
        ${sub ? `<span class="dir-node-sub">${esc(sub)}</span>` : ""}
      </div>
    `);
    if (!isExp) return;
    if (st.treeLoading.has(key)) {
      lines.push(`<div class="dir-node-hint" style="padding-left:${pad + 24}px">${esc(t("tx_picker_loading"))}</div>`);
      return;
    }
    const cached = st.treeCache[key];
    if (!cached) return;
    const children = st.showHidden ? cached : cached.filter((c) => !c.hidden);
    if (!children.length) {
      lines.push(`<div class="dir-node-hint" style="padding-left:${pad + 24}px">${esc(t("tx_picker_empty"))}</div>`);
      return;
    }
    for (const ch of children) {
      renderNode(ch.name, ch.path, depth + 1, "");
    }
  };

  for (const r of roots) {
    renderNode(r.label, r.path, 0, r.sub || "");
  }
  treeEl.innerHTML = lines.join("");
}

async function txNavigate(side, targetPath, pushHistory = true) {
  targetPath = (targetPath || "").trim();
  if (!targetPath) return;
  const st = txState[side];
  const rows = document.getElementById(`tx-${side}-rows`);
  const prev = st.path;
  rows.innerHTML = `<div class="empty-inline" style="padding:18px;text-align:center">${esc(t("tx_loading"))}</div>`;
  try {
    const base = side === "local" ? "/ui/api/local/list" : "/ui/api/remote/fs/list";
    const qs = new URLSearchParams({ path: targetPath });
    if (side === "remote" && state.txTarget) qs.set("target", state.txTarget);
    const d = await api(`${base}?${qs.toString()}`);
    if (pushHistory && prev && prev !== d.path) {
      st.history.push(prev);
      if (st.history.length > 30) st.history.shift();
    }
    st.path = d.path || targetPath;
    st.parent = d.parent || "";
    st.entries = d.entries || [];
    st.selected.clear();
    const curKey = normPathKey(st.path);
    if (curKey) {
      st.treeCache[curKey] = st.entries
        .filter((e) => e.type === "dir")
        .map((e) => ({ name: e.name, path: e.path, hidden: !!e.hidden }));
    }
    document.getElementById(`tx-${side}-path`).value = st.path;
    document.getElementById(`tx-${side}-all`).checked = false;
    renderTxRows(side);
    updateSendButtons();
  } catch (e) {
    rows.innerHTML = `<div class="empty-inline" style="padding:18px;text-align:center;color:var(--rose)">${esc(e.message)}</div>`;
  }
}

function txBack(side) {
  const prev = txState[side].history.pop();
  if (prev) txNavigate(side, prev, false);
}

function txUp(side) {
  if (txState[side].parent) txNavigate(side, txState[side].parent, true);
}

function txRefresh(side) {
  if (txState[side].path) txNavigate(side, txState[side].path, false);
  else loadSideRoots(side);
}

async function txMkdir(side) {
  const base = txState[side].path;
  if (!base) return toast(t("toast_need_dir"));
  const name = await openModal({
    title: t("modal_mkdir_title"),
    bodyHTML: esc(t("prompt_mkdir", { base })),
    inputValue: "",
    inputPlaceholder: "new_folder",
    okText: t("modal_confirm"),
  });
  if (!name || !name.trim()) return;
  const full = base.replace(/[\\/]+$/, "") + "\\" + name.trim();
  try {
    const url = side === "local" ? "/ui/api/local/mkdir" : "/ui/api/remote/fs/mkdir";
    const body = side === "local" ? { path: full } : { target: state.txTarget || "", path: full };
    await api(url, { method: "POST", body: JSON.stringify(body) });
    toast(t("toast_mkdir_ok", { name: name.trim() }));
    txRefresh(side);
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

function txSetFilter(side, q) {
  txState[side].filter = (q || "").trim().toLowerCase();
  renderTxRows(side);
}

function txSetSort(side, key) {
  const st = txState[side];
  if (st.sortKey === key) st.sortDir = -st.sortDir;
  else {
    st.sortKey = key;
    st.sortDir = key === "date" || key === "size" ? -1 : 1;
  }
  renderTxRows(side);
}

function getVisibleEntries(side) {
  const st = txState[side];
  let list = st.entries.map((e, origIdx) => ({ e, origIdx }));
  if (!st.showHidden) {
    list = list.filter(({ e }) => !e.hidden);
  }
  if (st.filter) {
    list = list.filter(({ e }) => (e.name || "").toLowerCase().includes(st.filter));
  }
  const dir = st.sortDir || 1;
  list.sort((a, b) => {
    const aDir = a.e.type === "dir";
    const bDir = b.e.type === "dir";
    if (aDir !== bDir) return aDir ? -1 : 1;
    switch (st.sortKey) {
      case "date":
        return ((new Date(a.e.mod_time).getTime() || 0) - (new Date(b.e.mod_time).getTime() || 0)) * dir;
      case "size":
        return ((a.e.size || 0) - (b.e.size || 0)) * dir;
      case "type":
        return (a.e.ext || "").localeCompare(b.e.ext || "") * dir;
      default:
        return (a.e.name || "").toLowerCase().localeCompare((b.e.name || "").toLowerCase()) * dir;
    }
  });
  return list;
}

function renderTxRows(side) {
  const st = txState[side];
  ["name", "date", "type", "size"].forEach((k) => {
    const ind = document.getElementById(`sort-${side}-${k}`);
    if (ind) ind.textContent = st.sortKey === k ? (st.sortDir > 0 ? "▲" : "▼") : "";
  });

  const rows = document.getElementById(`tx-${side}-rows`);
  const visible = getVisibleEntries(side);
  if (!visible.length) {
    rows.innerHTML = `<div class="empty-inline" style="padding:18px;text-align:center">${esc(t("tx_empty_dir"))}</div>`;
    return;
  }
  rows.innerHTML = visible.map(({ e, origIdx }) => {
    const isDir = e.type === "dir";
    const checked = st.selected.has(e.path);
    return `
      <div class="tx-row ${checked ? "selected" : ""}" data-idx="${origIdx}" draggable="true"
           ondragstart="txDragStart(event,'${side}',${origIdx})"
           ondblclick="txRowDblClick('${side}', ${origIdx})"
           oncontextmenu="openTxContextMenu(event,'${side}',${origIdx})">
        <label class="tx-chk" onclick="event.stopPropagation()">
          <input type="checkbox" ${checked ? "checked" : ""} onchange="txToggleOne('${side}', ${origIdx}, this.checked)" />
        </label>
        <div class="tx-col-name" title="${esc(e.name)}">
          ${isDir ? SVG_FOLDER : SVG_FILE}
          <span>${esc(e.name)}</span>
        </div>
        <span class="tx-col-date">${fmtDate(e.mod_time)}</span>
        <span class="tx-col-type">${isDir ? esc(t("tx_folder")) : esc(e.ext || t("tx_file"))}</span>
        <span class="tx-col-size">${isDir ? "--" : fmtBytes(e.size)}</span>
      </div>
    `;
  }).join("");
}

// --- Drag & Drop between Local and Remote panes ---
function txDragStart(ev, side, idx) {
  const st = txState[side];
  const e = st.entries[idx];
  if (e && !st.selected.has(e.path)) {
    st.selected.clear();
    st.selected.add(e.path);
    renderTxRows(side);
    updateSendButtons();
  }
  txState.dragSide = side;
  try { ev.dataTransfer.setData("text/plain", side); } catch {}
}

function txDragOver(ev, targetSide) {
  if (!txState.dragSide || txState.dragSide === targetSide) return;
  ev.preventDefault();
  document.getElementById(`tx-${targetSide}-rows`)?.classList.add("drag-target");
}

function txDragLeave(ev, targetSide) {
  document.getElementById(`tx-${targetSide}-rows`)?.classList.remove("drag-target");
}

function txDrop(ev, targetSide) {
  ev.preventDefault();
  document.getElementById(`tx-${targetSide}-rows`)?.classList.remove("drag-target");
  const fromSide = txState.dragSide;
  txState.dragSide = "";
  if (!fromSide || fromSide === targetSide) return;
  startSelectedTransfer(fromSide === "local" ? "upload" : "download");
}

// --- Right-Click Context Menu & Safe Confirm Delete ---
let ctxTargetPath = "";

function closeCtxMenu() {
  const m = document.getElementById("ctx-menu");
  if (m) m.classList.add("hidden");
}

function ctxCopyPath() {
  closeCtxMenu();
  copyStr(ctxTargetPath, t("toast_copied"));
}

function ctxRevealLocal() {
  closeCtxMenu();
  if (ctxTargetPath) txRevealLocal(ctxTargetPath);
}

document.addEventListener("click", () => {
  closeCtxMenu();
  closeDirPickers();
});

function openTxContextMenu(ev, side, idx) {
  ev.preventDefault();
  ev.stopPropagation();

  const st = txState[side];
  const entry = st.entries[idx];
  if (!entry) return;
  ctxTargetPath = entry.path;

  // If right-clicked item isn't part of current selection, select just this item.
  if (!st.selected.has(entry.path)) {
    st.selected.clear();
    st.selected.add(entry.path);
    document.getElementById(`tx-${side}-all`).checked = st.entries.length > 0 && st.selected.size === st.entries.length;
    renderTxRows(side);
    updateSendButtons();
  }

  const selectedEntries = st.entries.filter((e) => st.selected.has(e.path));
  const count = selectedEntries.length;
  const isLocal = side === "local";
  const direction = isLocal ? "upload" : "download";
  const sendLbl = isLocal
    ? (count > 1 ? t("ctx_send_up_n", { n: count }) : t("ctx_send_up"))
    : (count > 1 ? t("ctx_send_down_n", { n: count }) : t("ctx_send_down"));
  const delLbl = isLocal
    ? (count > 1 ? t("ctx_delete_local_n", { n: count }) : t("ctx_delete_local"))
    : (count > 1 ? t("ctx_delete_remote_n", { n: count }) : t("ctx_delete_remote"));

  const items = [
    `<button class="ctx-item" onclick="closeCtxMenu(); startSelectedTransfer('${direction}')">${esc(sendLbl)}</button>`,
  ];
  if (count === 1) {
    items.push(`<button class="ctx-item" onclick="closeCtxMenu(); txRenameItem('${side}', ${idx})">${esc(t("ctx_rename"))}</button>`);
    items.push(`<button class="ctx-item" onclick="ctxCopyPath()">${esc(t("ctx_copy_path"))}</button>`);
    if (isLocal) {
      items.push(`<button class="ctx-item" onclick="ctxRevealLocal()">${esc(t("ctx_reveal"))}</button>`);
    }
  }
  items.push(`<div class="ctx-sep"></div>`);
  items.push(`<button class="ctx-item danger" onclick="closeCtxMenu(); txConfirmDelete('${side}')">${esc(delLbl)}</button>`);

  const menu = document.getElementById("ctx-menu");
  menu.innerHTML = items.join("");
  menu.classList.remove("hidden");

  const mw = menu.offsetWidth || 184;
  const mh = menu.offsetHeight || 160;
  const x = Math.min(ev.clientX, window.innerWidth - mw - 10);
  const y = Math.min(ev.clientY, window.innerHeight - mh - 10);
  menu.style.left = Math.max(8, x) + "px";
  menu.style.top = Math.max(8, y) + "px";
}

async function txConfirmDelete(side) {
  const st = txState[side];
  const targets = st.entries.filter((e) => st.selected.has(e.path));
  if (!targets.length) return;

  const isLocal = side === "local";
  const hasDir = targets.some((e) => e.type === "dir");
  const targetHost = peerDisplayByID(state.txTarget);
  const preview = targets.slice(0, 6).map((e) => `<div>${e.type === "dir" ? "📁 " : "📄 "}${esc(e.name)}</div>`).join("");
  const more = targets.length > 6 ? `<div class="muted-inline mt-6">${esc(t("modal_del_more", { n: targets.length - 6 }))}</div>` : "";
  const desc = isLocal
    ? t("modal_del_desc_local", { n: targets.length })
    : t("modal_del_desc_remote", { n: targets.length, host: targetHost });

  let warns = "";
  if (hasDir) warns += `<div class="modal-warn">${esc(t("modal_del_warn_dir"))}</div>`;

  const remoteLabel = t("tx_remote_target_lbl", { host: targetHost });
  const ok = await openModal({
    title: t("modal_del_title"),
    badge: isLocal ? t("tx_local") : remoteLabel,
    badgeClass: isLocal ? "tag-muted" : "tag-sky",
    bodyHTML: `<div>${esc(desc)}</div><div class="modal-file-list">${preview}${more}</div>${warns}`,
    okText: isLocal ? t("modal_del_btn_local") : t("modal_del_btn_remote"),
    okDanger: true,
    focusCancel: true,
  });
  if (!ok) return;

  try {
    const endpoint = isLocal ? "/ui/api/local/delete" : "/ui/api/remote/fs/delete";
    const body = isLocal
      ? { paths: targets.map((e) => e.path) }
      : { target: state.txTarget || "", paths: targets.map((e) => e.path) };
    await api(endpoint, {
      method: "POST",
      body: JSON.stringify(body),
    });
    toast(isLocal ? t("toast_deleted_local", { n: targets.length }) : t("toast_deleted_remote", { n: targets.length }));
    txRefresh(side);
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

async function txRenameItem(side, idx) {
  const entry = txState[side].entries[idx];
  if (!entry) return;
  const newName = await openModal({
    title: t("modal_rename_title"),
    badge: side === "local" ? t("tx_local") : t("tx_remote"),
    bodyHTML: esc(t("modal_rename_desc")),
    inputValue: entry.name,
    okText: t("modal_confirm"),
  });
  if (!newName || !newName.trim() || newName.trim() === entry.name) return;
  try {
    const endpoint = side === "local" ? "/ui/api/local/rename" : "/ui/api/remote/fs/rename";
    const body = side === "local"
      ? { src: entry.path, new_name: newName.trim() }
      : { target: state.txTarget || "", src: entry.path, new_name: newName.trim() };
    await api(endpoint, {
      method: "POST",
      body: JSON.stringify(body),
    });
    toast(t("toast_renamed", { name: newName.trim() }));
    txRefresh(side);
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

async function txRevealLocal(targetPath) {
  try {
    await api("/ui/api/local/reveal", { method: "POST", body: JSON.stringify({ path: targetPath }) });
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

function txRowDblClick(side, idx) {
  const e = txState[side].entries[idx];
  if (e && e.type === "dir") {
    txNavigate(side, e.path, true);
  }
}

function txToggleOne(side, idx, checked) {
  const st = txState[side];
  const e = st.entries[idx];
  if (!e) return;
  if (checked) st.selected.add(e.path);
  else st.selected.delete(e.path);
  const row = document.querySelector(`#tx-${side}-rows .tx-row[data-idx="${idx}"]`);
  if (row) row.classList.toggle("selected", checked);
  const vis = getVisibleEntries(side);
  document.getElementById(`tx-${side}-all`).checked = vis.length > 0 && vis.every(({ e: item }) => st.selected.has(item.path));
  updateSendButtons();
}

function txToggleAll(side, checked) {
  const st = txState[side];
  st.selected.clear();
  if (checked) getVisibleEntries(side).forEach(({ e }) => st.selected.add(e.path));
  renderTxRows(side);
  updateSendButtons();
}

function updateSendButtons() {
  const upBtn = document.getElementById("btn-send-upload");
  const dlBtn = document.getElementById("btn-send-download");
  const nLocal = txState.local.selected.size;
  const nRemote = txState.remote.selected.size;
  upBtn.disabled = nLocal === 0 || !txState.remote.path;
  upBtn.textContent = nLocal > 0 ? t("tx_send_up_n", { n: nLocal }) : t("tx_send_up");
  dlBtn.disabled = nRemote === 0 || !txState.local.path;
  dlBtn.textContent = nRemote > 0 ? t("tx_send_down_n", { n: nRemote }) : t("tx_send_down");
}

async function startSelectedTransfer(direction) {
  const srcSide = direction === "upload" ? "local" : "remote";
  const dstSide = direction === "upload" ? "remote" : "local";
  const st = txState[srcSide];
  const targetDir = txState[dstSide].path;
  if (!targetDir) return toast(t("toast_need_dst_dir"));

  const selectedEntries = st.entries.filter((e) => st.selected.has(e.path));
  if (!selectedEntries.length) return;

  const dstNames = new Set((txState[dstSide].entries || []).map((e) => (e.name || "").toLowerCase()));
  let applyAllAction = "";
  const items = [];
  for (const e of selectedEntries) {
    let itemConflict = "overwrite";
    if (dstNames.has((e.name || "").toLowerCase())) {
      if (applyAllAction) {
        itemConflict = applyAllAction;
      } else {
        const choice = await openConflictModal(e.name);
        if (!choice) return;
        itemConflict = choice.action;
        if (choice.applyAll) applyAllAction = choice.action;
      }
    }
    items.push({ path: e.path, name: e.name, conflict: itemConflict });
  }

  try {
    await api("/ui/api/transfers/start", {
      method: "POST",
      body: JSON.stringify({ target: state.txTarget || "", direction, target_dir: targetDir, conflict: "overwrite", items }),
    });
    st.selected.clear();
    document.getElementById(`tx-${srcSide}-all`).checked = false;
    renderTxRows(srcSide);
    updateSendButtons();
    toast(t("toast_tx_queued", { n: items.length }));
    refreshTransfers();
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

async function refreshTransfers() {
  try {
    const d = await api("/ui/api/transfers");
    txState.lastTransferPayload = d;
    renderTransferQueue(d);
    const active = d.active_count || 0;

    if (txState.lastActiveCount > 0 && active === 0) {
      if (txState.local.path) txRefresh("local");
      if (txState.remote.path) txRefresh("remote");
    }
    txState.lastActiveCount = active;

    if (active > 0 && !txState.pollTimer) {
      txState.pollTimer = setInterval(refreshTransfers, 500);
    } else if (active === 0 && txState.pollTimer) {
      clearInterval(txState.pollTimer);
      txState.pollTimer = null;
    }
  } catch (e) {
    console.error(e);
  }
}

function renderTransferQueue(d) {
  const tasks = d.tasks || [];
  const active = d.active_count || 0;
  const paused = d.paused_count || 0;

  document.getElementById("tx-queue-summary").textContent =
    t("tx_queue_summary", { done: d.completed_total || 0 }) +
    (active > 0 ? t("tx_queue_active", { n: active }) : "") +
    (paused > 0 ? t("tx_queue_paused", { n: paused }) : "");

  const navBadge = document.getElementById("nav-tx-count");
  if (active > 0) {
    navBadge.textContent = String(active);
    navBadge.classList.remove("hidden");
    navBadge.classList.add("ok");
  } else {
    navBadge.classList.add("hidden");
  }

  const box = document.getElementById("tx-queue-rows");
  if (!tasks.length) {
    box.innerHTML = `<div class="empty-inline" style="padding:14px;text-align:center">${esc(t("tx_queue_empty"))}</div>`;
    return;
  }
  box.innerHTML = tasks.map((tk) => {
    const isUp = tk.direction === "upload";
    const pct = tk.bytes_total > 0 ? Math.min(100, Math.round((tk.bytes_done * 100) / tk.bytes_total)) : (tk.state === "done" ? 100 : 0);
    const bps = tk.speed_bytes_per_sec || (tk.speed_mbps ? tk.speed_mbps * 1024 * 1024 : 0);
    const speedLabel = fmtSpeed(bps);
    let stateHTML = "";
    if (tk.state === "done") {
      const skipTxt = tk.files_skipped > 0 ? ` · ${t("tx_st_skipped", { n: tk.files_skipped })}` : "";
      stateHTML = `<span style="color:var(--green);font-weight:600">✓ ${esc(isUp ? t("tx_st_sent") : t("tx_st_recv"))}</span>` + (speedLabel ? `<span class="muted-inline mono">${esc(speedLabel)}</span>` : "") + (skipTxt ? `<span class="muted-inline">${esc(skipTxt)}</span>` : "");
    } else if (tk.state === "running") {
      stateHTML = `<span class="mini-bar"><i style="width:${pct}%"></i></span><span class="mono">${pct}%</span>` + (speedLabel ? `<span class="muted-inline mono">${esc(speedLabel)}</span>` : "");
    } else if (tk.state === "paused") {
      stateHTML = `<span class="tag tag-amber">${esc(t("tx_st_paused"))}</span><span class="mono muted-inline">${pct}%</span>`;
    } else if (tk.state === "queued") {
      stateHTML = `<span class="muted-inline">${esc(t("tx_st_queued"))}</span>`;
    } else if (tk.state === "cancelled") {
      stateHTML = `<span class="muted-inline">${esc(t("tx_st_cancelled"))}</span>`;
    } else {
      stateHTML = `<span style="color:var(--rose)" title="${esc(tk.error || "")}">✕ ${esc(t("tx_st_failed"))}</span>`;
    }

    let opBtn = "";
    if (tk.state === "running" || tk.state === "queued") {
      opBtn = `<button class="btn-ghost btn-xs" onclick="pauseTransfers('${esc(tk.id)}')" title="${esc(t("tx_pause_one"))}">⏸</button>` +
        `<button class="btn-ghost btn-xs" onclick="cancelTransfers('${esc(tk.id)}')" title="${esc(t("tx_cancel_one"))}">✕</button>`;
    } else if (tk.state === "paused") {
      opBtn = `<button class="btn-ghost btn-xs" onclick="resumeTransfers('${esc(tk.id)}')" title="${esc(t("tx_resume_one"))}">▶</button>` +
        `<button class="btn-ghost btn-xs" onclick="cancelTransfers('${esc(tk.id)}')" title="${esc(t("tx_cancel_one"))}">✕</button>`;
    } else if (tk.state === "failed" || tk.state === "cancelled") {
      opBtn = `<button class="btn-ghost btn-xs" onclick="resumeTransfers('${esc(tk.id)}')" title="${esc(t("tx_retry_one"))}">↻</button>` +
        `<button class="btn-ghost btn-xs" onclick="clearTransfers('${esc(tk.id)}')" title="${esc(t("tx_remove_one"))}">🗑</button>`;
    } else {
      opBtn = `<button class="btn-ghost btn-xs" onclick="clearTransfers('${esc(tk.id)}')" title="${esc(t("tx_remove_one"))}">🗑</button>`;
    }

    const remoteBadge = tk.target_name || t("tx_remote");
    return `
      <div class="tx-q-row">
        <div class="tq-name" title="${esc(tk.name)}">${SVG_FILE}<span>${esc(tk.name)}</span></div>
        <div class="tq-state">${stateHTML}</div>
        <div class="tq-size">${fmtBytes(tk.bytes_total || tk.bytes_done)}</div>
        <div class="tq-path" title="${esc(tk.src_path)}"><span class="tag ${isUp ? "tag-muted" : "tag-green"}">${esc(isUp ? t("tx_local") : remoteBadge)}</span><span class="p mono">${esc(tk.src_path)}</span></div>
        <div class="tq-path" title="${esc(tk.dst_path)}"><span class="tag ${isUp ? "tag-green" : "tag-muted"}">${esc(isUp ? remoteBadge : t("tx_local"))}</span><span class="p mono">${esc(tk.dst_path)}</span></div>
        <div class="tq-op">${opBtn}</div>
      </div>
    `;
  }).join("");
}

async function pauseTransfers(id) {
  await api("/ui/api/transfers/pause", { method: "POST", body: JSON.stringify({ id }) });
  refreshTransfers();
}

async function resumeTransfers(id) {
  await api("/ui/api/transfers/resume", { method: "POST", body: JSON.stringify({ id }) });
  refreshTransfers();
}

async function cancelTransfers(id) {
  await api("/ui/api/transfers/cancel", { method: "POST", body: JSON.stringify({ id }) });
  refreshTransfers();
}

async function clearTransfers(id) {
  await api("/ui/api/transfers/clear", { method: "POST", body: JSON.stringify({ id }) });
  refreshTransfers();
}

// Suppress raw browser context menu outside editable/code areas.
document.addEventListener("contextmenu", (e) => {
  const tag = (e.target?.tagName || "").toUpperCase();
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "PRE" || tag === "CODE" || e.target?.closest?.(".code-light, .mono, .big-code")) {
    return;
  }
  e.preventDefault();
});

// Boot
(async function boot() {
  applyStaticI18n();
  await Promise.all([loadOverview(), refreshHostState(true), refreshUpdateState()]);
  // Non-blocking silent online probe for saved workstations so Connect hero bar shows live RTT.
  if (state.overview?.peers?.length) {
    setTimeout(() => probeAllPeers(true), 250);
  }
  // Silent non-blocking auto-check for GitHub Releases updates (honors 6h throttle & user toggle)
  setTimeout(() => checkForUpdates(true), 1800);
})();
