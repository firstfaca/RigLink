const UI_TOKEN = document.querySelector('meta[name="riglink-ui-token"]')?.content || "";

let state = {
  overview: null,
  host: null,
  update: null,
  workstation: null,
  jobs: null,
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
  local: { path: "", parent: "", history: [], entries: [], selected: new Set() },
  remote: { path: "", parent: "", history: [], entries: [], selected: new Set() },
};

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
async function setLanguage(lang, persist = true) {
  currentLang = lang === "en" ? "en" : "zh-CN";
  try { localStorage.setItem("riglink_lang", currentLang); } catch {}
  applyStaticI18n();
  renderOverviewDynamic();
  renderHostDynamic(false);
  renderUpdateState();
  if (state.workstation) renderWorkstationDynamic(state.workstation);
  if (state.jobs) renderJobsDynamic(state.jobs);
  if (txState.initialized) {
    renderTxRows("local");
    renderTxRows("remote");
    updateSendButtons();
    if (txState.lastTransferPayload) renderTransferQueue(txState.lastTransferPayload);
  }
  if (persist) {
    api("/ui/api/prefs", { method: "POST", body: JSON.stringify({ language: currentLang }) }).catch(() => {});
  }
}

async function toggleLanguage() {
  const next = currentLang === "en" ? "zh-CN" : "en";
  await setLanguage(next, true);
  toast(t("toast_lang_switched"));
}

// --- Navigation ---
function switchTab(tab) {
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
  if (tab === "workstation") {
    refreshWorkstation(false);
    refreshJobs();
  } else if (tab === "transfer") {
    initTransferTab();
  } else if (tab === "security") {
    refreshHostState(true);
    refreshUpdateState();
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
      currentLang = data.prefs.language === "en" ? "en" : "zh-CN";
      try { localStorage.setItem("riglink_lang", currentLang); } catch {}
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
  const strip = document.getElementById("saved-peer-strip");
  const mcpTag = document.getElementById("mcp-status-tag");

  if (data.peer && data.peer.paired) {
    peerCount.textContent = "1/1";
    peerCount.classList.add("ok");
    mcpTag.textContent = t("mcp_status_ready", { host: data.peer.host_name });
    mcpTag.className = "tag tag-green";

    const primaryEP = (data.peer.endpoints && data.peer.endpoints[0]) || "";
    strip.innerHTML = `
      <div class="peer-pill-card">
        <div class="peer-hero-left">
          <div class="peer-avatar">
            <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="4" width="16" height="16" rx="2.5"/><rect x="9" y="9" width="6" height="6" rx="1"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M1 9h3M1 15h3M20 9h3M20 15h3"/></svg>
          </div>
          <div>
            <div class="peer-name">
              <span>${esc(data.peer.host_name)}</span>
              <span class="tag tag-green">${esc(t("peer_tls_pinned"))}</span>
            </div>
            <div class="peer-sub">${esc(t("peer_fp_sub", { id: data.peer.device_id, fp: data.peer.cert_short }))}${primaryEP ? " · " + esc(primaryEP) : ""}</div>
          </div>
        </div>
        <div class="peer-hero-actions">
          <button class="btn-primary btn-xs" onclick="switchTab('workstation')">${esc(t("btn_enter_ws"))}</button>
          <button class="btn-outline btn-xs" onclick="switchTab('transfer')">${esc(t("btn_open_transfer"))}</button>
          <button class="btn-outline btn-xs" onclick="switchTab('linkcheck'); runLinkCheck(false);">${esc(t("btn_speed_test"))}</button>
          <button class="btn-ghost btn-xs" onclick="unpairPeer()">${esc(t("btn_unpair"))}</button>
        </div>
      </div>
    `;
    setFooter(t("footer_paired", { host: data.peer.host_name }), "green");
  } else {
    peerCount.textContent = "0/1";
    peerCount.classList.remove("ok");
    mcpTag.textContent = t("mcp_status_unpaired");
    mcpTag.className = "tag tag-amber";
    strip.innerHTML = `<div class="empty-inline">${esc(t("empty_saved_peers"))}</div>`;
    setFooter(t("footer_ready"));
  }

  document.getElementById("mcp-json").textContent = data.mcp_json || "";
  document.getElementById("mcp-exe-path").textContent = data.exe_path || "";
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
            <strong>${esc(dev.device_name)}</strong>
            <div class="muted-inline mono">${esc(dev.client_id)} · ${esc((dev.paired_at || "").slice(0, 16).replace("T", " "))}</div>
          </div>
          <button class="btn-danger btn-xs" onclick="revokeDevice('${esc(dev.client_id)}')">${esc(t("btn_revoke"))}</button>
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
  }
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
    await api("/ui/api/prefs", { method: "POST", body: JSON.stringify({ auto_check_updates: !!enabled }) });
    if (state.update) state.update.auto_check_updates = !!enabled;
  } catch (e) {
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
    notesLink.classList.toggle("hidden", !notesUrl || d.status === "idle");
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
  if (!confirm(t("confirm_unpair"))) return;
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
    const data = await api(`/ui/api/remote/host-info?refresh_envs=${refreshEnvs ? "true" : "false"}`);
    state.workstation = data;
    renderWorkstationDynamic(data);
    setFooter(t("footer_ws_ok", { host: data.host_info.host_name, ep: data.route?.endpoint || "" }), "green");
  } catch (e) {
    errEl.textContent = e.message;
    errEl.classList.remove("hidden");
    setFooter(t("footer_ws_fail"), "rose");
  }
}

function renderWorkstationDynamic(data) {
  const info = data.host_info;
  if (!info) return;
  document.getElementById("ws-title").textContent = info.host_name;
  document.getElementById("ws-subtitle").textContent = `${data.route?.path_type || "-"} · ${data.route?.endpoint || "-"} · ${info.os}/${info.arch}`;
  document.getElementById("ws-mode-tag").textContent = info.access_mode;

  const ramUsed = Math.max(0, (info.memory_total_mb || 0) - (info.memory_avail_mb || 0));
  const ramPct = info.memory_total_mb ? Math.round((ramUsed * 100) / info.memory_total_mb) : 0;
  document.getElementById("ws-cpu-ram").textContent = t("ws_cpu_ram", {
    cpu: info.num_cpu,
    used: (ramUsed / 1024).toFixed(1),
    total: ((info.memory_total_mb || 0) / 1024).toFixed(1),
  });
  document.getElementById("ws-ram-bar").style.width = `${ramPct}%`;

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

  const gpu = info.gpu || {};
  if (gpu.available && gpu.gpus?.length) {
    const g = gpu.gpus[0];
    const pct = g.memory_total_mb ? Math.round((g.memory_used_mb * 100) / g.memory_total_mb) : 0;
    document.getElementById("gpu-name").textContent = g.name.replace("NVIDIA GeForce ", "");
    document.getElementById("gpu-util").textContent = t("ws_gpu_util", { pct: g.util_percent });
    document.getElementById("gpu-vram-summary").textContent = `${g.memory_used_mb} / ${g.memory_total_mb} MB`;
    const bar = document.getElementById("gpu-bar");
    bar.style.width = `${pct}%`;
    bar.className = "bar-fill" + (pct > 85 ? " rose" : pct > 65 ? " amber" : "");
    document.getElementById("gpu-used-lbl").textContent = t("ws_gpu_used", { used: g.memory_used_mb, pct });
    document.getElementById("gpu-free-lbl").textContent = t("ws_gpu_free", { free: g.memory_free_mb });

    const procs = g.processes || [];
    const activeProcs = procs.filter((p) => p.used_mb > 0);
    const desktopCount = g.desktop_process_count || procs.filter((p) => p.used_mb <= 0).length;
    let html = activeProcs.length
      ? `<div class="chip-wrap">` + activeProcs.map((p) => `<span class="chip"><b>${esc(p.process_name)}</b><span>${p.used_mb} MB</span></span>`).join("") + `</div>`
      : `<div class="muted-inline">${esc(t("ws_gpu_no_cuda"))}</div>`;
    if (desktopCount > 0) {
      html += `<div class="muted-inline mt-6">${esc(t("ws_gpu_folded", { n: desktopCount }))}</div>`;
    }
    document.getElementById("gpu-procs-box").innerHTML = html;
  } else {
    document.getElementById("gpu-name").textContent = t("ws_gpu_none");
    document.getElementById("gpu-util").textContent = "CPU";
    document.getElementById("gpu-procs-box").innerHTML = `<div class="muted-inline">${esc(gpu.note || "")}</div>`;
  }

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
}

async function refreshJobs() {
  const el = document.getElementById("jobs-list");
  try {
    const data = await api("/ui/api/remote/jobs");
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
    return `
      <div class="list-row">
        <div style="flex:1;min-width:220px">
          <span class="tag ${cls}">${esc(j.state)}</span>
          <span class="tag tag-muted">${esc(j.vram_mode)}</span>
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
  try {
    const m = await api("/ui/api/remote/jobs/start", {
      method: "POST",
      body: JSON.stringify({
        command,
        cwd: document.getElementById("job-cwd").value.trim(),
        conda_env: (document.getElementById("job-conda")?.value || "").trim(),
        vram_mode: document.getElementById("job-vram-mode").value,
        required_vram_mb: parseInt(document.getElementById("job-vram-mb").value || "0", 10) || 0,
      }),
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
    const r = await api("/ui/api/remote/jobs/kill", { method: "POST", body: JSON.stringify({ job_id: id }) });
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
    const d = await api("/ui/api/link-check", { method: "POST", body: JSON.stringify({ smoke }) });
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

    const warns = (route.warnings || []).map((w) => `<div class="strip-warn mt-10">${esc(w)}</div>`).join("");
    const smokeChips = (d.smoke_steps || []).length
      ? `<div class="chip-wrap mt-10">` + d.smoke_steps.map((s) => `<span class="chip"><span class="dot ${s.OK ? "green" : "rose"}"></span><b>${esc(s.Name)}</b><span>${esc(s.Detail)}</span></span>`).join("") + `</div>`
      : "";

    out.innerHTML = `
      <div class="kpi-grid">
        <div class="kpi"><div class="kpi-k">${esc(t("lc_kpi_path"))}</div><div class="kpi-v">${d.connect_error ? `<span class="tag tag-rose">${esc(t("lc_unreachable"))}</span>` : `<span class="tag tag-green">${esc(route.path_type)}</span>`}</div></div>
        <div class="kpi"><div class="kpi-k">${esc(t("lc_kpi_rtt"))}</div><div class="kpi-v mono">${d.connect_error ? "-" : `${route.avg_rtt_ms.toFixed(1)} ms · ${route.loss_pct.toFixed(0)}%`}</div></div>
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
  if (!confirm(t("confirm_revoke", { id: clientID }))) return;
  try {
    await api("/ui/api/host/devices/revoke", { method: "POST", body: JSON.stringify({ client_id: clientID }) });
    toast(t("toast_revoked"));
    refreshHostState(false);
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

function fmtDate(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return "-";
  const pad = (x) => String(x).padStart(2, "0");
  return `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

async function initTransferTab() {
  document.getElementById("tx-local-name").textContent = state.overview?.local_hostname || t("tx_local");
  document.getElementById("tx-remote-name").textContent = state.overview?.peer?.host_name || t("tx_unconnected");

  await Promise.all([
    loadSideRoots("local"),
    loadSideRoots("remote"),
    refreshTransfers(),
  ]);
  txState.initialized = true;
}

async function loadSideRoots(side) {
  const sel = document.getElementById(`tx-${side}-presets`);
  const rows = document.getElementById(`tx-${side}-rows`);
  try {
    const endpoint = side === "local" ? "/ui/api/local/roots" : "/ui/api/remote/fs/roots";
    const d = await api(endpoint);
    if (side === "remote" && d.host_name) {
      document.getElementById("tx-remote-name").textContent = d.host_name;
    }
    const presets = d.presets || [];
    sel.innerHTML = `<option value="">${esc(t("tx_presets_switch"))}</option>` + presets.map((p) => `<option value="${esc(p.path)}">${esc(p.label)} (${esc(p.path)})</option>`).join("");
    const target = txState[side].path || d.default_path || (presets[0] && presets[0].path) || "";
    if (target) {
      await txNavigate(side, target, false);
    } else {
      rows.innerHTML = `<div class="empty-inline" style="padding:18px;text-align:center">${esc(t("tx_enter_path"))}</div>`;
    }
  } catch (e) {
    rows.innerHTML = `<div class="empty-inline" style="padding:18px;text-align:center;color:var(--rose)">${esc(e.message)}</div>`;
  }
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
    const d = await api(`${base}?path=${encodeURIComponent(targetPath)}`);
    if (pushHistory && prev && prev !== d.path) {
      st.history.push(prev);
      if (st.history.length > 30) st.history.shift();
    }
    st.path = d.path || targetPath;
    st.parent = d.parent || "";
    st.entries = d.entries || [];
    st.selected.clear();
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
  const name = prompt(t("prompt_mkdir", { base }));
  if (!name || !name.trim()) return;
  const full = base.replace(/[\\/]+$/, "") + "\\" + name.trim();
  try {
    const url = side === "local" ? "/ui/api/local/mkdir" : "/ui/api/remote/fs/mkdir";
    await api(url, { method: "POST", body: JSON.stringify({ path: full }) });
    toast(t("toast_mkdir_ok", { name: name.trim() }));
    txRefresh(side);
  } catch (e) {
    toast(t("toast_op_fail", { err: e.message }));
  }
}

function renderTxRows(side) {
  const st = txState[side];
  const rows = document.getElementById(`tx-${side}-rows`);
  if (!st.entries.length) {
    rows.innerHTML = `<div class="empty-inline" style="padding:18px;text-align:center">${esc(t("tx_empty_dir"))}</div>`;
    return;
  }
  rows.innerHTML = st.entries.map((e, idx) => {
    const isDir = e.type === "dir";
    const checked = st.selected.has(e.path);
    return `
      <div class="tx-row ${checked ? "selected" : ""}" data-idx="${idx}" ondblclick="txRowDblClick('${side}', ${idx})">
        <label class="tx-chk" onclick="event.stopPropagation()">
          <input type="checkbox" ${checked ? "checked" : ""} onchange="txToggleOne('${side}', ${idx}, this.checked)" />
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
  document.getElementById(`tx-${side}-all`).checked = st.entries.length > 0 && st.selected.size === st.entries.length;
  updateSendButtons();
}

function txToggleAll(side, checked) {
  const st = txState[side];
  st.selected.clear();
  if (checked) st.entries.forEach((e) => st.selected.add(e.path));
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

  const items = st.entries
    .filter((e) => st.selected.has(e.path))
    .map((e) => ({ path: e.path, name: e.name }));
  if (!items.length) return;

  try {
    await api("/ui/api/transfers/start", {
      method: "POST",
      body: JSON.stringify({ direction, target_dir: targetDir, items }),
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

  document.getElementById("tx-queue-summary").textContent =
    t("tx_queue_summary", { done: d.completed_total || 0 }) + (active > 0 ? t("tx_queue_active", { n: active }) : "");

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
    let stateHTML = "";
    if (tk.state === "done") {
      stateHTML = `<span style="color:var(--green);font-weight:600">✓ ${esc(isUp ? t("tx_st_sent") : t("tx_st_recv"))}</span>` + (tk.speed_mbps ? `<span class="muted-inline">${tk.speed_mbps} MB/s</span>` : "");
    } else if (tk.state === "running") {
      stateHTML = `<span class="mini-bar"><i style="width:${pct}%"></i></span><span class="mono">${pct}%</span>` + (tk.speed_mbps ? `<span class="muted-inline">${tk.speed_mbps}M/s</span>` : "");
    } else if (tk.state === "queued") {
      stateHTML = `<span class="muted-inline">${esc(t("tx_st_queued"))}</span>`;
    } else if (tk.state === "cancelled") {
      stateHTML = `<span class="muted-inline">${esc(t("tx_st_cancelled"))}</span>`;
    } else {
      stateHTML = `<span style="color:var(--rose)" title="${esc(tk.error || "")}">✕ ${esc(t("tx_st_failed"))}</span>`;
    }
    const opBtn = (tk.state === "running" || tk.state === "queued")
      ? `<button class="btn-ghost btn-xs" onclick="cancelTransfers('${esc(tk.id)}')" title="${esc(t("tx_cancel_one"))}">✕</button>`
      : `<button class="btn-ghost btn-xs" onclick="clearTransfers('${esc(tk.id)}')" title="${esc(t("tx_remove_one"))}">🗑</button>`;
    return `
      <div class="tx-q-row">
        <div class="tq-name" title="${esc(tk.name)}">${SVG_FILE}<span>${esc(tk.name)}</span></div>
        <div class="tq-state">${stateHTML}</div>
        <div class="tq-size">${fmtBytes(tk.bytes_total || tk.bytes_done)}</div>
        <div class="tq-path" title="${esc(tk.src_path)}"><span class="tag ${isUp ? "tag-muted" : "tag-green"}">${esc(isUp ? t("tx_local") : t("tx_remote"))}</span><span class="p mono">${esc(tk.src_path)}</span></div>
        <div class="tq-path" title="${esc(tk.dst_path)}"><span class="tag ${isUp ? "tag-green" : "tag-muted"}">${esc(isUp ? t("tx_remote") : t("tx_local"))}</span><span class="p mono">${esc(tk.dst_path)}</span></div>
        <div class="tq-op">${opBtn}</div>
      </div>
    `;
  }).join("");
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
  // Silent non-blocking auto-check for GitHub Releases updates (honors 6h throttle & user toggle)
  setTimeout(() => checkForUpdates(true), 1800);
})();
