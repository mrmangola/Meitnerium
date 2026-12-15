const $ = id => document.getElementById(id);
const loginView = $("login-view"), dashboardView = $("dashboard-view");
let toastTimer;
let availableScripts = [];
function toast(message) {
  const el = $("toast"); el.textContent = message; el.classList.add("show");
  clearTimeout(toastTimer); toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
}
async function api(url, options = {}) {
  const response = await fetch(url, { credentials: "same-origin", headers: { "Content-Type": "application/json", ...(options.headers || {}) }, ...options });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}
function date(value) { return value ? new Date(value).toLocaleString() : "—"; }
function escapeHtml(s) { return String(s).replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c])); }
async function showDashboard() {
  loginView.hidden = true; dashboardView.hidden = false;
  await loadScripts();
  await Promise.all([loadOverview(), loadKeys(), loadEvents()]);
}
async function checkAuth() {
  try { const state = await api("/api/auth/status"); if (state.authenticated) await showDashboard(); }
  catch {}
}
$("login-form").addEventListener("submit", async e => {
  e.preventDefault(); $("login-error").textContent = "";
  const form = new FormData(e.currentTarget);
  try {
    await api("/api/auth/login", { method: "POST", body: JSON.stringify({ username: form.get("username"), password: form.get("password") }) });
    await showDashboard();
  } catch (err) { $("login-error").textContent = err.message; }
});
$("logout").addEventListener("click", async () => { await api("/api/auth/logout", { method: "POST", body: "{}" }); location.reload(); });
async function loadOverview() {
  const d = await api("/api/admin/overview");
  $("stat-total").textContent = d.total; $("stat-active").textContent = d.active;
  $("stat-expired").textContent = d.expired; $("stat-revoked").textContent = d.revoked;
}
async function loadScripts() {
  availableScripts = await api("/api/admin/scripts");
  const select = $("key-script");
  const selected = select.value;
  select.innerHTML = '<option value="">All scripts (general key)</option>' +
    availableScripts.map(script => `<option value="${escapeHtml(script.slug)}">${escapeHtml(script.name)} (/${escapeHtml(script.slug)})</option>`).join("");
  if ([...select.options].some(option => option.value === selected)) select.value = selected;
}
async function loadKeys() {
  const q = encodeURIComponent($("key-search").value.trim());
  const rows = await api(`/api/admin/keys?search=${q}`);
  $("keys-body").innerHTML = rows.length ? rows.map(k => `<tr>
    <td><code>${escapeHtml(k.prefix)}…</code><small class="cell-sub">${escapeHtml(k.source)}</small></td>
    <td>${k.scriptSlug ? escapeHtml(availableScripts.find(script => script.slug === k.scriptSlug)?.name || k.scriptSlug) : '<span class="muted">All scripts</span>'}</td>
    <td><span class="pill ${k.status}">${k.status}</span></td><td>${date(k.createdAt)}</td><td>${date(k.expiresAt)}</td><td>${k.useCount}</td>
    <td>${k.hwidEnabled ? '<span class="pill active">ON</span>' : '<span class="muted">OFF</span>'}</td>
    <td><div class="actions"><button data-action="extend" data-id="${k.id}">+24h</button><button data-action="hwid" data-enabled="${!k.hwidEnabled}" data-id="${k.id}">${k.hwidEnabled ? "Unlock" : "Lock"}</button><button class="danger" data-action="revoke" data-id="${k.id}">Revoke</button><button class="danger" data-action="delete" data-id="${k.id}">Delete</button></div></td>
  </tr>`).join("") : '<tr><td colspan="7" class="empty-cell">No keys found.</td></tr>';
}
async function loadEvents() {
  const rows = await api("/api/admin/events");
  $("events-list").innerHTML = rows.length ? rows.slice(0, 8).map(e => `<div class="event"><span class="event-dot"></span><div><strong>${escapeHtml(e.event_type.replaceAll(".", " "))}</strong><small>${escapeHtml(e.detail)}</small><time>${date(e.created_at)}</time></div></div>`).join("") : '<p class="muted">No activity yet.</p>';
}
$("create-form").addEventListener("submit", async e => {
  e.preventDefault(); const data = new FormData(e.currentTarget);
  try {
    const result = await api("/api/admin/keys", { method: "POST", body: JSON.stringify({
      hours: Number(data.get("hours")),
      hwidEnabled: data.get("hwidEnabled") === "on",
      scriptSlug: data.get("scriptSlug") || null
    }) });
    $("new-key-value").textContent = result.key; $("new-key-box").hidden = false;
    await Promise.all([loadOverview(), loadKeys(), loadEvents()]); toast("Key generated. Copy it now.");
  } catch (err) { toast(err.message); }
});
$("copy-new-key").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("new-key-value").textContent); toast("Key copied.");
});
$("keys-body").addEventListener("click", async e => {
  const b = e.target.closest("button[data-action]"); if (!b) return;
  const id = b.dataset.id, action = b.dataset.action;
  try {
    if (action === "delete" && !confirm("Permanently delete this key record?")) return;
    if (action === "revoke" && !confirm("Revoke this key immediately?")) return;
    if (action === "delete") await api(`/api/admin/keys/${id}`, { method: "DELETE" });
    else {
      const body = action === "hwid" ? { action, enabled: b.dataset.enabled === "true" } : { action, hours: 24 };
      await api(`/api/admin/keys/${id}`, { method: "PATCH", body: JSON.stringify(body) });
    }
    await Promise.all([loadOverview(), loadKeys(), loadEvents()]); toast("Key updated.");
  } catch (err) { toast(err.message); }
});
$("refresh").addEventListener("click", async () => { await Promise.all([loadOverview(), loadKeys(), loadEvents()]); toast("Updated."); });
let searchTimer;
$("key-search").addEventListener("input", () => { clearTimeout(searchTimer); searchTimer = setTimeout(loadKeys, 250); });
checkAuth();
