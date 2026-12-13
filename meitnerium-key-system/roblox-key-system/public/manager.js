const $ = id => document.getElementById(id);
let toastTimer;
let scripts = [];
let selectedSlug = "";

function toast(message) {
  const el = $("toast");
  el.textContent = message;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, char => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[char]));
}

function formatDate(value) {
  return value ? new Date(value).toLocaleString() : "—";
}

async function api(url, options = {}) {
  const response = await fetch(url, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options
  });
  const data = await response.json().catch(() => ({}));
  if (response.status === 401) {
    location.replace("/admin");
    throw new Error("Admin sign-in required.");
  }
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}

function setLoadCommand() {
  const url = selectedSlug ? `${location.origin}/${selectedSlug}/loader.lua` : "";
  $("loader-command").textContent = url ? `loadstring(game:HttpGet("${url}"))()` : "Create or select a script first.";
  $("script-url-label").textContent = url || "";
}

function usageStatus(activeSessions) {
  return Number(activeSessions) > 0
    ? '<span class="usage-state in-use"><i class="usage-state-dot"></i>IN USE</span>'
    : '<span class="usage-state unused"><i class="usage-state-dot"></i>UNUSED</span>';
}

function renderScripts() {
  const selector = $("script-select");
  selector.innerHTML = scripts.map(script =>
    `<option value="${escapeHtml(script.slug)}">${escapeHtml(script.name)} · /${escapeHtml(script.slug)}/loader.lua</option>`
  ).join("");
  selector.disabled = !scripts.length;
  if (selectedSlug && scripts.some(script => script.slug === selectedSlug)) selector.value = selectedSlug;
  else if (scripts.length) {
    selectedSlug = scripts[0].slug;
    selector.value = selectedSlug;
  }
  $("script-cards").innerHTML = scripts.length ? scripts.map(script => `
    <button class="manager-script-card ${script.slug === selectedSlug ? "selected" : ""}" type="button" data-script-slug="${escapeHtml(script.slug)}">
      <span class="manager-script-card-name">${escapeHtml(script.name)}</span>
      <code>/${escapeHtml(script.slug)}/loader.lua</code>
      ${usageStatus(script.active_sessions)}
      <small>${script.current_version ? `LIVE · v${escapeHtml(script.current_version)}` : "NOT PUBLISHED"}</small>
    </button>`).join("") : '<p class="muted">No scripts found. Add your first script below.</p>';
  setLoadCommand();
}

async function loadScripts(preferredSlug = selectedSlug) {
  scripts = await api("/api/admin/scripts");
  selectedSlug = scripts.some(script => script.slug === preferredSlug)
    ? preferredSlug
    : (scripts[0]?.slug || "");
  renderScripts();
  if (selectedSlug) await loadManager();
  else clearEditor();
}

function clearEditor() {
  $("loader-source").value = "";
  $("loader-version").value = "1.0.0";
  $("loader-source-meta").textContent = "Create a script to start publishing.";
  $("current-script-name").textContent = "No script selected";
  $("current-version").textContent = "—";
  $("current-summary").textContent = "Create a script in the library above.";
  $("loader-releases").innerHTML = '<p class="muted">No script selected.</p>';
  setLoadCommand();
}

async function loadManager() {
  if (!selectedSlug) return clearEditor();
  const slug = encodeURIComponent(selectedSlug);
  try {
    const [current, releases] = await Promise.all([
      api(`/api/admin/scripts/${slug}/current`),
      api(`/api/admin/scripts/${slug}/releases`)
    ]);
    const selected = scripts.find(script => script.slug === selectedSlug);
    $("loader-source").value = current.source || "";
    $("loader-version").value = current.version || "1.0.0";
    $("loader-source-meta").textContent = current.id
      ? `Current: v${current.version} · ${Number(current.size_bytes).toLocaleString()} bytes · SHA-256 ${String(current.sha256).slice(0, 12)}…`
      : "No script published yet. Paste its first release below.";
    $("current-script-name").textContent = selected?.name || selectedSlug;
    $("current-version").textContent = current.id ? `v${current.version}` : "Not published";
    $("current-summary").textContent = current.id
      ? `${Number(current.size_bytes).toLocaleString()} bytes · SHA-256 ${String(current.sha256).slice(0, 16)}…`
      : "No active release. Publish a script to enable its loader URL.";
    $("loader-releases").innerHTML = releases.length ? releases.map(release => `
      <div class="manager-release">
        <div class="manager-release-main">
          <strong>v${escapeHtml(release.version)}</strong>
          <small>${formatDate(release.created_at)} · ${Number(release.size_bytes).toLocaleString()} bytes · SHA-256 ${escapeHtml(String(release.sha256).slice(0, 12))}…</small>
        </div>
        <div class="manager-release-actions">
          ${release.current ? '<span class="pill active">LIVE</span>' : `<button class="button ghost" type="button" data-loader-rollback="${release.id}">Restore</button>`}
        </div>
      </div>`).join("") : '<p class="muted">No releases have been published for this script.</p>';
    setLoadCommand();
  } catch (error) {
    $("loader-releases").innerHTML = `<p class="form-error">${escapeHtml(error.message)}</p>`;
    $("loader-source-meta").textContent = error.message;
  }
}


function formatStatDate(value) {
  if (!value) return "Never";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Never" : date.toLocaleString();
}

async function loadStatistics() {
  try {
    const data = await api("/api/admin/scripts/stats");
    const summary = data.summary || {};
    $("stats-total-scripts").textContent = summary.total_scripts ?? 0;
    $("stats-in-use").textContent = summary.in_use ?? 0;
    $("stats-unused").textContent = summary.unused ?? 0;
    $("stats-active-sessions").textContent = summary.active_sessions ?? 0;
    $("stats-total-runs").textContent = summary.total_runs ?? 0;

    const rows = Array.isArray(data.scripts) ? data.scripts : [];
    $("stats-script-list").innerHTML = rows.length ? rows.map(script => {
      const active = Number(script.active_sessions) || 0;
      return `
        <div class="stats-script-row">
          <div class="stats-script-name">
            <strong>${escapeHtml(script.name)}</strong>
            <code>/${escapeHtml(script.slug)}/loader.lua</code>
            ${usageStatus(active)}
          </div>
          <div class="stats-script-value"><small>ACTIVE NOW</small><strong>${active}</strong></div>
          <div class="stats-script-value"><small>TOTAL RUNS</small><strong>${Number(script.total_runs) || 0}</strong></div>
          <div class="stats-script-value"><small>VERSION</small><strong>${script.current_version ? `v${escapeHtml(script.current_version)}` : "—"}</strong></div>
          <div class="stats-script-value stats-last-used"><small>LAST USED</small><strong>${escapeHtml(formatStatDate(script.last_used_at))}</strong></div>
        </div>`;
    }).join("") : '<p class="muted">No scripts have been created yet.</p>';
    $("stats-updated").textContent = `Updated ${new Date().toLocaleTimeString()}`;

    scripts = scripts.map(script => {
      const current = rows.find(row => row.slug === script.slug);
      return current ? { ...script, active_sessions: current.active_sessions, total_runs: current.total_runs, last_used_at: current.last_used_at } : script;
    });
    renderScripts();
  } catch (error) {
    $("stats-script-list").innerHTML = `<p class="form-error">${escapeHtml(error.message)}</p>`;
  }
}

function showManagerTab(tab) {
  const isStats = tab === "stats";
  $("manager-tab-scripts").hidden = isStats;
  $("manager-tab-stats").hidden = !isStats;
  document.querySelectorAll("[data-manager-tab]").forEach(button => {
    const active = button.dataset.managerTab === tab;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", String(active));
  });
  if (isStats) loadStatistics();
}

document.querySelectorAll("[data-manager-tab]").forEach(button => {
  button.setAttribute("role", "tab");
  button.setAttribute("aria-selected", button.classList.contains("active") ? "true" : "false");
  button.addEventListener("click", () => showManagerTab(button.dataset.managerTab));
});
$("refresh-stats").addEventListener("click", loadStatistics);
setInterval(() => {
  if (!$("manager-tab-stats").hidden) loadStatistics();
}, 30000);

$("script-select").addEventListener("change", async event => {
  selectedSlug = event.target.value;
  renderScripts();
  await loadManager();
});
$("script-cards").addEventListener("click", async event => {
  const card = event.target.closest("[data-script-slug]");
  if (!card) return;
  selectedSlug = card.dataset.scriptSlug;
  renderScripts();
  await loadManager();
});

$("new-script-name").addEventListener("input", event => {
  if ($("new-script-slug").dataset.touched === "true") return;
  $("new-script-slug").value = event.target.value.toLowerCase()
    .normalize("NFKD").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40);
});
$("new-script-slug").addEventListener("input", event => {
  event.target.dataset.touched = "true";
  event.target.value = event.target.value.toLowerCase().replace(/[^a-z0-9-]/g, "").replace(/-+/g, "-").replace(/^-/, "");
});

$("create-script").addEventListener("click", async () => {
  const name = $("new-script-name").value.trim();
  const slug = $("new-script-slug").value.trim();
  const button = $("create-script");
  if (!name || !slug) return toast("Enter a display name and URL slug.");
  button.disabled = true;
  try {
    const result = await api("/api/admin/scripts", {
      method: "POST",
      body: JSON.stringify({ name, slug })
    });
    $("new-script-name").value = "";
    $("new-script-slug").value = "";
    $("new-script-slug").dataset.touched = "false";
    toast(`Created ${result.script.name}.`);
    await loadScripts(result.script.slug);
  } catch (error) {
    toast(error.message);
  } finally {
    button.disabled = false;
  }
});

$("publish-loader").addEventListener("click", async () => {
  if (!selectedSlug) return toast("Create or select a script first.");
  const source = $("loader-source").value;
  const version = $("loader-version").value.trim();
  const button = $("publish-loader");
  if (!source.trim()) return toast("Paste a Luau script first.");
  if (!/^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$/.test(version)) return toast("Enter a valid version label.");
  if (!confirm(`Publish ${selectedSlug} v${version}? This becomes that script's active release.`)) return;
  button.disabled = true;
  button.textContent = "Publishing…";
  try {
    const result = await api(`/api/admin/scripts/${encodeURIComponent(selectedSlug)}/publish`, {
      method: "POST",
      headers: { "Content-Type": "application/vnd.meitnerium.loader+json" },
      body: JSON.stringify({ source, version })
    });
    toast(`Published ${selectedSlug} v${result.version}.`);
    await loadScripts(selectedSlug);
  } catch (error) {
    toast(error.message);
  } finally {
    button.disabled = false;
    button.textContent = "Publish new version";
  }
});

$("refresh-loader").addEventListener("click", () => loadScripts(selectedSlug));
$("loader-releases").addEventListener("click", async event => {
  const button = event.target.closest("button[data-loader-rollback]");
  if (!button || !selectedSlug) return;
  if (!confirm(`Restore this release for ${selectedSlug}?`)) return;
  button.disabled = true;
  try {
    const result = await api(`/api/admin/scripts/${encodeURIComponent(selectedSlug)}/rollback/${encodeURIComponent(button.dataset.loaderRollback)}`, {
      method: "POST",
      body: "{}"
    });
    toast(`Restored v${result.version}.`);
    await loadScripts(selectedSlug);
  } catch (error) {
    toast(error.message);
    button.disabled = false;
  }
});

$("copy-loader-command").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("loader-command").textContent);
    toast("Loader command copied.");
  } catch {
    toast("Clipboard unavailable. Copy the command manually.");
  }
});

$("manager-logout").addEventListener("click", async () => {
  try {
    await api("/api/auth/logout", { method: "POST", body: "{}" });
  } finally {
    location.replace("/admin");
  }
});

(async () => {
  try {
    const status = await api("/api/auth/status");
    if (!status.authenticated) return location.replace("/admin");
    await loadScripts();
  } catch (error) {
    console.error("Manager initialization failed:", error);
    toast(error.message);
  }
})();
