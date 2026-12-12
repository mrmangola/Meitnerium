const $ = id => document.getElementById(id);
let toastTimer;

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

$("loader-command").textContent = `loadstring(game:HttpGet("${location.origin}/loader.lua"))()`;

$("copy-loader-command").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("loader-command").textContent);
    toast("Loader command copied.");
  } catch {
    toast("Clipboard unavailable. Copy the command manually.");
  }
});

async function loadManager() {
  try {
    const [current, releases] = await Promise.all([
      api("/api/admin/loader/current"),
      api("/api/admin/loader/releases")
    ]);

    $("loader-source").value = current.source || "";
    $("loader-version").value = current.version || "1.0.0";
    $("loader-source-meta").textContent = current.id
      ? `Current: v${current.version} · ${Number(current.size_bytes).toLocaleString()} bytes · SHA-256 ${String(current.sha256).slice(0, 12)}…`
      : "No script published yet. Paste your first release below.";

    $("current-version").textContent = current.id ? `v${current.version}` : "Not published";
    $("current-summary").textContent = current.id
      ? `${Number(current.size_bytes).toLocaleString()} bytes · SHA-256 ${String(current.sha256).slice(0, 16)}…`
      : "No active release. Publish a script to enable loader delivery.";

    $("loader-releases").innerHTML = releases.length ? releases.map(release => `
      <div class="manager-release">
        <div class="manager-release-main">
          <strong>v${escapeHtml(release.version)}</strong>
          <small>${formatDate(release.created_at)} · ${Number(release.size_bytes).toLocaleString()} bytes · SHA-256 ${escapeHtml(String(release.sha256).slice(0, 12))}…</small>
        </div>
        <div class="manager-release-actions">
          ${release.current ? '<span class="pill active">LIVE</span>' : `<button class="button ghost" type="button" data-loader-rollback="${release.id}">Restore</button>`}
        </div>
      </div>`).join("") : '<p class="muted">No releases have been published.</p>';
  } catch (error) {
    $("loader-releases").innerHTML = `<p class="form-error">${escapeHtml(error.message)}</p>`;
    $("loader-source-meta").textContent = error.message;
  }
}

$("publish-loader").addEventListener("click", async () => {
  const source = $("loader-source").value;
  const version = $("loader-version").value.trim();
  const button = $("publish-loader");
  if (!source.trim()) return toast("Paste a Luau script first.");
  if (!/^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$/.test(version)) return toast("Enter a valid version label.");
  if (!confirm(`Publish Meitnerium v${version}? This becomes the active loader release.`)) return;

  button.disabled = true;
  button.textContent = "Publishing…";
  try {
    const result = await api("/api/admin/loader/publish", {
      method: "POST",
      headers: { "Content-Type": "application/vnd.meitnerium.loader+json" },
      body: JSON.stringify({ source, version })
    });
    toast(`Published v${result.version}.`);
    await loadManager();
  } catch (error) {
    toast(error.message);
  } finally {
    button.disabled = false;
    button.textContent = "Publish new version";
  }
});

$("refresh-loader").addEventListener("click", loadManager);

$("loader-releases").addEventListener("click", async event => {
  const button = event.target.closest("button[data-loader-rollback]");
  if (!button) return;
  if (!confirm("Restore this release as the live script?")) return;
  button.disabled = true;
  try {
    const result = await api(`/api/admin/loader/rollback/${encodeURIComponent(button.dataset.loaderRollback)}`, {
      method: "POST",
      body: "{}"
    });
    toast(`Restored v${result.version}.`);
    await loadManager();
  } catch (error) {
    toast(error.message);
    button.disabled = false;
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
    await loadManager();
  } catch (error) {
    console.error("Manager initialization failed:", error);
  }
})();
