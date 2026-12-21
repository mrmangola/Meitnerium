document.addEventListener("DOMContentLoaded", () => {
  const title = document.getElementById("lootlabs-title");
  const status = document.getElementById("lootlabs-status");
  const output = document.getElementById("lootlabs-key");
  const copy = document.getElementById("lootlabs-copy");
  if (!title || !status || !output || !copy) return;
  let attempts = 0, timer = null;
  async function check() {
    attempts += 1;
    try {
      const response = await fetch("/api/lootlabs/status", {
        credentials: "same-origin", cache: "no-store", headers: { "Accept": "application/json" }
      });
      const data = await response.json().catch(() => ({}));
      if (response.ok && data.status === "issued" && typeof data.key === "string") {
        if (timer) clearInterval(timer);
        title.textContent = "Your key is ready";
        status.textContent = "LootLabs completion verified. Copy your personal access key and keep it private.";
        output.textContent = data.key; output.hidden = false; copy.hidden = false;
        copy.addEventListener("click", async () => {
          try { await navigator.clipboard.writeText(data.key); copy.textContent = "Copied"; }
          catch { copy.textContent = "Copy unavailable"; }
        }, { once: true });
        return;
      }
      if (data.status === "expired" || data.status === "invalid" || response.status === 403 || response.status === 404) {
        if (timer) clearInterval(timer);
        title.textContent = "Checkpoint not found";
        status.textContent = "This LootLabs checkout is missing or expired. Return to the homepage and start a new checkpoint.";
        return;
      }
      if (attempts >= 24) {
        if (timer) clearInterval(timer);
        title.textContent = "Still waiting for confirmation";
        status.textContent = "No confirmation has arrived yet. Refresh this page in a moment. Your checkout remains valid for 30 minutes.";
        return;
      }
      status.textContent = "Waiting for the LootLabs server confirmation…";
    } catch { status.textContent = "Could not check completion right now. Retrying…"; }
  }
  check(); timer = setInterval(check, 5000);
});
