document.getElementById("year").textContent = new Date().getFullYear();

const getKeyButton = document.getElementById("get-key");
const providerModal = document.getElementById("provider-modal");
const workinkChoice = document.getElementById("choose-workink");
const lootlabsChoice = document.getElementById("choose-lootlabs");
const closeChoice = document.getElementById("close-provider");
const statusLine = document.getElementById("config-status");

let config = null;
let workinkUrl = "";

async function loadPublicConfig() {
  const response = await fetch("/api/public/config", { cache: "no-store" });
  if (!response.ok) throw new Error(`Configuration request failed (${response.status}).`);
  const loaded = await response.json();
  config = loaded;

  workinkUrl = "";
  if (config.workinkConfigured) {
    try {
      const linkResponse = await fetch("/api/public/workink-link", { cache: "no-store" });
      if (linkResponse.ok) {
        const link = await linkResponse.json();
        workinkUrl = typeof link.url === "string" ? link.url : "";
      }
    } catch {}
  }

  statusLine.textContent = `Default access duration: ${config.defaultHours || 24} hours`;
  statusLine.classList.remove("bad");
  statusLine.classList.add("good");
  return config;
}

loadPublicConfig().catch(error => {
  statusLine.textContent = error.message || "Could not load configuration. Press Get key to retry.";
  statusLine.classList.remove("good");
  statusLine.classList.add("bad");
});

async function openChooser() {
  if (config?.workinkConfigured && !workinkUrl) {
    try {
      const response = await fetch("/api/public/workink-link", { cache: "no-store" });
      if (response.ok) {
        const data = await response.json();
        workinkUrl = typeof data.url === "string" ? data.url : "";
      }
    } catch {}
  }

  workinkChoice.disabled = !config?.workinkConfigured || !workinkUrl;
  lootlabsChoice.disabled = !config?.lootlabsConfigured;
  workinkChoice.setAttribute("aria-label", workinkChoice.disabled ? "Work.ink unavailable" : "Continue with Work.ink");
  lootlabsChoice.setAttribute("aria-label", lootlabsChoice.disabled ? "LootLabs unavailable" : "Continue with LootLabs");

  if (workinkChoice.disabled && lootlabsChoice.disabled) {
    statusLine.textContent = "No checkpoint provider is available. Please try again later.";
    statusLine.classList.remove("good");
    statusLine.classList.add("bad");
    return;
  }
  providerModal.hidden = false;
}

function closeChooser() {
  providerModal.hidden = true;
}

getKeyButton.addEventListener("click", async () => {
  const originalText = getKeyButton.textContent;
  getKeyButton.disabled = true;
  getKeyButton.textContent = "Checking...";
  statusLine.textContent = "Checking available checkpoints...";
  statusLine.classList.remove("bad", "good");

  try {
    await loadPublicConfig();
    await openChooser();
  } catch (error) {
    statusLine.textContent = error.message || "Could not load configuration. Please try again.";
    statusLine.classList.add("bad");
  } finally {
    getKeyButton.disabled = false;
    getKeyButton.textContent = originalText;
  }
});

closeChoice.addEventListener("click", closeChooser);
providerModal.addEventListener("click", event => {
  if (event.target === providerModal) closeChooser();
});

workinkChoice.addEventListener("click", () => {
  if (workinkChoice.disabled || !workinkUrl) return;
  window.location.assign(workinkUrl);
});

lootlabsChoice.addEventListener("click", () => {
  if (lootlabsChoice.disabled) return;
  window.location.assign("/api/public/lootlabs-start");
});
