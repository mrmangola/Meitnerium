document.getElementById("year").textContent = new Date().getFullYear();

const getKeyButton = document.getElementById("get-key");
const providerModal = document.getElementById("provider-modal");
const workinkChoice = document.getElementById("choose-workink");
const lootlabsChoice = document.getElementById("choose-lootlabs");
const closeChoice = document.getElementById("close-provider");
const statusLine = document.getElementById("config-status");

let config = { workinkConfigured: false, lootlabsConfigured: false, defaultHours: 24 };
let workinkUrl = "";

fetch("/api/public/config")
  .then(r => r.json())
  .then(c => {
    config = c;
    statusLine.textContent = `Default access duration: ${c.defaultHours || 24} hours`;
    statusLine.classList.add("good");
  })
  .catch(() => {
    statusLine.textContent = "Could not load configuration.";
    statusLine.classList.add("bad");
  });

fetch("/api/public/workink-link")
  .then(r => r.json())
  .then(d => { workinkUrl = d.url || ""; })
  .catch(() => {});

async function openChooser() {
  if (!workinkUrl && config.workinkConfigured) {
    try {
      const d = await (await fetch("/api/public/workink-link")).json();
      workinkUrl = d.url || "";
    } catch {}
  }
  workinkChoice.disabled = !config.workinkConfigured || !workinkUrl;
  lootlabsChoice.disabled = !config.lootlabsConfigured;
  workinkChoice.querySelector(".label").textContent = workinkChoice.disabled ? "Work.ink unavailable" : "Continue with Work.ink";
  lootlabsChoice.querySelector(".label").textContent = lootlabsChoice.disabled ? "LootLabs unavailable" : "Continue with LootLabs";
  providerModal.hidden = false;
}

function closeChooser() {
  providerModal.hidden = true;
}

getKeyButton.addEventListener("click", () => {
  if (!config.workinkConfigured && !config.lootlabsConfigured) {
    statusLine.textContent = "No checkpoint provider is configured yet.";
    statusLine.classList.add("bad");
    return;
  }
  openChooser();
});

closeChoice.addEventListener("click", closeChooser);
providerModal.addEventListener("click", e => {
  if (e.target === providerModal) closeChooser();
});

workinkChoice.addEventListener("click", () => {
  if (!workinkUrl) return;
  window.location.assign(workinkUrl);
});

lootlabsChoice.addEventListener("click", () => {
  window.location.assign("/api/public/lootlabs-start");
});
