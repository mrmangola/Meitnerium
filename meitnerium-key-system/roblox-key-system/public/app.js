const yearLabel = document.getElementById("year");
if (yearLabel) yearLabel.textContent = new Date().getFullYear();

const getKeyButton = document.getElementById("get-key");
const statusLine = document.getElementById("config-status");

if (!getKeyButton || !statusLine) {
  console.error("[Meitnerium] Key page controls are missing. Refresh the page after the latest deployment.");
} else {
  let workinkUrl = "";
  const lootLabsButton = document.getElementById("lootlabs-button");

  async function loadPublicConfig() {
    const response = await fetch("/api/public/config", { cache: "no-store" });
    if (!response.ok) throw new Error(`Configuration request failed (${response.status}).`);
    const config = await response.json();
    if (lootLabsButton) lootLabsButton.hidden = config.lootlabsConfigured !== true;
    workinkUrl = "";
    if (config.workinkConfigured === true) {
      const linkResponse = await fetch("/api/public/workink-link", { cache: "no-store" });
      if (!linkResponse.ok) throw new Error("Could not load the Work.ink checkpoint. Please try again.");
      const link = await linkResponse.json();
      if (typeof link.url !== "string" || !/^https:\/\//i.test(link.url)) {
        throw new Error("The Work.ink checkpoint link is invalid. Please contact the site administrator.");
      }
      workinkUrl = link.url;
    }
    if (config.workinkConfigured !== true && config.lootlabsConfigured !== true) {
      throw new Error("No key checkpoint is configured right now. Please try again later.");
    }
    statusLine.textContent = `Default access duration: ${config.defaultHours || 24} hours`;
    statusLine.classList.remove("bad");
    statusLine.classList.add("good");
    return config;
  }

  loadPublicConfig().catch(error => {
    statusLine.textContent = error.message || "Could not load configuration. Press the button to retry.";
    statusLine.classList.remove("good");
    statusLine.classList.add("bad");
  });

  getKeyButton.addEventListener("click", async () => {
    if (getKeyButton.disabled) return;

    const originalText = getKeyButton.textContent;
    getKeyButton.disabled = true;
    getKeyButton.textContent = "Opening Work.ink...";
    statusLine.textContent = "Checking Work.ink configuration...";
    statusLine.classList.remove("bad", "good");

    try {
      await loadPublicConfig();
      window.location.assign(workinkUrl);
    } catch (error) {
      statusLine.textContent = error.message || "Could not open Work.ink. Please try again.";
      statusLine.classList.remove("good");
      statusLine.classList.add("bad");
    } finally {
      getKeyButton.disabled = false;
      getKeyButton.textContent = originalText;
    }
  });
}


  if (lootLabsButton) {
    lootLabsButton.addEventListener("click", async () => {
      if (lootLabsButton.disabled) return;
      const originalText = lootLabsButton.textContent;
      lootLabsButton.disabled = true;
      lootLabsButton.textContent = "Preparing LootLabs...";
      statusLine.textContent = "Creating a protected checkpoint...";
      statusLine.classList.remove("bad", "good");
      try {
        const response = await fetch("/api/lootlabs/checkout", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: "{}", cache: "no-store"
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok || typeof data.url !== "string" || !/^https:\/\//i.test(data.url)) {
          throw new Error(data.error || "Could not start LootLabs. Please try again.");
        }
        window.location.assign(data.url);
      } catch (error) {
        statusLine.textContent = error.message || "Could not open LootLabs. Please try again.";
        statusLine.classList.remove("good"); statusLine.classList.add("bad");
      } finally {
        lootLabsButton.disabled = false; lootLabsButton.textContent = originalText;
      }
    });
  }

// Purchase flow: show instructions first; open Discord only from the dialog.
const purchaseDialog = document.getElementById("purchase-dialog");
const purchaseSelectedPlan = document.getElementById("purchase-selected-plan");
if (purchaseDialog && typeof purchaseDialog.showModal === "function") {
  document.querySelectorAll("[data-purchase-plan]").forEach(button => {
    button.addEventListener("click", () => {
      const plan = button.dataset.purchasePlan || "Selected plan";
      const price = button.dataset.purchasePrice || "";
      const robux = button.dataset.purchaseRobux || "";
      purchaseSelectedPlan.textContent = `Selected plan: ${plan} — ${price} / ${robux}`;
      purchaseSelectedPlan.hidden = false;
      purchaseDialog.showModal();
    });
  });

  const closePurchaseDialog = () => purchaseDialog.close();
  document.getElementById("purchase-dialog-close")?.addEventListener("click", closePurchaseDialog);
  document.getElementById("purchase-dialog-cancel")?.addEventListener("click", closePurchaseDialog);
  purchaseDialog.addEventListener("click", event => {
    if (event.target === purchaseDialog) closePurchaseDialog();
  });
}
