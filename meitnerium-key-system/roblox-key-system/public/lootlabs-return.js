(() => {
  const title = document.getElementById("status-title");
  const message = document.getElementById("status-message");
  const keyArea = document.getElementById("key-area");
  const keyOutput = document.getElementById("issued-key");
  const copyButton = document.getElementById("copy-key");
  const expiry = document.getElementById("expiry");

  let finished = false;
  let attempts = 0;
  const maxAttempts = 120;

  async function checkStatus() {
    if (finished) return;

    attempts += 1;

    try {
      const response = await fetch("/api/lootlabs/status", {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store"
      });

      const data = await response.json();

      if (data.status === "ready") {
        finished = true;

        title.textContent = "Your key is ready";
        message.textContent = "Your LootLabs completion was verified. Copy your key and keep it private.";
        keyOutput.textContent = data.key;
        keyArea.hidden = false;

        if (data.expiresAt) {
          expiry.textContent = `Expires ${new Date(data.expiresAt).toLocaleString()}`;
        }

        return;
      }

      if (data.status === "pending") {
        title.textContent = "Waiting for confirmation...";
        message.textContent = "Your completion has not arrived yet. This page will check again automatically.";
      } else if (data.status === "delivered") {
        finished = true;
        title.textContent = "Key already retrieved";
        message.textContent = "This checkout's key has already been delivered. Start a new checkout if you need another key.";
        return;
      } else if (data.status === "expired") {
        finished = true;
        title.textContent = "Checkout expired";
        message.textContent = "Please return to the homepage and start a new LootLabs checkout.";
        return;
      } else {
        finished = true;
        title.textContent = "Checkout not found";
        message.textContent = "Please return to the homepage and start a new LootLabs checkout.";
        return;
      }
    } catch {
      title.textContent = "Connection issue";
      message.textContent = "Could not check your completion. Retrying...";
    }

    if (attempts >= maxAttempts) {
      finished = true;
      title.textContent = "Still waiting";
      message.textContent = "No completion was received. Refresh this page later or start a new checkout.";
      return;
    }

    setTimeout(checkStatus, 3000);
  }

  copyButton.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(keyOutput.textContent);
      copyButton.textContent = "Copied!";
    } catch {
      copyButton.textContent = "Copy failed";
    }
  });

  checkStatus();
})();
