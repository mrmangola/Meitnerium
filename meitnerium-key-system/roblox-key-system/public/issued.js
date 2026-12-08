document.addEventListener("DOMContentLoaded", () => {
  const button = document.getElementById("copy-key");
  const key = document.getElementById("issued-key")?.dataset.key;
  if (!button || !key) return;
  button.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(key); button.textContent = "Copied"; }
    catch { button.textContent = "Copy unavailable"; }
  });
});
