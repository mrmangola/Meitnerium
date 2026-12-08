document.getElementById("year").textContent = new Date().getFullYear();
fetch("/api/public/config").then(r => r.json()).then(config => {
  const link = document.getElementById("get-key");
  const status = document.getElementById("config-status");
  if (config.workinkConfigured) {
    link.href = window.__WORKINK_URL || "#";
    // The actual Work.ink URL is intentionally not exposed by the public config API.
    status.textContent = `Default access duration: ${config.defaultHours} hours`;
    status.classList.add("good");
  } else {
    link.removeAttribute("href");
    link.addEventListener("click", e => e.preventDefault());
    link.textContent = "Work.ink is not configured";
    status.textContent = "The site owner must configure WORKINK_URL in the hosting environment.";
    status.classList.add("bad");
  }
}).catch(() => {
  document.getElementById("config-status").textContent = "Could not load configuration.";
  document.getElementById("config-status").classList.add("bad");
});
// Work.ink destination is served from a tiny endpoint to keep configuration out of page source
fetch("/api/public/workink-link").then(r => r.json()).then(data => {
  if (data.url) document.getElementById("get-key").href = data.url;
}).catch(() => {});
