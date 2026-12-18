const $ = (id) => document.getElementById(id);

let currentDomain = null;
let isPaused = false;

async function getDomain() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url) return null;
  try {
    const url = new URL(tab.url);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    return url.hostname.replace(/^www\./, "");
  } catch {
    return null;
  }
}

function say(text, cls = "muted") {
  const el = $("msg");
  el.textContent = text;
  el.className = cls;
}

function render(state) {
  const d = state.desktop || {};
  if (d.ok) {
    const on = d.adblock && d.adblock.on ? "ad blocking on" : "ad blocking off";
    $("desktop").innerHTML = `Desktop app: <span class="ok">connected</span> (${on})`;
  } else {
    $("desktop").innerHTML =
      `Desktop app: <span class="bad">not connected</span>` +
      `<div class="muted">${d.error || "Run the install script, then restart the browser."}</div>`;
  }

  $("matches").textContent =
    state.matches === null
      ? ""
      : `Recent blocks recorded by Chrome: ${state.matches}`;

  isPaused = !!state.paused;
  $("pauseBtn").textContent = isPaused ? "Resume blocking here" : "Pause blocking here";
  $("pauseBtn").disabled = !currentDomain;
  $("whitelistBtn").disabled = !currentDomain || !d.ok;
}

async function refresh() {
  $("site").textContent = currentDomain || "Not a web page";
  const state = await chrome.runtime.sendMessage({ type: "state", domain: currentDomain || "" });
  render(state);
}

$("pauseBtn").addEventListener("click", async () => {
  if (!currentDomain) return;
  const type = isPaused ? "unpause" : "pause";
  const res = await chrome.runtime.sendMessage({ type, domain: currentDomain });
  say(res.ok ? (isPaused ? "Blocking resumed here." : "Blocking paused here. Reload the page.") : res.error,
      res.ok ? "ok" : "bad");
  await refresh();
});

$("whitelistBtn").addEventListener("click", async () => {
  if (!currentDomain) return;
  const res = await chrome.runtime.sendMessage({ type: "desktop_whitelist", domain: currentDomain });
  say(res.ok ? res.message : res.error, res.ok ? "ok" : "bad");
});

(async () => {
  currentDomain = await getDomain();
  await refresh();
})();
