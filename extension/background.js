// CyberShield background service worker.
// Owns per-site pause rules and talks to the desktop app over native messaging.

const HOST_NAME = "com.cybershield.desktop";
const DYNAMIC_BASE_ID = 1000;
const SUBRESOURCE_TYPES = [
  "script", "image", "xmlhttprequest", "sub_frame",
  "ping", "media", "other", "stylesheet", "font",
];
const DOMAIN_RE = /^[a-z0-9.-]{1,253}$/;

// ---------- per-site pause ----------
async function getPaused() {
  const { paused = [] } = await chrome.storage.local.get("paused");
  return paused;
}

// Rebuild the dynamic allow rules from the saved list. Allow rules use a higher
// priority than the static block rules, so they win for paused sites.
async function syncRules(list) {
  const paused = list ?? (await getPaused());
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const addRules = paused.map((domain, index) => ({
    id: DYNAMIC_BASE_ID + index,
    priority: 2,
    action: { type: "allow" },
    condition: { initiatorDomains: [domain], resourceTypes: SUBRESOURCE_TYPES },
  }));
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: existing.map((rule) => rule.id),
    addRules,
  });
}

async function setPaused(list) {
  await chrome.storage.local.set({ paused: list });
  await syncRules(list);
}

// ---------- match count ----------
async function matchCount() {
  try {
    const { rulesMatchedInfo } = await chrome.declarativeNetRequest.getMatchedRules({});
    return rulesMatchedInfo.length;
  } catch {
    return null;
  }
}

// ---------- desktop link ----------
function callDesktop(payload) {
  return new Promise((resolve) => {
    chrome.runtime.sendNativeMessage(HOST_NAME, payload, (response) => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, error: chrome.runtime.lastError.message });
      } else {
        resolve(response ?? { ok: false, error: "No response from the desktop app." });
      }
    });
  });
}

// ---------- message routing ----------
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    const domain = typeof msg.domain === "string" ? msg.domain : "";
    switch (msg.type) {
      case "state": {
        const paused = await getPaused();
        sendResponse({
          paused: paused.includes(domain),
          matches: await matchCount(),
          desktop: await callDesktop({ cmd: "status" }),
        });
        return;
      }
      case "pause": {
        if (!DOMAIN_RE.test(domain)) {
          sendResponse({ ok: false, error: "Invalid site." });
          return;
        }
        const paused = await getPaused();
        if (!paused.includes(domain)) paused.push(domain);
        await setPaused(paused);
        sendResponse({ ok: true });
        return;
      }
      case "unpause": {
        const paused = (await getPaused()).filter((d) => d !== domain);
        await setPaused(paused);
        sendResponse({ ok: true });
        return;
      }
      case "desktop_whitelist": {
        if (!DOMAIN_RE.test(domain)) {
          sendResponse({ ok: false, error: "Invalid site." });
          return;
        }
        sendResponse(await callDesktop({ cmd: "whitelist_add", domain }));
        return;
      }
      default:
        sendResponse({ ok: false, error: "Unknown request." });
    }
  })();
  return true; // keep the channel open for the async reply
});

chrome.runtime.onInstalled.addListener(() => syncRules());
chrome.runtime.onStartup.addListener(() => syncRules());
// Privacy blur shortcut. Flipping the stored flag updates every open WhatsApp and email tab.
chrome.commands.onCommand.addListener(async (command) => {
  if (command !== "toggle-blur") return;
  const { blurOn = false } = await chrome.storage.local.get("blurOn");
  await chrome.storage.local.set({ blurOn: !blurOn });
});
