/* Privacy blur toggle, shared by WhatsApp Web and the email pages.
   The state lives in chrome.storage, so every open tab follows the same setting. */
(() => {
  "use strict";
  const apply = (on) => document.documentElement.classList.toggle("cs-blur-on", !!on);

  chrome.storage.local.get("blurOn").then((r) => apply(r.blurOn));
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.blurOn) apply(changes.blurOn.newValue);
  });
})();
