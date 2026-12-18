/* WhatsApp Web guard. Adds a badge to messages that contain links or risky content.
   Alert only: it reads the page locally and sends nothing anywhere. */
(() => {
  "use strict";
  if (typeof CS === "undefined") return;

  const MESSAGE = "div[data-pre-plain-text]";
  const SCANNED = "data-cs-scanned";

  function scanMessage(msg) {
    msg.setAttribute(SCANNED, "1");
    const row = msg.closest("[role='row']") || msg.parentElement;
    const anchors = [...msg.querySelectorAll("a[href]")];

    const reasons = [];
    anchors.forEach((a) => reasons.push(...CS.urlReasons(a.href)));
    reasons.push(...CS.textReasons(msg.innerText || ""));
    reasons.push(...CS.fileReasons(row ? row.innerText || "" : ""));
    const unique = [...new Set(reasons)];

    if (!unique.length && anchors.length === 0) return;

    const badge = document.createElement("span");
    badge.className = "cs-badge " + (unique.length ? "cs-risky" : "cs-safe");
    badge.textContent = unique.length ? "Risky" : "Safe";
    badge.title = unique.length
      ? "CyberShield:\n" + unique.join("\n")
      : "CyberShield: no risks found in this message's links.";
    msg.insertAdjacentElement("afterend", badge);
  }

  function scanAll() {
    document.querySelectorAll(`${MESSAGE}:not([${SCANNED}])`).forEach(scanMessage);
  }

  let timer = 0;
  new MutationObserver(() => {
    clearTimeout(timer);
    timer = setTimeout(scanAll, 400);
  }).observe(document.body, { childList: true, subtree: true });

  scanAll();
})();
