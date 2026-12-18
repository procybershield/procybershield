/* Email guard for Gmail and Outlook on the web.
   Outlines suspicious links, hides 1x1 tracking pixels, flags sender names that
   do not match the real address, and shows a banner above an open message.
   It never sends, moves or deletes mail. */
(() => {
  "use strict";
  if (typeof CS === "undefined") return;

  const BODY = "div.a3s, div[aria-label='Message body']";
  const SENDER = "span[email]";
  const SCANNED = "data-cs-scanned";

  function hidePixel(img) {
    img.classList.add("cs-hidden-pixel");
  }

  function scanBody(body) {
    body.setAttribute(SCANNED, "1");

    body.querySelectorAll("a[href]").forEach((a) => {
      const reasons = CS.urlReasons(a.href);
      if (CS.linkMismatch(a)) reasons.push("shown address differs from the real link");
      if (!reasons.length) return;
      a.classList.add("cs-link-warn");
      a.title = "CyberShield: " + reasons.join("; ");
    });

    body.querySelectorAll("img").forEach((img) => {
      const tinyAttr = img.getAttribute("width") === "1" || img.getAttribute("height") === "1";
      if (tinyAttr) {
        hidePixel(img);
        return;
      }
      const checkLoaded = () => {
        if (img.naturalWidth === 1 && img.naturalHeight === 1) hidePixel(img);
      };
      if (img.complete) checkLoaded();
      else img.addEventListener("load", checkLoaded, { once: true });
    });
  }

  function scanSenders() {
    document.querySelectorAll(`${SENDER}:not([${SCANNED}])`).forEach((s) => {
      s.setAttribute(SCANNED, "1");
      const address = s.getAttribute("email") || "";
      const shown = s.textContent || "";
      if (CS.spoofedSender(shown, address) || CS.brandMismatch(shown, address)) {
        s.classList.add("cs-link-warn");
        s.title = "CyberShield: the sender name does not match the real address.";
      }
    });
  }

  function updateBanner() {
    const open = document.querySelector(BODY) !== null;
    const links = open ? document.querySelectorAll("a.cs-link-warn").length : 0;
    const pixels = open ? document.querySelectorAll("img.cs-hidden-pixel").length : 0;
    const senders = open ? document.querySelectorAll("span[email].cs-link-warn").length : 0;

    let banner = document.getElementById("cs-banner");
    if (!links && !pixels && !senders) {
      if (banner) banner.remove();
      return;
    }
    if (!banner) {
      banner = document.createElement("div");
      banner.id = "cs-banner";
      banner.className = "cs-banner";
      // Attached outside document.body so banner updates never trigger the observer.
      document.documentElement.appendChild(banner);
    }

    const parts = [];
    if (senders) parts.push("the sender name does not match the real address");
    if (links) parts.push(`${links} link(s) look suspicious or point somewhere other than shown`);
    if (pixels) parts.push(`${pixels} tracking pixel(s) hidden`);
    banner.textContent = "CyberShield: " + parts.join("; ") + ". Check before clicking.";
    banner.classList.toggle("cs-note", !senders && !links);
  }

  function scanAll() {
    document.querySelectorAll(BODY).forEach((body) => {
      if (!body.hasAttribute(SCANNED)) scanBody(body);
    });
    scanSenders();
    updateBanner();
  }

  let timer = 0;
  new MutationObserver(() => {
    clearTimeout(timer);
    timer = setTimeout(scanAll, 400);
  }).observe(document.body, { childList: true, subtree: true });

  scanAll();
})();
