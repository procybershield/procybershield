/* CyberShield shared detection rules. Loaded before the WhatsApp and email guards.
   Pure functions only: they read no page content and make no network calls. */
const CS = (() => {
  const SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc",
  ]);

  const SUSPICIOUS_TLDS = new Set([
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "icu", "monster",
  ]);

  const RISKY_EXT = new Set([
    "apk", "exe", "scr", "bat", "cmd", "ps1", "msi", "vbs", "js",
    "lnk", "iso", "jar", "hta", "zip", "rar", "7z",
  ]);

  // Brand words and the domains that are genuinely theirs.
  const BRANDS = {
    paypal: ["paypal.com"],
    whatsapp: ["whatsapp.com", "whatsapp.net"],
    google: ["google.com", "gmail.com", "googleusercontent.com", "gstatic.com", "googleapis.com", "youtube.com"],
    microsoft: ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"],
    apple: ["apple.com", "icloud.com"],
    amazon: ["amazon.com", "amazon.co.uk", "amazon.in"],
    binance: ["binance.com"],
    coinbase: ["coinbase.com"],
    metamask: ["metamask.io"],
    netflix: ["netflix.com"],
  };

  const OTP_PATTERNS = [
    /(share|send|forward|tell|give|reply with).{0,40}\b(otp|one[- ]time|verification|security|login|confirmation) ?code\b/i,
    /\b(otp|verification code)\b.{0,60}\b(share|send|forward|reply)\b/i,
    /\b(account|wallet|sim|number)\b.{0,40}\b(blocked|suspended|locked|deactivated)\b/i,
    /\bclaim (your )?(prize|reward|gift|refund)\b/i,
  ];

  const hostOf = (raw) => {
    try {
      return new URL(raw).hostname.toLowerCase();
    } catch {
      return "";
    }
  };

  const isOfficial = (host, domains) =>
    domains.some((d) => host === d || host.endsWith("." + d));

  // Google wraps outgoing links in google.com/url?q=... Unwrap them so the real target is checked.
  function realHref(href) {
    const host = hostOf(href);
    if (host === "google.com" || host === "www.google.com") {
      try {
        const u = new URL(href);
        if (u.pathname === "/url") return u.searchParams.get("q") || href;
      } catch {
        /* keep original */
      }
    }
    return href;
  }

  function urlReasons(rawHref) {
    const href = realHref(rawHref);
    const host = hostOf(href);
    const reasons = [];
    if (!host) return reasons;

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) reasons.push("link uses a raw IP address");
    if (SHORTENERS.has(host)) reasons.push("shortened link hides its destination");
    if (host.includes("xn--")) reasons.push("internationalised domain that may imitate another site");

    const tld = host.split(".").pop();
    if (SUSPICIOUS_TLDS.has(tld)) reasons.push(`uncommon top-level domain (.${tld})`);

    for (const [brand, domains] of Object.entries(BRANDS)) {
      if (host.includes(brand) && !isOfficial(host, domains)) {
        reasons.push(`looks like ${brand} but is not an official ${brand} domain`);
        break;
      }
    }
    return reasons;
  }

  function fileReasons(text) {
    const reasons = [];
    const re = /\b[\w\-() \[\]]+\.([a-z0-9]{2,4})\b/gi;
    let m;
    while ((m = re.exec(text)) !== null) {
      const ext = m[1].toLowerCase();
      if (RISKY_EXT.has(ext)) reasons.push(`risky file type .${ext}`);
    }
    return [...new Set(reasons)];
  }

  function textReasons(text) {
    const reasons = [];
    if (OTP_PATTERNS.some((p) => p.test(text))) {
      reasons.push("message uses common scam wording about codes or account suspension");
    }
    const explicit = text.match(/https?:\/\/[^\s]+/gi) || [];
    const bare = text.match(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/\S*)?/gi) || [];
    for (const u of [...explicit, ...bare]) {
      const candidate = /^https?:/i.test(u) ? u : "https://" + u;
      reasons.push(...urlReasons(candidate));
    }
    return [...new Set(reasons)];
  }

  // True when the visible link text names a different site from the real target.
  function linkMismatch(anchor) {
    const shown = (anchor.textContent || "").trim();
    if (!/^(https?:\/\/)?[a-z0-9-]+(\.[a-z0-9-]+)+/i.test(shown)) return false;
    const shownHost = hostOf(/^https?:/i.test(shown) ? shown : "https://" + shown);
    const realHost = hostOf(realHref(anchor.href));
    if (!shownHost || !realHost) return false;
    return !(
      realHost === shownHost ||
      realHost.endsWith("." + shownHost) ||
      shownHost.endsWith("." + realHost)
    );
  }

  function domainOf(address) {
    const m = (address || "").match(/@([a-z0-9.-]+\.[a-z]{2,})/i);
    return m ? m[1].toLowerCase() : "";
  }

  // The display name shows one domain, but the real address is on another.
  function spoofedSender(displayText, address) {
    const shown = domainOf(displayText);
    const real = domainOf(address);
    if (!shown || !real) return false;
    return !(shown === real || real.endsWith("." + shown) || shown.endsWith("." + real));
  }

  // The display name names a brand, but the real address is not on that brand's domains.
  function brandMismatch(displayText, address) {
    const realHost = ((address || "").split("@")[1] || "").toLowerCase();
    if (!realHost) return false;
    const text = (displayText || "").toLowerCase();
    return Object.entries(BRANDS).some(
      ([brand, domains]) => text.includes(brand) && !isOfficial(realHost, domains)
    );
  }

  return {
    realHref,
    urlReasons,
    fileReasons,
    textReasons,
    linkMismatch,
    spoofedSender,
    brandMismatch,
  };
})();
