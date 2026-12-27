(() => {
  const STYLE_ID = "hafif-reklam-engelleyici-cosmetic";

  // Yalnızca yüksek güvenilirlikli, site bozma riski düşük genel ve Türkçe reklam seçicileri.
  // Çerez (cookie) pencereleri bilinçli olarak hariç tutulmuştur.
  const COSMETIC_CSS = `
    ins.adsbygoogle,
    iframe[id^="google_ads_iframe"],
    iframe[src*="doubleclick.net"],
    iframe[src*="googlesyndication.com"],
    iframe[src*="adnxs.com"],
    iframe[src*="criteo.com"],
    iframe[src*="taboola.com"],
    iframe[src*="outbrain.com"],
    [id^="google_ads_"],
    [id^="div-gpt-ad"],
    [id^="ad-slot-"],
    [id^="ad_slot_"],
    [id^="taboola-"],
    [data-ad-slot],
    [data-ad-unit],
    [data-ad-client],
    [data-google-query-id],
    [data-ad-region],
    [data-ad-manager-id],
    [data-testid="ad-slot"],
    .adsbygoogle,
    .ad-banner,
    .ad-box,
    .ad-container,
    .ad-holder,
    .ad-label,
    .ad-leaderboard,
    .ad-placement,
    .ad-placeholder,
    .ad-sidebar,
    .ad-slot,
    .ad-sticky,
    .ad-unit,
    .ad-wrapper,
    .ads-box,
    .ads-container,
    .ads-wrapper,
    .advertisement,
    .advertisement-container,
    .banner-ad,
    .banner-ads,
    .dfp-ad,
    .gpt-ad,
    .google-ad,
    .header-ad,
    .sidebar-ad,
    .sticky-ad,
    .sponsored-content,
    .sponsored-post,
    .sponsored-links,
    .taboola-container,
    .outbrain-container,
    .OUTBRAIN,
    #taboola-below-article-thumbnails,
    #taboola-right-rail-thumbnails,
    .reklam,
    .reklam-alani,
    .reklam-kutusu,
    .reklam-banner,
    .reklam-container,
    .reklam-wrapper,
    .reklam-ust,
    .reklam-alt,
    .reklam-yan,
    .ust-reklam,
    .yan-reklam,
    .mobil-reklam,
    .pageskin-reklam,
    .masthead-reklam,
    .sponsorlu-icerik,
    .admatic-container,
    [id^="reklam-"],
    [id^="reklam_"],
    [id^="admatic_"],
    [class*="pageskin-ad"] {
      display: none !important;
      visibility: hidden !important;
    }
  `;

  function isDomainWhitelisted(hostname, whitelist) {
    if (!hostname || !Array.isArray(whitelist) || whitelist.length === 0) {
      return false;
    }
    const host = hostname.toLowerCase();
    return whitelist.some((entry) => {
      const domain = String(entry).trim().toLowerCase();
      return domain && (host === domain || host.endsWith("." + domain));
    });
  }

  function applyCosmeticFilter() {
    if (document.getElementById(STYLE_ID)) return;

    const target = document.head || document.documentElement;
    if (!target) {
      document.addEventListener("DOMContentLoaded", applyCosmeticFilter, { once: true });
      return;
    }

    const style = document.createElement("style");
    style.id = STYLE_ID;
    style.textContent = COSMETIC_CSS;
    target.appendChild(style);
  }

  function removeCosmeticFilter() {
    const existing = document.getElementById(STYLE_ID);
    if (existing) {
      existing.remove();
    }
  }

  function evaluateState(state) {
    const enabled = Boolean(state.enabled);
    const adsOrTurkishActive =
      !state.categories ||
      state.categories.ads !== false ||
      state.categories.turkish !== false;
    const whitelisted = isDomainWhitelisted(window.location.hostname, state.whitelist);

    if (enabled && adsOrTurkishActive && !whitelisted) {
      applyCosmeticFilter();
    } else {
      removeCosmeticFilter();
    }
  }

  const defaults = {
    enabled: true,
    categories: { ads: true, privacy: true, turkish: true },
    whitelist: [],
  };

  chrome.storage.local.get(defaults, (state) => {
    evaluateState(state);
  });

  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== "local") return;
    if (changes.enabled || changes.categories || changes.whitelist) {
      chrome.storage.local.get(defaults, (state) => {
        evaluateState(state);
      });
    }
  });
})();
