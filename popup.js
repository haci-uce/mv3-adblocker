const DEFAULT_STATE = {
  enabled: true,
  categories: {
    ads: true,
    privacy: true,
    turkish: true,
  },
  whitelist: [],
};

const toggleSwitch = document.getElementById("toggleSwitch");
const statusCard = document.getElementById("statusCard");
const statusText = document.getElementById("statusText");
const siteCard = document.getElementById("siteCard");
const siteDomainEl = document.getElementById("siteDomain");
const siteToggleBtn = document.getElementById("siteToggleBtn");
const categoriesSection = document.getElementById("categoriesSection");
const footerMeta = document.getElementById("footerMeta");

const categoryInputs = {
  ads: document.getElementById("catAds"),
  privacy: document.getElementById("catPrivacy"),
  turkish: document.getElementById("catTurkish"),
};

const categoryMetaEls = {
  ads: document.getElementById("metaAds"),
  privacy: document.getElementById("metaPrivacy"),
  turkish: document.getElementById("metaTurkish"),
};

let currentState = structuredClone(DEFAULT_STATE);
let activeTabId = null;
let activeDomain = null;

function normalizeDomain(hostname) {
  return hostname.toLowerCase().replace(/^www\./, "");
}

function isDomainWhitelisted(domain, whitelist) {
  if (!domain || !Array.isArray(whitelist)) return false;
  return whitelist.some((entry) => domain === entry || domain.endsWith("." + entry));
}

function formatNumber(n) {
  return Number(n).toLocaleString("tr-TR");
}

function render() {
  const { enabled, categories, whitelist } = currentState;
  const sitePaused = Boolean(activeDomain && isDomainWhitelisted(activeDomain, whitelist));

  toggleSwitch.checked = enabled;
  categoriesSection.classList.toggle("muted", !enabled);

  for (const [key, input] of Object.entries(categoryInputs)) {
    input.checked = categories[key] !== false;
  }

  statusCard.classList.remove("disabled", "paused");
  if (!enabled) {
    statusCard.classList.add("disabled");
    statusText.textContent = "Koruma Devre Dışı";
  } else if (sitePaused) {
    statusCard.classList.add("paused");
    statusText.textContent = "Bu Sitede Duraklatıldı";
  } else {
    statusText.textContent = "Koruma Aktif";
  }

  if (activeDomain) {
    siteCard.classList.remove("hidden");
    siteDomainEl.textContent = activeDomain;
    siteToggleBtn.disabled = !enabled;
    siteToggleBtn.classList.toggle("paused", sitePaused);
    siteToggleBtn.textContent = sitePaused ? "Etkinleştir" : "Duraklat";
  } else {
    siteCard.classList.add("hidden");
  }
}

async function loadMeta() {
  try {
    const res = await fetch(chrome.runtime.getURL("rules/meta.json"));
    if (!res.ok) return;
    const meta = await res.json();

    if (meta.rulesets?.ads) {
      categoryMetaEls.ads.textContent = `EasyList · ${formatNumber(meta.rulesets.ads.domains)} alan adı`;
    }
    if (meta.rulesets?.privacy) {
      categoryMetaEls.privacy.textContent = `EasyPrivacy · ${formatNumber(meta.rulesets.privacy.domains)} alan adı`;
    }
    if (meta.rulesets?.turkish) {
      categoryMetaEls.turkish.textContent = `AdGuard TR · ${formatNumber(meta.rulesets.turkish.rules)} kural`;
    }
    if (meta.totalRules && meta.updatedAt) {
      footerMeta.textContent = `${formatNumber(meta.totalRules)} DNR kuralı · Güncelleme: ${meta.updatedAt}`;
    }
  } catch {
    // meta.json okunamazsa varsayılan etiketler kalır
  }
}

async function detectActiveSite() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.url) return;
    const url = new URL(tab.url);
    if (url.protocol === "http:" || url.protocol === "https:") {
      activeTabId = tab.id;
      activeDomain = normalizeDomain(url.hostname);
    }
  } catch {
    activeTabId = null;
    activeDomain = null;
  }
}

async function saveState() {
  await chrome.storage.local.set(currentState);
}

document.addEventListener("DOMContentLoaded", async () => {
  const stored = await chrome.storage.local.get(DEFAULT_STATE);
  currentState = {
    enabled: typeof stored.enabled === "boolean" ? stored.enabled : true,
    categories: { ...DEFAULT_STATE.categories, ...(stored.categories || {}) },
    whitelist: Array.isArray(stored.whitelist) ? stored.whitelist : [],
  };

  await Promise.all([detectActiveSite(), loadMeta()]);
  render();
});

toggleSwitch.addEventListener("change", async () => {
  currentState.enabled = toggleSwitch.checked;
  render();
  await saveState();
});

for (const [key, input] of Object.entries(categoryInputs)) {
  input.addEventListener("change", async () => {
    currentState.categories[key] = input.checked;
    render();
    await saveState();
  });
}

siteToggleBtn.addEventListener("click", async () => {
  if (!activeDomain) return;

  const isPaused = isDomainWhitelisted(activeDomain, currentState.whitelist);
  if (isPaused) {
    currentState.whitelist = currentState.whitelist.filter(
      (entry) => !(activeDomain === entry || activeDomain.endsWith("." + entry))
    );
  } else {
    currentState.whitelist = [...new Set([...currentState.whitelist, activeDomain])];
  }

  render();
  await saveState();

  if (activeTabId !== null) {
    setTimeout(() => {
      chrome.tabs.reload(activeTabId).catch(() => {});
    }, 120);
  }
});
