const RULESET_IDS = ["ads", "privacy", "turkish"];

const DEFAULT_STATE = {
  enabled: true,
  categories: {
    ads: true,
    privacy: true,
    turkish: true,
  },
  whitelist: [],
};

function normalizeState(stored) {
  return {
    enabled: typeof stored.enabled === "boolean" ? stored.enabled : DEFAULT_STATE.enabled,
    categories: {
      ...DEFAULT_STATE.categories,
      ...(stored.categories && typeof stored.categories === "object" ? stored.categories : {}),
    },
    whitelist: Array.isArray(stored.whitelist)
      ? [...new Set(stored.whitelist.map((d) => String(d).trim().toLowerCase()).filter(Boolean))]
      : [],
  };
}

async function applyRulesets(state) {
  const enableRulesetIds = [];
  const disableRulesetIds = [];

  for (const id of RULESET_IDS) {
    if (state.enabled && state.categories[id] !== false) {
      enableRulesetIds.push(id);
    } else {
      disableRulesetIds.push(id);
    }
  }

  try {
    await chrome.declarativeNetRequest.updateEnabledRulesets({
      enableRulesetIds,
      disableRulesetIds,
    });
  } catch (err) {
    console.error("Failed to update rulesets:", err);
  }

  try {
    if (state.enabled) {
      await chrome.action.setBadgeText({ text: "" });
      await chrome.action.setBadgeBackgroundColor({ color: "#0f766e" });
      await chrome.declarativeNetRequest.setExtensionActionOptions({
        displayActionCountAsBadgeText: true,
      });
    } else {
      await chrome.declarativeNetRequest.setExtensionActionOptions({
        displayActionCountAsBadgeText: false,
      });
      await chrome.action.setBadgeBackgroundColor({ color: "#dc2626" });
      await chrome.action.setBadgeText({ text: "OFF" });
    }
  } catch (err) {
    console.error("Failed to update badge:", err);
  }
}

async function applyWhitelist(whitelist) {
  try {
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing.map((rule) => rule.id);

    const addRules = whitelist.map((domain, index) => ({
      id: index + 1,
      priority: 100,
      action: { type: "allow" },
      condition: {
        initiatorDomains: [domain],
      },
    }));

    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds,
      addRules,
    });
  } catch (err) {
    console.error("Failed to update whitelist rules:", err);
  }
}

async function syncAll() {
  const stored = await chrome.storage.local.get(DEFAULT_STATE);
  const state = normalizeState(stored);
  await Promise.all([applyRulesets(state), applyWhitelist(state.whitelist)]);
}

chrome.runtime.onInstalled.addListener(async () => {
  const stored = await chrome.storage.local.get(null);
  const state = normalizeState(stored);
  await chrome.storage.local.set(state);
  await syncAll();
});

chrome.runtime.onStartup.addListener(syncAll);

chrome.storage.onChanged.addListener(async (changes, areaName) => {
  if (areaName !== "local") return;

  const stored = await chrome.storage.local.get(DEFAULT_STATE);
  const state = normalizeState(stored);

  if (changes.enabled || changes.categories) {
    await applyRulesets(state);
  }
  if (changes.whitelist) {
    await applyWhitelist(state.whitelist);
  }
});
