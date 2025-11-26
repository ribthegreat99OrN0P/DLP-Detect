function sendDataToAgent(tab) {
  if (!tab.url || !tab.url.startsWith("http")) return;

  // Create payload with both URL and Title
  const payload = {
    url: tab.url,
    title: tab.title || "Unknown Title"
  };

  fetch("http://127.0.0.1:5005/update-url", {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    },
    body: JSON.stringify(payload)
  }).catch(err => {
    // console.warn("Agent not running:", err);
  });
}

function updateActiveTab() {
  browser.tabs.query({ active: true, currentWindow: true }).then(tabs => {
    if (!tabs || !tabs.length) return;
    // Send the whole tab object so we can access .title
    sendDataToAgent(tabs[0]);
  });
}

// 1. When switching tabs
browser.tabs.onActivated.addListener(() => {
  updateActiveTab();
});

// 2. When a tab loads or updates (captures Title changes)
browser.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (tab.active) {
    // We update if the status is complete OR if the title changed specifically
    if (changeInfo.status === "complete" || changeInfo.title) {
      sendDataToAgent(tab);
    }
  }
});

// 3. On Browser Startup
browser.runtime.onInstalled.addListener(updateActiveTab);
browser.runtime.onStartup && browser.runtime.onStartup.addListener(updateActiveTab);