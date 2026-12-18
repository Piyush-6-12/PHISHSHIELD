const $ = (id) => document.getElementById(id);

function badgeClass(value) {
  return ({LOW_RISK:"low", CAUTION:"medium", HIGH_RISK:"high", UNKNOWN:"unknown"})[value] || "unknown";
}

function renderHistory(items) {
  const list = $("history-list");
  $("history-count").textContent = String(items.length);
  if (!items.length) { list.innerHTML = '<p class="muted">No scans yet.</p>'; return; }
  list.replaceChildren();
  for (const item of items.slice(0, 6)) {
    const row = document.createElement("div");
    row.className = "history-row";
    const text = document.createElement("div");
    const host = document.createElement("strong");
    host.textContent = item.hostname || item.url;
    const date = document.createElement("small");
    date.textContent = new Date(item.scannedAt).toLocaleString();
    text.append(host, date);
    const tag = document.createElement("span");
    tag.className = "tag " + badgeClass(item.classification);
    tag.textContent = item.classification.replace("_", " ");
    row.append(text, tag);
    list.append(row);
  }
}

async function refresh() {
  const state = await chrome.runtime.sendMessage({type:"GET_SETTINGS"});
  $("enabled").checked = state.protectionEnabled;
  $("status").textContent = state.protectionEnabled ? "Protection is active" : "Protection is paused";
  document.querySelector(".dot").classList.toggle("off", !state.protectionEnabled);
  renderHistory(state.history || []);

  const feed = state.feedStatus || {};
  if (feed.available && feed.updatedAt) {
    $("feed-status").textContent = "Known-phishing list updated " + new Date(feed.updatedAt).toLocaleString() + " (" + feed.count + " URLs).";
  } else {
    $("feed-status").textContent = "Known-phishing list unavailable; local URL checks remain active.";
  }
}

$("enabled").addEventListener("change", async (event) => {
  await chrome.runtime.sendMessage({type:"SET_PROTECTION", enabled:event.target.checked});
  refresh();
});

$("scan-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const resultBox = $("scan-result");
  resultBox.classList.remove("hidden");
  resultBox.textContent = "Checking URL...";
  const response = await chrome.runtime.sendMessage({type:"SCAN_URL", url:$("url-input").value, sourcePage:"Manual scan in popup"});
  if (!response?.ok) { resultBox.textContent = "Unable to complete the scan."; return; }
  const result = response.result;
  resultBox.replaceChildren();
  const tag = document.createElement("span");
  tag.className = "tag " + badgeClass(result.classification);
  tag.textContent = result.classification.replace("_", " ");
  const score = document.createElement("strong");
  score.textContent = result.riskScore === null ? "Score unavailable" : "Risk score: " + result.riskScore + "/100";
  const url = document.createElement("p");
  url.textContent = result.normalizedUrl || result.input;
  const note = document.createElement("small");
  note.textContent = result.reasons.join(" ");
  resultBox.append(tag, score, url, note);
  refresh();
});

refresh().catch(() => { $("status").textContent = "Extension storage is unavailable."; });
