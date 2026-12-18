const params = new URLSearchParams(location.search);
const id = params.get("id");
const key = "pending_" + id;
const $ = (id) => document.getElementById(id);

function badgeClass(value) {
  return ({LOW_RISK:"low", CAUTION:"medium", HIGH_RISK:"high", UNKNOWN:"unknown"})[value] || "unknown";
}

async function load() {
  const stored = await chrome.storage.session.get(key);
  const result = stored[key];
  if (!result) {
    $("headline").textContent = "This link could not be checked";
    $("summary").textContent = "The scan information is no longer available. Return to the previous page and try again.";
    $("url").textContent = "Not available";
    $("continue").disabled = true;
    return;
  }
  const classification = result.classification || "UNKNOWN";
  $("classification").textContent = classification.replace("_", " ");
  $("classification").className = "tag " + badgeClass(classification);
  $("score").textContent = result.riskScore === null ? "Risk score unavailable" : "Risk score: " + result.riskScore + "/100";
  $("url").textContent = result.url;
  $("headline").textContent = classification === "HIGH_RISK" ? "High-risk link detected" : classification === "CAUTION" ? "This link looks suspicious" : "We could not verify this link";
  $("summary").textContent = classification === "HIGH_RISK" ? "A known-phishing match or several warning indicators were found. Do not continue unless you can independently verify the destination." : classification === "CAUTION" ? "One or more warning indicators were found. Review the destination carefully before continuing." : "The destination could not be checked reliably. Treat it as unverified.";
  const list = $("reasons");
  list.replaceChildren();
  for (const reason of result.reasons || []) {
    const li = document.createElement("li");
    li.textContent = reason;
    list.append(li);
  }
  $("continue").addEventListener("click", async () => {
    const url = result.url;
    if (/^https?:\/\//i.test(url)) location.assign(url);
  });
  $("back").addEventListener("click", async () => {
    if (history.length > 1) {
      history.back();
      return;
    }
    const tab = await chrome.tabs.getCurrent();
    if (Number.isInteger(tab?.id)) await chrome.tabs.remove(tab.id);
  });
}
load().catch(() => { $("headline").textContent = "Unable to load scan details"; $("continue").disabled = true; });
