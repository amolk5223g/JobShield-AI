const apiUrlInput = document.getElementById("apiUrlInput");
const scanBtn = document.getElementById("scanBtn");
const trackBtn = document.getElementById("trackBtn");
const themeToggle = document.getElementById("themeToggle");
const statusText = document.getElementById("statusText");
const errorBox = document.getElementById("errorBox");
const resultCard = document.getElementById("resultCard");
const postingTitle = document.getElementById("postingTitle");
const postingMeta = document.getElementById("postingMeta");
const riskBadge = document.getElementById("riskBadge");
const fraudProb = document.getElementById("fraudProb");
const trackFeedback = document.getElementById("trackFeedback");
const indicatorsList = document.getElementById("indicatorsList");
const signalsList = document.getElementById("signalsList");
const trackedList = document.getElementById("trackedList");

let lastScannedPayload = null;
let lastResult = null;

function getApiBase() {
  return (apiUrlInput.value || "http://localhost:8000").trim().replace(/\/+$/, "");
}

function showError(msg) {
  errorBox.textContent = msg;
  errorBox.classList.remove("hidden");
}

function clearError() {
  errorBox.textContent = "";
  errorBox.classList.add("hidden");
}

function renderTracked(items) {
  trackedList.innerHTML = "";
  if (!items || items.length === 0) {
    const li = document.createElement("li");
    li.className = "empty-muted";
    li.textContent = "No tracked internships saved yet.";
    trackedList.appendChild(li);
    return;
  }
  items.slice(0, 8).forEach((item) => {
    const li = document.createElement("li");
    li.className = "tracked-item";
    li.innerHTML = `
      <div><strong>${escapeHtml(item.title)}</strong></div>
      <div style="color: var(--muted); margin-top: 2px;">
        ID: <code>${escapeHtml(item.listing_id.slice(0, 8))}</code> · ${(item.fraud_probability * 100).toFixed(1)}% (${escapeHtml(item.risk_category)})
      </div>
    `;
    trackedList.appendChild(li);
  });
}

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderResult(data) {
  lastResult = data;
  resultCard.classList.remove("hidden");
  trackFeedback.classList.add("hidden");

  const ml = data.ml_result;
  postingTitle.textContent = data.title || "Analyzed Posting";
  postingMeta.textContent = `Extractor: ${data.extraction_provider} · Completeness: ${Math.round(ml.input_completeness * 100)}%`;

  riskBadge.textContent = ml.risk_category;
  riskBadge.className = "badge " + (
    ml.risk_category === "High Risk"
      ? "badge-high"
      : ml.risk_category === "Medium Risk"
      ? "badge-med"
      : "badge-low"
  );

  fraudProb.textContent = `${(ml.fraud_probability * 100).toFixed(1)}%`;

  indicatorsList.innerHTML = "";
  (ml.model_indicators || []).slice(0, 5).forEach((ind) => {
    const li = document.createElement("li");
    const sign = ind.log_odds_contribution > 0 ? "+" : "";
    li.textContent = `${ind.label} (${ind.value}): ${sign}${ind.log_odds_contribution.toFixed(2)} — ${ind.direction}`;
    indicatorsList.appendChild(li);
  });
  if (!ml.model_indicators || ml.model_indicators.length === 0) {
    const li = document.createElement("li");
    li.className = "empty-muted";
    li.textContent = "No dominant tree contributions.";
    indicatorsList.appendChild(li);
  }

  signalsList.innerHTML = "";
  (ml.input_signals || []).slice(0, 6).forEach((sig) => {
    const li = document.createElement("li");
    li.textContent = sig;
    signalsList.appendChild(li);
  });
  if (!ml.input_signals || ml.input_signals.length === 0) {
    const li = document.createElement("li");
    li.className = "empty-muted";
    li.textContent = "No heuristic payment or phishing signals detected.";
    signalsList.appendChild(li);
  }
}

async function init() {
  const stored = await chrome.storage.local.get(["apiBase", "theme", "trackedListings"]);
  if (stored.apiBase) apiUrlInput.value = stored.apiBase;
  if (stored.theme) document.body.setAttribute("data-theme", stored.theme);
  renderTracked(stored.trackedListings || []);
}

apiUrlInput.addEventListener("change", () => {
  chrome.storage.local.set({ apiBase: getApiBase() });
});

themeToggle.addEventListener("click", () => {
  const next = document.body.getAttribute("data-theme") === "dark" ? "light" : "dark";
  document.body.setAttribute("data-theme", next);
  chrome.storage.local.set({ theme: next });
});

scanBtn.addEventListener("click", async () => {
  clearError();
  scanBtn.disabled = true;
  statusText.textContent = "Reading active tab DOM...";

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id) throw new Error("No active browser tab found.");

    const execRes = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ["content.js"]
    });
    const domData = execRes?.[0]?.result;
    if (!domData || !domData.text) {
      throw new Error("Could not extract readable text from this page.");
    }

    const emailBlock = domData.emails?.length ? `\nDetected emails: ${domData.emails.join(", ")}` : "";
    lastScannedPayload = {
      mode: "text",
      input_type: "text",
      url: domData.url,
      title: domData.title,
      text: `${domData.text}${emailBlock}`,
      save_baseline: false
    };

    statusText.textContent = "Scoring posting with JobShield ML...";
    const resp = await fetch(`${getApiBase()}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(lastScannedPayload)
    });
    if (!resp.ok) {
      const errBody = await resp.json().catch(() => ({}));
      throw new Error(errBody.detail || `API returned ${resp.status}`);
    }
    const data = await resp.json();
    renderResult(data);
    statusText.textContent = "Scan complete.";
  } catch (err) {
    showError(err instanceof Error ? err.message : "Scan failed.");
    statusText.textContent = "Scan failed.";
  } finally {
    scanBtn.disabled = false;
  }
});

trackBtn.addEventListener("click", async () => {
  if (!lastScannedPayload) return;
  clearError();
  trackBtn.disabled = true;

  try {
    const resp = await fetch(`${getApiBase()}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...lastScannedPayload, save_baseline: true })
    });
    if (!resp.ok) {
      const errBody = await resp.json().catch(() => ({}));
      throw new Error(errBody.detail || `Failed to save baseline (${resp.status})`);
    }
    const saved = await resp.json();
    if (!saved.listing_id) throw new Error("Backend did not return a listing_id.");

    const stored = await chrome.storage.local.get(["trackedListings"]);
    const current = Array.isArray(stored.trackedListings) ? stored.trackedListings : [];
    const entry = {
      listing_id: saved.listing_id,
      title: saved.title,
      url: saved.source_url,
      fraud_probability: saved.ml_result.fraud_probability,
      risk_category: saved.ml_result.risk_category,
      saved_at: new Date().toISOString()
    };
    const updated = [entry, ...current.filter((x) => x.listing_id !== saved.listing_id)];
    await chrome.storage.local.set({ trackedListings: updated });
    renderTracked(updated);

    trackFeedback.textContent = `Saved baseline #${saved.listing_id.slice(0, 8)} for Free-to-Paid tracking.`;
    trackFeedback.classList.remove("hidden");
  } catch (err) {
    showError(err instanceof Error ? err.message : "Could not track listing.");
  } finally {
    trackBtn.disabled = false;
  }
});

init();
