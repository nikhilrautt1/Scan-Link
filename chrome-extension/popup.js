/**
 * ScanLink URL Screener - Chrome Extension Action Popup
 * Interacts with Chrome tabs and queries local ScanLink heuristic engine.
 */

document.addEventListener("DOMContentLoaded", async () => {
  const loadingEl = document.getElementById("loading-state");
  const statusCardEl = document.getElementById("status-card");
  const statusIconEl = document.getElementById("status-icon");
  const statusTitleEl = document.getElementById("status-title");
  const statusDescEl = document.getElementById("status-desc");
  const statusHelpEl = document.getElementById("status-help");
  const resultCardEl = document.getElementById("result-card");

  const hostnameTextEl = document.getElementById("hostname-text");
  const scoreNumEl = document.getElementById("score-num");
  const categoryBadgeEl = document.getElementById("category-badge");
  const summaryEl = document.getElementById("summary");
  const indicatorsCountEl = document.getElementById("indicators-count");
  const indicatorsListEl = document.getElementById("indicators-list");
  const detailsLinkEl = document.getElementById("details-link");

  function escapeHtml(str) {
    if (!str) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  function showStatus({ icon = "⚠️", title = "Notice", desc = "", help = "" }) {
    loadingEl.style.display = "none";
    resultCardEl.style.display = "none";

    statusIconEl.textContent = icon;
    statusTitleEl.textContent = title;
    statusDescEl.textContent = desc;

    if (help) {
      statusHelpEl.textContent = help;
      statusHelpEl.style.display = "block";
    } else {
      statusHelpEl.style.display = "none";
    }

    statusCardEl.style.display = "block";
  }

  try {
    // Query active tab in the focused window
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const tab = tabs && tabs[0];

    if (!tab || !tab.url) {
      showStatus({
        icon: "⚠️",
        title: "No Active Webpage",
        desc: "Could not detect an active webpage in this browser window. Please navigate to a URL and re-open the screener."
      });
      return;
    }

    const targetUrl = tab.url;

    // Filter out internal browser / restricted schemes
    const restrictedSchemes = ["chrome:", "edge:", "about:", "chrome-extension:", "devtools:", "view-source:", "file:"];
    const isRestricted = restrictedSchemes.some((scheme) => targetUrl.startsWith(scheme));

    if (isRestricted || (!targetUrl.startsWith("http://") && !targetUrl.startsWith("https://"))) {
      const scheme = targetUrl.split(":")[0];
      showStatus({
        icon: "🔒",
        title: "Restricted Browser Page",
        desc: `ScanLink cannot inspect internal browser or system pages (${scheme}://). Navigate to any public HTTP or HTTPS web page to screen it.`
      });
      return;
    }

    // Call the local ScanLink API
    const response = await fetch("http://127.0.0.1:5000/api/analyze", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json"
      },
      body: JSON.stringify({ url: targetUrl, source: "Chrome Extension" })
    });

    if (!response.ok) {
      const errJson = await response.json().catch(() => ({}));
      showStatus({
        icon: "⚠️",
        title: "Analysis Failed",
        desc: errJson.error || `ScanLink API returned status ${response.status}.`
      });
      return;
    }

    const data = await response.json();

    loadingEl.style.display = "none";
    statusCardEl.style.display = "none";

    hostnameTextEl.textContent = data.hostname || targetUrl;
    const score = Number(data.risk_score) || 0;
    scoreNumEl.textContent = score;

    const category = data.risk_category || "Low";
    categoryBadgeEl.textContent = `${category} Risk`;
    categoryBadgeEl.className = `category-badge badge-${category.toLowerCase()}`;

    summaryEl.textContent = data.summary || "Heuristic evaluation complete.";

    // Render triggered indicators list
    const indicators = Array.isArray(data.indicators) ? data.indicators : [];
    const detectedIndicators = indicators.filter((ind) => ind.status === "detected" && Number(ind.contribution) > 0);

    if (detectedIndicators.length > 0) {
      indicatorsCountEl.textContent = String(detectedIndicators.length);
      indicatorsListEl.innerHTML = detectedIndicators
        .map(
          (ind) => `
            <div class="indicator-item">
              <span class="indicator-name" title="${escapeHtml(ind.name)}">${escapeHtml(ind.name)}</span>
              <span class="indicator-pts">+${Number(ind.contribution) || 0} pts</span>
            </div>
          `
        )
        .join("");
    } else {
      indicatorsCountEl.textContent = "0";
      indicatorsListEl.innerHTML = `
        <div class="clean-pill">✓ Clean Profile — No heuristic threat indicators detected.</div>
      `;
    }

    const reportUrl = data.id
      ? `http://127.0.0.1:5000/result/${data.id}`
      : `http://127.0.0.1:5000/`;
    detailsLinkEl.href = reportUrl;

    resultCardEl.style.display = "block";
  } catch (err) {
    showStatus({
      icon: "⚠️",
      title: "ScanLink Engine Offline",
      desc: "Could not reach the local ScanLink engine at http://127.0.0.1:5000.",
      help: "To start the ScanLink engine, run: python app.py"
    });
  }
});
