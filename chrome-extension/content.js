/**
 * ScanLink URL Screener - Chrome Extension Content Script
 * Manifest V3 compatible
 * Automatically analyzes top-level pages and displays a fixed high-contrast top banner
 * for Medium, High, and Critical threats (score >= 25).
 */

(function () {
  "use strict";

  // Only run in the top-level browsing context (ignore iframes)
  if (window.top !== window.self) return;

  const currentUrl = window.location.href;
  if (!currentUrl || (!currentUrl.startsWith("http://") && !currentUrl.startsWith("https://"))) {
    return;
  }

  // Avoid running on ScanLink's own web UI
  if (
    window.location.origin === "http://127.0.0.1:5000" ||
    window.location.origin === "http://localhost:5000"
  ) {
    return;
  }

  // Prevent duplicate banner insertion if script executes multiple times
  if (document.getElementById("scanlink-banner-host")) return;

  try {
    // Send asynchronous analysis request to local ScanLink Flask server
    fetch("http://127.0.0.1:5000/api/analyze", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json"
      },
      body: JSON.stringify({ url: currentUrl, source: "Chrome Extension" })
    })
      .then((response) => {
        if (!response.ok) return null;
        return response.json();
      })
      .then((data) => {
        if (!data || typeof data.risk_score === "undefined") return;

        const score = Number(data.risk_score) || 0;
        // Inject top warning alert banner whenever risk_score >= 25 (Medium, High, Critical)
        if (score >= 25) {
          injectScanLinkBanner(data);
        }
      })
      .catch((err) => {
        // Backend server offline or unreachable - log quietly without throwing uncaught exceptions
        console.debug("ScanLink server offline or unreachable:", err);
      });
  } catch (err) {
    console.debug("ScanLink content script error:", err);
  }

  /**
   * Injects a fixed, high-contrast dismissible top alert banner across the top of the viewport.
   * position: fixed; top: 0; left: 0; width: 100%; z-index: 2147483647;
   */
  function injectScanLinkBanner(data) {
    try {
      if (document.getElementById("scanlink-banner-host")) return;

      const score = Number(data.risk_score) || 0;
      const category = String(data.risk_category || "Medium").toUpperCase();
      const scanId = data.id;

      // Extract top triggered indicator (highest contribution points)
      const indicators = Array.isArray(data.indicators) ? data.indicators : [];
      const detected = indicators.filter((ind) => ind.status === "detected" && Number(ind.contribution) > 0);
      detected.sort((a, b) => (Number(b.contribution) || 0) - (Number(a.contribution) || 0));
      const topIndicatorName = detected.length > 0 ? detected[0].name : "Heuristic Risk Detected";

      // Color scheme and styling based on risk category
      let bgColor = "#9a3412"; // Deep Amber / Orange (Medium Risk 25-49)
      let borderBottom = "2px solid #f97316";
      let icon = "⚠️";
      let autoDismissSec = 12;

      if (score >= 75) {
        bgColor = "#991b1b"; // Deep Red / Crimson (Critical Risk 75-100)
        borderBottom = "2px solid #ef4444";
        icon = "🚨";
        autoDismissSec = 0; // Stays persistent until dismissed
      } else if (score >= 50) {
        bgColor = "#c2410c"; // High Risk (50-74)
        borderBottom = "2px solid #fb923c";
        icon = "⚠️";
        autoDismissSec = 0; // Stays persistent until dismissed
      }

      // Host container
      const hostEl = document.createElement("div");
      hostEl.id = "scanlink-banner-host";
      hostEl.style.all = "initial";
      hostEl.style.position = "fixed";
      hostEl.style.top = "0";
      hostEl.style.left = "0";
      hostEl.style.width = "100%";
      hostEl.style.zIndex = "2147483647";
      hostEl.style.pointerEvents = "auto";
      hostEl.style.transition = "transform 0.25s cubic-bezier(0.16, 1, 0.3, 1), opacity 0.2s ease";
      hostEl.style.transform = "translateY(-100%)";
      hostEl.style.opacity = "0";

      // Attach Shadow DOM so page styling does not interfere with the banner
      const shadow = hostEl.attachShadow({ mode: "open" });

      const style = document.createElement("style");
      style.textContent = `
        :host {
          all: initial;
        }

        .scanlink-alert-bar {
          box-sizing: border-box;
          width: 100%;
          display: flex;
          align-items: center;
          justify-content: space-between;
          padding: 10px 20px;
          background-color: ${bgColor};
          border-bottom: ${borderBottom};
          color: #ffffff;
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
          font-size: 13.5px;
          line-height: 1.4;
          box-shadow: 0 4px 16px rgba(0, 0, 0, 0.45);
        }

        .alert-left {
          display: flex;
          align-items: center;
          gap: 12px;
          flex-wrap: wrap;
        }

        .brand-label {
          display: inline-flex;
          align-items: center;
          gap: 6px;
          font-weight: 700;
          font-size: 14px;
          letter-spacing: -0.2px;
        }

        .risk-badge {
          background: rgba(0, 0, 0, 0.28);
          border: 1px solid rgba(255, 255, 255, 0.3);
          padding: 2px 8px;
          border-radius: 4px;
          font-weight: 700;
          font-size: 12px;
          letter-spacing: 0.3px;
          text-transform: uppercase;
        }

        .top-indicator-chip {
          display: inline-flex;
          align-items: center;
          gap: 5px;
          background: rgba(0, 0, 0, 0.2);
          border-left: 2px solid rgba(255, 255, 255, 0.6);
          padding: 2px 8px;
          border-radius: 0 4px 4px 0;
          font-size: 12px;
          color: rgba(255, 255, 255, 0.95);
        }

        .alert-right {
          display: flex;
          align-items: center;
          gap: 12px;
          flex-shrink: 0;
        }

        .report-btn {
          color: #ffffff;
          background: rgba(255, 255, 255, 0.18);
          border: 1px solid rgba(255, 255, 255, 0.32);
          padding: 4px 12px;
          border-radius: 4px;
          text-decoration: none;
          font-size: 12px;
          font-weight: 600;
          transition: background-color 0.15s ease;
          white-space: nowrap;
        }

        .report-btn:hover {
          background: rgba(255, 255, 255, 0.32);
        }

        .dismiss-btn {
          background: transparent;
          border: none;
          color: #ffffff;
          cursor: pointer;
          font-size: 16px;
          line-height: 1;
          padding: 4px 8px;
          border-radius: 3px;
          opacity: 0.85;
          transition: opacity 0.15s ease, background-color 0.15s ease;
        }

        .dismiss-btn:hover {
          opacity: 1;
          background: rgba(255, 255, 255, 0.15);
        }
      `;

      const bar = document.createElement("div");
      bar.className = "scanlink-alert-bar";

      const reportUrl = scanId
        ? `http://127.0.0.1:5000/result/${scanId}`
        : `http://127.0.0.1:5000/`;

      function escapeText(str) {
        return String(str || "").replace(/[&<>"']/g, (m) => {
          switch (m) {
            case "&": return "&amp;";
            case "<": return "&lt;";
            case ">": return "&gt;";
            case '"': return "&quot;";
            case "'": return "&#039;";
          }
        });
      }

      bar.innerHTML = `
        <div class="alert-left">
          <span class="brand-label"><span>${icon}</span> ScanLink Alert:</span>
          <span class="risk-badge">${category} RISK (${score}/100)</span>
          <span class="top-indicator-chip">Top Trigger: <strong>${escapeText(topIndicatorName)}</strong></span>
        </div>
        <div class="alert-right">
          <a href="${reportUrl}" target="_blank" rel="noopener noreferrer" class="report-btn">View Report &rarr;</a>
          <button type="button" class="dismiss-btn" aria-label="Dismiss alert" title="Dismiss">✕</button>
        </div>
      `;

      shadow.appendChild(style);
      shadow.appendChild(bar);
      document.documentElement.appendChild(hostEl);

      // Entrance animation
      requestAnimationFrame(() => {
        hostEl.style.transform = "translateY(0)";
        hostEl.style.opacity = "1";
      });

      function dismiss() {
        hostEl.style.transform = "translateY(-100%)";
        hostEl.style.opacity = "0";
        setTimeout(() => {
          if (hostEl.parentNode) {
            hostEl.parentNode.removeChild(hostEl);
          }
        }, 220);
      }

      const closeBtn = bar.querySelector(".dismiss-btn");
      if (closeBtn) {
        closeBtn.addEventListener("click", dismiss);
      }

      // Auto-dismiss for Medium risk
      if (autoDismissSec > 0) {
        setTimeout(() => {
          dismiss();
        }, autoDismissSec * 1000);
      }
    } catch (err) {
      console.debug("Failed to inject ScanLink alert banner:", err);
    }
  }
})();
