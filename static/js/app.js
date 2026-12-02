/**
 * ScanLink - Frontend Interaction Engine
 * Handles async URL analysis, state transitions, validation, history management,
 * and live website screenshot preview.
 * Strictly uses Vanilla JavaScript without third-party frameworks.
 */

// Immediate theme application to prevent theme flash
try {
  if (localStorage.getItem("theme") === "dark") {
    document.documentElement.classList.add("dark-mode");
  }
} catch (e) {}

document.addEventListener("DOMContentLoaded", () => {
  // Theme Management (Light / Dark Mode)
  function initTheme() {
    const toggleBtn = document.getElementById("theme-toggle-btn");
    const toggleIcon = document.getElementById("theme-toggle-icon");
    const toggleText = document.getElementById("theme-toggle-text");

    const sunSvg = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>`;
    const moonSvg = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`;

    function updateThemeUI(isDark) {
      if (toggleIcon) toggleIcon.innerHTML = isDark ? sunSvg : moonSvg;
      if (toggleText) toggleText.textContent = isDark ? "Light" : "Dark";
      if (toggleBtn) {
        toggleBtn.setAttribute("aria-label", isDark ? "Switch to light mode" : "Switch to dark mode");
        toggleBtn.title = isDark ? "Switch to light mode" : "Switch to dark mode";
      }
    }

    const savedTheme = localStorage.getItem("theme");
    const isDark = savedTheme === "dark";
    if (isDark) {
      document.body.classList.add("dark-mode");
      document.documentElement.classList.add("dark-mode");
    } else {
      document.body.classList.remove("dark-mode");
      document.documentElement.classList.remove("dark-mode");
    }
    updateThemeUI(isDark);

    if (toggleBtn) {
      toggleBtn.addEventListener("click", () => {
        const currentlyDark = document.body.classList.toggle("dark-mode");
        document.documentElement.classList.toggle("dark-mode", currentlyDark);
        localStorage.setItem("theme", currentlyDark ? "dark" : "light");
        updateThemeUI(currentlyDark);
      });
    }
  }

  initTheme();

  const scanForm = document.getElementById("scan-form");
  const urlInput = document.getElementById("url-input");
  const analyzeBtn = document.getElementById("analyze-btn");
  const clearBtn = document.getElementById("clear-btn");
  const loadingBox = document.getElementById("loading-box");
  const errorBox = document.getElementById("error-box");
  const resultPanel = document.getElementById("result-panel");

  // Screenshot Preview Elements
  const screenshotContainer = document.getElementById("screenshot-preview-container");
  const screenshotImg = document.getElementById("site-screenshot");
  const screenshotLoading = document.getElementById("screenshot-loading");
  const screenshotError = document.getElementById("screenshot-error-container") || document.getElementById("screenshot-error");
  const previewUrlBadge = document.getElementById("preview-url-badge");
  const browserAddressBar = document.getElementById("browser-address-bar");

  // Ensure screenshot container is hidden by default
  clearScreenshotPreview();

  // Helper: XSS-safe string escaping
  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  // Clear errors and results
  function resetDisplay() {
    if (errorBox) {
      errorBox.style.display = "none";
      errorBox.textContent = "";
    }
    if (resultPanel) {
      resultPanel.style.display = "none";
    }
  }

  // Load and display dynamic website screenshot preview with Microlink and Thum.io fallback
  function loadScreenshotPreview(targetUrl) {
    if (!screenshotContainer || !screenshotImg) return;

    let normalizedUrl = (targetUrl || "").trim();
    if (!normalizedUrl) return;

    // Normalize target URL (default to https:// if scheme is missing)
    if (!/^https?:\/\//i.test(normalizedUrl)) {
      normalizedUrl = "https://" + normalizedUrl;
    }

    // Update browser address bar and title badge
    if (browserAddressBar) {
      browserAddressBar.textContent = normalizedUrl;
    }
    if (previewUrlBadge) {
      previewUrlBadge.textContent = normalizedUrl;
    }

    // 1. Show container and skeleton loading indicator; reset error state
    screenshotContainer.style.display = "block";
    if (screenshotLoading) {
      screenshotLoading.style.display = "flex";
    }
    if (screenshotError) {
      screenshotError.style.display = "none";
    }

    // Reset image display state
    screenshotImg.style.display = "none";
    screenshotImg.classList.remove("loaded");

    // Track fallback state so backup provider is only attempted once
    let attemptedFallback = false;

    // Primary Microlink endpoint and backup Thum.io endpoint
    const primaryUrl = `https://api.microlink.io/?url=${encodeURIComponent(normalizedUrl)}&screenshot=true&meta=false&embed=screenshot.url`;
    const backupUrl = `https://image.thum.io/get/width/900/crop/600/${encodeURIComponent(normalizedUrl)}`;

    // 2. Attach load handler: hide loading & error, smoothly fade in image
    screenshotImg.onload = () => {
      if (screenshotLoading) {
        screenshotLoading.style.display = "none";
      }
      if (screenshotError) {
        screenshotError.style.display = "none";
      }
      screenshotImg.style.display = "block";
      requestAnimationFrame(() => {
        screenshotImg.classList.add("loaded");
      });
    };

    // 3. Attach error handler: attempt backup provider first, show error banner only if both fail
    screenshotImg.onerror = () => {
      if (!attemptedFallback) {
        attemptedFallback = true;
        // Keep loading indicator visible while fetching from backup provider
        if (screenshotLoading) {
          screenshotLoading.style.display = "flex";
        }
        if (screenshotError) {
          screenshotError.style.display = "none";
        }
        screenshotImg.style.display = "none";
        screenshotImg.classList.remove("loaded");
        screenshotImg.src = backupUrl;
      } else {
        // Both primary and backup providers failed
        if (screenshotLoading) {
          screenshotLoading.style.display = "none";
        }
        screenshotImg.style.display = "none";
        screenshotImg.classList.remove("loaded");
        if (screenshotError) {
          screenshotError.style.display = "flex";
        }
      }
    };

    // 4. Trigger initial screenshot fetch via primary Microlink provider
    screenshotImg.src = primaryUrl;
  }

  // Clear and hide website screenshot preview
  function clearScreenshotPreview() {
    if (screenshotContainer) {
      screenshotContainer.style.display = "none";
    }
    if (screenshotImg) {
      screenshotImg.onload = null;
      screenshotImg.onerror = null;
      screenshotImg.src = "";
      screenshotImg.style.display = "none";
      screenshotImg.classList.remove("loaded");
    }
    if (screenshotLoading) {
      screenshotLoading.style.display = "none";
    }
    if (screenshotError) {
      screenshotError.style.display = "none";
    }
    if (previewUrlBadge) {
      previewUrlBadge.textContent = "";
    }
    if (browserAddressBar) {
      browserAddressBar.textContent = "https://...";
    }
  }

  // Set scanning loading state
  function setLoading(isLoading) {
    if (analyzeBtn) analyzeBtn.disabled = isLoading;
    if (urlInput) urlInput.disabled = isLoading;
    if (clearBtn) clearBtn.disabled = isLoading;
    if (loadingBox) loadingBox.style.display = isLoading ? "flex" : "none";
  }

  // Show error alert
  function showError(message) {
    if (errorBox) {
      errorBox.textContent = message;
      errorBox.style.display = "block";
      errorBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }

  // Render scan results into DOM
  function renderResult(data) {
    resetDisplay();
    if (!resultPanel) return;

    // 1. Numerical Score and Colors
    const score = Number(data.risk_score) || 0;
    const category = data.risk_category || "Low";

    const scoreCircle = document.getElementById("res-score-circle");
    const scoreNum = document.getElementById("res-score-num");
    const riskBadge = document.getElementById("res-risk-badge");
    const meterFill = document.getElementById("res-meter-fill");

    if (scoreNum) scoreNum.textContent = score;
    if (riskBadge) {
      riskBadge.textContent = `${category} Risk`;
      riskBadge.className = `risk-badge risk-${category.toLowerCase()}`;
    }

    if (scoreCircle) {
      scoreCircle.className = `score-circle risk-${category.toLowerCase()}`;
    }

    if (meterFill) {
      meterFill.style.width = `${score}%`;
      // Map fill color adapting to theme and threat severity
      const isDark = document.body.classList.contains("dark-mode");
      let meterColor = isDark ? "#34D399" : "#059669";
      if (category === "Medium") meterColor = isDark ? "#FBBF24" : "#D97706";
      else if (category === "High") meterColor = isDark ? "#FB923C" : "#EA580C";
      else if (category === "Critical") meterColor = isDark ? "#F87171" : "#DC2626";
      meterFill.style.backgroundColor = meterColor;
    }

    // 2. Metadata Grid
    const subUrl = document.getElementById("res-submitted-url");
    const normUrl = document.getElementById("res-normalized-url");
    const hostEl = document.getElementById("res-hostname");
    const timeEl = document.getElementById("res-timestamp");
    const summaryEl = document.getElementById("res-summary");
    const permalinkBtn = document.getElementById("res-permalink-btn");

    if (subUrl) subUrl.textContent = data.submitted_url || "";
    if (normUrl) normUrl.textContent = data.normalized_url || "";
    if (hostEl) hostEl.textContent = data.hostname || "";
    if (timeEl) timeEl.textContent = data.created_at || "Just now";
    if (summaryEl) summaryEl.textContent = data.summary || "";
    if (permalinkBtn) {
      if (data.id) {
        permalinkBtn.href = `/result/${data.id}`;
        permalinkBtn.setAttribute("href", `/result/${data.id}`);
        permalinkBtn.style.display = "inline-flex";
      } else {
        permalinkBtn.style.display = "none";
      }
    }

    // 3. Indicators Table
    const tbody = document.getElementById("res-indicators-body");
    if (tbody) {
      tbody.innerHTML = "";
      const indicators = data.indicators || [];

      indicators.forEach((ind) => {
        const tr = document.createElement("tr");

        // Status badge
        let statusBadge = "";
        if (ind.status === "detected") {
          statusBadge = '<span class="status-badge status-detected">Detected</span>';
        } else if (ind.status === "not_detected") {
          statusBadge = '<span class="status-badge status-clean">Not Detected</span>';
        } else {
          statusBadge = '<span class="status-badge status-untested">Not Checked</span>';
        }

        // Score pts
        const pts = ind.contribution || 0;
        let ptsClass = "pts-zero";
        if (pts >= 15) ptsClass = "pts-high";
        else if (pts >= 8) ptsClass = "pts-med";
        else if (pts > 0) ptsClass = "pts-low";

        tr.innerHTML = `
          <td><strong>${escapeHtml(ind.name)}</strong></td>
          <td>${statusBadge}</td>
          <td><span class="contribution-pts ${ptsClass}">${pts > 0 ? "+" + pts + " pts" : "0 pts"}</span></td>
          <td>${escapeHtml(ind.explanation)}</td>
        `;
        tbody.appendChild(tr);
      });
    }

    // Display panel and scroll into view
    resultPanel.style.display = "block";
    resultPanel.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // Prepend newly created scan result to recent history table and maintain max 5 rows
  function prependRecentScan(data) {
    const tbody = document.querySelector("#recent-history-table tbody");
    if (!tbody) return;

    // Remove empty placeholder row if present
    const noScansRow = document.getElementById("no-scans-row");
    if (noScansRow) {
      noScansRow.remove();
    }

    const tr = document.createElement("tr");
    if (data.id) {
      tr.id = `scan-row-${data.id}`;
    }

    const score = Number(data.risk_score) || 0;
    let ptsClass = "pts-zero";
    if (score >= 75) ptsClass = "pts-high";
    else if (score >= 50) ptsClass = "pts-med";
    else if (score >= 25) ptsClass = "pts-low";

    const category = data.risk_category || "Low";
    const catLower = category.toLowerCase();
    const dateStr = data.created_at || "Just now";
    const hostname = escapeHtml(data.hostname || "");
    const scanId = data.id;
    const reportUrl = scanId ? `/result/${scanId}` : "#";

    tr.innerHTML = `
      <td>${escapeHtml(dateStr)}</td>
      <td>
        <span style="font-family: var(--font-mono); font-size: 0.85rem;">${hostname}</span>
      </td>
      <td>
        <span class="contribution-pts ${ptsClass}">
          ${score} / 100
        </span>
      </td>
      <td>
        <span class="risk-badge risk-${catLower}">
          ${escapeHtml(category)}
        </span>
      </td>
      <td>
        <a href="${reportUrl}" class="btn btn-secondary btn-sm btn-view-report">
          View Report
        </a>
      </td>
    `;

    tbody.insertBefore(tr, tbody.firstChild);

    // Maintain a maximum of 5 rows in the recent scans table by trimming the oldest row
    while (tbody.children.length > 5) {
      tbody.removeChild(tbody.lastElementChild);
    }
  }

  // Handle Form Submission via AJAX
  if (scanForm) {
    scanForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      resetDisplay();

      const urlValue = urlInput.value.trim();
      if (!urlValue) {
        showError("Please enter a website URL to analyze.");
        urlInput.focus();
        return;
      }

      // Keep screenshot container hidden while analysis is pending
      clearScreenshotPreview();

      setLoading(true);

      try {
        const response = await fetch("/api/analyze", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Accept": "application/json"
          },
          body: JSON.stringify({ url: urlValue, source: "Web UI" }),
        });

        const data = await response.json();

        if (!response.ok) {
          clearScreenshotPreview();
          showError(data.error || "Analysis could not be completed. Please check the URL.");
        } else {
          // Reveal screenshot preview container ONLY after analysis response succeeds
          loadScreenshotPreview(data.url || urlValue);

          // If server provided normalized URL, keep address bar in sync
          if (data.url && browserAddressBar) {
            browserAddressBar.textContent = data.url;
          }
          if (data.url && previewUrlBadge) {
            previewUrlBadge.textContent = data.url;
          }
          renderResult(data);
          prependRecentScan(data);

          // Update live telemetry KPIs dynamically if present on page
          const kpiTotal = document.getElementById("kpi-total-scans");
          if (kpiTotal) {
            kpiTotal.textContent = (parseInt(kpiTotal.textContent, 10) || 0) + 1;
          }
          const cat = data.risk_category || "Low";
          if (cat === "Low") {
            const kpiLow = document.getElementById("kpi-low-risk");
            if (kpiLow) kpiLow.textContent = (parseInt(kpiLow.textContent, 10) || 0) + 1;
          } else if (cat === "Medium" || cat === "High") {
            const kpiMedHigh = document.getElementById("kpi-suspicious-high");
            if (kpiMedHigh) kpiMedHigh.textContent = (parseInt(kpiMedHigh.textContent, 10) || 0) + 1;
          } else if (cat === "Critical") {
            const kpiCrit = document.getElementById("kpi-critical");
            if (kpiCrit) kpiCrit.textContent = (parseInt(kpiCrit.textContent, 10) || 0) + 1;
          }
        }
      } catch (err) {
        clearScreenshotPreview();
        showError("Network connection error: Unable to connect to the ScanLink analysis server.");
      } finally {
        setLoading(false);
      }
    });
  }

  // Handle "Clear" button
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      if (urlInput) {
        urlInput.value = "";
        urlInput.focus();
      }
      resetDisplay();
      clearScreenshotPreview();
    });
  }

  // History Actions: Single Delete
  document.addEventListener("click", async (e) => {
    const deleteBtn = e.target.closest(".btn-delete-scan");
    if (deleteBtn) {
      const scanId = deleteBtn.getAttribute("data-id");
      if (!scanId) return;

      if (!confirm(`Are you sure you want to delete scan record #${scanId}?`)) {
        return;
      }

      try {
        const res = await fetch(`/api/scans/${scanId}`, { method: "DELETE" });
        const resData = await res.json();
        if (res.ok) {
          // Remove table row
          const row = document.getElementById(`scan-row-${scanId}`);
          if (row) row.remove();
        } else {
          alert(resData.error || "Failed to delete scan record.");
        }
      } catch (err) {
        alert("Network error: Could not complete deletion.");
      }
    }
  });

  // History Actions: Clear All with Confirmation Modal
  const clearAllBtn = document.getElementById("clear-all-history-btn");
  const modalOverlay = document.getElementById("confirm-clear-modal");
  const modalCancelBtn = document.getElementById("modal-cancel-btn");
  const modalConfirmBtn = document.getElementById("modal-confirm-btn");

  if (clearAllBtn && modalOverlay) {
    clearAllBtn.addEventListener("click", () => {
      modalOverlay.style.display = "flex";
    });

    if (modalCancelBtn) {
      modalCancelBtn.addEventListener("click", () => {
        modalOverlay.style.display = "none";
      });
    }

    if (modalConfirmBtn) {
      modalConfirmBtn.addEventListener("click", async () => {
        try {
          const res = await fetch("/api/scans/clear", { method: "POST" });
          const resData = await res.json();
          modalOverlay.style.display = "none";
          if (res.ok) {
            window.location.reload();
          } else {
            alert(resData.error || "Failed to clear history.");
          }
        } catch (err) {
          modalOverlay.style.display = "none";
          alert("Network error: Could not clear history.");
        }
      });
    }
  }
});
