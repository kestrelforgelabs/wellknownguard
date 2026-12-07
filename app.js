(() => {
  const form = document.getElementById("scan-form");
  const domainInput = document.getElementById("domain-input");
  const scanBtn = document.getElementById("scan-btn");
  const errorBanner = document.getElementById("scan-error");
  const reportSection = document.getElementById("report-section");
  const recentStrip = document.getElementById("recent-audits");

  let activeReportState = null;

  function showError(msg) {
    if (!errorBanner) return;
    if (!msg) {
      errorBanner.classList.add("hidden");
      errorBanner.textContent = "";
    } else {
      errorBanner.textContent = msg;
      errorBanner.classList.remove("hidden");
    }
  }

  function gradeClass(grade) {
    if (grade === "A+" || grade === "A") return "grade-good";
    if (grade === "B") return "grade-mid";
    if (grade === "C") return "grade-warn";
    return "grade-bad";
  }

  function statusLabel(status) {
    if (status === "critical") return '<span class="pill pill-crit">CRITICAL</span>';
    if (status === "warning") return '<span class="pill pill-warn">WARNING</span>';
    return '<span class="pill pill-pass">PASS</span>';
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function renderReport(data) {
    activeReportState = data;
    const { report, shareUrl, badgeUrl, reportId } = data;
    if (!reportSection) return;

    const checksHtml = report.checks
      .map(
        (c) => `
      <div class="check-card status-${escapeHtml(c.status)}">
        <div class="check-top">
          <div class="check-title">
            <span>${escapeHtml(c.title)}</span>
            <code class="endpoint-code">${escapeHtml(c.endpoint)}</code>
          </div>
          ${statusLabel(c.status)}
        </div>
        <p class="check-summary">${escapeHtml(c.summary)}</p>
        <p class="check-rec"><strong>Fix / Guidance:</strong> ${escapeHtml(c.recommendation)}</p>
      </div>`
      )
      .join("");

    const mdBadge = `[![WellKnownGuard](${badgeUrl})](${shareUrl})`;

    reportSection.innerHTML = `
      <div class="score-header">
        <div class="grade-orb ${gradeClass(report.grade)}">
          <div class="grade-letter">${escapeHtml(report.grade)}</div>
          <div class="grade-score">${report.score}/100</div>
        </div>
        <div class="score-meta">
          <h2>${escapeHtml(report.domain)}</h2>
          <div class="score-counts">
            <span class="pill pill-crit">${report.criticalCount} Critical</span>
            <span class="pill pill-warn">${report.warningCount} Warnings</span>
            <span class="pill pill-pass">${report.passCount} Passed</span>
            <span>Fingerprint: <code>${escapeHtml(report.fingerprint.slice(0, 12))}</code> · ${report.durationMs}ms</span>
          </div>
        </div>
        <div class="share-actions">
          <button type="button" class="btn btn-secondary" id="copy-report-btn" data-url="${escapeHtml(shareUrl)}">
            Copy Share Link
          </button>
          <button type="button" class="btn" id="rescan-btn" data-domain="${escapeHtml(report.domain)}">
            Re-Scan Live
          </button>
        </div>
      </div>

      <div class="checks-grid">${checksHtml}</div>

      <div class="post-scan-grid">
        <div class="panel-card">
          <h3>Enable Free 6-Hourly Drift &amp; Expiry Watchdog</h3>
          <p>Lock baseline fingerprint <code>${escapeHtml(report.fingerprint.slice(0, 10))}</code> for <strong>${escapeHtml(report.domain)}</strong>. Get alerted if a staging deploy injects <code>noindex</code>, breaks Universal Links, or lets <code>security.txt</code> expire.</p>
          <form id="monitor-form" class="field-stack">
            <input type="email" id="mon-email" class="input-sm" placeholder="you@company.com (1 domain free)" required>
            <input type="url" id="mon-webhook" class="input-sm" placeholder="Optional: https://hooks.slack.com/... or Discord/JSON webhook">
            <button type="submit" class="btn" id="mon-submit-btn">Activate Free Watchdog</button>
            <div id="mon-feedback" class="hidden" style="font-size:0.86rem;"></div>
          </form>
        </div>

        <div class="panel-card">
          <h3>Embed Live Status Badge &amp; Client Report</h3>
          <p>Paste into your README, internal runbook, or client launch handover:</p>
          <div style="margin-bottom:10px;">
            <img src="${escapeHtml(badgeUrl)}" alt="WellKnownGuard status badge for ${escapeHtml(report.domain)}" height="20">
          </div>
          <div class="code-snippet" id="badge-md">${escapeHtml(mdBadge)}</div>
          <button type="button" class="btn btn-secondary" id="copy-badge-btn" data-md="${escapeHtml(mdBadge)}" style="width:100%;">
            Copy Markdown Badge
          </button>
        </div>
      </div>
    `;

    reportSection.classList.remove("hidden");

    const copyBtn = document.getElementById("copy-report-btn");
    if (copyBtn) {
      copyBtn.addEventListener("click", async () => {
        await navigator.clipboard.writeText(shareUrl);
        copyBtn.textContent = "Copied Report URL!";
        setTimeout(() => (copyBtn.textContent = "Copy Share Link"), 2000);
      });
    }

    const copyBadgeBtn = document.getElementById("copy-badge-btn");
    if (copyBadgeBtn) {
      copyBadgeBtn.addEventListener("click", async () => {
        await navigator.clipboard.writeText(mdBadge);
        copyBadgeBtn.textContent = "Copied Markdown!";
        setTimeout(() => (copyBadgeBtn.textContent = "Copy Markdown Badge"), 2000);
      });
    }

    const rescanBtn = document.getElementById("rescan-btn");
    if (rescanBtn) {
      rescanBtn.addEventListener("click", () => runScan(report.domain));
    }

    const monitorForm = document.getElementById("monitor-form");
    if (monitorForm) {
      monitorForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const submitBtn = document.getElementById("mon-submit-btn");
        const feedback = document.getElementById("mon-feedback");
        const email = document.getElementById("mon-email").value.trim();
        const webhookUrl = document.getElementById("mon-webhook").value.trim();
        submitBtn.disabled = true;
        submitBtn.textContent = "Activating...";
        try {
          const res = await fetch("/api/monitors", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ domain: report.domain, email, webhookUrl: webhookUrl || null })
          });
          const payload = await res.json();
          feedback.classList.remove("hidden");
          if (payload.ok) {
            feedback.style.color = "#6ee7b7";
            feedback.textContent = "✓ " + payload.message;
          } else {
            feedback.style.color = "#fca5a5";
            feedback.textContent = payload.error || "Could not activate monitor.";
            if (payload.code === "FREE_LIMIT_REACHED") {
              openUpgradeModal("pro_9", report.domain, email);
            }
          }
        } catch {
          feedback.classList.remove("hidden");
          feedback.style.color = "#fca5a5";
          feedback.textContent = "Network error while saving monitor.";
        } finally {
          submitBtn.disabled = false;
          submitBtn.textContent = "Activate Free Watchdog";
        }
      });
    }

    if (reportId && window.history?.replaceState) {
      window.history.replaceState({}, "", `/r/${encodeURIComponent(reportId)}`);
    }
  }

  async function runScan(rawDomain) {
    if (!rawDomain) return;
    showError("");
    if (domainInput) domainInput.value = rawDomain;
    if (scanBtn) {
      scanBtn.disabled = true;
      scanBtn.textContent = "Scanning 7 Specs...";
    }
    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain: rawDomain })
      });
      const data = await res.json();
      if (!data.ok) {
        showError(data.error || "Scan failed.");
        return;
      }
      renderReport(data);
      loadRecentAudits();
      reportSection?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    } catch {
      showError("Network error while contacting WellKnownGuard edge scanner.");
    } finally {
      if (scanBtn) {
        scanBtn.disabled = false;
        scanBtn.textContent = "Run Live Audit";
      }
    }
  }

  async function loadSavedReport(reportId) {
    showError("");
    try {
      const res = await fetch(`/api/report/${encodeURIComponent(reportId)}`);
      const data = await res.json();
      if (!data.ok) {
        showError("Saved audit report was not found. Run a fresh scan above.");
        return;
      }
      if (domainInput) domainInput.value = data.report.domain;
      renderReport(data);
    } catch {
      showError("Could not load saved report.");
    }
  }

  async function loadRecentAudits() {
    if (!recentStrip) return;
    try {
      const res = await fetch("/api/recent");
      const data = await res.json();
      if (!data.ok || !Array.isArray(data.items) || data.items.length === 0) return;
      recentStrip.innerHTML = data.items
        .map(
          (item) => `
        <a class="recent-item" href="/r/${escapeHtml(item.id)}" data-report-id="${escapeHtml(item.id)}">
          <span>${escapeHtml(item.domain)}</span>
          <span class="pill ${item.grade.startsWith("A") ? "pill-pass" : item.critical_count > 0 ? "pill-crit" : "pill-warn"}">
            ${escapeHtml(item.grade)} · ${item.score}
          </span>
        </a>`
        )
        .join("");

      recentStrip.querySelectorAll("[data-report-id]").forEach((el) => {
        el.addEventListener("click", (e) => {
          e.preventDefault();
          loadSavedReport(el.getAttribute("data-report-id"));
        });
      });
    } catch {
      // Non-critical UI enhancement
    }
  }

  // Upgrade / WTP Modal wiring
  const modal = document.getElementById("wtp-modal");
  const modalPlanTitle = document.getElementById("wtp-plan-title");
  const modalPlanInput = document.getElementById("wtp-plan-id");
  const modalEmailInput = document.getElementById("wtp-email");
  const modalDomainInput = document.getElementById("wtp-domain");
  const modalFeedback = document.getElementById("wtp-feedback");

  function openUpgradeModal(planId, prefillDomain = "", prefillEmail = "") {
    if (!modal) return;
    modalPlanInput.value = planId;
    modalPlanTitle.textContent =
      planId === "agency_29"
        ? "Agency Watchdog ($29/mo → $14.50/mo Founding Rate)"
        : "Pro Watchdog ($9/mo → $4.50/mo Founding Rate)";
    if (prefillDomain && modalDomainInput) modalDomainInput.value = prefillDomain;
    else if (activeReportState?.report?.domain && modalDomainInput && !modalDomainInput.value) {
      modalDomainInput.value = activeReportState.report.domain;
    }
    if (prefillEmail && modalEmailInput) modalEmailInput.value = prefillEmail;
    if (modalFeedback) modalFeedback.classList.add("hidden");
    modal.classList.remove("hidden");
  }

  document.querySelectorAll("[data-open-plan]").forEach((btn) => {
    btn.addEventListener("click", () => {
      openUpgradeModal(btn.getAttribute("data-open-plan"));
    });
  });

  document.getElementById("wtp-close")?.addEventListener("click", () => {
    modal?.classList.add("hidden");
  });

  modal?.addEventListener("click", (e) => {
    if (e.target === modal) modal.classList.add("hidden");
  });

  document.getElementById("wtp-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const submitBtn = document.getElementById("wtp-submit");
    submitBtn.disabled = true;
    submitBtn.textContent = "Reserving...";
    try {
      const res = await fetch("/api/wtp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          plan: modalPlanInput.value,
          email: modalEmailInput.value.trim(),
          domain: modalDomainInput.value.trim(),
          domainsNeeded: Number(document.getElementById("wtp-domains-count").value || 10),
          preferredChannel: document.getElementById("wtp-channel").value,
          referrerPage: window.location.pathname
        })
      });
      const out = await res.json();
      modalFeedback.classList.remove("hidden");
      if (out.ok) {
        modalFeedback.style.color = "#6ee7b7";
        modalFeedback.textContent = "✓ " + out.message;
      } else {
        modalFeedback.style.color = "#fca5a5";
        modalFeedback.textContent = out.error || "Could not submit.";
      }
    } catch {
      modalFeedback.classList.remove("hidden");
      modalFeedback.style.color = "#fca5a5";
      modalFeedback.textContent = "Network error while saving reservation.";
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Lock 50% Founding Member Rate";
    }
  });

  if (form) {
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      runScan(domainInput.value.trim());
    });
  }

  document.querySelectorAll("[data-sample-domain]").forEach((chip) => {
    chip.addEventListener("click", () => {
      runScan(chip.getAttribute("data-sample-domain"));
    });
  });

  // Boot: load ?domain=, ?report=, or /r/<id> injected report
  const params = new URLSearchParams(window.location.search);
  const initialReportId = window.__INITIAL_REPORT_ID__ || params.get("report");
  const initialDomain = params.get("domain");

  if (initialReportId) {
    loadSavedReport(initialReportId);
  } else if (initialDomain) {
    runScan(initialDomain);
  }
  loadRecentAudits();
})();
