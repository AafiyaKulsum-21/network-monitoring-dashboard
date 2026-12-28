/* ==========================================================================
   NEXUS — Dashboard Overview Controller
   ========================================================================== */

(function () {
  "use strict";

  const {
    formatMs,
    formatPct,
    formatTimestamp,
    el,
    clearNode,
    showNotice,
    createStatusTag,
    setButtonLoading,
    apiRequest,
    withLock,
  } = window.NEXUS;

  let defaults = {
    connectivity_target: "8.8.8.8",
    dns_domain: "example.com",
    http_url: "https://example.com",
  };
  let allSeries = [];
  let activeChartFilter = "all";

  function filterSeries(series, mode) {
    if (!Array.isArray(series)) return [];
    if (mode === "icmp") {
      return series.filter((item) =>
        item.test_type === "connectivity" ||
        item.test_type === "latency" ||
        item.test_type === "packet_loss"
      );
    }
    if (mode === "dns") {
      return series.filter((item) => item.test_type === "dns");
    }
    if (mode === "http") {
      return series.filter((item) => item.test_type === "http");
    }
    return series;
  }

  function refreshOverviewChart() {
    const filtered = filterSeries(allSeries, activeChartFilter);
    const emptyEl = document.getElementById("overview-chart-empty");
    if (emptyEl) {
      const title = emptyEl.querySelector(".empty-state-title");
      const msg = emptyEl.querySelector("p");
      if (allSeries.length > 0 && filtered.length === 0) {
        if (title) title.textContent = "No matching measurements";
        if (msg) msg.textContent = `No stored ${activeChartFilter.toUpperCase()} measurements yet.`;
      } else {
        if (title) title.textContent = "No stored measurements";
        if (msg) msg.textContent = "Run a full diagnostic or any individual tool to plot real latency and loss data.";
      }
    }
    window.NEXUSCharts.renderOverviewChart("overview-chart", filtered);
  }

  function setDerivedStatus(label) {
    const dot = document.getElementById("derived-status-dot");
    const text = document.getElementById("derived-status-text");
    if (!dot || !text) return;

    text.textContent = label || "Unknown";
    dot.className = "status-dot";
    const key = (label || "unknown").toLowerCase();
    if (key === "connected") {
      dot.classList.add("status-dot-success");
    } else if (key === "partially available") {
      dot.classList.add("status-dot-warning");
    } else if (key === "unreachable") {
      dot.classList.add("status-dot-error");
    } else if (key === "testing") {
      dot.classList.add("status-dot-testing");
    } else {
      dot.classList.add("status-dot-unknown");
    }
  }

  function renderRecentTable(items) {
    const tbody = document.getElementById("recent-activity-body");
    const emptyEl = document.getElementById("recent-activity-empty");
    const wrap = document.getElementById("recent-activity-wrap");
    if (!tbody) return;

    clearNode(tbody);
    if (!items || items.length === 0) {
      if (wrap) wrap.hidden = true;
      if (emptyEl) emptyEl.hidden = false;
      return;
    }

    if (wrap) wrap.hidden = false;
    if (emptyEl) emptyEl.hidden = true;

    items.forEach((item) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono cell-nowrap", item.test_type));
      tr.appendChild(el("td", "mono cell-wrap", item.destination));
      const statusTd = el("td", "cell-nowrap");
      statusTd.appendChild(createStatusTag(item.status));
      tr.appendChild(statusTd);

      let metric = "—";
      if (item.test_type === "packet_loss" && item.packet_loss_pct !== null) {
        metric = `${formatPct(item.packet_loss_pct)}% loss`;
      } else if (item.latency_ms !== null) {
        metric = `${formatMs(item.latency_ms)} ms`;
      } else if (item.duration_ms !== null) {
        metric = `${formatMs(item.duration_ms)} ms`;
      }
      tr.appendChild(el("td", "mono cell-nowrap", metric));
      tr.appendChild(el("td", "mono text-secondary cell-nowrap", formatTimestamp(item.timestamp)));
      tbody.appendChild(tr);
    });
  }

  function populateMetrics(data) {
    setDerivedStatus(data.derived_status || "Unknown");
    const latest = data.latest || {};

    const latencyEl = document.getElementById("metric-latency");
    const latencySub = document.getElementById("metric-latency-sub");
    if (latencyEl) {
      latencyEl.textContent = latest.latency_ms !== null && latest.latency_ms !== undefined
        ? formatMs(latest.latency_ms)
        : "—";
    }
    if (latencySub) {
      latencySub.textContent = latest.latency_target || "No measurement yet";
    }

    const lossEl = document.getElementById("metric-loss");
    const lossSub = document.getElementById("metric-loss-sub");
    if (lossEl) {
      lossEl.textContent = latest.packet_loss_pct !== null && latest.packet_loss_pct !== undefined
        ? formatPct(latest.packet_loss_pct)
        : "—";
    }
    if (lossSub) {
      lossSub.textContent = latest.packet_loss_target || "No measurement yet";
    }

    const dnsEl = document.getElementById("metric-dns");
    const dnsSub = document.getElementById("metric-dns-sub");
    if (dnsEl) {
      dnsEl.textContent = latest.dns_status ? latest.dns_status.toUpperCase() : "—";
    }
    if (dnsSub) {
      if (latest.dns_domain) {
        const dur = latest.dns_duration_ms !== null ? ` · ${formatMs(latest.dns_duration_ms)} ms` : "";
        dnsSub.textContent = `${latest.dns_domain}${dur}`;
      } else {
        dnsSub.textContent = "No lookup yet";
      }
    }

    const httpEl = document.getElementById("metric-http");
    const httpSub = document.getElementById("metric-http-sub");
    if (httpEl) {
      httpEl.textContent = latest.http_duration_ms !== null && latest.http_duration_ms !== undefined
        ? formatMs(latest.http_duration_ms)
        : "—";
    }
    if (httpSub) {
      if (latest.http_url) {
        const code = latest.http_status_code ? `HTTP ${latest.http_status_code}` : (latest.http_status || "Checked");
        httpSub.textContent = code;
      } else {
        httpSub.textContent = "No HTTP check yet";
      }
    }

    const localIpEl = document.getElementById("metric-local-ip");
    const localIpSub = document.getElementById("metric-local-ip-sub");
    if (localIpEl) {
      localIpEl.textContent = data.local_ip || "—";
    }
    if (localIpSub) {
      localIpSub.textContent = `${data.total_tests || 0} stored test${data.total_tests === 1 ? "" : "s"}`;
    }

    if (data.defaults) {
      defaults = Object.assign({}, defaults, data.defaults);
    }

    allSeries = data.series || [];
    refreshOverviewChart();
    renderRecentTable(data.recent || []);
  }

  async function loadSummary() {
    const notice = document.getElementById("dashboard-notice");
    const res = await apiRequest("/api/dashboard/summary");
    if (!res.ok) {
      showNotice(notice, res.error || "Unable to load summary metrics.", "error");
      return;
    }
    populateMetrics(res.data || {});
  }

  function updateStep(id, text, colorClass) {
    const node = document.getElementById(id);
    if (!node) return;
    node.textContent = text;
    node.className = "sequence-step-val";
    if (colorClass) node.classList.add(colorClass);
  }

  async function runFullDiagnostic() {
    await withLock("full-diagnostic", async () => {
      const btn = document.getElementById("run-full-btn");
      const notice = document.getElementById("dashboard-notice");
      const seqBand = document.getElementById("sequence-band");
      const seqStatus = document.getElementById("sequence-status");

      showNotice(notice, "", "");
      if (seqBand) seqBand.hidden = false;
      setButtonLoading(btn, true, "Running diagnostic...", "Run full diagnostic");
      setDerivedStatus("Testing");

      updateStep("step-connectivity", "Pending", "");
      updateStep("step-latency", "Pending", "");
      updateStep("step-dns", "Pending", "");
      updateStep("step-http", "Pending", "");

      const targetHost = defaults.connectivity_target;
      const dnsDomain = defaults.dns_domain;
      const httpUrl = defaults.http_url;

      if (seqStatus) seqStatus.textContent = `1 / 4 · Checking connectivity to ${targetHost}`;
      const connRes = await apiRequest("/api/diagnostics/connectivity", {
        method: "POST",
        body: { target: targetHost, count: 2 },
      });
      if (connRes.ok && connRes.data) {
        const d = connRes.data;
        updateStep(
          "step-connectivity",
          d.error ? d.error : `${d.status} (${d.received}/${d.sent} replies)`,
          d.status === "success" ? "text-success" : d.status === "warning" ? "text-warning" : "text-error"
        );
      } else {
        updateStep("step-connectivity", connRes.error || "Failed", "text-error");
      }

      if (seqStatus) seqStatus.textContent = `2 / 4 · Measuring latency to ${targetHost}`;
      const latRes = await apiRequest("/api/diagnostics/latency", {
        method: "POST",
        body: { target: targetHost, count: 4 },
      });
      if (latRes.ok && latRes.data) {
        const d = latRes.data;
        updateStep(
          "step-latency",
          d.error ? d.error : `${formatMs(d.avg_ms)} ms avg · ${formatPct(d.packet_loss_pct)}% loss`,
          d.status === "success" ? "text-success" : d.status === "warning" ? "text-warning" : "text-error"
        );
      } else {
        updateStep("step-latency", latRes.error || "Failed", "text-error");
      }

      if (seqStatus) seqStatus.textContent = `3 / 4 · Resolving A record for ${dnsDomain}`;
      const dnsRes = await apiRequest("/api/diagnostics/dns", {
        method: "POST",
        body: { domain: dnsDomain, record_type: "A" },
      });
      if (dnsRes.ok && dnsRes.data) {
        const d = dnsRes.data;
        updateStep(
          "step-dns",
          d.error ? d.error : `${d.record_count} record(s) · ${formatMs(d.duration_ms)} ms`,
          d.status === "success" ? "text-success" : d.status === "warning" ? "text-warning" : "text-error"
        );
      } else {
        updateStep("step-dns", dnsRes.error || "Failed", "text-error");
      }

      if (seqStatus) seqStatus.textContent = `4 / 4 · Probing ${httpUrl}`;
      const httpRes = await apiRequest("/api/diagnostics/http", {
        method: "POST",
        body: { url: httpUrl },
      });
      if (httpRes.ok && httpRes.data) {
        const d = httpRes.data;
        updateStep(
          "step-http",
          d.error ? d.error : `HTTP ${d.status_code} · ${formatMs(d.duration_ms)} ms`,
          d.status === "success" ? "text-success" : d.status === "warning" ? "text-warning" : "text-error"
        );
      } else {
        updateStep("step-http", httpRes.error || "Failed", "text-error");
      }

      if (seqStatus) seqStatus.textContent = "Complete · Summary updated from SQLite";
      await loadSummary();
      setButtonLoading(btn, false, "Running diagnostic...", "Run full diagnostic");
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    if (!document.getElementById("overview-chart")) return;
    loadSummary();
    const runBtn = document.getElementById("run-full-btn");
    if (runBtn) {
      runBtn.addEventListener("click", runFullDiagnostic);
    }
    document.querySelectorAll("[data-chart-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeChartFilter = btn.getAttribute("data-chart-filter") || "all";
        document.querySelectorAll("[data-chart-filter]").forEach((other) => {
          const isActive = other === btn;
          other.classList.toggle("is-active", isActive);
          other.setAttribute("aria-pressed", isActive ? "true" : "false");
        });
        refreshOverviewChart();
      });
    });
  });
})();
