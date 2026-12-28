/* ==========================================================================
   NEXUS — Interactive Controllers for Diagnostic, Network & History Views
   ========================================================================== */

(function () {
  "use strict";

  const {
    escapeText,
    formatMs,
    formatPct,
    formatBytes,
    formatTimestamp,
    el,
    clearNode,
    showNotice,
    createStatusTag,
    createCopyButton,
    initTargetDefaults,
    setButtonLoading,
    apiRequest,
    withLock,
  } = window.NEXUS;

  /* ----------------------------------------------------------------------
     1. Ping, Latency & Packet Loss Page
     ---------------------------------------------------------------------- */
  function initPingLatencyPage() {
    const form = document.getElementById("ping-workbench-form");
    if (!form) return;

    const targetInput = document.getElementById("ping-target");
    const countInput = document.getElementById("ping-count");
    initTargetDefaults(targetInput, "nexus.default.ping_target", document.getElementById("ping-save-default"));
    const notice = document.getElementById("ping-notice");
    const emptyState = document.getElementById("ping-empty-state");
    const resultsWrap = document.getElementById("ping-results-content");
    const rawPre = document.getElementById("ping-raw-output");
    const cmdLine = document.getElementById("ping-command-line");
    const statusSlot = document.getElementById("ping-status-slot");

    const modeButtons = [
      { id: "btn-run-latency", endpoint: "/api/diagnostics/latency", label: "Measure latency", busy: "Measuring latency..." },
      { id: "btn-run-loss", endpoint: "/api/diagnostics/packet-loss", label: "Run packet loss test", busy: "Testing packet loss..." },
      { id: "btn-run-conn", endpoint: "/api/diagnostics/connectivity", label: "Quick connectivity check", busy: "Checking reachability..." },
    ];

    function setAllDisabled(disabled, activeId, busyLabel) {
      modeButtons.forEach((cfg) => {
        const b = document.getElementById(cfg.id);
        if (!b) return;
        b.disabled = disabled;
        b.textContent = disabled && cfg.id === activeId ? busyLabel : cfg.label;
      });
    }

    function renderPingData(data, modeLabel) {
      emptyState.hidden = true;
      resultsWrap.hidden = false;

      clearNode(statusSlot);
      statusSlot.appendChild(createStatusTag(data.status));
      statusSlot.appendChild(document.createTextNode(`  ${modeLabel} · ${data.target} (${data.os})`));

      document.getElementById("stat-min").textContent = data.min_ms !== undefined && data.min_ms !== null ? `${formatMs(data.min_ms)} ms` : "—";
      document.getElementById("stat-avg").textContent =
        data.avg_ms !== undefined && data.avg_ms !== null
          ? `${formatMs(data.avg_ms)} ms`
          : data.latency_ms !== undefined && data.latency_ms !== null
            ? `${formatMs(data.latency_ms)} ms`
            : "—";
      document.getElementById("stat-max").textContent = data.max_ms !== undefined && data.max_ms !== null ? `${formatMs(data.max_ms)} ms` : "—";
      document.getElementById("stat-median").textContent = data.median_ms !== undefined && data.median_ms !== null ? `${formatMs(data.median_ms)} ms` : "—";
      document.getElementById("stat-stddev").textContent = data.std_dev_ms !== undefined && data.std_dev_ms !== null ? `${formatMs(data.std_dev_ms)} ms` : "—";

      document.getElementById("probe-sent").textContent = escapeText(data.sent);
      document.getElementById("probe-received").textContent = escapeText(data.received);
      document.getElementById("probe-lost").textContent = escapeText(data.lost);
      document.getElementById("probe-loss-pct").textContent = data.packet_loss_pct !== null && data.packet_loss_pct !== undefined
        ? `${formatPct(data.packet_loss_pct)}%`
        : "—";
      document.getElementById("probe-severity").textContent = data.severity || (data.reachable === true ? "Reachable" : data.reachable === false ? "Unreachable" : "—");

      const samples = Array.isArray(data.samples)
        ? data.samples
        : Array.isArray(data.rtts_ms)
          ? data.rtts_ms.map((val, idx) => ({ probe: idx + 1, rtt_ms: val }))
          : [];
      const avgVal = data.avg_ms !== undefined ? data.avg_ms : data.latency_ms;
      window.NEXUSCharts.renderRttDistributionChart("rtt-chart", samples, avgVal);

      cmdLine.textContent = data.command || "—";
      rawPre.textContent = data.raw_output || (data.error ? data.error : "No raw output returned.");

      if (data.error) {
        showNotice(notice, data.error, data.status === "warning" ? "warning" : "error");
      } else {
        showNotice(notice, "", "");
      }
    }

    modeButtons.forEach((cfg) => {
      const btn = document.getElementById(cfg.id);
      if (!btn) return;
      btn.addEventListener("click", () => {
        withLock("ping-workbench", async () => {
          const target = targetInput.value.trim();
          const count = parseInt(countInput.value, 10);
          showNotice(notice, "", "");
          setAllDisabled(true, cfg.id, cfg.busy);
          const res = await apiRequest(cfg.endpoint, {
            method: "POST",
            body: { target, count },
          });
          setAllDisabled(false, null, null);
          if (!res.ok) {
            showNotice(notice, res.error || "Request failed.", "error");
            return;
          }
          renderPingData(res.data, cfg.label);
        });
      });
    });

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      document.getElementById("btn-run-latency").click();
    });
  }

  /* ----------------------------------------------------------------------
     2. DNS Lookup Page
     ---------------------------------------------------------------------- */
  function initDnsPage() {
    const form = document.getElementById("dns-form");
    if (!form) return;

    let selectedType = "A";
    const domainInput = document.getElementById("dns-domain");
    initTargetDefaults(domainInput, "nexus.default.dns_domain", document.getElementById("dns-save-default"));
    const submitBtn = document.getElementById("dns-submit-btn");
    const notice = document.getElementById("dns-notice");
    const metaLine = document.getElementById("dns-meta-line");
    const tableWrap = document.getElementById("dns-table-wrap");
    const tbody = document.getElementById("dns-results-body");
    const emptyState = document.getElementById("dns-empty-state");

    document.querySelectorAll("[data-dns-type]").forEach((btn) => {
      btn.addEventListener("click", () => {
        selectedType = btn.getAttribute("data-dns-type");
        document.querySelectorAll("[data-dns-type]").forEach((other) => {
          const active = other === btn;
          other.classList.toggle("is-active", active);
          other.setAttribute("aria-pressed", active ? "true" : "false");
        });
      });
    });

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      withLock("dns-lookup", async () => {
        showNotice(notice, "", "");
        setButtonLoading(submitBtn, true, "Resolving...", "Lookup records");
        const res = await apiRequest("/api/diagnostics/dns", {
          method: "POST",
          body: { domain: domainInput.value.trim(), record_type: selectedType },
        });
        setButtonLoading(submitBtn, false, "Resolving...", "Lookup records");

        if (!res.ok) {
          showNotice(notice, res.error || "DNS query failed validation.", "error");
          return;
        }

        const data = res.data;
        metaLine.hidden = false;
        document.getElementById("dns-meta-domain").textContent = data.domain;
        document.getElementById("dns-meta-type").textContent = data.record_type;
        document.getElementById("dns-meta-time").textContent = `${formatMs(data.duration_ms)} ms`;
        document.getElementById("dns-meta-count").textContent = String(data.record_count);
        document.getElementById("dns-meta-ns").textContent =
          data.nameservers && data.nameservers.length ? data.nameservers.join(", ") : "System default";

        clearNode(tbody);
        if (!data.records || data.records.length === 0) {
          tableWrap.hidden = true;
          emptyState.hidden = false;
          document.getElementById("dns-empty-title").textContent = data.error || "No records returned";
          if (data.error) {
            showNotice(notice, data.error, data.status === "warning" ? "warning" : "error");
          }
          return;
        }

        emptyState.hidden = true;
        tableWrap.hidden = false;
        data.records.forEach((rec) => {
          const tr = el("tr");
          tr.appendChild(el("td", "mono", rec.name));
          tr.appendChild(el("td", "mono", rec.type));
          tr.appendChild(el("td", "mono", rec.ttl !== null && rec.ttl !== undefined ? `${rec.ttl}s` : "—"));
          tr.appendChild(el("td", "mono", rec.priority !== null && rec.priority !== undefined ? String(rec.priority) : "—"));
          const valTd = el("td", "mono cell-wrap");
          const valWrap = el("div", "copy-inline");
          valWrap.appendChild(el("span", "", rec.value));
          valWrap.appendChild(createCopyButton(rec.value, `Copy DNS value ${rec.value}`));
          valTd.appendChild(valWrap);
          tr.appendChild(valTd);
          tbody.appendChild(tr);
        });
      });
    });
  }

  /* ----------------------------------------------------------------------
     3. Traceroute Page
     ---------------------------------------------------------------------- */
  function initTraceroutePage() {
    const form = document.getElementById("traceroute-form");
    if (!form) return;

    const targetInput = document.getElementById("trace-target");
    const hopsInput = document.getElementById("trace-max-hops");
    const submitBtn = document.getElementById("trace-submit-btn");
    const cancelBtn = document.getElementById("trace-cancel-btn");
    const notice = document.getElementById("trace-notice");
    const metaLine = document.getElementById("trace-meta-line");
    const emptyState = document.getElementById("trace-empty-state");
    const splitWrap = document.getElementById("trace-results-split");
    const chainEl = document.getElementById("hop-chain");
    const tbody = document.getElementById("trace-results-body");
    const cmdLine = document.getElementById("trace-command-line");
    const rawPre = document.getElementById("trace-raw-output");

    initTargetDefaults(targetInput, "nexus.default.trace_target", document.getElementById("trace-save-default"));
    let activeAbort = null;

    function appendHop(hop) {
      const isTimeout = hop.status === "timeout";
      const node = el("div", `hop-node${isTimeout ? " is-timeout" : ""}`);
      node.appendChild(el("div", "hop-index", String(hop.hop)));
      const body = el("div", "hop-node-body");
      const label = isTimeout
        ? "Request timed out (* * *)"
        : hop.hostname
          ? `${hop.hostname} (${hop.ip || "—"})`
          : hop.ip || "Unknown responder";
      body.appendChild(el("div", "hop-node-host", label));
      body.appendChild(
        el(
          "div",
          "hop-node-rtt",
          isTimeout
            ? "No reply within timeout"
            : hop.avg_rtt_ms !== null
              ? `avg ${formatMs(hop.avg_rtt_ms)} ms`
              : "Reply received"
        )
      );
      node.appendChild(body);
      chainEl.appendChild(node);

      const tr = el("tr");
      tr.appendChild(el("td", "mono cell-nowrap", String(hop.hop)));
      const hostDisplay = isTimeout
        ? "* * *"
        : hop.hostname && hop.ip
          ? `${hop.hostname} [${hop.ip}]`
          : hop.ip || "—";
      tr.appendChild(el("td", "mono cell-wrap", hostDisplay));
      const rttText =
        hop.rtts_ms && hop.rtts_ms.length
          ? hop.rtts_ms.map((v) => `${formatMs(v)} ms`).join(", ")
          : "—";
      tr.appendChild(el("td", "mono", rttText));
      tr.appendChild(el("td", "mono cell-nowrap", hop.avg_rtt_ms !== null ? `${formatMs(hop.avg_rtt_ms)} ms` : "—"));
      const statusTd = el("td", "cell-nowrap");
      statusTd.appendChild(createStatusTag(isTimeout ? "timeout" : "ok"));
      tr.appendChild(statusTd);
      tbody.appendChild(tr);
    }

    if (cancelBtn) {
      cancelBtn.addEventListener("click", () => {
        if (activeAbort) activeAbort.abort();
      });
    }

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      withLock("traceroute", async () => {
        showNotice(notice, "", "");
        clearNode(chainEl);
        clearNode(tbody);
        rawPre.textContent = "";
        let rawBuffer = [];
        let seenHops = 0;
        let respondingHops = 0;

        activeAbort = new AbortController();
        setButtonLoading(submitBtn, true, "Tracing route...", "Run traceroute");
        if (cancelBtn) cancelBtn.hidden = false;

        const qs = new URLSearchParams({
          target: targetInput.value.trim(),
          max_hops: String(parseInt(hopsInput.value, 10)),
        });

        try {
          const response = await fetch(`/api/diagnostics/traceroute/stream?${qs.toString()}`, {
            method: "GET",
            headers: { Accept: "text/event-stream" },
            signal: activeAbort.signal,
          });

          if (!response.ok) {
            let errText = "Invalid traceroute input.";
            try {
              const payload = await response.json();
              if (payload && payload.error) errText = payload.error;
            } catch (_ignore) {
              // Keep generic message.
            }
            showNotice(notice, errText, "error");
            return;
          }

          metaLine.hidden = false;
          emptyState.hidden = true;
          splitWrap.hidden = false;

          const reader = response.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";

          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const chunks = buffer.split("\n\n");
            buffer = chunks.pop() || "";

            chunks.forEach((chunk) => {
              let evName = "message";
              let dataLine = "";
              chunk.split("\n").forEach((line) => {
                if (line.startsWith("event:")) evName = line.slice(6).trim();
                else if (line.startsWith("data:")) dataLine += line.slice(5).trim();
              });
              if (!dataLine) return;
              let payload;
              try {
                payload = JSON.parse(dataLine);
              } catch (_ignore) {
                return;
              }
              if (evName === "meta") {
                document.getElementById("trace-meta-target").textContent = payload.target;
                document.getElementById("trace-meta-hops").textContent = "0 / 0";
                document.getElementById("trace-meta-duration").textContent = "Running...";
                document.getElementById("trace-meta-os").textContent = payload.os;
                cmdLine.textContent = payload.command || "—";
              } else if (evName === "raw") {
                rawBuffer.push(payload.line || "");
                rawPre.textContent = rawBuffer.join("\n");
              } else if (evName === "hop") {
                seenHops += 1;
                if (payload.status === "ok") respondingHops += 1;
                document.getElementById("trace-meta-hops").textContent = `${respondingHops} / ${seenHops}`;
                appendHop(payload);
              } else if (evName === "error") {
                showNotice(notice, payload.error || "Traceroute error.", "error");
              } else if (evName === "done") {
                document.getElementById("trace-meta-target").textContent = payload.target;
                document.getElementById("trace-meta-hops").textContent = `${payload.responding_hops} / ${payload.hop_count}`;
                document.getElementById("trace-meta-duration").textContent = `${formatMs(payload.duration_ms)} ms`;
                document.getElementById("trace-meta-os").textContent = payload.os;
                if (payload.raw_output) rawPre.textContent = payload.raw_output;
                if (!payload.hops || payload.hops.length === 0) {
                  splitWrap.hidden = true;
                  emptyState.hidden = false;
                }
                if (payload.error) {
                  showNotice(notice, payload.error, payload.status === "warning" ? "warning" : "error");
                }
              }
            });
          }
        } catch (err) {
          if (err && err.name === "AbortError") {
            showNotice(notice, "Traceroute cancelled.", "warning");
          } else {
            showNotice(notice, "Unable to stream traceroute output.", "error");
          }
        } finally {
          activeAbort = null;
          if (cancelBtn) cancelBtn.hidden = true;
          setButtonLoading(submitBtn, false, "Tracing route...", "Run traceroute");
        }
      });
    });
  }

  /* ----------------------------------------------------------------------
     4. HTTP Diagnostics Page
     ---------------------------------------------------------------------- */
  function initHttpPage() {
    const form = document.getElementById("http-form");
    if (!form) return;

    const urlInput = document.getElementById("http-url");
    const methodSelect = document.getElementById("http-method");
    const allowInsecureToggle = document.getElementById("http-allow-insecure");
    const submitBtn = document.getElementById("http-submit-btn");
    const notice = document.getElementById("http-notice");
    const emptyState = document.getElementById("http-empty-state");
    const resultsWrap = document.getElementById("http-results-wrap");
    const headersList = document.getElementById("http-headers-list");
    const redirectList = document.getElementById("http-redirects-list");
    const certSection = document.getElementById("http-cert-section");
    const certList = document.getElementById("http-cert-list");

    initTargetDefaults(urlInput, "nexus.default.http_url", document.getElementById("http-save-default"));

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      withLock("http-test", async () => {
        showNotice(notice, "", "");
        setButtonLoading(submitBtn, true, "Requesting...", "Send HTTP check");
        const allowInsecure = Boolean(allowInsecureToggle && allowInsecureToggle.checked);
        const res = await apiRequest("/api/diagnostics/http", {
          method: "POST",
          body: {
            url: urlInput.value.trim(),
            method: methodSelect ? methodSelect.value : "GET",
            allow_insecure_tls: allowInsecure,
          },
        });
        setButtonLoading(submitBtn, false, "Requesting...", "Send HTTP check");

        if (!res.ok) {
          showNotice(notice, res.error || "URL blocked or invalid.", "error");
          return;
        }

        const d = res.data;
        emptyState.hidden = true;
        resultsWrap.hidden = false;

        document.getElementById("http-status-code").textContent =
          d.status_code !== null && d.status_code !== undefined ? `${d.status_code}` : "—";
        document.getElementById("http-status-reason").textContent = d.reason || (d.error ? "Failed" : "—");
        document.getElementById("http-duration").textContent = formatMs(d.duration_ms);
        document.getElementById("http-bytes").textContent =
          `${formatBytes(d.bytes_read)}${d.truncated ? " (capped)" : ""}`;
        const tlsEl = document.getElementById("http-tls");
        const finalUrl = d.final_url || d.url || "";
        const isHttps = finalUrl.toLowerCase().startsWith("https://");
        let tlsText = d.tls_label;
        if (!tlsText) {
          if (!isHttps) {
            tlsText = "Plain HTTP";
          } else if (d.tls_status === "skipped" || d.allow_insecure_tls) {
            tlsText = "Unverified (TLS skipped)";
          } else if (d.tls_verified) {
            tlsText = "Verified (HTTPS)";
          } else if (d.tls_status === "failed") {
            tlsText = "Verification failed";
          } else {
            tlsText = "Not completed (HTTPS)";
          }
        }
        tlsEl.textContent = tlsText;
        tlsEl.className = "mono";
        if (d.tls_status === "verified") {
          tlsEl.classList.add("text-success");
        } else if (d.tls_status === "skipped") {
          tlsEl.classList.add("text-warning");
        } else if (d.tls_status === "failed") {
          tlsEl.classList.add("text-error");
        }
        document.getElementById("http-final-url").textContent = finalUrl;
        const timingNote = document.getElementById("http-timing-note");
        if (timingNote) {
          const methodTag = d.method || "GET";
          const parts = [methodTag];
          if (d.redirect_ms > 0) parts.push(`redirects ${formatMs(d.redirect_ms)} ms`);
          if (d.header_ms !== undefined && d.header_ms !== null) parts.push(`headers ${formatMs(d.header_ms)} ms`);
          timingNote.textContent = parts.join(" · ");
        }
        const finalUrlCopySlot = document.getElementById("http-final-url-copy-slot");
        if (finalUrlCopySlot) {
          clearNode(finalUrlCopySlot);
          if (finalUrl) {
            finalUrlCopySlot.appendChild(createCopyButton(finalUrl, "Copy final URL"));
          }
        }

        if (certSection && certList) {
          clearNode(certList);
          if (d.tls_cert) {
            certSection.hidden = false;
            const certRows = [
              ["TLS version", d.tls_cert.tls_version],
              ["Issuer", d.tls_cert.issuer],
              ["Subject", d.tls_cert.subject],
              ["Valid from", d.tls_cert.not_before],
              ["Expires", d.tls_cert.not_after],
              ["SANs", Array.isArray(d.tls_cert.sans) && d.tls_cert.sans.length ? d.tls_cert.sans.join(", ") : null],
            ];
            certRows.forEach(([label, val]) => {
              if (!val) return;
              const row = el("div", "kv-row");
              row.appendChild(el("div", "kv-key", label));
              row.appendChild(el("div", "kv-val", val));
              certList.appendChild(row);
            });
          } else {
            certSection.hidden = true;
          }
        }

        clearNode(headersList);
        const headers = d.headers_summary || {};
        const headerKeys = Object.keys(headers);
        if (headerKeys.length === 0) {
          headersList.appendChild(el("p", "text-secondary", "No summary headers returned."));
        } else {
          headerKeys.forEach((key) => {
            const row = el("div", "kv-row");
            row.appendChild(el("div", "kv-key", key));
            row.appendChild(el("div", "kv-val", headers[key]));
            headersList.appendChild(row);
          });
        }

        clearNode(redirectList);
        const redirects = d.redirects || [];
        if (redirects.length === 0) {
          redirectList.appendChild(el("p", "text-secondary", "No redirects followed."));
        } else {
          redirects.forEach((step, idx) => {
            const row = el("div", "kv-row");
            row.appendChild(el("div", "kv-key", `Hop ${idx + 1} (${step.status_code})`));
            row.appendChild(el("div", "kv-val", step.to));
            redirectList.appendChild(row);
          });
        }

        if (d.error) {
          showNotice(notice, d.error, d.status === "warning" ? "warning" : "error");
        }
      });
    });
  }

  /* ----------------------------------------------------------------------
     5. Local Network Info Page
     ---------------------------------------------------------------------- */
  function initNetworkInfoPage() {
    const tableBody = document.getElementById("iface-table-body");
    if (!tableBody) return;

    const notice = document.getElementById("netinfo-notice");
    const refreshBtn = document.getElementById("netinfo-refresh-btn");
    const publicToggle = document.getElementById("public-ip-toggle");
    const publicIpVal = document.getElementById("public-ip-value");
    const publicIpMeta = document.getElementById("public-ip-meta");

    async function loadInfo() {
      const includePublic = Boolean(publicToggle && publicToggle.checked);
      showNotice(notice, "", "");
      setButtonLoading(refreshBtn, true, "Refreshing...", "Refresh interfaces");
      const res = await apiRequest(
        `/api/network/info?include_public_ip=${includePublic ? "true" : "false"}`
      );
      setButtonLoading(refreshBtn, false, "Refreshing...", "Refresh interfaces");

      if (!res.ok) {
        showNotice(notice, res.error || "Could not read network interfaces.", "error");
        return;
      }

      const d = res.data;
      document.getElementById("net-hostname").textContent = escapeText(d.hostname);
      document.getElementById("net-fqdn").textContent = escapeText(d.fqdn);
      document.getElementById("net-primary-ip").textContent = escapeText(d.primary_local_ip);
      const primaryIpCopySlot = document.getElementById("net-primary-ip-copy-slot");
      if (primaryIpCopySlot) {
        clearNode(primaryIpCopySlot);
        if (d.primary_local_ip) {
          primaryIpCopySlot.appendChild(createCopyButton(d.primary_local_ip, "Copy primary local IP"));
        }
      }
      document.getElementById("net-os").textContent = `${d.os} ${d.os_release}`;
      document.getElementById("net-active-count").textContent = `${d.active_interface_count} / ${d.total_interface_count}`;

      const publicIpCopySlot = document.getElementById("public-ip-copy-slot");
      if (publicIpCopySlot) clearNode(publicIpCopySlot);

      if (d.public_ip && d.public_ip.enabled) {
        publicIpVal.textContent = d.public_ip.ip || "Unavailable";
        if (publicIpCopySlot && d.public_ip.ip) {
          publicIpCopySlot.appendChild(createCopyButton(d.public_ip.ip, "Copy public IP"));
        }
        publicIpMeta.textContent = d.public_ip.error
          ? d.public_ip.error
          : `Resolved via ${d.public_ip.source}`;
      } else {
        publicIpVal.textContent = "Disabled";
        publicIpMeta.textContent = "No external lookup performed. Enable the toggle to query api.ipify.org.";
      }

      clearNode(tableBody);
      (d.interfaces || []).forEach((iface) => {
        const tr = el("tr");
        tr.appendChild(el("td", "mono", iface.name));

        const stateTd = el("td");
        stateTd.appendChild(createStatusTag(iface.is_up ? "up" : "down"));
        tr.appendChild(stateTd);

        const v4Text = (iface.ipv4 || []).map((a) => a.address).join(", ") || "—";
        const v6Text = (iface.ipv6 || []).map((a) => a.address).join(", ") || "—";
        const v4Td = el("td", "mono cell-wrap");
        if (v4Text !== "—") {
          const v4Wrap = el("div", "copy-inline");
          v4Wrap.appendChild(el("span", "", v4Text));
          v4Wrap.appendChild(createCopyButton(v4Text, `Copy IPv4 for ${iface.name}`));
          v4Td.appendChild(v4Wrap);
        } else {
          v4Td.textContent = "—";
        }
        const v6Td = el("td", "mono cell-wrap text-secondary");
        if (v6Text !== "—") {
          const v6Wrap = el("div", "copy-inline");
          v6Wrap.appendChild(el("span", "", v6Text));
          v6Wrap.appendChild(createCopyButton(v6Text, `Copy IPv6 for ${iface.name}`));
          v6Td.appendChild(v6Wrap);
        } else {
          v6Td.textContent = "—";
        }
        tr.appendChild(v4Td);
        tr.appendChild(v6Td);
        tr.appendChild(el("td", "mono", iface.mtu ? String(iface.mtu) : "—"));
        tr.appendChild(el("td", "mono", iface.speed_mbps ? `${iface.speed_mbps} Mbps` : "—"));
        tr.appendChild(
          el(
            "td",
            "mono",
            iface.bytes_sent !== null ? `${formatBytes(iface.bytes_sent)} / ${formatBytes(iface.bytes_recv)}` : "—"
          )
        );
        tableBody.appendChild(tr);
      });
    }

    if (refreshBtn) refreshBtn.addEventListener("click", loadInfo);
    if (publicToggle) publicToggle.addEventListener("change", loadInfo);
    loadInfo();
  }

  /* ----------------------------------------------------------------------
     6. History & Reports Page
     ---------------------------------------------------------------------- */
  function initHistoryPage() {
    const tbody = document.getElementById("history-body");
    if (!tbody) return;

    const searchInput = document.getElementById("hist-search");
    const typeSelect = document.getElementById("hist-type");
    const statusSelect = document.getElementById("hist-status");
    const excludeCheckbox = document.getElementById("export-exclude-sensitive");
    const exportBtn = document.getElementById("export-csv-btn");
    const clearAskBtn = document.getElementById("clear-history-btn");
    const confirmBar = document.getElementById("clear-confirm-bar");
    const confirmYesBtn = document.getElementById("confirm-clear-yes");
    const confirmCancelBtn = document.getElementById("confirm-clear-cancel");
    const notice = document.getElementById("history-notice");
    const emptyEl = document.getElementById("history-empty");
    const tableWrap = document.getElementById("history-table-wrap");
    const pageInfo = document.getElementById("hist-page-info");
    const prevBtn = document.getElementById("hist-prev-btn");
    const nextBtn = document.getElementById("hist-next-btn");

    const state = {
      search: "",
      test_type: "",
      status: "",
      sort_by: "timestamp",
      order: "desc",
      page: 1,
      per_page: 20,
    };

    function buildQueryString(includePaging) {
      const params = new URLSearchParams();
      if (state.search) params.set("search", state.search);
      if (state.test_type) params.set("test_type", state.test_type);
      if (state.status) params.set("status", state.status);
      if (includePaging) {
        params.set("sort_by", state.sort_by);
        params.set("order", state.order);
        params.set("page", String(state.page));
        params.set("per_page", String(state.per_page));
      }
      return params;
    }

    function updateExportLink() {
      const params = buildQueryString(false);
      params.set("exclude_sensitive", excludeCheckbox.checked ? "true" : "false");
      exportBtn.href = `/api/reports/export?${params.toString()}`;
    }

    function updateSortIndicators() {
      document.querySelectorAll("[data-sort-col]").forEach((btn) => {
        const col = btn.getAttribute("data-sort-col");
        const indicator = btn.querySelector(".sort-indicator");
        const th = btn.closest("th");
        if (col === state.sort_by) {
          const arrow = state.order === "asc" ? " ▲" : " ▼";
          if (indicator) indicator.textContent = arrow;
          if (th) th.setAttribute("aria-sort", state.order === "asc" ? "ascending" : "descending");
        } else {
          if (indicator) indicator.textContent = "";
          if (th) th.setAttribute("aria-sort", "none");
        }
      });
    }

    async function loadHistory() {
      updateSortIndicators();
      updateExportLink();
      const params = buildQueryString(true);
      const res = await apiRequest(`/api/history?${params.toString()}`);
      if (!res.ok) {
        showNotice(notice, res.error || "Could not load history.", "error");
        return;
      }

      const items = res.data.items || [];
      const pag = res.data.pagination || { page: 1, total_pages: 1, total: 0, has_prev: false, has_next: false };

      clearNode(tbody);
      if (items.length === 0) {
        tableWrap.hidden = true;
        emptyEl.hidden = false;
      } else {
        tableWrap.hidden = false;
        emptyEl.hidden = true;
        items.forEach((item) => {
          const tr = el("tr");
          tr.appendChild(el("td", "mono text-secondary cell-nowrap", formatTimestamp(item.timestamp)));
          tr.appendChild(el("td", "mono cell-nowrap", item.test_type));
          tr.appendChild(el("td", "mono cell-wrap", item.destination));

          const statusTd = el("td", "cell-nowrap");
          statusTd.appendChild(createStatusTag(item.status));
          tr.appendChild(statusTd);

          tr.appendChild(el("td", "mono cell-nowrap", item.latency_ms !== null ? `${formatMs(item.latency_ms)} ms` : "—"));
          tr.appendChild(el("td", "mono cell-nowrap col-loss", item.packet_loss_pct !== null ? `${formatPct(item.packet_loss_pct)}%` : "—"));

          const actionsTd = el("td", "cell-nowrap");
          let rerunPath = "/ping-latency";
          if (item.test_type === "dns") rerunPath = "/dns";
          else if (item.test_type === "traceroute") rerunPath = "/traceroute";
          else if (item.test_type === "http") rerunPath = "/http-test";
          const rerunLink = el("a", "btn btn-ghost btn-sm", "Re-run");
          rerunLink.href = `${rerunPath}?target=${encodeURIComponent(item.destination || "")}`;
          const detailsBtn = el("button", "btn btn-ghost btn-sm", "Details");
          detailsBtn.type = "button";
          const delBtn = el("button", "btn btn-ghost btn-sm text-error", "Delete");
          delBtn.type = "button";
          actionsTd.appendChild(rerunLink);
          actionsTd.appendChild(detailsBtn);
          actionsTd.appendChild(delBtn);
          tr.appendChild(actionsTd);

          const detailTr = el("tr", "detail-row");
          detailTr.hidden = true;
          const detailTd = el("td");
          detailTd.colSpan = 7;
          const pre = el("pre", "raw-pre", JSON.stringify(item.details || {}, null, 2));
          detailTd.appendChild(pre);
          detailTr.appendChild(detailTd);

          detailsBtn.addEventListener("click", () => {
            const willOpen = detailTr.hidden;
            detailTr.hidden = !willOpen;
            detailsBtn.textContent = willOpen ? "Hide" : "Details";
          });

          delBtn.addEventListener("click", async () => {
            const delRes = await apiRequest(`/api/history?id=${encodeURIComponent(item.id)}`, {
              method: "DELETE",
            });
            if (!delRes.ok) {
              showNotice(notice, delRes.error || "Delete failed.", "error");
              return;
            }
            showNotice(notice, `Removed record #${item.id}.`, "success");
            await loadHistory();
          });

          tbody.appendChild(tr);
          tbody.appendChild(detailTr);
        });
      }

      pageInfo.textContent = `Page ${pag.page} of ${pag.total_pages} · ${pag.total} record${pag.total === 1 ? "" : "s"}`;
      prevBtn.disabled = !pag.has_prev;
      nextBtn.disabled = !pag.has_next;
    }

    let searchTimer = null;
    searchInput.addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        state.search = searchInput.value.trim();
        state.page = 1;
        loadHistory();
      }, 220);
    });

    typeSelect.addEventListener("change", () => {
      state.test_type = typeSelect.value;
      state.page = 1;
      loadHistory();
    });

    statusSelect.addEventListener("change", () => {
      state.status = statusSelect.value;
      state.page = 1;
      loadHistory();
    });

    excludeCheckbox.addEventListener("change", updateExportLink);

    document.querySelectorAll("[data-sort-col]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const col = btn.getAttribute("data-sort-col");
        if (state.sort_by === col) {
          state.order = state.order === "asc" ? "desc" : "asc";
        } else {
          state.sort_by = col;
          state.order = col === "destination" || col === "test_type" ? "asc" : "desc";
        }
        state.page = 1;
        loadHistory();
      });
    });

    prevBtn.addEventListener("click", () => {
      if (state.page > 1) {
        state.page -= 1;
        loadHistory();
      }
    });

    nextBtn.addEventListener("click", () => {
      state.page += 1;
      loadHistory();
    });

    clearAskBtn.addEventListener("click", () => {
      confirmBar.hidden = false;
      confirmCancelBtn.focus();
    });

    confirmCancelBtn.addEventListener("click", () => {
      confirmBar.hidden = true;
    });

    confirmYesBtn.addEventListener("click", async () => {
      const res = await apiRequest("/api/history?confirm=true", { method: "DELETE" });
      confirmBar.hidden = true;
      if (!res.ok) {
        showNotice(notice, res.error || "Failed to clear history.", "error");
        return;
      }
      state.page = 1;
      showNotice(notice, `Cleared ${res.data.deleted_count} stored record(s).`, "success");
      await loadHistory();
    });

    loadHistory();
  }

  document.addEventListener("DOMContentLoaded", () => {
    initPingLatencyPage();
    initDnsPage();
    initTraceroutePage();
    initHttpPage();
    initNetworkInfoPage();
    initHistoryPage();
  });
})();
