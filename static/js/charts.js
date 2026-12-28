/* ==========================================================================
   NEXUS — Chart.js Flat Visualizations (Zero Gradients, Zero Glows)
   Primary series: #B83B52 (Maroon) | Secondary series: #22D3EE (Cyan)
   ========================================================================== */

window.NEXUSCharts = (function () {
  "use strict";

  const PALETTE = {
    maroon: "#B83B52",
    maroonSoft: "rgba(184, 59, 82, 0.16)",
    cyan: "#22D3EE",
    grid: "rgba(209, 107, 124, 0.11)",
    axisText: "#B8B5C9",
    tooltipBg: "#171722",
    tooltipBorder: "rgba(209, 107, 124, 0.30)",
    tooltipText: "#F5F3FF",
    error: "#F87171",
  };

  const FONT_MONO = '"IBM Plex Mono", Consolas, monospace';

  let overviewChart = null;
  let rttChart = null;

  function ensureChartJs() {
    return typeof window.Chart === "function";
  }

  function renderOverviewChart(canvasId, series) {
    const canvas = document.getElementById(canvasId);
    const emptyEl = document.getElementById("overview-chart-empty");
    if (!canvas) return;

    if (!series || series.length === 0) {
      if (overviewChart) {
        overviewChart.destroy();
        overviewChart = null;
      }
      if (emptyEl) emptyEl.hidden = false;
      return;
    }

    if (emptyEl) emptyEl.hidden = true;
    if (!ensureChartJs()) return;

    const labels = series.map((item) => {
      const dt = new Date(item.timestamp);
      if (Number.isNaN(dt.getTime())) return item.test_type;
      return dt.toLocaleTimeString(undefined, {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      });
    });

    const timingValues = series.map((item) => {
      if (item.latency_ms !== null && item.latency_ms !== undefined) return Number(item.latency_ms);
      if (item.duration_ms !== null && item.duration_ms !== undefined) return Number(item.duration_ms);
      return null;
    });

    const lossValues = series.map((item) => {
      if (item.packet_loss_pct !== null && item.packet_loss_pct !== undefined) {
        return Number(item.packet_loss_pct);
      }
      return null;
    });

    if (overviewChart) {
      overviewChart.destroy();
    }

    overviewChart = new window.Chart(canvas.getContext("2d"), {
      type: "line",
      data: {
        labels,
        datasets: [
          {
            label: "Latency / duration (ms)",
            data: timingValues,
            yAxisID: "y",
            borderColor: PALETTE.maroon,
            backgroundColor: PALETTE.maroonSoft,
            borderWidth: 2,
            pointRadius: 3,
            pointHoverRadius: 4,
            pointBackgroundColor: PALETTE.maroon,
            pointBorderColor: "#09090D",
            pointBorderWidth: 1,
            spanGaps: true,
            tension: 0.18,
            fill: false,
          },
          {
            label: "Packet loss (%)",
            data: lossValues,
            yAxisID: "y1",
            borderColor: PALETTE.cyan,
            backgroundColor: PALETTE.cyan,
            borderWidth: 1.5,
            borderDash: [4, 3],
            pointRadius: 2.5,
            pointHoverRadius: 4,
            pointBackgroundColor: PALETTE.cyan,
            spanGaps: true,
            tension: 0,
            fill: false,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        layout: {
          padding: { top: 6, right: 8, bottom: 2, left: 4 },
        },
        interaction: {
          mode: "index",
          intersect: false,
        },
        plugins: {
          legend: {
            display: false,
          },
          tooltip: {
            backgroundColor: PALETTE.tooltipBg,
            borderColor: PALETTE.tooltipBorder,
            borderWidth: 1,
            titleColor: PALETTE.tooltipText,
            bodyColor: PALETTE.axisText,
            padding: 10,
            cornerRadius: 2,
            titleFont: { family: FONT_MONO, size: 11 },
            bodyFont: { family: FONT_MONO, size: 11.5 },
            callbacks: {
              afterTitle: function (items) {
                if (!items.length) return "";
                const rec = series[items[0].dataIndex];
                return rec ? `${rec.test_type.toUpperCase()} · ${rec.destination}` : "";
              },
            },
          },
        },
        scales: {
          x: {
            offset: true,
            grid: {
              color: PALETTE.grid,
              drawTicks: false,
            },
            ticks: {
              color: PALETTE.axisText,
              font: { family: FONT_MONO, size: 10.5 },
              maxRotation: 0,
              autoSkip: true,
              maxTicksLimit: 7,
              padding: 8,
            },
          },
          y: {
            position: "left",
            beginAtZero: true,
            grace: "6%",
            grid: {
              color: PALETTE.grid,
              drawTicks: false,
            },
            ticks: {
              color: PALETTE.axisText,
              font: { family: FONT_MONO, size: 10.5 },
              padding: 10,
              callback: (val) => `${val} ms`,
            },
          },
          y1: {
            position: "right",
            beginAtZero: true,
            suggestedMax: 100,
            max: 100,
            grid: {
              drawOnChartArea: false,
            },
            ticks: {
              color: PALETTE.cyan,
              font: { family: FONT_MONO, size: 10.5 },
              padding: 10,
              callback: (val) => `${val}%`,
            },
          },
        },
      },
    });
  }

  function renderRttDistributionChart(canvasId, samples, avgMs) {
    const canvas = document.getElementById(canvasId);
    const emptyEl = document.getElementById("rtt-chart-empty");
    if (!canvas) return;

    if (!samples || samples.length === 0) {
      if (rttChart) {
        rttChart.destroy();
        rttChart = null;
      }
      if (emptyEl) emptyEl.hidden = false;
      return;
    }

    if (emptyEl) emptyEl.hidden = true;
    if (!ensureChartJs()) return;

    const labels = samples.map((s) =>
      s.status === "timeout" || s.rtt_ms === null || s.rtt_ms === undefined
        ? `Probe ${s.probe} (lost)`
        : `Probe ${s.probe}`
    );
    const values = samples.map((s) =>
      s.status === "timeout" || s.rtt_ms === null || s.rtt_ms === undefined
        ? 0
        : Number(s.rtt_ms)
    );
    const timeoutMarkers = samples.map((s) =>
      s.status === "timeout" || s.rtt_ms === null || s.rtt_ms === undefined ? 0 : null
    );
    const hasTimeouts = timeoutMarkers.some((v) => v !== null);
    const avgLine = avgMs !== null && avgMs !== undefined ? samples.map(() => Number(avgMs)) : null;

    const datasets = [
      {
        type: "bar",
        label: "RTT (ms)",
        data: values,
        backgroundColor: "rgba(159, 43, 63, 0.80)",
        borderColor: PALETTE.maroon,
        borderWidth: 1,
        borderRadius: 1,
        maxBarThickness: 38,
      },
    ];

    if (hasTimeouts) {
      datasets.push({
        type: "scatter",
        label: "Dropped probe",
        data: timeoutMarkers,
        borderColor: PALETTE.error,
        backgroundColor: PALETTE.error,
        pointStyle: "crossRot",
        pointRadius: 6,
        pointHoverRadius: 7,
        pointBorderWidth: 2,
      });
    }

    if (avgLine) {
      datasets.push({
        type: "line",
        label: "Average (ms)",
        data: avgLine,
        borderColor: PALETTE.cyan,
        borderWidth: 1.5,
        borderDash: [5, 3],
        pointRadius: 0,
        fill: false,
      });
    }

    if (rttChart) {
      rttChart.destroy();
    }

    rttChart = new window.Chart(canvas.getContext("2d"), {
      type: "bar",
      data: { labels, datasets },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: PALETTE.tooltipBg,
            borderColor: PALETTE.tooltipBorder,
            borderWidth: 1,
            titleColor: PALETTE.tooltipText,
            bodyColor: PALETTE.axisText,
            padding: 10,
            cornerRadius: 2,
            titleFont: { family: FONT_MONO, size: 11 },
            bodyFont: { family: FONT_MONO, size: 11.5 },
            callbacks: {
              label: (ctx) => {
                const sample = samples[ctx.dataIndex];
                if (sample && (sample.status === "timeout" || sample.rtt_ms === null)) {
                  return ctx.dataset.type === "scatter" ? "Timed out (packet lost)" : null;
                }
                if (ctx.dataset.type === "scatter") return null;
                return `${ctx.dataset.label}: ${ctx.parsed.y} ms`;
              },
            },
          },
        },
        scales: {
          x: {
            grid: { display: false },
            ticks: {
              color: PALETTE.axisText,
              font: { family: FONT_MONO, size: 10.5 },
            },
          },
          y: {
            beginAtZero: true,
            grid: { color: PALETTE.grid, drawTicks: false },
            ticks: {
              color: PALETTE.axisText,
              font: { family: FONT_MONO, size: 10.5 },
              callback: (val) => `${val} ms`,
            },
          },
        },
      },
    });
  }

  return {
    renderOverviewChart,
    renderRttDistributionChart,
  };
})();
