/* ==========================================================================
   NEXUS — Core Client Utilities, Navigation Drawer, Safe DOM & API Helpers
   ========================================================================== */

window.NEXUS = (function () {
  "use strict";

  const inFlightKeys = new Set();

  function escapeText(value) {
    if (value === null || value === undefined || value === "") {
      return "—";
    }
    return String(value);
  }

  function formatMs(value) {
    if (value === null || value === undefined || Number.isNaN(Number(value))) {
      return "—";
    }
    return Number(value).toFixed(1);
  }

  function formatPct(value) {
    if (value === null || value === undefined || Number.isNaN(Number(value))) {
      return "—";
    }
    return Number(value).toFixed(1);
  }

  function formatBytes(value) {
    if (value === null || value === undefined || Number.isNaN(Number(value))) {
      return "—";
    }
    const bytes = Number(value);
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function formatTimestamp(isoString) {
    if (!isoString) return "—";
    const parsed = new Date(isoString);
    if (Number.isNaN(parsed.getTime())) return String(isoString);
    return parsed.toLocaleString(undefined, {
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showNotice(node, message, variant) {
    if (!node) return;
    node.textContent = message || "";
    node.className = "notice-bar";
    if (variant) node.classList.add(`is-${variant}`);
    node.hidden = !message;
  }

  function createStatusTag(status) {
    const safe = (status || "unknown").toLowerCase();
    const wrap = el("span", `status-tag ${safe}`);
    const dot = el("span", "status-dot");
    if (safe === "success" || safe === "connected" || safe === "up" || safe === "ok") {
      dot.classList.add("status-dot-success");
    } else if (safe === "warning" || safe === "partially available") {
      dot.classList.add("status-dot-warning");
    } else if (safe === "error" || safe === "unreachable" || safe === "timeout" || safe === "down") {
      dot.classList.add("status-dot-error");
    } else if (safe === "testing") {
      dot.classList.add("status-dot-testing");
    } else {
      dot.classList.add("status-dot-unknown");
    }
    wrap.appendChild(dot);
    wrap.appendChild(document.createTextNode(safe));
    return wrap;
  }

  function createCopyButton(getValue, label) {
    const btn = el("button", "btn-copy", "Copy");
    btn.type = "button";
    btn.setAttribute("aria-label", label || "Copy value");
    let resetTimer = null;

    btn.addEventListener("click", async () => {
      const raw = typeof getValue === "function" ? getValue() : getValue;
      const text = raw === null || raw === undefined ? "" : String(raw).trim();
      if (!text || text === "—" || text === "Disabled" || text === "Unavailable") return;

      let copied = false;
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        try {
          await navigator.clipboard.writeText(text);
          copied = true;
        } catch (_err) {
          copied = false;
        }
      }
      if (!copied) {
        const temp = document.createElement("textarea");
        temp.value = text;
        temp.setAttribute("readonly", "");
        temp.style.position = "fixed";
        temp.style.left = "-9999px";
        document.body.appendChild(temp);
        temp.select();
        try {
          copied = document.execCommand("copy");
        } catch (_err) {
          copied = false;
        }
        document.body.removeChild(temp);
      }

      if (copied) {
        btn.textContent = "Copied";
        btn.classList.add("is-copied");
        clearTimeout(resetTimer);
        resetTimer = setTimeout(() => {
          btn.textContent = "Copy";
          btn.classList.remove("is-copied");
        }, 1400);
      }
    });
    return btn;
  }

  function getSavedDefault(key, fallback) {
    try {
      const value = window.localStorage.getItem(key);
      if (value && value.trim()) return value.trim();
    } catch (_err) {
      // Ignore storage access errors in restricted privacy modes.
    }
    return fallback;
  }

  function initTargetDefaults(inputEl, storageKey, saveBtn) {
    if (!inputEl) return;
    const params = new URLSearchParams(window.location.search);
    const queryTarget = params.get("target");
    if (queryTarget && queryTarget.trim()) {
      inputEl.value = queryTarget.trim();
    } else {
      const saved = getSavedDefault(storageKey, "");
      if (saved) inputEl.value = saved;
    }

    if (saveBtn) {
      let timer = null;
      saveBtn.addEventListener("click", () => {
        const val = inputEl.value.trim();
        if (!val) return;
        try {
          window.localStorage.setItem(storageKey, val);
        } catch (_err) {
          return;
        }
        saveBtn.textContent = "Saved";
        saveBtn.classList.add("is-copied");
        clearTimeout(timer);
        timer = setTimeout(() => {
          saveBtn.textContent = "Save default";
          saveBtn.classList.remove("is-copied");
        }, 1400);
      });
    }
  }

  function setButtonLoading(btn, isLoading, loadingLabel, idleLabel) {
    if (!btn) return;
    btn.disabled = isLoading;
    btn.setAttribute("aria-busy", isLoading ? "true" : "false");
    if (loadingLabel && idleLabel) {
      btn.textContent = isLoading ? loadingLabel : idleLabel;
    }
  }

  async function apiRequest(url, options) {
    const opts = Object.assign(
      {
        headers: { Accept: "application/json" },
      },
      options || {}
    );
    if (opts.body && typeof opts.body === "object") {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }

    let response;
    try {
      response = await fetch(url, opts);
    } catch (_networkErr) {
      return {
        ok: false,
        data: null,
        error: "Unable to reach the local NEXUS backend service.",
        httpStatus: 0,
      };
    }

    let payload = null;
    try {
      payload = await response.json();
    } catch (_parseErr) {
      return {
        ok: false,
        data: null,
        error: `Unexpected non-JSON response (HTTP ${response.status}).`,
        httpStatus: response.status,
      };
    }

    return {
      ok: Boolean(payload && payload.ok),
      data: payload ? payload.data : null,
      error: payload ? payload.error : "Request failed.",
      httpStatus: response.status,
    };
  }

  async function withLock(key, fn) {
    if (inFlightKeys.has(key)) {
      return null;
    }
    inFlightKeys.add(key);
    try {
      return await fn();
    } finally {
      inFlightKeys.delete(key);
    }
  }

  function initDrawer() {
    const openBtn = document.getElementById("mobile-menu-btn");
    const closeBtn = document.getElementById("sidebar-close-btn");
    const backdrop = document.getElementById("sidebar-backdrop");
    const sidebar = document.getElementById("sidebar");

    function closeNav() {
      document.body.classList.remove("nav-open");
      if (openBtn) openBtn.setAttribute("aria-expanded", "false");
    }

    function openNav() {
      document.body.classList.add("nav-open");
      if (openBtn) openBtn.setAttribute("aria-expanded", "true");
      if (closeBtn) closeBtn.focus();
    }

    if (openBtn) {
      openBtn.addEventListener("click", () => {
        if (document.body.classList.contains("nav-open")) {
          closeNav();
        } else {
          openNav();
        }
      });
    }
    if (closeBtn) closeBtn.addEventListener("click", closeNav);
    if (backdrop) backdrop.addEventListener("click", closeNav);
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && document.body.classList.contains("nav-open")) {
        closeNav();
        if (openBtn) openBtn.focus();
      }
    });

    if (sidebar) {
      sidebar.querySelectorAll("a").forEach((link) => {
        link.addEventListener("click", closeNav);
      });
    }
  }

  document.addEventListener("DOMContentLoaded", initDrawer);

  return {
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
    getSavedDefault,
    initTargetDefaults,
    setButtonLoading,
    apiRequest,
    withLock,
  };
})();
