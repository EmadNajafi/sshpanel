(() => {
  document.querySelectorAll("[data-open-dialog]").forEach((button) => {
    button.addEventListener("click", () => document.getElementById(button.dataset.openDialog).showModal());
  });
  document.querySelectorAll("[data-close-dialog]").forEach((button) => {
    button.addEventListener("click", () => button.closest("dialog").close());
  });
  document.querySelectorAll("dialog.account-dialog").forEach((dialog) => {
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) dialog.close();
    });
  });

  const searchForm = document.querySelector(".account-search");
  const searchInput = searchForm.querySelector("[name=q]");
  const clearSearch = searchForm.querySelector("[data-clear-search]");
  const searchCount = searchForm.querySelector("[data-search-count]");
  const accountRows = [...document.querySelectorAll("tr[data-account-username]")];
  accountRows.forEach((row) => {
    const toggle = row.querySelector("[data-mobile-account-toggle]");
    row.classList.add("mobile-accordion-ready", "mobile-collapsed");
    const updateToggle = () => {
      const expanded = !row.classList.contains("mobile-collapsed");
      toggle.setAttribute("aria-expanded", String(expanded));
      toggle.setAttribute("aria-label", `${expanded ? "Hide" : "Show"} details for ${row.dataset.accountUsername}`);
    };
    updateToggle();
    toggle.addEventListener("click", () => {
      row.classList.toggle("mobile-collapsed");
      updateToggle();
    });
  });
  const filterEmpty = document.querySelector("[data-filter-empty]");
  const listEmpty = document.querySelector("[data-account-list-empty] td");
  const selectAll = document.querySelector("[data-select-all]");
  const bulkForm = document.querySelector("[data-bulk-action-form]");
  const extendTrigger = bulkForm.querySelector("[data-bulk-extend-trigger]");
  const extendOptions = bulkForm.querySelector("[data-bulk-extend-options]");
  const overview = document.getElementById("account-overview-root");
  const requestedFilter = new URLSearchParams(window.location.search).get("status");
  let accountFilter = ["online", "inactive"].includes(requestedFilter) ? requestedFilter : "total";

  function closeExtendOptions() {
    extendOptions.hidden = true;
    extendTrigger.setAttribute("aria-expanded", "false");
  }

  function updateSelection() {
    const visible = accountRows.filter((row) => !row.hidden);
    const selected = accountRows.filter((row) => row.querySelector("[data-select-account]").checked);
    accountRows.forEach((row) => row.classList.toggle("is-selected", row.querySelector("[data-select-account]").checked));
    selectAll.disabled = visible.length === 0;
    selectAll.checked = visible.length > 0 && visible.every((row) => row.querySelector("[data-select-account]").checked);
    selectAll.indeterminate = !selectAll.checked && visible.some((row) => row.querySelector("[data-select-account]").checked);
    if (!selected.length) closeExtendOptions();
    bulkForm.hidden = selected.length === 0;
    bulkForm.querySelector("[data-selected-count]").textContent = `${selected.length} selected`;
  }

  function filterAccounts({ resetSelection = true } = {}) {
    const needle = searchInput.value.trim().toLocaleLowerCase();
    let matches = 0;
    accountRows.forEach((row) => {
      const matchesText = !needle || row.dataset.search.toLocaleLowerCase().includes(needle);
      const matchesCard = accountFilter === "total" || row.dataset[accountFilter] === "true";
      const match = matchesText && matchesCard;
      row.hidden = !match;
      if (match) matches += 1;
      if (resetSelection || !match) row.querySelector("[data-select-account]").checked = false;
    });
    if (resetSelection) closeExtendOptions();
    clearSearch.hidden = !needle && accountFilter === "total";
    searchCount.hidden = !needle && accountFilter === "total";
    searchCount.textContent = `${matches} matching users`;
    filterEmpty.hidden = (!needle && accountFilter === "total") || matches > 0 || accountRows.length === 0;
    filterEmpty.querySelector("td").textContent = needle ? "No users match this search." : "No users match this filter.";
    if (listEmpty) listEmpty.textContent = needle || accountFilter !== "total" ? "No users match this search." : "No accounts yet. Use the + New user button to create one.";
    const url = new URL(window.location.href);
    if (needle) url.searchParams.set("q", searchInput.value.trim());
    else url.searchParams.delete("q");
    if (accountFilter !== "total") url.searchParams.set("status", accountFilter);
    else url.searchParams.delete("status");
    window.history.replaceState(null, "", url);
    updateSelection();
  }

  overview?.addEventListener("click", (event) => {
    const card = event.target.closest("[data-summary-filter]");
    if (!card) return;
    accountFilter = card.dataset.summaryFilter;
    searchInput.value = "";
    window.dispatchEvent(new CustomEvent("sshvpn:account-filter-changed", { detail: { filter: accountFilter } }));
    filterAccounts();
    document.querySelector(".accounts-panel").scrollIntoView({ behavior: "smooth", block: "start" });
  });
  searchInput.addEventListener("input", () => filterAccounts());
  searchForm.addEventListener("submit", (event) => { event.preventDefault(); filterAccounts(); });
  clearSearch.addEventListener("click", (event) => {
    event.preventDefault();
    searchInput.value = "";
    accountFilter = "total";
    window.dispatchEvent(new CustomEvent("sshvpn:account-filter-changed", { detail: { filter: accountFilter } }));
    filterAccounts();
    searchInput.focus();
  });
  accountRows.forEach((row) => row.querySelector("[data-select-account]").addEventListener("change", updateSelection));
  selectAll.addEventListener("change", () => {
    accountRows.filter((row) => !row.hidden).forEach((row) => {
      row.querySelector("[data-select-account]").checked = selectAll.checked;
    });
    updateSelection();
  });
  bulkForm.querySelector("[data-clear-selection]").addEventListener("click", () => {
    accountRows.forEach((row) => { row.querySelector("[data-select-account]").checked = false; });
    closeExtendOptions();
    updateSelection();
  });
  extendTrigger.addEventListener("click", () => {
    extendOptions.hidden = !extendOptions.hidden;
    extendTrigger.setAttribute("aria-expanded", String(!extendOptions.hidden));
  });
  document.addEventListener("click", (event) => {
    if (!event.target.closest(".bulk-extend-group")) closeExtendOptions();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeExtendOptions();
  });
  bulkForm.addEventListener("submit", (event) => {
    const selected = accountRows.filter((row) => row.querySelector("[data-select-account]").checked);
    const action = event.submitter?.value || "";
    if (!selected.length || !action) {
      event.preventDefault();
      return;
    }
    if (action === "delete" && !window.panelConfirm(`Delete ${selected.length} selected users? This cannot be undone.`)) {
      event.preventDefault();
    }
  });
  filterAccounts();

  const reorderDialog = document.getElementById("reorder-account-dialog");
  document.querySelectorAll("[data-reorder-account]").forEach((button) => {
    button.addEventListener("click", () => {
      const form = reorderDialog.querySelector("[data-reorder-form]");
      const filters = new URLSearchParams(window.location.search);
      form.action = button.dataset.action;
      form.querySelector("[data-reorder-query]").value = filters.get("q") || "";
      form.querySelector("[data-reorder-status]").value = filters.get("status") || "";
      form.querySelector("[name=position]").value = button.dataset.position;
      reorderDialog.querySelector("[data-reorder-name]").textContent = button.dataset.username;
      reorderDialog.querySelector("[data-reorder-current]").textContent = button.dataset.position;
      reorderDialog.showModal();
    });
  });

  const editDialog = document.getElementById("edit-account-dialog");
  document.querySelectorAll("[data-edit-account]").forEach((button) => {
    button.addEventListener("click", () => {
      editDialog.querySelector("[data-edit-name]").textContent = button.dataset.username;
      editDialog.querySelector("[data-edit-expires]").textContent = button.dataset.expires;
      const form = editDialog.querySelector("[data-edit-form]");
      form.action = button.dataset.action;
      form.reset();
      form.elements.max_connections.value = button.dataset.connections || "0";
      form.elements.referral_code.value = button.dataset.referralCode;
      editDialog.showModal();
    });
  });

  const extendDialog = document.getElementById("extend-account-dialog");
  document.querySelectorAll("[data-extend-account]").forEach((button) => {
    button.addEventListener("click", () => {
      extendDialog.querySelector("[data-extend-name]").textContent = button.dataset.username;
      extendDialog.querySelector("[data-extend-form]").action = button.dataset.action;
      extendDialog.showModal();
    });
  });

  const feedback = document.querySelector("[data-action-feedback]");
  let feedbackTimer;
  function showFeedback(message, isError = false) {
    feedback.textContent = message;
    feedback.classList.toggle("is-error", isError);
    feedback.hidden = false;
    window.clearTimeout(feedbackTimer);
    feedbackTimer = window.setTimeout(() => { feedback.hidden = true; }, 4000);
  }

  async function copyText(value) {
    if (navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(value);
        return true;
      } catch (_error) {
        // HTTP panels use the selection based browser fallback below.
      }
    }
    // An open modal dialog makes the rest of the page inert, so a helper field
    // outside it cannot be selected and nothing would be copied.
    const openDialogs = [...document.querySelectorAll("dialog[open]")];
    const container = openDialogs[openDialogs.length - 1] || document.body;
    const previousFocus = document.activeElement;
    const textarea = document.createElement("textarea");
    textarea.value = value;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.top = "0";
    textarea.style.left = "0";
    textarea.style.opacity = "0";
    container.append(textarea);
    textarea.focus();
    textarea.select();
    textarea.setSelectionRange(0, value.length);
    let copied = false;
    try { copied = document.execCommand("copy"); } catch (_error) { /* show manual fallback */ }
    textarea.remove();
    previousFocus?.focus?.();
    return copied;
  }

  function formatPersianExpiry(isoValue) {
    if (!isoValue) return "نامحدود";
    const date = new Date(isoValue);
    if (Number.isNaN(date.getTime())) throw new Error("Expiry date is unavailable.");
    const formatter = new Intl.DateTimeFormat("fa-IR-u-ca-persian", {
      timeZone: "Asia/Tehran", year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", hourCycle: "h23",
    });
    const parts = Object.fromEntries(formatter.formatToParts(date).map(({ type, value }) => [type, value]));
    return `${parts.year}/${parts.month}/${parts.day} ${parts.hour}:${parts.minute} (تهران)`;
  }

  document.querySelectorAll("[data-copy-account]").forEach((button) => {
    button.addEventListener("click", async () => {
      const row = button.closest("[data-account-username]");
      button.disabled = true;
      try {
        const response = await fetch(button.dataset.passwordUrl, {
          credentials: "same-origin", headers: { Accept: "application/json" }, cache: "no-store",
        });
        if (!response.ok) throw new Error("Could not load the password.");
        const { password } = await response.json();
        if (password === null || password === undefined) throw new Error("Password unavailable. Set a new password first.");
        const t = window.panelT || ((value) => value);
        const details = [
          `${t("Host")}: ${document.querySelector("[data-ssh-host]")?.dataset.sshHost || window.location.hostname}`,
          `${t("SSH port")}: ${document.querySelector("[data-ssh-port]").dataset.sshPort}`,
          `${t("UDPGW port")}: ${document.querySelector("[data-udpgw-port]").dataset.udpgwPort}`,
          `${t("Username")}: ${row.dataset.accountUsername}`,
          `${t("Password")}: ${password}`,
          row.dataset.validDays ? `شروع اعتبار: اولین اتصال موفق (${row.dataset.validDays} روز)` :
            `تاریخ انقضا (شمسی): ${formatPersianExpiry(row.dataset.expiresAt)}`,
          `${t("Connection limit")}: ${button.dataset.connections || t("Unlimited")}`,
          `${t("Traffic limit")}: ${row.dataset.trafficDisplay || t("Unlimited")}`,
        ].join("\n");
        if (await copyText(details)) {
          showFeedback(`Connection details for ${row.dataset.accountUsername} copied.`);
        } else {
          const dialog = document.getElementById("copy-account-dialog");
          const field = dialog.querySelector("[data-copy-details]");
          field.value = details;
          dialog.showModal();
          field.focus();
          field.select();
          showFeedback("Select and copy the connection details.", true);
        }
      } catch (error) {
        showFeedback(error.message, true);
      } finally {
        button.disabled = false;
      }
    });
  });
  document.getElementById("copy-account-dialog").addEventListener("close", (event) => {
    event.target.querySelector("[data-copy-details]").value = "";
  });

  const npvDialog = document.getElementById("npv-dialog");
  if (npvDialog) {
    const npvLink = npvDialog.querySelector("[data-npv-link]");
    const npvQr = npvDialog.querySelector("[data-npv-qr]");
    const appNames = { npv_tunnel: "NPV Tunnel", rocket_tunnel: "Rocket Tunnel" };
    const appButtons = [...npvDialog.querySelectorAll("[data-client-app]")];
    let appLinks = {};
    let selectedApp = "npv_tunnel";
    const showApp = (app) => {
      const entry = appLinks[app];
      if (!entry) return;
      selectedApp = app;
      appButtons.forEach((item) => {
        const active = item.dataset.clientApp === app;
        item.classList.toggle("is-active", active);
        item.setAttribute("aria-selected", String(active));
      });
      npvLink.value = entry.link;
      // The QR SVG is generated by the panel server from the link only.
      npvQr.innerHTML = entry.qr_svg || "";
      npvQr.hidden = !entry.qr_svg;
    };
    appButtons.forEach((item) => item.addEventListener("click", () => {
      showApp(item.dataset.clientApp);
      npvLink.focus();
      npvLink.select();
    }));
    document.querySelectorAll("[data-npv-account]").forEach((button) => {
      button.addEventListener("click", async () => {
        const row = button.closest("[data-account-username]");
        const t = window.panelT || ((value) => value);
        button.disabled = true;
        try {
          const response = await fetch(button.dataset.npvUrl, {
            credentials: "same-origin", headers: { Accept: "application/json" }, cache: "no-store",
          });
          const data = await response.json().catch(() => ({}));
          if (!response.ok) throw new Error(data.error || "Could not load the app import links.");
          npvDialog.querySelector("[data-npv-name]").textContent = row.dataset.accountUsername;
          appLinks = data.apps || { npv_tunnel: { link: data.link, qr_svg: data.qr_svg } };
          showApp(appLinks[selectedApp] ? selectedApp : "npv_tunnel");
          npvDialog.querySelector("[data-npv-target]").textContent =
            `${data.host}:${data.ssh_port} · UDPGW ${data.udpgw_port}`;
          npvDialog.showModal();
          npvLink.focus();
          npvLink.select();
        } catch (error) {
          showFeedback(t(error.message), true);
        } finally {
          button.disabled = false;
        }
      });
    });
    npvDialog.querySelector("[data-npv-copy]").addEventListener("click", async () => {
      if (await copyText(npvLink.value)) {
        showFeedback(`${appNames[selectedApp]} link for ${npvDialog.querySelector("[data-npv-name]").textContent} copied.`);
        npvDialog.close();
      } else {
        npvLink.focus();
        npvLink.select();
        showFeedback("Select and copy the link manually.", true);
      }
    });
    npvDialog.addEventListener("close", () => {
      npvLink.value = "";
      npvQr.innerHTML = "";
      appLinks = {};
    });
  }

  const usagePanel = document.querySelector("[data-usage-url]");
  if (!usagePanel) return;
  let usageLoading = false;
  async function refreshUsage() {
    if (usageLoading || document.hidden) return;
    usageLoading = true;
    try {
      const response = await fetch(usagePanel.dataset.usageUrl, {
        credentials: "same-origin", headers: { Accept: "application/json" }, cache: "no-store",
      });
      if (!response.ok) return;
      const payload = await response.json();
      if (payload.summary) window.dispatchEvent(new CustomEvent("sshvpn:account-summary", { detail: payload.summary }));
      if (payload.activated?.some((username) => [...usagePanel.querySelectorAll("[data-account-username]")]
        .some((row) => row.dataset.accountUsername === username && row.dataset.validDays))) {
        window.location.reload();
        return;
      }
      if (!payload.available) return;
      usagePanel.querySelectorAll("[data-account-username]").forEach((row) => {
        const usage = payload.accounts[row.dataset.accountUsername];
        row.dataset.online = usage?.connections > 0 ? "true" : "false";
        row.dataset.inactive = (row.dataset.enabled !== "true" ||
          (row.dataset.expiresAt && new Date(row.dataset.expiresAt) <= new Date()) ||
          (usage && row.dataset.trafficLimit && usage.total_bytes >= Number(row.dataset.trafficLimit))) ? "true" : "false";
        const onlineCell = row.querySelector("[data-online-status]");
        const usageCell = row.querySelector("[data-usage-cell]");
        const nameButton = row.querySelector(".account-name-button");
        if (!usage) {
          onlineCell.textContent = "—";
          usageCell.textContent = "Unavailable";
          nameButton.disabled = true;
          return;
        }
        const isOnline = usage.connections > 0;
        const status = document.createElement(isOnline ? "button" : "span");
        status.className = `state ${isOnline ? "state-active online-trigger" : "state-disabled"}`;
        if (isOnline) {
          status.type = "button";
          status.dataset.sessionTrigger = "";
        }
        status.textContent = usage.connections > 0 ? `${usage.connections} online` : "Offline";
        onlineCell.replaceChildren(status);
        nameButton.disabled = !isOnline;
        const total = document.createElement("strong");
        total.className = "usage-total";
        total.dir = "ltr";
        total.textContent = row.dataset.trafficDisplay ? `${usage.total} / ${row.dataset.trafficDisplay}` : usage.total;
        const detail = document.createElement("small");
        detail.className = "table-subtext";
        detail.dir = "ltr";
        detail.textContent = `↑ ${usage.upload} · ↓ ${usage.download}`;
        usageCell.replaceChildren(total, detail);
        if (row.dataset.trafficLimit && row.dataset.enabled === "true" &&
            (!row.dataset.expiresAt || new Date(row.dataset.expiresAt) > new Date())) {
          const exhausted = usage.total_bytes >= Number(row.dataset.trafficLimit);
          const state = document.createElement("span");
          state.className = `state ${exhausted ? "state-expired" : row.dataset.validDays ? "state-disabled" : "state-active"}`;
          state.textContent = exhausted ? "Traffic exhausted" : row.dataset.validDays ? "Awaiting first connection" : "Active";
          row.querySelector("[data-account-state]").replaceChildren(state);
        }
      });
      filterAccounts({ resetSelection: false });
    } catch (_error) {
      // Keep the previous readings if a refresh fails.
    } finally {
      usageLoading = false;
    }
  }
  refreshUsage();
  window.setInterval(refreshUsage, 15000);  // Skipped while the tab is hidden.
  // Catch up as soon as a background tab is shown again.
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refreshUsage(); });

  const sessionsDialog = document.getElementById("sessions-dialog");
  usagePanel.addEventListener("click", async (event) => {
    const trigger = event.target.closest("[data-session-trigger]");
    if (!trigger || trigger.disabled) return;
    const row = trigger.closest("[data-account-username]");
    if (!row) return;
    const username = row.dataset.accountUsername;
    const ispUrl = row.dataset.ispUrl;
    const list = sessionsDialog.querySelector("[data-sessions-list]");
    sessionsDialog.querySelector("[data-sessions-name]").textContent = username;
    list.replaceChildren();
    const message = document.createElement("li");
    message.textContent = "Loading active connections…";
    list.append(message);
    sessionsDialog.showModal();
    try {
      const response = await fetch(usagePanel.dataset.usageUrl, {
        credentials: "same-origin", headers: { Accept: "application/json" }, cache: "no-store",
      });
      if (!response.ok) throw new Error("Request failed");
      const payload = await response.json();
      if (!payload.available) throw new Error("Usage unavailable");
      const ips = payload.accounts?.[username]?.ips ?? [];
      list.replaceChildren();
      if (!ips.length) {
        const empty = document.createElement("li");
        empty.textContent = "No active connections now.";
        list.append(empty);
      } else {
        ips.forEach((ip, index) => {
          const item = document.createElement("li");
          const details = document.createElement("div");
          details.className = "session-details";
          const label = document.createElement("span");
          label.textContent = `Connection ${index + 1}`;
          const address = document.createElement("code");
          address.textContent = ip ?? "IP unavailable — reconnect needed";
          const isp = document.createElement("small");
          isp.className = "session-isp";
          const ispLabel = document.createElement("span");
          ispLabel.textContent = "ISP:";
          const ispValue = document.createElement("bdi");
          ispValue.dataset.ispValue = "";
          ispValue.textContent = window.panelT?.(ip ? "Loading…" : "Unavailable") ?? (ip ? "Loading…" : "Unavailable");
          isp.append(ispLabel, " ", ispValue);
          details.append(label, address);
          item.append(details, isp);
          list.append(item);
          if (ip && ispUrl) {
            const url = new URL(ispUrl, window.location.href);
            url.searchParams.set("ip", ip);
            fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" }, cache: "no-store" })
              .then((response) => {
                if (!response.ok) throw new Error("ISP lookup failed");
                return response.json();
              })
              .then((result) => {
                if (isp.isConnected && result.ip === ip) ispValue.textContent = result.isp || (window.panelT?.("Unavailable") ?? "Unavailable");
              })
              .catch(() => {
                if (isp.isConnected) ispValue.textContent = window.panelT?.("Unavailable") ?? "Unavailable";
              });
          }
        });
      }
    } catch (_error) {
      list.replaceChildren();
      const error = document.createElement("li");
      error.textContent = "Could not load active IP addresses.";
      list.append(error);
    }
  });
})();
