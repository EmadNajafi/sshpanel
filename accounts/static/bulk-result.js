(() => {
  const panel = document.querySelector("[data-bulk-result]");
  if (!panel) return;
  const rows = [...panel.querySelectorAll("[data-bulk-row]")].map((row) => ({
    username: row.querySelector("[data-username]").textContent,
    password: row.querySelector("[data-password]").textContent,
    referralText: row.querySelector("[data-referral]").textContent,
    expiry: row.querySelector("[data-expiry]").textContent.trim(),
    npvLink: row.querySelector("[data-npv-link]")?.dataset.npvLink || "",
    rocketLink: row.querySelector("[data-rocket-link]")?.dataset.rocketLink || "",
  }));
  const host = panel.dataset.host;
  const port = panel.dataset.port;
  const udpgwPort = panel.dataset.udpgwPort;
  const connections = panel.dataset.connections === "0" ? (window.panelT || ((value) => value))("Unlimited") : panel.dataset.connections;
  const traffic = panel.dataset.traffic;
  const t = window.panelT || ((value) => value);
  const details = rows.map((row) =>
    `${t("Host")}: ${host}\n${t("SSH port")}: ${port}\n${t("UDPGW port")}: ${udpgwPort}\n${t("Username")}: ${row.username}\n${t("Password")}: ${row.password}\n${t("Expiry")}: ${row.expiry}\n${t("Connection limit")}: ${connections}\n${t("Traffic limit")}: ${traffic}\n${t("Referral text")}: ${row.referralText}` +
    (row.npvLink ? `\nNPV Tunnel: ${row.npvLink}` : "") +
    (row.rocketLink ? `\nRocket Tunnel: ${row.rocketLink}` : "")
  ).join("\n\n");
  async function copy(value) {
    try {
      await navigator.clipboard.writeText(value);
      return true;
    } catch (_error) {
      const field = document.createElement("textarea");
      field.value = value;
      field.style.position = "fixed";
      field.style.opacity = "0";
      document.body.append(field);
      field.select();
      try { return document.execCommand("copy"); } catch (__error) { return false; } finally { field.remove(); }
    }
  }
  panel.querySelector("[data-bulk-copy]").addEventListener("click", () => copy(details));
  panel.querySelectorAll("[data-npv-copy-row], [data-rocket-copy-row]").forEach((button) => {
    button.addEventListener("click", async () => {
      const label = button.textContent;
      const link = button.dataset.npvLink ?? button.dataset.rocketLink;
      button.textContent = t(await copy(link) ? "Copied" : "Select and copy manually");
      setTimeout(() => { button.textContent = label; }, 2000);
    });
  });
  const csv = (value) => `"${String(value).replaceAll('"', '""')}"`;
  panel.querySelector("[data-bulk-download]").addEventListener("click", () => {
    const lines = [["host", "ssh_port", "username", "password", "expiry", "connection_limit", "traffic_limit", "referral_text", "npv_link", "rocket_link"],
      ...rows.map((row) => [host, port, row.username, row.password, row.expiry, connections, traffic, row.referralText, row.npvLink, row.rocketLink])];
    const content = "\uFEFF" + lines.map((values) => values.map(csv).join(",")).join("\r\n");
    const url = URL.createObjectURL(new Blob([content], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "sshpanel-bulk-users.csv";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  });
})();
