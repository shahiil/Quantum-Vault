function updateButton() {
  return btn("updates", "Check for updates", "topaction");
}
async function updateDialog(install = false) {
  if (busy) return;
  if (!install)
    show(
      "Software updates",
      '<h3 id="installed">QuantumVault</h3><p role="status" id="updateStatus">Checking for updates…</p><div id="updateAction"></div>',
    );
  const status = $("#updateStatus");
  if (!status) return;
  busy = true;
  try {
    if (install) {
      $("#updateAction").replaceChildren();
      status.textContent = "Preparing the update…";
    }
    const result = await request(install ? "installUpdate" : "checkUpdate");
    if (!status.isConnected) return;
    $("#installed").textContent = "QuantumVault " + (result.current || "");
    if (result.error) {
      status.textContent = result.error;
      $("#updateAction").innerHTML = btn("updates", "Retry", "outline");
      return;
    }
    if (result.starting) {
      status.textContent = "Restarting QuantumVault…";
      return;
    }
    status.textContent = !result.channel
      ? "This private build has no update source on this PC."
      : result.next
        ? "Version " +
          result.next +
          " is available via " +
          result.channel +
          " (" +
          Math.ceil(result.size / 1048576) +
          " MB). Updating will sign you out and restart QuantumVault."
        : "You’re up to date on the " + result.channel + ".";
    if (result.next)
      $("#updateAction").innerHTML = btn(
        "installUpdate",
        "Update & restart",
        "primary",
      );
  } catch {
    status.textContent = "Update unavailable. Try again later.";
  } finally {
    busy = false;
    if (lateLock) signOut();
  }
}
window.vault.onUpdateProgress((percent) => {
  const status = $("#updateStatus");
  if (status) status.textContent = "Preparing update · " + percent + "%";
});
