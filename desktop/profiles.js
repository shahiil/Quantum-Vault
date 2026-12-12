let lockTimer,
  loginInfo,
  lateLock = false;
function themeButton() {
  const light = document.body.classList.contains("light");
  return btn(
    "theme",
    icon(light ? "moon" : "sun", 20) + (light ? " Dark" : " Light"),
    "topaction",
  );
}
function setTheme(light) {
  document.body.classList.toggle("light", light);
  localStorage.setItem("appearance", light ? "light" : "dark");
}
function lockScreen(info, signup = info.first) {
  loginInfo = info;
  clearTimeout(lockTimer);
  close();
  S = null;
  activeKey = search = filter = operation = "";
  days = 30;
  selected.clear();
  $("#toast").replaceChildren();
  $("#toast").classList.remove("visible");
  for (const selector of ["main", "#links", "#rail", "#status"])
    $(selector).replaceChildren();
  document.body.classList.add("locked");
  $("#top").innerHTML = updateButton() + themeButton();
  $("#gate").innerHTML = `<div class="authwrap">
  <section class="authart corners"><div class="orb">${lattice()}</div>
  <div><small>LOCAL VAULT &nbsp; // &nbsp; ML-KEM-768</small><h1>Quantum<span>Vault</span></h1>
  <p>Encrypted files and keys stay on this computer.</p></div></section>
  <form class="panel access">
  <div class="tabs">${btn("signin", "Log in", signup ? "" : "on")}${btn("signup", "Sign up", signup ? "on" : "")}</div>
  <h1>${signup ? "Create account" : "Welcome back"}</h1>
  <p>${signup ? (info.first && info.legacy ? "Your first account will use the existing vault on this PC." : "Create a local account on this PC. No email required.") : "Log in to open your local vault."}</p>
  ${field("Username", "username")}
  ${pass("password", signup ? "Password · 12+ characters" : "Password")}
  ${signup ? pass("confirm", "Confirm password") : ""}
  <p class="autherror" role="alert"></p>
  <button class="primary" type="submit">${signup ? "Create account" : "Log in"} ${icon("arrow-right", 21)}</button>
  <small>${signup ? "Keep your password safe. There is no online reset." : "Your file key passphrases are separate."}</small>
  </form></div>`;
  const form = $(".access");
  form.elements.username.focus();
  form.onsubmit = async (e) => {
    e.preventDefault();
    if (busy) return;
    const data = Object.fromEntries(new FormData(form));
    if (signup && data.password !== data.confirm) {
      $(".autherror").textContent = "Passwords do not match.";
      return;
    }
    data.light = document.body.classList.contains("light");
    await run(signup ? "signup" : "login", data, 0);
  };
}
function refreshLock() {
  clearTimeout(lockTimer);
  if (S?.prefs.timeout) lockTimer = setTimeout(signOut, 300000);
}
function signOut() {
  if (!S) return;
  if (busy) {
    lateLock = true;
    document.body.classList.add("shielded");
    close();
    return;
  }
  lateLock = false;
  lockScreen({ first: false });
  document.body.classList.remove("shielded");
  run("logout");
}
for (const event of ["pointerdown", "keydown", "wheel", "pointermove"])
  window.addEventListener(event, refreshLock, { passive: true });
window.vault.onLock(signOut);
function profile() {
  return (
    hero("Local account", "This computer only", true) +
    `<section class="panel profile">
  <div class="identity">${icon("user-round", 38)}<div><small>Signed in as</small><h2>${esc(S.username)}</h2></div>${btn("logout", "Sign out", "outline")}</div>
  <div class="setting"><div><h3>Login password</h3><p>Changing this leaves file key passphrases unchanged.</p></div>${btn("password", "Change password", "outline")}</div>
  <div class="setting"><div><h3>Appearance</h3><p>${S.prefs.light ? "Light" : "Dark"} mode is saved for this account.</p></div>${themeButton()}</div>
  <div class="setting"><div><h3>Automatic lock</h3><p>Sign out after five minutes without activity.</p></div>${btn("toggle", (S.prefs.timeout ? "On" : "Off") + `<b class="${S.prefs.timeout ? "enabled" : ""}"></b>`, "switch", "timeout")}</div>
  <div class="setting"><div><h3>Vault location</h3><p title="${esc(S.prefs.root)}">${esc(S.prefs.root)}</p></div>${btn("path", "Open another", "outline")}</div></section>`
  );
}
function toolsPage() {
  const r = S.details;
  const findings = r
    ? ["missing_packages", "corrupt_packages", "orphan_packages"]
        .map(
          (k) =>
            `<div class="finding"><h3>${k.split("_")[0]}</h3><h2>${r[k].length}</h2></div>`,
        )
        .join("")
    : "";
  return (
    hero("Vault tools", "Storage & diagnostics", true) +
    `<div class="toolgrid scroller">
 ${[
   [
     "chunkImport",
     "folder-closed",
     "Streaming import",
     "Encrypt in chunks to limit memory use.",
   ],
   [
     "multiImport",
     "users",
     "Multi-recipient",
     "Protect one file with up to 32 local keys.",
   ],
   [
     "report",
     "shield-check",
     "Integrity report",
     r
       ? r.checked_packages + " packages checked. View results."
       : "Scan packages and the audit chain.",
   ],
   [
     "demo",
     "waypoints",
     "Engine self-test",
     "Run a temporary encrypt and retrieve cycle.",
   ],
 ]
   .map(([a, i, t, h]) =>
     btn(a, icon(i, 30) + `<h3>${t}</h3><p>${h}</p>`, "cut"),
   )
   .join("")}
 <section class="panel results"><h3>Last integrity scan ${btn("report", r ? "View details" : "Run scan", "tag teal")}</h3>
 ${r ? `<div class="findings">${findings}</div>` : "<p>Run a scan to locate missing, unreadable or untracked packages.</p>"}
 <h3>Engine self-test ${S.demo ? btn("demoDetails", "View results", "tag teal") : ""}</h3>
 <p>${S.demo ? (S.demo.ok ? "Passed. The retrieved sample matched the original." : "Failed. Review the results.") : "Uses temporary data in a separate vault. Your files are unchanged."}</p></section></div>`
  );
}
function showReport() {
  const r = S.details;
  show(
    "Integrity report",
    `<h2>${r.checked_packages} packages checked</h2><p>Package structure and metadata only. Retrieve a file to authenticate its contents.</p>` +
      Object.entries(S.checks)
        .map(
          ([k, v]) =>
            `<p>${esc(k)} <em class="${v ? "" : "red"}">${v ? "PASS" : "FAIL"}</em></p>`,
        )
        .join("") +
      ["missing_packages", "corrupt_packages", "orphan_packages"]
        .map((k) =>
          r[k]
            .map(
              (id) =>
                `<p>${k.split("_")[0]} · ${esc(id)}<br>${esc(S.files.find((f) => f.package_id === id)?.original_name)}</p>`,
            )
            .join(""),
        )
        .join("") +
      btn("scan", "Run again", "primary wide"),
  );
}
function showDemo() {
  show(
    "Engine self-test",
    `<h2>${S.demo.ok ? "Test passed" : "Test failed"}</h2>` +
      S.demo.lines.map((line) => `<p>${esc(line)}</p>`).join("") +
      btn("demo", "Run again", "primary wide"),
  );
}
async function profileAction(a) {
  switch (a) {
    case "theme":
      if (S) await run("settings", { light: !S.prefs.light });
      else {
        setTheme(!document.body.classList.contains("light"));
        $("#top").innerHTML = updateButton() + themeButton();
      }
      break;
    case "signup":
    case "signin":
      lockScreen(loginInfo, a === "signup");
      break;
    case "logout":
      signOut();
      break;
    case "password":
      show(
        "Change login password",
        pass("old", "Current password") +
          pass("password", "New password · 12+ characters") +
          pass("confirm", "Confirm new password"),
        "password",
        "Save password",
      );
      break;
    case "report":
    case "scan":
      if (!S.details || a === "scan") {
        close();
        await run("verify", {}, 6);
      }
      if (S?.details) showReport();
      break;
    case "demo":
    case "demoDetails":
      if (a === "demo") {
        close();
        await run("demo", {}, 6);
      }
      if (S?.demo) showDemo();
      break;
    case "chunkImport":
    case "multiImport":
      if (a === "multiImport" && available().length < 2) {
        go(2);
        toast(
          "Generate at least two active keys to use multi-recipient encryption.",
        );
        return;
      }
      importFile();
      if ($("#drop")) {
        $("#form").dataset.mode = a;
        const control =
          $("#form").elements[a === "chunkImport" ? "chunk" : "multi"];
        control.checked = true;
        updateModes();
      }
      break;
  }
}
setTheme(localStorage.getItem("appearance") === "light");
request("defaults").then((d) => {
  defaults = d;
  run("state");
});
