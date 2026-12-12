const $ = (s) => document.querySelector(s),
  $$ = (s) => [...document.querySelectorAll(s)],
  request = window.vault.request;
const pages = [
  "Overview",
  "Vault Files",
  "Keys & Access",
  "Security Center",
  "Audit Events",
  "Settings",
  "Vault Tools",
];
const icons = [
  "layout-grid",
  "folder-closed",
  "key-round",
  "shield-check",
  "scroll-text",
  "settings",
  "panels-top-left",
];
const formats = {
  standard: "Standard",
  chunked: "Chunked",
  multi: "Multi-recipient",
};
let S,
  defaults,
  page = 0,
  filter = "",
  search = "",
  days = 30,
  operation = "",
  selected = new Set(),
  activeKey = "",
  timer,
  busy = false,
  notice,
  chosen;
const esc = (s) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const icon = (s, size = 24) =>
  `<i aria-hidden="true" style="width:${size}px;height:${size}px;mask-image:url(assets/${s}.svg)"></i>`;
const btn = (a, t, c = "", v = "") =>
  `<button type="button" class="${c}" data-act="${a}" data-v="${esc(v)}">${t}</button>`;
const size = (b) => {
  if (b == null) return "—";
  let i = Math.min(4, Math.floor(Math.log(Math.max(1, b)) / Math.log(1024)));
  return +(b / 1024 ** i).toFixed(1) + " " + ["B", "KB", "MB", "GB", "TB"][i];
};
function ago(t) {
  let v = (Date.now() - new Date(t)) / 60000;
  return v < 1
    ? "Just now"
    : v < 60
      ? Math.floor(v) + " min ago"
      : v < 1440
        ? Math.floor(v / 60) + " h ago"
        : Math.floor(v / 1440) + " d ago";
}
const short = (s) => (s ? esc(s.slice(0, 5) + "…" + s.slice(-4)) : "—");
const pairs = () => Object.entries(S.keys);
const available = () => pairs().filter(([, v]) => v.status == "active");
const options = (arr, current) =>
  arr
    .map((t) => `<option ${current === t ? "selected" : ""}>${esc(t)}</option>`)
    .join("");
const allOK = () =>
  S.chain && S.checks && Object.values(S.checks).every(Boolean);
const status = () =>
  !S.chain
    ? "Chain error"
    : !S.checks
      ? "Unchecked"
      : allOK()
        ? "Verified"
        : "Review";
const art = `<div class="telemetry"><span>0x31　　　　　　　　　 01</span><small>DATA　　　 NAME</small></div>`;
const hero = (title, sub, compact = false, extra = "") =>
  `<div class="hero ${compact ? "compact" : ""}"><div><h1>${title}</h1>${sub}</div>${extra || art}</div>`;
const welcome = (title = "") =>
  hero(
    title ||
      `Good ${new Date().getHours() < 12 ? "morning" : new Date().getHours() < 18 ? "afternoon" : "evening"}, ${esc(S.username)}`,
    `System state: <em>${status()}</em>`,
  );
const searchbox = () =>
  `<label class="search">${icon("search", 19)}<input type="search" id="query" placeholder="Search" value="${esc(search)}" aria-label="Search"></label>`;
const empty = (title, hint, action = "") =>
  `<div class="empty"><div>${icon("folder-lock", 46)}</div><h2>${title}</h2><p>${hint}</p>${action}</div>`;
function ledger() {
  return `<div class="panel ledger"><h3>Audit ledger ${btn("nav", "•••", "dots", 4)}</h3><small>Recent activity</small><div class="log">${
    S.events
      .slice(0, 40)
      .map((e, i) => {
        let name =
          S.files.find((f) => f.package_id === e.package_id)?.original_name ||
          e.key_id ||
          e.result;
        return `<button data-act="event" data-v="${i}" class="${e.result === "failure" ? "failed" : ""}"><div><strong>${esc(e.operation.toUpperCase())} · ${esc(name)}</strong><span>#${esc(e.event_id.slice(0, 6))}</span></div><div>${ago(e.timestamp)}<b></b></div></button>`;
      })
      .join("") || "<p>Vault operations will appear here.</p>"
  }</div></div>`;
}
function lattice() {
  const pts = [
    [100, 12],
    [22, 56],
    [178, 56],
    [100, 54],
    [59, 79],
    [141, 79],
    [59, 126],
    [141, 126],
    [22, 147],
    [178, 147],
    [100, 151],
    [100, 192],
  ];
  return `<svg class="lattice" viewBox="0 0 200 204"><defs><linearGradient id="beam" x2="0" y2="1"><stop stop-color="#5ceae9"/><stop offset=".38" stop-color="#a28bf5"/><stop offset=".8" stop-color="#61e4e6"/></linearGradient></defs><g stroke="url(#beam)" fill="none">${[
    [
      0, 1, 2, 0, 4, 5, 0, 6, 7, 0, 11, 8, 9, 11, 6, 2, 9, 4, 8, 5, 11, 7, 1, 8,
      3, 9,
    ],
    [1, 4, 6, 8, 10, 9, 7, 5, 2, 10, 1],
    [4, 3, 5, 6, 10, 7, 4],
  ]
    .map(
      (p) => `<polyline points="${p.map((i) => pts[i].join(",")).join(" ")}"/>`,
    )
    .join(
      "",
    )}</g>${pts.map(([x, y], i) => `<circle cx="${x}" cy="${y}" r="4.5" stroke="${[1, 2, 9].includes(i) ? "#a07aff" : "#60eff1"}" fill="#163145" style="animation-delay:-${i * 0.26}s"/>`).join("")}</svg>`;
}
function keyRail() {
  return `<div class="panel controls"><h3>Key lifecycle<br>controls</h3>${[
    ["keygen", "Generate new key"],
    ["backup", "Backup key"],
    ["restore", "Restore key"],
    ["rotate", "Rotate key"],
  ]
    .map(([a, t]) => btn(a, t, "outline"))
    .join(
      "",
    )}</div><div class="panel diagnostics"><h3>Lattice diagnostics</h3><div class="corners">${lattice()}</div></div>`;
}
function chips() {
  return `<div class="chips">${["ML-KEM-768", "AES-256-GCM", "HKDF-SHA-256"].map((t) => `<div><span>${t}</span><u></u><b></b><u></u></div>`).join("")}</div>`;
}
function overview() {
  let count = available().length;
  return (
    welcome() +
    `<div class="metrics">${[
      ["Vault files", S.files.length, "folder-closed", 1],
      ["Active keys", count, "key-round", 2],
      ["Vault status", status(), "shield-check", 3],
    ]
      .map(([t, n, i, p]) =>
        btn(
          "nav",
          `${icon(i, 32)}<h1>${n}</h1>${t}<div class="meter"></div>`,
          "cut",
          p,
        ),
      )
      .join("")}</div>
<div class="lower"><div class="panel quick"><h3>Quick actions</h3>${btn("import", "Import file", "primary")}${btn("retrieve", "Retrieve file", "outline")}${btn("keygen", "Generate new key", "outline")}${btn("verify", "Run security check", "outline")}</div>
<div class="panel engine"><h3>Cipher engine <em>Online</em></h3>${chips()}<p>${!count ? "Generate a key to encrypt your first file. Keep its passphrase and a key backup safe." : S.files.length ? size(S.files.reduce((a, b) => a + b.size_bytes, 0)) + " protected across " + S.files.length + " files." : "Choose Import file to store an encrypted copy."}</p></div></div>`
  );
}
function files() {
  return (
    hero(
      "Vault files",
      "Secure repository",
      true,
      btn("import", "Import file", "primary"),
    ) +
    `<div class="toolbar">${searchbox()}<span id="filters"></span></div><div class="filepanel panel"><div class="filehead row"><input aria-label="Select visible" type="checkbox" id="all"><span>File name</span><span>Size</span><span>Key ID</span><span>Format</span><span>Date added</span><span>Action</span></div><div class="scroller" id="list"></div></div>`
  );
}
function filtered() {
  return S.files.filter(
    (f) =>
      (!filter || filter === f.storage_format) &&
      [f.original_name, f.key_id, f.package_id]
        .join(" ")
        .toLowerCase()
        .includes(search.toLowerCase()),
  );
}
function paintFiles() {
  let rows = filtered();
  document.querySelector("main").classList.add("fileview");
  $("#filters").innerHTML = selected.size
    ? btn("clear", "Clear", "tag") +
      btn("remove", "Delete (" + selected.size + ")", "tag red")
    : "Filter " +
      `<select id="format" aria-label="File format" class="tag"><option value="">All formats</option>${Object.entries(
        formats,
      )
        .map(
          ([k, v]) =>
            `<option value="${k}" ${filter === k ? "selected" : ""}>${v}</option>`,
        )
        .join("")}</select>` +
      btn("multi", "Multi-recipient", "tag teal");
  $("#all").checked =
    rows.length > 0 && rows.every((f) => selected.has(f.package_id));
  $("#list").innerHTML =
    rows
      .map(
        (f) =>
          `<div class="row entry ${selected.has(f.package_id) ? "selected" : ""}"><input type="checkbox" value="${esc(f.package_id)}" aria-label="Select ${esc(f.original_name)}" ${selected.has(f.package_id) ? "checked" : ""}>${btn("view", icon(f.original_name.endsWith(".zip") ? "folder-lock" : f.original_name.endsWith(".pdf") ? "file-type" : "file-text") + `<strong title="${esc(f.original_name)}">${esc(f.original_name)}</strong>`, "filename", f.package_id)}<span>${size(f.size_bytes)}</span><strong title="${esc(f.key_id)}">${esc(f.key_id)}</strong><span class="tag ${f.storage_format}">${formats[f.storage_format]}</span><span>${ago(f.created_at)}</span><div class="viewActions"><button type="button" data-act="view" data-v="${esc(f.package_id)}" title="View file" aria-label="View file">${icon("eye", 20)}</button><button type="button" data-act="actions" data-v="${esc(f.package_id)}" title="More actions" aria-label="More actions">${icon("ellipsis-vertical", 21)}</button></div></div>`,
      )
      .join("") ||
    empty(
      S.files.length ? "No matching files" : "Your vault is empty",
      S.files.length
        ? "Try a different name or filter."
        : "Import a file to store an encrypted copy.",
      S.files.length ? "" : btn("import", "Import file", "primary"),
    );
}
function keys() {
  return (
    welcome() +
    `<div class="toolbar keys">${searchbox()}${["", "active", "retired"].map((k) => btn("keyfilter", k || "All keys", filter === k ? "tab on" : "tab", k)).join("")}</div><div class="scroller cards" id="list"></div>`
  );
}
function paintKeys() {
  $("#list").innerHTML =
    pairs()
      .filter(
        ([k, v]) =>
          (!filter || v.status === filter) &&
          k.toLowerCase().includes(search.toLowerCase()),
      )
      .map(([k, v]) =>
        btn(
          "chooseKey",
          `<h2>${esc(k)}</h2><div>ML-KEM-768<br>PQC cipher</div><b class="${v.status}">${v.status}</b><footer>Created: <span>${v.created ? ago(v.created) : "—"}</span><label>${v.backed ? "Backed up" : "Local"}</label></footer>`,
          "cut keycard " + (k === activeKey ? "chosen" : ""),
          k,
        ),
      )
      .join("") ||
    empty(
      pairs().length ? "No matching keys" : "Create your first key",
      "Use a separate passphrase for each key.",
      btn("keygen", "Generate new key", "primary"),
    );
}
function security() {
  const checks =
    S.checks ||
    Object.fromEntries(
      [
        "Package structure",
        "Audit chain",
        "No missing packages",
        "No orphan packages",
        "ML-KEM round trip",
        "Metadata database",
        "Recipient keys present",
      ].map((k) => [k, null]),
    );
  const pass = Object.values(checks).filter(Boolean).length;
  return (
    welcome("Security center diagnostics") +
    `<div class="metrics security"><div class="cut"><div class="gauge" style="--val:${(pass / 7) * 180}deg">${icon("badge-check", 42)}</div><em>${S.checks ? pass + " / 7 passed" : "Awaiting scan"}</em></div><div class="cut"><h2>${icon("badge-check", 35)} ${status()}</h2><small>Audit chain <em>${S.chain ? "Consistent" : "Failed"}</em><br>Packages <em>${S.files.length}</em><br>PQC backend <em>Online</em></small></div><div class="cut">${chips()}</div></div>
<div class="panel checks"><h3>Security checks</h3><div class="checklist">${Object.entries(
      checks,
    )
      .map(
        ([k, v]) =>
          `<div class="${v == null ? "" : v ? "passed" : "failed"}">${icon(v ? "square-check" : "square", 20)} ${k} <b>${v == null ? "" : v ? "[Pass]" : "[Fail]"}</b></div>`,
      )
      .join(
        "",
      )}</div><small>File contents are authenticated during retrieval.</small>${btn("verify", "Run security check", "primary")}</div>`
  );
}
function audit() {
  return (
    hero(
      "Audit events " +
        `<small class="chain">Chain: ${S.chain ? "Verified" : "Failed"} ${icon(S.chain ? "badge-check" : "triangle-alert")}</small>`,
      "",
      true,
      art,
    ) +
    `<div class="panel audit"><div class="arow"><span>Time</span><span>Operation</span><span>Result</span><span>Package ID</span><span>Key ID</span><span>File size</span></div><div class="scroller">${S.events.map((e, i) => ((operation && operation !== e.operation) || (days && Date.now() - Date.parse(e.timestamp) > days * 864e5) ? "" : btn("event", `<span title="${esc(e.timestamp)}">${new Date(e.timestamp).toLocaleTimeString("en-US")}</span><span>${esc(e.operation)}</span><span class="${e.result === "success" ? "teal" : "red"}">${esc(e.result)}</span><span>${short(e.package_id)}</span><span>${esc(e.key_id || "—")}</span><span>${e.package_id ? size(e.size_bytes) : "—"}</span>`, "arow", i))).join("") || empty("No events", "Vault operations matching your filters will appear here.")}</div></div>`
  );
}
function settings() {
  const n = pairs().filter(([, v]) => v.backed).length;
  return (
    welcome() +
    `<div class="config"><div class="panel"><h3>Vault calibration</h3>Storage path${btn("path", `<strong title="${esc(S.prefs.root)}">${esc(S.prefs.root)}</strong>${icon("folder-closed", 20)}`, "path")}${btn("verify", "Verify vault", "primary")}<div class="path">Parameters <small>ML-KEM-768</small></div></div>
<div class="panel cut"><h3>Security controls</h3><div class="switches"><div>${[
      ["timeout", "5 min auto-lock"],
      ["motion", "Motion effects"],
      ["chunk", "Prefer chunking"],
    ]
      .map(([k, t]) =>
        btn(
          "toggle",
          t + `<b class="${S.prefs[k] ? "enabled" : ""}"></b>`,
          "switch",
          k,
        ),
      )
      .join(
        "",
      )}</div><div>Key backup<div class="dials">${btn("backup", icon("lock-keyhole", 22), "dial")}${btn("restore", icon("lock-keyhole-open", 22), "dial")}<div class="dial">${n}/${pairs().length}</div><div class="dial">${pairs().length ? Math.round((100 * n) / pairs().length) + "%" : "—"}</div></div></div></div></div></div>
<div class="panel policies"><h3>Cipher engine policies</h3><div><section>KEM:<br>ML-KEM-768</section><section>AEAD:<br>AES-256-GCM</section><article><div>KDF: <em>HKDF-SHA-256</em></div><div>Package format: <em>Version 1</em></div></article></div></div>`
  );
}

function render() {
  document.body.classList.remove("locked");
  $("#gate").replaceChildren();
  setTheme(S.prefs.light);
  refreshLock();
  $("main").classList.remove("fileview");
  document.body.classList.toggle("still", !S.prefs.motion);
  localStorage.setItem("motion", S.prefs.motion ? "on" : "off");
  $("#links").innerHTML = pages
    .map((t, i) =>
      btn(
        "nav",
        icon(icons[i], 27) + t + (page === i ? '<div class="wire"></div>' : ""),
        page === i ? "current" : "",
        i,
      ),
    )
    .join("");
  $("#status").innerHTML =
    `<h3>Sub-system status</h3><div class="corners">PQC backend // <em>Online</em><br>Vault // <em>${status()}</em></div><button class="avatar" data-act="nav" data-v="7" aria-label="Account">${icon("user-round", 26)}</button>`;
  $("#top").innerHTML =
    page === 4
      ? `<select aria-label="Period" id="days">${[1, 7, 30, 0].map((n) => `<option value="${n}" ${days === n ? "selected" : ""}>${n ? "Last " + n + " days" : "All time"}</option>`).join("")}</select><select aria-label="Operations" id="operation"><option value="">All Operations</option>${options([...new Set(S.events.map((e) => e.operation))], operation)}</select>`
      : page === 2
        ? "<h1>Keys & Access</h1>"
        : page === 5
          ? "<h1>Settings & configuration</h1>" + updateButton()
          : "";
  $("#top").innerHTML +=
    themeButton() +
    btn(
      "nav",
      icon("user-round", 19) + "<strong>" + esc(S.username) + "</strong>",
      "topaction account",
      7,
    ) +
    btn("logout", icon("log-out", 19) + " Sign out", "topaction");
  $("#rail").innerHTML = page === 2 ? keyRail() : ledger();
  $("main").innerHTML = [
    overview,
    files,
    keys,
    security,
    audit,
    settings,
    toolsPage,
    profile,
  ][page]();
  if (page === 1) paintFiles();
  if (page === 2) paintKeys();
}
function go(i) {
  $("#toast").classList.remove("visible");
  page = +i;
  filter = search = "";
  selected.clear();
  render();
}
const modal = $("dialog");
function close() {
  releasePreview();
  modal.close();
  modal.replaceChildren();
  chosen = null;
  clearTimeout(timer);
}
function show(title, body, submit = "", label = "", cls = "") {
  $("#toast").classList.remove("visible");
  if (modal.open) close();
  modal.className = cls;
  modal.innerHTML = `<form id="form" data-op="${submit}"><div class="title">${title}${btn("close", icon("x"), "close")}</div><div class="body">${body}<div role="alert" id="error"></div></div>${submit ? `<footer>${btn("close", "[ Cancel ]", "outline")}<button class="primary" type="submit">[ ${label} ]</button></footer>` : ""}</form>`;
  modal.showModal();
  modal.querySelector("input:not([type=hidden])")?.focus();
  resetTimer();
}
function resetTimer() {
  refreshLock();
}
function toast(t) {
  clearTimeout(notice);
  $("#toast").textContent = t;
  $("#toast").classList.add("visible");
  notice = setTimeout(() => $("#toast").classList.remove("visible"), 5200);
}
function error(t) {
  if (modal.open) $("#error").textContent = t;
  else toast(t);
}
async function run(op, data = {}, next = page) {
  if (busy) return;
  busy = true;
  let outcome = "error";
  document.body.classList.add("wait");
  $("#busy").textContent =
    {
      encrypt: "Encrypting & storing",
      decrypt: "Authenticating file",
      preview: "Unlocking preview",
      verify: "Checking vault",
      rotate: "Rotating key",
      state: "Opening vault",
    }[op] || "Processing";
  effects.start(op);
  modal.classList.add("pending");
  try {
    let result = await request(op, data);
    if (result.locked) {
      outcome = "locked";
      lockScreen(result);
      return;
    }
    if (result.error) {
      if (!S) {
        if (!$(".autherror")) lockScreen({ first: false });
        $(".autherror").textContent = result.error;
        return;
      }
      error(result.error);
      if (S && op !== "state") {
        const fresh = await request("state");
        if (fresh.locked) {
          lockScreen(fresh);
          return;
        }
        if (fresh.state) {
          S = fresh.state;
          render();
        }
      }
      return;
    }
    outcome = "ok";
    S = result.state;
    close();
    if (op === "preview") {
      render();
      if (!lateLock)
        viewFile(
          S.files.find((x) => x.package_id === data.id),
          result.preview,
        ).catch(() => error("Preview unavailable. Use Retrieve file."));
      return;
    }
    if (op === "settings" && !data.root) render();
    else go(next);
    if (
      result.message &&
      !["verify", "demo"].includes(op) &&
      !(op === "settings" && data.light !== undefined)
    )
      toast(result.message);
  } catch (e) {
    error("Unable to complete operation. Please reopen QuantumVault.");
    console.error(e);
  } finally {
    await effects.finish(op, outcome);
    busy = false;
    modal.classList.remove("pending");
    document.body.classList.remove("wait");
    $("#busy").hidden = true;
    if (lateLock) {
      lateLock = false;
      document.body.classList.remove("shielded");
      signOut();
    } else refreshLock();
  }
}
const pass = (name = "password", title = "Passphrase entry") =>
  `<h3>${title}</h3><div class="pass"><input name="${name}" type="password" required autocomplete="off" aria-label="${title}">${btn("show", "Show " + icon("eye", 22))}</div>`;
const field = (t, n, v = "") =>
  `<h3>${t}</h3><input name="${n}" required value="${esc(v)}" aria-label="${t}">`;
const picker = (type, value = "") =>
  `<div class="picker"><input name="path" required placeholder="Choose a local path" value="${esc(value)}">${btn("browse", "[ Browse ] " + icon("folder-closed", 20), "", type)}</div>`;
const keyselect = (arr = pairs().map(([k]) => k)) =>
  `<select name="key" aria-label="Key selector" required>${options(arr, activeKey)}</select>`;
function importFile(file) {
  if (!available().length) {
    keyDialog("keygen");
    $("#error").textContent = "Create your first key, then import the file.";
    return;
  }
  show(
    "Import file & encrypt",
    `<button type="button" id="drop" data-act="browse" data-v="file">${'<img src="assets/drop.svg" width="82" alt="">'}Drag and drop a file here<span>Choose file</span></button>
<h3>File info & encryption options</h3><div class="split"><div>Selected file<strong id="chosen">No file selected</strong></div><div>Key selector${keyselect(available().map(([k]) => k))}</div></div>
<div class="algo">Algorithms &nbsp; &nbsp; / &nbsp; Security indicators<div>ML-KEM-768 + AES-256-GCM ${icon("lock-keyhole", 21)} ${icon("waypoints", 22)}</div></div>
<div class="modes"><label><input type="checkbox" name="chunk" ${S.prefs.chunk ? "checked" : ""}> Chunked</label>${available().length > 1 ? '<label><input type="checkbox" name="multi"> Multi-recipient</label>' : ""}</div><div id="others"></div>`,
    "encrypt",
    "Encrypt & store",
    "import",
  );
  if (file) choose(file);
}
function choose(file) {
  chosen = file;
  $("#chosen").innerHTML =
    "<strong>" +
    esc(file.path.split(/[\\/]/).pop()) +
    "</strong><small>(" +
    size(file.size) +
    ")</small>";
  $("#chosen").title = file.path;
  $("#drop").classList.add("ready");
  let big = file.size > 104857584;
  let { multi, chunk } = $("#form").elements;
  if (multi) {
    multi.disabled = big;
    if (big) multi.checked = false;
  }
  chunk.checked =
    big || S.prefs.chunk || $("#form").dataset.mode === "chunkImport";
  $("#error").textContent = big
    ? "Large file selected. Streaming requires a single key."
    : "";
  updateModes();
}
function updateModes() {
  let { multi, chunk, key } = $("#form").elements;
  const on = multi?.checked;
  chunk.disabled = on || chosen?.size > 104857584;
  if (on) chunk.checked = false;
  $("#others").innerHTML = on
    ? available()
        .filter(([k]) => k !== key.value)
        .map(
          ([k]) =>
            `<label><input type="checkbox" name="extra" value="${esc(k)}"> ${esc(k)}</label>`,
        )
        .join("")
    : "";
}
function retrieve(f) {
  if (!f) {
    if (!S.files.length) {
      toast("Import a file before retrieving it.");
      go(1);
      return;
    }
    show(
      "Retrieve file",
      S.files
        .map((x) =>
          btn("retrieve", esc(x.original_name), "outline wide", x.package_id),
        )
        .join(""),
    );
    return;
  }
  let keys = f.key_id.split(",");
  show(
    "Retrieve file",
    `<h3>File summary</h3><div class="summary">${[
      ["File", f.original_name],
      ["Package ID", short(f.package_id)],
      ["Encrypted size", size(f.encrypted)],
      ["Key", f.key_id],
    ]
      .map(
        ([t, v], i) =>
          `<div class="cut">${t}:<strong title="${esc(v)}">${i === 3 ? keyselect(keys) : esc(v)}</strong></div>`,
      )
      .join("")}</div>
<input type="hidden" name="id" value="${esc(f.package_id)}">${pass()}<small>Enter decryption key / passphrase</small><h3>Output directory</h3>${picker("folder", defaults.output)}`,
    "decrypt",
    "Unlock and retrieve",
    "retrieve",
  );
}
function keyDialog(op) {
  if (op === "restore") {
    show(
      "Restore key",
      "<h3>Encrypted key backup</h3>" + picker("restore") + pass(),
      "restore",
      "Restore key",
    );
    return;
  }
  if (op === "backup") {
    if (!pairs().length) return toast("Generate a key first.");
    show(
      "Backup key",
      "<h3>Key selector</h3>" +
        keyselect() +
        pass() +
        "<h3>Save encrypted backup as</h3>" +
        picker("backup"),
      "backup",
      "Backup key",
    );
    return;
  }
  let rotate = op === "rotate";
  if (rotate && !available().length)
    return toast("Generate an active key first.");
  show(
    rotate ? "Rotate key" : "Generate new key",
    (rotate
      ? "<h3>Current key</h3>" +
        keyselect(available().map(([k]) => k)) +
        pass("old", "Current passphrase") +
        '<p>The old key will be retired for new imports. Keep it to retrieve earlier files.</p><div id="migrate"></div>'
      : "") +
      field("New key name", "name", "recipient-" + (pairs().length + 1)) +
      pass("password", "New passphrase · 12+ characters") +
      pass("confirm", "Confirm passphrase") +
      "<p>Save this passphrase safely. It cannot be reset. Back up your key after creation.</p>",
    op,
    rotate ? "Rotate key" : "Generate key",
  );
  if (rotate) migration();
}
function migration() {
  let k = $("[name=key]").value;
  $("#migrate").innerHTML =
    S.files.length &&
    S.files.every((f) => f.key_id === k && f.storage_format === "standard")
      ? '<label><input type="checkbox" name="migrate"> Re-encrypt all standard files with the new key</label>'
      : "";
}
async function action(a, v) {
  const f = S?.files.find((x) => x.package_id === v);
  switch (a) {
    case "updates":
    case "installUpdate":
      return updateDialog(a === "installUpdate");
    default:
      await profileAction(a);
      break;
    case "retry":
      await run("state");
      break;
    case "nav":
      close();
      go(v);
      break;
    case "close":
      close();
      break;
    case "keyfilter":
      filter = v;
      render();
      break;
    case "chooseKey":
      activeKey = v;
      paintKeys();
      break;
    case "keygen":
    case "rotate":
    case "backup":
    case "restore":
      keyDialog(a);
      break;
    case "import":
      importFile();
      break;
    case "view":
      unlockPreview(f);
      break;
    case "retrieve":
      retrieve(f);
      break;
    case "actions":
      show(
        "File actions",
        "<h2>" +
          esc(f.original_name) +
          "</h2><p>" +
          esc(f.package_id) +
          "</p><p>" +
          esc(formats[f.storage_format]) +
          " · " +
          size(f.size_bytes) +
          " original · " +
          size(f.encrypted) +
          " encrypted</p><p>Recipient keys · " +
          esc(f.key_id) +
          "</p><p>Added " +
          esc(new Date(f.created_at).toLocaleString()) +
          "</p>" +
          btn("view", "View file", "primary wide", v) +
          btn("retrieve", "Retrieve file", "outline wide", v) +
          btn("remove", "Delete encrypted copy", "outline red wide", v),
      );
      break;
    case "clear":
      selected.clear();
      paintFiles();
      break;
    case "remove": {
      const ids = v ? [v] : [...selected];
      show(
        "Delete encrypted copies?",
        `<p>This permanently removes the following files from this vault. You cannot undo this.</p>${ids.map((id) => `<input type="hidden" name="ids" value="${esc(id)}"><p>${esc(S.files.find((f) => f.package_id === id).original_name)}</p>`).join("")}${pass("password", "Confirm login password")}`,
        "delete",
        "Delete",
      );
      break;
    }
    case "multi":
      filter = filter === "multi" ? "" : "multi";
      paintFiles();
      break;
    case "verify":
      await run("verify", {}, 3);
      break;
    case "toggle":
      await run("settings", { [v]: !S.prefs[v] });
      break;
    case "path":
      show(
        "Storage path",
        "<p>Open an existing desktop vault or choose an empty folder. Files stay in their current location. Save the old path to return later.</p>" +
          picker("folder", S.prefs.root) +
          btn("default", "Use default vault", "outline wide"),
        "settings",
        "Open vault",
      );
      break;
    case "default":
      $("[name=path]").value = S.defaultRoot;
      break;
    case "show": {
      const i =
        $("[data-act=show]:focus")?.previousElementSibling ||
        document.activeElement.previousElementSibling;
      i.type = i.type === "text" ? "password" : "text";
      i.nextElementSibling.innerHTML =
        (i.type === "text" ? "Hide " : "Show ") + icon("eye", 22);
      break;
    }
    case "browse": {
      let res = await request("browse", v);
      if (res && modal.open) {
        if (v === "file") choose(res);
        else $("[name=path]").value = res.path;
      }
      break;
    }
    case "event":
      show(
        "Audit record",
        Object.entries(S.events[v])
          .filter(([, x]) => x != null)
          .map(
            ([k, x]) =>
              `<p><em>${esc(k.replaceAll("_", " ").toUpperCase())}</em><br>${esc(x)}</p>`,
          )
          .join(""),
      );
      break;
  }
}
document.addEventListener("click", (e) => {
  if (busy) return;
  resetTimer();
  const b = e.target.closest("[data-act]");
  if (b) {
    b.focus();
    action(b.dataset.act, b.dataset.v);
  }
});
document.addEventListener("input", (e) => {
  resetTimer();
  if (e.target.id === "query") {
    search = e.target.value;
    page === 1 ? paintFiles() : paintKeys();
  }
});
document.addEventListener("change", (e) => {
  const t = e.target;
  if (t.id === "all" || t.closest(".entry")) {
    for (let id of t.id === "all"
      ? filtered().map((f) => f.package_id)
      : [t.value])
      t.checked ? selected.add(id) : selected.delete(id);
    paintFiles();
  }
  if (t.id === "format") {
    filter = t.value;
    paintFiles();
  }
  if (t.id === "days") {
    days = +t.value;
    render();
  }
  if (t.id === "operation") {
    operation = t.value;
    render();
  }
  if (["key", "multi"].includes(t.name)) {
    if ($("#others")) updateModes();
    if ($("#migrate")) migration();
  }
});
modal.oncancel = (e) => {
  e.preventDefault();
  if (!busy) close();
};
modal.onsubmit = (e) => {
  e.preventDefault();
  if (busy) return;
  const form = e.target,
    op = form.dataset.op,
    fd = new FormData(form),
    d = Object.fromEntries(fd);
  if (!op) return;
  if (op === "encrypt") {
    if (!chosen) return error("Choose a file to import.");
    d.path = chosen.path;
    d.ids = [d.key, ...fd.getAll("extra")];
    if (d.multi && d.ids.length === 1)
      return error("Select at least one additional key.");
  }
  if (op === "delete") d.ids = fd.getAll("ids");
  if (op === "settings") d.root = d.path;
  if (d.confirm !== undefined && d.confirm !== d.password)
    return error("Passphrases do not match.");
  run(
    op,
    d,
    op === "encrypt" || op === "delete"
      ? 1
      : ["keygen", "restore", "rotate"].includes(op)
        ? 2
        : page,
  );
};
window.ondragover = (e) => {
  e.preventDefault();
  $("#drop")?.classList.add("over");
};
window.ondragleave = () => $("#drop")?.classList.remove("over");
window.ondrop = (e) => {
  e.preventDefault();
  $("#drop")?.classList.remove("over");
  if (!S || busy || (modal.open && !$("#drop"))) return;
  let f = e.dataTransfer.files[0];
  if (!f) return;
  const file = { path: window.vault.path(f), size: f.size };
  if ($("#drop")) choose(file);
  else importFile(file);
};
function fit() {
  const z = Math.min(innerWidth / 1376, innerHeight / 768);
  document.body.style.zoom = z;
  $("#stage").style.height = innerHeight / z + "px";
}
window.onresize = fit;
fit();
