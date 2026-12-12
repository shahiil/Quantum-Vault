const {
  app,
  BrowserWindow,
  ipcMain,
  dialog,
  screen,
  powerMonitor,
} = require("electron");
const path = require("node:path"),
  fs = require("node:fs"),
  { spawn } = require("node:child_process");
const base = app.isPackaged
  ? process.resourcesPath
  : path.join(__dirname, "dist");
const home = path.join(app.getPath("userData"), "LocalVault");
const appUrl = require("node:url").pathToFileURL(
  path.join(__dirname, "index.html"),
).href;
const ops = new Set([
  "state",
  "signup",
  "login",
  "logout",
  "password",
  "settings",
  "keygen",
  "rotate",
  "restore",
  "backup",
  "encrypt",
  "decrypt",
  "preview",
  "delete",
  "verify",
  "demo",
  "checkUpdate",
  "installUpdate",
  "defaults",
  "browse",
]);
let win,
  worker,
  resolveRequest,
  updating = false,
  offered;
const updates = require("./updater.cjs"),
  config = require("./update-config.json");
const cache = path.join(app.getPath("userData"), "UpdateCache");
async function update(install) {
  updating = true;
  const current = app.getVersion();
  let starting = false;
  try {
    const source = updates.channel(config.feed);
    if (!source) return { current };
    const next = await updates.check(source, current, config.key);
    const channel = source.folder
      ? "local release folder"
      : "online release channel";
    if (!install || !next) {
      offered = next?.signature;
      return { current, channel, next: next?.version, size: next?.size };
    }
    if (!app.isPackaged || offered !== next.signature)
      throw Error("Check again");
    const file = await updates.stage(source, next, cache, (p) =>
      win.webContents.send("updateProgress", p),
    );
    const child = spawn(file, ["/S", "--updated", "--force-run"], {
      detached: true,
      windowsHide: true,
      stdio: "ignore",
    });
    await require("node:events").once(child, "spawn");
    child.unref();
    starting = true;
    setTimeout(() => {
      updating = false;
      app.quit();
    }, 150);
    return { current, starting };
  } catch {
    return {
      current,
      error:
        "Could not load or verify the update. Check the release source and try again.",
    };
  } finally {
    if (!starting) updating = false;
  }
}
if (!app.requestSingleInstanceLock()) app.quit();
else {
  app.on("second-instance", () => {
    win?.restore();
    win?.focus();
  });
  app.whenReady().then(() => {
    const { width, height } = screen.getPrimaryDisplay().workAreaSize;
    win = new BrowserWindow({
      width: Math.min(width - 24, 1376),
      height: Math.min(height - 58, 768),
      useContentSize: true,
      minWidth: 960,
      minHeight: 600,
      backgroundColor: "#0d1522",
      autoHideMenuBar: true,
      icon: path.join(__dirname, "assets/icon.png"),
      webPreferences: {
        preload: path.join(__dirname, "preload.js"),
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
        devTools: !app.isPackaged,
        spellcheck: false,
      },
    });
    win.removeMenu();
    // The installer may still be exiting during the first seconds after restart.
    setTimeout(async () => {
      for (const name of await fs.promises.readdir(cache).catch(() => [])) {
        if (updating) return;
        if (/^[a-f0-9-]{36}\.exe$/.test(name))
          await fs.promises.unlink(path.join(cache, name)).catch(() => {});
      }
    }, 10000).unref();
    win.webContents.session.on("will-download", (event) =>
      event.preventDefault(),
    );
    win.webContents.session.setPermissionCheckHandler(() => false);
    win.webContents.on("will-attach-webview", (e) => e.preventDefault());
    win.webContents.on("before-input-event", (event, key) => {
      if (key.key === "F5" || (key.control && key.key.toLowerCase() === "r"))
        event.preventDefault();
    });
    powerMonitor.on("lock-screen", () => win.webContents.send("lock"));
    win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
    win.webContents.on("will-navigate", (e) => e.preventDefault());
    win.webContents.session.setPermissionRequestHandler((_, __, cb) =>
      cb(false),
    );
    win.webContents.session.webRequest.onBeforeRequest(
      { urls: ["http://*/*", "https://*/*", "ws://*/*", "wss://*/*"] },
      (_, cb) => cb({ cancel: true }),
    );
    win.on("close", (e) => {
      if (resolveRequest || updating) e.preventDefault();
    });
    win.on("closed", () => {
      worker?.stdin.end();
      app.quit();
    });
    ipcMain.handle("request", async (event, op, data = {}) => {
      if (
        event.sender !== win.webContents ||
        event.senderFrame?.url !== appUrl ||
        !ops.has(op)
      )
        return { error: "Request denied." };
      if (
        event.senderFrame !== win.webContents.mainFrame ||
        resolveRequest ||
        updating
      )
        return { error: "Busy. Please wait." };
      if (op === "checkUpdate" || op === "installUpdate")
        return update(op === "installUpdate");
      if (op === "defaults")
        return {
          output: path.join(
            app.getPath("downloads"),
            "QuantumVault",
            "Decrypted",
          ),
          home: path.join(home, "Vault"),
        };
      if (op === "browse") {
        const save = data === "backup";
        const cfg = save
          ? {
              defaultPath: "backup.qvk",
              filters: [{ name: "Encrypted key", extensions: ["qvk"] }],
            }
          : {
              properties: [data === "folder" ? "openDirectory" : "openFile"],
              ...(data === "restore"
                ? { filters: [{ name: "Encrypted key", extensions: ["qvk"] }] }
                : {}),
            };
        const result = await (
          save ? dialog.showSaveDialog : dialog.showOpenDialog
        )(win, cfg);
        if (result.canceled) return null;
        const p = save ? result.filePath : result.filePaths[0];
        return { path: p, size: !save ? fs.statSync(p).size : 0 };
      }
      if (!worker) {
        worker = spawn(path.join(base, "worker", "worker.exe"), [home], {
          windowsHide: true,
          stdio: ["pipe", "pipe", "ignore"],
        });
        const child = worker;
        const stop = () => {
          if (worker !== child) return;
          worker = null;
          resolveRequest?.({
            error:
              "Engine stopped. Check the installation and reopen the vault.",
          });
          resolveRequest = null;
        };
        child.on("error", stop);
        child.on("exit", stop);
        child.stdin.on("error", stop);
        require("node:readline")
          .createInterface({ input: child.stdout })
          .on("line", (line) => {
            try {
              const res = JSON.parse(line);
              resolveRequest?.(res);
              resolveRequest = null;
            } catch {}
          });
      }
      return new Promise((resolve) => {
        resolveRequest = resolve;
        worker.stdin.write(JSON.stringify({ op, data }) + "\n");
      });
    });
    win.loadFile("index.html");
    if (height < 820 || width < 1400) win.maximize();
  });
}

