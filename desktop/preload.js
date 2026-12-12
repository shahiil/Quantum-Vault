const { contextBridge, ipcRenderer, webUtils } = require("electron");
contextBridge.exposeInMainWorld("vault", {
  request: (op, data) => ipcRenderer.invoke("request", op, data),
  onUpdateProgress: (fn) =>
    ipcRenderer.on("updateProgress", (_, percent) => fn(percent)),
  onLock: (fn) => ipcRenderer.on("lock", () => fn()),
  path: (file) => webUtils.getPathForFile(file),
});
