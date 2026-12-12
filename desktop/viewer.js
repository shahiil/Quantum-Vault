// The preview owns its media URLs, PDF worker and canvases for the life of one dialog.
let releasePreview = () => {};
function unlockPreview(f) {
  const id = f.package_id;
  if (f.size_bytes > 32 * 1024 ** 2) {
    show(
      "Preview size limit",
      `<h2>${esc(f.original_name)}</h2><p>This file is ${size(f.size_bytes)}. Preview supports files up to 32 MiB. Retrieve a copy to open it in another app.</p>${btn("retrieve", "Retrieve file", "primary wide", id)}`,
    );
    return;
  }
  show(
    "View file",
    `<div class="viewinfo">${icon("eye", 30)}<div><h2>${esc(f.original_name)}</h2><p>${size(f.size_bytes)} · ${esc(formats[f.storage_format])}</p></div></div>
 <input type="hidden" name="id" value="${esc(id)}"><h3>Recipient key</h3>${keyselect(f.key_id.split(","))}
 ${pass("password", "Key passphrase")}
 <p>Read-only preview. No decrypted copy is saved to your output folder.</p>`,
    "preview",
    "Unlock & view",
    "unlockview",
  );
}
async function viewFile(f, content) {
  show(
    "File viewer",
    `<div class="viewbar"><strong title="${esc(f.original_name)}">${esc(f.original_name)}</strong><small>${size(f.size_bytes)}</small><div id="viewtools"></div>${btn("retrieve", "Retrieve file", "outline", f.package_id)}</div><div id="viewport" tabindex="0"></div><div class="viewfoot"><span id="viewstatus">Opening preview…</span><span>${icon("lock-keyhole", 16)} Read only</span></div>`,
    "",
    "",
    "viewer",
  );
  const area = $("#viewport"),
    tools = $("#viewtools"),
    status = $("#viewstatus");
  let live = true,
    objectUrl,
    media,
    task,
    renderJob,
    zoom = 1;
  releasePreview = () => {
    live = false;
    if (media) {
      media.pause();
      media.removeAttribute("src");
      media.load();
    }
    if (objectUrl) URL.revokeObjectURL(objectUrl);
    renderJob?.cancel();
    task?.destroy().catch(() => {});
    area.replaceChildren();
    releasePreview = () => {};
  };
  function fail(
    message = "This format cannot be displayed here. Choose Retrieve file to open it in another app.",
  ) {
    if (!live) return;
    area.replaceChildren();
    tools.replaceChildren();
    status.textContent = "Preview unavailable";
    const p = document.createElement("p");
    p.textContent = message;
    area.append(p);
  }
  function textPage(text, kind, truncated) {
    const pre = document.createElement("pre");
    pre.textContent = text || "This file contains no readable text.";
    area.append(pre);
    status.textContent =
      kind + (truncated ? " · First 1 million characters only" : "");
    zoomTools(() => (pre.style.fontSize = 16 * zoom + "px"));
  }
  function button(label, fn, title = label) {
    const el = document.createElement("button");
    el.type = "button";
    el.textContent = label;
    el.title = title;
    el.setAttribute("aria-label", title);
    el.onclick = fn;
    tools.append(el);
    return el;
  }
  function zoomTools(update) {
    function set(value) {
      zoom = Math.max(0.5, Math.min(3, value));
      reset.textContent = Math.round(zoom * 100) + "%";
      update();
    }
    button("−", () => set(zoom - 0.25), "Zoom out");
    const reset = button("100%", () => set(1), "Reset zoom");
    button("+", () => set(zoom + 0.25), "Zoom in");
  }
  const ext = f.original_name.toLowerCase().split(".").pop();
  const types = {
    png: "image/png",
    jpg: "image/jpeg",
    jpeg: "image/jpeg",
    webp: "image/webp",
    gif: "image/gif",
    bmp: "image/bmp",
    avif: "image/avif",
    mp3: "audio/mpeg",
    wav: "audio/wav",
    m4a: "audio/mp4",
    ogg: "audio/ogg",
    flac: "audio/flac",
    mp4: "video/mp4",
    webm: "video/webm",
    mov: "video/quicktime",
  };
  if (content.text !== undefined) {
    textPage(content.text, content.kind, content.truncated);
    return;
  }
  const bytes = Uint8Array.fromBase64(content.encoded);
  content.encoded = "";
  if (ext === "pdf") {
    try {
      const pdfjs = await import("./assets/pdf.min.mjs");
      if (!live) return;
      pdfjs.GlobalWorkerOptions.workerSrc = new URL(
        "./assets/pdf.worker.min.mjs",
        location.href,
      ).href;
      task = pdfjs.getDocument({
        data: bytes,
        isEvalSupported: false,
        useWasm: false,
        useSystemFonts: true,
        maxImageSize: 24000000,
        enableXfa: false,
      });
      task.onPassword = () => {
        fail(
          "This PDF has its own password. Retrieve it to open it in a PDF reader.",
        );
        task.destroy().catch(() => {});
      };
      const doc = await task.promise;
      if (!live) return;
      let current = 1,
        seq = 0;
      const previous = button("‹", () => draw(current - 1), "Previous page");
      const label = document.createElement("span");
      tools.append(label);
      const next = button("›", () => draw(current + 1), "Next page");
      zoomTools(() => draw(current));
      async function draw(n) {
        const version = ++seq;
        current = n;
        previous.disabled = n === 1;
        next.disabled = n === doc.numPages;
        label.textContent = n + " / " + doc.numPages;
        status.textContent = "PDF · Page " + n + " of " + doc.numPages;
        renderJob?.cancel();
        try {
          const pg = await doc.getPage(n);
          if (!live || version !== seq) return;
          const unit = pg.getViewport({ scale: 1 });
          const fit = Math.min(
            (area.clientWidth - 48) / unit.width,
            (area.clientHeight - 36) / unit.height,
          );
          const scale = fit * zoom;
          const ratio = Math.min(
            2,
            Math.sqrt(12000000 / (unit.width * unit.height * scale ** 2)),
          );
          const viewport = pg.getViewport({ scale: scale * ratio });
          const canvas = document.createElement("canvas");
          canvas.width = viewport.width;
          canvas.height = viewport.height;
          canvas.style.width = unit.width * scale + "px";
          area.replaceChildren(canvas);
          area.scrollTo(0, 0);
          renderJob = pg.render({
            canvas,
            canvasContext: canvas.getContext("2d"),
            viewport,
          });
          await renderJob.promise;
          pg.cleanup();
        } catch {
          if (live && version === seq)
            fail("This PDF page could not be rendered.");
        }
      }
      await draw(1);
    } catch {
      if (live && !area.querySelector("p"))
        fail(
          "Unable to display the PDF. It may be damaged or password protected.",
        );
    }
    return;
  }
  if (Object.hasOwn(types, ext)) {
    const type = types[ext],
      image = type.startsWith("image/");
    const el = document.createElement(
      image ? "img" : type.startsWith("video/") ? "video" : "audio",
    );
    el.onerror = () =>
      fail(
        "This media file could not be decoded. Try retrieving it to use another player.",
      );
    if (image) {
      el.alt = f.original_name;
      el.onload = () => {
        if (!live) return;
        const fit = Math.min(
          1,
          (area.clientWidth - 40) / el.naturalWidth,
          (area.clientHeight - 40) / el.naturalHeight,
        );
        const update = () =>
          (el.style.width = fit * el.naturalWidth * zoom + "px");
        zoomTools(update);
        update();
        status.textContent =
          el.naturalWidth +
          " × " +
          el.naturalHeight +
          " · " +
          ext.toUpperCase();
      };
    } else {
      media = el;
      el.controls = true;
      el.controlsList = "nodownload noremoteplayback";
      el.disablePictureInPicture = true;
      status.textContent = ext.toUpperCase() + " · Local playback";
    }
    objectUrl = URL.createObjectURL(new Blob([bytes], { type }));
    el.src = objectUrl;
    area.append(el);
    return;
  }
  try {
    const encoding =
      bytes[0] === 255 && bytes[1] === 254
        ? "utf-16le"
        : bytes[0] === 254 && bytes[1] === 255
          ? "utf-16be"
          : "utf-8";
    const decoder = new TextDecoder(encoding, { fatal: true });
    const text = decoder.decode(bytes.subarray(0, 4000000), {
      stream: bytes.length > 4000000,
    });
    if (/[\x00-\x08\x0e-\x1f]/.test(text)) return fail();
    textPage(
      text.slice(0, 1000000),
      "Plain text",
      text.length > 1000000 || bytes.length > 4000000,
    );
  } catch {
    fail();
  }
}
