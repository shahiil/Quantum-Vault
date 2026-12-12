// Local oscillators keep feedback available offline. No audio is recorded.
const effects = (() => {
  const reduced = () =>
    matchMedia("(prefers-reduced-motion: reduce)").matches ||
    document.body.classList.contains("still");
  const boot = $("#splash"),
    task = $("#task");
  let ctx,
    delay,
    enabled = localStorage.getItem("sound") !== "off";
  const glyph = `<svg class="rotor" viewBox="-105 -105 210 210" aria-hidden="true">
<defs><linearGradient id="phase" x2="1" y2="1"><stop stop-color="#b796ff"/><stop offset=".48" stop-color="#8053ff"/><stop offset="1" stop-color="#4ee7dd"/></linearGradient></defs>
<circle r="98" stroke-dasharray="1 5.415" stroke-width="5" opacity=".55"/>
<g class="track"><circle r="87" stroke-dasharray="69 22.106" opacity=".62"/><circle r="87" stroke-dasharray="6 267.32" stroke-width="4"/></g>
<g class="track reverse"><path d="M0-78 67.55-39V39L0 78-67.55 39V-39Z" stroke-dasharray="45 33" stroke-width="1.6"/>
<circle r="61" stroke-dasharray="2 9.98" stroke-width="3"/></g>
<path class="draw" d="M32 13V-18L0-37-32-18V18L0 37 12 30M12 13L34 29" stroke-width="8" stroke-linejoin="round" stroke-linecap="round" pathLength="1"/>
</svg>`;
  boot.innerHTML =
    glyph +
    `<h1>Quantum<span>Vault</span></h1><div class="beam"></div><small>Opening local workspace</small>`;
  task.innerHTML = glyph + '<h2></h2><div class="beam"></div>';
  const initial = performance.now();
  function tone(notes, level = 0.035, length = 0.18) {
    if (!enabled || !ctx || ctx.state !== "running") return;
    notes.forEach((hz, i) => {
      const osc = ctx.createOscillator(),
        gain = ctx.createGain(),
        at = ctx.currentTime + i * 0.07;
      osc.frequency.value = hz;
      gain.gain.setValueAtTime(0.0001, at);
      gain.gain.exponentialRampToValueAtTime(level, at + 0.009);
      gain.gain.exponentialRampToValueAtTime(0.0001, at + length);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(at);
      osc.stop(at + length + 0.01);
    });
  }
  function ready() {
    if (!enabled) return;
    try {
      ctx ??= new AudioContext();
      if (ctx.state === "suspended") ctx.resume().catch(() => {});
    } catch {}
  }
  window.addEventListener("pointerdown", ready);
  window.addEventListener("keydown", ready);
  document.addEventListener(
    "click",
    (e) => {
      const element = e.target.closest("button");
      if (!element) return;
      if (element.id === "sound") {
        enabled = !enabled;
        localStorage.setItem("sound", enabled ? "on" : "off");
        drawSound();
        ready();
      }
      tone([element.type === "submit" ? 590 : 760], 0.022, 0.075);
    },
    true,
  );
  function drawSound() {
    const button = $("#sound");
    button.setAttribute("aria-pressed", String(enabled));
    button.title = enabled ? "Mute sound effects" : "Enable sound effects";
    button.setAttribute("aria-label", button.title);
    button.innerHTML = icon(enabled ? "volume-2" : "volume-x", 22);
  }
  drawSound();
  return {
    start(op) {
      if (["state", "settings", "logout"].includes(op)) return;
      const labels = {
        signup: "Creating account",
        login: "Verifying login",
        keygen: "Generating key",
        rotate: "Rotating key",
        password: "Updating password",
        backup: "Backing up key",
        restore: "Restoring key",
        delete: "Verifying deletion",
        demo: "Testing encryption",
      };
      task.querySelector("h2").textContent =
        labels[op] || $("#busy").textContent;
      delay = setTimeout(() => {
        if (!lateLock) task.showPopover();
      }, 135);
    },
    async finish(op, outcome) {
      clearTimeout(delay);
      if (task.matches(":popover-open")) task.hidePopover();
      if (boot.isConnected) {
        if (!reduced() && localStorage.getItem("motion") !== "off") {
          await new Promise((done) =>
            setTimeout(done, Math.max(0, 1380 - (performance.now() - initial))),
          );
          await boot.animate([{ opacity: 1 }, { opacity: 0 }], {
            duration: 240,
          }).finished;
        }
        boot.remove();
      } else if (outcome === "error") tone([330, 247], 0.032, 0.21);
      else if (
        outcome === "ok" &&
        !["settings", "state", "logout"].includes(op)
      )
        tone([523.25, 784, 1046.5], 0.029, 0.24);
    },
  };
})();
