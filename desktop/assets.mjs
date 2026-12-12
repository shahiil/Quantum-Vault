import fs from "node:fs";
import { Resvg } from "@resvg/resvg-js";
import ico from "png-to-ico";
fs.mkdirSync("assets", { recursive: true });
fs.writeFileSync(
  "assets/icon.png",
  new Resvg(fs.readFileSync("logo.svg")).render().asPng(),
);
fs.writeFileSync("assets/icon.ico", await ico("assets/icon.png"));
for (const w of [400, 500, 600, 700])
  fs.copyFileSync(
    "node_modules/@fontsource/rajdhani/files/rajdhani-latin-" +
      w +
      "-normal.woff2",
    "assets/" + w + ".woff2",
  );
for (const icon of "layout-grid folder-closed key-round shield-check scroll-text settings search folder-lock waypoints file-text file-type ellipsis-vertical badge-check square-check square triangle-alert lock-keyhole lock-keyhole-open user-round x eye sun moon arrow-right users panels-top-left log-out volume-2 volume-x".split(
  " ",
)) {
  const svg = fs.readFileSync(
    "node_modules/lucide-static/icons/" + icon + ".svg",
    "utf8",
  );
  fs.writeFileSync(
    "assets/" + icon + ".svg",
    svg.replace('stroke-width="2"', 'stroke-width="1.05"'),
  );
}
for (const p of ["@fontsource/rajdhani", "lucide-static"])
  fs.copyFileSync(
    "node_modules/" + p + "/LICENSE",
    "assets/" + p.split("/").pop() + ".txt",
  );
fs.copyFileSync("arrow.svg", "assets/arrow.svg");
for (const f of ["drop.svg", "wire.svg"]) fs.copyFileSync(f, "assets/" + f);
for (const f of ["pdf.min.mjs", "pdf.worker.min.mjs", "pdf.renderer.min.mjs"])
  fs.copyFileSync("node_modules/pdfjs-dist/build/" + f, "assets/" + f);
