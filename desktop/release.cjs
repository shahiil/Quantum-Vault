const fs = require("node:fs"),
  path = require("node:path"),
  crypto = require("node:crypto");
const {
  publisher,
  pointer,
  installer,
  message,
  rank,
} = require("./updater.cjs");
const privatePath = path.join(publisher, "release.pem");
const configFile = "update-config.json";
fs.mkdirSync(publisher, { recursive: true });
if (!fs.existsSync(configFile) && !fs.existsSync(privatePath)) {
  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  fs.writeFileSync(
    privatePath,
    privateKey.export({ format: "pem", type: "pkcs8" }),
    { flag: "wx", mode: 0o600 },
  );
}
const secret = crypto.createPrivateKey(fs.readFileSync(privatePath));
const key = crypto
  .createPublicKey(secret)
  .export({ format: "pem", type: "spki" });
if (!fs.existsSync(configFile))
  fs.writeFileSync(configFile, JSON.stringify({ key, feed: "" }, null, 2));
const config = require("./update-config.json");
if (config.key !== key) throw Error("Publisher key mismatch");
if (
  config.feed &&
  !/^https:\/\/[a-z0-9.-]+(:\d+)?\/([a-z0-9_.-]+\/)*$/i.test(config.feed)
)
  throw Error("Specify an HTTPS directory ending in /");
const { version } = require("./package.json");
const out = path.resolve("out");
fs.mkdirSync(out, { recursive: true });
const latest = path.join(out, "latest.json");
if (
  fs.existsSync(latest) &&
  rank(version) <= rank(JSON.parse(fs.readFileSync(latest)).version)
)
  throw Error("Use npm run release to increase the version");
if (process.argv.includes("--prepare")) process.exit(0);
const built = path.resolve("build/distribution", installer);
const pending = path.join(out, installer + ".pending");
fs.copyFileSync(built, pending);
function hash(f) {
  return crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex");
}
const release = {
  version,
  size: fs.statSync(pending).size,
  sha256: hash(pending),
};
if (release.sha256 !== hash(built)) throw Error("Copy failed");
release.signature = crypto
  .sign(null, message(release), secret)
  .toString("base64");
fs.writeFileSync(latest + ".tmp", JSON.stringify(release, null, 2));
fs.renameSync(pending, path.join(out, installer));
fs.renameSync(latest + ".tmp", latest);
fs.writeFileSync(
  path.join(out, "SHA256SUMS.txt"),
  release.sha256 + "  " + installer + "\n",
);
fs.writeFileSync(pointer, out);
console.log("Local update ready", version, path.join(out, installer));
