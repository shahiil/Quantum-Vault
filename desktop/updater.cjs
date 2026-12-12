const fs = require("node:fs"),
  path = require("node:path"),
  crypto = require("node:crypto");
const installer = "QuantumVault-Setup.exe";
const publisher = path.join(process.env.LOCALAPPDATA, "QuantumVaultPublisher");
const pointer = path.join(publisher, "source.txt");
function rank(version) {
  if (
    typeof version !== "string" ||
    !/^(0|[1-9]\d{0,4})(\.(0|[1-9]\d{0,4})){2}$/.test(version)
  )
    throw Error("Invalid release version");
  return version.split(".").reduce((a, b) => a * 100000 + Number(b), 0);
}
function message({ version, size, sha256 }) {
  return Buffer.from(
    JSON.stringify([
      "local.quantumvault.desktop",
      "win-x64",
      version,
      size,
      sha256,
    ]),
  );
}
function channel(feed) {
  if (fs.existsSync(pointer))
    return { folder: fs.readFileSync(pointer, "utf8").trim() };
  if (feed) {
    const url = new URL(feed);
    if (
      url.protocol !== "https:" ||
      url.username ||
      url.password ||
      url.search ||
      url.hash ||
      !feed.endsWith("/")
    )
      throw Error("Invalid feed");
    return { url };
  }
  return null;
}
async function* read(source, name, limit) {
  let stream;
  if (source.folder)
    stream = fs.createReadStream(path.join(source.folder, name));
  else {
    const response = await fetch(new URL(name, source.url), {
      redirect: "error",
      signal: AbortSignal.timeout(name === installer ? 300000 : 15000),
      cache: "no-store",
    });
    if (!response.ok) throw Error("Server unavailable");
    stream = response.body;
  }
  let bytes = 0;
  for await (const part of stream) {
    bytes += part.length;
    if (bytes > limit) throw Error("Exceeded size limit");
    yield part;
  }
}
async function check(source, current, key) {
  let parts = [];
  for await (const b of read(source, "latest.json", 8192)) parts.push(b);
  const release = JSON.parse(Buffer.concat(parts).toString());
  const { version, sha256, size, signature } = release;
  if (
    !Number.isSafeInteger(size) ||
    size < 1 ||
    size > 512 * 1024 * 1024 ||
    typeof sha256 !== "string" ||
    !/^[a-f0-9]{64}$/.test(sha256) ||
    !crypto.verify(
      null,
      message(release),
      key,
      Buffer.from(signature, "base64"),
    )
  )
    throw Error("Invalid update signature");
  return rank(version) > rank(current) ? release : null;
}
async function stage(source, release, cache, progress) {
  await fs.promises.mkdir(cache, { recursive: true });
  const file = path.join(cache, crypto.randomUUID() + ".exe");
  const hash = crypto.createHash("sha256");
  let total = 0,
    last = -1;
  const target = await fs.promises.open(file, "wx");
  try {
    try {
      for await (const b of read(source, installer, release.size)) {
        await target.writeFile(b);
        hash.update(b);
        total += b.length;
        const percent = Math.floor((100 * total) / release.size);
        if (percent !== last) progress((last = percent));
      }
    } finally {
      await target.close();
    }
    if (total !== release.size || hash.digest("hex") !== release.sha256)
      throw Error("Invalid installer");
    return file;
  } catch (err) {
    await fs.promises.unlink(file).catch(() => {});
    throw err;
  }
}
module.exports = {
  installer,
  publisher,
  pointer,
  rank,
  message,
  channel,
  check,
  stage,
};
