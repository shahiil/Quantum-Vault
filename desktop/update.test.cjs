const { test } = require("node:test"),
  assert = require("node:assert/strict"),
  fs = require("node:fs"),
  os = require("node:os"),
  crypto = require("node:crypto"),
  path = require("node:path");
const { installer, message, check, stage } = require("./updater.cjs");
test("signed local and hosted releases, tampering and downgrade rejection", async (t) => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), "qv-update-test-"));
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const content = Buffer.from("test fixture");
  const release = {
    version: "0.10.0",
    size: content.length,
    sha256: crypto.createHash("sha256").update(content).digest("hex"),
  };
  release.signature = crypto
    .sign(null, message(release), privateKey)
    .toString("base64");
  const manifest = path.join(folder, "latest.json"),
    file = path.join(folder, installer);
  fs.writeFileSync(manifest, JSON.stringify(release));
  fs.writeFileSync(file, content);
  const source = { folder };
  assert.deepEqual(await check(source, "0.9.9", publicKey), release);
  for (const v of ["0.10.0", "1.0.0"])
    assert.equal(await check(source, v, publicKey), null);
  let progress;
  const staged = await stage(source, release, folder, (n) => (progress = n));
  assert.equal(progress, 100);
  assert.deepEqual(fs.readFileSync(staged), content);
  fs.unlinkSync(staged);
  fs.writeFileSync(file, Buffer.alloc(content.length));
  await assert.rejects(stage(source, release, folder, () => {}));
  fs.writeFileSync(manifest, JSON.stringify({ ...release, version: "9.9.9" }));
  await assert.rejects(check(source, "0.5.0", publicKey));
  const hosted = { url: "https://example.invalid/qv/" };
  t.mock.method(global, "fetch", async (url, options) => {
    assert.equal(options.redirect, "error");
    assert.equal(url.origin, "https://example.invalid");
    return new Response(
      url.pathname === "/qv/latest.json" ? JSON.stringify(release) : content,
    );
  });
  assert.deepEqual(await check(hosted, "0.9.9", publicKey), release);
  const saved = await stage(hosted, release, folder, () => {});
  assert.deepEqual(fs.readFileSync(saved), content);
  for (const f of [file, manifest, saved]) fs.unlinkSync(f);
  fs.rmdirSync(folder);
});
