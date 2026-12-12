const { _electron } = require("playwright");
const path = require("node:path"),
  fs = require("node:fs"),
  assert = require("node:assert/strict");
const base = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "qv-test-"));
const fixture = path.join(base, "project-report.pdf");
fs.writeFileSync(fixture, require("node:crypto").randomBytes(2427182));
fs.mkdirSync("reports", { recursive: true });
(async () => {
  const app = await _electron.launch({
    executablePath: process.argv[2] || require("electron"),
    args: [
      ...(process.argv[2] ? [] : ["."]),
      "--user-data-dir=" + path.join(base, "profile"),
    ],
    timeout: 20000,
  });
  let p;
  try {
    p = await app.firstWindow();
    p.setDefaultTimeout(18000);
    p.on("pageerror", (err) => console.log("ERROR", err));
    p.on("console", (m) => {
      if (m.type() === "error") console.log(m.text());
    });
    await app.evaluate(({ BrowserWindow, dialog }, file) => {
      BrowserWindow.getAllWindows()[0].setContentSize(1376, 768);
      dialog.showOpenDialog = async () => ({ filePaths: [file] });
    }, fixture);
    const click = (s) => p.locator(s).first().click();
    const act = (a) => click('[data-act="' + a + '"]');
    const nav = (i) => click('#links [data-v="' + i + '"]');
    const fill = (name, v) => p.locator('[name="' + name + '"]').fill(v);
    const submit = async () => {
      await click("dialog button[type=submit]");
      await p.waitForSelector("dialog", { state: "hidden" });
    };
    const shot = async (s) => {
      await p.waitForTimeout(440);
      await p.screenshot({ scale: "css", path: "reports/" + s + ".png" });
      console.log(
        s,
        await p.evaluate(() => [
          innerWidth,
          innerHeight,
          document.querySelector("main").scrollHeight,
          document.querySelector("main").clientHeight,
        ]),
      );
    };
    const pwd = "temporary test phrase";
    const auth = async (password, signup = false) => {
      await fill("username", "Nova");
      await fill("password", password);
      if (signup) await fill("confirm", password);
      await click(".access button[type=submit]");
    };
    await p.waitForSelector(".access");
    await shot("startup");
    await p.waitForSelector("#splash", { state: "detached" });
    await act("updates");
    await p.waitForFunction(() =>
      document.querySelector("#installed")?.textContent.includes("0."),
    );
    await shot("updates");
    await act("close");
    await shot("signup");
    await click("#sound");
    assert.equal(
      await p.locator("#sound").getAttribute("aria-pressed"),
      "false",
    );
    await click("#sound");
    await auth(pwd, true);
    await p.waitForSelector(".quick");
    await act("theme");
    await p.waitForSelector("body.light");
    await shot("light");
    await click(".account");
    await shot("account");
    await act("password");
    await fill("old", pwd);
    await fill("password", pwd + "2");
    await fill("confirm", pwd + "2");
    await submit();
    await act("logout");
    await p.waitForSelector(".access");
    await shot("login");
    await auth(pwd);
    await p.waitForSelector(".autherror:not(:empty)");
    await auth(pwd + "2");
    await p.waitForSelector(".quick");
    assert(await p.locator("body.light").count());
    await nav(6);
    await shot("tools");
    await act("demo");
    await p.waitForSelector("dialog h2");
    assert.equal(await p.locator("dialog h2").innerText(), "Test passed");
    await act("close");
    await act("report");
    await p.waitForSelector("dialog h2");
    await act("close");
    await act("theme");
    await p.waitForSelector("body:not(.light)");
    await nav(0);
    await p.waitForSelector(".quick");
    await shot("overview");
    const pdf = await app.evaluate(async ({ BrowserWindow }) =>
      (
        await BrowserWindow.getAllWindows()[0].webContents.printToPDF({
          printBackground: true,
          landscape: true,
        })
      ).toString("base64"),
    );
    fs.writeFileSync(fixture, Buffer.from(pdf, "base64"));
    await act("keygen");
    await fill("password", pwd);
    await fill("confirm", pwd);
    await submit();
    await nav(1);
    await act("import");
    await click("#drop");
    await shot("import");
    await submit();
    await shot("files");
    await click(".filename");
    await fill("password", "wrong password");
    await click("dialog button[type=submit]");
    await p.waitForSelector("#error:not(:empty)");
    assert.equal(await p.locator("#viewport").count(), 0);
    await fill("password", pwd);
    await click("dialog button[type=submit]");
    await p.waitForSelector("#viewport canvas");
    await shot("preview");
    await click(".viewbar button[data-act=retrieve]");
    await fill("password", "wrong password");
    await p.waitForTimeout(350);
    await fill("path", base + "/out");
    assert.equal(await p.locator("[name=path]").inputValue(), base + "/out");
    await shot("retrieve");
    await click("dialog button[type=submit]");
    await p.waitForSelector("#error:not(:empty)");
    assert(!fs.existsSync(base + "/out/project-report.pdf"));
    await fill("password", pwd);
    await submit();
    assert.deepEqual(
      fs.readFileSync(fixture),
      fs.readFileSync(base + "/out/project-report.pdf"),
    );
    await nav(2);
    await shot("keys");
    await nav(3);
    await act("verify");
    await p.waitForSelector(".passed");
    await shot("security");
    await nav(4);
    await shot("audit");
    await nav(5);
    await shot("settings");
    await click(".switch");
    await p.waitForSelector(".switch b:not(.enabled)");
    await nav(1);
    await act("actions");
    await act("remove");
    await fill("password", "incorrect");
    await click("dialog button[type=submit]");
    await p.waitForSelector("#error:not(:empty)");
    await fill("password", pwd + "2");
    await submit();
    await p.waitForSelector(".empty");
    await nav(2);
    await act("backup");
    await fill("password", pwd);
    await fill("path", base + "/copy.qvk");
    await submit();
    assert(fs.existsSync(base + "/copy.qvk"));
    await nav(5);
    await act("path");
    await fill("path", base + "/another");
    await submit();
    await nav(2);
    await act("restore");
    await fill("path", base + "/copy.qvk");
    await fill("password", pwd);
    await submit();
    await p.waitForSelector(".keycard");
    await act("rotate");
    await fill("old", pwd);
    await fill("password", pwd);
    await fill("confirm", pwd);
    await submit();
    await p.waitForSelector("b.retired");
    await app.evaluate(({ BrowserWindow }) =>
      BrowserWindow.getAllWindows()[0].setContentSize(1000, 620),
    );
    await nav(0);
    await shot("compact");
    await act("keygen");
    await fill("name", "third");
    await fill("password", pwd);
    await fill("confirm", pwd);
    await submit();
    await nav(6);
    await act("multiImport");
    await click("#drop");
    await click("[name=extra]");
    await submit();
    await p.waitForSelector(".entry .multi");
    await nav(6);
    await act("chunkImport");
    assert(await p.locator("[name=chunk]").isChecked());
    await act("close");
    await app.evaluate(({ powerMonitor }) => powerMonitor.emit("lock-screen"));
    await p.waitForSelector(".access");
    assert.equal(await p.locator(".entry").count(), 0);
    await auth(pwd + "2");
    await p.waitForSelector(".quick");
    await nav(1);
    await p.waitForSelector(".entry .multi");

    console.log("PASS");
  } catch (e) {
    if (p) {
      console.log((await p.locator("body").innerText()).slice(-650));
      await p.screenshot({ path: "reports/error.png" });
    }
    throw e;
  } finally {
    await app.close();
  }
})();
