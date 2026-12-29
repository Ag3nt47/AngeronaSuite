/* Render storyboard.html to numbered JPEG frames with headless Chromium.
 *
 *   node render.cjs --timeline <timeline.json> --out <dir> [--scale 1.3333]
 *                   [--from <frame>] [--to <frame>] [--stills 12.5,40,...] [--thumb <file>]
 *
 * Frames are deterministic: each one calls window.seek(frame / fps).
 */
const fs = require("fs");
const path = require("path");
const { chromium } = require("playwright");

function arg(name, fallback) {
  const i = process.argv.indexOf("--" + name);
  return i > 0 ? process.argv[i + 1] : fallback;
}

(async () => {
  const timeline = JSON.parse(fs.readFileSync(arg("timeline"), "utf8"));
  const out = arg("out");
  fs.mkdirSync(out, { recursive: true });
  const scale = parseFloat(arg("scale", "1"));
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: scale });
  page.on("pageerror", e => { console.error("PAGE ERROR", e.message); process.exitCode = 1; });
  page.on("console", m => { if (m.type() === "error") console.error("CONSOLE", m.text()); });
  await page.addInitScript(t => { window.TIMELINE = t; }, timeline);
  await page.goto("file://" + path.join(__dirname, "storyboard.html"));
  await page.evaluate(() => window.READY);
  const modules = await page.evaluate(() => window.MODULE_COUNT);
  if (modules !== 86) throw new Error("module wall lists " + modules + " entries, expected 86");

  const thumb = arg("thumb");
  if (thumb) {
    await page.evaluate(() => window.seek("thumb"));
    await page.screenshot({ path: thumb, type: thumb.endsWith(".png") ? "png" : "jpeg", ...(thumb.endsWith(".png") ? {} : { quality: 95 }) });
  }
  const stills = arg("stills");
  if (stills) {
    for (const s of stills.split(",")) {
      await page.evaluate(t => window.seek(t), parseFloat(s));
      await page.screenshot({ path: path.join(out, "still-" + parseFloat(s).toFixed(2).padStart(7, "0") + ".jpg"), type: "jpeg", quality: 88 });
    }
  }
  if (arg("from") !== undefined) {
    const fps = timeline.fps;
    const last = Math.min(parseInt(arg("to"), 10), Math.ceil(timeline.total * fps));
    for (let f = parseInt(arg("from"), 10); f < last; f++) {
      await page.evaluate(t => window.seek(t), f / fps);
      await page.screenshot({ path: path.join(out, "f" + String(f).padStart(6, "0") + ".jpg"), type: "jpeg", quality: 95 });
    }
  }
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
