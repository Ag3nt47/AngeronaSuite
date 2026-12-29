#!/usr/bin/env node
/* Render intro_title.html to PNG frames for the README title animation.

   node build_intro.cjs --out <frames dir> [--fps 20] [--stills 0.6,2.2,4.2]

   Then encode, for example:
   ffmpeg -framerate 20 -i frames/i%04d.png -filter_complex \
     "split[a][b];[a]palettegen=max_colors=128:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle" \
     -loop 0 assets/angerona-intro.gif
*/
const path = require("path");
const fs = require("fs");
const { chromium } = require("playwright");

function arg(name, fallback) {
  const i = process.argv.indexOf("--" + name);
  return i > 0 ? process.argv[i + 1] : fallback;
}

(async () => {
  const out = arg("out");
  if (!out) throw new Error("--out <dir> is required");
  fs.mkdirSync(out, { recursive: true });
  const fps = Number(arg("fps", "20"));
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1080, height: 300 }, deviceScaleFactor: 1 });
  const errors = [];
  page.on("pageerror", (error) => errors.push(String(error)));
  await page.goto("file://" + path.join(__dirname, "intro_title.html"));
  await page.evaluate(() => window.READY);
  const duration = await page.evaluate(() => window.DURATION);
  const stage = page.locator("#stage");
  const stills = arg("stills", "");
  if (stills) {
    for (const value of stills.split(",")) {
      await page.evaluate((t) => window.seek(t), Number(value));
      await stage.screenshot({ path: path.join(out, `still-${Number(value).toFixed(2)}.png`) });
    }
  } else {
    const frames = Math.round(duration * fps);
    for (let i = 0; i < frames; i++) {
      await page.evaluate((t) => window.seek(t), i / fps);
      await stage.screenshot({ path: path.join(out, `i${String(i).padStart(4, "0")}.png`) });
    }
    console.log(`${frames} frames at ${fps} fps`);
  }
  await browser.close();
  if (errors.length) throw new Error(errors.join("\n"));
})().catch((error) => { console.error(error); process.exit(1); });
