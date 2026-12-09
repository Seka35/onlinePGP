#!/usr/bin/env node
/*
 * Main thread responsiveness of /tools/image-steganography/ with a large photo, in an emulated
 * Pixel 7 with CPU throttling (Playwright + Chromium).
 *   node scripts/perf-image-steganography.cjs <baseUrl> <photo.jpg> [throttle=4] [password]
 * Prints hide and reveal durations, the longest main thread task (long tasks API) and
 * whether the hidden text comes back.
 */
let pw;
try { pw = require('playwright'); } catch (e) { pw = require('/workspace/pgptest/node_modules/playwright'); }
const { chromium, devices } = pw;
const fs = require('fs');
const [base, image, rate = '4', pw = ''] = process.argv.slice(2);
(async () => {
  const b = await chromium.launch();
  const ctx = await b.newContext({ ...devices['Pixel 7'], acceptDownloads: true });
  await ctx.addInitScript(() => {
    window.__long = [];
    try { new PerformanceObserver((l) => { for (const e of l.getEntries()) window.__long.push(Math.round(e.duration)); }).observe({ type: 'longtask', buffered: true }); } catch (e) {}
  });
  const p = await ctx.newPage();
  const cdp = await ctx.newCDPSession(p);
  await p.goto(base + '/tools/image-steganography/', { waitUntil: 'load' });
  await cdp.send('Emulation.setCPUThrottlingRate', { rate: Number(rate) });
  const reset = () => p.evaluate(() => { const l = window.__long; window.__long = []; return l; });
  await reset();
  const t0 = Date.now();
  await p.setInputFiles('#stegoCoverInput', image);
  await p.waitForFunction(() => !document.getElementById('stegoCapacity').hidden || /error/.test(document.getElementById('stegoEncStatus').className), null, { timeout: 600000 });
  const loadMs = Date.now() - t0; const loadLong = await reset();
  const status = await p.textContent('#stegoEncStatus');
  const max = (a) => a.length ? Math.max(...a) : 0;
  if (/error/.test(await p.getAttribute('#stegoEncStatus', 'class'))) { console.log(JSON.stringify({ image, loadMs, loadLongMax: max(loadLong), error: status })); await b.close(); return; }
  await p.fill('#stegoText', 'hello from a big photo');
  if (pw) { await p.fill('#stegoEncPassword', pw); await p.fill('#stegoEncPassword2', pw); }
  const t1 = Date.now();
  await p.evaluate(() => { window.__ticks = 0; window.__probe = setInterval(() => window.__ticks++, 50); });
  await p.click('#stegoEncodeBtn');
  await p.waitForFunction(() => !document.getElementById('stegoEncResult').hidden || /error/.test(document.getElementById('stegoEncStatus').className), null, { timeout: 700000 });
  const hideMs = Date.now() - t1; const hideLong = await reset();
  const ticks = await p.evaluate(() => { clearInterval(window.__probe); return window.__ticks; });
  const [dl] = await Promise.all([p.waitForEvent('download'), p.click('#stegoDownloadBtn')]);
  const out = '/tmp/perf-out.png'; await dl.saveAs(out);
  await p.click('.stego-mode-btn[data-mode=decode]');
  await p.setInputFiles('#stegoDecInput', out);
  if (pw) await p.fill('#stegoDecPassword', pw);
  const t2 = Date.now();
  await p.click('#stegoDecodeBtn');
  await p.waitForFunction(() => /success|error|warn/.test(document.getElementById('stegoDecStatus').className), null, { timeout: 700000 });
  const revealMs = Date.now() - t2; const revealLong = await reset();
  const text = await p.inputValue('#stegoDecText');
  console.log(JSON.stringify({ image: image.split('/').pop(), throttle: rate, loadMs, loadLongMax: max(loadLong), hideMs, hideLongMax: max(hideLong), hideLongTotal: hideLong.reduce((s, x) => s + x, 0), timerTicks: ticks, expectedTicks: Math.round(hideMs / 50), revealMs, revealLongMax: max(revealLong), pngMB: +(fs.statSync(out).size / 1048576).toFixed(1), revealOk: text === 'hello from a big photo' }));
  await b.close();
})();
