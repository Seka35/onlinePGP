#!/usr/bin/env node
/*
 * Browser end to end test of /tools/image-steganography/ (hide, download, reveal).
 *
 *   STEGO_IMAGES=/path/to/real/images node scripts/test-image-steganography-browser.cjs [--only=pixel,webkit]
 *
 * Needs Playwright (npm i playwright, then npx playwright install chromium webkit).
 * STEGO_IMAGES is a folder of real photos (JPG, PNG, WebP). Without it, the images in
 * scripts/fixtures/stego are used. Runs desktop Chromium, Android Chrome emulation (Pixel 7,
 * Galaxy S9+) and WebKit (desktop Safari engine and iPhone emulation) when installed.
 * For each image: text without password, text with password, small file without and with password.
 * The PNG is downloaded, checked (only IHDR, IDAT and IEND chunks, alpha 255 everywhere), then
 * revealed in a fresh page with the file given an EMPTY MIME type and a gallery style name, like
 * some Android pickers do. PNGs made by the previous live version are revealed too.
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const os = require('node:os');
const assert = require('node:assert/strict');
let pw;
try { pw = require('playwright'); } catch (e) { try { pw = require('/workspace/pgptest/node_modules/playwright'); } catch (e2) { console.log('Playwright is not installed, skipping the browser test.'); process.exit(0); } }
const Stego = require(path.join(__dirname, '../onlinepgp/asset/tools/stego-core.js'));

const SITE = path.join(__dirname, '../onlinepgp');
const FIX = path.join(__dirname, 'fixtures/stego');
const IMG_DIR = process.env.STEGO_IMAGES || FIX;
const only = ((process.argv.find((a) => a.startsWith('--only=')) || '').slice(7).split(',').filter(Boolean));
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.webp': 'image/webp', '.png': 'image/png', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.ico': 'image/x-icon' };

function serve() {
    return new Promise((resolve) => {
        const srv = http.createServer((req, res) => {
            let p = decodeURIComponent(req.url.split('?')[0]);
            if (p.endsWith('/')) p += 'index.html';
            const f = path.join(SITE, p);
            if (!f.startsWith(SITE) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404); res.end('nf'); return; }
            res.writeHead(200, { 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream' });
            fs.createReadStream(f).pipe(res);
        }).listen(0, '127.0.0.1', () => resolve(srv));
    });
}

const envs = [
    { name: 'desktop-chromium', browser: 'chromium', ctx: { viewport: { width: 1280, height: 900 } } },
    { name: 'android-pixel7-chromium', browser: 'chromium', device: 'Pixel 7' },
    { name: 'android-galaxy-s9-chromium', browser: 'chromium', device: 'Galaxy S9+' },
    { name: 'desktop-webkit', browser: 'webkit', ctx: { viewport: { width: 1280, height: 900 } } },
    { name: 'ios-iphone14-webkit', browser: 'webkit', device: 'iPhone 14' }
].filter((e) => !only.length || only.some((o) => e.name.includes(o)));

const images = fs.readdirSync(IMG_DIR).filter((n) => /\.(jpe?g|png|webp)$/i.test(n) && !/^live-/.test(n) && !/^ctf-/.test(n) && !/^cover-alpha/.test(n) || IMG_DIR === FIX && /^cover/.test(n)).sort();
const fileToHide = fs.readFileSync(path.join(FIX, 'hidden.txt'));

const results = [];
let failures = 0;

async function hide(page, coverPath, scenario) {
    await page.goto(page.__base + '/tools/image-steganography/', { waitUntil: 'load' });
    await page.setInputFiles('#stegoCoverInput', coverPath);
    await page.waitForFunction(() => {
        const box = document.getElementById('stegoCapacity');
        const st = document.getElementById('stegoEncStatus');
        return (box && !box.hidden) || (st && st.classList.contains('error'));
    }, null, { timeout: 120000 });
    const coverErr = await page.evaluate(() => { const st = document.getElementById('stegoEncStatus'); return st.classList.contains('error') ? st.textContent : ''; });
    if (coverErr) throw new Error('cover rejected: ' + coverErr);
    if (scenario.kind === 'text') await page.fill('#stegoText', scenario.text);
    else {
        await page.check('input[name=stegoKind][value=file]');
        await page.setInputFiles('#stegoHiddenFile', { name: 'key.asc', mimeType: 'application/pgp-keys', buffer: fileToHide });
    }
    if (scenario.pw) { await page.fill('#stegoEncPassword', scenario.pw); await page.fill('#stegoEncPassword2', scenario.pw); }
    if (scenario.layout || scenario.raw) await setAdvanced(page, 'stegoEnc', scenario.layout || {}, scenario.raw);
    await page.click('#stegoEncodeBtn');
    await page.waitForFunction(() => {
        const r = document.getElementById('stegoEncResult');
        const st = document.getElementById('stegoEncStatus');
        return (r && !r.hidden) || (st && st.classList.contains('error'));
    }, null, { timeout: 180000 });
    const err = await page.evaluate(() => { const st = document.getElementById('stegoEncStatus'); return st.classList.contains('error') ? st.textContent : ''; });
    if (err) throw new Error('encode failed: ' + err);
    const [dl] = await Promise.all([page.waitForEvent('download'), page.click('#stegoDownloadBtn')]);
    const out = path.join(os.tmpdir(), `stego-e2e-${process.pid}-${Math.random().toString(36).slice(2)}.png`);
    await dl.saveAs(out);
    return fs.readFileSync(out);
}

/* Opens the collapsed Advanced options and sets the method. */
async function setAdvanced(page, prefix, layout, raw) {
    const details = prefix === 'stegoEnc' ? '#stegoEncAdvanced' : '#stegoDecAdvanced';
    assert.equal(await page.$eval(details, (d) => d.open), false, 'advanced options must be collapsed by default');
    await page.click(details + ' > summary');
    if (prefix === 'stegoDec') await page.check('input[name=stegoDecMode][value=' + (raw ? 'raw' : 'manual') + ']');
    if (layout.bits) await page.selectOption('#' + prefix + 'Bits', String(layout.bits));
    if (layout.channels) await page.selectOption('#' + prefix + 'Channels', layout.channels);
    if (layout.order) await page.selectOption('#' + prefix + 'Order', layout.order);
    if (layout.bitOrder) await page.selectOption('#' + prefix + 'BitOrder', layout.bitOrder);
    if (layout.scramble) await page.check('#' + prefix + 'Scramble');
    if (raw && prefix === 'stegoEnc') await page.check('#stegoEncRaw');
}

async function reveal(page, png, name, password, adv) {
    await page.goto(page.__base + '/tools/image-steganography/', { waitUntil: 'load' });
    await page.click('.stego-mode-btn[data-mode=decode]');
    await page.setInputFiles('#stegoDecInput', { name, mimeType: '', buffer: png });
    if (password) await page.fill('#stegoDecPassword', password);
    if (adv) await setAdvanced(page, 'stegoDec', adv.layout || {}, adv.raw);
    await page.click('#stegoDecodeBtn');
    await page.waitForFunction(() => {
        const st = document.getElementById('stegoDecStatus');
        return st && /success|error|warn/.test(st.className);
    }, null, { timeout: 120000 });
    return page.evaluate(() => {
        const st = document.getElementById('stegoDecStatus');
        return {
            status: st.className.replace('tool-status', '').trim(),
            message: st.textContent,
            text: document.getElementById('stegoDecTextRow').hidden ? null : document.getElementById('stegoDecText').value,
            fileName: document.getElementById('stegoDecFileRow').hidden ? null : document.getElementById('stegoDecFileName').textContent
        };
    });
}

async function analyze(page, buf, name) {
    await page.goto(page.__base + '/tools/image-steganography/', { waitUntil: 'load' });
    await page.click('.stego-mode-btn[data-mode=analyze]');
    await page.setInputFiles('#stegoAnaInput', { name, mimeType: '', buffer: buf });
    await page.click('#stegoAnaBtn');
    await page.waitForFunction(() => {
        const st = document.getElementById('stegoAnaStatus');
        return st && /success|error|warn/.test(st.className) || !document.getElementById('stegoAnaResult').hidden;
    }, null, { timeout: 180000 });
    return page.evaluate(() => ({
        status: document.getElementById('stegoAnaStatus').className.replace('tool-status', '').trim(),
        message: document.getElementById('stegoAnaStatus').textContent,
        hits: Array.from(document.querySelectorAll('#stegoAnaHits .stego-hit')).map((h) => ({ label: h.querySelector('.stego-hit-label').textContent, title: h.querySelector('.stego-hit-title').textContent, badge: h.querySelector('.stego-badge').textContent })),
        appended: document.getElementById('stegoAnaAppended').hidden ? null : document.getElementById('stegoAnaAppendedText').textContent,
        chunks: document.getElementById('stegoAnaChunks').hidden ? [] : Array.from(document.querySelectorAll('#stegoAnaChunkRows tr')).map((r) => r.firstChild.textContent)
    }));
}

async function download(page, selector) {
    const [dl] = await Promise.all([page.waitForEvent('download'), page.click(selector)]);
    const out = path.join(os.tmpdir(), `stego-dl-${process.pid}-${Math.random().toString(36).slice(2)}`);
    await dl.saveAs(out);
    return { name: dl.suggestedFilename(), bytes: fs.readFileSync(out) };
}

async function checkPng(png, coverName) {
    const types = [];
    for (let p = 8; p + 8 <= png.length;) {
        const len = png.readUInt32BE(p);
        types.push(png.toString('latin1', p + 4, p + 8));
        p += 12 + len;
    }
    assert.deepEqual(types, ['IHDR', 'IDAT', 'IEND'], 'unexpected chunks ' + types.join(','));
    const img = await Stego.parsePng(new Uint8Array(png), 1 << 26);
    for (let i = 3; i < img.rgba.length; i += 4) if (img.rgba[i] !== 255) throw new Error('alpha is not 255 at pixel ' + (i >> 2));
    return { w: img.width, h: img.height, kb: Math.round(png.length / 1024) };
}

async function run() {
    const srv = await serve();
    const base = 'http://127.0.0.1:' + srv.address().port;
    const browsers = {};
    for (const env of envs) {
        let b = browsers[env.browser];
        if (!b) {
            try { b = browsers[env.browser] = await pw[env.browser].launch(); }
            catch (e) { console.log(`SKIP ${env.name}: ${env.browser} cannot start (${String(e.message).split('\n')[0]})`); browsers[env.browser] = null; continue; }
        }
        if (b === null) { console.log(`SKIP ${env.name}`); continue; }
        const opts = Object.assign({ acceptDownloads: true }, env.device ? pw.devices[env.device] : env.ctx);
        const ctx = await b.newContext(opts);
        const errors = [];
        const newPage = async () => {
            const p = await ctx.newPage();
            p.__base = base;
            p.on('pageerror', (e) => errors.push('pageerror: ' + e.message));
            p.on('console', (m) => { if (m.type() === 'error' && !/^\[stego\]|favicon|Failed to load resource|googlesyndication|adsbygoogle|fonts\.|Report Only/i.test(m.text())) errors.push(m.text().slice(0, 200)); });
            return p;
        };
        const scenarios = [
            { id: 'text', kind: 'text', text: 'hello' },
            { id: 'text+pw', kind: 'text', text: 'Mot de passe \u00e9\u00e8 \u65e5\u672c \ud83d\udd10', pw: 'S3cret pass' },
            { id: 'file', kind: 'file' },
            { id: 'file+pw', kind: 'file', pw: 'pw 42' }
        ];
        for (const img of images) {
            for (const sc of scenarios) {
                const label = `${env.name} | ${img} | ${sc.id}`;
                const t0 = Date.now();
                try {
                    const page = await newPage();
                    const png = await hide(page, path.join(IMG_DIR, img), sc);
                    await page.close();
                    const info = await checkPng(png, img);
                    const page2 = await newPage();
                    const r = await reveal(page2, png, '17931.png', sc.pw || '');
                    await page2.close();
                    assert.equal(r.status, 'success', 'reveal failed: ' + r.message);
                    if (sc.kind === 'text') assert.equal(r.text, sc.text);
                    else assert.match(r.fileName, /^key\.asc \(/);
                    results.push({ label, ok: true });
                    console.log(`ok   ${label}  (${info.w}x${info.h}, PNG ${info.kb} KB, ${Date.now() - t0} ms)`);
                } catch (e) {
                    failures++;
                    results.push({ label, ok: false });
                    console.log(`FAIL ${label}: ${e.message}`);
                }
            }
        }
        // PNGs produced by the version that was live before the fix
        for (const [name, pass, expect] of [['live-text-nopw.png', '', 'hello'], ['live-text-pw.png', 'pass 123', 'Secret \u00e9 \u65e5\u672c \ud83d\udd10'], ['live-jpgcover-text.png', '', 'hello'], ['live-alphacover-text.png', '', 'hello']]) {
            const label = `${env.name} | previous version PNG ${name}`;
            try {
                const page = await newPage();
                const r = await reveal(page, fs.readFileSync(path.join(FIX, name)), '17931.png', pass);
                await page.close();
                assert.equal(r.status, 'success', r.message);
                assert.equal(r.text, expect);
                console.log(`ok   ${label}`);
            } catch (e) { failures++; console.log(`FAIL ${label}: ${e.message}`); }
        }
        // Advanced methods (first image only, they all share the same code path)
        const advImg = path.join(IMG_DIR, images[0]);
        const advanced = [
            { id: 'b2,bgr,msb,yx + password, auto detected', kind: 'text', text: 'advanced \u00e9 method', pw: 'adv pw', layout: { bits: 2, channels: 'bgr', order: 'cols', bitOrder: 'lsb' }, expectLabel: 'b2,bgr,msb,yx' },
            { id: 'scrambled order + password', kind: 'text', text: 'scrambled secret', pw: 'scramble pw', layout: { scramble: true }, wrongPw: 'not it' },
            { id: 'file, b4,r', kind: 'file', layout: { bits: 4, channels: 'r' } },
            { id: 'raw CTF b1,g,msb,xy', kind: 'text', text: 'flag{raw_' + env.name + '}', raw: true, layout: { channels: 'g', bitOrder: 'lsb' } }
        ];
        let rawPng = null;
        for (const sc of advanced) {
            const label = `${env.name} | ${images[0]} | advanced: ${sc.id}`;
            try {
                const page = await newPage();
                const png = await hide(page, advImg, sc);
                await page.close();
                if (sc.raw) rawPng = png;
                const page2 = await newPage();
                const r = await reveal(page2, png, 'adv.png', sc.pw || '', sc.raw ? { raw: true, layout: sc.layout } : null);
                if (sc.wrongPw) {
                    const w = await reveal(page2, png, 'adv.png', sc.wrongPw);
                    assert.notEqual(w.status, 'success', 'wrong password must fail');
                }
                await page2.close();
                assert.equal(r.status, 'success', 'reveal failed: ' + r.message);
                if (sc.raw) assert.ok(r.text.startsWith(sc.text), 'raw text: ' + r.text.slice(0, 40));
                else if (sc.kind === 'text') assert.equal(r.text, sc.text);
                else assert.match(r.fileName, /^key\.asc \(/);
                if (sc.expectLabel) assert.match(r.message, new RegExp(sc.expectLabel));
                results.push({ label, ok: true });
                console.log(`ok   ${label}  -> "${r.message.slice(0, 90)}"`);
            } catch (e) { failures++; results.push({ label, ok: false }); console.log(`FAIL ${label}: ${e.message}`); }
        }
        // Analyze (CTF) tab
        const anaCases = [];
        if (rawPng) anaCases.push(['raw CTF image made here', rawPng, (r) => { assert.equal(r.hits[0].label, 'b1,g,msb,xy'); assert.equal(r.hits[0].badge, 'FLAG'); }]);
        for (const f of fs.readdirSync(FIX).filter((n) => /^ctf-.*\.png$/.test(n))) {
            const want = f.replace(/^ctf-|\.png$/g, '');
            anaCases.push(['third party ' + f, fs.readFileSync(path.join(FIX, f)), (r) => {
                assert.ok(r.hits.length, 'no hit');
                assert.equal(r.hits[0].label, want.split('_')[1].replace(/-/g, ','));
            }]);
        }
        const zip = Buffer.concat([Buffer.from('PK\x03\x04'), Buffer.alloc(300, 7)]);
        anaCases.push(['PNG with a ZIP after IEND', Buffer.concat([fs.readFileSync(path.join(FIX, 'cover-rgb.png')), zip]), (r) => { assert.match(r.appended, /ZIP/); assert.ok(r.chunks.includes('IHDR')); }]);
        anaCases.push(['JPEG with data after EOI', Buffer.concat([fs.readFileSync(path.join(FIX, 'cover.jpg')), Buffer.from('flag{after_the_jpeg_end}')]), (r) => { assert.match(r.appended, /after the end of the JPEG/); }]);
        for (const [what, buf, check] of anaCases) {
            const label = `${env.name} | analyze: ${what}`;
            try {
                const page = await newPage();
                const r = await analyze(page, buf, 'suspect.png');
                assert.notEqual(r.status, 'error', r.message);
                check(r);
                // bit plane viewer: next plane, then download it
                await page.waitForFunction(() => /% of the pixels/.test(document.getElementById('stegoPlaneCaption').textContent), null, { timeout: 60000 });
                await page.click('#stegoPlaneNext');
                await page.waitForFunction(() => /Red plane, bit 1\..*% of the pixels/.test(document.getElementById('stegoPlaneCaption').textContent), null, { timeout: 60000 });
                const plane = await download(page, '#stegoPlaneDownload');
                assert.equal(plane.name, 'bitplane-r1.png');
                assert.equal(plane.bytes.toString('latin1', 1, 4), 'PNG');
                await page.fill('#stegoStrMin', '8');
                await page.click('#stegoStrBtn');
                await page.waitForFunction(() => !document.getElementById('stegoAnaStringsOut').hidden, null, { timeout: 60000 });
                if (r.hits.length) {
                    const hit = await download(page, '#stegoAnaHits .stego-hit-btn');
                    assert.ok(hit.bytes.length > 0);
                }
                if (r.appended) {
                    const ap = await download(page, '#stegoAppendedDownload');
                    assert.ok(ap.bytes.length >= 24);
                }
                await page.close();
                results.push({ label, ok: true });
                console.log(`ok   ${label}  -> ${r.hits.length} hit(s)${r.hits[0] ? ', top ' + r.hits[0].label + ' ' + r.hits[0].badge : ''}${r.appended ? ', appended data' : ''}`);
            } catch (e) { failures++; results.push({ label, ok: false }); console.log(`FAIL ${label}: ${e.message}`); }
        }
        // Error messages
        const msgCases = [
            ['JPEG with a .png name', fs.readFileSync(path.join(FIX, 'cover.jpg')), /JPEG image, not a PNG/],
            ['PNG without hidden data', fs.readFileSync(path.join(FIX, 'cover-rgb.png')), /read correctly.*no hidden data/],
            ['truncated PNG', fs.readFileSync(path.join(FIX, 'live-text-nopw.png')).subarray(0, 300), /incomplete|cut off/],
            ['not an image', Buffer.from('this is not an image at all'), /does not look like an image/]
        ];
        for (const [what, buf, re] of msgCases) {
            const label = `${env.name} | error message: ${what}`;
            try {
                const page = await newPage();
                const r = await reveal(page, buf, '17931.png', '');
                await page.close();
                assert.equal(r.status, 'error');
                assert.match(r.message, re);
                console.log(`ok   ${label}  -> "${r.message.slice(0, 70)}..."`);
            } catch (e) { failures++; console.log(`FAIL ${label}: ${e.message}`); }
        }
        {
            const label = `${env.name} | error message: password cases`;
            try {
                const page = await newPage();
                let r = await reveal(page, fs.readFileSync(path.join(FIX, 'live-text-pw.png')), '17931.png', '');
                assert.equal(r.status, 'warn'); assert.match(r.message, /protected by a password/);
                await page.fill('#stegoDecPassword', 'wrong');
                await page.click('#stegoDecodeBtn');
                await page.waitForFunction(() => /Wrong password/.test(document.getElementById('stegoDecStatus').textContent), null, { timeout: 60000 });
                await page.close();
                console.log(`ok   ${label}`);
            } catch (e) { failures++; console.log(`FAIL ${label}: ${e.message}`); }
        }
        if (errors.length) { console.log(`     console errors in ${env.name}: ${errors.slice(0, 5).join(' || ')}`); failures++; }
        await ctx.close();
    }
    for (const b of Object.values(browsers)) if (b) await b.close();
    srv.close();
    console.log(`\n${results.filter((r) => r.ok).length}/${results.length} round trips passed, ${failures} failure(s) in total`);
    process.exit(failures ? 1 : 0);
}
run().catch((e) => { console.error(e); process.exit(1); });
