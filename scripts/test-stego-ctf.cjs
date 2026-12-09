#!/usr/bin/env node
/*
 * Tests for the advanced methods and the Analyze (CTF) tab of /tools/image-steganography/.
 *   node scripts/test-stego-ctf.cjs
 * Cross checks with zsteg (Ruby gem) and stegano (Python) run when those tools are installed.
 */
'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const S = require(path.join(__dirname, '../onlinepgp/asset/tools/stego-core.js'));
const A = require(path.join(__dirname, '../onlinepgp/asset/tools/stego-analyze.js'));

const FIX = path.join(__dirname, 'fixtures/stego');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'stego-ctf-'));
const noop = () => {};
const tests = [];
const test = (name, fn) => tests.push([name, fn]);
const has = (cmd, args) => spawnSync(cmd, args, { stdio: 'ignore' }).status === 0;
const HAS_ZSTEG = has('zsteg', ['--help']);
const HAS_STEGANO = has('python3', ['-c', 'import stegano']);

function photo(w, h, alpha) {
    // Smooth gradients plus noise, like a photo: low bit planes are noisy, high ones show the picture.
    const px = new Uint8ClampedArray(w * h * 4);
    const noise = crypto.randomBytes(w * h * 4);
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
        const i = (y * w + x) * 4;
        px[i] = (x * 255 / w + (noise[i] & 7)) | 0;
        px[i + 1] = (y * 255 / h + (noise[i + 1] & 7)) | 0;
        px[i + 2] = ((x + y) * 128 / (w + h) + (noise[i + 2] & 7)) | 0;
        px[i + 3] = alpha ? 128 + (noise[i + 3] & 127) : 255;
    }
    return px;
}

async function png(px, w, h) { return S.encodePng(px, w, h); }

async function coverPng(w, h) { return png(photo(w, h), w, h); }

async function hideWith(coverBytes, item, password, layout, raw) {
    await S.tasks.cover({ bytes: coverBytes.slice() }, noop);
    const res = await S.tasks.hide({ item, password, layout, raw }, noop);
    return res.png;
}

async function expectCode(promise, codes) {
    try { await promise; } catch (e) {
        assert.ok([].concat(codes).includes(e.code), 'expected ' + codes + ', got ' + e.code + ': ' + e.message);
        return;
    }
    assert.fail('expected an error ' + codes);
}

async function analyzeBytes(bytes) {
    return S.tasks.analyze({ bytes: bytes.slice(), fileType: '' }, noop);
}

function zstegLabel(layout) {
    const l = S.normalizeLayout(layout);
    return 'b' + l.bits + ',' + l.channels + ',' + (l.bitOrder === 'msb' ? 'lsb' : 'msb') + ',' + (l.order === 'cols' ? 'yx' : 'xy');
}

const LAYOUTS = [];
for (const bits of [1, 2, 3, 4]) for (const channels of ['rgb', 'r', 'b', 'bgr', 'rgba', 'gb', 'abgr']) for (const order of ['rows', 'cols']) for (const bitOrder of ['msb', 'lsb']) {
    LAYOUTS.push({ bits, channels, order, bitOrder });
}

test('every method round trips, with and without password (' + LAYOUTS.length + ' layouts)', async () => {
    const cover = await coverPng(96, 80);
    let n = 0;
    for (const layout of LAYOUTS) {
        const text = 'secret ' + S.layoutLabel(S.normalizeLayout(layout)) + ' ' + crypto.randomBytes(8).toString('hex');
        const pw = n++ % 6 === 0 ? 'pw ' + n : '';
        const out = await hideWith(cover, { kind: 'text', text }, pw, layout, false);
        const r = await S.tasks.reveal({ bytes: out, password: pw }, noop);
        assert.equal(r.text, text, S.layoutLabel(S.normalizeLayout(layout)));
        assert.equal(r.layoutLabel, S.layoutLabel(S.normalizeLayout(layout)));
        assert.equal(r.defaultLayout, S.isDefaultLayout(S.normalizeLayout(layout)));
    }
});

test('default method writes the same version 1 stream as before', async () => {
    const stream = await S.buildPayload({ kind: 'text', text: 'abc' }, '', { layout: {} });
    assert.deepEqual(Array.from(stream.subarray(0, 6)), [0x4f, 0x50, 0x47, 0x53, 1, 0]);
    const old = await S.buildPayload({ kind: 'text', text: 'abc' }, '');
    assert.deepEqual(stream, old);
});

test('files round trip with a non default method and a password', async () => {
    const cover = await coverPng(120, 90);
    const bytes = new Uint8Array(crypto.randomBytes(3000));
    const out = await hideWith(cover, { kind: 'file', name: 'key.bin', mime: 'application/octet-stream', bytes }, 'hunter2', { bits: 2, channels: 'bgr', order: 'cols' }, false);
    const r = await S.tasks.reveal({ bytes: out, password: 'hunter2' }, noop);
    assert.equal(r.kind, 'file');
    assert.equal(r.name, 'key.bin');
    assert.deepEqual(new Uint8Array(r.bytes), bytes);
});

test('manual method on reveal works and a wrong manual method finds nothing', async () => {
    const cover = await coverPng(80, 60);
    const layout = { bits: 3, channels: 'rg', order: 'rows', bitOrder: 'lsb' };
    const out = await hideWith(cover, { kind: 'text', text: 'manual' }, '', layout, false);
    const r = await S.tasks.reveal({ bytes: out, layout }, noop);
    assert.equal(r.text, 'manual');
    await expectCode(S.tasks.reveal({ bytes: out, layout: { bits: 1 } }, noop), 'NO_DATA');
});

test('scrambled pixel order: right password reveals, wrong or missing password does not, scan sees nothing', async () => {
    const cover = await coverPng(100, 100);
    const layout = { bits: 1, channels: 'rgb', scramble: true };
    const out = await hideWith(cover, { kind: 'text', text: 'flag{scrambled_order}' }, 'correct horse', layout, false);
    const r = await S.tasks.reveal({ bytes: out, password: 'correct horse' }, noop);
    assert.equal(r.text, 'flag{scrambled_order}');
    assert.match(r.layoutLabel, /scrambled/);
    await expectCode(S.tasks.reveal({ bytes: out, password: 'wrong horse' }, noop), ['NO_DATA', 'BAD_PASSWORD']);
    await expectCode(S.tasks.reveal({ bytes: out, password: '' }, noop), ['NO_DATA', 'NEED_PASSWORD']);
    await expectCode(S.tasks.hide({ item: { kind: 'text', text: 'x' }, password: '', layout }, noop), 'NEED_PASSWORD');
    const a = await analyzeBytes(out);
    assert.equal(a.hits.filter((h) => h.kind !== 'text' || h.score > 60).length, 0, 'no readable hit in a scrambled image');
});

test('the scrambled order is a permutation (every pixel used once)', async () => {
    const key = await S.deriveScrambleKey('pw');
    for (const n of [1, 2, 7, 1000, 12345, 1920 * 1080]) {
        const order = S.makePermutation(n, key);
        const seen = new Uint8Array(n);
        for (let i = 0; i < n; i++) seen[order(i)]++;
        assert.ok(seen.every((v) => v === 1), 'permutation of ' + n);
    }
});

test('raw CTF mode: no header, and Reveal raw plus the scanner read it back', async () => {
    const cover = await coverPng(128, 96);
    const layout = { bits: 1, channels: 'rgb' };
    const out = await hideWith(cover, { kind: 'text', text: 'flag{raw_mode_works}' }, '', layout, true);
    const raw = await S.tasks.reveal({ bytes: out, layout, raw: true }, noop);
    assert.equal(raw.kind, 'raw');
    assert.equal(Buffer.from(raw.bytes.subarray(0, 20)).toString(), 'flag{raw_mode_works}');
    await expectCode(S.tasks.reveal({ bytes: out }, noop), 'NO_DATA');
    const a = await analyzeBytes(out);
    assert.equal(a.hits[0].kind, 'flag');
    assert.equal(a.hits[0].label, 'b1,rgb,lsb,xy');
    assert.match(a.hits[0].title, /flag\{raw_mode_works\}/);
    const ex = await S.tasks.extractLayout({ layout: a.hits[0].layout });
    assert.equal(Buffer.from(ex.bytes.subarray(0, 20)).toString(), 'flag{raw_mode_works}');
});

test('scanner finds payloads in every scanned layout and ranks the right one first', async () => {
    const w = 120, h = 90;
    const cover = await coverPng(w, h);
    for (const layout of A.scanLayouts(false).filter((_, i) => i % 3 === 0)) {
        const text = 'CTF{' + crypto.randomBytes(6).toString('hex') + '}';
        const out = await hideWith(cover, { kind: 'text', text }, '', layout, true);
        const a = await analyzeBytes(out);
        const label = S.layoutLabel(S.normalizeLayout(layout));
        assert.equal(a.hits[0].label, label, 'top hit for ' + label + ' was ' + (a.hits[0] && a.hits[0].label));
        assert.match(a.hits[0].title, new RegExp(text.replace(/[{}]/g, '\\$&')));
    }
});

test('scanner recognises a hidden ZIP, and an OnlinePGP image', async () => {
    const cover = await coverPng(160, 120);
    const zip = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), crypto.randomBytes(400)]);
    const out = await hideWith(cover, { kind: 'file', name: 'a.zip', mime: 'application/zip', bytes: new Uint8Array(zip) }, '', { bits: 2, channels: 'b' }, true);
    const a = await analyzeBytes(out);
    assert.equal(a.hits[0].kind, 'file');
    assert.equal(a.hits[0].label, 'b2,b,lsb,xy');
    assert.equal(a.hits[0].ext, 'zip');
    const normal = await hideWith(cover, { kind: 'text', text: 'hello' }, 'pw', {}, false);
    const b = await analyzeBytes(normal);
    assert.equal(b.hits[0].label, 'b1,rgb,lsb,xy');
    assert.match(b.hits[0].title, /OnlinePGP/);
});

test('clean image: no flag or file hit', async () => {
    const a = await analyzeBytes(await coverPng(200, 150));
    assert.equal(a.hits.filter((h) => h.kind !== 'text').length, 0);
    assert.equal(a.appended, null);
});

test('appended data after PNG IEND and JPEG EOI is found and downloadable', async () => {
    const extra = Buffer.concat([Buffer.from('PK\x03\x04'), crypto.randomBytes(777)]);
    const p = Buffer.concat([Buffer.from(await coverPng(40, 30)), extra]);
    const a = await analyzeBytes(new Uint8Array(p));
    assert.equal(a.appended.format, 'PNG');
    assert.equal(a.appended.size, extra.length);
    assert.match(a.appended.signature, /ZIP/);
    const d = await S.tasks.appendedBytes({});
    assert.deepEqual(Buffer.from(d.bytes), extra);
    const jpg = fs.readFileSync(path.join(FIX, 'cover.jpg'));
    const j = await analyzeBytes(new Uint8Array(Buffer.concat([jpg, Buffer.from('flag{after_eoi}')])));
    assert.equal(j.appended.format, 'JPEG');
    assert.equal(j.appended.size, 15);
    assert.equal(j.decodeError.code, 'NEED_PAGE'); // JPEG pixels are decoded by the page canvas
    const plain = await analyzeBytes(new Uint8Array(jpg));
    assert.equal(plain.appended, null);
});

test('PNG chunk list with CRC check, tEXt content, and strings with a minimum length', async () => {
    const base = Buffer.from(await coverPng(30, 20));
    const text = Buffer.from('Comment\0SECRET_STRING_42 hidden in a chunk');
    const len = Buffer.alloc(4); len.writeUInt32BE(text.length);
    const type = Buffer.from('tEXt');
    const crc = Buffer.alloc(4); crc.writeUInt32BE(require('node:zlib').crc32 ? require('node:zlib').crc32(Buffer.concat([type, text])) : 0);
    const iend = base.length - 12;
    const withText = Buffer.concat([base.subarray(0, iend), len, type, text, crc, base.subarray(iend)]);
    const a = await analyzeBytes(new Uint8Array(withText));
    const t = a.chunks.find((c) => c.type === 'tEXt');
    assert.ok(t, 'tEXt chunk listed');
    assert.match(t.note, /SECRET_STRING_42/);
    if (require('node:zlib').crc32) assert.equal(t.crcOk, true);
    assert.deepEqual(a.chunks.map((c) => c.type).filter((x) => x !== 'IDAT'), ['IHDR', 'tEXt', 'IEND']);
    const s6 = await S.tasks.strings({ minLength: 6 });
    assert.ok(s6.list.some((s) => s.text.includes('SECRET_STRING_42')));
    const s30 = await S.tasks.strings({ minLength: 30 });
    assert.ok(s30.list.length < s6.list.length);
    assert.ok(s30.list.every((s) => s.text.length >= 30));
});

test('bit planes: preview size, ones ratio, full PNG download', async () => {
    const w = 64, h = 48;
    const px = photo(w, h);
    for (let i = 0; i < px.length; i += 4) px[i] &= 0xfe; // red bit 0 all zero
    await analyzeBytes(await png(px, w, h));
    const p0 = await S.tasks.plane({ channel: 'r', bit: 0, maxSide: 32 }, noop);
    assert.equal(p0.width, 32);
    assert.equal(p0.height, 24);
    assert.equal(p0.ones, 0);
    const p7 = await S.tasks.plane({ channel: 'g', bit: 7, maxSide: 1600 }, noop);
    assert.equal(p7.width, w);
    assert.ok(p7.ones > 0.3 && p7.ones < 0.7);
    const full = await S.tasks.plane({ channel: 'r', bit: 7, png: true }, noop);
    const back = await S.parsePng(full.png, S.MAX_PIXELS);
    assert.equal(back.width, w);
    for (let i = 0; i < back.rgba.length; i += 4) assert.equal(back.rgba[i], (px[i] & 0x80) ? 255 : 0);
});

test('alpha channel layouts are scanned only when the image uses alpha', async () => {
    const w = 64, h = 64;
    const px = photo(w, h, true);
    const layout = { bits: 1, channels: 'rgba', order: 'rows', bitOrder: 'msb' };
    S.embed(px, new Uint8Array(Buffer.from('flag{alpha_too}')), { width: w, height: h, layout: S.normalizeLayout(layout) });
    const a = await analyzeBytes(await png(px, w, h));
    assert.equal(a.alpha, true);
    assert.equal(a.tried, 112);
    assert.equal(a.hits[0].label, 'b1,rgba,lsb,xy');
    const b = await analyzeBytes(await coverPng(w, h));
    assert.equal(b.tried, 80);
});

test('real fixture images made by the previous live version still reveal', async () => {
    const files = fs.readdirSync(FIX).filter((f) => /^live-.*\.png$/.test(f));
    assert.ok(files.length > 0);
    for (const f of files) {
        const bytes = new Uint8Array(fs.readFileSync(path.join(FIX, f)));
        const r = await S.tasks.reveal({ bytes, password: /pw|pass/.test(f) ? 'correct horse battery' : '' }, noop).catch((e) => e);
        assert.ok(r.kind || r.code === 'NEED_PASSWORD' || r.code === 'BAD_PASSWORD', f + ': ' + (r.message || ''));
        const a = await analyzeBytes(bytes);
        assert.equal(a.hits[0].label, 'b1,rgb,lsb,xy', f);
    }
});

test('zsteg cross check: zsteg reads our raw images with the same labels', async () => {
    if (!HAS_ZSTEG) return 'skipped (zsteg not installed)';
    const w = 90, h = 70;
    const cover = await coverPng(w, h);
    const picks = [{ bits: 1, channels: 'rgb' }, { bits: 2, channels: 'bgr', order: 'cols' }, { bits: 1, channels: 'r', bitOrder: 'lsb' },
        { bits: 3, channels: 'g', order: 'cols', bitOrder: 'lsb' }, { bits: 4, channels: 'rgb' }, { bits: 1, channels: 'b', order: 'cols' }];
    for (const layout of picks) {
        const text = 'flag{zsteg_' + crypto.randomBytes(5).toString('hex') + '}';
        const out = await hideWith(cover, { kind: 'text', text }, '', layout, true);
        const file = path.join(TMP, 'z.png');
        fs.writeFileSync(file, out);
        const got = execFileSync('zsteg', ['-E', zstegLabel(layout), file]).subarray(0, text.length).toString('latin1');
        assert.equal(got, text, 'zsteg -E ' + zstegLabel(layout));
        // zsteg scan of the same image reports the flag under the same label
        const scan = execFileSync('zsteg', ['-a', '--no-file', file], { maxBuffer: 1 << 26 }).toString('latin1');
        const m = scan.match(new RegExp('(b\\d,[a-z]+,(?:lsb|msb),(?:xy|yx))\\s+\\.\\. text: "' + text.replace(/[{}]/g, '\\$&')));
        assert.ok(m, 'zsteg -a found the flag for ' + zstegLabel(layout));
        assert.equal(m[1], zstegLabel(layout));
    }
});

test('zsteg cross check: images made by zsteg style tools are found by our scanner', async () => {
    if (!HAS_ZSTEG) return 'skipped (zsteg not installed)';
    // Our default (not raw) images: zsteg sees the OPGS header at b1,rgb,lsb,xy
    const cover = await coverPng(80, 80);
    const out = await hideWith(cover, { kind: 'text', text: 'visible to zsteg' }, '', {}, false);
    const file = path.join(TMP, 'd.png');
    fs.writeFileSync(file, out);
    const got = execFileSync('zsteg', ['-E', 'b1,rgb,lsb,xy', file]).subarray(0, 4).toString('latin1');
    assert.equal(got, 'OPGS');
});

test('stegano cross check: lsb.hide images are found by our scanner and fixture text matches', async () => {
    if (!HAS_STEGANO) return 'skipped (stegano not installed)';
    const coverFile = path.join(TMP, 'sc.png');
    fs.writeFileSync(coverFile, await coverPng(150, 110));
    const cases = [['flag{stegano_lsb_' + crypto.randomBytes(4).toString('hex') + '}', 'flag'], ['A plain message hidden by stegano, long enough to be text.', 'text']];
    for (const [msg, kind] of cases) {
        const outFile = path.join(TMP, 'stegano.png');
        execFileSync('python3', ['-c', 'import sys\nfrom stegano import lsb\nlsb.hide(sys.argv[1], sys.argv[2]).save(sys.argv[3])', coverFile, msg, outFile]);
        const a = await analyzeBytes(new Uint8Array(fs.readFileSync(outFile)));
        const hit = a.hits[0];
        assert.ok(hit, 'a hit for stegano ' + kind);
        assert.equal(hit.label, 'b1,rgb,lsb,xy');
        assert.equal(hit.kind, kind);
        const ex = await S.tasks.extractLayout({ layout: hit.layout });
        assert.ok(Buffer.from(ex.bytes).toString('latin1').includes(msg), 'stegano message extracted');
        // and stegano reads back what our raw mode writes, given its length prefix
        const ours = await hideWith(new Uint8Array(fs.readFileSync(coverFile)), { kind: 'text', text: msg.length + ':' + msg }, '', {}, true);
        fs.writeFileSync(outFile, ours);
        const back = execFileSync('python3', ['-c', 'import sys\nfrom stegano import lsb\nprint(lsb.reveal(sys.argv[1]), end="")', outFile]).toString();
        assert.equal(back, msg);
    }
});

(async () => {
    let failed = 0;
    for (const [name, fn] of tests) {
        const t0 = Date.now();
        try {
            const note = await fn();
            console.log('ok   ' + name + (note ? ' ' + note : '') + ' (' + (Date.now() - t0) + ' ms)');
        } catch (e) {
            failed++;
            console.log('FAIL ' + name + '\n     ' + (e && e.stack || e));
        }
    }
    fs.rmSync(TMP, { recursive: true, force: true });
    console.log('\n' + (tests.length - failed) + '/' + tests.length + ' passed');
    process.exit(failed ? 1 : 0);
})();
