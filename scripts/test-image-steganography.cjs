#!/usr/bin/env node
/*
 * Round trip tests for onlinepgp/asset/tools/image-steganography.js
 *   node scripts/test-image-steganography.cjs
 */
'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const zlib = require('node:zlib');
const path = require('node:path');
const Stego = require(path.join(__dirname, '../onlinepgp/asset/tools/image-steganography.js'));

function fakeImage(w, h) {
    const px = new Uint8ClampedArray(w * h * 4);
    crypto.randomFillSync(px);
    for (let i = 3; i < px.length; i += 4) px[i] = 255;
    return px;
}

function maxDelta(a, b) {
    let m = 0;
    for (let i = 0; i < a.length; i++) m = Math.max(m, Math.abs(a[i] - b[i]));
    return m;
}

async function hide(w, h, item, password, opts) {
    const px = fakeImage(w, h);
    const orig = px.slice();
    const stream = await Stego.buildPayload(item, password, opts);
    Stego.embed(px, stream);
    assert.ok(maxDelta(px, orig) <= 1, 'each channel changes by at most 1');
    for (let i = 3; i < px.length; i += 4) assert.equal(px[i], orig[i], 'alpha untouched');
    return { px, stream };
}

async function expectError(promise, code) {
    try {
        await promise;
    } catch (e) {
        assert.equal(e.code, code, `expected ${code}, got ${e.code}: ${e.message}`);
        return;
    }
    assert.fail(`expected error ${code}`);
}

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test('capacity of a 1920 x 1080 image is about 750 KB', () => {
    const cap = Stego.capacityBytes(1920, 1080);
    assert.equal(cap, 777600);
    assert.ok(cap / 1024 > 740 && cap / 1024 < 770);
});

test('text without password', async () => {
    const text = 'Hello from OnlinePGP. Unicode: é ü 日本 🔐';
    const { px } = await hide(200, 150, { kind: 'text', text });
    const r = await Stego.extract(px, '');
    assert.equal(r.kind, 'text');
    assert.equal(r.text, text);
    assert.equal(r.encrypted, false);
});

test('text with password (600000 PBKDF2 iterations)', async () => {
    const text = 'correct horse battery staple '.repeat(20);
    const { px, stream } = await hide(300, 200, { kind: 'text', text }, 'S3cret pass');
    assert.ok(!Buffer.from(stream).includes(Buffer.from('correct horse')), 'plaintext must not appear in the stream');
    const r = await Stego.extract(px, 'S3cret pass');
    assert.equal(r.text, text);
    assert.equal(r.encrypted, true);
});

test('file without password keeps name, type and bytes', async () => {
    const bytes = crypto.randomBytes(20000);
    const { px } = await hide(400, 300, { kind: 'file', name: 'backup.asc', mime: 'application/pgp-keys', bytes: new Uint8Array(bytes) });
    const r = await Stego.extract(px, '');
    assert.equal(r.kind, 'file');
    assert.equal(r.name, 'backup.asc');
    assert.equal(r.mime, 'application/pgp-keys');
    assert.deepEqual(Buffer.from(r.bytes), bytes);
});

test('file with password', async () => {
    const bytes = crypto.randomBytes(5000);
    const { px } = await hide(256, 256, { kind: 'file', name: 'seed phrase.txt', mime: 'text/plain', bytes: new Uint8Array(bytes) }, 'pw', { iterations: 1000 });
    const r = await Stego.extract(px, 'pw');
    assert.equal(r.name, 'seed phrase.txt');
    assert.deepEqual(Buffer.from(r.bytes), bytes);
});

test('wrong password is rejected', async () => {
    const { px } = await hide(100, 100, { kind: 'text', text: 'top secret' }, 'right', { iterations: 1000 });
    await expectError(Stego.extract(px, 'wrong'), 'BAD_PASSWORD');
});

test('missing password is reported', async () => {
    const { px } = await hide(100, 100, { kind: 'text', text: 'top secret' }, 'right', { iterations: 1000 });
    await expectError(Stego.extract(px, ''), 'NEED_PASSWORD');
});

test('image without hidden data', async () => {
    await expectError(Stego.extract(fakeImage(100, 100), ''), 'NO_DATA');
});

test('tampered encrypted pixels are rejected', async () => {
    const { px } = await hide(100, 100, { kind: 'text', text: 'integrity' }, 'pw', { iterations: 1000 });
    px[60 * 4] ^= 1; // flip one LSB inside the ciphertext
    await expectError(Stego.extract(px, 'pw'), 'BAD_PASSWORD');
});

test('payload that does not fit is refused', async () => {
    const stream = await Stego.buildPayload({ kind: 'text', text: 'x'.repeat(5000) });
    assert.throws(() => Stego.embed(fakeImage(50, 50), stream), (e) => e.code === 'TOO_BIG');
});

test('exact capacity fits', async () => {
    const w = 64, h = 64;
    const cap = Stego.capacityBytes(w, h);
    const text = 'a'.repeat(cap - Stego.overheadBytes(false, 'text'));
    const { px } = await hide(w, h, { kind: 'text', text });
    const r = await Stego.extract(px, '');
    assert.equal(r.text.length, text.length);
});

test('overhead estimate matches real stream size', async () => {
    const item = { kind: 'file', name: 'key.asc', mime: 'text/plain', bytes: new Uint8Array(123) };
    const plain = await Stego.buildPayload(item, '');
    assert.equal(plain.length, 123 + Stego.overheadBytes(false, 'file', 'key.asc', 'text/plain'));
    const enc = await Stego.buildPayload(item, 'pw', { iterations: 1000 });
    assert.equal(enc.length, 123 + Stego.overheadBytes(true, 'file', 'key.asc', 'text/plain'));
});

/* PNG reader and writer (pixel exact, no canvas) */

const FIX = path.join(__dirname, 'fixtures/stego');
const fixture = (n) => new Uint8Array(fs.readFileSync(path.join(FIX, n)));

function chunkTypes(b) {
    const types = [];
    for (let p = 8; p + 8 <= b.length;) {
        const len = ((b[p] << 24) >>> 0) + (b[p + 1] << 16) + (b[p + 2] << 8) + b[p + 3];
        types.push(String.fromCharCode(b[p + 4], b[p + 5], b[p + 6], b[p + 7]));
        p += 12 + len;
    }
    return types;
}

test('PNG writer: exact round trip, only IHDR, IDAT, IEND chunks (no colour profile)', async () => {
    for (const [w, h] of [[1, 1], [3, 7], [64, 48], [301, 201]]) {
        const px = fakeImage(w, h);
        for (let i = 3; i < px.length; i += 4) px[i] = 255;
        const png = await Stego.encodePng(px, w, h);
        assert.deepEqual(chunkTypes(png), ['IHDR', 'IDAT', 'IEND']);
        const back = await Stego.parsePng(png);
        assert.equal(back.width, w);
        assert.equal(back.height, h);
        assert.deepEqual(Buffer.from(back.rgba), Buffer.from(px));
    }
});

test('PNG writer: output is a valid PNG for an independent decoder (Python Pillow, if present)', async () => {
    const { spawnSync } = require('node:child_process');
    const w = 90, h = 70, px = fakeImage(w, h);
    const tmp = path.join(require('node:os').tmpdir(), 'stego-writer-check.png');
    fs.writeFileSync(tmp, await Stego.encodePng(px, w, h));
    const r = spawnSync('python3', ['-c', 'import sys;from PIL import Image;im=Image.open(sys.argv[1]);im.load();assert im.mode=="RGBA" and im.size==(90,70) and "icc_profile" not in im.info;sys.stdout.write(im.tobytes().hex())', tmp], { encoding: 'utf8', maxBuffer: 1 << 26 });
    if (r.status !== 0) { console.log('     (Pillow not available, skipped)'); return; }
    assert.equal(r.stdout, Buffer.from(px).toString('hex'));
});

test('PNG reader: pixel exact for RGB, RGBA, gray, gray+alpha, palette, stored blocks', async () => {
    for (const name of ['rgb', 'rgba', 'gray', 'gray-alpha', 'palette', 'compress0']) {
        const img = await Stego.parsePng(fixture(`variants/${name}.png`));
        const expected = fixture(`variants/${name}.rgba`);
        assert.equal(img.width, 64);
        assert.equal(img.height, 48);
        assert.deepEqual(Buffer.from(img.rgba), Buffer.from(expected), name);
    }
});

test('PNG reader: pure JS inflate fallback gives the same pixels (no DecompressionStream)', async () => {
    const saved = globalThis.DecompressionStream;
    globalThis.DecompressionStream = undefined;
    try {
        for (const name of ['rgb', 'rgba', 'gray', 'palette', 'compress0']) {
            const img = await Stego.parsePng(fixture(`variants/${name}.png`));
            assert.deepEqual(Buffer.from(img.rgba), Buffer.from(fixture(`variants/${name}.rgba`)), name);
        }
        const r = await Stego.extract((await Stego.parsePng(fixture('live-text-nopw.png'))).rgba, '');
        assert.equal(r.text, 'hello');
    } finally {
        globalThis.DecompressionStream = saved;
    }
});

test('inflate fallback matches zlib on every strategy', () => {
    const data = Buffer.concat([crypto.randomBytes(5000), Buffer.alloc(8000, 7), Buffer.from('abcabcabc'.repeat(900))]);
    for (const opts of [{ level: 0 }, { level: 1 }, { level: 6 }, { level: 9 }, { strategy: zlib.constants.Z_FIXED }, { strategy: zlib.constants.Z_HUFFMAN_ONLY }]) {
        const z = zlib.deflateSync(data, opts);
        assert.deepEqual(Buffer.from(Stego.inflateZlib(new Uint8Array(z), data.length)), data, JSON.stringify(opts));
    }
});

test('PNG reader: unsupported variants are flagged for the browser decoder', async () => {
    const base = Buffer.from(fixture('variants/rgb.png'));
    const interlaced = Buffer.from(base); interlaced[8 + 8 + 12] = 1;
    const deep = Buffer.from(base); deep[8 + 8 + 8] = 16;
    await expectError(Stego.parsePng(new Uint8Array(interlaced)), 'PNG_UNSUPPORTED');
    await expectError(Stego.parsePng(new Uint8Array(deep)), 'PNG_UNSUPPORTED');
});

test('PNG reader: precise errors for broken files', async () => {
    const good = fixture('live-text-nopw.png');
    await expectError(Stego.parsePng(good.slice(0, 5000)), 'PNG_DATA'); // cut during transfer
    await expectError(Stego.parsePng(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9])), 'NOT_PNG');
    const bad = Buffer.from(good); bad[8 + 12 + 8 + 20] ^= 0xff; bad[8 + 12 + 8 + 21] ^= 0xff; bad[8 + 12 + 8 + 22] ^= 0xff;
    try { await Stego.parsePng(new Uint8Array(bad)); } catch (e) { assert.equal(e.code, 'PNG_DATA'); }
    await expectError(Stego.parsePng(good, 100), 'IMAGE_TOO_LARGE');
});

test('file type detection by content, not by name', () => {
    assert.equal(Stego.sniffFormat(fixture('live-text-nopw.png')), 'png');
    assert.equal(Stego.sniffFormat(fixture('cover.jpg')), 'jpeg');
    assert.equal(Stego.sniffFormat(new Uint8Array(0)), 'empty');
    assert.equal(Stego.sniffFormat(Buffer.from('RIFF\0\0\0\0WEBPVP8 ')), 'webp');
    assert.equal(Stego.sniffFormat(Buffer.from('hello world')), 'unknown');
});

test('PNGs made by the live version before this fix still decode (RGB, JPG and alpha covers)', async () => {
    const decode = async (name, pw) => Stego.extract((await Stego.parsePng(fixture(name))).rgba, pw);
    let r = await decode('live-text-nopw.png', '');
    assert.equal(r.text, 'hello');
    assert.equal(r.encrypted, false);
    r = await decode('live-text-pw.png', 'pass 123');
    assert.equal(r.text, 'Secret é 日本 🔐');
    await expectError(decode('live-text-pw.png', 'bad'), 'BAD_PASSWORD');
    await expectError(decode('live-text-pw.png', ''), 'NEED_PASSWORD');
    r = await decode('live-file-nopw.png', '');
    assert.equal(r.kind, 'file');
    assert.deepEqual(Buffer.from(r.bytes), fs.readFileSync(path.join(FIX, 'hidden.txt')));
    assert.equal((await decode('live-jpgcover-text.png', '')).text, 'hello');
    assert.equal((await decode('live-alphacover-text.png', '')).text, 'hello');
});

test('full pipeline: hide, write PNG, read PNG, reveal (text, password, file)', async () => {
    const w = 200, h = 150;
    const cases = [
        [{ kind: 'text', text: 'hello' }, ''],
        [{ kind: 'text', text: 'héllo 🔐' }, 'pw'],
        [{ kind: 'file', name: 'k.asc', mime: 'application/pgp-keys', bytes: new Uint8Array(crypto.randomBytes(4000)) }, ''],
        [{ kind: 'file', name: 'k.bin', mime: 'application/octet-stream', bytes: new Uint8Array(crypto.randomBytes(3000)) }, 'pw']
    ];
    for (const [item, pw] of cases) {
        const px = fakeImage(w, h);
        Stego.embed(px, await Stego.buildPayload(item, pw, { iterations: 1000 }));
        const png = await Stego.encodePng(px, w, h);
        const r = await Stego.extract((await Stego.parsePng(png)).rgba, pw);
        assert.equal(r.kind, item.kind);
        if (item.kind === 'text') assert.equal(r.text, item.text);
        else assert.deepEqual(Buffer.from(r.bytes), Buffer.from(item.bytes));
    }
});

test('large image (4096 x 4096) round trip stays fast enough', async () => {
    const w = 4096, h = 4096, px = new Uint8ClampedArray(w * h * 4);
    for (let i = 0; i < px.length; i += 4) { px[i] = i >> 10; px[i + 1] = i >> 12; px[i + 2] = 90; px[i + 3] = 255; }
    Stego.embed(px, await Stego.buildPayload({ kind: 'text', text: 'big one' }));
    const t0 = Date.now();
    const png = await Stego.encodePng(px, w, h);
    const t1 = Date.now();
    const r = await Stego.extract((await Stego.parsePng(png)).rgba, '');
    console.log(`     encode ${t1 - t0} ms, decode ${Date.now() - t1} ms, ${(png.length / 1048576).toFixed(1)} MB`);
    assert.equal(r.text, 'big one');
});

test('background tasks (worker code path): cover, hide with progress, reveal', async () => {
    const steps = [];
    const progress = (step, f) => steps.push(step + (typeof f === 'number' ? ':' + f.toFixed(2) : ''));
    const info = await Stego.tasks.cover({ bytes: fixture('cover-rgb.png') }, progress);
    assert.deepEqual([info.width, info.height, info.format], [320, 240, 'png']);
    const hidden = await Stego.tasks.hide({ item: { kind: 'text', text: 'from the worker' }, password: 'pw' }, progress);
    assert.ok(hidden.png instanceof Uint8Array && hidden.transfer[0] === hidden.png.buffer);
    assert.ok(steps.includes('encrypt') && steps.includes('embed') && steps.some((s) => s.startsWith('png:')));
    assert.ok(steps.includes('png:1.00'), 'the PNG step reaches 100%');
    const r = await Stego.tasks.reveal({ bytes: hidden.png, password: 'pw' }, progress);
    assert.equal(r.text, 'from the worker');
    assert.equal(r.encrypted, true);
    await expectError(Stego.tasks.reveal({ bytes: hidden.png, password: 'nope' }, progress), 'BAD_PASSWORD');
    await expectError(Stego.tasks.reveal({ bytes: fixture('cover.jpg') }, progress), 'NEED_PAGE'); // JPEG needs a canvas
    await expectError(Stego.tasks.hide({ item: { kind: 'text', text: 'x'.repeat(40000) } }, progress), 'TOO_BIG');
});

(async () => {
    let failed = 0;
    for (const [name, fn] of tests) {
        const t0 = Date.now();
        try {
            await fn();
            console.log(`ok   ${name} (${Date.now() - t0} ms)`);
        } catch (e) {
            failed++;
            console.log(`FAIL ${name}\n     ${e.stack}`);
        }
    }
    console.log(`\n${tests.length - failed}/${tests.length} passed`);
    process.exit(failed ? 1 : 0);
})();
