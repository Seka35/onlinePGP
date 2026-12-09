#!/usr/bin/env node
/*
 * Round trip tests for onlinepgp/asset/tools/image-steganography.js
 *   node scripts/test-image-steganography.cjs
 */
'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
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
