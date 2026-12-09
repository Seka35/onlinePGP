#!/usr/bin/env node
/*
 * Tests for onlinepgp/asset/tools/exif-remover.js
 *   node scripts/test-exif-remover.cjs
 * Checks that metadata is found before, absent after, and that JPEG image data is copied
 * byte for byte (no re-encoding). If Python 3 with Pillow is available, it also compares
 * the decoded pixels of every original and cleaned file.
 */
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const Exif = require(path.join(__dirname, '../onlinepgp/asset/tools/exif-remover.js'));

const FIX = path.join(__dirname, 'fixtures/exif');
const read = (n) => new Uint8Array(fs.readFileSync(path.join(FIX, n)));
const has = (bytes, s) => Buffer.from(bytes).includes(Buffer.from(s, 'latin1'));
const field = (rep, label) => (rep.fields.find((f) => f.label === label) || {}).value;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'exif-test-'));
const pairs = [];

function sosOffset(b) {
    for (let p = 2; p + 4 < b.length;) {
        const m = b[p + 1];
        const len = (b[p + 2] << 8) | b[p + 3];
        if (m === 0xda) return p;
        p += 2 + len;
    }
    return -1;
}

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test('JPEG: metadata is read (camera, dates, GPS, XMP, comment, IPTC)', () => {
    const { report } = Exif.process(read('sample.jpg'));
    assert.equal(field(report, 'Camera make'), 'TestCam');
    assert.equal(field(report, 'Camera model'), 'Model X100');
    assert.equal(field(report, 'Software'), 'PhotoEditor 9');
    assert.equal(field(report, 'Date taken'), '2026:11:30 18:45:12');
    assert.equal(field(report, 'Camera serial number'), 'SN123456');
    assert.equal(field(report, 'Editing software (XMP)'), 'TestTool 1.0');
    assert.equal(field(report, 'Comment'), 'secret comment');
    assert.ok(Math.abs(report.gps.lat - -8.658333) < 1e-5, 'latitude south');
    assert.ok(Math.abs(report.gps.lon - 115.21) < 1e-5, 'longitude east');
    const names = report.blocks.map((b) => b.name);
    for (const n of ['EXIF', 'XMP', 'Comment', 'IPTC / Photoshop', 'Data after end of image']) assert.ok(names.includes(n), n);
});

test('JPEG: metadata absent after cleaning, image data byte identical', () => {
    const src = read('sample.jpg');
    const { bytes } = Exif.process(src, { strip: true, keepOrientation: false });
    for (const s of ['Exif\0\0', 'TestCam', 'PhotoEditor', 'SN123456', 'ns.adobe.com/xap', 'secret comment', 'Photoshop 3.0', 'TRAILING']) {
        assert.ok(has(src, s), `fixture contains ${s}`);
        assert.ok(!has(bytes, s), `clean copy must not contain ${s}`);
    }
    const a = Buffer.from(src.subarray(sosOffset(src))).toString('latin1');
    const b = Buffer.from(bytes.subarray(sosOffset(bytes))).toString('latin1');
    assert.ok(a.startsWith(b), 'scan data copied byte for byte (only trailing data removed)');
    assert.equal(b.slice(-2), '\xff\xd9');
    const again = Exif.process(bytes).report;
    assert.equal(again.fields.length, 0);
    assert.equal(again.gps, null);
    fs.writeFileSync(path.join(tmp, 'clean.jpg'), bytes);
    pairs.push([path.join(FIX, 'sample.jpg'), path.join(tmp, 'clean.jpg')]);
});

test('JPEG: keep orientation writes a minimal EXIF with only Orientation', () => {
    const { bytes } = Exif.process(read('sample.jpg'), { strip: true, keepOrientation: true });
    const rep = Exif.process(bytes).report;
    assert.equal(rep.orientation, 6);
    assert.equal(rep.gps, null);
    assert.ok(!has(bytes, 'TestCam'));
    assert.deepEqual(rep.fields.map((f) => f.label), ['Orientation']);
});

test('PNG: text, eXIf and tIME chunks found then removed', () => {
    const src = read('sample.png');
    const { report, bytes } = Exif.process(src, { strip: true });
    assert.equal(field(report, 'Text: Author'), 'Jane Doe');
    assert.equal(field(report, 'Text: Comment'), 'hello itxt');
    assert.equal(field(report, 'Camera make'), 'TestCam');
    assert.ok(report.gps && report.gps.lat < 0);
    assert.ok(field(report, 'Last modified (PNG)'));
    for (const s of ['tEXt', 'iTXt', 'eXIf', 'tIME', 'Jane Doe', 'TestCam']) assert.ok(!has(bytes, s), s);
    assert.ok(has(bytes, 'IDAT') && has(bytes, 'IEND'));
    fs.writeFileSync(path.join(tmp, 'clean.png'), bytes);
    pairs.push([path.join(FIX, 'sample.png'), path.join(tmp, 'clean.png')]);
});

test('WebP: EXIF and XMP chunks removed, VP8X flags and RIFF size fixed', () => {
    const src = read('sample.webp');
    const { report, bytes } = Exif.process(src, { strip: true });
    assert.equal(field(report, 'Camera make'), 'TestCam');
    assert.ok(report.gps);
    assert.ok(!has(bytes, 'EXIF') && !has(bytes, 'XMP ') && !has(bytes, 'TestCam'));
    const riff = bytes[4] | (bytes[5] << 8) | (bytes[6] << 16) | (bytes[7] << 24);
    assert.equal(riff, bytes.length - 8);
    if (Buffer.from(bytes.subarray(12, 16)).toString() === 'VP8X') assert.equal(bytes[20] & 0x0c, 0);
    fs.writeFileSync(path.join(tmp, 'clean.webp'), bytes);
    pairs.push([path.join(FIX, 'sample.webp'), path.join(tmp, 'clean.webp')]);
});

test('HEIC and unknown files are refused with a clear message', () => {
    const heic = new Uint8Array([0, 0, 0, 24, 0x66, 0x74, 0x79, 0x70, 0x68, 0x65, 0x69, 0x63, 0, 0, 0, 0]);
    assert.throws(() => Exif.process(heic), (e) => e.code === 'HEIC');
    assert.throws(() => Exif.process(new Uint8Array(20)), (e) => e.code === 'UNSUPPORTED');
});

test('ZIP writer produces a valid archive', () => {
    const z = Exif.zip([{ name: 'a.jpg', bytes: new Uint8Array([1, 2, 3]) }, { name: 'b.png', bytes: new Uint8Array([4]) }]);
    const f = path.join(tmp, 'out.zip');
    fs.writeFileSync(f, z);
    const py = spawnSync('python3', ['-c', 'import zipfile,sys;z=zipfile.ZipFile(sys.argv[1]);assert z.testzip() is None;print(",".join(z.namelist()))', f], { encoding: 'utf8' });
    if (py.status === null || py.error) return console.log('     (python3 not found, zip structure check skipped)');
    assert.equal(py.status, 0, py.stderr);
    assert.equal(py.stdout.trim(), 'a.jpg,b.png');
});

test('decoded pixels are identical before and after (Pillow)', () => {
    const code = 'import sys\nfrom PIL import Image\nfor a,b in zip(sys.argv[1::2],sys.argv[2::2]):\n  x=Image.open(a).convert("RGBA");y=Image.open(b).convert("RGBA")\n  assert x.size==y.size and x.tobytes()==y.tobytes(), (a,b)\nprint("ok")';
    const py = spawnSync('python3', ['-c', code, ...pairs.flat()], { encoding: 'utf8' });
    if (py.error || /No module named/.test(py.stderr || '')) return console.log('     (Pillow not available, pixel check skipped)');
    assert.equal(py.status, 0, py.stderr);
});

(async () => {
    let failed = 0;
    for (const [name, fn] of tests) {
        try { await fn(); console.log(`ok   ${name}`); }
        catch (e) { failed++; console.log(`FAIL ${name}\n     ${e.stack}`); }
    }
    console.log(`\n${tests.length - failed}/${tests.length} passed`);
    process.exit(failed ? 1 : 0);
})();
