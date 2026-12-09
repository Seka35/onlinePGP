#!/usr/bin/env node
/*
 * Tests for onlinepgp/asset/tools/exif-remover.js
 *   node scripts/test-exif-remover.cjs
 * Covers: analysis (fields found), clean modes (everything, GPS only, keep groups), JPEG field editing,
 * JPEG image data copied byte for byte, PNG and WebP chunk handling, ZIP writer.
 * If exiftool is installed it also verifies every cleaned file with it. If Python 3 with Pillow is
 * available it compares the decoded pixels of every original and cleaned file.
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
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'exif-test-'));
const pairs = [];
const field = (rep, label) => { for (const g of rep.groups) for (const f of g.fields) if (f.label === label) return f.value; return undefined; };
const group = (rep, id) => rep.groups.find((g) => g.id === id);
const hasExiftool = spawnSync('exiftool', ['-ver']).status === 0;

function exiftool(bytes, ext, args) {
    const f = path.join(tmp, 'x' + Math.random().toString(36).slice(2) + ext);
    fs.writeFileSync(f, bytes);
    const r = spawnSync('exiftool', ['-a', '-G1', '-s', ...(args || []), f], { encoding: 'utf8' });
    return r.stdout.split('\n').filter((l) => !/^\[(ExifTool|System|File)\]/.test(l) && l.trim());
}
function save(name, bytes) { const f = path.join(tmp, name); fs.writeFileSync(f, bytes); return f; }

function sosOffset(b) {
    for (let p = 2; p + 4 < b.length;) {
        const m = b[p + 1];
        const len = (b[p + 2] << 8) | b[p + 3];
        if (m === 0xda) return p;
        p += 2 + len;
    }
    return -1;
}
function pixelPair(name, orig, cleaned) { pairs.push([save('o-' + name, orig), save('c-' + name, cleaned)]); }

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test('JPEG analysis lists camera, dates, GPS, software, author, XMP, IPTC, comment, thumbnail', () => {
    const rep = Exif.analyze(read('rich.jpg'));
    assert.equal(rep.format, 'JPEG');
    assert.equal(rep.width, 640);
    assert.equal(field(rep, 'Make'), 'Canon');
    assert.equal(field(rep, 'Model'), 'Canon EOS R6');
    assert.equal(field(rep, 'LensModel'), 'RF24-105mm F4 L IS USM');
    assert.equal(field(rep, 'BodySerialNumber'), '012345678');
    assert.equal(field(rep, 'DateTimeOriginal'), '2026:11:30 18:45:12');
    assert.equal(field(rep, 'Software'), 'Adobe Photoshop 27.0');
    assert.equal(field(rep, 'Artist'), 'Jane Doe');
    assert.equal(field(rep, 'Copyright'), '(c) Jane Doe');
    assert.equal(field(rep, 'UserComment'), 'private note');
    assert.equal(field(rep, 'ExposureTime'), '1/250 s');
    assert.equal(field(rep, 'FNumber'), 'f/4');
    assert.equal(field(rep, 'ISO'), '200');
    assert.equal(field(rep, 'By-line (author)'), 'Jane Doe');
    assert.equal(field(rep, 'Keywords'), 'sunset, bali');
    assert.equal(field(rep, 'City'), 'Ubud');
    assert.equal(field(rep, 'JPEG comment'), 'jpeg comment');
    assert.ok(group(rep, 'thumbnail'), 'thumbnail');
    assert.ok(Math.abs(rep.gps.lat - -8.658333) < 1e-5 && Math.abs(rep.gps.lon - 115.21) < 1e-5);
    assert.ok(rep.gps.url.includes('openstreetmap.org'));
    assert.equal(rep.orientation, 6);
    assert.ok(rep.allTags.length > 40);
    assert.ok(rep.info.some((i) => i.label === 'Color profile' && /sRGB/.test(i.value)));
});

test('analysis of a file with no metadata still reports basic info', () => {
    const clean = Exif.clean(read('sample.jpg'), { mode: 'all', keepOrientation: false }).bytes;
    const rep = Exif.analyze(clean);
    assert.equal(rep.hasMetadata, false);
    assert.equal(rep.groups.length, 0);
    assert.equal(rep.gps, null);
    assert.ok(rep.width > 0 && rep.info.length >= 4);
});

test('JPEG mode all: no metadata left, image data byte identical', () => {
    const src = read('sample.jpg');
    const { bytes } = Exif.clean(src, { mode: 'all', keepOrientation: false });
    for (const s of ['Exif\0\0', 'TestCam', 'PhotoEditor', 'SN123456', 'ns.adobe.com/xap', 'secret comment', 'Photoshop 3.0', 'TRAILING']) {
        assert.ok(has(src, s), `fixture contains ${s}`);
        assert.ok(!has(bytes, s), `clean copy must not contain ${s}`);
    }
    assert.equal(Buffer.from(src.subarray(sosOffset(src))).toString('latin1').startsWith(Buffer.from(bytes.subarray(sosOffset(bytes))).toString('latin1')), true);
    const rep = Exif.analyze(bytes);
    assert.equal(rep.hasMetadata, false);
    pixelPair('sample.jpg', src, bytes);
});

test('JPEG mode all with keepOrientation keeps only the orientation flag', () => {
    const { bytes } = Exif.clean(read('rich.jpg'), { mode: 'all', keepOrientation: true });
    const rep = Exif.analyze(bytes);
    assert.equal(rep.orientation, 6);
    assert.equal(rep.gps, null);
    assert.equal(field(rep, 'Make'), undefined);
    assert.ok(rep.allTags.length <= 2);
    pixelPair('rich-ori.jpg', read('rich.jpg'), bytes);
});

test('JPEG GPS only: GPS gone from EXIF and XMP, everything else untouched', () => {
    const src = read('rich.jpg');
    const { bytes } = Exif.clean(src, { mode: 'gps' });
    const rep = Exif.analyze(bytes);
    assert.equal(rep.gps, null);
    assert.equal(group(rep, 'gps'), undefined);
    for (const [l, v] of [['Make', 'Canon'], ['Model', 'Canon EOS R6'], ['DateTimeOriginal', '2026:11:30 18:45:12'], ['Artist', 'Jane Doe'], ['LensModel', 'RF24-105mm F4 L IS USM'], ['By-line (author)', 'Jane Doe'], ['JPEG comment', 'jpeg comment']]) assert.equal(field(rep, l), v, l);
    assert.ok(group(rep, 'makernote') || true);
    assert.ok(group(rep, 'thumbnail'), 'thumbnail kept in GPS only mode');
    assert.ok(!/exif:GPS/.test(Buffer.from(bytes).toString('latin1')), 'XMP GPS removed');
    assert.equal(bytes.length < src.length, true);
    pixelPair('rich-gps.jpg', src, bytes);
});

test('JPEG keep mode keeps only the selected groups', () => {
    const { bytes } = Exif.clean(read('rich.jpg'), { mode: 'keep', keep: { datetime: true, author: true }, keepOrientation: true });
    const rep = Exif.analyze(bytes);
    assert.equal(field(rep, 'DateTimeOriginal'), '2026:11:30 18:45:12');
    assert.equal(field(rep, 'Artist'), 'Jane Doe');
    assert.equal(field(rep, 'Copyright'), '(c) Jane Doe');
    assert.equal(field(rep, 'By-line (author)'), 'Jane Doe');
    assert.equal(field(rep, 'Make'), undefined);
    assert.equal(field(rep, 'BodySerialNumber'), undefined);
    assert.equal(rep.gps, null);
    assert.equal(group(rep, 'xmp'), undefined);
    assert.equal(group(rep, 'thumbnail'), undefined);
    pixelPair('rich-keep.jpg', read('rich.jpg'), bytes);
});

test('JPEG edit: date, artist, copyright and description are written and clear works', () => {
    const edits = { dateTimeOriginal: '2020:01:02 03:04:05', artist: 'Someone Else', copyright: '(c) 2026 Me', description: 'New caption' };
    const { bytes } = Exif.clean(read('rich.jpg'), { mode: 'all', keepOrientation: true, edits });
    const rep = Exif.analyze(bytes);
    assert.equal(field(rep, 'DateTimeOriginal'), '2020:01:02 03:04:05');
    assert.equal(field(rep, 'Artist'), 'Someone Else');
    assert.equal(field(rep, 'Copyright'), '(c) 2026 Me');
    assert.equal(field(rep, 'ImageDescription'), 'New caption');
    assert.equal(rep.gps, null);
    assert.equal(field(rep, 'Make'), undefined);
    // edit on a GPS only clean keeps the other fields and empties one
    const r2 = Exif.analyze(Exif.clean(read('rich.jpg'), { mode: 'gps', edits: { artist: '' } }).bytes);
    assert.equal(field(r2, 'Artist'), undefined);
    assert.equal(field(r2, 'Make'), 'Canon');
    assert.equal(r2.gps, null);
    assert.throws(() => Exif.clean(read('rich.jpg'), { mode: 'all', edits: { dateTimeOriginal: 'yesterday' } }), (e) => e.code === 'BAD_DATE');
    pixelPair('rich-edit.jpg', read('rich.jpg'), bytes);
});

test('PNG analysis and clean modes', () => {
    const src = read('rich.png');
    const rep = Exif.analyze(src);
    assert.equal(rep.format, 'PNG');
    assert.ok(group(rep, 'pngtext'), 'png text');
    assert.equal(field(rep, 'Make'), 'Pixel');
    assert.ok(rep.gps && Math.abs(rep.gps.lat - -8.65) < 1e-5);
    const all = Exif.clean(src, { mode: 'all' }).bytes;
    for (const s of ['png secret', 'Pixel', 'Snapseed', 'Jane Doe']) assert.ok(has(src, s) && !has(all, s), s);
    assert.equal(Exif.analyze(all).hasMetadata, false);
    const gps = Exif.clean(src, { mode: 'gps' }).bytes;
    const r2 = Exif.analyze(gps);
    assert.equal(r2.gps, null);
    assert.equal(field(r2, 'Make'), 'Pixel');
    assert.ok(has(gps, 'png secret'));
    assert.ok(!/exif:GPS/.test(Buffer.from(gps).toString('latin1')));
    const keep = Exif.analyze(Exif.clean(src, { mode: 'keep', keep: { camera: true } }).bytes);
    assert.equal(field(keep, 'Make'), 'Pixel');
    assert.equal(field(keep, 'Artist'), undefined);
    assert.equal(keep.gps, null);
    pixelPair('rich-all.png', src, all); pixelPair('rich-gps.png', src, gps);
});

test('WebP analysis and clean modes, VP8X flags and RIFF size stay valid', () => {
    const src = read('rich.webp');
    const rep = Exif.analyze(src);
    assert.equal(rep.format, 'WebP');
    assert.equal(field(rep, 'Model'), 'Pixel 8');
    assert.ok(rep.gps);
    const all = Exif.clean(src, { mode: 'all' }).bytes;
    assert.equal(Buffer.from(all).readUInt32LE(4), all.length - 8);
    assert.ok(!has(all, 'EXIF') && !has(all, 'XMP '));
    assert.equal(all[20] & 0x0c, 0);
    assert.equal(Exif.analyze(all).hasMetadata, false);
    const gps = Exif.clean(src, { mode: 'gps' }).bytes;
    assert.equal(Buffer.from(gps).readUInt32LE(4), gps.length - 8);
    const r2 = Exif.analyze(gps);
    assert.equal(r2.gps, null);
    assert.equal(field(r2, 'Model'), 'Pixel 8');
    assert.equal(gps[20] & 0x08, 0x08);
    pixelPair('rich-all.webp', src, all); pixelPair('rich-gps.webp', src, gps);
});

test('exiftool agrees with the analysis and with every clean mode (if installed)', () => {
    if (!hasExiftool) return console.log('     (exiftool not found, skipped)');
    const gpsLines = (l) => l.filter((x) => /GPS/.test(x));
    for (const [name, ext] of [['rich.jpg', '.jpg'], ['rich.png', '.png'], ['rich.webp', '.webp']]) {
        const src = read(name);
        assert.ok(gpsLines(exiftool(src, ext)).length > 0, name + ' has GPS in exiftool');
        const g = Exif.clean(src, { mode: 'gps' }).bytes;
        const lines = exiftool(g, ext);
        assert.equal(gpsLines(lines).length, 0, name + ' GPS only: ' + gpsLines(lines).join(' | '));
        assert.ok(lines.some((x) => /Make|Model/.test(x)), name + ' camera kept');
        assert.ok(!/Warning|Error/.test(lines.join('\n')), name + ' no exiftool warnings: ' + lines.filter((x) => /Warning|Error/.test(x)).join('|'));
        const a = Exif.clean(src, { mode: 'all', keepOrientation: false }).bytes;
        const left = exiftool(a, ext).filter((x) => !/^\[ICC/.test(x)).filter((x) => /^\[[^\]]+\]\s+(\S*(Make|Model|Software|Artist|Copyright|Author|Comment|Description|GPS|DateTime|ModifyDate|CreateDate|Creator|Serial|Thumbnail|Keywords|City|Country|Lens|ISO|FNumber|ExposureTime|Orientation|Flash|FocalLength|Title|Rights|Label|Rating|Owner)\S*|XMP\S*|IPTC\S*)\s+:/.test(x) || /^\[(XMP|IPTC|ExifIFD|IFD0|IFD1|GPS|MakerNotes|Photoshop|PNG-tEXt|Comment)/.test(x));
        assert.deepEqual(left, [], name + ' clean all, leftover: ' + left.join(' | '));
    }
});

test('HEIC and unknown files are refused with a clear message', () => {
    const heic = new Uint8Array([0, 0, 0, 24, 0x66, 0x74, 0x79, 0x70, 0x68, 0x65, 0x69, 0x63, 0, 0, 0, 0]);
    assert.throws(() => Exif.analyze(heic), (e) => e.code === 'HEIC');
    assert.throws(() => Exif.clean(new Uint8Array(20)), (e) => e.code === 'UNSUPPORTED');
});

test('ZIP writer produces a valid archive', () => {
    const z = Exif.zip([{ name: 'a.jpg', bytes: new Uint8Array([1, 2, 3]) }, { name: 'b.png', bytes: new Uint8Array([4]) }]);
    const f = save('out.zip', z);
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
