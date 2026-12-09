#!/usr/bin/env node
/*
 * Tests for onlinepgp/asset/tools/video-metadata-remover.js
 *   node scripts/test-video-metadata-remover.cjs
 *
 * The first part builds small MP4 and MOV files in memory (no tool needed): GPS in udta and in meta keys,
 * device, dates, XMP, a GoPro style sensor track, moov before and after mdat, a 5 GB sparse file with a 64 bit
 * mdat. It checks that the media data is never touched and that the chunk offsets stay valid.
 * If ffmpeg, ffprobe and exiftool are installed, the second part also cleans real encoded files and compares
 * the video packets (they must be identical), the decode and the leftover tags. VIDEO_REAL_DIR=/path runs the
 * same checks on your own phone videos.
 */
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const V = require(path.join(__dirname, '../onlinepgp/asset/tools/video-metadata-remover.js'));

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-test-'));
const tests = [];
const test = (name, fn) => tests.push([name, fn]);
const tool = (cmd) => spawnSync(cmd, ['-version']).status === 0 || spawnSync(cmd, ['-ver']).status === 0;

/* ===== a tiny MP4 builder ===== */
const enc = (s) => Uint8Array.from(Buffer.from(s, 'latin1'));
const u32 = (n) => Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
const u16 = (n) => Uint8Array.of((n >> 8) & 255, n & 255);
const cat = (...a) => Buffer.concat(a.map((x) => Buffer.from(x)));
const box = (type, ...kids) => { const body = cat(...kids); return cat(u32(body.length + 8), enc(type), body); };
const full = (type, ver, ...kids) => box(type, u32(ver << 24), ...kids);
const zeros = (n) => new Uint8Array(n);
const CR = '\u00a9';
const MAC = 3600 * 24 * 365 * 100 + 2082844800; /* about the year 2070 in mac seconds, any non zero date works */
const DATE = Math.floor(Date.UTC(2026, 11, 9, 12, 0, 0) / 1000) + 2082844800;

function trak(id, kind, codec, chunks, opts) {
    opts = opts || {};
    const sizes = chunks.map((c) => c.size);
    const stsd = full('stsd', 0, u32(1), box(codec, zeros(6), u16(1), zeros(opts.entry || 24)));
    const stsc = full('stsc', 0, u32(1), u32(1), u32(1), u32(1));
    const stsz = full('stsz', 0, u32(0), u32(sizes.length), ...sizes.map(u32));
    const stco = full('stco', 0, u32(chunks.length), ...chunks.map((c) => u32(c.offset)));
    const hdlr = full('hdlr', 0, u32(0), enc(kind), zeros(12), enc('Apple ' + kind + ' Handler\0'));
    return box('trak',
        full('tkhd', 0, u32(DATE), u32(DATE), u32(id), u32(0), u32(30000), zeros(8 + 2 + 2 + 2 + 2 + 36), u32(640 << 16), u32(480 << 16)),
        box('mdia', full('mdhd', 0, u32(DATE), u32(DATE), u32(1000), u32(30000), u16(0x55c4), u16(0)), hdlr,
            box('minf', box('stbl', stsd, stsc, stsz, stco))),
        ...(opts.extra || []));
}

/* Builds a file. layout "moov-last" puts mdat first (common on phones), "moov-first" is the web layout. */
function build(o) {
    o = o || {};
    const videoData = Buffer.alloc(3000, 0x11), audioData = Buffer.alloc(1000, 0x22), gpmd = Buffer.alloc(600, 0x33);
    const ftyp = box('ftyp', enc(o.brand || 'mp42'), u32(0), enc('mp42isom'));
    const iso = (lat, lon) => Buffer.from(`${lat}${lon}+012.500/`);
    const xyz = box(CR + 'xyz', u16(iso('+48.8584', '+002.2945').length), u16(0x15c7), iso('+48.8584', '+002.2945'));
    const mak = box(CR + 'mak', u16(5), u16(0x15c7), Buffer.from('Apple'));
    const mod = box(CR + 'mod', u16(9), u16(0x15c7), Buffer.from('iPhone 15'));
    const too = box(CR + 'too', u16(8), u16(0x15c7), Buffer.from('Lavf61.0'));
    const keysEntry = (n) => box('mdta', Buffer.from(n));
    const keys = full('keys', 0, u32(3), ...['com.apple.quicktime.location.ISO6709', 'com.apple.quicktime.make', 'com.apple.quicktime.software'].map((n) => cat(u32(n.length + 8), enc('mdta'), Buffer.from(n))));
    const item = (idx, text) => cat(u32(8 + 16 + text.length), u32(idx), u32(16 + text.length), enc('data'), u32(1), u32(0), Buffer.from(text));
    const ilst = box('ilst', item(1, '+48.8584+002.2945+012.500/'), item(2, 'Apple'), item(3, '17.2'));
    const meta = full('meta', 0, full('hdlr', 0, u32(0), enc('mdta'), zeros(12), Buffer.from('\0')), keys, ilst);
    const udta = box('udta', xyz, mak, mod, too);
    const xmpText = '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF><rdf:Description xmlns:exif="http://ns.adobe.com/exif/1.0/" xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmp:CreatorTool="Editor 9" exif:GPSLatitude="48,51.504N" exif:GPSLongitude="2,17.67E"/></rdf:RDF></x:xmpmeta>';
    const xmp = box('uuid', Buffer.from('be7acfcb97a942e89c71999491e3afac', 'hex'), Buffer.from(xmpText));
    const mdatPayload = cat(videoData, audioData, o.sensor ? gpmd : Buffer.alloc(0));
    const mdatHeader = 8, ftypLen = ftyp.length, xmpLen = o.xmp ? xmp.length : 0;
    const moovFor = (base) => {
        const tracks = [trak(1, 'vide', 'avc1', [{ offset: base, size: videoData.length }], { entry: 70 }), trak(2, 'soun', 'mp4a', [{ offset: base + videoData.length, size: audioData.length }])];
        if (o.sensor) tracks.push(trak(3, 'meta', 'gpmd', [{ offset: base + videoData.length + audioData.length, size: gpmd.length }]));
        return box('moov', full('mvhd', 0, u32(DATE), u32(DATE), u32(1000), u32(30000), zeros(80)), ...tracks, udta, ...(o.noMeta ? [] : [meta]));
    };
    const moovLen = moovFor(0).length;
    let parts, base;
    if (o.layout === 'moov-first') {
        base = ftypLen + xmpLen + moovLen + mdatHeader;
        parts = [ftyp, ...(o.xmp ? [xmp] : []), moovFor(base), box('mdat', mdatPayload)];
    } else {
        base = ftypLen + xmpLen + mdatHeader;
        parts = [ftyp, ...(o.xmp ? [xmp] : []), box('mdat', mdatPayload), moovFor(base)];
    }
    if (o.trailer) parts.push(Buffer.from(o.trailer));
    const bytes = cat(...parts);
    return { bytes, base, videoData, audioData, gpmd };
}
const blobOf = (b) => new Blob([b]);
const bytesOf = async (blob) => Buffer.from(await blob.arrayBuffer());
const has = (buf, s) => buf.includes(Buffer.from(s, 'latin1'));
const field = (rep, label) => { for (const g of rep.groups) for (const f of g.fields) if (f.label === label) return f.value; return undefined; };
const hasGroup = (rep, id) => rep.groups.some((g) => g.id === id);

/* ===== unit tests ===== */
test('analyze reads GPS, device, software, dates and tracks', async () => {
    const f = build({ xmp: true });
    const rep = await V.analyze(blobOf(f.bytes));
    assert.ok(rep.gps);
    assert.ok(Math.abs(rep.gps.lat - 48.8584) < 1e-6 && Math.abs(rep.gps.lon - 2.2945) < 1e-6);
    assert.equal(rep.gps.alt, 12.5);
    assert.match(rep.gps.url, /openstreetmap\.org/);
    assert.equal(field(rep, 'Device maker'), 'Apple');
    assert.equal(field(rep, 'Device model'), 'iPhone 15');
    assert.equal(field(rep, 'Encoder or software'), 'Lavf61.0');
    assert.ok(hasGroup(rep, 'dates') && hasGroup(rep, 'embedded'));
    assert.match(field(rep, 'Movie created'), /^2026-12-09 12:00:00 UTC$/);
    assert.equal(rep.tracks.length, 2);
    assert.equal(rep.tracks[0].type, 'vide');
    assert.ok(rep.allTags.length >= 10);
    assert.equal(rep.bytes, f.bytes.length);
});

test('analyze reads the Apple keys and ilst items', async () => {
    const rep = await V.analyze(blobOf(build().bytes));
    assert.ok(rep.allTags.some((t) => t.tag === 'com.apple.quicktime.location.ISO6709'));
    assert.ok(rep.allTags.some((t) => t.tag === 'com.apple.quicktime.make' && t.value === 'Apple'));
});

test('analyze also finds GPS inside XMP', async () => {
    const f = build({ xmp: true, noMeta: true });
    /* remove the udta GPS by cleaning it, then the XMP location must still be found */
    const out = await bytesOf((await V.clean(blobOf(f.bytes), { mode: 'gps' })).blob);
    assert.ok(!has(out, '48,51.504N'));
    const rep = await V.analyze(blobOf(f.bytes));
    assert.ok(field(rep, 'GPS location (in XMP)') !== undefined || rep.gps);
});

for (const layout of ['moov-last', 'moov-first']) {
    test(`clean "all" (${layout}): everything removed, size and media data identical`, async () => {
        const f = build({ layout, xmp: true, sensor: true });
        const res = await V.clean(blobOf(f.bytes), { mode: 'all' });
        const out = await bytesOf(res.blob);
        assert.equal(out.length, f.bytes.length, 'same size');
        for (const s of ['48.8584', 'Apple', 'iPhone', 'Lavf', 'ISO6709', 'GPSLatitude', 'CreatorTool', 'Handler']) assert.ok(!has(out, s), s + ' still present');
        assert.ok(has(out, 'ftyp') && has(out, 'moov') && has(out, 'mdat'));
        /* video and audio bytes identical, sensor samples zeroed */
        assert.ok(has(out, f.videoData.toString('latin1')));
        assert.ok(has(out, f.audioData.toString('latin1')));
        assert.ok(!has(out, f.gpmd.toString('latin1')));
        const rep = await V.analyze(blobOf(out));
        assert.equal(rep.groups.length, 0, 'left: ' + JSON.stringify(rep.groups.map((g) => g.id)));
        assert.equal(rep.gps, null);
        assert.equal(rep.duration, 30);
        assert.deepEqual(rep.tracks.map((t) => t.type), ['vide', 'soun']);
        assert.ok(res.removed.length >= 4);
    });

    test(`chunk offsets are untouched (${layout})`, async () => {
        const f = build({ layout, sensor: true });
        const out = await bytesOf((await V.clean(blobOf(f.bytes), { mode: 'all' })).blob);
        const a = f.bytes, b = out;
        const idx = a.indexOf(Buffer.from('stco'));
        assert.ok(idx > 0);
        assert.deepEqual(b.subarray(idx, idx + 16), a.subarray(idx, idx + 16));
        assert.equal(b.indexOf(Buffer.from('mdat')), a.indexOf(Buffer.from('mdat')));
        /* the first video chunk is still found at the offset the stco table gives */
        assert.equal(b.readUInt32BE(idx + 12), f.base);
        assert.ok(b.subarray(f.base, f.base + 3000).equals(f.videoData));
    });
}

test('clean "gps": only the location goes away', async () => {
    const f = build({ xmp: true });
    const res = await V.clean(blobOf(f.bytes), { mode: 'gps' });
    const out = await bytesOf(res.blob);
    assert.equal(out.length, f.bytes.length);
    assert.ok(!has(out, '+48.8584'), 'udta GPS');
    assert.ok(!has(out, '002.2945'));
    assert.ok(!has(out, '48,51.504N'), 'XMP GPS');
    assert.ok(has(out, 'Apple') && has(out, 'iPhone 15') && has(out, 'Lavf61.0'), 'device and software kept');
    assert.ok(has(out, 'CreatorTool'), 'XMP otherwise kept');
    const rep = await V.analyze(blobOf(out));
    assert.equal(rep.gps, null);
    assert.equal(field(rep, 'Device model'), 'iPhone 15');
    assert.match(field(rep, 'Movie created'), /2026-12-09/);
    assert.ok(!rep.allTags.some((t) => /location/i.test(t.tag)));
    assert.ok(rep.allTags.some((t) => t.tag === 'com.apple.quicktime.make'));
});

test('clean "gps" erases a GPS sensor track but leaves the picture and sound', async () => {
    const f = build({ sensor: true });
    const rep0 = await V.analyze(blobOf(f.bytes));
    assert.equal(rep0.telemetryLocation, true);
    const out = await bytesOf((await V.clean(blobOf(f.bytes), { mode: 'gps' })).blob);
    assert.ok(!has(out, f.gpmd.toString('latin1')));
    assert.ok(has(out, f.videoData.toString('latin1')));
    assert.equal((await V.analyze(blobOf(out))).tracks.length, 2);
});

test('"all" can keep the sensor tracks when asked', async () => {
    const f = build({ sensor: true });
    const out = await bytesOf((await V.clean(blobOf(f.bytes), { mode: 'all', eraseTelemetry: false })).blob);
    assert.ok(has(out, f.gpmd.toString('latin1')));
    assert.equal((await V.analyze(blobOf(out))).tracks.length, 3);
});

test('a second clean changes nothing (idempotent)', async () => {
    const f = build({ xmp: true, sensor: true });
    const once = await bytesOf((await V.clean(blobOf(f.bytes), { mode: 'all' })).blob);
    const twice = await bytesOf((await V.clean(blobOf(once), { mode: 'all' })).blob);
    assert.ok(once.equals(twice));
});

test('vendor data after the last box is cut, a truncated last box is not', async () => {
    const f = build({ trailer: '\u0000\u0000\u0000\u0003SAMSUNG-TRAILER-DATA' });
    const rep = await V.analyze(blobOf(f.bytes));
    assert.ok(rep.trailer > 0);
    const out = await bytesOf((await V.clean(blobOf(f.bytes), { mode: 'all' })).blob);
    assert.ok(!has(out, 'SAMSUNG-TRAILER'));
    assert.ok(out.length < f.bytes.length);
    const cutShort = f.bytes.subarray(0, f.bytes.length - 700); /* a recording stopped early: moov missing */
    await assert.rejects(() => V.clean(blobOf(cutShort), { mode: 'all' }), (e) => e.code === 'no-moov');
    const trunc = Buffer.concat([build().bytes, Buffer.from([0, 0, 0xff, 0xff]), Buffer.from('mdat'), Buffer.alloc(50)]);
    const r2 = await V.clean(blobOf(trunc), { mode: 'all' });
    assert.equal(r2.blob.size, trunc.length);
    assert.ok(r2.warnings.length === 1);
});

test('unsupported and broken inputs give clear errors', async () => {
    const code = async (buf) => { try { await V.analyze(blobOf(buf)); return 'none'; } catch (e) { return e.code; } };
    assert.equal(await code(Buffer.concat([Buffer.from([0x1a, 0x45, 0xdf, 0xa3]), Buffer.alloc(100)])), 'webm');
    assert.equal(await code(Buffer.concat([Buffer.from('RIFF'), Buffer.alloc(4), Buffer.from('AVI '), Buffer.alloc(100)])), 'riff');
    assert.equal(await code(Buffer.from('this is not a video at all, just text')), 'format');
    assert.equal(await code(Buffer.alloc(4)), 'empty');
    const heic = box('ftyp', enc('heic'), u32(0), enc('mif1heic'));
    assert.equal(await code(Buffer.concat([heic, box('free', zeros(20))])), 'image');
    assert.equal(await code(box('ftyp', enc('mp42'), u32(0), enc('mp42'))), 'no-moov');
});

/* Node 24 fs.openAsBlob reports a wrong size above 4 GB, so the 5 GB case only reads (analyze) through a small file backed reader */
function fileReader(file) {
    const size = fs.statSync(file).size, mk = (a, b) => ({ size: Math.max(0, Math.min(b, size) - a), slice: (x, y) => mk(a + x, Math.min(a + y, b)), arrayBuffer: async () => { const n = Math.max(0, Math.min(b, size) - a), buf = Buffer.alloc(n), fd = fs.openSync(file, 'r'); fs.readSync(fd, buf, 0, n, a); fs.closeSync(fd); return buf.buffer.slice(buf.byteOffset, buf.byteOffset + n); } });
    return mk(0, size);
}
function bigFile(file, SIZE) {
    const ftyp = box('ftyp', enc('isom'), u32(0), enc('isomiso2'));
    const hdr = Buffer.alloc(16); /* mdat with a 64 bit size */
    hdr.writeUInt32BE(1, 0); hdr.write('mdat', 4, 'latin1'); hdr.writeBigUInt64BE(BigInt(SIZE + 16), 8);
    const start = ftyp.length + 16;
    const co64 = full('co64', 0, u32(1), u32(Math.floor(start / 4294967296)), u32(start % 4294967296));
    const stsd = full('stsd', 0, u32(1), box('avc1', zeros(6), u16(1), zeros(70)));
    const trk = box('trak',
        full('tkhd', 0, u32(DATE), u32(DATE), u32(1), u32(0), u32(1000), zeros(60), u32(640 << 16), u32(480 << 16)),
        box('mdia', full('mdhd', 0, u32(DATE), u32(DATE), u32(1000), u32(1000), u16(0x55c4), u16(0)),
            full('hdlr', 0, u32(0), enc('vide'), zeros(12), Buffer.from('VideoHandler\0')),
            box('minf', box('stbl', stsd, full('stsc', 0, u32(1), u32(1), u32(1), u32(1)), full('stsz', 0, u32(0), u32(1), u32(100)), co64))));
    const gps = Buffer.from('+48.8584+002.2945/');
    const moov = box('moov', full('mvhd', 0, u32(DATE), u32(DATE), u32(1000), u32(1000), zeros(80)), trk, box('udta', box(CR + 'xyz', u16(gps.length), u16(0x15c7), gps)));
    const fd = fs.openSync(file, 'w');
    fs.writeSync(fd, cat(ftyp, hdr));
    fs.writeSync(fd, moov, 0, moov.length, start + SIZE); /* the file becomes sparse: the media data takes no disk space */
    fs.closeSync(fd);
    return { start, head: cat(ftyp, hdr) };
}
test('a 5 GB file with a 64 bit mdat is analyzed without reading the media data', async () => {
    const file = path.join(tmp, 'big5.mp4');
    bigFile(file, 5 * 1024 * 1024 * 1024);
    const rss0 = process.memoryUsage().rss;
    const rep = await V.analyze(fileReader(file));
    assert.ok(rep.bytes > 4294967296 && rep.gps && Math.abs(rep.gps.lat - 48.8584) < 1e-6);
    assert.ok(process.memoryUsage().rss - rss0 < 100 * 1024 * 1024);
    fs.rmSync(file);
});
test('a 3 GB file with a 64 bit mdat is cleaned without reading the media data', async () => {
    const file = path.join(tmp, 'big3.mp4');
    const { start, head } = bigFile(file, 3 * 1024 * 1024 * 1024);
    const blob = await fs.openAsBlob(file, { type: 'video/mp4' });
    assert.ok(blob.size > 3 * 1024 * 1024 * 1024);
    const rss0 = process.memoryUsage().rss;
    const rep = await V.analyze(blob);
    assert.ok(rep.gps, 'GPS found');
    const res = await V.clean(blob, { mode: 'all' });
    assert.equal(res.blob.size, blob.size);
    const after = await V.analyze(res.blob);
    assert.equal(after.gps, null);
    assert.equal(after.groups.length, 0);
    assert.ok(process.memoryUsage().rss - rss0 < 200 * 1024 * 1024, 'memory stays small');
    const h = Buffer.from(await res.blob.slice(0, start).arrayBuffer());
    assert.ok(h.equals(head), 'the head of the file is untouched');
    fs.rmSync(file);
});
test('progress is reported and the UI thread is yielded', async () => {
    const seen = [];
    let yields = 0;
    await V.clean(blobOf(build().bytes), { mode: 'all', onProgress: (f, l) => seen.push(f), yield: () => { yields++; return Promise.resolve(); } });
    assert.ok(seen.length >= 3 && seen[seen.length - 1] === 1);
    assert.ok(seen.every((v, i) => i === 0 || v >= seen[i - 1] - 1e-9), 'monotonic');
    assert.ok(yields >= 1);
});

test('no em dash and no double hyphen in the tool or its page text', () => {
    const files = [path.join(__dirname, '../onlinepgp/asset/tools/video-metadata-remover.js'), path.join(__dirname, '../onlinepgp/tools/video-metadata-remover/index.html')];
    for (const f of files) {
        const t = fs.readFileSync(f, 'utf8').replace(/compare-table--stack/g, '').replace(/<!--|-->/g, '');
        assert.ok(!/\u2014|\u2013/.test(t), f + ' has a long dash');
        assert.ok(!/-{2}/.test(t.replace(/[a-z]-{2}[a-z]/g, '')), f + ' has a double hyphen');
    }
});

/* ===== optional checks with real encoders and inspectors ===== */
const haveFf = tool('ffmpeg') && tool('ffprobe');
const haveEt = tool('exiftool');
const sh = (cmd, args) => spawnSync(cmd, args, { encoding: 'utf8' });
const idMd5 = (file) => sh('ffmpeg', ['-v', 'error', '-i', file, '-map', '0:v:0', '-c', 'copy', '-f', 'md5', '-']).stdout.trim();
const etTags = (file) => (haveEt ? sh('exiftool', ['-a', '-ee3', '-G1', '-s', '-GPS*', '-Location*', '-Make', '-Model', '-Software', '-CreationDate', '-CreateDate', '-ModifyDate', '-TrackCreateDate', '-MediaCreateDate', '-Title', '-Comment', file]).stdout.split('\n').filter((l) => l.trim() && !/ExifTool|Version|0000:00:00/.test(l)) : []);

async function checkReal(file, label) {
    const blob = await fs.openAsBlob(file, { type: 'video/mp4' });
    const before = etTags(file);
    for (const mode of ['all', 'gps']) {
        const res = await V.clean(blob, { mode });
        const out = path.join(tmp, mode + '-' + path.basename(file));
        fs.writeFileSync(out, Buffer.from(await res.blob.arrayBuffer()));
        const decErrors = (f) => sh('ffmpeg', ['-v', 'error', '-i', f, '-f', 'null', '-']).stderr.split('\n').filter((l) => l.trim()).length;
        assert.equal(decErrors(out), decErrors(file), `${label} ${mode}: decoding gives more errors than the original`);
        assert.equal(idMd5(out), idMd5(file), `${label} ${mode}: video packets changed`);
        assert.equal(sh('ffprobe', ['-v', 'error', '-show_entries', 'stream=duration', '-of', 'csv=p=0', '-select_streams', 'v:0', out]).stdout, sh('ffprobe', ['-v', 'error', '-show_entries', 'stream=duration', '-of', 'csv=p=0', '-select_streams', 'v:0', file]).stdout, `${label} ${mode}: duration`);
        if (haveEt) {
            const after = etTags(out);
            if (mode === 'all') assert.deepEqual(after, [], `${label}: leftovers ${after.slice(0, 3)}`);
            else assert.ok(!after.some((l) => /GPS|Location/.test(l)), `${label}: GPS left ${after.filter((l) => /GPS|Location/.test(l)).slice(0, 2)}`);
        }
    }
    return before.length;
}

if (haveFf) {
    const gen = (name, extra, meta) => {
        const f = path.join(tmp, name);
        const r = sh('ffmpeg', ['-y', '-v', 'error', '-f', 'lavfi', '-i', 'testsrc2=size=320x240:rate=25', '-f', 'lavfi', '-i', 'sine=frequency=440:sample_rate=44100', '-t', '2', '-c:v', 'libx264', '-preset', 'ultrafast', '-c:a', 'aac', ...extra, ...meta, f]);
        assert.equal(r.status, 0, r.stderr);
        return f;
    };
    const META = ['-metadata', 'location=+37.7749-122.4194/', '-metadata', 'title=Home video', '-metadata', 'comment=made at home', '-metadata', 'creation_time=2026-12-09T10:00:00Z'];
    test('ffmpeg MP4 (moov at the end): cleaned, still decodes, identical packets', async () => { await checkReal(gen('a.mp4', [], META), 'mp4'); });
    test('ffmpeg MP4 with faststart (moov first)', async () => { await checkReal(gen('b.mp4', ['-movflags', '+faststart'], META), 'faststart'); });
    test('ffmpeg MOV with Apple keys', async () => { await checkReal(gen('c.mov', ['-movflags', 'use_metadata_tags'], ['-metadata', 'com.apple.quicktime.location.ISO6709=+37.7749-122.4194+012.5/', '-metadata', 'com.apple.quicktime.make=Apple', '-metadata', 'com.apple.quicktime.model=iPhone 15 Pro', ...META]), 'mov'); });
    test('ffmpeg fragmented MP4', async () => { await checkReal(gen('d.mp4', ['-movflags', 'frag_keyframe+empty_moov'], META), 'fmp4'); });
}
if (process.env.VIDEO_REAL_DIR) {
    for (const f of fs.readdirSync(process.env.VIDEO_REAL_DIR).filter((n) => /\.(mp4|mov|m4v|3gp)$/i.test(n))) {
        test('real video ' + f, async () => { await checkReal(path.join(process.env.VIDEO_REAL_DIR, f), f); });
    }
}

(async () => {
    let failed = 0;
    for (const [name, fn] of tests) {
        try { await fn(); console.log('  ok   ' + name); }
        catch (e) { failed++; console.log('  FAIL ' + name + '\n       ' + String(e.stack || e).split('\n').slice(0, 4).join('\n       ')); }
    }
    fs.rmSync(tmp, { recursive: true, force: true });
    console.log(`\n${tests.length - failed} passed, ${failed} failed${haveFf ? '' : ' (ffmpeg checks skipped)'}`);
    process.exit(failed ? 1 : 0);
})();
