/*
 * OnlinePGP EXIF and Image Metadata Remover
 * Reads and removes metadata from JPEG, PNG and WebP files, locally in the browser.
 *  - JPEG: drops APP1 (EXIF, XMP), APP3 to APP13 (IPTC, Photoshop), APP15, MPF and comments,
 *    and anything after the end of image. The compressed image data is copied byte for byte,
 *    so the pixels are not re-encoded and quality is untouched.
 *  - PNG: drops tEXt, iTXt, zTXt, eXIf and tIME chunks.
 *  - WebP: drops the EXIF and XMP chunks and fixes the VP8X flags and RIFF size.
 * Nothing is uploaded.
 */
(function (root) {
    'use strict';

    var MAX_FILE_BYTES = 50 * 1024 * 1024;
    var MAX_FILES = 50;

    /* format detection */

    function detect(b) {
        if (b.length > 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpeg';
        if (b.length > 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return 'png';
        if (b.length > 12 && str(b, 0, 4) === 'RIFF' && str(b, 8, 4) === 'WEBP') return 'webp';
        if (b.length > 12 && str(b, 4, 4) === 'ftyp' && /^(heic|heix|hevc|hevx|mif1|msf1|avif)/.test(str(b, 8, 4))) return 'heic';
        return null;
    }

    function str(b, off, len) {
        var s = '';
        for (var i = 0; i < len && off + i < b.length; i++) s += String.fromCharCode(b[off + i]);
        return s;
    }

    function u16be(b, o) { return (b[o] << 8) | b[o + 1]; }
    function u32be(b, o) { return ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3]; }
    function u32le(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + ((b[o + 3] << 24) >>> 0); }

    function concat(parts) {
        var n = 0, i;
        for (i = 0; i < parts.length; i++) n += parts[i].length;
        var out = new Uint8Array(n), p = 0;
        for (i = 0; i < parts.length; i++) { out.set(parts[i], p); p += parts[i].length; }
        return out;
    }

    /* TIFF / EXIF parser */

    var TAGS_IFD0 = {
        0x010e: 'Image description', 0x010f: 'Camera make', 0x0110: 'Camera model', 0x0112: 'Orientation',
        0x0131: 'Software', 0x0132: 'Date modified', 0x013b: 'Artist', 0x013c: 'Host computer', 0x8298: 'Copyright'
    };
    var TAGS_EXIF = {
        0x9003: 'Date taken', 0x9004: 'Date digitized', 0x9011: 'Time zone offset', 0x829a: 'Exposure time',
        0x829d: 'F number', 0x8827: 'ISO', 0x920a: 'Focal length', 0xa430: 'Camera owner name',
        0xa431: 'Camera serial number', 0xa433: 'Lens make', 0xa434: 'Lens model', 0xa435: 'Lens serial number',
        0xa420: 'Unique image ID', 0x9286: 'User comment'
    };
    var TYPE_SIZE = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8 };

    function parseTiff(t) {
        var out = { fields: [], gps: null, orientation: 1, thumbnail: false };
        if (t.length < 8) return out;
        var le = t[0] === 0x49 && t[1] === 0x49;
        if (!le && !(t[0] === 0x4d && t[1] === 0x4d)) return out;
        function r16(o) { return le ? (t[o] | (t[o + 1] << 8)) : ((t[o] << 8) | t[o + 1]); }
        function r32(o) { return le ? (t[o] | (t[o + 1] << 8) | (t[o + 2] << 16)) + ((t[o + 3] << 24) >>> 0) : ((t[o] << 24) >>> 0) + (t[o + 1] << 16) + (t[o + 2] << 8) + t[o + 3]; }
        function s32(o) { var v = r32(o); return v > 0x7fffffff ? v - 0x100000000 : v; }

        function readIfd(off, seen) {
            var entries = {};
            if (!off || off + 2 > t.length || seen[off]) return { entries: entries, next: 0 };
            seen[off] = true;
            var n = r16(off);
            if (n > 1000) return { entries: entries, next: 0 };
            for (var i = 0; i < n; i++) {
                var e = off + 2 + i * 12;
                if (e + 12 > t.length) break;
                var tag = r16(e), type = r16(e + 2), count = r32(e + 4);
                var size = (TYPE_SIZE[type] || 1) * count;
                var vo = size <= 4 ? e + 8 : r32(e + 8);
                if (vo + size > t.length || size > 65536) continue;
                entries[tag] = readValue(type, count, vo);
            }
            var nx = off + 2 + n * 12;
            return { entries: entries, next: nx + 4 <= t.length ? r32(nx) : 0 };
        }

        function readValue(type, count, o) {
            var i, arr = [];
            if (type === 2) {
                var s = '';
                for (i = 0; i < count; i++) { if (!t[o + i]) break; s += String.fromCharCode(t[o + i]); }
                try { s = decodeURIComponent(escape(s)); } catch (e) { /* keep latin1 */ }
                return s.trim();
            }
            if (type === 7) return { undefinedBytes: t.subarray(o, o + count) };
            for (i = 0; i < Math.min(count, 64); i++) {
                if (type === 1) arr.push(t[o + i]);
                else if (type === 3) arr.push(r16(o + i * 2));
                else if (type === 4) arr.push(r32(o + i * 4));
                else if (type === 9) arr.push(s32(o + i * 4));
                else if (type === 5) { var d = r32(o + i * 8 + 4); arr.push(d ? r32(o + i * 8) / d : 0); }
                else if (type === 10) { var d2 = s32(o + i * 8 + 4); arr.push(d2 ? s32(o + i * 8) / d2 : 0); }
            }
            return count === 1 ? arr[0] : arr;
        }

        var seen = {};
        var ifd0 = readIfd(r32(4), seen);
        var e0 = ifd0.entries;
        Object.keys(TAGS_IFD0).forEach(function (k) {
            var v = e0[k];
            if (v === undefined || v === '') return;
            if (+k === 0x0112) { out.orientation = v; if (v === 1) return; v = 'rotated or flipped (value ' + v + ')'; }
            out.fields.push({ label: TAGS_IFD0[k], value: fmt(+k, v) });
        });
        if (ifd0.next) out.thumbnail = !!Object.keys(readIfd(ifd0.next, seen).entries).length;
        if (e0[0x8769]) {
            var ex = readIfd(e0[0x8769], seen).entries;
            Object.keys(TAGS_EXIF).forEach(function (k) {
                var v = ex[k];
                if (v === undefined || v === '') return;
                var f = fmt(+k, v);
                if (f) out.fields.push({ label: TAGS_EXIF[k], value: f, sensitive: +k === 0xa430 || +k === 0xa431 || +k === 0xa435 });
            });
        }
        if (e0[0x8825]) {
            var g = readIfd(e0[0x8825], seen).entries;
            var lat = dms(g[2]), lon = dms(g[4]);
            if (lat !== null && lon !== null && !(lat === 0 && lon === 0)) {
                if (g[1] === 'S') lat = -lat;
                if (g[3] === 'W') lon = -lon;
                out.gps = { lat: lat, lon: lon, alt: typeof g[6] === 'number' ? (g[5] === 1 ? -g[6] : g[6]) : null };
            } else if (Object.keys(g).length > 1) {
                out.gps = { lat: null, lon: null, alt: null, partial: true };
            }
        }
        return out;
    }

    function dms(v) {
        if (!Array.isArray(v) || v.length < 3) return null;
        return v[0] + v[1] / 60 + v[2] / 3600;
    }

    function fmt(tag, v) {
        if (v && v.undefinedBytes) {
            if (tag !== 0x9286) return '';
            var b = v.undefinedBytes, s = '';
            for (var i = 8; i < b.length; i++) if (b[i] >= 32 && b[i] < 127) s += String.fromCharCode(b[i]);
            return s.trim();
        }
        if (tag === 0x829a && typeof v === 'number') return v >= 1 ? v + ' s' : '1/' + Math.round(1 / v) + ' s';
        if (tag === 0x829d && typeof v === 'number') return 'f/' + (Math.round(v * 10) / 10);
        if (tag === 0x920a && typeof v === 'number') return (Math.round(v * 10) / 10) + ' mm';
        if (Array.isArray(v)) return v.join(', ');
        return String(v).slice(0, 300);
    }

    /* readers per format */

    function newReport(format) {
        return { format: format, fields: [], gps: null, blocks: [], orientation: 1, thumbnail: false };
    }

    function addExif(rep, tiff) {
        var p = parseTiff(tiff);
        rep.fields = rep.fields.concat(p.fields);
        if (p.gps) rep.gps = p.gps;
        rep.orientation = p.orientation;
        if (p.thumbnail) rep.thumbnail = true;
    }

    function xmpSummary(rep, bytes) {
        var s = '';
        try { s = new TextDecoder('utf-8').decode(bytes); } catch (e) { return; }
        var m;
        var pick = [['CreatorTool', 'Editing software (XMP)'], ['creator', 'Creator (XMP)'], ['CreateDate', 'Created (XMP)'], ['Location', 'Location (XMP)'], ['City', 'City (XMP)'], ['Country', 'Country (XMP)']];
        pick.forEach(function (p) {
            var re = new RegExp('(?:xmp|photoshop|dc|Iptc4xmpCore|exif):' + p[0] + '(?:="([^"]{1,200})"|>\\s*(?:<rdf:\\w+>\\s*<rdf:li[^>]*>)?([^<]{1,200})<)');
            if ((m = re.exec(s))) {
                var v = (m[1] || m[2] || '').trim();
                if (v) rep.fields.push({ label: p[1], value: v });
            }
        });
        if (!rep.gps && /exif:GPSLatitude/.test(s)) rep.gps = { lat: null, lon: null, alt: null, partial: true };
    }

    function readJpeg(b, strip) {
        var rep = newReport('JPEG');
        var keep = [b.subarray(0, 2)];
        var p = 2;
        while (p + 4 <= b.length) {
            if (b[p] !== 0xff) break;
            var marker = b[p + 1];
            if (marker === 0xff) { p++; continue; }
            if (marker === 0xd9) { keep.push(b.subarray(p, p + 2)); p += 2; break; }
            if (marker >= 0xd0 && marker <= 0xd7) { keep.push(b.subarray(p, p + 2)); p += 2; continue; }
            var len = u16be(b, p + 2);
            if (len < 2 || p + 2 + len > b.length) break;
            var seg = b.subarray(p, p + 2 + len);
            var data = b.subarray(p + 4, p + 2 + len);
            var drop = false, name = '';
            if (marker === 0xe1) {
                drop = true;
                if (str(data, 0, 6) === 'Exif\u0000\u0000') { name = 'EXIF'; addExif(rep, data.subarray(6)); }
                else if (str(data, 0, 28) === 'http://ns.adobe.com/xap/1.0/') { name = 'XMP'; xmpSummary(rep, data.subarray(29)); }
                else if (str(data, 0, 34) === 'http://ns.adobe.com/xmp/extension/') { name = 'Extended XMP'; }
                else name = 'APP1';
            } else if (marker === 0xe2) {
                if (str(data, 0, 4) === 'MPF\u0000') { drop = true; name = 'MPF (extra images)'; }
            } else if (marker === 0xed) { drop = true; name = 'IPTC / Photoshop'; }
            else if (marker === 0xfe) {
                drop = true; name = 'Comment';
                var c = '';
                for (var i = 0; i < Math.min(data.length, 300); i++) if (data[i] >= 32 && data[i] < 127) c += String.fromCharCode(data[i]);
                if (c.trim()) rep.fields.push({ label: 'Comment', value: c.trim() });
            } else if ((marker >= 0xe3 && marker <= 0xef) && marker !== 0xee) { drop = true; name = 'APP' + (marker - 0xe0); }
            if (drop) rep.blocks.push({ name: name, size: seg.length });
            else keep.push(seg);
            p += 2 + len;
            if (marker === 0xda) {
                // Entropy coded data: copy as is up to the end of image marker.
                var q = p;
                while (q + 1 < b.length && !(b[q] === 0xff && b[q + 1] === 0xd9)) q++;
                var end = q + 1 < b.length ? q + 2 : b.length;
                keep.push(b.subarray(p, end));
                if (end < b.length) rep.blocks.push({ name: 'Data after end of image', size: b.length - end });
                p = b.length;
                break;
            }
        }
        if (!strip) return { report: rep };
        var out = concat(keep);
        if (strip.keepOrientation && rep.orientation > 1 && rep.orientation <= 8) {
            out = concat([out.subarray(0, 2), orientationApp1(rep.orientation), out.subarray(2)]);
        }
        return { report: rep, bytes: out };
    }

    function orientationApp1(o) {
        // Minimal EXIF holding only the Orientation tag, so the photo is not displayed sideways.
        var tiff = [0x4d, 0x4d, 0, 42, 0, 0, 0, 8, 0, 1, 0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, o, 0, 0, 0, 0, 0, 0, 0];
        var body = [0x45, 0x78, 0x69, 0x66, 0, 0].concat(tiff);
        var len = body.length + 2;
        return new Uint8Array([0xff, 0xe1, len >> 8, len & 255].concat(body));
    }

    var crcTable = null;
    function crc32(bytes, start, end) {
        if (!crcTable) {
            crcTable = new Uint32Array(256);
            for (var n = 0; n < 256; n++) {
                var c = n;
                for (var k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
                crcTable[n] = c >>> 0;
            }
        }
        var crc = 0xffffffff;
        for (var i = start || 0, e = end === undefined ? bytes.length : end; i < e; i++) crc = crcTable[(crc ^ bytes[i]) & 255] ^ (crc >>> 8);
        return (crc ^ 0xffffffff) >>> 0;
    }

    var PNG_DROP = { tEXt: 1, iTXt: 1, zTXt: 1, eXIf: 1, tIME: 1 };

    function readPng(b, strip) {
        var rep = newReport('PNG');
        var keep = [b.subarray(0, 8)];
        var p = 8;
        while (p + 12 <= b.length) {
            var len = u32be(b, p);
            var type = str(b, p + 4, 4);
            if (p + 12 + len > b.length) break;
            var chunk = b.subarray(p, p + 12 + len);
            var data = b.subarray(p + 8, p + 8 + len);
            if (PNG_DROP[type]) {
                rep.blocks.push({ name: type + ' chunk', size: chunk.length });
                if (type === 'eXIf') addExif(rep, data);
                else if (type === 'tEXt' || type === 'iTXt') {
                    var z = data.indexOf(0);
                    var key = str(data, 0, z > 0 ? z : 0);
                    var val = '';
                    if (type === 'tEXt') val = str(data, z + 1, Math.min(300, len - z - 1));
                    else {
                        // keyword, null, compression flag, method, language, null, translated, null, text
                        var q = z + 3, nulls = 0;
                        while (q < data.length && nulls < 2) { if (data[q] === 0) nulls++; q++; }
                        if (data[z + 1] === 0) { try { val = new TextDecoder('utf-8').decode(data.subarray(q, Math.min(data.length, q + 2000))); } catch (e) { val = ''; } }
                        else val = '(compressed text)';
                    }
                    if (key === 'XML:com.adobe.xmp') xmpSummary(rep, data.subarray(z + 1));
                    else rep.fields.push({ label: 'Text: ' + key, value: val.slice(0, 300) || '(empty)' });
                } else if (type === 'zTXt') {
                    var z2 = data.indexOf(0);
                    rep.fields.push({ label: 'Text: ' + str(data, 0, z2 > 0 ? z2 : 0), value: '(compressed text)' });
                } else if (type === 'tIME') {
                    rep.fields.push({ label: 'Last modified (PNG)', value: u16be(data, 0) + '-' + pad(data[2]) + '-' + pad(data[3]) + ' ' + pad(data[4]) + ':' + pad(data[5]) + ':' + pad(data[6]) });
                }
            } else {
                keep.push(chunk);
            }
            p += 12 + len;
            if (type === 'IEND') break;
        }
        if (p < b.length) rep.blocks.push({ name: 'Data after end of image', size: b.length - p });
        return strip ? { report: rep, bytes: concat(keep) } : { report: rep };
    }

    function pad(n) { return (n < 10 ? '0' : '') + n; }

    function readWebp(b, strip) {
        var rep = newReport('WebP');
        var keep = [];
        var p = 12;
        var riffEnd = Math.min(b.length, 8 + u32le(b, 4));
        while (p + 8 <= riffEnd) {
            var fourcc = str(b, p, 4);
            var size = u32le(b, p + 4);
            var total = 8 + size + (size & 1);
            if (p + 8 + size > b.length) break;
            var data = b.subarray(p + 8, p + 8 + size);
            if (fourcc === 'EXIF') {
                rep.blocks.push({ name: 'EXIF chunk', size: total });
                addExif(rep, str(data, 0, 6) === 'Exif\u0000\u0000' ? data.subarray(6) : data);
            } else if (fourcc === 'XMP ') {
                rep.blocks.push({ name: 'XMP chunk', size: total });
                xmpSummary(rep, data);
            } else {
                keep.push(b.subarray(p, Math.min(p + total, b.length)));
            }
            p += total;
        }
        if (!strip) return { report: rep };
        var body = concat(keep);
        // Clear the EXIF (0x08) and XMP (0x04) flags in VP8X.
        if (str(body, 0, 4) === 'VP8X') body[8] = body[8] & ~0x0c;
        var head = new Uint8Array(12);
        head.set([0x52, 0x49, 0x46, 0x46], 0);
        var riffSize = body.length + 4;
        head[4] = riffSize & 255; head[5] = (riffSize >> 8) & 255; head[6] = (riffSize >> 16) & 255; head[7] = (riffSize >>> 24) & 255;
        head.set([0x57, 0x45, 0x42, 0x50], 8);
        return { report: rep, bytes: concat([head, body]) };
    }

    function process(bytes, options) {
        var b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
        var f = detect(b);
        var strip = options && options.strip ? { keepOrientation: options.keepOrientation !== false } : null;
        if (f === 'jpeg') return readJpeg(b, strip);
        if (f === 'png') return readPng(b, strip);
        if (f === 'webp') return readWebp(b, strip);
        var e = new Error(f === 'heic' ? 'HEIC and AVIF photos are not supported yet. On iPhone, set Camera > Formats > Most Compatible, or export the photo as JPG first.' : 'Unsupported file. Use a JPG, PNG or WebP image.');
        e.code = f === 'heic' ? 'HEIC' : 'UNSUPPORTED';
        throw e;
    }

    /* tiny ZIP writer (stored, no compression) */

    function zip(files) {
        var enc = new TextEncoder();
        var parts = [], central = [], offset = 0;
        var d = new Date();
        var dosTime = (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1);
        var dosDate = ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
        files.forEach(function (f) {
            var name = enc.encode(f.name);
            var crc = crc32(f.bytes);
            var size = f.bytes.length;
            var lh = new DataView(new ArrayBuffer(30));
            lh.setUint32(0, 0x04034b50, true); lh.setUint16(4, 20, true); lh.setUint16(6, 0x0800, true);
            lh.setUint16(8, 0, true); lh.setUint16(10, dosTime, true); lh.setUint16(12, dosDate, true);
            lh.setUint32(14, crc, true); lh.setUint32(18, size, true); lh.setUint32(22, size, true);
            lh.setUint16(26, name.length, true); lh.setUint16(28, 0, true);
            parts.push(new Uint8Array(lh.buffer), name, f.bytes);
            var ch = new DataView(new ArrayBuffer(46));
            ch.setUint32(0, 0x02014b50, true); ch.setUint16(4, 20, true); ch.setUint16(6, 20, true); ch.setUint16(8, 0x0800, true);
            ch.setUint16(10, 0, true); ch.setUint16(12, dosTime, true); ch.setUint16(14, dosDate, true);
            ch.setUint32(16, crc, true); ch.setUint32(20, size, true); ch.setUint32(24, size, true);
            ch.setUint16(28, name.length, true); ch.setUint32(42, offset, true);
            central.push(new Uint8Array(ch.buffer), name);
            offset += 30 + name.length + size;
        });
        var cd = concat(central);
        var end = new DataView(new ArrayBuffer(22));
        end.setUint32(0, 0x06054b50, true); end.setUint16(8, files.length, true); end.setUint16(10, files.length, true);
        end.setUint32(12, cd.length, true); end.setUint32(16, offset, true);
        return concat(parts.concat([cd, new Uint8Array(end.buffer)]));
    }

    var Core = { detect: detect, process: process, parseTiff: parseTiff, zip: zip, crc32: crc32, MAX_FILE_BYTES: MAX_FILE_BYTES, MAX_FILES: MAX_FILES };
    if (typeof module !== 'undefined' && module.exports) module.exports = Core;
    root.OnlinePgpExif = Core;

    if (typeof document === 'undefined') return;

    /* Browser UI */

    function $(id) { return document.getElementById(id); }
    function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }

    function formatBytes(n) {
        if (n < 1024) return n + ' B';
        if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB';
        return (n / (1024 * 1024)).toFixed(1) + ' MB';
    }

    function setStatus(type, msg) {
        var s = $('exifStatus');
        s.className = 'tool-status' + (type ? ' ' + type : '');
        s.textContent = msg || '';
    }

    function readFile(file) {
        return new Promise(function (resolve, reject) {
            var r = new FileReader();
            r.onload = function () { resolve(new Uint8Array(r.result)); };
            r.onerror = function () { reject(new Error('Could not read ' + file.name)); };
            r.readAsArrayBuffer(file);
        });
    }

    function cleanName(name, format) {
        var base = (name || 'image').replace(/\.[^.]+$/, '');
        var ext = format === 'JPEG' ? (/\.jpe?g$/i.test(name) ? name.match(/\.jpe?g$/i)[0].toLowerCase() : '.jpg') : format === 'PNG' ? '.png' : '.webp';
        return base + '-clean' + ext;
    }

    var MIME = { JPEG: 'image/jpeg', PNG: 'image/png', WebP: 'image/webp' };
    var results = [];

    function download(blob, name) {
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url; a.download = name;
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 30000);
    }

    function renderCard(file, res, err) {
        var card = el('article', 'exif-card');
        var head = el('div', 'exif-card-head');
        var thumb = el('img', 'exif-thumb');
        thumb.alt = '';
        if (!err) { thumb.src = URL.createObjectURL(file); thumb.onload = function () { URL.revokeObjectURL(thumb.src); }; }
        head.appendChild(thumb);
        var info = el('div', 'exif-card-info');
        info.appendChild(el('h3', 'exif-card-title', file.name));
        card.appendChild(head);
        head.appendChild(info);
        if (err) {
            info.appendChild(el('p', 'exif-card-meta exif-bad', err));
            return card;
        }
        var r = res.report;
        var removed = file.size - res.bytes.length;
        var count = r.fields.length + (r.gps ? 1 : 0);
        info.appendChild(el('p', 'exif-card-meta', r.format + ', ' + formatBytes(file.size) + ' to ' + formatBytes(res.bytes.length) +
            (r.blocks.length ? ': ' + r.blocks.length + ' metadata block' + (r.blocks.length > 1 ? 's' : '') + ' removed (' + formatBytes(removed) + ')' : ': no metadata found')));
        if (r.gps) {
            var g = el('div', 'exif-gps-alert');
            g.setAttribute('role', 'alert');
            var t = el('strong', '', 'GPS location found in this photo. ');
            g.appendChild(t);
            if (r.gps.lat !== null) {
                g.appendChild(document.createTextNode('It reveals where it was taken: ' + r.gps.lat.toFixed(6) + ', ' + r.gps.lon.toFixed(6) + (r.gps.alt !== null ? ' (altitude ' + Math.round(r.gps.alt) + ' m)' : '') + '. It is removed from the clean copy.'));
            } else {
                g.appendChild(document.createTextNode('Location fields are present. They are removed from the clean copy.'));
            }
            card.appendChild(g);
        }
        if (r.fields.length || r.thumbnail) {
            var dl = el('dl', 'exif-fields');
            r.fields.forEach(function (f) {
                var row = el('div', 'exif-field' + (f.sensitive ? ' is-sensitive' : ''));
                row.appendChild(el('dt', '', f.label));
                row.appendChild(el('dd', '', f.value));
                dl.appendChild(row);
            });
            if (r.thumbnail) {
                var row2 = el('div', 'exif-field');
                row2.appendChild(el('dt', '', 'Embedded thumbnail'));
                row2.appendChild(el('dd', '', 'Yes (a small copy of the original photo, even if you cropped it)'));
                dl.appendChild(row2);
            }
            card.appendChild(dl);
        } else if (r.blocks.length) {
            card.appendChild(el('p', 'exif-card-meta', 'Metadata blocks found: ' + r.blocks.map(function (b) { return b.name; }).join(', ') + '.'));
        }
        if (count === 0 && !r.blocks.length) card.classList.add('is-clean');
        var btn = el('button', 'downloadButton exif-dl', 'DOWNLOAD CLEAN COPY');
        btn.type = 'button';
        btn.addEventListener('click', function () { download(new Blob([res.bytes], { type: MIME[r.format] }), cleanName(file.name, r.format)); });
        card.appendChild(btn);
        return card;
    }

    function handleFiles(list) {
        var files = Array.prototype.slice.call(list || []);
        if (!files.length) return;
        if (files.length > MAX_FILES) { setStatus('warn', 'Only the first ' + MAX_FILES + ' files are processed at once.'); files = files.slice(0, MAX_FILES); }
        else setStatus('', '');
        results = [];
        if (files.length > 1) {
            // Runs after the shared dropzone has refreshed its label with the first file name.
            setTimeout(function () {
                var title = document.querySelector('.exif-drop .file-dropzone-title');
                if (title) title.textContent = files.length + ' photos selected';
            }, 0);
        }
        var out = $('exifResults');
        out.innerHTML = '';
        var keepOrientation = $('exifKeepOrientation').checked;
        var chain = Promise.resolve();
        var gpsCount = 0, errors = 0;
        files.forEach(function (file) {
            chain = chain.then(function () {
                if (file.size > MAX_FILE_BYTES) { errors++; out.appendChild(renderCard(file, null, 'Too large (' + formatBytes(file.size) + '). The maximum is 50 MB per photo.')); return; }
                return readFile(file).then(function (bytes) {
                    var res = process(bytes, { strip: true, keepOrientation: keepOrientation });
                    if (res.report.gps) gpsCount++;
                    results.push({ name: cleanName(file.name, res.report.format), bytes: res.bytes });
                    out.appendChild(renderCard(file, res));
                }).catch(function (e) { errors++; out.appendChild(renderCard(file, null, e.message)); });
            });
        });
        chain.then(function () {
            $('exifBatch').hidden = results.length < 2;
            var msg = results.length + ' photo' + (results.length > 1 ? 's' : '') + ' cleaned locally.';
            if (gpsCount) msg += ' ' + gpsCount + ' contained a GPS location.';
            if (errors) msg += ' ' + errors + ' could not be processed.';
            setStatus(errors && !results.length ? 'error' : (gpsCount ? 'warn' : 'success'), msg);
        });
    }

    function init() {
        var input = $('exifInput');
        if (!input) return;
        input.addEventListener('change', function () { handleFiles(input.files); });
        // The shared dropzone keeps only the first dropped file; take every dropped photo here.
        document.addEventListener('drop', function (e) {
            var zone = e.target && e.target.closest ? e.target.closest('.exif-drop') : null;
            if (!zone || !e.dataTransfer || !e.dataTransfer.files || !e.dataTransfer.files.length) return;
            e.preventDefault();
            e.stopPropagation();
            var dz = zone.querySelector('.file-dropzone');
            if (dz) dz.classList.remove('is-dragover');
            handleFiles(e.dataTransfer.files);
        }, true);
        $('exifZipBtn').addEventListener('click', function () {
            if (!results.length) return;
            var used = {};
            var files = results.map(function (r) {
                var n = r.name, i = 2;
                while (used[n]) { n = r.name.replace(/(\.[^.]+)$/, '-' + i + '$1'); i++; }
                used[n] = true;
                return { name: n, bytes: r.bytes };
            });
            download(new Blob([zip(files)], { type: 'application/zip' }), 'clean-photos.zip');
        });
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
})(typeof window !== 'undefined' ? window : globalThis);
