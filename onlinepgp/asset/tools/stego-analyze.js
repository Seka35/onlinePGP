/*
 * OnlinePGP steganography analysis (CTF mode), for the Analyze tab of /tools/image-steganography/.
 *   - automatic LSB scan in the spirit of zsteg (bits 1 to 4, channels, rows or columns, bit order)
 *   - bit plane viewer in the spirit of Stegsolve
 *   - data appended after the end of a PNG, JPEG, GIF or WebP file
 *   - printable strings over the whole file
 *   - file information and PNG chunk list
 * Needs stego-core.js. Everything runs locally in the browser. Nothing is uploaded.
 */
(function (root) {
    'use strict';

    var S = root.OnlinePgpStego || (typeof require === 'function' ? require('./stego-core.js') : null);

    var SCAN_BYTES = 4096; // bytes extracted per layout during the scan (zsteg reads 256 by default)
    var SCAN_CHANNELS = ['r', 'g', 'b', 'a', 'rgb', 'bgr', 'rgba'];

    var SIGNATURES = [
        { name: 'PNG image', ext: 'png', bytes: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] },
        { name: 'JPEG image', ext: 'jpg', bytes: [0xff, 0xd8, 0xff] },
        { name: 'GIF image', ext: 'gif', bytes: [0x47, 0x49, 0x46, 0x38] },
        { name: 'ZIP archive (or DOCX, APK, JAR)', ext: 'zip', bytes: [0x50, 0x4b, 0x03, 0x04] },
        { name: 'PDF document', ext: 'pdf', bytes: [0x25, 0x50, 0x44, 0x46, 0x2d] },
        { name: 'GZIP archive', ext: 'gz', bytes: [0x1f, 0x8b, 0x08] },
        { name: '7z archive', ext: '7z', bytes: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c] },
        { name: 'RAR archive', ext: 'rar', bytes: [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07] },
        { name: 'BZIP2 archive', ext: 'bz2', bytes: [0x42, 0x5a, 0x68, 0x39] },
        { name: 'ELF executable', ext: 'elf', bytes: [0x7f, 0x45, 0x4c, 0x46] },
        { name: 'OnlinePGP hidden data (open it with the Reveal data tab)', ext: 'bin', bytes: [0x4f, 0x50, 0x47, 0x53] },
        { name: 'PGP armored block', ext: 'asc', text: '-----BEGIN PGP' }
    ];

    var FLAG_RE = /(?:flag|ctf|picoctf|htb|thm|ductf|[a-z0-9_]{2,16}ctf)\{[\x20-\x7c\x7e]{1,200}\}/i;

    function isPrintable(c) { return (c >= 0x20 && c < 0x7f) || c === 0x09 || c === 0x0a || c === 0x0d; }

    function latin1(bytes, max) {
        var n = Math.min(bytes.length, max || bytes.length), s = '';
        for (var i = 0; i < n; i += 8192) s += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(n, i + 8192)));
        return s;
    }

    function startsWith(bytes, sig, at) {
        at = at || 0;
        if (sig.text) {
            for (var t = 0; t < sig.text.length; t++) if (bytes[at + t] !== sig.text.charCodeAt(t)) return false;
            return true;
        }
        if (bytes.length < at + sig.bytes.length) return false;
        for (var i = 0; i < sig.bytes.length; i++) if (bytes[at + i] !== sig.bytes[i]) return false;
        return true;
    }

    function detectSignature(bytes) {
        for (var i = 0; i < SIGNATURES.length; i++) if (startsWith(bytes, SIGNATURES[i])) return SIGNATURES[i];
        return null;
    }

    /* Length of the printable run at the start, and whether it looks like real text. */
    function textRun(bytes, from) {
        var i = from || 0, counts = {}, distinct = 0, top = 0;
        while (i < bytes.length && isPrintable(bytes[i])) {
            var c = bytes[i];
            counts[c] = (counts[c] || 0) + 1;
            if (counts[c] === 1) distinct++;
            if (counts[c] > top) top = counts[c];
            i++;
        }
        var len = i - (from || 0);
        // "UUUUUUUU" or "@@@@" runs come from flat areas of an image, not from hidden text.
        var looksReal = len > 0 && distinct >= Math.min(6, len) && top / len < 0.6;
        return { length: len, real: looksReal };
    }

    function longestRealRun(bytes) {
        var best = { start: 0, length: 0 };
        for (var i = 0; i < bytes.length;) {
            if (!isPrintable(bytes[i])) { i++; continue; }
            var r = textRun(bytes, i);
            if (r.real && r.length > best.length) best = { start: i, length: r.length };
            i += r.length;
        }
        return best;
    }

    function escapePreview(bytes, max) {
        var s = '';
        for (var i = 0; i < Math.min(bytes.length, max); i++) {
            var c = bytes[i];
            if (c === 0x0a) s += '\\n';
            else if (c === 0x0d) s += '\\r';
            else if (c === 0x09) s += '\\t';
            else if (c >= 0x20 && c < 0x7f) s += String.fromCharCode(c);
            else s += '.';
        }
        return s;
    }

    /* Score extracted bytes. Returns null when nothing interesting was found. */
    function classify(bytes) {
        var str = latin1(bytes, SCAN_BYTES);
        var flag = str.match(FLAG_RE);
        var sig = detectSignature(bytes);
        var head = textRun(bytes, 0);
        if (flag) return { score: 1000 + flag[0].length, kind: 'flag', title: 'Flag pattern: ' + flag[0].slice(0, 120), offset: flag.index, ext: 'txt' };
        if (sig) return { score: 500, kind: 'file', title: sig.name + ' at offset 0', offset: 0, ext: sig.ext };
        if (head.length >= 8 && head.real) return { score: 100 + Math.min(head.length, 400), kind: 'text', title: 'Text at the start (' + head.length + (head.length >= bytes.length ? '+' : '') + ' printable characters)', offset: 0, ext: 'txt' };
        var inside = longestRealRun(bytes);
        if (inside.length >= 24) return { score: 20 + Math.min(inside.length, 400) / 4, kind: 'text', title: 'Text inside the data (' + inside.length + ' characters at byte ' + inside.start + ')', offset: inside.start, ext: 'txt' };
        return null;
    }

    function hasAlphaVariation(rgba) {
        for (var i = 3; i < rgba.length; i += 4) if (rgba[i] !== 255) return true;
        return false;
    }

    function scanLayouts(includeAlpha) {
        var list = [];
        SCAN_CHANNELS.forEach(function (channels) {
            if (!includeAlpha && channels.indexOf('a') >= 0) return;
            for (var bits = 1; bits <= 4; bits++) {
                ['msb', 'lsb'].forEach(function (bitOrder) {
                    ['rows', 'cols'].forEach(function (order) {
                        list.push({ bits: bits, channels: channels, order: order, bitOrder: bitOrder });
                    });
                });
            }
        });
        return list;
    }

    /*
     * zsteg style scan. Resolves the hits sorted by score.
     * options: { onProgress(done, total), maxBytes }
     */
    function scan(img, options) {
        options = options || {};
        var withAlpha = hasAlphaVariation(img.rgba);
        var layouts = scanLayouts(withAlpha);
        var hits = [], i = 0, maxBytes = options.maxBytes || SCAN_BYTES;
        return new Promise(function (resolve) {
            function step() {
                var end = Math.min(layouts.length, i + 8);
                for (; i < end; i++) {
                    var layout = layouts[i];
                    var bytes = S.extractRaw(img.rgba, { width: img.width, height: img.height, layout: layout, maxBytes: maxBytes });
                    var c = classify(bytes);
                    if (c) {
                        c.layout = layout;
                        c.label = S.layoutLabel(S.normalizeLayout(layout));
                        c.preview = escapePreview(bytes.subarray(c.kind === 'file' ? 0 : c.offset), 160);
                        hits.push(c);
                    }
                }
                if (options.onProgress) options.onProgress(i, layouts.length);
                if (i < layouts.length) setTimeout(step, 0);
                else {
                    hits.sort(function (a, b) { return b.score - a.score; });
                    resolve({ hits: hits, tried: layouts.length, alpha: withAlpha });
                }
            }
            step();
        });
    }

    /* End of the real image data, to find bytes appended after it. Returns { format, end } or null. */
    function imageEnd(bytes) {
        var f = S.sniffFormat(bytes);
        if (f === 'png') {
            for (var p = 8; p + 12 <= bytes.length;) {
                var len = S.readU32(bytes, p);
                var type = String.fromCharCode(bytes[p + 4], bytes[p + 5], bytes[p + 6], bytes[p + 7]);
                p += 12 + len;
                if (type === 'IEND') return { format: 'PNG', end: Math.min(p, bytes.length) };
            }
            return null;
        }
        if (f === 'jpeg') return jpegEnd(bytes);
        if (f === 'webp') {
            var size = bytes[4] | (bytes[5] << 8) | (bytes[6] << 16) | (bytes[7] << 24);
            return { format: 'WebP', end: Math.min(bytes.length, (size >>> 0) + 8 + ((size & 1) ? 1 : 0)) };
        }
        if (f === 'gif') return gifEnd(bytes);
        return null;
    }

    /* Walk the JPEG segments, then the entropy coded data, up to the real EOI marker
     * (an EOI inside an EXIF thumbnail is skipped because the APP1 segment is skipped). */
    function jpegEnd(b) {
        var p = 2;
        while (p + 4 <= b.length) {
            if (b[p] !== 0xff) return null;
            var m = b[p + 1];
            if (m === 0xff) { p++; continue; }
            if (m === 0xd9) return { format: 'JPEG', end: p + 2 };
            if (m === 0x01 || (m >= 0xd0 && m <= 0xd7)) { p += 2; continue; }
            var len = (b[p + 2] << 8) | b[p + 3];
            p += 2 + len;
            if (m === 0xda) {
                // Entropy coded data: skip until a marker that is not a stuffed byte or a restart marker.
                while (p + 1 < b.length) {
                    if (b[p] === 0xff && b[p + 1] !== 0 && !(b[p + 1] >= 0xd0 && b[p + 1] <= 0xd7) && b[p + 1] !== 0xff) break;
                    p++;
                }
            }
        }
        return null;
    }

    function gifEnd(b) {
        if (b.length < 13) return null;
        var p = 13, flags = b[10];
        if (flags & 0x80) p += 3 * (1 << ((flags & 7) + 1));
        var skipBlocks = function () { while (p < b.length && b[p] !== 0) p += b[p] + 1; p++; };
        while (p < b.length) {
            var t = b[p];
            if (t === 0x3b) return { format: 'GIF', end: p + 1 };
            if (t === 0x21) { p += 2; skipBlocks(); }
            else if (t === 0x2c) {
                var lf = b[p + 9];
                p += 10;
                if (lf & 0x80) p += 3 * (1 << ((lf & 7) + 1));
                p++; // LZW minimum code size
                skipBlocks();
            } else return null;
        }
        return null;
    }

    /* Data after the end of the image. Returns { format, offset, size, signature } or null. */
    function findAppended(bytes) {
        var e = imageEnd(bytes);
        if (!e || e.end >= bytes.length) return null;
        var extra = bytes.subarray(e.end);
        var sig = detectSignature(extra);
        return { format: e.format, offset: e.end, size: extra.length, bytes: extra, signature: sig ? sig.name : null, ext: sig ? sig.ext : 'bin' };
    }

    /* Printable ASCII strings, like the Unix strings command. */
    function extractStrings(bytes, minLength, maxCount) {
        var min = Math.max(1, minLength || 6), max = maxCount || 5000, out = [], start = -1;
        for (var i = 0; i <= bytes.length; i++) {
            var ok = i < bytes.length && ((bytes[i] >= 0x20 && bytes[i] < 0x7f) || bytes[i] === 0x09);
            if (ok) { if (start < 0) start = i; continue; }
            if (start >= 0 && i - start >= min) {
                out.push({ offset: start, text: latin1(bytes.subarray(start, Math.min(i, start + 2000))) });
                if (out.length >= max) return { list: out, truncated: true };
            }
            start = -1;
        }
        return { list: out, truncated: false };
    }

    var crcTable = null;
    function crc32(buf) {
        if (!crcTable) {
            crcTable = new Uint32Array(256);
            for (var n = 0; n < 256; n++) {
                var c = n;
                for (var k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
                crcTable[n] = c >>> 0;
            }
        }
        var crc = 0xffffffff;
        for (var i = 0; i < buf.length; i++) crc = crcTable[(crc ^ buf[i]) & 255] ^ (crc >>> 8);
        return (crc ^ 0xffffffff) >>> 0;
    }

    /* PNG chunk list with CRC check and a preview of text chunks. */
    function pngChunks(bytes) {
        if (S.sniffFormat(bytes) !== 'png') return null;
        var list = [];
        for (var p = 8; p + 8 <= bytes.length && list.length < 2000;) {
            var len = S.readU32(bytes, p);
            var type = String.fromCharCode(bytes[p + 4], bytes[p + 5], bytes[p + 6], bytes[p + 7]);
            var complete = p + 12 + len <= bytes.length;
            var item = { type: type, offset: p, length: len, crcOk: false, note: '' };
            if (complete) {
                item.crcOk = crc32(bytes.subarray(p + 4, p + 8 + len)) === S.readU32(bytes, p + 8 + len);
                var data = bytes.subarray(p + 8, p + 8 + len);
                if (type === 'IHDR' && len >= 13) {
                    item.note = S.readU32(data, 0) + ' x ' + S.readU32(data, 4) + ', ' + data[8] + ' bit, colour type ' + data[9] + (data[12] ? ', interlaced' : '');
                } else if (type === 'tEXt' || type === 'iTXt') {
                    item.note = escapePreview(data, 200);
                } else if (type === 'zTXt') {
                    item.note = escapePreview(data.subarray(0, Math.max(0, Array.prototype.indexOf.call(data, 0))), 80) + ' (compressed text)';
                }
            } else {
                item.note = 'incomplete chunk: the file is cut';
            }
            list.push(item);
            if (!complete || type === 'IEND') break;
            p += 12 + len;
        }
        return list;
    }

    /* One bit plane as a black and white RGBA image (white where the bit is 1). */
    function bitPlane(img, channel, bit) {
        var src = img.rgba, out = new Uint8ClampedArray(src.length);
        var off = { r: 0, g: 1, b: 2, a: 3 }[channel], mask = 1 << bit;
        for (var i = 0; i < src.length; i += 4) {
            var v = (src[i + off] & mask) ? 255 : 0;
            out[i] = v; out[i + 1] = v; out[i + 2] = v; out[i + 3] = 255;
        }
        return out;
    }

    var Analyze = {
        SCAN_BYTES: SCAN_BYTES,
        classify: classify,
        scan: scan,
        scanLayouts: scanLayouts,
        imageEnd: imageEnd,
        findAppended: findAppended,
        extractStrings: extractStrings,
        pngChunks: pngChunks,
        bitPlane: bitPlane,
        escapePreview: escapePreview
    };
    if (typeof module !== 'undefined' && module.exports) module.exports = Analyze;
    root.OnlinePgpStegoAnalyze = Analyze;
