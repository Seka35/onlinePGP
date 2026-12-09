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

    /* Preview of a plane no larger than maxSide (nearest pixel), plus the share of 1 bits. */
    function downscalePlane(full, w, h, maxSide) {
        var ones = 0;
        for (var i = 0; i < full.length; i += 4) if (full[i]) ones++;
        var scale = Math.min(1, maxSide / Math.max(w, h));
        var vw = Math.max(1, Math.round(w * scale)), vh = Math.max(1, Math.round(h * scale));
        if (scale === 1) return { width: w, height: h, rgba: full, ones: ones / (w * h) };
        var out = new Uint8ClampedArray(vw * vh * 4);
        for (var y = 0; y < vh; y++) {
            var sy = Math.min(h - 1, Math.floor(y / scale));
            for (var x = 0; x < vw; x++) {
                var sx = Math.min(w - 1, Math.floor(x / scale));
                var s = (sy * w + sx) * 4, d = (y * vw + x) * 4;
                out[d] = full[s]; out[d + 1] = full[s + 1]; out[d + 2] = full[s + 2]; out[d + 3] = 255;
            }
        }
        return { width: vw, height: vh, rgba: out, ones: ones / (w * h) };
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
        downscalePlane: downscalePlane,
        escapePreview: escapePreview
    };
    if (typeof module !== 'undefined' && module.exports) module.exports = Analyze;
    root.OnlinePgpStegoAnalyze = Analyze;

    /* Analyze tab of the page. The heavy work runs in the worker through OnlinePgpStegoUI.runTask. */
    if (typeof document === 'undefined') return;

    var CHANNEL_NAMES = { r: 'Red', g: 'Green', b: 'Blue', a: 'Alpha' };
    var PLANES = [];
    ['r', 'g', 'b', 'a'].forEach(function (c) { for (var b = 0; b < 8; b++) PLANES.push({ channel: c, bit: b }); });
    var ANALYZE_STEPS = { info: 'Reading the file', decode: 'Decoding the pixels', scan: 'Scanning bit layouts' };

    function $(id) { return document.getElementById(id); }

    function el(tag, cls, text) {
        var e = document.createElement(tag);
        if (cls) e.className = cls;
        if (text != null) e.textContent = text;
        return e;
    }

    function hex(n) { return '0x' + n.toString(16).toUpperCase(); }

    function initAnalyze() {
        var UI = root.OnlinePgpStegoUI;
        if (!$('stegoAnalyzePane') || !UI) return;
        var progress = UI.makeProgress('stegoAnaBtn');
        var state = { file: null, result: null, plane: 0, busy: false, strings: null };

        function fail(id, e) {
            S.logFailure('analyze', e, state.file ? { name: state.file.name, type: state.file.type, size: state.file.size } : {});
            UI.setStatus(id, 'error', (e && e.message) || 'Something went wrong.');
        }

        function runAnalysis() {
            var file = $('stegoAnaInput').files[0];
            var btn = $('stegoAnaBtn');
            $('stegoAnaResult').hidden = true;
            if (!file) { UI.setStatus('stegoAnaStatus', 'error', 'Choose the image or file to analyze.'); return; }
            if (file.size > S.MAX_REVEAL_BYTES) { UI.setStatus('stegoAnaStatus', 'error', 'This file is ' + S.formatBytes(file.size) + '. The maximum is 100 MB.'); return; }
            state.file = file;
            state.strings = null;
            var onProgress = function (step, fraction) {
                if (!ANALYZE_STEPS[step]) return;
                var base = { info: 0.05, decode: 0.15, scan: 0.3 }[step];
                var f = step === 'scan' && fraction != null ? 0.3 + 0.7 * fraction : base;
                progress.set(ANALYZE_STEPS[step] + (step === 'scan' && fraction != null ? ' (' + Math.round(fraction * 100) + '%)' : ''), f, null);
            };
            UI.setBusy(btn, true, 'ANALYZING...');
            UI.setStatus('stegoAnaStatus', '', '');
            progress.start();
            onProgress('info');
            UI.readFile(file).then(function (bytes) {
                return UI.runTask('analyze', { bytes: bytes, fileType: file.type }, [bytes.buffer], onProgress);
            }).then(function (res) {
                if (!res.decodeError || res.decodeError.code !== 'NEED_PAGE') return res;
                // The worker cannot decode this format (old browser): decode in the page, scan in the worker.
                return UI.readFile(file).then(function (again) { return S.decodeBytes(again, false, file.type); }).then(function (img) {
                    return UI.runTask('analyzePixels', { rgba: img.rgba, width: img.width, height: img.height }, [img.rgba.buffer], onProgress);
                }).then(function (r) {
                    delete res.decodeError;
                    return Object.assign(res, r);
                }, function (e) {
                    res.decodeError = { code: e.code, message: e.message };
                    return res;
                });
            }).then(function (res) {
                state.result = res;
                render(res);
                var n = res.hits ? res.hits.length : 0;
                UI.setStatus('stegoAnaStatus', n || res.appended ? 'success' : '',
                    res.decodeError ? 'File details are below. The pixels could not be read: ' + res.decodeError.message
                        : 'Analysis done: ' + res.tried + ' bit layouts tried, ' + n + ' finding' + (n === 1 ? '' : 's') + (res.appended ? ', plus data appended after the end of the image' : '') + '.');
                $('stegoAnaResult').hidden = false;
                if (!res.decodeError) { state.plane = 0; showPlane(); }
            }).catch(function (e) {
                fail('stegoAnaStatus', e);
            }).then(function () { progress.stop(); UI.setBusy(btn, false); });
        }

        function render(res) {
            // File details
            var info = $('stegoAnaInfo');
            info.textContent = '';
            var rows = [['File', state.file.name], ['Size', S.formatBytes(res.size)], ['Format', (res.format || 'unknown').toUpperCase()]];
            if (res.width) rows.push(['Pixels', res.width + ' x ' + res.height + (res.alpha ? ', alpha channel used' : '')]);
            rows.forEach(function (r) {
                var d = el('div');
                d.appendChild(el('dt', null, r[0]));
                d.appendChild(el('dd', null, r[1]));
                info.appendChild(d);
            });

            // Appended data
            var ap = $('stegoAnaAppended');
            ap.hidden = !res.appended;
            if (res.appended) {
                $('stegoAnaAppendedText').textContent = S.formatBytes(res.appended.size) + ' of extra data found after the end of the ' + res.appended.format +
                    ' image, at offset ' + hex(res.appended.offset) + '.' + (res.appended.signature ? ' It starts like: ' + res.appended.signature + '.' : '') +
                    ' Image viewers ignore these bytes, which makes it a classic hiding place.';
            }

            // Scan hits
            var list = $('stegoAnaHits');
            list.textContent = '';
            $('stegoAnaScan').hidden = !!res.decodeError;
            var hits = res.hits || [];
            $('stegoAnaNoHits').hidden = hits.length > 0;
            hits.forEach(function (h) {
                var card = el('div', 'stego-hit stego-hit-' + h.kind);
                var top = el('div', 'stego-hit-head');
                top.appendChild(el('code', 'stego-hit-label', h.label));
                top.appendChild(el('span', 'stego-badge', h.kind === 'flag' ? 'FLAG' : h.kind === 'file' ? 'FILE' : 'TEXT'));
                card.appendChild(top);
                card.appendChild(el('p', 'stego-hit-title', h.title));
                card.appendChild(el('pre', 'stego-hit-preview', h.preview));
                var b = el('button', 'downloadButton stego-hit-btn', 'DOWNLOAD BYTES');
                b.type = 'button';
                b.addEventListener('click', function () {
                    UI.runTask('extractLayout', { layout: h.layout }).then(function (r) {
                        var bytes = r.bytes, end = bytes.length;
                        while (end > 0 && bytes[end - 1] === 0) end--;
                        UI.downloadBytes(bytes.subarray(0, Math.max(end, 1)), 'extracted-' + h.label.replace(/,/g, '_') + '.' + (h.ext || 'bin'));
                    }).catch(function (e) { fail('stegoAnaStatus', e); });
                });
                card.appendChild(b);
                list.appendChild(card);
            });

            // PNG chunks
            var chunks = res.chunks || [];
            $('stegoAnaChunks').hidden = !chunks.length;
            var tbody = $('stegoAnaChunkRows');
            tbody.textContent = '';
            chunks.forEach(function (c) {
                var tr = el('tr');
                [c.type, hex(c.offset), String(c.length), c.crcOk ? 'OK' : 'BAD', c.note].forEach(function (v, i) {
                    var td = el(i === 0 ? 'th' : 'td', i === 3 && !c.crcOk ? 'is-bad' : null, v);
                    if (i === 0) td.setAttribute('scope', 'row');
                    else td.setAttribute('data-label', ['Chunk', 'Offset', 'Length', 'CRC', 'Details'][i]);
                    tr.appendChild(td);
                });
                tbody.appendChild(tr);
            });

            $('stegoAnaPlanes').hidden = !!res.decodeError;
            $('stegoAnaStringsOut').hidden = true;
        }

        function planeLabel(p) {
            return CHANNEL_NAMES[p.channel] + ' plane, bit ' + p.bit + (p.bit === 0 ? ' (least significant bit, LSB)' : p.bit === 7 ? ' (most significant bit)' : '');
        }

        function syncPlaneControls() {
            var p = PLANES[state.plane];
            $('stegoPlaneChannel').value = p.channel;
            $('stegoPlaneBit').value = String(p.bit);
        }

        function showPlane() {
            var p = PLANES[state.plane];
            syncPlaneControls();
            var token = {};
            state.planeToken = token;
            $('stegoPlaneCaption').textContent = planeLabel(p) + ': loading...';
            UI.runTask('plane', { channel: p.channel, bit: p.bit, maxSide: 1600 }).then(function (r) {
                if (state.planeToken !== token) return;
                var cv = $('stegoPlaneCanvas');
                cv.width = r.width;
                cv.height = r.height;
                cv.getContext('2d').putImageData(new ImageData(new Uint8ClampedArray(r.rgba.buffer, r.rgba.byteOffset, r.rgba.length), r.width, r.height), 0, 0);
                $('stegoPlaneCaption').textContent = planeLabel(p) + '. ' + (r.ones * 100).toFixed(1) + '% of the pixels have this bit set (white).';
            }).catch(function (e) { fail('stegoAnaStatus', e); });
        }

        function step(delta) {
            state.plane = (state.plane + delta + PLANES.length) % PLANES.length;
            showPlane();
        }

        function pickPlane() {
            var c = $('stegoPlaneChannel').value, b = Number($('stegoPlaneBit').value);
            for (var i = 0; i < PLANES.length; i++) if (PLANES[i].channel === c && PLANES[i].bit === b) state.plane = i;
            showPlane();
        }

        function downloadPlane() {
            var p = PLANES[state.plane];
            UI.runTask('plane', { channel: p.channel, bit: p.bit, png: true }).then(function (r) {
                UI.downloadBytes(r.png, 'bitplane-' + p.channel + p.bit + '.png', 'image/png');
            }).catch(function (e) { fail('stegoAnaStatus', e); });
        }

        function runStrings() {
            var min = Math.max(3, Math.min(64, Number($('stegoStrMin').value) || 6));
            UI.runTask('strings', { minLength: min }).then(function (r) {
                var lines = r.list.map(function (s) { return hex(s.offset).padStart(10, ' ') + '  ' + s.text; });
                state.strings = lines.join('\n');
                $('stegoStrText').value = state.strings || '(no strings of ' + min + ' characters or more)';
                $('stegoStrCount').textContent = r.list.length + (r.truncated ? '+ strings (first ' + r.list.length + ' shown)' : ' strings') + ' of ' + min + ' characters or more.';
                $('stegoAnaStringsOut').hidden = false;
            }).catch(function (e) { fail('stegoAnaStatus', e); });
        }

        $('stegoAnaBtn').addEventListener('click', runAnalysis);
        $('stegoPlanePrev').addEventListener('click', function () { step(-1); });
        $('stegoPlaneNext').addEventListener('click', function () { step(1); });
        $('stegoPlaneChannel').addEventListener('change', pickPlane);
        $('stegoPlaneBit').addEventListener('change', pickPlane);
        $('stegoPlaneDownload').addEventListener('click', downloadPlane);
        $('stegoAppendedDownload').addEventListener('click', function () {
            UI.runTask('appendedBytes', {}).then(function (r) {
                UI.downloadBytes(r.bytes, 'appended-data.' + ((state.result.appended && state.result.appended.ext) || 'bin'));
            }).catch(function (e) { fail('stegoAnaStatus', e); });
        });
        $('stegoStrBtn').addEventListener('click', runStrings);
        $('stegoStrDownload').addEventListener('click', function () {
            if (state.strings) UI.downloadBytes(new TextEncoder().encode(state.strings), 'strings.txt', 'text/plain');
        });
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initAnalyze);
    else initAnalyze();
})(typeof window !== 'undefined' ? window : typeof self !== 'undefined' ? self : globalThis);
