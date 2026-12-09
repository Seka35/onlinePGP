/*
 * OnlinePGP Image Steganography
 * Hide a text message or a small file inside the pixels of an image (LSB of R, G, B),
 * optionally encrypted with AES-GCM 256 (key derived with PBKDF2-SHA256).
 * Everything runs locally in the browser. Nothing is uploaded.
 *
 * Stream layout (bytes, big endian), written MSB first into the R, G, B least significant bits:
 *   0  magic "OPGS" (4)
 *   4  version (1) = 1
 *   5  flags (1): bit 0 = encrypted, bit 1 = file
 *   6  body length (4)
 *   if encrypted: salt (16), iv (12), PBKDF2 iterations (4)
 *   body: plain inner, or AES-GCM(inner) with a 16 byte tag
 * Inner:
 *   text: UTF-8 bytes
 *   file: name length (2) + name UTF-8 + mime length (1) + mime + file bytes
 * The file name and type live inside the inner block, so they are encrypted too.
 */
(function (root) {
    'use strict';

    var MAGIC = [0x4f, 0x50, 0x47, 0x53]; // "OPGS"
    var VERSION = 1;
    var FLAG_ENCRYPTED = 1;
    var FLAG_FILE = 2;
    var BASE_HEADER = 10;
    var CRYPTO_HEADER = 32; // salt 16 + iv 12 + iterations 4
    var GCM_TAG = 16;
    var PBKDF2_ITERATIONS = 600000;
    var MAX_ITERATIONS = 5000000;

    var MAX_IMAGE_BYTES = 20 * 1024 * 1024; // cover image
    // A PNG made from a large photo can be bigger than the photo itself (up to about 4 bytes per pixel).
    var MAX_REVEAL_BYTES = 100 * 1024 * 1024;
    var MAX_PIXELS = 4096 * 4096;
    var MAX_HIDDEN_FILE_BYTES = 5 * 1024 * 1024;

    function getCrypto() {
        var c = root.crypto || (typeof globalThis !== 'undefined' ? globalThis.crypto : null);
        if (!c || !c.subtle) throw stegoError('NO_CRYPTO', 'Web Crypto is not available in this browser. Use a recent browser over HTTPS.');
        return c;
    }

    function stegoError(code, message) {
        var e = new Error(message);
        e.code = code;
        e.stego = true;
        return e;
    }

    function capacityBytes(width, height) {
        return Math.floor((width * height * 3) / 8);
    }

    function overheadBytes(encrypted, kind, name, mime) {
        var o = BASE_HEADER;
        if (encrypted) o += CRYPTO_HEADER + GCM_TAG;
        if (kind === 'file') {
            var enc = new TextEncoder();
            o += 2 + enc.encode(name || '').length + 1 + enc.encode(mime || '').length;
        }
        return o;
    }

    function writeU32(arr, off, v) {
        arr[off] = (v >>> 24) & 255;
        arr[off + 1] = (v >>> 16) & 255;
        arr[off + 2] = (v >>> 8) & 255;
        arr[off + 3] = v & 255;
    }

    function readU32(arr, off) {
        return ((arr[off] << 24) >>> 0) + (arr[off + 1] << 16) + (arr[off + 2] << 8) + arr[off + 3];
    }

    function cleanName(name) {
        var n = String(name || 'hidden-file').replace(/[\\/\u0000-\u001f]/g, '_').slice(0, 200);
        var enc = new TextEncoder();
        while (enc.encode(n).length > 1000) n = n.slice(0, -1);
        return n || 'hidden-file';
    }

    function cleanMime(mime) {
        var m = String(mime || 'application/octet-stream');
        if (!/^[\w.+-]+\/[\w.+-]+$/.test(m) || m.length > 100) m = 'application/octet-stream';
        return m;
    }

    function buildInner(item) {
        var enc = new TextEncoder();
        if (item.kind === 'text') return enc.encode(item.text || '');
        var nameBytes = enc.encode(cleanName(item.name));
        var mimeBytes = enc.encode(cleanMime(item.mime));
        var data = item.bytes instanceof Uint8Array ? item.bytes : new Uint8Array(item.bytes || 0);
        var out = new Uint8Array(2 + nameBytes.length + 1 + mimeBytes.length + data.length);
        var p = 0;
        out[p++] = (nameBytes.length >> 8) & 255;
        out[p++] = nameBytes.length & 255;
        out.set(nameBytes, p); p += nameBytes.length;
        out[p++] = mimeBytes.length;
        out.set(mimeBytes, p); p += mimeBytes.length;
        out.set(data, p);
        return out;
    }

    function parseInner(inner, isFile) {
        var dec = new TextDecoder('utf-8', { fatal: false });
        if (!isFile) return { kind: 'text', text: dec.decode(inner) };
        if (inner.length < 3) throw stegoError('CORRUPT', 'The hidden data is damaged.');
        var nl = (inner[0] << 8) | inner[1];
        var p = 2;
        if (p + nl + 1 > inner.length) throw stegoError('CORRUPT', 'The hidden data is damaged.');
        var name = dec.decode(inner.subarray(p, p + nl)); p += nl;
        var ml = inner[p++];
        if (p + ml > inner.length) throw stegoError('CORRUPT', 'The hidden data is damaged.');
        var mime = dec.decode(inner.subarray(p, p + ml)); p += ml;
        return { kind: 'file', name: cleanName(name), mime: cleanMime(mime), bytes: inner.slice(p) };
    }

    function deriveKey(password, salt, iterations) {
        var subtle = getCrypto().subtle;
        return subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']).then(function (base) {
            return subtle.deriveKey(
                { name: 'PBKDF2', salt: salt, iterations: iterations, hash: 'SHA-256' },
                base,
                { name: 'AES-GCM', length: 256 },
                false,
                ['encrypt', 'decrypt']
            );
        });
    }

    /* Build the full byte stream (header + body) to hide. */
    function buildPayload(item, password, options) {
        var iterations = (options && options.iterations) || PBKDF2_ITERATIONS;
        var inner = buildInner(item);
        var flags = item.kind === 'file' ? FLAG_FILE : 0;
        if (!password) {
            var out = new Uint8Array(BASE_HEADER + inner.length);
            out.set(MAGIC, 0);
            out[4] = VERSION;
            out[5] = flags;
            writeU32(out, 6, inner.length);
            out.set(inner, BASE_HEADER);
            return Promise.resolve(out);
        }
        var c = getCrypto();
        var salt = c.getRandomValues(new Uint8Array(16));
        var iv = c.getRandomValues(new Uint8Array(12));
        flags |= FLAG_ENCRYPTED;
        var header = new Uint8Array(BASE_HEADER + CRYPTO_HEADER);
        header.set(MAGIC, 0);
        header[4] = VERSION;
        header[5] = flags;
        header.set(salt, 10);
        header.set(iv, 26);
        writeU32(header, 38, iterations);
        return deriveKey(password, salt, iterations).then(function (key) {
            // The plain header is bound to the ciphertext as additional data.
            return c.subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: header.subarray(0, 6) }, key, inner);
        }).then(function (ct) {
            var body = new Uint8Array(ct);
            writeU32(header, 6, body.length);
            var out = new Uint8Array(header.length + body.length);
            out.set(header, 0);
            out.set(body, header.length);
            return out;
        });
    }

    /* Write bytes into the LSB of R, G, B (alpha untouched). Returns the number of channels used. */
    function embed(rgba, bytes) {
        var pixels = rgba.length / 4;
        var needBits = bytes.length * 8;
        if (needBits > pixels * 3) throw stegoError('TOO_BIG', 'The data does not fit in this image.');
        var k = 0;
        for (var i = 0; i < bytes.length; i++) {
            var b = bytes[i];
            for (var j = 7; j >= 0; j -= 1) {
                var idx = ((k / 3) | 0) * 4 + (k % 3);
                rgba[idx] = (rgba[idx] & 0xfe) | ((b >> j) & 1);
                k++;
            }
        }
        return k;
    }

    function readBytes(rgba, startByte, count) {
        var out = new Uint8Array(count);
        var k = startByte * 8;
        for (var i = 0; i < count; i++) {
            var v = 0;
            for (var j = 0; j < 8; j++) {
                var idx = ((k / 3) | 0) * 4 + (k % 3);
                v = (v << 1) | (rgba[idx] & 1);
                k++;
            }
            out[i] = v;
        }
        return out;
    }

    /* Read and decode the hidden content from RGBA pixels. */
    function extract(rgba, password) {
        var cap = Math.floor((rgba.length / 4) * 3 / 8);
        if (cap < BASE_HEADER) return Promise.reject(stegoError('NO_DATA', 'No hidden data was found in this image.'));
        var head = readBytes(rgba, 0, BASE_HEADER);
        for (var m = 0; m < 4; m++) {
            if (head[m] !== MAGIC[m]) return Promise.reject(stegoError('NO_DATA', 'No hidden data was found in this image.'));
        }
        if (head[4] !== VERSION) return Promise.reject(stegoError('VERSION', 'This image was made with an unsupported version of the tool.'));
        var flags = head[5];
        var bodyLen = readU32(head, 6);
        var encrypted = !!(flags & FLAG_ENCRYPTED);
        var isFile = !!(flags & FLAG_FILE);
        var headerLen = BASE_HEADER + (encrypted ? CRYPTO_HEADER : 0);
        if (headerLen + bodyLen > cap) return Promise.reject(stegoError('CORRUPT', 'The hidden data is incomplete. The image was probably resized, compressed or edited.'));
        if (!encrypted) {
            var inner = readBytes(rgba, BASE_HEADER, bodyLen);
            try { return Promise.resolve(Object.assign(parseInner(inner, isFile), { encrypted: false })); }
            catch (e) { return Promise.reject(e); }
        }
        if (!password) return Promise.reject(stegoError('NEED_PASSWORD', 'This image is protected by a password. Enter the password and try again.'));
        var full = readBytes(rgba, 0, headerLen);
        var salt = full.slice(10, 26);
        var iv = full.slice(26, 38);
        var iterations = readU32(full, 38);
        if (iterations < 1 || iterations > MAX_ITERATIONS) return Promise.reject(stegoError('CORRUPT', 'The hidden data is damaged.'));
        var body = readBytes(rgba, headerLen, bodyLen);
        var subtle = getCrypto().subtle;
        return deriveKey(password, salt, iterations).then(function (key) {
            return subtle.decrypt({ name: 'AES-GCM', iv: iv, additionalData: full.subarray(0, 6) }, key, body);
        }).then(function (plain) {
            return Object.assign(parseInner(new Uint8Array(plain), isFile), { encrypted: true });
        }, function () {
            throw stegoError('BAD_PASSWORD', 'Wrong password, or the image was modified after the message was hidden.');
        });
    }

    /* PNG reader and writer.
     * Pixel values are read and written directly from the PNG bytes, so they are exact on
     * every browser. No canvas, no colour management, no premultiplied alpha is involved.
     */

    var PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

    function hasPngSignature(b) {
        if (!b || b.length < 8) return false;
        for (var i = 0; i < 8; i++) if (b[i] !== PNG_SIG[i]) return false;
        return true;
    }

    /* Short description of the real content of a file, from its first bytes. */
    function sniffFormat(b) {
        if (!b || b.length < 4) return 'empty';
        if (hasPngSignature(b)) return 'png';
        if (b[0] === 0xff && b[1] === 0xd8) return 'jpeg';
        if (b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b.length > 11 && b[8] === 0x57 && b[9] === 0x45) return 'webp';
        if (b[0] === 0x42 && b[1] === 0x4d) return 'bmp';
        if (b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46) return 'gif';
        if (b.length > 11 && b[4] === 0x66 && b[5] === 0x74 && b[6] === 0x79 && b[7] === 0x70) return 'heic';
        return 'unknown';
    }

    /* Minimal inflate (RFC 1950 and 1951) used only when DecompressionStream is missing. */
    var LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    var LEN_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    var DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
    var DIST_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
    var CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

    function buildHuff(lengths) {
        var count = new Uint16Array(16), offs = new Uint16Array(16), syms = new Uint16Array(lengths.length), i;
        for (i = 0; i < lengths.length; i++) count[lengths[i]]++;
        count[0] = 0;
        for (i = 1; i < 15; i++) offs[i + 1] = offs[i] + count[i];
        for (i = 0; i < lengths.length; i++) if (lengths[i]) syms[offs[lengths[i]]++] = i;
        return { count: count, syms: syms };
    }

    function inflateZlib(src, expected) {
        var out = new Uint8Array(expected);
        var op = 0, ip = 2, bitBuf = 0, bitCnt = 0;
        function bits(n) {
            while (bitCnt < n) {
                if (ip >= src.length) throw stegoError('PNG_DATA', 'The PNG data is truncated.');
                bitBuf |= src[ip++] << bitCnt;
                bitCnt += 8;
            }
            var v = bitBuf & ((1 << n) - 1);
            bitBuf >>>= n;
            bitCnt -= n;
            return v;
        }
        function sym(t) {
            var code = 0, first = 0, index = 0;
            for (var len = 1; len < 16; len++) {
                code |= bits(1);
                var c = t.count[len];
                if (code - c < first) return t.syms[index + (code - first)];
                index += c;
                first = (first + c) << 1;
                code <<= 1;
            }
            throw stegoError('PNG_DATA', 'The PNG data is damaged.');
        }
        var fixedL = null, fixedD = null;
        var last;
        do {
            last = bits(1);
            var type = bits(2), i;
            if (type === 0) {
                bitBuf = 0; bitCnt = 0;
                if (ip + 4 > src.length) throw stegoError('PNG_DATA', 'The PNG data is truncated.');
                var len = src[ip] | (src[ip + 1] << 8);
                ip += 4;
                if (ip + len > src.length || op + len > out.length) throw stegoError('PNG_DATA', 'The PNG data is damaged.');
                out.set(src.subarray(ip, ip + len), op);
                ip += len; op += len;
            } else if (type === 1 || type === 2) {
                var lt, dt;
                if (type === 1) {
                    if (!fixedL) {
                        var fl = new Uint8Array(288);
                        for (i = 0; i < 144; i++) fl[i] = 8;
                        for (; i < 256; i++) fl[i] = 9;
                        for (; i < 280; i++) fl[i] = 7;
                        for (; i < 288; i++) fl[i] = 8;
                        fixedL = buildHuff(fl);
                        var fd = new Uint8Array(30);
                        for (i = 0; i < 30; i++) fd[i] = 5;
                        fixedD = buildHuff(fd);
                    }
                    lt = fixedL; dt = fixedD;
                } else {
                    var hlit = bits(5) + 257, hdist = bits(5) + 1, hclen = bits(4) + 4;
                    var cl = new Uint8Array(19);
                    for (i = 0; i < hclen; i++) cl[CL_ORDER[i]] = bits(3);
                    var clt = buildHuff(cl);
                    var ll = new Uint8Array(hlit + hdist);
                    var n = 0;
                    while (n < hlit + hdist) {
                        var s = sym(clt), rep, val = 0;
                        if (s < 16) { ll[n++] = s; continue; }
                        if (s === 16) { if (!n) throw stegoError('PNG_DATA', 'The PNG data is damaged.'); val = ll[n - 1]; rep = 3 + bits(2); }
                        else if (s === 17) rep = 3 + bits(3);
                        else rep = 11 + bits(7);
                        if (n + rep > hlit + hdist) throw stegoError('PNG_DATA', 'The PNG data is damaged.');
                        while (rep--) ll[n++] = val;
                    }
                    lt = buildHuff(ll.subarray(0, hlit));
                    dt = buildHuff(ll.subarray(hlit));
                }
                for (;;) {
                    var s2 = sym(lt);
                    if (s2 < 256) {
                        if (op >= out.length) throw stegoError('PNG_DATA', 'The PNG data is larger than expected.');
                        out[op++] = s2;
                    } else if (s2 === 256) break;
                    else {
                        s2 -= 257;
                        if (s2 > 28) throw stegoError('PNG_DATA', 'The PNG data is damaged.');
                        var l = LEN_BASE[s2] + bits(LEN_EXTRA[s2]);
                        var ds = sym(dt);
                        if (ds > 29) throw stegoError('PNG_DATA', 'The PNG data is damaged.');
                        var d = DIST_BASE[ds] + bits(DIST_EXTRA[ds]);
                        if (d > op || op + l > out.length) throw stegoError('PNG_DATA', 'The PNG data is damaged.');
                        while (l--) { out[op] = out[op - d]; op++; }
                    }
                }
            } else {
                throw stegoError('PNG_DATA', 'The PNG data is damaged.');
            }
        } while (!last);
        return out;
    }

    function streamBytes(kind, bytes) {
        // kind: 'DecompressionStream' or 'CompressionStream'
        var Ctor = root[kind] || (typeof globalThis !== 'undefined' ? globalThis[kind] : undefined);
        if (typeof Ctor !== 'function' || typeof Response !== 'function' || typeof Blob !== 'function' || !Blob.prototype.stream) {
            return Promise.reject(stegoError('NO_STREAMS', kind + ' is not available.'));
        }
        var s = new Blob([bytes]).stream().pipeThrough(new Ctor('deflate'));
        return new Response(s).arrayBuffer().then(function (ab) { return new Uint8Array(ab); });
    }

    function inflateBytes(zbytes, expected) {
        return streamBytes('DecompressionStream', zbytes).then(function (u) {
            return u;
        }, function (e) {
            if (e && e.code === 'NO_STREAMS') return inflateZlib(zbytes, expected);
            // Truncated or odd zlib data: try the built-in inflate for a clearer verdict.
            return inflateZlib(zbytes, expected);
        });
    }

    var CHANNELS = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };

    function paeth(a, b, c) {
        var p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
        return (pa <= pb && pa <= pc) ? a : (pb <= pc ? b : c);
    }

    /*
     * Read a PNG from its bytes.
     * Resolves { width, height, rgba } (rgba is a Uint8ClampedArray of non premultiplied pixels),
     * or rejects with code NOT_PNG, PNG_UNSUPPORTED (use another decoder), PNG_DATA, IMAGE_TOO_LARGE.
     */
    function parsePng(bytes, maxPixels) {
        if (!hasPngSignature(bytes)) return Promise.reject(stegoError('NOT_PNG', 'This file is not a PNG.'));
        var p = 8, ihdr = null, plte = null, trns = null, idat = [], idatLen = 0, ended = false;
        while (p + 8 <= bytes.length) {
            var len = readU32(bytes, p);
            var type = String.fromCharCode(bytes[p + 4], bytes[p + 5], bytes[p + 6], bytes[p + 7]);
            var start = p + 8;
            if (start + len > bytes.length) {
                if (type === 'IDAT') return Promise.reject(stegoError('PNG_DATA', 'The PNG file is incomplete: it was cut off during the transfer.'));
                break;
            }
            var data = bytes.subarray(start, start + len);
            if (type === 'IHDR') ihdr = data;
            else if (type === 'PLTE') plte = data;
            else if (type === 'tRNS') trns = data;
            else if (type === 'IDAT') { idat.push(data); idatLen += len; }
            else if (type === 'IEND') { ended = true; break; }
            p = start + len + 4;
        }
        if (!ihdr || ihdr.length < 13) return Promise.reject(stegoError('PNG_DATA', 'The PNG header is damaged.'));
        if (!idat.length) return Promise.reject(stegoError('PNG_DATA', ended ? 'The PNG has no image data.' : 'The PNG file is incomplete: it was cut off during the transfer.'));
        var w = readU32(ihdr, 0), h = readU32(ihdr, 4), depth = ihdr[8], ct = ihdr[9], interlace = ihdr[12];
        if (!w || !h) return Promise.reject(stegoError('PNG_DATA', 'The PNG header is damaged.'));
        if (w * h > (maxPixels || MAX_PIXELS)) {
            return Promise.reject(stegoError('IMAGE_TOO_LARGE', 'This image is ' + w + ' x ' + h + ' pixels. The maximum is 16.7 megapixels (4096 x 4096). Resize it first, then hide your data.'));
        }
        var ch = CHANNELS[ct];
        if (!ch || depth !== 8 || interlace !== 0 || ihdr[10] !== 0 || ihdr[11] !== 0 ||
            (ct === 3 && !plte) || ((ct === 0 || ct === 2) && trns)) {
            return Promise.reject(stegoError('PNG_UNSUPPORTED', 'PNG variant handled by the browser decoder.'));
        }
        var z = new Uint8Array(idatLen), zo = 0;
        for (var i = 0; i < idat.length; i++) { z.set(idat[i], zo); zo += idat[i].length; }
        var stride = w * ch, expected = h * (stride + 1);
        return inflateBytes(z, expected).then(function (raw) {
            if (raw.length < expected) throw stegoError('PNG_DATA', 'The PNG image data is incomplete: the file was cut off or damaged.');
            // Unfilter in place.
            var prev = -1;
            for (var y = 0; y < h; y++) {
                var row = y * (stride + 1), f = raw[row], o = row + 1, x;
                if (f > 4) throw stegoError('PNG_DATA', 'The PNG data is damaged.');
                var up = prev; // offset of previous row pixel data, or -1
                if (f === 1) { for (x = ch; x < stride; x++) raw[o + x] = (raw[o + x] + raw[o + x - ch]) & 255; }
                else if (f === 2) { if (up >= 0) for (x = 0; x < stride; x++) raw[o + x] = (raw[o + x] + raw[up + x]) & 255; }
                else if (f === 3) {
                    for (x = 0; x < stride; x++) {
                        var a = x >= ch ? raw[o + x - ch] : 0, b = up >= 0 ? raw[up + x] : 0;
                        raw[o + x] = (raw[o + x] + ((a + b) >> 1)) & 255;
                    }
                } else if (f === 4) {
                    for (x = 0; x < stride; x++) {
                        var a4 = x >= ch ? raw[o + x - ch] : 0, b4 = up >= 0 ? raw[up + x] : 0, c4 = (x >= ch && up >= 0) ? raw[up + x - ch] : 0;
                        raw[o + x] = (raw[o + x] + paeth(a4, b4, c4)) & 255;
                    }
                }
                prev = o;
            }
            var rgba = new Uint8ClampedArray(w * h * 4);
            for (var yy = 0; yy < h; yy++) {
                var s = yy * (stride + 1) + 1, d = yy * w * 4, xx;
                if (ct === 6) {
                    rgba.set(raw.subarray(s, s + stride), d);
                } else if (ct === 2) {
                    for (xx = 0; xx < w; xx++) { rgba[d++] = raw[s]; rgba[d++] = raw[s + 1]; rgba[d++] = raw[s + 2]; rgba[d++] = 255; s += 3; }
                } else if (ct === 0) {
                    for (xx = 0; xx < w; xx++) { var g = raw[s++]; rgba[d++] = g; rgba[d++] = g; rgba[d++] = g; rgba[d++] = 255; }
                } else if (ct === 4) {
                    for (xx = 0; xx < w; xx++) { var g4 = raw[s++]; rgba[d++] = g4; rgba[d++] = g4; rgba[d++] = g4; rgba[d++] = raw[s++]; }
                } else {
                    for (xx = 0; xx < w; xx++) {
                        var idx = raw[s++];
                        if (idx * 3 + 2 >= plte.length) throw stegoError('PNG_DATA', 'The PNG palette is damaged.');
                        rgba[d++] = plte[idx * 3]; rgba[d++] = plte[idx * 3 + 1]; rgba[d++] = plte[idx * 3 + 2];
                        rgba[d++] = (trns && idx < trns.length) ? trns[idx] : 255;
                    }
                }
            }
            return { width: w, height: h, rgba: rgba };
        });
    }

    var CRC_TABLE = null;
    function crc32(buf, start, end) {
        if (!CRC_TABLE) {
            CRC_TABLE = new Uint32Array(256);
            for (var n = 0; n < 256; n++) {
                var c = n;
                for (var k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
                CRC_TABLE[n] = c >>> 0;
            }
        }
        var crc = 0xffffffff;
        for (var i = start; i < end; i++) crc = CRC_TABLE[(crc ^ buf[i]) & 255] ^ (crc >>> 8);
        return (crc ^ 0xffffffff) >>> 0;
    }

    function pngChunk(type, data) {
        var out = new Uint8Array(12 + data.length);
        writeU32(out, 0, data.length);
        for (var i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
        out.set(data, 8);
        writeU32(out, 8 + data.length, crc32(out, 4, 8 + data.length));
        return out;
    }

    /* Filter scanlines for compression: Sub on the first row, Up on the others.
     * On photos, Up is nearly as small as trying every filter on every row, and much faster. */
    function filterRows(rgba, w, h, onProgress) {
        var stride = w * 4, out = new Uint8Array(h * (stride + 1));
        var every = Math.max(1, Math.floor(h / 40));
        for (var y = 0; y < h; y++) {
            var ro = y * stride, oo = y * (stride + 1) + 1, x;
            if (y === 0) {
                out[oo - 1] = 1;
                for (x = 0; x < stride; x++) out[oo + x] = (rgba[x] - (x >= 4 ? rgba[x - 4] : 0)) & 255;
            } else {
                out[oo - 1] = 2;
                for (x = 0; x < stride; x++) out[oo + x] = (rgba[ro + x] - rgba[ro - stride + x]) & 255;
            }
            if (onProgress && y % every === 0) onProgress(y / h);
        }
        return out;
    }

    /*
     * Write an 8 bit RGBA PNG with only the IHDR, IDAT and IEND chunks: no colour profile, no gamma,
     * no text. Resolves a Uint8Array, or rejects with NO_STREAMS when the browser cannot compress.
     */
    function encodePng(rgba, w, h, onProgress) {
        var raw = filterRows(rgba, w, h, onProgress ? function (f) { onProgress(f * 0.3); } : null);
        if (onProgress) onProgress(0.3);
        return streamBytes('CompressionStream', raw).then(function (z) {
            if (onProgress) onProgress(1);
            var ihdr = new Uint8Array(13);
            writeU32(ihdr, 0, w);
            writeU32(ihdr, 4, h);
            ihdr[8] = 8; ihdr[9] = 6; // 8 bit RGBA, deflate, standard filters, no interlace
            var parts = [new Uint8Array(PNG_SIG), pngChunk('IHDR', ihdr), pngChunk('IDAT', z), pngChunk('IEND', new Uint8Array(0))];
            var total = 0, i;
            for (i = 0; i < parts.length; i++) total += parts[i].length;
            var out = new Uint8Array(total), o = 0;
            for (i = 0; i < parts.length; i++) { out.set(parts[i], o); o += parts[i].length; }
            return out;
        });
    }

    /* Image decoding shared by the page and the background worker. */

    function formatBytes(n) {
        if (n < 1024) return n + ' B';
        if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB';
        return (n / (1024 * 1024)).toFixed(1) + ' MB';
    }

    function logDetail(label, info) {
        try { if (root.console && console.info) console.info('[stego] ' + label, info); } catch (e) { /* ignore */ }
    }

    function logFailure(label, e, info) {
        try { if (root.console && console.error) console.error('[stego] ' + label + ' failed', { code: e && e.code, name: e && e.name, message: e && e.message, info: info }, e); } catch (x) { /* ignore */ }
    }

    var MIME_BY_FORMAT = { png: 'image/png', jpeg: 'image/jpeg', webp: 'image/webp', bmp: 'image/bmp', gif: 'image/gif' };

    function tooManyPixels(w, h) {
        return stegoError('IMAGE_TOO_LARGE', 'This image is ' + w + ' x ' + h + ' pixels. The maximum is 16.7 megapixels (4096 x 4096). Resize it first, then hide your data.');
    }

    /*
     * Decoder for formats other than a plain 8 bit PNG (JPG, WebP, interlaced PNG...).
     * Uses a page canvas, or an OffscreenCanvas inside the worker. Rejects with NEED_PAGE when the
     * worker cannot decode images (old browsers), so the page does it instead.
     */
    function canvasPixels(bytes, format, flattenWhite) {
        var inPage = typeof document !== 'undefined';
        if (!inPage && (typeof OffscreenCanvas !== 'function' || typeof createImageBitmap !== 'function')) {
            return Promise.reject(stegoError('NEED_PAGE', 'This browser cannot decode images in a worker.'));
        }
        var blob = new Blob([bytes], { type: MIME_BY_FORMAT[format] || '' });
        var opts = { premultiplyAlpha: 'none', colorSpaceConversion: 'none' };
        var viaImage = function () {
            if (!inPage) return Promise.reject(stegoError('NEED_PAGE', 'createImageBitmap failed in the worker.'));
            return new Promise(function (resolve, reject) {
                var img = new Image();
                var url = URL.createObjectURL(blob);
                img.onload = function () { URL.revokeObjectURL(url); resolve(img); };
                img.onerror = function () { URL.revokeObjectURL(url); reject(new Error('Image() failed')); };
                img.src = url;
            });
        };
        var p = typeof createImageBitmap === 'function'
            ? createImageBitmap(blob, opts).catch(function () { return createImageBitmap(blob); }).catch(viaImage)
            : viaImage();
        return p.then(function (src) {
            var w = src.naturalWidth || src.width, h = src.naturalHeight || src.height;
            if (!w || !h) throw stegoError('BAD_IMAGE', 'This file could not be read as an image.');
            if (w * h > MAX_PIXELS) { if (src.close) src.close(); throw tooManyPixels(w, h); }
            var canvas;
            if (inPage) { canvas = document.createElement('canvas'); canvas.width = w; canvas.height = h; }
            else canvas = new OffscreenCanvas(w, h);
            var ctx = canvas.getContext('2d', { willReadFrequently: true });
            if (!ctx) throw stegoError(inPage ? 'BAD_IMAGE' : 'NEED_PAGE', 'Your browser could not create a drawing surface for this image.');
            if (flattenWhite) { ctx.fillStyle = '#ffffff'; ctx.fillRect(0, 0, w, h); }
            ctx.drawImage(src, 0, 0);
            if (src.close) src.close();
            return { width: w, height: h, rgba: ctx.getImageData(0, 0, w, h).data, method: inPage ? 'canvas' : 'offscreen-canvas' };
        }, function (e) {
            if (e && e.stego) throw e;
            logFailure('canvas decode', e, { format: format });
            throw stegoError('BAD_IMAGE', 'This file could not be decoded as an image (' + ((e && (e.message || e.name)) || 'unknown error') + '). Use a PNG, JPG or WebP file.');
        });
    }

    function flattenOnWhite(rgba) {
        for (var i = 0; i < rgba.length; i += 4) {
            var a = rgba[i + 3];
            if (a === 255) continue;
            var inv = 255 - a;
            rgba[i] = (rgba[i] * a + 255 * inv + 127) / 255;
            rgba[i + 1] = (rgba[i + 1] * a + 255 * inv + 127) / 255;
            rgba[i + 2] = (rgba[i + 2] * a + 255 * inv + 127) / 255;
            rgba[i + 3] = 255;
        }
    }

    /*
     * Turn file bytes into exact RGBA pixels. PNG files are parsed directly (no canvas).
     * Resolves { width, height, rgba, format, method, parseError }.
     */
    function decodeBytes(bytes, flattenWhite, fileType) {
        var format = sniffFormat(bytes);
        logDetail('file', { type: fileType, size: bytes.length, format: format });
        if (format === 'empty') return Promise.reject(stegoError('BAD_IMAGE', 'This file is empty (0 bytes). Select it again, or download it again.'));
        var finish = function (img) {
            img.format = format;
            if (flattenWhite && img.method === 'png') flattenOnWhite(img.rgba);
            logDetail('decoded', { width: img.width, height: img.height, method: img.method });
            return img;
        };
        if (format === 'png') {
            return parsePng(bytes).then(function (img) {
                img.method = 'png';
                return finish(img);
            }, function (e) {
                if (e && e.code === 'IMAGE_TOO_LARGE') throw e;
                logFailure('png parser', e);
                return canvasPixels(bytes, format, flattenWhite).then(function (img) {
                    img.parseError = e; // lets the caller explain a damaged file if nothing is found in it
                    return finish(img);
                }, function (e2) {
                    // Prefer the precise message from our own parser (truncated file, for example).
                    if (e && e.code === 'PNG_DATA' && e2.code !== 'NEED_PAGE') throw e;
                    throw e2;
                });
            });
        }
        if (format === 'heic') return Promise.reject(stegoError('BAD_IMAGE', 'This is a HEIC photo, which most browsers cannot open. Convert it to JPG or PNG first.'));
        if (format === 'unknown') {
            return Promise.reject(stegoError('BAD_IMAGE', 'This file does not look like an image (unknown format' + (fileType ? ', declared as ' + fileType : '') + '). Use a PNG, JPG or WebP file.'));
        }
        return canvasPixels(bytes, format, flattenWhite).then(finish);
    }

    /* Find and decode the hidden data of decoded pixels, with clear messages. */
    function revealImage(img, password) {
        if (img.format === 'jpeg') {
            return Promise.reject(stegoError('IS_JPEG', 'This file is a JPEG image, not a PNG (check the file name and the app that saved it). JPG compression destroys hidden pixel data, so there is nothing to recover. You need the original PNG, sent as a file or document.'));
        }
        return extract(img.rgba, password).catch(function (e) {
            if (e && e.code === 'NO_DATA' && img.parseError && img.parseError.code === 'PNG_DATA') {
                throw stegoError('PNG_DATA', img.parseError.message + ' No hidden data could be recovered from the part that was readable. Download or copy the file again.');
            }
            if (e && e.code === 'NO_DATA') {
                throw stegoError('NO_DATA', 'The file was read correctly (' + img.width + ' x ' + img.height + ' ' + img.format.toUpperCase() + '), but no hidden data was found in it. Either this image was not made with this tool, or it was resized, converted, screenshotted or recompressed after the data was hidden (WhatsApp, Instagram and Messenger do this to photos).');
            }
            throw e;
        });
    }

    /*
     * Heavy work (decoding, encryption, embedding, PNG writing) runs in these task handlers.
     * The page runs them in a Web Worker (this same file) so the screen never freezes, or directly
     * when workers are not available. progress(step, fraction) reports what is going on.
     */
    var workerCover = null;

    var tasks = {
        cover: function (msg, progress) {
            progress('read', null);
            return decodeBytes(msg.bytes, true, msg.fileType).then(function (img) {
                workerCover = img;
                return { width: img.width, height: img.height, format: img.format, method: img.method };
            });
        },
        coverPixels: function (msg) {
            workerCover = { width: msg.width, height: msg.height, rgba: msg.rgba, format: msg.format, method: 'canvas' };
            return Promise.resolve({ width: msg.width, height: msg.height, format: msg.format, method: 'canvas' });
        },
        hide: function (msg, progress) {
            var cv = workerCover;
            if (!cv) return Promise.reject(stegoError('NO_COVER', 'Choose the cover image again.'));
            var cap = capacityBytes(cv.width, cv.height);
            if (msg.password) progress('encrypt', null);
            return buildPayload(msg.item, msg.password).then(function (stream) {
                if (stream.length > cap) {
                    throw stegoError('TOO_BIG', 'Too big: your data needs ' + formatBytes(stream.length) + ' but this image can hold ' + formatBytes(cap) + '. Use a larger image or hide less data.');
                }
                progress('embed', null);
                var px = new Uint8ClampedArray(cv.rgba);
                for (var i = 3; i < px.length; i += 4) px[i] = 255;
                embed(px, stream);
                return encodePng(px, cv.width, cv.height, function (f) { progress('png', f); }).then(function (png) {
                    return { png: png, used: stream.length, cap: cap, transfer: [png.buffer] };
                }, function (e) {
                    // No CompressionStream: give the pixels back so the page can export with a canvas.
                    if (e && e.code === 'NO_STREAMS') return { pixels: px, width: cv.width, height: cv.height, used: stream.length, cap: cap, transfer: [px.buffer] };
                    throw e;
                });
            });
        },
        reveal: function (msg, progress) {
            progress('read', null);
            var decoded = msg.rgba
                ? Promise.resolve({ width: msg.width, height: msg.height, rgba: msg.rgba, format: msg.format, method: 'canvas', parseError: msg.parseError })
                : decodeBytes(msg.bytes, false, msg.fileType);
            return decoded.then(function (img) {
                progress('search', null);
                return revealImage(img, msg.password).then(function (res) {
                    var out = { kind: res.kind, encrypted: res.encrypted, text: res.text, name: res.name, mime: res.mime, bytes: res.bytes, transfer: [] };
                    if (res.bytes) out.transfer.push(res.bytes.buffer);
                    return out;
                });
            });
        }
    };

    function runInWorkerScope() {
        self.onmessage = function (ev) {
            var msg = ev.data || {};
            var progress = function (step, fraction) { self.postMessage({ id: msg.id, progress: { step: step, fraction: fraction } }); };
            var task = tasks[msg.op];
            if (!task) { self.postMessage({ id: msg.id, error: { code: 'BAD_TASK', message: 'Unknown task.' } }); return; }
            task(msg, progress).then(function (result) {
                var transfer = result.transfer || [];
                delete result.transfer;
                self.postMessage({ id: msg.id, result: result }, transfer);
            }, function (e) {
                logFailure('worker task ' + msg.op, e);
                self.postMessage({ id: msg.id, error: { code: (e && e.code) || 'ERROR', message: (e && e.message) || 'Something went wrong.' } });
            });
        };
    }

    var Core = {
        MAX_IMAGE_BYTES: MAX_IMAGE_BYTES,
        MAX_REVEAL_BYTES: MAX_REVEAL_BYTES,
        MAX_PIXELS: MAX_PIXELS,
        MAX_HIDDEN_FILE_BYTES: MAX_HIDDEN_FILE_BYTES,
        PBKDF2_ITERATIONS: PBKDF2_ITERATIONS,
        capacityBytes: capacityBytes,
        overheadBytes: overheadBytes,
        buildPayload: buildPayload,
        embed: embed,
        extract: extract,
        parsePng: parsePng,
        encodePng: encodePng,
        inflateZlib: inflateZlib,
        sniffFormat: sniffFormat,
        decodeBytes: decodeBytes,
        tasks: tasks
    };

    if (typeof module !== 'undefined' && module.exports) module.exports = Core;
    root.OnlinePgpStego = Core;

    if (typeof document === 'undefined') {
        if (typeof WorkerGlobalScope !== 'undefined' && typeof self !== 'undefined' && self instanceof WorkerGlobalScope) runInWorkerScope();
        return;
    }

    // Address of this script, used to start it again as a Web Worker.
    var SCRIPT_URL = document.currentScript && document.currentScript.src;

    /* Browser UI */

    function $(id) { return document.getElementById(id); }

    function setStatus(id, type, msg) {
        var el = $(id);
        if (!el) return;
        el.className = 'tool-status' + (type ? ' ' + type : '');
        el.textContent = msg || '';
    }

    /* Background worker. Falls back to the page itself when workers are not available. */

    var worker = null;
    var workerBroken = false;
    var pending = {};
    var nextTaskId = 1;

    function failAllPending(reason) {
        Object.keys(pending).forEach(function (id) {
            var t = pending[id];
            delete pending[id];
            t.reject(stegoError('WORKER_FAILED', reason));
        });
    }

    function getWorker() {
        if (workerBroken || typeof Worker !== 'function' || !SCRIPT_URL) return null;
        if (worker) return worker;
        try {
            worker = new Worker(SCRIPT_URL);
        } catch (e) {
            logFailure('start worker', e);
            workerBroken = true;
            return null;
        }
        worker.onmessage = function (ev) {
            var m = ev.data || {};
            var t = pending[m.id];
            if (!t) return;
            if (m.progress) { if (t.onProgress) t.onProgress(m.progress.step, m.progress.fraction); return; }
            delete pending[m.id];
            if (m.error) t.reject(stegoError(m.error.code, m.error.message));
            else t.resolve(m.result);
        };
        worker.onerror = function (ev) {
            logFailure('worker', ev && ev.message ? new Error(ev.message) : ev);
            workerBroken = true;
            worker = null;
            failAllPending('The background worker stopped.');
        };
        return worker;
    }

    /* Run a heavy task in the worker, or in the page when there is no worker. */
    function runTask(op, msg, transfer, onProgress) {
        var w = getWorker();
        var inPage = function () {
            var progress = function (step, fraction) { if (onProgress) onProgress(step, fraction); };
            return tasks[op](msg, progress).then(function (r) { delete r.transfer; return r; });
        };
        if (!w) return inPage();
        return new Promise(function (resolve, reject) {
            var id = nextTaskId++;
            pending[id] = { resolve: resolve, reject: reject, onProgress: onProgress };
            msg.op = op;
            msg.id = id;
            try { w.postMessage(msg, transfer || []); }
            catch (e) { delete pending[id]; reject(stegoError('WORKER_FAILED', 'Could not send data to the worker.')); }
        });
    }

    /* Progress line under a button: step text, percentage when known, elapsed seconds. */
    function makeProgress(afterId) {
        var anchor = $(afterId);
        var box = document.createElement('div');
        box.className = 'stego-capacity';
        box.hidden = true;
        box.setAttribute('aria-live', 'polite');
        box.innerHTML = '<div class="stego-capacity-track"><div class="stego-capacity-bar"></div></div><p class="stego-capacity-text"></p>';
        anchor.parentNode.insertBefore(box, anchor.nextSibling);
        var bar = box.firstChild.firstChild, text = box.lastChild;
        var started = 0, label = '', timer = null, fraction = null;
        function render() {
            var secs = Math.round((Date.now() - started) / 1000);
            text.textContent = label + (fraction !== null ? ' ' + Math.round(fraction * 100) + '%' : '...') + (secs >= 2 ? ' (' + secs + ' s)' : '');
        }
        return {
            start: function () { started = Date.now(); box.hidden = false; bar.style.width = '0%'; clearInterval(timer); timer = setInterval(render, 500); },
            set: function (stepLabel, done, f) {
                label = stepLabel;
                fraction = typeof f === 'number' ? f : null;
                bar.style.width = Math.round(Math.min(1, done) * 100) + '%';
                render();
            },
            stop: function () { clearInterval(timer); box.hidden = true; }
        };
    }

    function readFile(file) {
        var viaReader = new Promise(function (resolve, reject) {
            var r = new FileReader();
            r.onload = function () { resolve(new Uint8Array(r.result)); };
            r.onerror = function () { reject(r.error || new Error('read error')); };
            r.readAsArrayBuffer(file);
        });
        return viaReader.catch(function (e1) {
            // Some mobile pickers fail once with FileReader. Try the Blob API before giving up.
            if (file && typeof file.arrayBuffer === 'function') {
                return file.arrayBuffer().then(function (ab) { return new Uint8Array(ab); });
            }
            throw e1;
        }).catch(function (e) {
            logFailure('read file', e, { name: file && file.name, type: file && file.type, size: file && file.size });
            throw stegoError('READ_FAILED', 'Your browser could not read this file (' + ((e && e.name) || 'read error') + '). Select it again from your Files or Gallery app, or copy it to your Downloads folder first.');
        });
    }

    var state = { cover: null, coverBytes: null, coverToken: null, coverName: 'image', hiddenFile: null, result: null, decoded: null };
    var encProgress = null;
    var decProgress = null;

    function encodeKind() {
        return document.querySelector('input[name="stegoKind"]:checked').value;
    }

    function payloadPreview() {
        var kind = encodeKind();
        var encrypted = !!$('stegoEncPassword').value;
        if (kind === 'text') {
            var t = new TextEncoder().encode($('stegoText').value).length;
            return { data: t, overhead: overheadBytes(encrypted, 'text') };
        }
        var f = state.hiddenFile;
        if (!f) return { data: 0, overhead: overheadBytes(encrypted, 'file', '', '') };
        return { data: f.size, overhead: overheadBytes(encrypted, 'file', cleanName(f.name), cleanMime(f.type)) };
    }

    function updateCapacity() {
        var box = $('stegoCapacity');
        var bar = $('stegoCapacityBar');
        var text = $('stegoCapacityText');
        if (!state.cover) {
            box.hidden = true;
            return;
        }
        box.hidden = false;
        var cap = capacityBytes(state.cover.width, state.cover.height);
        var p = payloadPreview();
        var used = p.data + p.overhead;
        var pct = Math.min(100, (used / cap) * 100);
        bar.style.width = pct.toFixed(1) + '%';
        box.classList.toggle('is-over', used > cap);
        text.textContent = state.cover.width + ' x ' + state.cover.height + ' px image: room for ' + formatBytes(Math.max(0, cap - BASE_HEADER)) +
            '. Your data uses ' + formatBytes(used) + ' (' + pct.toFixed(pct < 1 ? 2 : 1) + '%' + (p.overhead ? ', including ' + p.overhead + ' bytes of header' : '') + ').' +
            (used > cap ? ' Too big: use a larger image or less data.' : '');
    }

    function onCoverChange() {
        var file = $('stegoCoverInput').files[0];
        state.cover = null;
        state.coverBytes = null;
        $('stegoEncResult').hidden = true;
        if (!file) { updateCapacity(); return; }
        setStatus('stegoEncStatus', '', '');
        state.coverName = (file.name || 'image').replace(/\.[^.]+$/, '') || 'image';
        if (file.size > MAX_IMAGE_BYTES) {
            setStatus('stegoEncStatus', 'error', 'This image is ' + formatBytes(file.size) + '. The maximum is 20 MB.');
            updateCapacity();
            return;
        }
        var token = state.coverToken = {};
        encProgress.start();
        encProgress.set('Reading the image', 0.05);
        readFile(file).then(function (bytes) {
            state.coverBytes = bytes;
            return loadCover(bytes, file.type);
        }).then(function (info) {
            if (token !== state.coverToken) return;
            state.cover = info;
            encProgress.stop();
            var mp = info.width * info.height / 1e6;
            if (mp >= 8) {
                setStatus('stegoEncStatus', 'warn', 'Large photo (' + mp.toFixed(1) + ' megapixels). The PNG will be large (roughly ' + Math.max(5, Math.round(mp)) + ' MB or more) and hiding can take up to a minute on a phone. A smaller image is easier to send.');
            } else if (info.format === 'jpeg') {
                setStatus('stegoEncStatus', 'warn', 'JPG image loaded. That is fine as a cover: the result will be saved as a lossless PNG, which is required to keep the hidden data.');
            }
            updateCapacity();
        }, function (e) {
            if (token !== state.coverToken) return;
            encProgress.stop();
            logFailure('cover image', e, { name: file.name, type: file.type, size: file.size });
            setStatus('stegoEncStatus', 'error', e.message || 'This file could not be read.');
            updateCapacity();
        });
    }

    /* Decode the cover in the worker (kept there for the hide step). */
    function loadCover(bytes, fileType) {
        return runTask('cover', { bytes: bytes.slice(), fileType: fileType }, null).catch(function (e) {
            if (!e || (e.code !== 'NEED_PAGE' && e.code !== 'WORKER_FAILED')) throw e;
            // The worker cannot decode this format here: decode in the page, then hand the pixels over.
            return decodeBytes(bytes, true, fileType).then(function (img) {
                var w = getWorker();
                if (!w) { workerCoverFromPage(img); return { width: img.width, height: img.height, format: img.format }; }
                return runTask('coverPixels', { rgba: img.rgba, width: img.width, height: img.height, format: img.format }, [img.rgba.buffer]);
            });
        });
    }

    function workerCoverFromPage(img) {
        tasks.coverPixels({ rgba: img.rgba, width: img.width, height: img.height, format: img.format });
    }

    function onHiddenFileChange() {
        var file = $('stegoHiddenFile').files[0];
        state.hiddenFile = file || null;
        if (file && file.size > MAX_HIDDEN_FILE_BYTES) {
            setStatus('stegoEncStatus', 'error', 'The file to hide is ' + formatBytes(file.size) + '. The maximum is 5 MB, and it must also fit in the image.');
        } else {
            setStatus('stegoEncStatus', '', '');
        }
        updateCapacity();
    }

    function onKindChange() {
        var kind = encodeKind();
        $('stegoTextRow').hidden = kind !== 'text';
        $('stegoFileRow').hidden = kind !== 'file';
        updateCapacity();
    }

    function setBusy(btn, busy, label) {
        btn.disabled = busy;
        if (busy) { btn.dataset.label = btn.textContent; btn.textContent = label; }
        else if (btn.dataset.label) { btn.textContent = btn.dataset.label; }
    }

    /* Canvas export, only for browsers without CompressionStream. */
    function canvasPng(px, w, h) {
        var canvas = document.createElement('canvas');
        canvas.width = w;
        canvas.height = h;
        var ctx = canvas.getContext('2d', { willReadFrequently: true });
        if (!ctx) return Promise.reject(stegoError('CANVAS', 'Your browser could not create a drawing surface for this image.'));
        ctx.putImageData(new ImageData(new Uint8ClampedArray(px.buffer), w, h), 0, 0);
        return new Promise(function (resolve, reject) {
            canvas.toBlob(function (blob) { blob ? resolve(blob) : reject(stegoError('PNG_EXPORT', 'Your browser could not export the PNG.')); }, 'image/png');
        }).then(function (blob) {
            return readFile(blob).then(function (bytes) {
                return parsePng(bytes, MAX_PIXELS).then(function (back) {
                    for (var j = 0; j < px.length; j++) {
                        if (back.rgba[j] !== px[j]) throw stegoError('CANVAS', 'The PNG written by your browser does not match the pixels that were prepared (some privacy extensions or fingerprinting protection alter image data). Disable it for this site or use another browser.');
                    }
                    return blob;
                });
            });
        });
    }

    var HIDE_STEPS = { encrypt: 'Encrypting the data', embed: 'Hiding the data in the pixels', png: 'Writing the PNG file' };

    function doEncode() {
        var btn = $('stegoEncodeBtn');
        if (!state.cover) { setStatus('stegoEncStatus', 'error', 'Choose a cover image first (PNG, JPG or WebP, up to 20 MB).'); return; }
        var kind = encodeKind();
        var password = $('stegoEncPassword').value;
        var confirm = $('stegoEncPassword2').value;
        if (password && password !== confirm) { setStatus('stegoEncStatus', 'error', 'The two passwords do not match.'); return; }
        var itemPromise;
        if (kind === 'text') {
            var text = $('stegoText').value;
            if (!text) { setStatus('stegoEncStatus', 'error', 'Type the message you want to hide.'); return; }
            itemPromise = Promise.resolve({ kind: 'text', text: text });
        } else {
            var f = state.hiddenFile;
            if (!f) { setStatus('stegoEncStatus', 'error', 'Choose the file you want to hide.'); return; }
            if (f.size > MAX_HIDDEN_FILE_BYTES) { setStatus('stegoEncStatus', 'error', 'The file to hide is larger than 5 MB.'); return; }
            itemPromise = readFile(f).then(function (bytes) { return { kind: 'file', name: f.name, mime: f.type, bytes: bytes }; });
        }
        // Capacity check before any heavy work.
        var cap = capacityBytes(state.cover.width, state.cover.height);
        var preview = payloadPreview();
        if (preview.data + preview.overhead > cap) {
            setStatus('stegoEncStatus', 'error', 'Too big: your data needs ' + formatBytes(preview.data + preview.overhead) + ' but this image can hold ' + formatBytes(cap) + '. Use a larger image or hide less data.');
            return;
        }
        var steps = password ? ['encrypt', 'embed', 'png'] : ['embed', 'png'];
        var onProgress = function (step, fraction) {
            var i = steps.indexOf(step);
            if (i < 0) return;
            var f = typeof fraction === 'number' ? fraction : 0;
            encProgress.set(HIDE_STEPS[step] + ' (step ' + (i + 1) + ' of ' + steps.length + ')', (i + f) / steps.length, fraction);
        };
        setBusy(btn, true, password ? 'ENCRYPTING AND HIDING...' : 'HIDING...');
        setStatus('stegoEncStatus', '', '');
        encProgress.start();
        onProgress(steps[0], null);
        itemPromise.then(function (item) {
            var run = function () { return runTask('hide', { item: item, password: password }, null, onProgress); };
            return run().catch(function (e) {
                // The worker died (memory, for example): load the cover again in the page and retry once.
                if (!e || (e.code !== 'WORKER_FAILED' && e.code !== 'NO_COVER') || !state.coverBytes) throw e;
                return decodeBytes(state.coverBytes, true, '').then(function (img) { workerCoverFromPage(img); return run(); });
            });
        }).then(function (res) {
            if (res.png) return { blob: new Blob([res.png], { type: 'image/png' }), used: res.used, cap: res.cap };
            return canvasPng(res.pixels, res.width, res.height).then(function (blob) { return { blob: blob, used: res.used, cap: res.cap }; });
        }).then(function (res) {
            if (state.result && state.result.url) URL.revokeObjectURL(state.result.url);
            var url = URL.createObjectURL(res.blob);
            state.result = { url: url, name: state.coverName + '.png' };
            $('stegoOutPreview').src = url;
            $('stegoOutStats').innerHTML = '';
            [['Output', 'PNG ' + formatBytes(res.blob.size)], ['Hidden', formatBytes(res.used)], ['Used', ((res.used / res.cap) * 100).toFixed(res.used / res.cap < 0.01 ? 2 : 1) + '%'], ['Password', password ? 'AES-256' : 'none']].forEach(function (s) {
                var span = document.createElement('span');
                span.textContent = s[0] + ': ';
                var strong = document.createElement('strong');
                strong.textContent = s[1];
                span.appendChild(strong);
                $('stegoOutStats').appendChild(span);
            });
            $('stegoEncResult').hidden = false;
            setStatus('stegoEncStatus', 'success', 'Done. Download the PNG and keep it as a PNG. Send it as a file or document, never as a photo, or the hidden data will be destroyed.');
        }).catch(function (e) {
            logFailure('hide', e);
            setStatus('stegoEncStatus', 'error', e.message || 'Something went wrong.');
        }).then(function () { encProgress.stop(); setBusy(btn, false); });
    }

    function downloadUrl(url, name) {
        var a = document.createElement('a');
        a.href = url;
        a.download = name;
        document.body.appendChild(a);
        a.click();
        a.remove();
    }

    var REVEAL_STEPS = { read: 'Reading the image', search: 'Looking for hidden data' };

    function doDecode() {
        var btn = $('stegoDecodeBtn');
        var file = $('stegoDecInput').files[0];
        $('stegoDecResult').hidden = true;
        if (!file) { setStatus('stegoDecStatus', 'error', 'Choose the PNG image that contains the hidden data.'); return; }
        if (file.size > MAX_REVEAL_BYTES) { setStatus('stegoDecStatus', 'error', 'This file is ' + formatBytes(file.size) + '. The maximum is 100 MB.'); return; }
        var password = $('stegoDecPassword').value;
        var info = { name: file.name, type: file.type, size: file.size };
        var onProgress = function (step) {
            if (REVEAL_STEPS[step]) decProgress.set(REVEAL_STEPS[step] + (step === 'search' && password ? ' and decrypting' : ''), step === 'read' ? 0.3 : 0.7, null);
        };
        setBusy(btn, true, 'READING...');
        setStatus('stegoDecStatus', '', '');
        decProgress.start();
        onProgress('read');
        readFile(file).then(function (bytes) {
            // The bytes are moved to the worker (no copy). They are read again if the page must decode.
            return runTask('reveal', { bytes: bytes, fileType: file.type, password: password }, [bytes.buffer], onProgress).catch(function (e) {
                if (!e || (e.code !== 'NEED_PAGE' && e.code !== 'WORKER_FAILED')) throw e;
                // Decode in the page (old browser, or the worker stopped), then search in the worker or here.
                return readFile(file).then(function (again) { return decodeBytes(again, false, file.type); }).then(function (img) {
                    if (e.code === 'WORKER_FAILED' || !getWorker()) return revealImage(img, password);
                    var parseError = img.parseError ? { code: img.parseError.code, message: img.parseError.message } : null;
                    return runTask('reveal', { rgba: img.rgba, width: img.width, height: img.height, format: img.format, parseError: parseError, password: password }, [img.rgba.buffer], onProgress);
                });
            });
        }).then(function (res) {
            state.decoded = res;
            var lock = res.encrypted ? ' It was protected by a password.' : ' It was not password protected.';
            if (res.kind === 'text') {
                $('stegoDecText').value = res.text;
                $('stegoDecTextRow').hidden = false;
                $('stegoDecFileRow').hidden = true;
                setStatus('stegoDecStatus', 'success', 'Hidden message found.' + lock);
            } else {
                $('stegoDecTextRow').hidden = true;
                $('stegoDecFileRow').hidden = false;
                $('stegoDecFileName').textContent = res.name + ' (' + formatBytes(res.bytes.length) + ')';
                setStatus('stegoDecStatus', 'success', 'Hidden file found.' + lock);
            }
            $('stegoDecResult').hidden = false;
        }).catch(function (e) {
            logFailure('reveal', e, info);
            var type = e.code === 'NEED_PASSWORD' ? 'warn' : 'error';
            setStatus('stegoDecStatus', type, e.message || 'Something went wrong.');
            if (e.code === 'NEED_PASSWORD') $('stegoDecPassword').focus();
        }).then(function () { decProgress.stop(); setBusy(btn, false); });
    }

    function switchMode(mode) {
        document.querySelectorAll('.stego-mode-btn').forEach(function (b) {
            var on = b.dataset.mode === mode;
            b.classList.toggle('active', on);
            b.setAttribute('aria-selected', on ? 'true' : 'false');
        });
        $('stegoEncodePane').hidden = mode !== 'encode';
        $('stegoDecodePane').hidden = mode !== 'decode';
    }

    function init() {
        if (!$('stegoEncodePane')) return;
        encProgress = makeProgress('stegoEncodeBtn');
        decProgress = makeProgress('stegoDecodeBtn');
        document.querySelectorAll('.stego-mode-btn').forEach(function (b) {
            b.addEventListener('click', function () { switchMode(b.dataset.mode); });
        });
        $('stegoCoverInput').addEventListener('change', onCoverChange);
        $('stegoHiddenFile').addEventListener('change', onHiddenFileChange);
        document.querySelectorAll('input[name="stegoKind"]').forEach(function (r) { r.addEventListener('change', onKindChange); });
        $('stegoText').addEventListener('input', updateCapacity);
        $('stegoEncPassword').addEventListener('input', updateCapacity);
        $('stegoEncodeBtn').addEventListener('click', doEncode);
        $('stegoDownloadBtn').addEventListener('click', function () {
            if (state.result) downloadUrl(state.result.url, state.result.name);
        });
        $('stegoDecodeBtn').addEventListener('click', doDecode);
        $('stegoDecPassword').addEventListener('keydown', function (e) { if (e.key === 'Enter') doDecode(); });
        $('stegoCopyBtn').addEventListener('click', function () {
            var t = $('stegoDecText').value;
            var done = function () { setStatus('stegoDecStatus', 'success', 'Message copied to your clipboard.'); };
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(t).then(done, function () { $('stegoDecText').select(); document.execCommand('copy'); done(); });
            } else { $('stegoDecText').select(); document.execCommand('copy'); done(); }
        });
        $('stegoSaveFileBtn').addEventListener('click', function () {
            var r = state.decoded;
            if (!r || r.kind !== 'file') return;
            var url = URL.createObjectURL(new Blob([r.bytes], { type: r.mime }));
            downloadUrl(url, r.name);
            setTimeout(function () { URL.revokeObjectURL(url); }, 30000);
        });
        onKindChange();
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
})(typeof window !== 'undefined' ? window : globalThis);
