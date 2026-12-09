/*
 * OnlinePGP steganography engine (no user interface), for /tools/image-steganography/.
 * Used by the page, by its Web Worker (this file started again as a worker) and by the tests.
 *   - hide and read data in the low bits of the pixels, with a configurable layout
 *   - optional AES-GCM 256 encryption (PBKDF2-SHA256) and password based pixel order
 *   - exact PNG reader and writer (no canvas, no colour management)
 * Everything runs locally in the browser. Nothing is uploaded.
 *
 * Inner block (what is hidden, before the optional encryption):
 *   text: UTF-8 bytes
 *   file: name length (2) + name UTF-8 + mime length (1) + mime + file bytes
 * The file name and type live inside the inner block, so they are encrypted too.
 */
(function (root) {
    'use strict';

    var MAGIC = [0x4f, 0x50, 0x47, 0x53]; // "OPGS"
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
    /* Layouts: where the bits go.
     *
     * A layout says which bits of which channels carry the data and in which order:
     *   bits      1 to 4 low bits of each channel (the highest of them is written first)
     *   channels  channel order inside a pixel, one of CHANNEL_SETS ('rgb', 'bgr', 'rgba', 'r'...)
     *   order     'rows' (left to right, top to bottom) or 'cols' (top to bottom, left to right)
     *   bitOrder  'msb': the first bit of the stream is the most significant bit of each byte,
     *             'lsb': the least significant bit comes first.
     *   scramble  pixels are visited in a pseudo random order derived from the password.
     * The default layout is the one used since the first version of the tool:
     * 1 bit, R G B, rows, MSB first. In zsteg notation it is "b1,rgb,lsb,xy" (zsteg uses
     * the opposite wording for the byte bit order).
     */
    var CHANNEL_SETS = ['rgb', 'r', 'g', 'b', 'a', 'rg', 'rb', 'gb', 'bgr', 'rgba', 'bgra', 'argb', 'abgr'];
    var CHANNEL_OFFSET = { r: 0, g: 1, b: 2, a: 3 };
    var DEFAULT_LAYOUT = { bits: 1, channels: 'rgb', order: 'rows', bitOrder: 'msb', scramble: false };
    var SCRAMBLE_SALT = 'OnlinePGP steganography pixel order v1';
    var SCRAMBLE_ITERATIONS = 100000;

    function normalizeLayout(l) {
        l = l || {};
        var out = {
            bits: l.bits === undefined ? 1 : Number(l.bits),
            channels: l.channels || 'rgb',
            order: l.order === 'cols' ? 'cols' : 'rows',
            bitOrder: l.bitOrder === 'lsb' ? 'lsb' : 'msb',
            scramble: !!l.scramble
        };
        if (!(out.bits >= 1 && out.bits <= 4) || Math.floor(out.bits) !== out.bits) throw stegoError('BAD_LAYOUT', 'Bits per channel must be 1, 2, 3 or 4.');
        if (CHANNEL_SETS.indexOf(out.channels) < 0) throw stegoError('BAD_LAYOUT', 'Unknown channel selection: ' + out.channels + '.');
        if (out.scramble) out.order = 'rows'; // the scrambled order replaces rows or columns
        return out;
    }

    function isDefaultLayout(l) {
        return l.bits === 1 && l.channels === 'rgb' && l.order === 'rows' && l.bitOrder === 'msb' && !l.scramble;
    }

    function sameLayout(a, b) {
        return a.bits === b.bits && a.channels === b.channels && a.order === b.order && a.bitOrder === b.bitOrder && a.scramble === b.scramble;
    }

    /* Short label, close to the zsteg notation (b1,rgb,lsb,xy). */
    function layoutLabel(l) {
        return 'b' + l.bits + ',' + l.channels + ',' + (l.bitOrder === 'msb' ? 'lsb' : 'msb') + ',' + (l.scramble ? 'scrambled' : (l.order === 'cols' ? 'yx' : 'xy'));
    }

    function layoutCode(l) {
        return [(l.bits - 1) | (l.order === 'cols' ? 4 : 0) | (l.bitOrder === 'lsb' ? 8 : 0) | (l.scramble ? 16 : 0), CHANNEL_SETS.indexOf(l.channels)];
    }

    function layoutFromCode(a, b) {
        if (a > 31 || b >= CHANNEL_SETS.length) return null;
        return { bits: (a & 3) + 1, order: a & 4 ? 'cols' : 'rows', bitOrder: a & 8 ? 'lsb' : 'msb', scramble: !!(a & 16), channels: CHANNEL_SETS[b] };
    }

    /* Every layout the decoder tries when it looks for a header. */
    function allLayouts(scramble) {
        var list = [];
        CHANNEL_SETS.forEach(function (channels) {
            for (var bits = 1; bits <= 4; bits++) {
                ['msb', 'lsb'].forEach(function (bitOrder) {
                    (scramble ? ['rows'] : ['rows', 'cols']).forEach(function (order) {
                        list.push({ bits: bits, channels: channels, order: order, bitOrder: bitOrder, scramble: !!scramble });
                    });
                });
            }
        });
        return list;
    }

    function capacityBytes(width, height, layout) {
        var l = layout ? normalizeLayout(layout) : DEFAULT_LAYOUT;
        return Math.floor((width * height * l.channels.length * l.bits) / 8);
    }

    /* Password based pixel order.
     * A 4 round Feistel network over [0, 2^k) with cycle walking gives a permutation of
     * [0, pixelCount) that can be evaluated for any index without storing a table. */
    function mix32(x) {
        x ^= x >>> 16; x = Math.imul(x, 0x7feb352d);
        x ^= x >>> 15; x = Math.imul(x, 0x846ca68b);
        x ^= x >>> 16;
        return x >>> 0;
    }

    function makePermutation(count, keyWords) {
        if (count <= 1) return function (i) { return i; };
        var k = 2;
        while ((1 << k) < count) k += 2;
        var half = k / 2, mask = (1 << half) - 1;
        return function (i) {
            var x = i;
            do {
                var left = x >>> half, right = x & mask;
                for (var r = 0; r < 4; r++) {
                    var next = left ^ (mix32(right ^ keyWords[r]) & mask);
                    left = right;
                    right = next;
                }
                x = (left << half) | right;
            } while (x >= count);
            return x;
        };
    }

    /* Derive the 4 Feistel round keys from the password. Resolves an array of 4 numbers. */
    function deriveScrambleKey(password) {
        if (!password) return Promise.reject(stegoError('NEED_PASSWORD', 'The scrambled pixel order needs a password.'));
        var subtle = getCrypto().subtle;
        return subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']).then(function (base) {
            return subtle.deriveBits({ name: 'PBKDF2', salt: new TextEncoder().encode(SCRAMBLE_SALT), iterations: SCRAMBLE_ITERATIONS, hash: 'SHA-256' }, base, 128);
        }).then(function (bits) {
            var b = new Uint8Array(bits);
            return [readU32(b, 0), readU32(b, 4), readU32(b, 8), readU32(b, 12)];
        });
    }

    /* Maps the n-th visited pixel to its index in the RGBA array (pixel index, not byte index). */
    function pixelOrder(width, height, layout, scrambleKey) {
        if (layout.scramble) {
            if (!scrambleKey) throw stegoError('NEED_PASSWORD', 'The scrambled pixel order needs a password.');
            return makePermutation(width * height, scrambleKey);
        }
        if (layout.order === 'cols') return function (n) { var x = (n / height) | 0; return (n - x * height) * width + x; };
        return function (n) { return n; };
    }

    function imageSize(rgba, options) {
        var w = options && options.width, h = options && options.height;
        if (!w || !h) { w = rgba.length / 4; h = 1; } // rows order only needs the pixel count
        return { w: w, h: h };
    }

    /*
     * Write bytes into the pixels following a layout. Returns the number of bits written.
     * options: { width, height, layout, scrambleKey }
     */
    function embed(rgba, bytes, options) {
        var layout = normalizeLayout(options && options.layout);
        var size = imageSize(rgba, options);
        if (layout.order === 'cols' && size.h === 1 && size.w * 4 !== rgba.length) throw stegoError('BAD_LAYOUT', 'Image size is needed.');
        var chans = layout.channels.split('').map(function (c) { return CHANNEL_OFFSET[c]; });
        var bits = layout.bits, total = bytes.length * 8;
        if (total > size.w * size.h * chans.length * bits) throw stegoError('TOO_BIG', 'The data does not fit in this image.');
        var at = pixelOrder(size.w, size.h, layout, options && options.scrambleKey);
        var msbFirst = layout.bitOrder === 'msb';
        var k = 0;
        for (var n = 0; k < total; n++) {
            var base = at(n) * 4;
            for (var c = 0; c < chans.length && k < total; c++) {
                var off = base + chans[c], v = rgba[off];
                for (var b = bits - 1; b >= 0 && k < total; b--) {
                    var byte = bytes[k >> 3];
                    var bit = msbFirst ? (byte >> (7 - (k & 7))) & 1 : (byte >> (k & 7)) & 1;
                    v = (v & ~(1 << b)) | (bit << b);
                    k++;
                }
                rgba[off] = v;
            }
        }
        return k;
    }

    /* Sequential reader over the pixels following a layout. reader.read(n) returns up to n bytes. */
    function makeReader(rgba, options) {
        var layout = normalizeLayout(options && options.layout);
        var size = imageSize(rgba, options);
        var chans = layout.channels.split('').map(function (c) { return CHANNEL_OFFSET[c]; });
        var bits = layout.bits, C = chans.length, pixels = size.w * size.h;
        var at = pixelOrder(size.w, size.h, layout, options && options.scrambleKey);
        var msbFirst = layout.bitOrder === 'msb';
        var n = 0, c = 0, b = bits - 1, base = pixels ? at(0) * 4 : 0;
        function nextBit() {
            if (n >= pixels) return -1;
            var bit = (rgba[base + chans[c]] >> b) & 1;
            if (--b < 0) {
                b = bits - 1;
                if (++c === C) { c = 0; if (++n < pixels) base = at(n) * 4; }
            }
            return bit;
        }
        return {
            layout: layout,
            capacity: Math.floor(pixels * C * bits / 8),
            read: function (count) {
                var out = new Uint8Array(count);
                for (var i = 0; i < count; i++) {
                    var v = 0;
                    for (var j = 0; j < 8; j++) {
                        var bit = nextBit();
                        if (bit < 0) return out.subarray(0, i);
                        if (msbFirst) v = (v << 1) | bit; else v |= bit << j;
                    }
                    out[i] = v;
                }
                return out;
            }
        };
    }

    /* Raw extraction (no header, CTF style): the first maxBytes bytes of the stream. */
    function extractRaw(rgba, options) {
        var reader = makeReader(rgba, options);
        return reader.read(Math.min(reader.capacity, (options && options.maxBytes) || reader.capacity));
    }

    /* Stream header.
     *   0  magic "OPGS" (4)
     *   4  version (1): 1 = default layout, 2 = layout stored in the next 2 bytes
     *   5  flags (1): bit 0 = encrypted, bit 1 = file
     *   version 2 only: layout (2)
     *   then body length (4)
     *   if encrypted: salt (16), iv (12), PBKDF2 iterations (4)
     *   body: plain inner, or AES-GCM(inner) with a 16 byte tag
     * The bytes before the body length are bound to the ciphertext as additional data.
     */
    function headerSize(version) { return version === 2 ? BASE_HEADER + 2 : BASE_HEADER; }

    function overheadBytes(encrypted, kind, name, mime, layout) {
        var l = layout ? normalizeLayout(layout) : DEFAULT_LAYOUT;
        var o = headerSize(isDefaultLayout(l) ? 1 : 2);
        if (encrypted) o += CRYPTO_HEADER + GCM_TAG;
        if (kind === 'file') {
            var enc = new TextEncoder();
            o += 2 + enc.encode(name || '').length + 1 + enc.encode(mime || '').length;
        }
        return o;
    }

    /* Build the full byte stream (header + body) to hide. options: { layout, iterations, raw } */
    function buildPayload(item, password, options) {
        var inner = buildInner(item);
        if (options && options.raw) {
            // Raw mode: only the data itself, for CTF style challenges. A text is written as is.
            return Promise.resolve(item.kind === 'text' ? inner : new Uint8Array(item.bytes));
        }
        var iterations = (options && options.iterations) || PBKDF2_ITERATIONS;
        var layout = normalizeLayout(options && options.layout);
        var version = isDefaultLayout(layout) ? 1 : 2;
        var pre = headerSize(version) - 4; // bytes before the body length
        var flags = (item.kind === 'file' ? FLAG_FILE : 0) | (password ? FLAG_ENCRYPTED : 0);
        var header = new Uint8Array(headerSize(version) + (password ? CRYPTO_HEADER : 0));
        header.set(MAGIC, 0);
        header[4] = version;
        header[5] = flags;
        if (version === 2) header.set(layoutCode(layout), 6);
        var join = function (body) {
            writeU32(header, pre, body.length);
            var out = new Uint8Array(header.length + body.length);
            out.set(header, 0);
            out.set(body, header.length);
            return out;
        };
        if (!password) return Promise.resolve(join(inner));
        var c = getCrypto();
        var salt = c.getRandomValues(new Uint8Array(16));
        var iv = c.getRandomValues(new Uint8Array(12));
        var h = headerSize(version);
        header.set(salt, h);
        header.set(iv, h + 16);
        writeU32(header, h + 28, iterations);
        return deriveKey(password, salt, iterations).then(function (key) {
            return c.subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: header.subarray(0, pre) }, key, inner);
        }).then(function (ct) { return join(new Uint8Array(ct)); });
    }

    /* Read a header with one layout. Returns { version, flags, bodyLen, reader, head } or null. */
    function readHeader(rgba, options) {
        var reader = makeReader(rgba, options);
        if (reader.capacity < BASE_HEADER) return null;
        var head = reader.read(BASE_HEADER);
        for (var m = 0; m < 4; m++) if (head[m] !== MAGIC[m]) return null;
        var version = head[4], layout = reader.layout;
        if (version === 1) {
            if (!isDefaultLayout(layout)) return null;
        } else if (version === 2) {
            var stored = layoutFromCode(head[6], head[7]);
            if (!stored || !sameLayout(stored, layout)) return null;
            var more = reader.read(2);
            var h2 = new Uint8Array(BASE_HEADER + 2);
            h2.set(head, 0); h2.set(more, BASE_HEADER);
            head = h2;
        } else {
            return { version: version };
        }
        return { version: version, flags: head[5], bodyLen: readU32(head, headerSize(version) - 4), reader: reader, head: head };
    }

    /* Find the header: default layout first, then every other layout, then scrambled ones. */
    function findHeader(rgba, password, options) {
        var w = options && options.width, h = options && options.height;
        var tryList = function (list, key) {
            for (var i = 0; i < list.length; i++) {
                var r = readHeader(rgba, { width: w, height: h, layout: list[i], scrambleKey: key });
                if (r) return r;
            }
            return null;
        };
        if (options && options.layout) {
            var only = normalizeLayout(options.layout);
            if (!only.scramble) return Promise.resolve(tryList([only]));
            return deriveScrambleKey(password).then(function (key) { return tryList([only], key); });
        }
        var found = tryList([DEFAULT_LAYOUT]) || ((w && h) ? tryList(allLayouts(false)) : null);
        if (found || !password || !w || !h) return Promise.resolve(found);
        return deriveScrambleKey(password).then(function (key) { return tryList(allLayouts(true), key); });
    }

    /*
     * Read and decode the hidden content.
     * options: { width, height, layout } (layout forces one layout instead of the automatic search)
     */
    function extract(rgba, password, options) {
        return findHeader(rgba, password, options).then(function (found) {
            if (!found) throw stegoError('NO_DATA', 'No hidden data was found in this image.');
            if (found.version !== 1 && found.version !== 2) throw stegoError('VERSION', 'This image was made with an unsupported version of the tool.');
            var flags = found.flags, bodyLen = found.bodyLen, reader = found.reader, head = found.head;
            var encrypted = !!(flags & FLAG_ENCRYPTED);
            var isFile = !!(flags & FLAG_FILE);
            var hs = headerSize(found.version);
            var layout = reader.layout;
            var info = { encrypted: encrypted, layout: layout, layoutLabel: layoutLabel(layout) };
            if (hs + (encrypted ? CRYPTO_HEADER : 0) + bodyLen > reader.capacity) {
                throw stegoError('CORRUPT', 'The hidden data is incomplete. The image was probably resized, compressed or edited.');
            }
            if (!encrypted) return Object.assign(parseInner(reader.read(bodyLen), isFile), info);
            if (!password) throw stegoError('NEED_PASSWORD', 'This image is protected by a password. Enter the password and try again.');
            var crypt = reader.read(CRYPTO_HEADER);
            var salt = crypt.slice(0, 16);
            var iv = crypt.slice(16, 28);
            var iterations = readU32(crypt, 28);
            if (iterations < 1 || iterations > MAX_ITERATIONS) throw stegoError('CORRUPT', 'The hidden data is damaged.');
            var body = reader.read(bodyLen);
            var subtle = getCrypto().subtle;
            return deriveKey(password, salt, iterations).then(function (key) {
                return subtle.decrypt({ name: 'AES-GCM', iv: iv, additionalData: head.subarray(0, hs - 4) }, key, body);
            }).then(function (plain) {
                return Object.assign(parseInner(new Uint8Array(plain), isFile), info);
            }, function () {
                throw stegoError('BAD_PASSWORD', 'Wrong password, or the image was modified after the message was hidden.');
            });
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
    function revealImage(img, password, layout) {
        if (img.format === 'jpeg') {
            return Promise.reject(stegoError('IS_JPEG', 'This file is a JPEG image, not a PNG (check the file name and the app that saved it). JPG compression destroys hidden pixel data, so there is nothing to recover. You need the original PNG, sent as a file or document.'));
        }
        return extract(img.rgba, password, { width: img.width, height: img.height, layout: layout }).catch(function (e) {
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
     * Heavy work runs in these task handlers. The page runs them in a Web Worker (started from
     * this file) so the screen never freezes, or directly when workers are not available.
     * progress(step, fraction) reports what is going on.
     */
    var workerCover = null;
    var analysis = { bytes: null, img: null }; // file being analyzed in the Analyze tab

    function tooBig(need, cap) {
        return stegoError('TOO_BIG', 'Too big: your data needs ' + formatBytes(need) + ' but this image can hold ' + formatBytes(cap) + ' with these settings. Use a larger image, more bits per channel, or hide less data.');
    }

    function scrambleKeyFor(layout, password, progress) {
        if (!layout.scramble) return Promise.resolve(null);
        if (!password) return Promise.reject(stegoError('NEED_PASSWORD', 'The password scrambled pixel order needs a password.'));
        progress('scramble', null);
        return deriveScrambleKey(password);
    }

    /* The analysis code (stego-analyze.js) is loaded on first use. */
    function analyzer(msg) {
        if (root.OnlinePgpStegoAnalyze) return root.OnlinePgpStegoAnalyze;
        if (typeof require === 'function' && typeof module !== 'undefined') return require('./stego-analyze.js');
        if (msg.analyzeUrl && typeof importScripts === 'function') importScripts(msg.analyzeUrl);
        if (!root.OnlinePgpStegoAnalyze) throw stegoError('NO_ANALYZER', 'The analysis code could not be loaded.');
        return root.OnlinePgpStegoAnalyze;
    }

    function scanResult(A, img, progress) {
        return A.scan(img, { onProgress: function (done, total) { progress('scan', done / total); } }).then(function (r) {
            return {
                width: img.width, height: img.height, method: img.method, alpha: r.alpha, tried: r.tried,
                hits: r.hits.slice(0, 15).map(function (h) { return { score: h.score, kind: h.kind, title: h.title, label: h.label, preview: h.preview, layout: h.layout, ext: h.ext }; })
            };
        });
    }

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
        /* msg: { item, password, layout, raw } */
        hide: function (msg, progress) {
            var cv = workerCover;
            if (!cv) return Promise.reject(stegoError('NO_COVER', 'Choose the cover image again.'));
            var layout;
            try { layout = normalizeLayout(msg.layout); } catch (e) { return Promise.reject(e); }
            var password = msg.raw ? '' : msg.password;
            if (msg.raw && layout.scramble) return Promise.reject(stegoError('BAD_LAYOUT', 'Raw mode cannot use the scrambled pixel order.'));
            var cap = capacityBytes(cv.width, cv.height, layout);
            var key = null;
            return scrambleKeyFor(layout, password, progress).then(function (k) {
                key = k;
                if (password) progress('encrypt', null);
                return buildPayload(msg.item, password, { layout: layout, raw: msg.raw });
            }).then(function (stream) {
                if (stream.length > cap) throw tooBig(stream.length, cap);
                progress('embed', null);
                var px = new Uint8ClampedArray(cv.rgba);
                for (var i = 3; i < px.length; i += 4) px[i] = 255;
                embed(px, stream, { width: cv.width, height: cv.height, layout: layout, scrambleKey: key });
                return encodePng(px, cv.width, cv.height, function (f) { progress('png', f); }).then(function (png) {
                    return { png: png, used: stream.length, cap: cap, label: layoutLabel(layout), transfer: [png.buffer] };
                }, function (e) {
                    // No CompressionStream: give the pixels back so the page can export with a canvas.
                    if (e && e.code === 'NO_STREAMS') return { pixels: px, width: cv.width, height: cv.height, used: stream.length, cap: cap, label: layoutLabel(layout), transfer: [px.buffer] };
                    throw e;
                });
            });
        },
        /* msg: { bytes | rgba + width + height + format, password, layout (manual), raw, maxBytes } */
        reveal: function (msg, progress) {
            progress('read', null);
            var decoded = msg.rgba
                ? Promise.resolve({ width: msg.width, height: msg.height, rgba: msg.rgba, format: msg.format, method: 'canvas', parseError: msg.parseError })
                : decodeBytes(msg.bytes, false, msg.fileType);
            return decoded.then(function (img) {
                progress('search', null);
                if (msg.raw) {
                    var layout = normalizeLayout(msg.layout);
                    return scrambleKeyFor(layout, msg.password, progress).then(function (key) {
                        var bytes = extractRaw(img.rgba, { width: img.width, height: img.height, layout: layout, scrambleKey: key, maxBytes: msg.maxBytes });
                        return { kind: 'raw', bytes: bytes, layoutLabel: layoutLabel(layout), transfer: [bytes.buffer] };
                    });
                }
                return revealImage(img, msg.password, msg.layout ? normalizeLayout(msg.layout) : null).then(function (res) {
                    var out = { kind: res.kind, encrypted: res.encrypted, text: res.text, name: res.name, mime: res.mime, bytes: res.bytes, layoutLabel: res.layoutLabel, defaultLayout: isDefaultLayout(res.layout), transfer: [] };
                    if (res.bytes) out.transfer.push(res.bytes.buffer);
                    return out;
                });
            });
        },
        /* Analyze tab. msg: { bytes, fileType, analyzeUrl } */
        analyze: function (msg, progress) {
            var A = analyzer(msg);
            var bytes = msg.bytes;
            analysis = { bytes: bytes, img: null };
            progress('info', null);
            var appended = A.findAppended(bytes);
            var base = {
                size: bytes.length,
                format: sniffFormat(bytes),
                chunks: A.pngChunks(bytes),
                appended: appended ? { format: appended.format, offset: appended.offset, size: appended.size, signature: appended.signature, ext: appended.ext } : null
            };
            progress('decode', null);
            return decodeBytes(bytes, false, msg.fileType).then(function (img) {
                analysis.img = img;
                return scanResult(A, img, progress).then(function (r) { return Object.assign(base, r); });
            }, function (e) {
                // Not an image we can decode here: still report the file details and strings.
                return Object.assign(base, { decodeError: { code: e.code, message: e.message } });
            });
        },
        /* Pixels decoded by the page when the worker cannot decode the format. */
        analyzePixels: function (msg, progress) {
            var A = analyzer(msg);
            analysis.img = { width: msg.width, height: msg.height, rgba: msg.rgba, method: 'canvas' };
            return scanResult(A, analysis.img, progress);
        },
        /* Raw bytes of one layout of the analyzed image (download a scan hit). */
        extractLayout: function (msg) {
            if (!analysis.img) return Promise.reject(stegoError('NO_IMAGE', 'Choose the image to analyze again.'));
            var img = analysis.img;
            var bytes = extractRaw(img.rgba, { width: img.width, height: img.height, layout: msg.layout, maxBytes: msg.maxBytes || 8 * 1024 * 1024 });
            return Promise.resolve({ bytes: bytes, transfer: [bytes.buffer] });
        },
        appendedBytes: function (msg) {
            var A = analyzer(msg);
            var a = analysis.bytes && A.findAppended(analysis.bytes);
            if (!a) return Promise.reject(stegoError('NO_DATA', 'No appended data.'));
            var copy = a.bytes.slice();
            return Promise.resolve({ bytes: copy, transfer: [copy.buffer] });
        },
        /* One bit plane: a preview no larger than maxSide pixels, or the full size PNG. */
        plane: function (msg, progress) {
            var A = analyzer(msg);
            var img = analysis.img;
            if (!img) return Promise.reject(stegoError('NO_IMAGE', 'Choose the image to analyze again.'));
            var full = A.bitPlane(img, msg.channel, msg.bit);
            if (msg.png) {
                progress('png', null);
                return encodePng(full, img.width, img.height).then(function (png) { return { png: png, transfer: [png.buffer] }; });
            }
            var view = A.downscalePlane(full, img.width, img.height, msg.maxSide || 1600);
            return Promise.resolve({ width: view.width, height: view.height, rgba: view.rgba, ones: view.ones, transfer: [view.rgba.buffer] });
        },
        strings: function (msg) {
            var A = analyzer(msg);
            if (!analysis.bytes) return Promise.reject(stegoError('NO_IMAGE', 'Choose the file to analyze again.'));
            return Promise.resolve(A.extractStrings(analysis.bytes, msg.minLength, 5000));
        }
    };

    function runInWorkerScope() {
        self.onmessage = function (ev) {
            var msg = ev.data || {};
            var progress = function (step, fraction) { self.postMessage({ id: msg.id, progress: { step: step, fraction: fraction } }); };
            var task = tasks[msg.op];
            if (!task) { self.postMessage({ id: msg.id, error: { code: 'BAD_TASK', message: 'Unknown task.' } }); return; }
            var run;
            try { run = task(msg, progress); } catch (e) { run = Promise.reject(e); }
            run.then(function (result) {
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
        BASE_HEADER: BASE_HEADER,
        CHANNEL_SETS: CHANNEL_SETS,
        DEFAULT_LAYOUT: DEFAULT_LAYOUT,
        stegoError: stegoError,
        normalizeLayout: normalizeLayout,
        isDefaultLayout: isDefaultLayout,
        layoutLabel: layoutLabel,
        capacityBytes: capacityBytes,
        overheadBytes: overheadBytes,
        cleanName: cleanName,
        cleanMime: cleanMime,
        buildPayload: buildPayload,
        embed: embed,
        extract: extract,
        extractRaw: extractRaw,
        deriveScrambleKey: deriveScrambleKey,
        makePermutation: makePermutation,
        parsePng: parsePng,
        encodePng: encodePng,
        inflateZlib: inflateZlib,
        inflateBytes: inflateBytes,
        sniffFormat: sniffFormat,
        readU32: readU32,
        formatBytes: formatBytes,
        logDetail: logDetail,
        logFailure: logFailure,
        decodeBytes: decodeBytes,
        revealImage: revealImage,
        tasks: tasks
    };

    if (typeof module !== 'undefined' && module.exports) module.exports = Core;
    root.OnlinePgpStego = Core;

    if (typeof document === 'undefined' && typeof WorkerGlobalScope !== 'undefined' && typeof self !== 'undefined' && self instanceof WorkerGlobalScope) {
        runInWorkerScope();
    }
})(typeof window !== 'undefined' ? window : (typeof self !== 'undefined' ? self : globalThis));
