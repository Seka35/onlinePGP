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

    var MAX_IMAGE_BYTES = 20 * 1024 * 1024;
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

    var Core = {
        MAX_IMAGE_BYTES: MAX_IMAGE_BYTES,
        MAX_PIXELS: MAX_PIXELS,
        MAX_HIDDEN_FILE_BYTES: MAX_HIDDEN_FILE_BYTES,
        PBKDF2_ITERATIONS: PBKDF2_ITERATIONS,
        capacityBytes: capacityBytes,
        overheadBytes: overheadBytes,
        buildPayload: buildPayload,
        embed: embed,
        extract: extract
    };

    if (typeof module !== 'undefined' && module.exports) module.exports = Core;
    root.OnlinePgpStego = Core;

    if (typeof document === 'undefined') return;

    /* Browser UI */

    function $(id) { return document.getElementById(id); }

    function formatBytes(n) {
        if (n < 1024) return n + ' B';
        if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB';
        return (n / (1024 * 1024)).toFixed(1) + ' MB';
    }

    function setStatus(id, type, msg) {
        var el = $(id);
        if (!el) return;
        el.className = 'tool-status' + (type ? ' ' + type : '');
        el.textContent = msg || '';
    }

    function readFile(file) {
        return new Promise(function (resolve, reject) {
            var r = new FileReader();
            r.onload = function () { resolve(new Uint8Array(r.result)); };
            r.onerror = function () { reject(new Error('Could not read the file.')); };
            r.readAsArrayBuffer(file);
        });
    }

    function decodeImage(file) {
        if (file.size > MAX_IMAGE_BYTES) {
            return Promise.reject(stegoError('IMAGE_TOO_LARGE', 'This image is ' + formatBytes(file.size) + '. The maximum is 20 MB.'));
        }
        var opts = { premultiplyAlpha: 'none', colorSpaceConversion: 'none' };
        var p = typeof createImageBitmap === 'function'
            ? createImageBitmap(file, opts).catch(function () { return createImageBitmap(file); })
            : new Promise(function (resolve, reject) {
                var img = new Image();
                var url = URL.createObjectURL(file);
                img.onload = function () { URL.revokeObjectURL(url); resolve(img); };
                img.onerror = function () { URL.revokeObjectURL(url); reject(new Error('bad')); };
                img.src = url;
            });
        return p.then(function (bmp) {
            var w = bmp.width, h = bmp.height;
            if (!w || !h) throw stegoError('BAD_IMAGE', 'This file could not be read as an image.');
            if (w * h > MAX_PIXELS) {
                throw stegoError('IMAGE_TOO_LARGE', 'This image is ' + w + ' x ' + h + ' pixels. The maximum is 16.7 megapixels (4096 x 4096). Resize it first, then hide your data.');
            }
            return { source: bmp, width: w, height: h };
        }, function (e) {
            if (e && e.code) throw e;
            throw stegoError('BAD_IMAGE', 'This file could not be read as an image. Use a PNG, JPG or WebP file.');
        });
    }

    function toCanvas(decoded, flattenWhite) {
        var canvas = document.createElement('canvas');
        canvas.width = decoded.width;
        canvas.height = decoded.height;
        var ctx = canvas.getContext('2d', { willReadFrequently: true });
        if (flattenWhite) {
            ctx.fillStyle = '#ffffff';
            ctx.fillRect(0, 0, canvas.width, canvas.height);
        }
        ctx.drawImage(decoded.source, 0, 0);
        return { canvas: canvas, ctx: ctx };
    }

    var state = { cover: null, coverName: 'image', hiddenFile: null, result: null, decoded: null };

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
        $('stegoEncResult').hidden = true;
        if (!file) { updateCapacity(); return; }
        setStatus('stegoEncStatus', '', '');
        state.coverName = (file.name || 'image').replace(/\.[^.]+$/, '') || 'image';
        decodeImage(file).then(function (decoded) {
            state.cover = decoded;
            if (/jpe?g$/i.test(file.type) || /\.jpe?g$/i.test(file.name)) {
                setStatus('stegoEncStatus', 'warn', 'JPG image loaded. That is fine as a cover: the result will be saved as a lossless PNG, which is required to keep the hidden data.');
            }
            updateCapacity();
        }, function (e) {
            setStatus('stegoEncStatus', 'error', e.message);
            updateCapacity();
        });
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
        var cap = capacityBytes(state.cover.width, state.cover.height);
        setBusy(btn, true, password ? 'ENCRYPTING AND HIDING...' : 'HIDING...');
        setStatus('stegoEncStatus', '', '');
        itemPromise.then(function (item) {
            return buildPayload(item, password);
        }).then(function (stream) {
            if (stream.length > cap) {
                throw stegoError('TOO_BIG', 'Too big: your data needs ' + formatBytes(stream.length) + ' but this image can hold ' + formatBytes(cap) + '. Use a larger image or hide less data.');
            }
            var c = toCanvas(state.cover, true);
            var imgData = c.ctx.getImageData(0, 0, c.canvas.width, c.canvas.height);
            var px = imgData.data;
            for (var i = 3; i < px.length; i += 4) px[i] = 255;
            embed(px, stream);
            c.ctx.putImageData(imgData, 0, 0);
            // Read back to make sure the browser kept every bit (privacy add-ons can alter canvas data).
            var check = c.ctx.getImageData(0, 0, c.canvas.width, c.canvas.height).data;
            for (var j = 0; j < Math.min(px.length, Math.ceil(stream.length * 8 / 3) * 4); j++) {
                if (check[j] !== px[j]) throw stegoError('CANVAS', 'Your browser altered the image pixels (canvas fingerprinting protection, for example in Brave or Firefox with resistFingerprinting). Disable it for this site or use another browser.');
            }
            return new Promise(function (resolve, reject) {
                c.canvas.toBlob(function (blob) { blob ? resolve({ blob: blob, used: stream.length, cap: cap }) : reject(new Error('PNG export failed.')); }, 'image/png');
            });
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
            setStatus('stegoEncStatus', 'error', e.message || 'Something went wrong.');
        }).then(function () { setBusy(btn, false); });
    }

    function downloadUrl(url, name) {
        var a = document.createElement('a');
        a.href = url;
        a.download = name;
        document.body.appendChild(a);
        a.click();
        a.remove();
    }

    function doDecode() {
        var btn = $('stegoDecodeBtn');
        var file = $('stegoDecInput').files[0];
        $('stegoDecResult').hidden = true;
        if (!file) { setStatus('stegoDecStatus', 'error', 'Choose the PNG image that contains the hidden data.'); return; }
        if (/jpe?g$/i.test(file.type) || /\.jpe?g$/i.test(file.name)) {
            setStatus('stegoDecStatus', 'error', 'This is a JPG file. JPG compression destroys hidden pixel data, so there is nothing to recover. You need the original PNG.');
            return;
        }
        var password = $('stegoDecPassword').value;
        setBusy(btn, true, 'READING...');
        setStatus('stegoDecStatus', '', '');
        decodeImage(file).then(function (decoded) {
            var c = toCanvas(decoded, false);
            var px = c.ctx.getImageData(0, 0, c.canvas.width, c.canvas.height).data;
            return extract(px, password);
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
            var type = e.code === 'NEED_PASSWORD' ? 'warn' : 'error';
            setStatus('stegoDecStatus', type, e.message || 'Something went wrong.');
            if (e.code === 'NEED_PASSWORD') $('stegoDecPassword').focus();
        }).then(function () { setBusy(btn, false); });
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
