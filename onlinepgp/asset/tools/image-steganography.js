/*
 * OnlinePGP Image Steganography: page for the Hide data and Reveal data tabs.
 * The engine is in stego-core.js (also started as a Web Worker for the heavy work) and the
 * Analyze (CTF) tab is in stego-analyze.js. Everything runs locally. Nothing is uploaded.
 */
(function (root) {
    'use strict';

    var S = root.OnlinePgpStego;
    if (!S || typeof document === 'undefined') return;
    var stegoError = S.stegoError, formatBytes = S.formatBytes, logFailure = S.logFailure, tasks = S.tasks;
    var decodeBytes = S.decodeBytes, revealImage = S.revealImage, parsePng = S.parsePng;
    var capacityBytes = S.capacityBytes, overheadBytes = S.overheadBytes, cleanName = S.cleanName, cleanMime = S.cleanMime;
    var MAX_IMAGE_BYTES = S.MAX_IMAGE_BYTES, MAX_REVEAL_BYTES = S.MAX_REVEAL_BYTES, MAX_HIDDEN_FILE_BYTES = S.MAX_HIDDEN_FILE_BYTES;
    var MAX_PIXELS = S.MAX_PIXELS, BASE_HEADER = S.BASE_HEADER;

    function scriptUrl(name) {
        var el = document.querySelector('script[src*="/asset/tools/' + name + '"]');
        return el ? el.src : null;
    }
    // The worker is the engine file itself. The analysis file is loaded in the worker on first use.
    var SCRIPT_URL = scriptUrl('stego-core.js');
    var ANALYZE_URL = scriptUrl('stego-analyze.js');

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

    /* Advanced options. With nothing changed, the layout is the default one (same format as always). */
    function readLayout(prefix) {
        return {
            bits: Number($(prefix + 'Bits').value),
            channels: $(prefix + 'Channels').value,
            order: $(prefix + 'Order').value,
            bitOrder: $(prefix + 'BitOrder').value,
            scramble: $(prefix + 'Scramble').checked
        };
    }

    function encodeLayout() { return S.normalizeLayout(readLayout('stegoEnc')); }
    function encodeRaw() { return $('stegoEncRaw').checked; }

    function encodeKind() {
        return document.querySelector('input[name="stegoKind"]:checked').value;
    }

    function payloadPreview() {
        var kind = encodeKind();
        var raw = encodeRaw();
        var encrypted = !raw && !!$('stegoEncPassword').value;
        var layout = encodeLayout();
        var f = state.hiddenFile;
        var data = kind === 'text' ? new TextEncoder().encode($('stegoText').value).length : (f ? f.size : 0);
        if (raw) return { data: data, overhead: 0 };
        if (kind === 'text') return { data: data, overhead: overheadBytes(encrypted, 'text', '', '', layout) };
        return { data: data, overhead: overheadBytes(encrypted, 'file', f ? cleanName(f.name) : '', f ? cleanMime(f.type) : '', layout) };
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
        var layout;
        try { layout = encodeLayout(); } catch (e) { text.textContent = e.message; return; }
        var cap = capacityBytes(state.cover.width, state.cover.height, layout);
        var p = payloadPreview();
        var used = p.data + p.overhead;
        var pct = Math.min(100, (used / cap) * 100);
        bar.style.width = pct.toFixed(1) + '%';
        box.classList.toggle('is-over', used > cap);
        text.textContent = state.cover.width + ' x ' + state.cover.height + ' px image: room for ' + formatBytes(Math.max(0, cap - (encodeRaw() ? 0 : BASE_HEADER))) + (S.isDefaultLayout(layout) ? '' : ' (' + S.layoutLabel(layout) + ')') +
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

    var HIDE_STEPS = { scramble: 'Preparing the password pixel order', encrypt: 'Encrypting the data', embed: 'Hiding the data in the pixels', png: 'Writing the PNG file' };

    function doEncode() {
        var btn = $('stegoEncodeBtn');
        if (!state.cover) { setStatus('stegoEncStatus', 'error', 'Choose a cover image first (PNG, JPG or WebP, up to 20 MB).'); return; }
        var kind = encodeKind();
        var raw = encodeRaw();
        var layout;
        try { layout = encodeLayout(); } catch (e) { setStatus('stegoEncStatus', 'error', e.message); return; }
        var password = raw ? '' : $('stegoEncPassword').value;
        var confirm = $('stegoEncPassword2').value;
        if (password && password !== confirm) { setStatus('stegoEncStatus', 'error', 'The two passwords do not match.'); return; }
        if (layout.scramble && raw) { setStatus('stegoEncStatus', 'error', 'Raw mode cannot be combined with the password scrambled pixel order.'); return; }
        if (layout.scramble && !password) { setStatus('stegoEncStatus', 'error', 'The password scrambled pixel order needs a password. Type one in step 3.'); return; }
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
        var cap = capacityBytes(state.cover.width, state.cover.height, layout);
        var preview = payloadPreview();
        if (preview.data + preview.overhead > cap) {
            setStatus('stegoEncStatus', 'error', 'Too big: your data needs ' + formatBytes(preview.data + preview.overhead) + ' but this image can hold ' + formatBytes(cap) + '. Use a larger image or hide less data.');
            return;
        }
        var steps = (layout.scramble ? ['scramble'] : []).concat(password ? ['encrypt'] : [], ['embed', 'png']);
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
            var run = function () { return runTask('hide', { item: item, password: password, layout: layout, raw: raw }, null, onProgress); };
            return run().catch(function (e) {
                // The worker died (memory, for example): load the cover again in the page and retry once.
                if (!e || (e.code !== 'WORKER_FAILED' && e.code !== 'NO_COVER') || !state.coverBytes) throw e;
                return decodeBytes(state.coverBytes, true, '').then(function (img) { workerCoverFromPage(img); return run(); });
            });
        }).then(function (res) {
            if (res.png) return { blob: new Blob([res.png], { type: 'image/png' }), used: res.used, cap: res.cap, label: res.label };
            return canvasPng(res.pixels, res.width, res.height).then(function (blob) { return { blob: blob, used: res.used, cap: res.cap, label: res.label }; });
        }).then(function (res) {
            if (state.result && state.result.url) URL.revokeObjectURL(state.result.url);
            var url = URL.createObjectURL(res.blob);
            state.result = { url: url, name: state.coverName + '.png' };
            $('stegoOutPreview').src = url;
            $('stegoOutStats').innerHTML = '';
            [['Output', 'PNG ' + formatBytes(res.blob.size)], ['Hidden', formatBytes(res.used)], ['Used', ((res.used / res.cap) * 100).toFixed(res.used / res.cap < 0.01 ? 2 : 1) + '%'], ['Password', password ? 'AES-256' : 'none']].concat(S.isDefaultLayout(layout) && !raw ? [] : [['Method', res.label + (raw ? ', raw, no header' : '')]]).forEach(function (s) {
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

    var REVEAL_STEPS = { read: 'Reading the image', scramble: 'Preparing the password pixel order', search: 'Looking for hidden data' };

    function doDecode() {
        var btn = $('stegoDecodeBtn');
        var file = $('stegoDecInput').files[0];
        $('stegoDecResult').hidden = true;
        if (!file) { setStatus('stegoDecStatus', 'error', 'Choose the PNG image that contains the hidden data.'); return; }
        if (file.size > MAX_REVEAL_BYTES) { setStatus('stegoDecStatus', 'error', 'This file is ' + formatBytes(file.size) + '. The maximum is 100 MB.'); return; }
        var password = $('stegoDecPassword').value;
        var mode = document.querySelector('input[name="stegoDecMode"]:checked').value; // auto, manual or raw
        var layout = null;
        if (mode !== 'auto') {
            try { layout = S.normalizeLayout(readLayout('stegoDec')); } catch (e) { setStatus('stegoDecStatus', 'error', e.message); return; }
        }
        var opts = { password: password, layout: layout, raw: mode === 'raw', maxBytes: 8 * 1024 * 1024 };
        var info = { name: file.name, type: file.type, size: file.size, mode: mode };
        var onProgress = function (step) {
            if (REVEAL_STEPS[step]) decProgress.set(REVEAL_STEPS[step] + (step === 'search' && password ? ' and decrypting' : ''), step === 'read' ? 0.3 : 0.7, null);
        };
        setBusy(btn, true, 'READING...');
        setStatus('stegoDecStatus', '', '');
        decProgress.start();
        onProgress('read');
        readFile(file).then(function (bytes) {
            // The bytes are moved to the worker (no copy). They are read again if the page must decode.
            return runTask('reveal', Object.assign({ bytes: bytes, fileType: file.type }, opts), [bytes.buffer], onProgress).catch(function (e) {
                if (!e || (e.code !== 'NEED_PAGE' && e.code !== 'WORKER_FAILED')) throw e;
                // Decode in the page (old browser, or the worker stopped), then search in the worker or here.
                return readFile(file).then(function (again) { return decodeBytes(again, false, file.type); }).then(function (img) {
                    var parseError = img.parseError ? { code: img.parseError.code, message: img.parseError.message } : null;
                    var msg = Object.assign({ rgba: img.rgba, width: img.width, height: img.height, format: img.format, parseError: parseError }, opts);
                    if (e.code === 'WORKER_FAILED' || !getWorker()) return tasks.reveal(msg, onProgress);
                    return runTask('reveal', msg, [img.rgba.buffer], onProgress);
                });
            });
        }).then(function (res) {
            state.decoded = res;
            var lock = (res.encrypted ? ' It was protected by a password.' : ' It was not password protected.') + (res.defaultLayout === false ? ' Method: ' + res.layoutLabel + '.' : '');
            if (res.kind === 'raw') {
                showRaw(res);
            } else if (res.kind === 'text') {
                $('stegoDecTextLabel').textContent = 'Hidden message';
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

    /* Raw extraction: show the beginning as text, offer the bytes as a file. */
    function showRaw(res) {
        var b = res.bytes, end = b.length;
        while (end > 0 && b[end - 1] === 0) end--; // like zsteg, ignore trailing zero bytes
        b = b.subarray(0, end);
        res.bytes = b;
        res.name = 'extracted-' + res.layoutLabel.replace(/,/g, '_') + '.bin';
        res.mime = 'application/octet-stream';
        var preview = '';
        for (var i = 0; i < Math.min(b.length, 4000); i++) {
            var c = b[i];
            preview += (c >= 0x20 && c < 0x7f) || c === 10 || c === 13 || c === 9 ? String.fromCharCode(c) : '.';
        }
        $('stegoDecText').value = preview;
        $('stegoDecTextLabel').textContent = 'Extracted bytes, shown as text';
        $('stegoDecTextRow').hidden = false;
        $('stegoDecFileRow').hidden = false;
        $('stegoDecFileName').textContent = res.name + ' (' + formatBytes(b.length) + ')';
        setStatus('stegoDecStatus', 'success', 'Raw bits extracted with ' + res.layoutLabel + '. Non printable bytes are shown as dots. Download the bytes to inspect them in a hex editor.');
    }

    function switchMode(mode) {
        document.querySelectorAll('.stego-mode-btn').forEach(function (b) {
            var on = b.dataset.mode === mode;
            b.classList.toggle('active', on);
            b.setAttribute('aria-selected', on ? 'true' : 'false');
        });
        $('stegoEncodePane').hidden = mode !== 'encode';
        $('stegoDecodePane').hidden = mode !== 'decode';
        if ($('stegoAnalyzePane')) $('stegoAnalyzePane').hidden = mode !== 'analyze';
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
            if (!r || (r.kind !== 'file' && r.kind !== 'raw')) return;
            var url = URL.createObjectURL(new Blob([r.bytes], { type: r.mime }));
            downloadUrl(url, r.name);
            setTimeout(function () { URL.revokeObjectURL(url); }, 30000);
        });
        ['Bits', 'Channels', 'Order', 'BitOrder', 'Scramble'].forEach(function (k) { $('stegoEnc' + k).addEventListener('change', onEncAdvancedChange); });
        $('stegoEncRaw').addEventListener('change', onEncAdvancedChange);
        $('stegoDecScramble').addEventListener('change', function () { $('stegoDecOrder').disabled = $('stegoDecScramble').checked; });
        document.querySelectorAll('input[name="stegoDecMode"]').forEach(function (r) { r.addEventListener('change', onDecModeChange); });
        onKindChange();
        onDecModeChange();
    }

    function onEncAdvancedChange() {
        var raw = encodeRaw();
        $('stegoEncOrder').disabled = $('stegoEncScramble').checked;
        $('stegoEncScramble').disabled = raw;
        if (raw) $('stegoEncScramble').checked = false;
        $('stegoEncPassword').disabled = raw;
        $('stegoEncPassword2').disabled = raw;
        updateCapacity();
    }

    function onDecModeChange() {
        var mode = document.querySelector('input[name="stegoDecMode"]:checked').value;
        $('stegoDecManual').hidden = mode === 'auto';
    }

    // Shared with the Analyze tab (stego-analyze.js).
    root.OnlinePgpStegoUI = {
        runTask: function (op, msg, transfer, onProgress) { msg.analyzeUrl = ANALYZE_URL; return runTask(op, msg, transfer, onProgress); },
        makeProgress: function (id) { return makeProgress(id); },
        readFile: readFile,
        setStatus: setStatus,
        setBusy: setBusy,
        downloadBytes: function (bytes, name, mime) {
            var url = URL.createObjectURL(new Blob([bytes], { type: mime || 'application/octet-stream' }));
            downloadUrl(url, name);
            setTimeout(function () { URL.revokeObjectURL(url); }, 30000);
        }
    };

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
})(typeof window !== 'undefined' ? window : globalThis);
