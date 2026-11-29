/* OnlinePGP QR Code Generator: 100% client-side, no network calls.
   Uses the vendored qrcode-generator library (MIT, Kazuhiko Arase). */
(function () {
    'use strict';

    var BYTE_CAPACITY = { L: 2953, M: 2331, Q: 1663, H: 1273 };
    var ECC_ORDER = ['H', 'Q', 'M', 'L'];
    var OUR_FINGERPRINT = '27EBF294F07765D26FB2232E7BC4848108DB6435';

    var MODES = {
        fingerprint: {
            label: 'Paste a fingerprint (spaces are fine) or a full public key block:',
            placeholder: '27EB F294 F077 65D2 6FB2  232E 7BC4 8481 08DB 6435\n\nor paste -----BEGIN PGP PUBLIC KEY BLOCK----- and the fingerprint is extracted for you',
            hint: 'Encodes an <code>openpgp4fpr:</code> URI, the format OpenKeychain and other OpenPGP apps scan to find and verify a key.',
            defaultEcc: 'Q'
        },
        pubkey: {
            label: 'Paste your ASCII-armored public key:',
            placeholder: '-----BEGIN PGP PUBLIC KEY BLOCK-----\n...\n-----END PGP PUBLIC KEY BLOCK-----',
            hint: 'Encodes the whole key so it can be imported offline. Large RSA keys make very dense codes; Ed25519 keys fit much better.',
            defaultEcc: 'L'
        },
        link: {
            label: 'Paste a URL, or an email or fingerprint to build a keys.openpgp.org link:',
            placeholder: 'https://keys.openpgp.org/search?q=contact@onlinepgp.com\n\nor simply: contact@onlinepgp.com',
            hint: 'An email address or fingerprint is turned into a keys.openpgp.org lookup link automatically.',
            defaultEcc: 'M'
        },
        text: {
            label: 'Text to encode:',
            placeholder: 'Any text, for example a short PGP signed or encrypted message',
            hint: 'Encodes any text as is. Short signed or encrypted messages work best.',
            defaultEcc: 'M'
        }
    };

    var state = { mode: 'fingerprint', qr: null, payload: '', modules: 0 };
    var timer = null;

    function $(id) { return document.getElementById(id); }

    function utf8Length(str) {
        return new TextEncoder().encode(str).length;
    }

    function setStatus(type, msg) {
        var el = $('qrStatus');
        el.className = 'tool-status' + (type ? ' ' + type : '');
        el.textContent = msg || '';
    }

    function formatFingerprint(hex) {
        return hex.match(/.{1,4}/g).join(' ');
    }

    function isPrivate(text) {
        return /PRIVATE KEY BLOCK/i.test(text);
    }

    function cleanHex(text) {
        return text.replace(/^\s*openpgp4fpr:/i, '').replace(/^\s*0x/i, '').replace(/[\s:]/g, '').toUpperCase();
    }

    function stripArmorHeaders(armored) {
        var lines = armored.replace(/\r\n?/g, '\n').trim().split('\n');
        var out = [];
        var inHeaders = false;
        for (var i = 0; i < lines.length; i++) {
            var line = lines[i];
            if (/^-----BEGIN PGP /.test(line)) { out.push(line); inHeaders = true; continue; }
            if (inHeaders) {
                if (/^[A-Za-z-]+: /.test(line)) continue;
                inHeaders = false;
                if (line.trim() === '') { out.push(''); continue; }
                out.push('');
            }
            out.push(line);
        }
        return out.join('\n');
    }

    async function fingerprintFromArmored(armored) {
        if (typeof openpgp === 'undefined') throw new Error('OpenPGP.js is still loading, try again in a second.');
        var key = await openpgp.readKey({ armoredKey: armored });
        if (key.isPrivate()) throw new Error('private');
        return key.getFingerprint().toUpperCase();
    }

    async function buildPayload(mode, raw) {
        var text = raw.trim();
        if (!text) return { error: null, empty: true };
        if (isPrivate(text)) {
            return { error: 'private' };
        }
        if (mode === 'fingerprint') {
            var fpr;
            var note = '';
            if (/BEGIN PGP PUBLIC KEY BLOCK/.test(text)) {
                try {
                    fpr = await fingerprintFromArmored(text);
                    note = 'Fingerprint extracted from the pasted public key: ' + formatFingerprint(fpr);
                } catch (e) {
                    if (e && e.message === 'private') return { error: 'private' };
                    return { error: 'Could not read this public key block: ' + (e && e.message ? e.message : e) };
                }
            } else {
                fpr = cleanHex(text);
                if (/^[0-9A-F]{16}$/.test(fpr)) {
                    return { error: 'This looks like a 16 character Key ID, not a full fingerprint. Key IDs can collide; use the full 40 (v4) or 64 (v6) character fingerprint.' };
                }
                if (!/^([0-9A-F]{40}|[0-9A-F]{64})$/.test(fpr)) {
                    return { error: 'A fingerprint must be 40 (OpenPGP v4) or 64 (v6) hexadecimal characters. Spaces and colons are removed automatically.' };
                }
                note = 'Fingerprint: ' + formatFingerprint(fpr);
            }
            var useUri = $('qrUseUri').checked;
            return { payload: useUri ? 'openpgp4fpr:' + fpr : fpr, note: note };
        }
        if (mode === 'pubkey') {
            if (!/-----BEGIN PGP PUBLIC KEY BLOCK-----/.test(text) || !/-----END PGP PUBLIC KEY BLOCK-----/.test(text)) {
                return { error: 'Paste a complete ASCII-armored public key, from -----BEGIN PGP PUBLIC KEY BLOCK----- to -----END PGP PUBLIC KEY BLOCK-----.' };
            }
            var stripped = stripArmorHeaders(text);
            var pkNote = 'Comment and Version headers are removed to keep the code small. The key itself is unchanged.';
            if (typeof openpgp !== 'undefined') {
                try {
                    var k = await openpgp.readKey({ armoredKey: stripped });
                    if (k.isPrivate()) return { error: 'private' };
                    pkNote = 'Key ' + formatFingerprint(k.getFingerprint().toUpperCase()) + '. ' + pkNote;
                } catch (e2) {
                    return { error: 'This public key block could not be parsed: ' + (e2 && e2.message ? e2.message : e2) };
                }
            }
            return { payload: stripped, note: pkNote };
        }
        if (mode === 'link') {
            if (/^https?:\/\//i.test(text)) {
                if (/\s/.test(text)) return { error: 'A link cannot contain spaces or line breaks.' };
                return { payload: text, note: /^http:\/\//i.test(text) ? 'Warning: this link uses plain http. Prefer https so nobody can tamper with it in transit.' : '' };
            }
            if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(text)) {
                var url = 'https://keys.openpgp.org/search?q=' + encodeURIComponent(text);
                return { payload: url, note: 'Built a keys.openpgp.org lookup link: ' + url };
            }
            var hex = cleanHex(text);
            if (/^([0-9A-F]{40}|[0-9A-F]{64})$/.test(hex)) {
                var url2 = 'https://keys.openpgp.org/search?q=' + hex;
                return { payload: url2, note: 'Built a keys.openpgp.org lookup link: ' + url2 };
            }
            return { error: 'Enter a link starting with https://, an email address, or a full fingerprint.' };
        }
        return { payload: raw.replace(/\r\n?/g, '\n').replace(/^\n+|\s+$/g, ''), note: '' };
    }

    function pickEcc(mode, bytes) {
        var choice = $('qrEcc').value;
        if (choice !== 'auto') return { level: choice, auto: false };
        var level = MODES[mode].defaultEcc;
        if (bytes > 1200) level = 'L';
        var idx = ECC_ORDER.indexOf(level);
        while (idx < ECC_ORDER.length - 1 && bytes > BYTE_CAPACITY[ECC_ORDER[idx]]) idx++;
        return { level: ECC_ORDER[idx], auto: true };
    }

    function clearOutput() {
        state.qr = null;
        state.payload = '';
        $('qrResult').hidden = true;
        $('qrStats').textContent = '';
        $('qrPayload').textContent = '';
    }

    function drawCanvas() {
        var qr = state.qr;
        var count = qr.getModuleCount();
        var quiet = 4;
        var total = count + quiet * 2;
        var size = parseInt($('qrSize').value, 10) || 512;
        var cell = Math.max(1, Math.ceil(size / total));
        var dim = cell * total;
        var canvas = $('qrCanvas');
        canvas.width = dim;
        canvas.height = dim;
        var ctx = canvas.getContext('2d');
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, dim, dim);
        ctx.fillStyle = '#000000';
        for (var r = 0; r < count; r++) {
            for (var c = 0; c < count; c++) {
                if (qr.isDark(r, c)) ctx.fillRect((c + quiet) * cell, (r + quiet) * cell, cell, cell);
            }
        }
        return dim;
    }

    function buildSvg() {
        var qr = state.qr;
        var count = qr.getModuleCount();
        var quiet = 4;
        var total = count + quiet * 2;
        var size = parseInt($('qrSize').value, 10) || 512;
        var d = '';
        for (var r = 0; r < count; r++) {
            for (var c = 0; c < count; c++) {
                if (qr.isDark(r, c)) d += 'M' + (c + quiet) + ' ' + (r + quiet) + 'h1v1h-1z';
            }
        }
        return '<?xml version="1.0" encoding="UTF-8"?>\n' +
            '<svg xmlns="http://www.w3.org/2000/svg" width="' + size + '" height="' + size + '" viewBox="0 0 ' + total + ' ' + total + '" shape-rendering="crispEdges">' +
            '<rect width="100%" height="100%" fill="#ffffff"/><path fill="#000000" d="' + d + '"/></svg>\n';
    }

    async function generate() {
        var raw = $('qrInput').value;
        var mode = state.mode;
        var result = await buildPayload(mode, raw);
        $('qrNote').textContent = '';
        if (result.empty) { clearOutput(); setStatus('', ''); return; }
        if (result.error === 'private') {
            clearOutput();
            setStatus('error', 'STOP: this is a PRIVATE key. Never turn a private key into a QR code, never print it and never share it. Nothing was generated. Paste your PUBLIC key or its fingerprint instead.');
            return;
        }
        if (result.error) { clearOutput(); setStatus('warn', result.error); return; }

        var payload = result.payload;
        var bytes = utf8Length(payload);
        var ecc = pickEcc(mode, bytes);
        var cap = BYTE_CAPACITY[ecc.level];
        if (bytes > cap) {
            clearOutput();
            var msg = 'Too large for a QR code: ' + bytes + ' bytes, the maximum at error correction ' + ecc.level + ' is ' + cap + ' bytes.';
            if (mode === 'pubkey') msg += ' Use the Fingerprint mode instead, or a smaller Ed25519 key.';
            else if (ecc.level !== 'L') msg += ' Try error correction L (Low).';
            setStatus('error', msg);
            return;
        }
        try {
            qrcode.stringToBytes = qrcode.stringToBytesFuncs['UTF-8'];
            var qr = qrcode(0, ecc.level);
            qr.addData(payload, 'Byte');
            qr.make();
            state.qr = qr;
            state.payload = payload;
        } catch (e) {
            clearOutput();
            setStatus('error', 'Could not create the QR code: ' + (e && e.message ? e.message : e));
            return;
        }
        var dim = drawCanvas();
        var count = state.qr.getModuleCount();
        var version = (count - 17) / 4;
        $('qrPayload').textContent = payload;
        $('qrNote').textContent = result.note || '';
        $('qrStats').innerHTML = '<span><strong>' + bytes + '</strong> / ' + cap + ' bytes</span>' +
            '<span>Version <strong>' + version + '</strong> (' + count + '&times;' + count + ' modules)</span>' +
            '<span>Error correction <strong>' + ecc.level + '</strong>' + (ecc.auto ? ' (auto)' : '') + '</span>' +
            '<span><strong>' + dim + '</strong> px PNG</span>';
        $('qrResult').hidden = false;
        if (mode === 'pubkey' && count > 100) {
            setStatus('warn', 'QR code generated, but it is very dense (' + count + '\u00d7' + count + ' modules). Print it at least 6 cm wide and test the scan before sharing it. The Fingerprint mode is easier to scan.');
        } else if (bytes > 1000) {
            setStatus('warn', 'QR code generated. It is dense, so print it large and test the scan before sharing it.');
        } else {
            setStatus('success', 'QR code generated locally in your browser. Nothing was uploaded.');
        }
    }

    function schedule() {
        clearTimeout(timer);
        timer = setTimeout(generate, 250);
    }

    function setMode(mode) {
        state.mode = mode;
        document.querySelectorAll('.qr-mode-btn').forEach(function (b) {
            var on = b.getAttribute('data-mode') === mode;
            b.classList.toggle('active', on);
            b.setAttribute('aria-selected', on ? 'true' : 'false');
        });
        var m = MODES[mode];
        $('qrInputLabel').textContent = m.label;
        $('qrInput').placeholder = m.placeholder;
        $('qrModeHint').innerHTML = m.hint;
        $('qrUriRow').hidden = mode !== 'fingerprint';
        $('qrFileRow').hidden = !(mode === 'fingerprint' || mode === 'pubkey');
        schedule();
    }

    function fileName(ext) {
        return 'onlinepgp-qr-' + state.mode + '.' + ext;
    }

    function triggerDownload(blob, name) {
        var a = document.createElement('a');
        var url = URL.createObjectURL(blob);
        a.href = url;
        a.download = name;
        document.body.appendChild(a);
        a.click();
        setTimeout(function () { URL.revokeObjectURL(url); a.remove(); }, 1000);
    }

    function downloadPng() {
        if (!state.qr) return;
        $('qrCanvas').toBlob(function (blob) { if (blob) triggerDownload(blob, fileName('png')); }, 'image/png');
    }

    function downloadSvg() {
        if (!state.qr) return;
        triggerDownload(new Blob([buildSvg()], { type: 'image/svg+xml' }), fileName('svg'));
    }

    function copyImage() {
        if (!state.qr) return;
        if (!navigator.clipboard || typeof ClipboardItem === 'undefined') {
            setStatus('warn', 'Your browser does not allow copying images. Use Download PNG instead.');
            return;
        }
        $('qrCanvas').toBlob(function (blob) {
            navigator.clipboard.write([new ClipboardItem({ 'image/png': blob })]).then(function () {
                setStatus('success', 'QR code image copied to your clipboard.');
            }).catch(function () {
                setStatus('warn', 'Copy was blocked by the browser. Use Download PNG instead.');
            });
        }, 'image/png');
    }

    function loadFile(ev) {
        var file = ev.target.files && ev.target.files[0];
        if (!file) return;
        if (file.size > 200000) { setStatus('warn', 'This file is too large to be a public key.'); return; }
        var reader = new FileReader();
        reader.onload = function (e) {
            var text = String(e.target.result || '');
            if (isPrivate(text)) {
                $('qrInput').value = '';
                clearOutput();
                setStatus('error', 'STOP: this file contains a PRIVATE key. It was not loaded and nothing was generated. Load your PUBLIC key file instead.');
                return;
            }
            $('qrInput').value = text;
            generate();
        };
        reader.readAsText(file);
    }

    document.addEventListener('DOMContentLoaded', function () {
        if (!$('qrInput')) return;
        document.querySelectorAll('.qr-mode-btn').forEach(function (b) {
            b.addEventListener('click', function () { setMode(b.getAttribute('data-mode')); });
        });
        $('qrInput').addEventListener('input', schedule);
        $('qrEcc').addEventListener('change', generate);
        $('qrSize').addEventListener('change', function () { if (state.qr) { generate(); } });
        $('qrUseUri').addEventListener('change', generate);
        $('qrGenerate').addEventListener('click', function () {
            if (!$('qrInput').value.trim()) { setStatus('warn', 'Paste a fingerprint, public key, link or text first.'); return; }
            generate();
        });
        $('qrExample').addEventListener('click', function () {
            setMode('fingerprint');
            $('qrInput').value = formatFingerprint(OUR_FINGERPRINT);
            generate();
        });
        $('qrDownloadPng').addEventListener('click', downloadPng);
        $('qrDownloadSvg').addEventListener('click', downloadSvg);
        $('qrCopy').addEventListener('click', copyImage);
        $('qrFile').addEventListener('change', loadFile);
        setMode('fingerprint');
    });
})();
