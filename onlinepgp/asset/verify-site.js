/*
 * Verify this site: compares the live files of onlinepgp.com with the hashes
 * published on the page and with the GitHub source, entirely in the browser.
 */
(function () {
    'use strict';
    var RAW_BASE = 'https://raw.githubusercontent.com/Seka35/onlinePGP/main/onlinepgp';

    function hex(buf) {
        return Array.prototype.map.call(new Uint8Array(buf), function (b) {
            return ('0' + b.toString(16)).slice(-2);
        }).join('');
    }

    function sha256Of(url) {
        return fetch(url, { cache: 'no-store', credentials: 'omit' }).then(function (res) {
            if (!res.ok) throw new Error('HTTP ' + res.status);
            return res.arrayBuffer();
        }).then(function (buf) {
            return crypto.subtle.digest('SHA-256', buf);
        }).then(hex);
    }

    function setStatus(el, cls, text, title) {
        el.className = 'verify-status ' + cls;
        el.textContent = text;
        if (title) el.title = title; else el.removeAttribute('title');
    }

    function init() {
        var btn = document.getElementById('verify-live-btn');
        var summary = document.getElementById('verify-live-summary');
        var dataEl = document.getElementById('published-hashes-data');
        if (!btn || !dataEl) return;
        var files;
        try { files = JSON.parse(dataEl.textContent); } catch (e) { files = []; }
        if (!files.length) {
            btn.disabled = true;
            summary.textContent = 'The list of published hashes could not be read.';
            return;
        }
        if (!window.crypto || !crypto.subtle) {
            btn.disabled = true;
            summary.textContent = 'Your browser does not expose the Web Crypto API on this connection.';
            return;
        }

        btn.addEventListener('click', function () {
            btn.disabled = true;
            summary.textContent = 'Checking ' + files.length + ' files...';
            var stamp = Date.now();
            var ok = 0, warn = 0, bad = 0;
            var jobs = files.map(function (f) {
                var el = document.querySelector('.verify-status[data-path="' + f.path + '"]');
                if (el) setStatus(el, '', 'Checking...');
                var live = sha256Of(f.path + '?verify=' + stamp).catch(function (e) { return 'error: ' + e.message; });
                var gh = sha256Of(RAW_BASE + f.path).catch(function (e) { return 'error: ' + e.message; });
                return Promise.all([live, gh]).then(function (r) {
                    var liveOk = r[0] === f.sha256;
                    var ghOk = r[1] === f.sha256;
                    if (!el) return;
                    if (liveOk && ghOk) {
                        ok++; setStatus(el, 'is-ok', 'Match: live = GitHub');
                    } else if (liveOk) {
                        warn++; setStatus(el, 'is-warn', 'Live OK, GitHub differs', 'GitHub: ' + r[1]);
                    } else {
                        bad++; setStatus(el, 'is-bad', 'Live file differs', 'Live: ' + r[0]);
                    }
                });
            });
            Promise.all(jobs).then(function () {
                btn.disabled = false;
                btn.textContent = 'Check again';
                if (bad) {
                    summary.textContent = bad + ' of ' + files.length + ' live files do not match the published hashes. Reload without cache, then contact us if it persists.';
                } else if (warn) {
                    summary.textContent = 'All live files match this page. ' + warn + ' differ from the current GitHub main branch, which usually means a newer commit is waiting to be deployed.';
                } else {
                    summary.textContent = 'All ' + ok + ' live files match the published hashes and the GitHub source.';
                }
            });
        });
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
})();
