/* Password Leak Checker for onlinepgp.com
 * Checks a password against the Have I Been Pwned "Pwned Passwords" list with k-anonymity:
 * the password is hashed with SHA-1 in the browser and only the first 5 hex characters of the
 * hash are sent to https://api.pwnedpasswords.com/range/{prefix}. The full hash and the password
 * never leave the device. The match is done locally. Responses are padded (Add-Padding: true)
 * so the size of the answer does not leak anything either.
 */
(function (root) {
    'use strict';
    var API = 'https://api.pwnedpasswords.com/range/';

    function toHex(buf) {
        var b = new Uint8Array(buf), s = '';
        for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
        return s.toUpperCase();
    }

    function sha1Hex(text) {
        var c = (root.crypto && root.crypto.subtle) ? root.crypto : null;
        if (!c) return Promise.reject(new Error('Web Crypto is not available in this browser.'));
        return c.subtle.digest('SHA-1', new TextEncoder().encode(text)).then(toHex);
    }

    /* Parse the range response ("SUFFIX:COUNT" per line). Padding lines have a count of 0. */
    function parseRange(body) {
        var map = new Map();
        String(body || '').split(/\r?\n/).forEach(function (line) {
            var i = line.indexOf(':');
            if (i < 1) return;
            var suffix = line.slice(0, i).trim().toUpperCase();
            var count = parseInt(line.slice(i + 1).trim(), 10);
            if (/^[0-9A-F]{35}$/.test(suffix) && count > 0) map.set(suffix, count);
        });
        return map;
    }

    function countFor(hash, body) {
        var m = parseRange(body);
        return m.get(hash.slice(5)) || 0;
    }

    function checkPassword(password, fetchImpl) {
        var f = fetchImpl || (root.fetch && root.fetch.bind(root));
        return sha1Hex(password).then(function (hash) {
            var prefix = hash.slice(0, 5);
            return f(API + prefix, { headers: { 'Add-Padding': 'true' }, cache: 'no-store', referrerPolicy: 'no-referrer' })
                .then(function (res) {
                    if (!res.ok) { var e = new Error('HTTP ' + res.status); e.status = res.status; throw e; }
                    return res.text();
                })
                .then(function (body) { return { hash: hash, prefix: prefix, count: countFor(hash, body) }; });
        });
    }

    var COMMON = ['password', 'passw0rd', 'qwerty', 'azerty', '123456', '12345678', 'abc123', 'letmein', 'welcome', 'admin', 'iloveyou', 'monkey', 'dragon', 'football', 'baseball', 'sunshine', 'princess', 'master', 'login', 'starwars', '111111', '000000'];

    /* Plain-language strength hints. Not a guarantee: a password can look strong and still be leaked. */
    function strengthHints(pw) {
        var hints = [];
        var len = [...pw].length;
        var sets = 0;
        if (/[a-z]/.test(pw)) sets++;
        if (/[A-Z]/.test(pw)) sets++;
        if (/[0-9]/.test(pw)) sets++;
        if (/[^A-Za-z0-9]/.test(pw)) sets++;
        var lower = pw.toLowerCase();
        if (len < 12) hints.push('It is short (' + len + ' characters). Aim for at least 14, or a passphrase of at least 7 random words from the 560-word list of the password generator (about 64 bits), or 8 to 9 words for a PGP key.');
        if (sets < 3 && len < 20) hints.push('It uses few kinds of characters. Mixing lowercase, uppercase, digits and symbols, or simply making it longer, helps.');
        if (/(.)\1{2,}/.test(pw)) hints.push('It repeats the same character several times in a row.');
        if (/(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|qwer|wert|asdf|azer|zxcv)/i.test(pw)) hints.push('It contains a keyboard or number sequence that attackers try first.');
        if (/(19|20)\d{2}/.test(pw)) hints.push('It contains something that looks like a year. Birth years and dates are easy to guess.');
        for (var i = 0; i < COMMON.length; i++) {
            if (lower.indexOf(COMMON[i]) !== -1) { hints.push('It contains a very common word or pattern ("' + COMMON[i] + '").'); break; }
        }
        var score = 0;
        if (len >= 8) score++;
        if (len >= 12) score++;
        if (len >= 16) score++;
        if (sets >= 3) score++;
        if (hints.length === 0 && len >= 14) score++;
        var label = score >= 5 ? 'Strong' : score >= 3 ? 'Fair' : 'Weak';
        return { label: label, score: Math.min(score, 5), hints: hints };
    }

    var Core = { sha1Hex: sha1Hex, parseRange: parseRange, countFor: countFor, checkPassword: checkPassword, strengthHints: strengthHints, API: API };
    if (typeof module !== 'undefined' && module.exports) { module.exports = Core; return; }
    root.PasswordLeakChecker = Core;

    function fmt(n) { try { return n.toLocaleString('en-US'); } catch (e) { return String(n); } }
    function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }

    function init() {
        var form = document.getElementById('pwLeakForm');
        if (!form) return;
        var input = document.getElementById('pwLeakInput');
        var toggle = document.getElementById('pwLeakShow');
        var btn = document.getElementById('pwLeakBtn');
        var out = document.getElementById('pwLeakResult');
        var status = document.getElementById('pwLeakStatus');
        var busy = false;

        toggle.addEventListener('click', function () {
            var show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            toggle.setAttribute('aria-pressed', show ? 'true' : 'false');
            toggle.textContent = show ? 'Hide' : 'Show';
        });
        input.addEventListener('input', function () { out.hidden = true; out.textContent = ''; status.textContent = ''; });

        form.addEventListener('submit', function (e) {
            e.preventDefault();
            if (busy) return;
            var pw = input.value;
            out.textContent = '';
            out.hidden = true;
            if (!pw) { status.textContent = 'Type a password first.'; return; }
            busy = true;
            btn.disabled = true;
            btn.textContent = 'CHECKING...';
            status.textContent = 'Hashing locally and asking for the hash range...';
            checkPassword(pw).then(function (r) {
                status.textContent = '';
                render(r, strengthHints(pw));
            }).catch(function (err) {
                status.textContent = '';
                var box = el('div', 'leak-result leak-error');
                box.appendChild(el('p', 'leak-result-title', 'The check could not be completed'));
                box.appendChild(el('p', null, (err && err.status === 429) ? 'Too many checks in a short time. Wait a few seconds and try again.' : 'The Pwned Passwords service could not be reached. Check your connection and try again. Your password was not sent anywhere.'));
                out.appendChild(box);
                out.hidden = false;
            }).then(function () {
                busy = false;
                btn.disabled = false;
                btn.textContent = 'CHECK PASSWORD';
            });
        });

        function render(r, s) {
            var leaked = r.count > 0;
            var box = el('div', 'leak-result ' + (leaked ? 'leak-bad' : 'leak-good'));
            box.setAttribute('data-count', String(r.count));
            box.appendChild(el('p', 'leak-result-title', leaked ? 'This password has been leaked' : 'Good news: not found in known leaks'));
            box.appendChild(el('p', 'leak-result-count', leaked
                ? 'It appears ' + fmt(r.count) + (r.count === 1 ? ' time' : ' times') + ' in data breaches. Attackers try leaked passwords first, so do not use it anywhere.'
                : 'It does not appear in the Pwned Passwords list of leaked passwords. That is a good sign, but it does not prove the password is strong.'));
            var st = el('p', 'leak-strength');
            st.appendChild(document.createTextNode('Strength estimate: '));
            st.appendChild(el('strong', 'leak-strength-' + s.label.toLowerCase(), s.label));
            box.appendChild(st);
            if (s.hints.length) {
                var ul = el('ul', 'leak-hints');
                s.hints.forEach(function (h) { ul.appendChild(el('li', null, h)); });
                box.appendChild(ul);
            }
            var next = el('p', 'leak-next');
            if (leaked) {
                next.appendChild(document.createTextNode('What to do now: change this password on every account that uses it, starting with your email. Use a new, unique one from our '));
            } else {
                next.appendChild(document.createTextNode('Tip: use a different password for every account. Our '));
            }
            var a = el('a', null, 'password generator');
            a.href = '/tools/password-generator/';
            next.appendChild(a);
            next.appendChild(document.createTextNode(leaked ? ' can create one, and turn on two-factor authentication (2FA).' : ' can create long random ones.'));
            box.appendChild(next);
            var sent = el('p', 'leak-sent');
            sent.appendChild(document.createTextNode('Only these 5 characters of the SHA-1 hash were sent: '));
            sent.appendChild(el('code', null, r.prefix));
            box.appendChild(sent);
            out.appendChild(box);
            out.hidden = false;
            if (out.scrollIntoView) out.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
        }
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})(typeof window !== 'undefined' ? window : globalThis);
