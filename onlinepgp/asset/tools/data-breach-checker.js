/* Data Breach Checker (email) for onlinepgp.com
 * Looks up an email address in the free XposedOrNot breach database
 * (https://xposedornot.com, no API key). Unlike our password checker, the email
 * address itself IS sent to XposedOrNot, from your browser, over HTTPS. OnlinePGP
 * has no server in the middle and stores nothing. Free tier limits per IP:
 * 2 requests per second, 25 per hour, 100 per day.
 */
(function (root) {
    'use strict';
    var API = 'https://api.xposedornot.com/v1/breach-analytics?email=';

    function normalizeEmail(v) { return String(v || '').trim().toLowerCase(); }
    function isValidEmail(v) {
        var e = normalizeEmail(v);
        if (e.length < 6 || e.length > 254) return false;
        return /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(e)
            && !/\.\./.test(e) && /\.[a-z]{2,}$/.test(e);
    }

    var RISK_TEXT = {
        plaintext: 'Password stored in plain text',
        easytocrack: 'Password stored with a weak hash (easy to crack)',
        hardtocrack: 'Password stored with a strong hash (hard to crack)',
        unknown: 'Password storage unknown'
    };

    /* Turn the breach-analytics JSON into a simple summary. */
    function summarize(json) {
        var out = { found: false, breaches: [], riskLabel: null, riskScore: null, pastes: 0, passwordsExposed: false, dataTypes: [] };
        if (!json || typeof json !== 'object') return out;
        var list = json.ExposedBreaches && Array.isArray(json.ExposedBreaches.breaches_details) ? json.ExposedBreaches.breaches_details : [];
        var types = new Map();
        out.breaches = list.map(function (b) {
            var data = String(b.xposed_data || '').split(';').map(function (s) { return s.trim(); }).filter(Boolean);
            data.forEach(function (d) { types.set(d, (types.get(d) || 0) + 1); });
            var pr = String(b.password_risk || 'unknown').toLowerCase();
            if (data.some(function (d) { return /password/i.test(d); })) out.passwordsExposed = true;
            return {
                name: String(b.breach || 'Unknown'),
                domain: String(b.domain || ''),
                year: String(b.xposed_date || ''),
                records: Number(b.xposed_records) || 0,
                industry: String(b.industry || ''),
                details: String(b.details || ''),
                data: data,
                passwordRisk: RISK_TEXT[pr] ? pr : 'unknown',
                verified: String(b.verified || '') === 'Yes'
            };
        });
        out.breaches.sort(function (a, b) { return (parseInt(b.year, 10) || 0) - (parseInt(a.year, 10) || 0) || b.records - a.records; });
        out.found = out.breaches.length > 0;
        if (!out.found && json.BreachesSummary && json.BreachesSummary.site) {
            out.breaches = String(json.BreachesSummary.site).split(';').filter(Boolean).map(function (n) { return { name: n, domain: '', year: '', records: 0, industry: '', details: '', data: [], passwordRisk: 'unknown', verified: false }; });
            out.found = out.breaches.length > 0;
        }
        var m = json.BreachMetrics;
        if (m && Array.isArray(m.risk) && m.risk[0]) { out.riskLabel = m.risk[0].risk_label || null; out.riskScore = m.risk[0].risk_score; }
        if (json.PastesSummary && json.PastesSummary.cnt) out.pastes = Number(json.PastesSummary.cnt) || 0;
        out.dataTypes = Array.from(types.entries()).sort(function (a, b) { return b[1] - a[1]; }).map(function (e) { return { name: e[0], count: e[1] }; });
        return out;
    }

    function checkEmail(email, fetchImpl) {
        var f = fetchImpl || (root.fetch && root.fetch.bind(root));
        var e = normalizeEmail(email);
        if (!isValidEmail(e)) return Promise.reject(Object.assign(new Error('invalid'), { code: 'invalid' }));
        return f(API + encodeURIComponent(e), { cache: 'no-store', referrerPolicy: 'no-referrer', credentials: 'omit' }).then(function (res) {
            if (res.status === 404) return summarize(null);
            if (res.status === 429) throw Object.assign(new Error('rate'), { code: 'rate' });
            if (!res.ok) throw Object.assign(new Error('HTTP ' + res.status), { code: 'http', status: res.status });
            return res.json().then(summarize);
        });
    }

    var Core = { API: API, normalizeEmail: normalizeEmail, isValidEmail: isValidEmail, summarize: summarize, checkEmail: checkEmail, RISK_TEXT: RISK_TEXT };
    if (typeof module !== 'undefined' && module.exports) { module.exports = Core; return; }
    root.DataBreachChecker = Core;

    function fmt(n) { try { return n.toLocaleString('en-US'); } catch (e) { return String(n); } }
    function el(tag, cls, text) { var x = document.createElement(tag); if (cls) x.className = cls; if (text != null) x.textContent = text; return x; }

    function init() {
        var form = document.getElementById('breachForm');
        if (!form) return;
        var input = document.getElementById('breachEmail');
        var btn = document.getElementById('breachBtn');
        var out = document.getElementById('breachResult');
        var status = document.getElementById('breachStatus');
        var busy = false, last = 0;

        form.addEventListener('submit', function (ev) {
            ev.preventDefault();
            if (busy) return;
            out.textContent = '';
            out.hidden = true;
            var email = normalizeEmail(input.value);
            if (!isValidEmail(email)) { status.textContent = 'This does not look like a valid email address. Check it and try again.'; input.focus(); return; }
            var wait = 1200 - (Date.now() - last);
            if (wait > 0) { status.textContent = 'Please wait a second between checks.'; return; }
            last = Date.now();
            busy = true;
            btn.disabled = true;
            btn.textContent = 'CHECKING...';
            status.textContent = 'Asking XposedOrNot...';
            checkEmail(email).then(function (r) { status.textContent = ''; render(email, r); })
                .catch(function (err) {
                    status.textContent = '';
                    var box = el('div', 'leak-result leak-error');
                    box.appendChild(el('p', 'leak-result-title', err.code === 'rate' ? 'Free limit reached for now' : 'The check could not be completed'));
                    box.appendChild(el('p', null, err.code === 'rate'
                        ? 'XposedOrNot allows about 25 free checks per hour and 100 per day from the same connection. Please try again later.'
                        : 'XposedOrNot could not be reached or returned an error. Check your connection and try again in a moment.'));
                    out.appendChild(box);
                    out.hidden = false;
                })
                .then(function () { busy = false; btn.disabled = false; btn.textContent = 'CHECK EMAIL'; });
        });

        function render(email, r) {
            var box = el('div', 'leak-result ' + (r.found ? 'leak-bad' : 'leak-good'));
            box.setAttribute('data-count', String(r.breaches.length));
            if (!r.found) {
                box.appendChild(el('p', 'leak-result-title', 'Good news: no known breach found'));
                box.appendChild(el('p', null, 'This email address does not appear in the breaches known to XposedOrNot. New leaks are added often, and no database knows every breach, so keep good habits anyway.'));
            } else {
                box.appendChild(el('p', 'leak-result-title', 'This email appears in ' + r.breaches.length + (r.breaches.length === 1 ? ' data breach' : ' data breaches')));
                var meta = [];
                if (r.riskLabel) meta.push('Risk level: ' + r.riskLabel);
                if (r.pastes) meta.push('Pastes: ' + r.pastes);
                if (meta.length) box.appendChild(el('p', 'leak-result-count', meta.join('. ') + '.'));
                if (r.dataTypes.length) {
                    var p = el('p', 'breach-types-title', 'Data exposed across these breaches:');
                    box.appendChild(p);
                    var tl = el('ul', 'breach-types');
                    r.dataTypes.slice(0, 12).forEach(function (t) { tl.appendChild(el('li', null, t.name + ' (' + t.count + ')')); });
                    box.appendChild(tl);
                }
                var next = el('p', 'leak-next');
                next.appendChild(document.createTextNode(r.passwordsExposed
                    ? 'What to do now: passwords were exposed in at least one breach. Change the password of each account listed below and of any account where you reused it. Use a unique password for each site ('
                    : 'What to do now: change the password of each account listed below, and of any account where you reused it ('));
                var a = el('a', null, 'generate one here');
                a.href = '/tools/password-generator/';
                next.appendChild(a);
                next.appendChild(document.createTextNode('), turn on two-factor authentication (2FA), and watch out for phishing emails that mention these services.'));
                box.appendChild(next);
                var list = el('ol', 'breach-list');
                r.breaches.forEach(function (b) {
                    var li = el('li', 'breach-item');
                    var head = el('div', 'breach-item-head');
                    head.appendChild(el('strong', null, b.name));
                    var bits = [];
                    if (b.year) bits.push(b.year);
                    if (b.records) bits.push(fmt(b.records) + ' accounts');
                    if (bits.length) head.appendChild(el('span', 'breach-item-meta', bits.join(' · ')));
                    li.appendChild(head);
                    if (b.data.length) li.appendChild(el('p', 'breach-item-data', 'Exposed: ' + b.data.join(', ')));
                    if (b.data.some(function (d) { return /password/i.test(d); })) li.appendChild(el('p', 'breach-item-risk risk-' + b.passwordRisk, RISK_TEXT[b.passwordRisk]));
                    if (b.details) {
                        var d = el('details', 'breach-item-details');
                        d.appendChild(el('summary', null, 'What happened'));
                        d.appendChild(el('p', null, b.details));
                        li.appendChild(d);
                    }
                    list.appendChild(li);
                });
                box.appendChild(list);
            }
            var credit = el('p', 'leak-sent');
            credit.appendChild(document.createTextNode('Breach data provided by '));
            var x = el('a', null, 'XposedOrNot');
            x.href = 'https://xposedornot.com/';
            x.target = '_blank';
            x.rel = 'noopener';
            credit.appendChild(x);
            credit.appendChild(document.createTextNode(', a free and open source breach database.'));
            box.appendChild(credit);
            out.appendChild(box);
            out.hidden = false;
            if (out.scrollIntoView) out.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
        }
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})(typeof window !== 'undefined' ? window : globalThis);
