#!/usr/bin/env node
/*
 * Tests for the Password Leak Checker and the Data Breach Checker.
 *   node scripts/test-leak-checkers.cjs           (offline tests + real API calls)
 *   OFFLINE=1 node scripts/test-leak-checkers.cjs (offline tests only)
 * Covers SHA-1 hashing, Pwned Passwords range parsing (padding lines ignored), the k-anonymity
 * request (only 5 hex characters sent, Add-Padding header), strength hints, email validation and
 * the XposedOrNot breach-analytics summary. With network access it also calls both real APIs:
 * "password123" must be found, a random 40 character password must not; test@example.com (a public
 * example address listed in many breaches) must be found, a random address must not.
 */
'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const P = require(path.join(__dirname, '../onlinepgp/asset/tools/password-leak-checker.js'));
const E = require(path.join(__dirname, '../onlinepgp/asset/tools/data-breach-checker.js'));
const crypto = require('node:crypto');
let passed = 0;
const ok = (name) => { passed++; console.log('ok  ' + name); };

(async () => {
    // SHA-1 known vectors
    assert.equal(await P.sha1Hex('password123'), 'CBFDAC6008F9CAB4083784CBD1874F76618D2A97');
    assert.equal(await P.sha1Hex(''), 'DA39A3EE5E6B4B0D3255BFEF95601890AFD80709');
    assert.equal(await P.sha1Hex('pässwörd 🔐'), crypto.createHash('sha1').update('pässwörd 🔐', 'utf8').digest('hex').toUpperCase());
    ok('SHA-1 hex (ASCII, empty, UTF-8)');

    // Range parsing, padding entries (count 0) ignored, CRLF tolerated
    const body = 'C6008F9CAB4083784CBD1874F76618D2A97:2266677\r\n0018A45C4D1DEF81644B54AB7F969B88D65:0\r\nZZZ:12\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2\n';
    const m = P.parseRange(body);
    assert.equal(m.size, 2);
    assert.equal(P.countFor('CBFDAC6008F9CAB4083784CBD1874F76618D2A97', body), 2266677);
    assert.equal(P.countFor('CBFDA0018A45C4D1DEF81644B54AB7F969B88D65', body), 0);
    ok('range parsing and padding');

    // Only the 5 character prefix is sent, with Add-Padding
    let seenUrl = null, seenHeaders = null;
    const fake = async (url, opts) => { seenUrl = url; seenHeaders = opts.headers; return { ok: true, status: 200, text: async () => body }; };
    const r = await P.checkPassword('password123', fake);
    assert.equal(seenUrl, 'https://api.pwnedpasswords.com/range/CBFDA');
    assert.equal(seenHeaders['Add-Padding'], 'true');
    assert.ok(!seenUrl.includes('password123') && !seenUrl.includes('C6008F9'));
    assert.equal(r.count, 2266677);
    await assert.rejects(P.checkPassword('x', async () => ({ ok: false, status: 503 })), /HTTP 503/);
    ok('k-anonymity request and HTTP errors');

    // Strength hints
    assert.equal(P.strengthHints('password123').label, 'Weak');
    assert.ok(P.strengthHints('qwerty1234').hints.some((h) => /sequence/.test(h)));
    assert.equal(P.strengthHints('vX7#qL!9mZ2@rT5$wK8&').label, 'Strong');
    ok('strength hints');

    // Email validation
    for (const good of ['test@example.com', ' Foo.Bar+tag@Gmail.COM ', 'a.b-c@sub.domain.co.uk']) assert.ok(E.isValidEmail(good), good);
    for (const bad of ['', 'a@b', 'no-at.example.com', 'a..b@example.com', 'a@b.c', 'a b@example.com', 'x@-bad.com']) assert.ok(!E.isValidEmail(bad), bad);
    assert.equal(E.normalizeEmail('  Foo@Example.COM '), 'foo@example.com');
    await assert.rejects(E.checkEmail('nope'), (e) => e.code === 'invalid');
    ok('email validation');

    // Summary from a breach-analytics shaped response
    const sample = {
        BreachMetrics: { risk: [{ risk_label: 'High', risk_score: 70 }] },
        BreachesSummary: { site: 'Old;New' },
        ExposedBreaches: { breaches_details: [
            { breach: 'Old', xposed_date: '2012', xposed_records: 1000, xposed_data: 'Email addresses;Passwords', password_risk: 'easytocrack', details: 'x', verified: 'Yes' },
            { breach: 'New', xposed_date: '2024', xposed_records: 5, xposed_data: 'Email addresses;Names;', password_risk: 'unknown', details: '<b>y</b>', verified: 'No' },
        ] },
        PastesSummary: { cnt: 2 },
    };
    const s = E.summarize(sample);
    assert.equal(s.found, true);
    assert.deepEqual(s.breaches.map((b) => b.name), ['New', 'Old']);
    assert.equal(s.passwordsExposed, true);
    assert.equal(s.riskLabel, 'High');
    assert.equal(s.pastes, 2);
    assert.deepEqual(s.dataTypes[0], { name: 'Email addresses', count: 2 });
    const none = E.summarize({ BreachMetrics: null, BreachesSummary: { site: '' }, ExposedBreaches: null, PastesSummary: { cnt: 0 } });
    assert.equal(none.found, false);
    assert.equal(E.summarize(null).found, false);
    // Status handling
    assert.equal((await E.checkEmail('a@example.com', async () => ({ status: 404, ok: false }))).found, false);
    await assert.rejects(E.checkEmail('a@example.com', async () => ({ status: 429, ok: false })), (e) => e.code === 'rate');
    await assert.rejects(E.checkEmail('a@example.com', async () => ({ status: 502, ok: false })), (e) => e.code === 'http');
    let url = null;
    await E.checkEmail('Foo+x@Example.com', async (u) => { url = u; return { status: 404, ok: false }; });
    assert.equal(url, 'https://api.xposedornot.com/v1/breach-analytics?email=foo%2Bx%40example.com');
    ok('breach summary, 404, 429, 5xx, URL encoding');

    if (process.env.OFFLINE) { console.log(`\n${passed} test groups passed (offline)`); return; }

    // Real network calls
    const leaked = await P.checkPassword('password123');
    assert.ok(leaked.count > 100000, 'password123 should be widely leaked, got ' + leaked.count);
    const random = crypto.randomBytes(30).toString('base64');
    const fresh = await P.checkPassword(random);
    assert.equal(fresh.count, 0);
    ok(`real Pwned Passwords API (password123 seen ${leaked.count} times, random password 0)`);

    const known = await E.checkEmail('test@example.com');
    assert.ok(known.found && known.breaches.length > 10, 'test@example.com should be in breaches');
    assert.ok(known.breaches.every((b) => typeof b.name === 'string' && b.name.length > 0));
    await new Promise((r) => setTimeout(r, 1200));
    const unknown = await E.checkEmail('opgp-' + crypto.randomBytes(8).toString('hex') + '@example.org');
    assert.equal(unknown.found, false);
    ok(`real XposedOrNot API (test@example.com in ${known.breaches.length} breaches, random address in 0)`);
    console.log(`\n${passed} test groups passed`);
})().catch((e) => { console.error('FAIL', e); process.exit(1); });
