#!/usr/bin/env node
/**
 * Recompute integrity data for onlinepgp.com.
 *
 *   node scripts/build-integrity.mjs           Rewrite files in place
 *   node scripts/build-integrity.mjs --check   Exit 1 if any file is out of date (used before deploy)
 *   node scripts/build-integrity.mjs --live [https://onlinepgp.com]
 *                                              Compare the live site with the published hashes
 *
 * What it does:
 * 0. Keeps scripts/asset-version-lock.json (content SRI + ?v= version) for
 *    every versioned /asset file. If a file's content changes and its ?v=
 *    query does not, the write run bumps that query (and the matching
 *    constants in scripts/veille/generate.mjs) so a CDN cannot keep serving
 *    the old bytes under the same URL. --check fails until the bump is applied.
 * 1. Adds integrity="sha384-..." crossorigin="anonymous" to every same-origin
 *    <script src> and <link rel="stylesheet"> in every HTML page (and the
 *    Security Watch template).
 * 2. Regenerates the precache list and CACHE_VERSION in onlinepgp/sw.js.
 * 3. Regenerates the published SHA-256 / SRI table on /verify-this-site/ and
 *    /verify-this-site/hashes.json.
 * Run it after ANY change to a JS/CSS asset, an icon, or a tool page.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { applySri } from './lib/sri.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const SITE = path.join(ROOT, 'onlinepgp');
const LOCK_PATH = path.join(ROOT, 'scripts/asset-version-lock.json');
const GENERATE_PATH = path.join(ROOT, 'scripts/veille/generate.mjs');
const args = process.argv.slice(2);
const CHECK = args.includes('--check');
const LIVE = args.includes('--live');

const SKIP_HTML = new Set(['googlede4d017be5701503.html']);

// HTML pages saved for offline use (the app shell and every client-side tool).
const OFFLINE_PAGES = [
    '/', '/encrypt/', '/decrypt/', '/sign/', '/verify/', '/pgp-key-generator/', '/tools/',
    '/offline.html', '/verify-this-site/', '/demo/how-it-works.html',
];

// generate.mjs constants that feed ?v= on newly generated pages.
const GENERATOR_CONSTANTS = {
    STYLE_ASSET_VERSION: ['/asset/styles.css', '/asset/file-dropzone.js', '/asset/pwa.js'],
    SCRIPT_ASSET_VERSION: ['/asset/script.js'],
    NEWSLETTER_ASSET_VERSION: ['/asset/newsletter.js'],
};

const VERSION_REF_RE = /\/asset\/[A-Za-z0-9._/-]+\?v=(?:[A-Za-z0-9._-]+|\$\{[A-Z_]+\})/g;

function walk(dir, out = []) {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, e.name);
        if (e.isDirectory()) walk(p, out);
        else out.push(p);
    }
    return out;
}
const rel = (p) => '/' + path.relative(SITE, p).split(path.sep).join('/');
const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const sri384 = (buf) => 'sha384-' + crypto.createHash('sha384').update(buf).digest('base64');

function pageFile(urlPath) {
    if (urlPath.endsWith('/')) return path.join(SITE, urlPath, 'index.html');
    return path.join(SITE, urlPath);
}

const changes = new Map(); // abs path -> new content
function stage(file, content) {
    const cur = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : null;
    if (cur !== content) changes.set(file, content);
}
const readStaged = (file) => (changes.has(file) ? changes.get(file) : fs.readFileSync(file, 'utf8'));

if (LIVE) {
    await liveCheck(args[args.indexOf('--live') + 1] || 'https://onlinepgp.com');
    process.exit(process.exitCode || 0);
}

function todayStamp() {
    const n = new Date();
    return `${n.getFullYear()}${String(n.getMonth() + 1).padStart(2, '0')}${String(n.getDate()).padStart(2, '0')}`;
}

// Next free version for today, always strictly higher than the previous one of the same asset:
// an older suffix (a, b...) may no longer appear anywhere but can still sit in browser and CDN caches.
function nextCacheVersion(used, previous) {
    const ymd = todayStamp();
    for (let i = 0; i < 26; i++) {
        const v = ymd + String.fromCharCode(97 + i);
        if (used.has(v)) continue;
        if (previous && /^\d{8}[a-z]$/.test(previous) && v <= previous) continue;
        return v;
    }
    throw new Error(`Ran out of cache-busting suffixes for ${ymd} (a-z already used)`);
}

function collectRefs(text) {
    const refs = [];
    for (const m of text.matchAll(VERSION_REF_RE)) {
        const full = m[0];
        const q = full.indexOf('?v=');
        refs.push({
            urlPath: full.slice(0, q),
            version: full.slice(q + 3),
        });
    }
    return refs;
}

function versionScanFiles() {
    const files = walk(SITE).filter((f) => /\.(html|js)$/.test(f) && !SKIP_HTML.has(path.basename(f)));
    files.push(GENERATE_PATH);
    return [...new Set(files)];
}

// 0. Cache-busting versions
const lock = fs.existsSync(LOCK_PATH) ? JSON.parse(fs.readFileSync(LOCK_PATH, 'utf8')) : {};
const scanFiles = versionScanFiles();
const usedVersions = new Set();
const literalsByPath = new Map();
for (const f of scanFiles) {
    for (const ref of collectRefs(fs.readFileSync(f, 'utf8'))) {
        if (ref.version.startsWith('${')) continue;
        usedVersions.add(ref.version);
        if (!literalsByPath.has(ref.urlPath)) literalsByPath.set(ref.urlPath, new Map());
        const byVer = literalsByPath.get(ref.urlPath);
        if (!byVer.has(ref.version)) byVer.set(ref.version, []);
        byVer.get(ref.version).push(f);
    }
}

const bumps = [];
for (const [urlPath, byVer] of literalsByPath) {
    const file = path.join(SITE, urlPath.replace(/^\//, ''));
    if (!fs.existsSync(file)) continue;
    const sri = sri384(fs.readFileSync(file));
    const prev = lock[urlPath];
    if (!prev || prev.sri === sri) continue;
    if (![...byVer.keys()].includes(prev.version)) continue;
    const to = nextCacheVersion(usedVersions, prev.version);
    usedVersions.add(to);
    bumps.push({ urlPath, from: prev.version, to });
}

if (bumps.length) {
    for (const f of scanFiles) {
        let text = readStaged(f);
        const original = text;
        for (const b of bumps) {
            text = text.split(`${b.urlPath}?v=${b.from}`).join(`${b.urlPath}?v=${b.to}`);
        }
        if (path.resolve(f) === path.resolve(GENERATE_PATH)) {
            for (const [constName, paths] of Object.entries(GENERATOR_CONSTANTS)) {
                const bump = bumps.find((b) => paths.includes(b.urlPath));
                if (bump) {
                    text = text.replace(new RegExp(`(const ${constName} = ')[^']+(')`), `$1${bump.to}$2`);
                }
            }
        }
        if (text !== original) stage(f, text);
    }
}

// 1. SRI on every HTML page
const toolPages = fs.readdirSync(path.join(SITE, 'tools'), { withFileTypes: true })
    .filter((d) => d.isDirectory()).map((d) => `/tools/${d.name}/`).sort();
const htmlFiles = walk(SITE).filter((f) => f.endsWith('.html') && !SKIP_HTML.has(path.basename(f)));
for (const f of htmlFiles) stage(f, applySri(readStaged(f), SITE));

// 2. Service worker precache list
const pages = [...OFFLINE_PAGES, ...toolPages];
const assetUrls = new Set(['/manifest.webmanifest', '/static/favicon.png', '/static/logo.webp',
    '/static/icons/icon-192.png', '/static/icons/icon-512.png', '/static/icons/maskable-192.png', '/static/icons/maskable-512.png']);
for (const page of pages) {
    const file = pageFile(page);
    if (!fs.existsSync(file)) continue;
    const html = readStaged(file);
    for (const m of html.matchAll(/<script\b[^>]*\ssrc="(\/(?!\/)[^"]+)"/g)) assetUrls.add(m[1]);
    for (const m of html.matchAll(/<link\b[^>]*rel="stylesheet"[^>]*>/g)) {
        const h = m[0].match(/\shref="(\/(?!\/)[^"]+)"/); if (h) assetUrls.add(h[1]);
    }
    for (const m of html.matchAll(/<img\b[^>]*\ssrc="(\/static\/[^"]+)"/g)) assetUrls.add(m[1]);
}
const assets = [...assetUrls].filter((u) => fs.existsSync(path.join(SITE, u.split('?')[0]))).sort();
const genSrc = readStaged(GENERATE_PATH);
const styleVersion = (genSrc.match(/STYLE_ASSET_VERSION = '([^']+)'/) || [])[1] || 'dev';
const contentHash = crypto.createHash('sha256');
for (const u of assets) contentHash.update(u).update(fs.readFileSync(path.join(SITE, u.split('?')[0])));
for (const p of pages) contentHash.update(p);
const cacheVersion = `${styleVersion}-${contentHash.digest('hex').slice(0, 10)}`;
const swFile = path.join(SITE, 'sw.js');
const swBlock = `// PRECACHE:START\nconst CACHE_VERSION = '${cacheVersion}';\nconst PRECACHE_URLS = ${JSON.stringify([...pages, ...assets], null, 4)};\n// PRECACHE:END`;
stage(swFile, readStaged(swFile).replace(/\/\/ PRECACHE:START[\s\S]*?\/\/ PRECACHE:END/, swBlock));

// 3. Published hashes for /verify-this-site/
const published = [];
const hashTargets = walk(path.join(SITE, 'asset')).filter((f) => /\.(js|css)$/.test(f)).map(rel).sort();
hashTargets.push('/sw.js', '/manifest.webmanifest', '/.well-known/security.txt', '/pgp-key.asc');
for (const u of hashTargets) {
    const file = path.join(SITE, u);
    if (!fs.existsSync(file)) continue;
    const buf = changes.has(file) ? Buffer.from(changes.get(file)) : fs.readFileSync(file);
    published.push({ path: u, bytes: buf.length, sha256: sha256(buf), sri: sri384(buf) });
}
const hashesJson = JSON.stringify({ site: 'https://onlinepgp.com', source: 'https://github.com/Seka35/onlinePGP', files: published }, null, 2) + '\n';
stage(path.join(SITE, 'verify-this-site', 'hashes.json'), hashesJson);
const verifyPage = path.join(SITE, 'verify-this-site', 'index.html');
if (fs.existsSync(verifyPage)) {
    const rows = published.map((f) => `                            <tr role="row">
                                <th scope="row" role="rowheader"><code>${f.path}</code></th>
                                <td data-label="Size" role="cell">${f.bytes.toLocaleString('en-US')} bytes</td>
                                <td data-label="SHA-256" role="cell"><span class="hash">${f.sha256}</span></td>
                                <td data-label="SRI (sha384)" role="cell"><span class="hash">${f.sri}</span></td>
                                <td data-label="Live check" role="cell"><span class="verify-status" data-path="${f.path}">Not checked</span></td>
                            </tr>`).join('\n');
    let html = readStaged(verifyPage);
    html = html.replace(/<!-- HASH-ROWS:START -->[\s\S]*?<!-- HASH-ROWS:END -->/, `<!-- HASH-ROWS:START -->\n${rows}\n                            <!-- HASH-ROWS:END -->`);
    html = html.replace(/<script type="application\/json" id="published-hashes-data">[\s\S]*?<\/script>/,
        `<script type="application/json" id="published-hashes-data">${JSON.stringify(published)}</script>`);
    stage(verifyPage, html);
}

// 4. Version lockfile (after bumps and SRI, so it records the published state)
const finalVersions = new Map();
for (const [urlPath, byVer] of literalsByPath) {
    const bump = bumps.find((b) => b.urlPath === urlPath);
    if (bump) finalVersions.set(urlPath, bump.to);
    else if (byVer.size === 1) finalVersions.set(urlPath, [...byVer.keys()][0]);
    else {
        const versions = [...byVer.keys()].sort();
        console.error(`[FAIL] ${urlPath} is referenced with several ?v= values: ${versions.join(', ')}`);
        process.exit(1);
    }
}
const newLock = {};
for (const urlPath of [...finalVersions.keys()].sort()) {
    const file = path.join(SITE, urlPath.replace(/^\//, ''));
    if (!fs.existsSync(file)) continue;
    newLock[urlPath] = { version: finalVersions.get(urlPath), sri: sri384(fs.readFileSync(file)) };
}
stage(LOCK_PATH, JSON.stringify(newLock, null, 2) + '\n');

if (CHECK) {
    if (changes.size) {
        console.error('[FAIL] Integrity data is out of date. Run: node scripts/build-integrity.mjs');
        if (bumps.length) {
            console.error('Asset content changed without a new ?v= cache-busting version:');
            for (const b of bumps) console.error(`  - ${b.urlPath} is still ?v=${b.from} (will become ?v=${b.to})`);
        }
        for (const f of changes.keys()) console.error('  - ' + path.relative(ROOT, f));
        process.exit(1);
    }
    console.log(`[OK] SRI, service worker precache and published hashes are up to date (${htmlFiles.length} HTML files, ${assets.length} precached assets, cache ${cacheVersion}).`);
} else {
    for (const [f, c] of changes) fs.writeFileSync(f, c);
    const bumpNote = bumps.length ? ` Bumped ${bumps.map((b) => `${b.urlPath}?v=${b.to}`).join(', ')}.` : '';
    console.log(`[DONE] Updated ${changes.size} file(s). Cache version ${cacheVersion}. ${published.length} published hashes.${bumpNote}`);
}

async function liveCheck(base) {
    const data = JSON.parse(fs.readFileSync(path.join(SITE, 'verify-this-site', 'hashes.json'), 'utf8'));
    let bad = 0;
    for (const f of data.files) {
        let ok = false; let got = '';
        for (let attempt = 0; attempt < 4 && !ok; attempt++) {
            try {
                const res = await fetch(`${base}${f.path}?verify=${Date.now()}`, { cache: 'no-store' });
                got = res.ok ? sha256(Buffer.from(await res.arrayBuffer())) : `HTTP ${res.status}`;
                ok = got === f.sha256;
            } catch (e) { got = String(e.message || e); }
            if (!ok && attempt < 3) await new Promise((r) => setTimeout(r, 15000));
        }
        console.log(`${ok ? 'OK  ' : 'FAIL'} ${f.path}${ok ? '' : `  expected ${f.sha256} got ${got}`}`);
        if (!ok) bad++;
    }
    if (bad) { console.error(`[FAIL] ${bad} live file(s) differ from the repository.`); process.exitCode = 1; }
    else console.log(`[OK] All ${data.files.length} live files match the repository.`);
}
