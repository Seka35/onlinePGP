#!/usr/bin/env node
/**
 * Weekly Security Watch generator for onlinepgp.com/veille-cyber/
 * Usage:
 *   node scripts/veille/generate.mjs [--dry-run] [--sample] [--date=YYYY-MM-DD]
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { applySri } from '../lib/sri.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '../..');
const SITE_DIR = path.join(ROOT_DIR, 'onlinepgp');
const VEILLE_DIR = path.join(SITE_DIR, 'veille-cyber');
const SITEMAP_PATH = path.join(SITE_DIR, 'sitemap.xml');

const STYLE_ASSET_VERSION = '20261223b';
const SCRIPT_ASSET_VERSION = '20261227b';
const NEWSLETTER_ASSET_VERSION = '20261222b';

const TOOL_ICONS = {
    '/': '/static/tools/thumbs/pgp-tool.webp',
    '/tools/pgp-file-encryption/': '/static/tools/thumbs/pgp-file-encryption.webp',
    '/tools/pgp-key-viewer/': '/static/tools/thumbs/pgp-key-viewer.webp',
    '/tools/password-generator/': '/static/tools/thumbs/password-generator.webp',
    '/tools/hash-generator/': '/static/tools/thumbs/hash-generator.webp',
    '/tools/base64/': '/static/tools/thumbs/base64.webp',
    '/tools/verify-signature/': '/static/tools/thumbs/verify-signature.webp',
    '/tools/pgp-qr-code/': '/static/tools/thumbs/pgp-qr-code.webp',
    '/tools/image-steganography/': '/static/tools/thumbs/image-steganography.webp',
    '/tools/exif-remover/': '/static/tools/thumbs/exif-remover.webp',
    '/tools/video-metadata-remover/': '/static/tools/thumbs/video-metadata-remover.webp',
};

function toolIconImg(href, size = 32) {
    const src = TOOL_ICONS[href];
    if (!src) return '';
    return `<img class="tool-link-icon" src="${src}" alt="" width="${size}" height="${size}" loading="lazy">`;
}

function toolChipHtml(href, label) {
    return `<a href="${escapeHtml(href)}">${toolIconImg(href, 32)}${escapeHtml(label)}</a>`;
}

// Security Watch newsletter signup box (same markup as onlinepgp/veille-cyber/index.html).
function newsletterBoxHtml(id, heading = 'h3', indent = '                ') {
    return `<aside class="newsletter-box" aria-labelledby="nl-title-${id}">
    <p class="newsletter-kicker">Free weekly email</p>
    <${heading} class="newsletter-title" id="nl-title-${id}">Get the Security Watch in your inbox</${heading}>
    <p class="newsletter-lead">One short email per week: actively exploited flaws, critical CVEs and what to patch first, in plain English.</p>
    <form class="newsletter-form" action="/api/newsletter/subscribe.php" method="post">
        <div class="newsletter-fields">
            <div class="newsletter-row">
                <label for="nl-email-${id}" class="sr-only">Email address</label>
                <input type="email" id="nl-email-${id}" name="email" required maxlength="254" autocomplete="email" inputmode="email" spellcheck="false" placeholder="you@example.com">
                <button type="submit">Subscribe</button>
            </div>
            <label class="newsletter-consent" for="nl-consent-${id}"><input type="checkbox" id="nl-consent-${id}" name="consent" value="1" required><span>Weekly Security Watch recap. Unsubscribe anytime. See our <a href="/privacy/#newsletter">privacy policy</a>.</span></label>
            <div class="newsletter-hp" aria-hidden="true"><label for="nl-website-${id}">Leave this field empty</label><input type="text" id="nl-website-${id}" name="website" tabindex="-1" autocomplete="off"></div>
            <input type="hidden" name="ts" value="">
            <noscript><p class="newsletter-noscript">Please enable JavaScript to subscribe.</p></noscript>
        </div>
        <p class="newsletter-status" role="status" aria-live="polite"></p>
    </form>
</aside>`.split('\n').map((l, i) => (i ? indent : '') + l).join('\n');
}

const PROTON_AFFILIATE_URLS = {
    pass: 'https://go.getproton.me/aff_c?offer_id=38&aff_id=22558&url_id=1416&source=onlinepgp',
    mail: 'https://go.getproton.me/aff_c?offer_id=76&aff_id=22558&url_id=1714&source=onlinepgp',
    vpn: 'https://go.getproton.me/aff_c?offer_id=26&aff_id=22558&url_id=397&source=onlinepgp',
    // Not a Proton product: FlokiNET offshore hosting, used for hosting/VPS/DDoS topics.
    hosting: 'https://billing.flokinet.is/aff.php?aff=678',
};

const PROTON_AFFILIATE_COPY = {
    pass: 'Store your passphrases and credentials in an encrypted vault with {link}. A free plan is available.',
    mail: 'Want encrypted email without managing keys by hand? Try {link}. A free plan is available, with a $1 promo and 40% off paid plans.',
    vpn: 'Need a VPN for public Wi-Fi or ISP-level tracking? Try {link}. A free plan is available.',
    hosting: 'Running your own site or server? {link} offers privacy-focused offshore hosting, VPS and DDoS protection in Iceland, Romania, the Netherlands and Finland, with sign-up by email only. Read our <a href="/blog/offshore-hosting-privacy/">offshore hosting guide</a>.',
};

const PROTON_AFFILIATE_NAMES = {
    pass: 'Proton Pass',
    mail: 'Proton Mail',
    vpn: 'Proton VPN',
    hosting: 'FlokiNET',
};

// Strong topical keywords only. Bare words like "email", "password", "network",
// or "login" are avoided or low-weighted so a generic CVE roundup does not get
// a box. Minimum score is 3, so at least one strong match is required.
const PROTON_AFFILIATE_RULES = {
    pass: [
        { re: /password managers?/i, weight: 3 },
        { re: /gestionnaires? de mots? de passe/i, weight: 3 },
        { re: /\b(?:lastpass|1password|bitwarden|keeper|dashlane|nordpass|msecure|pcloud pass|proton pass)\b/i, weight: 3 },
        { re: /credential leaks?/i, weight: 3 },
        { re: /fuite[s]? (?:de )?(?:mots? de passe|identifiants?)/i, weight: 3 },
        { re: /passwords? (?:leak|leaked|dump|breach|stolen|steal)/i, weight: 3 },
        { re: /stolen (?:passwords?|credentials?)/i, weight: 3 },
        { re: /\bpassphrases?\b/i, weight: 2 },
    ],
    mail: [
        { re: /encrypted e-?mails?/i, weight: 3 },
        { re: /e-?mail (?:privacy|encryption|phishing)/i, weight: 3 },
        { re: /\b(?:phishing|spear-?phishing|hame[cç]onnage)\b/i, weight: 3 },
        { re: /\b(?:webmail|thunderbird|mailbox(?:es)?)\b/i, weight: 3 },
        { re: /\b(?:courriels?|messagerie)\b/i, weight: 3 },
        { re: /\b(?:e-?mails?|bo[iî]tes? mail)\b/i, weight: 1 },
    ],
    vpn: [
        { re: /public wi-?fi/i, weight: 3 },
        { re: /\bisp\b|fournisseur d['’]acc[eè]s/i, weight: 3 },
        { re: /isp-level tracking/i, weight: 3 },
        { re: /(?:online|ad|network|isp) tracking/i, weight: 3 },
        { re: /\b(?:surveillance|pistage|tra[cç]age)\b/i, weight: 3 },
        { re: /deep packet|[\s(]\bdpi\b/i, weight: 3 },
        { re: /man[ -]?in[ -]?the[ -]?middle|\bmitm\b/i, weight: 3 },
        { re: /\bvpns?\b/i, weight: 2 },
    ],
    // Hosting, VPS, DDoS and server-admin topics. Bare "server" or "denial of
    // service" are avoided because almost every CVE roundup mentions them.
    hosting: [
        { re: /\bddos\b|distributed denial[- ]of[- ]service|d[ée]ni de service distribu[ée]/i, weight: 3 },
        { re: /\b(?:web ?hosting|hosting (?:providers?|companies|company|panels?)|h[ée]bergeurs?|h[ée]bergement web)\b/i, weight: 3 },
        { re: /\b(?:vps|virtual private servers?|dedicated servers?|serveurs? d[ée]di[ée]s?|bare[- ]metal servers?)\b/i, weight: 3 },
        { re: /\b(?:cpanel|whm|plesk|directadmin|virtualizor|solusvm|proxmox)\b/i, weight: 3 },
        { re: /\b(?:domain (?:hijack\w*|registrars?|seizures?)|registrars? de domaine|whois privacy)\b/i, weight: 3 },
        { re: /\bself-?host(?:ed|ing)?\b|\bauto-?h[ée]berg\w*/i, weight: 2 },
        { re: /\b(?:takedowns?|censorship|censure)\b/i, weight: 2 },
    ],
};

function scoreProtonAffiliate(text, id) {
    let score = 0;
    for (const { re, weight } of PROTON_AFFILIATE_RULES[id]) {
        const matches = text.match(new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g'));
        if (matches) score += weight * matches.length;
    }
    return score;
}

function pickProtonAffiliate(text) {
    if (!text) return null;
    const scores = ['pass', 'mail', 'vpn', 'hosting'].map((id) => ({
        id,
        score: scoreProtonAffiliate(text, id),
        index: (() => {
            let first = -1;
            for (const { re } of PROTON_AFFILIATE_RULES[id]) {
                const m = re.exec(text);
                if (m && (first === -1 || m.index < first)) first = m.index;
            }
            return first;
        })(),
    }));
    const eligible = scores.filter((s) => s.score >= 3);
    if (!eligible.length) return null;
    eligible.sort((a, b) => b.score - a.score || a.index - b.index);
    return eligible[0].id;
}

function collectVeilleAffiliateText(entries, extraText = '') {
    const parts = [extraText];
    for (const e of entries || []) {
        parts.push(e.title, e.summary, e.affectedProducts, e.recommendedAction, e.exploitationStatus, e.cve);
    }
    return parts.filter(Boolean).join('\n');
}

function protonRecommendedBoxHtml(kind) {
    if (!kind || !PROTON_AFFILIATE_URLS[kind]) return '';
    const name = PROTON_AFFILIATE_NAMES[kind];
    const href = PROTON_AFFILIATE_URLS[kind];
    const link = `<a href="${escapeHtml(href)}" target="_blank" rel="sponsored noopener">${escapeHtml(name)}</a> <span class="affiliate-label">Affiliate link</span>`;
    const sentence = PROTON_AFFILIATE_COPY[kind].replace('{link}', link);
    const boxClass = kind === 'hosting' ? 'recommended-box flokinet-recommended' : 'recommended-box proton-recommended';
    return `
                <aside class="${boxClass}" aria-label="Recommended tool">
                    <h3>Recommended tool</h3>
                    <p>${sentence}</p>
                </aside>
`;
}


const SOURCES = {
    cisaKev: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    nvd: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
    rss: [
        { name: 'The Hacker News', url: 'https://feeds.feedburner.com/TheHackersNews' },
        { name: 'BleepingComputer', url: 'https://www.bleepingcomputer.com/feed/' },
        { name: 'CERT-FR', url: 'https://www.cert.ssi.gouv.fr/feed/' },
    ],
};

const WIDESPREAD_PRODUCTS = [
    'windows', 'linux', 'kernel', 'chrome', 'chromium', 'edge', 'firefox',
    'fortinet', 'fortigate', 'fortios', 'ivanti', 'cisco', 'wordpress',
    'openssh', 'openssl', 'docker', 'kubernetes', 'exchange', 'microsoft',
    'vmware', 'citrix', 'palo alto', 'pan-os', 'apache', 'nginx', 'php',
    'python', 'sudo', 'glibc', 'android', 'ios', 'macos', 'safari', 'curl',
];

function parseArgs(argv) {
    const args = {
        dryRun: argv.includes('--dry-run'),
        sample: argv.includes('--sample'),
        date: new Date().toISOString().slice(0, 10),
    };
    for (const arg of argv) {
        if (arg.startsWith('--date=')) {
            const val = arg.slice('--date='.length).trim();
            if (/^\d{4}-\d{2}-\d{2}$/.test(val)) args.date = val;
        }
    }
    return args;
}

function escapeHtml(str) {
    return String(str ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function stripTags(str) {
    return String(str ?? '')
        .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
        .replace(/<[^>]+>/g, ' ')
        .replace(/&nbsp;/gi, ' ')
        .replace(/&amp;/gi, '&')
        .replace(/&lt;/gi, '<')
        .replace(/&gt;/gi, '>')
        .replace(/&quot;/gi, '"')
        .replace(/&#39;/gi, "'")
        .replace(/\s+/g, ' ')
        .trim();
}

function extractCves(text) {
    const matches = String(text ?? '').match(/CVE-\d{4}-\d{4,7}/gi) || [];
    return [...new Set(matches.map((c) => c.toUpperCase()))];
}

function isWithinLastDays(dateStr, days, referenceDate) {
    if (!dateStr) return false;
    const parsed = new Date(dateStr);
    if (Number.isNaN(parsed.getTime())) return false;
    const diffMs = referenceDate.getTime() - parsed.getTime();
    return diffMs >= -86400000 && diffMs <= days * 86400000;
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 20000) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
        const res = await fetch(url, {
            ...options,
            signal: controller.signal,
            headers: {
                'User-Agent': 'OnlinePGP-VeilleBot/1.0 (+https://onlinepgp.com/veille-cyber/)',
                ...(options.headers || {}),
            },
        });
        if (!res.ok) {
            throw new Error(`HTTP ${res.status} on ${url}`);
        }
        return res;
    } finally {
        clearTimeout(timer);
    }
}

async function fetchCisaKev(referenceDate) {
    const res = await fetchWithTimeout(SOURCES.cisaKev);
    const data = await res.json();
    const vulns = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
    const items = [];
    for (const v of vulns) {
        if (!isWithinLastDays(v.dateAdded, 7, referenceDate)) continue;
        items.push({
            source: 'CISA KEV',
            cve: v.cveID ? v.cveID.toUpperCase() : null,
            title: `${v.vendorProject || ''} ${v.product || ''}: ${v.vulnerabilityName || v.cveID}`.trim(),
            description: v.shortDescription || '',
            product: `${v.vendorProject || ''} ${v.product || ''}`.trim(),
            cvss: null,
            isKev: true,
            exploitationStatus: `Exploitation active confirmée (CISA KEV, ajoutée le ${v.dateAdded})`,
            actionHint: v.requiredAction || 'Appliquer les correctifs éditeur sans délai.',
            url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cveID || '')}`,
            publishedAt: v.dateAdded,
        });
    }
    return items;
}

async function fetchNvdCritical(referenceDate) {
    const end = new Date(referenceDate);
    const start = new Date(referenceDate.getTime() - 7 * 86400000);
    const fmt = (d) => d.toISOString().replace(/\.\d{3}Z$/, '.000Z');
    const url = `${SOURCES.nvd}?pubStartDate=${encodeURIComponent(fmt(start))}&pubEndDate=${encodeURIComponent(fmt(end))}&resultsPerPage=100`;
    const res = await fetchWithTimeout(url, {}, 25000);
    const data = await res.json();
    const vulns = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
    const items = [];

    for (const entry of vulns) {
        const cve = entry?.cve;
        if (!cve?.id) continue;
        const metrics = cve.metrics || {};
        const v31 = metrics.cvssMetricV31?.[0]?.cvssData?.baseScore;
        const v30 = metrics.cvssMetricV30?.[0]?.cvssData?.baseScore;
        const v40 = metrics.cvssMetricV40?.[0]?.cvssData?.baseScore;
        const score = v40 ?? v31 ?? v30 ?? null;
        if (score === null || score < 8.8) continue;

        const descObj = (cve.descriptions || []).find((d) => d.lang === 'en') || cve.descriptions?.[0];
        const description = descObj?.value || '';
        const refs = (cve.references || []).map((r) => r.url).filter(Boolean);

        items.push({
            source: 'NVD',
            cve: cve.id.toUpperCase(),
            title: `${cve.id.toUpperCase()} (CVSS ${score})`,
            description,
            product: '',
            cvss: Number(score),
            isKev: false,
            exploitationStatus: 'Critique (CVSS >= 8.8): surveiller l’apparition d’exploits',
            actionHint: 'Appliquer le correctif officiel ou isoler le service exposé.',
            url: refs[0] || `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`,
            publishedAt: cve.published || '',
        });
    }
    return items;
}

function parseXmlTag(block, tag) {
    const re = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`, 'i');
    const m = block.match(re);
    return m ? m[1].trim() : '';
}

function parseRssItems(xml, sourceName, referenceDate) {
    const items = [];
    const blocks = [
        ...(xml.match(/<item\b[\s\S]*?<\/item>/gi) || []),
        ...(xml.match(/<entry\b[\s\S]*?<\/entry>/gi) || []),
    ];

    for (const block of blocks) {
        const title = stripTags(parseXmlTag(block, 'title'));
        let link = stripTags(parseXmlTag(block, 'link'));
        if (!link) {
            const hrefMatch = block.match(/<link[^>]+href=["']([^"']+)["']/i);
            if (hrefMatch) link = hrefMatch[1];
        }
        const pubDate = stripTags(
            parseXmlTag(block, 'pubDate') ||
            parseXmlTag(block, 'published') ||
            parseXmlTag(block, 'updated')
        );
        if (pubDate && !isWithinLastDays(pubDate, 7, referenceDate)) continue;

        const desc = stripTags(
            parseXmlTag(block, 'description') ||
            parseXmlTag(block, 'summary') ||
            parseXmlTag(block, 'content')
        ).slice(0, 800);

        const cves = extractCves(`${title} ${desc}`);
        items.push({
            source: sourceName,
            cve: cves[0] || null,
            allCves: cves,
            title,
            description: desc,
            product: '',
            cvss: null,
            isKev: false,
            exploitationStatus: sourceName === 'CERT-FR' ? 'Alerte / Avis CERT-FR' : 'Actualité menace / vulnérabilité',
            actionHint: 'Consulter le bulletin officiel et appliquer les mesures recommandées.',
            url: link,
            publishedAt: pubDate,
        });
    }
    return items;
}

async function fetchRssFeeds(referenceDate) {
    const results = [];
    let okCount = 0;
    for (const feed of SOURCES.rss) {
        try {
            const res = await fetchWithTimeout(feed.url);
            const xml = await res.text();
            const parsed = parseRssItems(xml, feed.name, referenceDate);
            results.push(...parsed);
            okCount += 1;
            console.log(`[OK] ${feed.name}: ${parsed.length} élément(s) sur 7 jours`);
        } catch (err) {
            console.warn(`[WARN] Échec flux ${feed.name}: ${err.message}`);
        }
    }
    return { items: results, okCount };
}

function getWidespreadScore(item) {
    const hay = `${item.title} ${item.description} ${item.product}`.toLowerCase();
    let hits = 0;
    for (const kw of WIDESPREAD_PRODUCTS) {
        if (hay.includes(kw)) hits += 1;
    }
    return hits;
}

function deduplicateAndRank(rawItems) {
    const byKey = new Map();

    for (const item of rawItems) {
        const key = item.cve
            ? `CVE:${item.cve}`
            : `TITLE:${item.title.toLowerCase().replace(/[^a-z0-9]+/g, '').slice(0, 60)}`;

        const existing = byKey.get(key);
        if (!existing) {
            byKey.set(key, { ...item, sources: [item.source] });
            continue;
        }
        existing.isKev = existing.isKev || item.isKev;
        if (item.cvss !== null && (existing.cvss === null || item.cvss > existing.cvss)) {
            existing.cvss = item.cvss;
        }
        if (item.isKev) {
            existing.exploitationStatus = item.exploitationStatus;
            existing.actionHint = item.actionHint || existing.actionHint;
        }
        if (!existing.product && item.product) existing.product = item.product;
        if (item.description && item.description.length > existing.description.length) {
            existing.description = item.description;
        }
        if (item.source === 'CERT-FR' && item.url) {
            existing.url = item.url;
        }
        if (!existing.sources.includes(item.source)) {
            existing.sources.push(item.source);
        }
    }

    const ranked = [...byKey.values()].map((item) => {
        const widespread = getWidespreadScore(item);
        const cvssVal = item.cvss ?? 0;
        const score =
            (item.isKev ? 1000 : 0) +
            cvssVal * 10 +
            Math.min(widespread, 5) * 15 +
            (item.sources.includes('CERT-FR') ? 12 : 0);
        return { ...item, _score: score };
    });

    ranked.sort((a, b) => b._score - a._score);
    return ranked.slice(0, 12);
}

function getSampleItems(dateStr) {
    return [
        {
            source: 'CISA KEV',
            sources: ['CISA KEV', 'NVD'],
            cve: 'CVE-2026-0001',
            title: 'Sample Critical RCE in Edge Gateway (Dry-Run)',
            description: 'Exemple généré en mode --sample pour tester le rendu HTML hors-ligne sans accès réseau.',
            product: 'Linux / Edge Gateway 4.x',
            cvss: 9.8,
            isKev: true,
            exploitationStatus: `Exploitation active confirmée (CISA KEV, ${dateStr})`,
            actionHint: 'Mettre à jour vers la version 4.2.1 et restreindre l’interface d’administration.',
            url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
        },
        {
            source: 'CERT-FR',
            sources: ['CERT-FR'],
            cve: 'CVE-2026-0002',
            title: 'Multiples vulnérabilités dans OpenSSH (Dry-Run)',
            description: 'Bulletin de test illustrant la mise en forme d’une alerte CERT-FR.',
            product: 'OpenSSH < 9.9',
            cvss: 8.8,
            isKev: false,
            exploitationStatus: 'Correctif disponible, aucune exploitation active connue',
            actionHint: 'Appliquer les mises à jour de sécurité de votre distribution Linux.',
            url: 'https://www.cert.ssi.gouv.fr/',
        },
    ];
}

async function rewriteWithLlm(items, dateStr, apiKey) {
    const endpoint = process.env.LLM_API_URL || 'https://api.openai.com/v1/chat/completions';
    const model = process.env.LLM_MODEL || 'gpt-4o-mini';

    const promptPayload = items.map((it, idx) => ({
        index: idx + 1,
        sources: it.sources,
        cve: it.cve || 'N/A',
        cvss: it.cvss ?? 'N/A',
        isKev: it.isKev,
        title: it.title,
        product: it.product,
        description: it.description.slice(0, 600),
        exploitationStatus: it.exploitationStatus,
        actionHint: it.actionHint,
        url: it.url,
    }));

    const systemPrompt =
        'Rédige un récap hebdomadaire en français, clair, factuel, original (zéro copier-coller des sources), dans un langage simple et familier. Explique chaque faille en termes courants. ' +
        'Retourne uniquement un JSON valide de la forme {"intro": "...", "items": [{"title": "...", "cve": "...", "cvss": "...", "affectedProducts": "...", "exploitationStatus": "...", "recommendedAction": "...", "summary": "...", "officialUrl": "...", "isKev": true/false}]}.';

    const userPrompt = `Semaine du ${dateStr}. Voici les ${items.length} vulnérabilités/alertes sélectionnées :\n${JSON.stringify(promptPayload)}`;

    const res = await fetchWithTimeout(
        endpoint,
        {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer ${apiKey}`,
            },
            body: JSON.stringify({
                model,
                temperature: 0.3,
                response_format: { type: 'json_object' },
                messages: [
                    { role: 'system', content: systemPrompt },
                    { role: 'user', content: userPrompt },
                ],
            }),
        },
        60000
    );

    const data = await res.json();
    const content = data?.choices?.[0]?.message?.content;
    if (!content) throw new Error('Réponse LLM vide.');
    const parsed = JSON.parse(content);
    if (!Array.isArray(parsed.items) || parsed.items.length === 0) {
        throw new Error('Format JSON LLM invalide : items manquants.');
    }
    return parsed.items;
}

function slugify(str, idx) {
    const base = String(str ?? '')
        .toLowerCase()
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '')
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 48);
    return `${base || 'alerte'}-${idx + 1}`;
}

function parseHighestCvss(cvss) {
    if (cvss === null || cvss === undefined || cvss === '') return null;
    if (typeof cvss === 'number' && Number.isFinite(cvss) && cvss >= 0.1 && cvss <= 10) {
        return cvss;
    }
    const raw = String(cvss).trim();
    if (!raw || /^n\/?a$/i.test(raw) || /^not\s+(scored|applicable)$/i.test(raw)) return null;
    const nums = raw.match(/\d+\.\d+/g) || [];
    const scores = nums.map(Number).filter((n) => n >= 0.1 && n <= 10);
    return scores.length ? Math.max(...scores) : null;
}

function cvssBand(score) {
    if (score >= 9.0) return 'critical';
    if (score >= 7.0) return 'high';
    if (score >= 4.0) return 'medium';
    if (score >= 0.1) return 'low';
    return 'na';
}

const CVSS_BAND_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };

function isLikelyZeroDay(entry) {
    const hay = `${entry.cve || ''} ${entry.title || ''} ${entry.summary || ''} ${entry.exploitationStatus || ''}`.toLowerCase();
    return /0-day|zero-day|0 day|zeroday|no cve assigned|pas de cve|cve[^.]*(pas encore|non attribue)/i.test(hay);
}

function tocShortName(entry) {
    const product = String(entry.product || '').trim();
    if (product) return product;
    const title = String(entry.title || '').trim();
    const cut = title.split(':')[0].trim();
    return cut || title || 'Alerte';
}

function tocBadgeHtml(entry) {
    const score = parseHighestCvss(entry.cvss);
    if (score !== null) {
        const band = cvssBand(score);
        const label = score.toFixed(1);
        const sev = CVSS_BAND_LABEL[band];
        return `<span class="toc-badge toc-badge-${band}" title="CVSS ${label}, ${sev}" aria-label="CVSS ${label}, ${sev}">${label}</span>`;
    }
    const text = isLikelyZeroDay(entry) ? '0-day' : 'N/A';
    const hint = text === '0-day' ? 'No CVSS score, 0-day' : 'No CVSS score';
    return `<span class="toc-badge toc-badge-na" title="${hint}" aria-label="${hint}">${text}</span>`;
}

function cveChipsHtml(cve) {
    const raw = String(cve || '').trim();
    if (!raw || /^n\/?a$/i.test(raw)) {
        return '<span class="cve-meta-note">N/A</span>';
    }
    return raw.split(/(CVE-\d{4}-\d+)/g).map((part) => {
        if (!part) return '';
        if (/^CVE-\d{4}-\d+$/.test(part)) return `<code>${escapeHtml(part)}</code>`;
        return `<span class="cve-meta-note">${escapeHtml(part)}</span>`;
    }).join('');
}

function cvssMetaHtml(entry) {
    const raw = entry.cvss;
    const rawText = raw === null || raw === undefined ? '' : String(raw).trim();
    const score = parseHighestCvss(raw);
    if (score !== null) {
        const band = cvssBand(score);
        const label = score.toFixed(1);
        const sev = CVSS_BAND_LABEL[band];
        const badge = `<span class="toc-badge toc-badge-${band}" title="CVSS ${label}, ${sev}" aria-label="CVSS ${label}, ${sev}">${label}</span>`;
        const sourceMatch = rawText.match(/\(([^)]+)\)/);
        const source = sourceMatch ? ` <span class="cve-meta-source">(${escapeHtml(sourceMatch[1])})</span>` : '';
        return `<span class="cve-cvss-item">${badge}${source}</span>`;
    }
    const isZero = isLikelyZeroDay(entry);
    let display = 'N/A';
    if (isZero) display = '0-day';
    else if (/not\s+scored/i.test(rawText)) display = 'Not scored';
    else if (/not\s+applicable/i.test(rawText)) display = 'Not applicable';
    else if (rawText && !/^n\/?a$/i.test(rawText)) display = rawText;
    const hint = isZero ? 'No CVSS score, 0-day' : 'No CVSS score';
    return `<span class="cve-cvss-item"><span class="toc-badge toc-badge-na" title="${hint}" aria-label="${hint}">${escapeHtml(display)}</span></span>`;
}

function statusClassFromText(text) {
    const t = String(text || '').toLowerCase();
    if (/activ(e|ely)\s+exploit|exploitation active|\bkev\b/.test(t)) return 'exploited';
    if (/patch available|\bpatched\b/.test(t)) return 'patch';
    if (/no patch/.test(t)) return 'nopatch';
    return 'other';
}

function statusBadgeHtml(entry) {
    let label;
    if (entry.isKev) label = 'Actively exploited';
    else if (entry.status) label = String(entry.status).trim();
    else label = 'N/A';
    const cls = statusClassFromText(entry.isKev ? 'Actively exploited' : label);
    return `<span class="status-badge status-badge-${cls}">${escapeHtml(label)}</span>`;
}

function metaCardHtml(entry) {
    return `<div class="cve-meta-grid">
                        <div class="cve-meta-cell">
                            <span class="cve-meta-label">CVE</span>
                            <div class="cve-meta-value cve-meta-ids">
                                ${cveChipsHtml(entry.cve)}
                            </div>
                        </div>
                        <div class="cve-meta-cell">
                            <span class="cve-meta-label">CVSS</span>
                            <div class="cve-meta-value">
                                ${cvssMetaHtml(entry)}
                            </div>
                        </div>
                        <div class="cve-meta-cell">
                            <span class="cve-meta-label">Status</span>
                            <div class="cve-meta-value">
                                ${statusBadgeHtml(entry)}
                            </div>
                        </div>
                    </div>`;
}

function buildArticleHtml(dateStr, entries) {
    const pageUrl = `https://onlinepgp.com/veille-cyber/${dateStr}/`;
    const title = `Security Watch for the week of ${dateStr}: critical CVEs and CISA KEV`;
    const plainTitle = `Security Watch for the week of ${dateStr}: critical CVEs and CISA KEV`;
    const description = `Récapitulatif cybersécurité du ${dateStr} : ${entries.length} vulnérabilités critiques (CISA KEV, NVD CVSS >= 8.8, CERT-FR) et actions de remédiation.`;
    const protonKind = pickProtonAffiliate(collectVeilleAffiliateText(entries, `${plainTitle}\n${description}`));
    const protonBoxHtml = protonRecommendedBoxHtml(protonKind);

    const tocLinks = entries
        .map((e, i) => {
            const id = slugify(e.cve !== 'N/A' ? e.cve : e.title, i);
            return `<li><a href="#${id}"><span class="toc-name">${escapeHtml(tocShortName(e))}</span>${tocBadgeHtml(e)}</a></li>`;
        })
        .join('\n                        ');

    const sectionsHtml = entries
        .map((e, i) => {
            const id = slugify(e.cve !== 'N/A' ? e.cve : e.title, i);
            return `
                <section id="${id}" class="cve-card">
                    <h2>${escapeHtml(e.title)}</h2>
                    ${metaCardHtml(e)}
                    <p><strong>Produits / versions touchés :</strong> ${escapeHtml(e.affectedProducts)}</p>
                    <p><strong>Statut d'exploitation :</strong> ${escapeHtml(e.exploitationStatus)}</p>
                    <p>${escapeHtml(e.summary)}</p>
                    <p><strong>Action recommandée :</strong> ${escapeHtml(e.recommendedAction)}</p>
                    <p><a class="cve-source-link" href="${escapeHtml(e.officialUrl)}" target="_blank" rel="noopener noreferrer">Consulter la source officielle &rarr;</a></p>
                </section>`;
        })
        .join('\n');

    const jsonLd = JSON.stringify(
        {
            '@context': 'https://schema.org',
            '@type': 'Article',
            headline: plainTitle,
            description,
            image: 'https://onlinepgp.com/static/logo.webp',
            author: { '@type': 'Organization', name: 'onlinePGP', url: 'https://onlinepgp.com' },
            publisher: {
                '@type': 'Organization',
                name: 'OnlinePGP.com',
                logo: { '@type': 'ImageObject', url: 'https://onlinepgp.com/static/logo.webp' },
            },
            datePublished: dateStr,
            dateModified: dateStr,
            mainEntityOfPage: pageUrl,
        },
        null,
        8
    );

    return `<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="theme-color" content="#0b1118">
    <meta name="color-scheme" content="dark">
    <script>
        (function () {
            try {
                ['theme', 'color-scheme', 'preferred-theme', 'theme-preference', 'colorScheme'].forEach(function (key) {
                    localStorage.removeItem(key);
                });
            } catch (e) {}
        })();
    </script>
    <meta name="google-adsense-account" content="ca-pub-7594412359714045">
    <title>${title} - OnlinePGP.com</title>
    <meta name="description" content="${escapeHtml(description)}">
    <link rel="canonical" href="${pageUrl}">
    <link rel="manifest" href="/manifest.webmanifest">
    <link rel="apple-touch-icon" href="/static/favicon.png">
    <meta property="og:type" content="article">
    <meta property="og:title" content="${escapeHtml(plainTitle)}">
    <meta property="og:description" content="${escapeHtml(description)}">
    <meta property="og:url" content="${pageUrl}">
    <meta property="og:image" content="https://onlinepgp.com/static/og-image.jpg">
    <meta property="og:image:width" content="1200">
    <meta property="og:image:height" content="630">
    <meta property="og:image:type" content="image/jpeg">
    <meta name="twitter:card" content="summary_large_image">
    <meta name="twitter:image" content="https://onlinepgp.com/static/og-image.jpg">
    <link rel="icon" href="/static/favicon.png" type="image/png">
    <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=JetBrains+Mono:wght@400;600&display=swap">
    <link rel="stylesheet" href="/asset/styles.css?v=${STYLE_ASSET_VERSION}">
    <script>
        window.dataLayer = window.dataLayer || [];
        function gtag(){dataLayer.push(arguments);}
    </script>
    <script async src="https://www.googletagmanager.com/gtag/js?id=G-697PK9P2V4"></script>
    <script>gtag('js', new Date()); gtag('config', 'G-697PK9P2V4');</script>
    <script src="/asset/analytics-events.js?v=20261222a" defer></script>
    <script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-7594412359714045" crossorigin="anonymous"></script>
    <script src="/asset/script.js?v=${SCRIPT_ASSET_VERSION}" defer></script>
    <script src="/asset/file-dropzone.js?v=${STYLE_ASSET_VERSION}" defer></script>
    <script src="/asset/pwa.js?v=${STYLE_ASSET_VERSION}" defer></script>
    <script src="/asset/newsletter.js?v=${NEWSLETTER_ASSET_VERSION}" defer></script>
    <script type="application/ld+json">
${jsonLd}
    </script>
</head>
<body>
    <header class="site-header">
        <div class="header-inner">
            <a href="/" class="brand"><img src="/static/logo.webp" alt="OnlinePGP Logo" width="34" height="34"><span>OnlinePGP</span></a>
            <nav aria-label="Main navigation">
                <ul class="nav-links">
                    <li><a href="/">Home</a></li>
                    <li class="nav-dropdown">
                        <a href="/tools/">Tools</a>
                        <button type="button" class="nav-dropdown-toggle" aria-expanded="false" aria-haspopup="true" aria-controls="tools-mega-menu" aria-label="Toggle Tools menu">
                            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>
                        </button>
                        <div id="tools-mega-menu" class="mega-menu" role="menu">
                            <div class="mega-col">
                                <div class="mega-group mega-cat-pgp">
                                    <p class="mega-group-title" id="mega-group-pgp">PGP encryption</p>
                                    <a href="/pgp-key-generator/" class="mega-item" role="menuitem"><img src="/static/tools/pgp-key-generator.webp" alt="" width="40" height="40"><div><strong>PGP Key Generator</strong><span>Create a PGP public and private key pair in the browser</span></div></a>
                                    <a href="/encrypt/" class="mega-item" role="menuitem"><img src="/static/tools/pgp-encrypt.webp" alt="" width="40" height="40"><div><strong>PGP Encrypt</strong><span>PGP encryption tool for messages with a public key</span></div></a>
                                    <a href="/decrypt/" class="mega-item" role="menuitem"><img src="/static/tools/pgp-decrypt.webp" alt="" width="40" height="40"><div><strong>PGP Decrypt</strong><span>Decrypt a PGP or GPG message with your private key</span></div></a>
                                    <a href="/sign/" class="mega-item" role="menuitem"><img src="/static/tools/pgp-sign.webp" alt="" width="40" height="40"><div><strong>PGP Sign</strong><span>Sign a clear-signed PGP message with your private key</span></div></a>
                                    <a href="/verify/" class="mega-item" role="menuitem"><img src="/static/tools/pgp-verify.webp" alt="" width="40" height="40"><div><strong>PGP Verify</strong><span>Verify a signed PGP message with a public key</span></div></a>
                                    <a href="/tools/pgp-file-encryption/" class="mega-item" role="menuitem"><img src="/static/tools/pgp-file-encryption.webp" alt="" width="40" height="40"><div><strong>PGP File Encryption</strong><span>Encrypt or decrypt files locally with a key or password</span></div></a>
                                </div>
                            </div>
                            <div class="mega-col">
                                <div class="mega-group mega-cat-keys">
                                    <p class="mega-group-title" id="mega-group-keys">PGP keys &amp; signatures</p>
                                    <a href="/tools/pgp-key-viewer/" class="mega-item" role="menuitem"><img src="/static/tools/pgp-key-viewer.webp" alt="" width="40" height="40"><div><strong>PGP Key Viewer</strong><span>Inspect fingerprint, algorithm, user IDs and subkeys</span></div></a>
                                    <a href="/tools/verify-signature/" class="mega-item" role="menuitem"><img src="/static/tools/verify-signature.webp" alt="" width="40" height="40"><div><strong>PGP Signature Verifier</strong><span>Verify clear-signed text and detached signatures</span></div></a>
                                    <a href="/tools/pgp-key-revocation-certificate/" class="mega-item" role="menuitem"><img src="/static/tools/pgp-key-revocation-certificate.webp" alt="" width="40" height="40"><div><strong>PGP Revocation Certificate</strong><span>Create a revocation certificate for your PGP key in the browser</span></div></a>
                                    <a href="/tools/pgp-qr-code/" class="mega-item" role="menuitem"><img src="/static/tools/pgp-qr-code.webp" alt="" width="40" height="40"><div><strong>PGP QR Code Generator</strong><span>Turn a fingerprint or public key into a scannable QR code</span></div></a>
                                </div>
                                <div class="mega-group mega-cat-utils">
                                    <p class="mega-group-title" id="mega-group-utils">Encoding &amp; hashing</p>
                                    <a href="/tools/hash-generator/" class="mega-item" role="menuitem"><img src="/static/tools/hash-generator.webp" alt="" width="40" height="40"><div><strong>Hash &amp; Checksum Verifier</strong><span>SHA-2, SHA-1 and MD5 for text or files</span></div></a>
                                    <a href="/tools/base64/" class="mega-item" role="menuitem"><img src="/static/tools/base64.webp" alt="" width="40" height="40"><div><strong>Base64 Encoder / Decoder</strong><span>UTF-8 and file Base64, with URL-safe mode</span></div></a>
                                </div>
                            </div>
                            <div class="mega-col">
                                <div class="mega-group mega-cat-passwords">
                                    <p class="mega-group-title" id="mega-group-passwords">Passwords &amp; leaks</p>
                                    <a href="/tools/password-generator/" class="mega-item" role="menuitem"><img src="/static/tools/password-generator.webp" alt="" width="40" height="40"><div><strong>Password &amp; Passphrase Generator</strong><span>High-entropy random passwords and passphrases</span></div></a>
                                    <a href="/tools/password-leak-checker/" class="mega-item" role="menuitem"><img src="/static/tools/password-leak-checker.webp" alt="" width="40" height="40"><div><strong>Password Leak Checker</strong><span>Check if a password was leaked, without sending it</span></div></a>
                                    <a href="/tools/data-breach-checker/" class="mega-item" role="menuitem"><img src="/static/tools/data-breach-checker.webp" alt="" width="40" height="40"><div><strong>Data Breach Checker</strong><span>See if your email appears in known data breaches</span></div></a>
                                </div>
                                <div class="mega-group mega-cat-media">
                                    <p class="mega-group-title" id="mega-group-media">Image &amp; video privacy</p>
                                    <a href="/tools/exif-remover/" class="mega-item" role="menuitem"><img src="/static/tools/exif-remover.webp" alt="" width="40" height="40"><div><strong>Metadata Remover</strong><span>EXIF viewer: see and remove photo metadata and GPS</span></div></a>
                                    <a href="/tools/image-steganography/" class="mega-item" role="menuitem"><img src="/static/tools/image-steganography.webp" alt="" width="40" height="40"><div><strong>Image Steganography</strong><span>Hide an encrypted message or file inside a picture</span></div></a>
                                    <a href="/tools/video-metadata-remover/" class="mega-item" role="menuitem"><img src="/static/tools/video-metadata-remover.webp" alt="" width="40" height="40"><div><strong>Video Metadata Remover</strong><span>See and remove GPS and device info from MP4 and MOV</span></div></a>
                                </div>
                            </div>
                        </div>
                    </li>
                    <li><a href="/blog/">Blog</a></li>
                    <li><a href="/guide/">Guide</a></li>
                </ul>
            </nav>
        </div>
    </header>
    <main class="container" style="margin-top: 2rem;">
        <div class="breadcrumbs"><a href="/">Home</a> &rsaquo; <a href="/veille-cyber/">Security Watch</a> &rsaquo; Week of ${dateStr}</div>
        <div class="article-layout">
            <aside>
                <details class="toc-box veille-toc" open>
                    <summary>Sommaire (${entries.length})</summary>
                    <ul>
                        ${tocLinks}
                    </ul>
                </details>
            </aside>
            <article class="card article-content veille-article">
                <h1>Security Watch: week of ${dateStr}</h1>
                <div class="article-meta">Publié le <time datetime="${dateStr}">${dateStr}</time> &bull; ${entries.length} alertes sélectionnées</div>

                <aside class="veille-cta" aria-label="Recommended tool">
                    <h3>Encrypt sensitive messages in your browser</h3>
                    <p>OnlinePGP is a free, client-side OpenPGP tool. Generate keys, encrypt or decrypt messages, and sign or verify text locally in your browser. Your keys, passphrases, and messages never leave your device.</p>
                    <a href="/" class="btn">${toolIconImg('/', 28)}Open the online PGP tool</a>
                </aside>

${sectionsHtml}
${protonBoxHtml}
                ${newsletterBoxHtml('article', 'h3', '                ')}

                <aside class="veille-cta-footer" aria-label="Free tools">
                    <h3>Free tools to protect yourself</h3>
                    <p>These all run locally in your browser. Your keys, passphrases, and messages are never uploaded to our server.</p>
                    <div class="veille-cta-links">
                        ${toolChipHtml('/', 'PGP encryption')}
                        ${toolChipHtml('/tools/password-generator/', 'Password and passphrase generator')}
                        ${toolChipHtml('/tools/hash-generator/', 'Hash and checksum verifier')}
                    </div>
                </aside>
            </article>
        </div>
    </main>
    <footer class="site-footer">
        <div class="footer-inner">
            <p>&copy; 2026 OnlinePGP.com, a client-side OpenPGP tool.</p>
            <ul class="footer-links">
                <li><a href="/pgp-key-generator/">Key generator</a></li>
                <li><a href="/encrypt/">Encrypt</a></li>
                <li><a href="/decrypt/">Decrypt</a></li>
                <li><a href="/sign/">Sign</a></li>
                <li><a href="/verify/">Verify</a></li>
                <li><a href="/tools/">Tools</a></li>
                <li><a href="/blog/">Blog</a></li>
                <li><a href="/guide/">Guide</a></li>
                <li><a href="/privacy/">Privacy</a></li>
                <li><a href="/terms/">Terms</a></li>
                <li><a href="/disclaimer/">Disclaimer</a></li>
                <li><a href="/about/">About</a></li>
                <li><a href="/contact/">Contact</a></li>
                <li><a href="/verify-this-site/">Verify this site</a></li>
            </ul>
            <div class="footer-support">
                <p>OnlinePGP is free, open source and self-funded.</p>
                <div class="footer-support-links">
                    <a href="https://buymeacoffee.com/onlinepgp" class="footer-support-link footer-coffee" target="_blank" rel="noopener"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M17 8h1a4 4 0 1 1 0 8h-1"/><path d="M3 8h14v9a4 4 0 0 1-4 4H7a4 4 0 0 1-4-4Z"/><line x1="6" x2="6" y1="2" y2="4"/><line x1="10" x2="10" y1="2" y2="4"/><line x1="14" x2="14" y1="2" y2="4"/></svg>Buy me a coffee</a>
                    <a href="https://www.producthunt.com/posts/onlinepgp" class="footer-support-link footer-ph" target="_blank" rel="noopener"><svg viewBox="0 0 31 31" width="16" height="16" aria-hidden="true" focusable="false"><circle cx="15.5" cy="15.5" r="15.5" fill="#ff6154"/><path fill="#fff" d="M17.43 15.96h-4.34v-4.65h4.34a2.32 2.32 0 0 1 0 4.65m0-7.75h-7.4v15.5h3.06v-4.65h4.34a5.42 5.42 0 0 0 0-10.85"/></svg>Upvote us on Product Hunt</a>
                </div>
                <p class="footer-affiliate">Need a VPN for public Wi-Fi? <a href="https://go.getproton.me/aff_c?offer_id=26&amp;aff_id=22558&amp;url_id=397&amp;source=onlinepgp" target="_blank" rel="sponsored noopener">Try Proton VPN</a> <span class="affiliate-label">Affiliate link</span>. A free plan is available.</p>
            </div>
        </div>
    </footer>
</body>
</html>
`;
}

async function updateVeilleIndex(dateStr, entriesCount) {
    const indexPath = path.join(VEILLE_DIR, 'index.html');
    let html = await fs.readFile(indexPath, 'utf8');
    const cardUrl = `/veille-cyber/${dateStr}/`;
    if (html.includes(`href="${cardUrl}"`)) {
        console.log(`[INFO] Carte ${dateStr} déjà présente dans veille-cyber/index.html`);
        return;
    }

    const newCard = `            <article class="blog-card">
                <div class="blog-card-body">
                    <div>
                        <div class="blog-card-meta">${dateStr} &bull; ${entriesCount} alertes</div>
                        <h2><a href="${cardUrl}">Security Watch: week of ${dateStr}</a></h2>
                        <p>Sélection hebdomadaire des vulnérabilités critiques (CISA KEV, NVD CVSS &ge; 8.8, CERT-FR) et actions de remédiation.</p>
                    </div>
                    <a href="${cardUrl}" class="btn">Lire le récap</a>
                </div>
            </article>`;

    const startMarker = '<!-- VEILLE_CARDS_START -->';
    const endMarker = '<!-- VEILLE_CARDS_END -->';
    const startIdx = html.indexOf(startMarker);
    const endIdx = html.indexOf(endMarker);
    if (startIdx === -1 || endIdx === -1) {
        throw new Error('Marqueurs VEILLE_CARDS_START / VEILLE_CARDS_END introuvables.');
    }

    let inner = html.slice(startIdx + startMarker.length, endIdx);
    if (inner.includes('Premier récap hebdomadaire à venir')) {
        inner = '';
    }
    html =
        html.slice(0, startIdx + startMarker.length) +
        '\n' +
        newCard +
        inner +
        html.slice(endIdx);

    await fs.writeFile(indexPath, applySri(html, SITE_DIR), 'utf8');
}

async function updateSitemap(dateStr) {
    let xml = await fs.readFile(SITEMAP_PATH, 'utf8');
    const urls = [
        `<url><loc>https://onlinepgp.com/veille-cyber/</loc><lastmod>${dateStr}</lastmod><priority>0.9</priority></url>`,
        `<url><loc>https://onlinepgp.com/veille-cyber/${dateStr}/</loc><lastmod>${dateStr}</lastmod><priority>0.8</priority></url>`,
    ];

    let changed = false;
    for (const entry of urls) {
        const locMatch = entry.match(/<loc>(.*?)<\/loc>/);
        if (locMatch && !xml.includes(locMatch[1])) {
            xml = xml.replace('</urlset>', `  ${entry}\n</urlset>`);
            changed = true;
        }
    }
    if (changed) {
        await fs.writeFile(SITEMAP_PATH, xml, 'utf8');
    }
}

async function main() {
    const args = parseArgs(process.argv.slice(2));
    const referenceDate = new Date(`${args.date}T23:59:59Z`);

    let rawItems = [];
    let okSources = 0;

    if (args.sample) {
        console.log('[INFO] Mode --sample activé : utilisation de données de test.');
        rawItems = getSampleItems(args.date);
        okSources = 1;
    } else {
        try {
            const kev = await fetchCisaKev(referenceDate);
            rawItems.push(...kev);
            okSources += 1;
            console.log(`[OK] CISA KEV: ${kev.length} élément(s) sur 7 jours`);
        } catch (err) {
            console.warn(`[WARN] Échec CISA KEV: ${err.message}`);
        }

        try {
            const nvd = await fetchNvdCritical(referenceDate);
            rawItems.push(...nvd);
            okSources += 1;
            console.log(`[OK] NVD API 2.0: ${nvd.length} élément(s) CVSS >= 8.8`);
        } catch (err) {
            console.warn(`[WARN] Échec NVD API 2.0: ${err.message}`);
        }

        const rss = await fetchRssFeeds(referenceDate);
        rawItems.push(...rss.items);
        okSources += rss.okCount;
    }

    if (okSources === 0) {
        console.error('[ERROR] Aucune source de veille n’a répondu. Abandon.');
        process.exit(1);
    }

    const selected = deduplicateAndRank(rawItems);
    if (selected.length === 0) {
        console.error('[ERROR] Aucun élément pertinent trouvé sur les 7 derniers jours. Abandon.');
        process.exit(1);
    }

    console.log(`[INFO] ${selected.length} élément(s) retenu(s) après déduplication et tri.`);
    const apiKey = process.env.LLM_API_KEY;

    if (!apiKey) {
        const jsonPayload = {
            date: args.date,
            generatedAt: new Date().toISOString(),
            count: selected.length,
            items: selected.map(({ _score, ...item }) => item),
        };
        const jsonOutDir = args.dryRun
            ? path.join('/tmp', 'onlinepgp-veille-dry-run')
            : path.join(__dirname, 'out');
        await fs.mkdir(jsonOutDir, { recursive: true });
        const jsonOutPath = path.join(jsonOutDir, `${args.date}.json`);
        await fs.writeFile(jsonOutPath, JSON.stringify(jsonPayload, null, 2) + '\n', 'utf8');
        console.log(`[DONE] LLM_API_KEY absent : collecte triée exportée dans ${jsonOutPath} (${selected.length} éléments).`);
        return;
    }

    const entries = await rewriteWithLlm(selected, args.date, apiKey);
    const articleHtml = buildArticleHtml(args.date, entries);

    if (args.dryRun) {
        const previewDir = path.join('/tmp', 'onlinepgp-veille-dry-run', args.date);
        await fs.mkdir(previewDir, { recursive: true });
        const previewFile = path.join(previewDir, 'index.html');
        await fs.writeFile(previewFile, applySri(articleHtml, SITE_DIR), 'utf8');
        console.log(`[DRY-RUN] Page générée dans ${previewFile} (${entries.length} alertes).`);
        console.log('[DRY-RUN] Aucun fichier du dépôt n’a été modifié.');
        return;
    }

    const outDir = path.join(VEILLE_DIR, args.date);
    await fs.mkdir(outDir, { recursive: true });
    await fs.writeFile(path.join(outDir, 'index.html'), applySri(articleHtml, SITE_DIR), 'utf8');
    await updateVeilleIndex(args.date, entries.length);
    await updateSitemap(args.date);
    console.log(`[DONE] Veille générée : onlinepgp/veille-cyber/${args.date}/index.html`);
}

main().catch((err) => {
    console.error(`[FATAL] ${err.message}`);
    process.exit(1);
});
