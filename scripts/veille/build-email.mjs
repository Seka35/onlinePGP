#!/usr/bin/env node
/**
 * Build the weekly Security Watch recap email from a published article.
 *
 *   node scripts/veille/build-email.mjs --date=YYYY-MM-DD
 *   node scripts/veille/build-email.mjs --date=YYYY-MM-DD --proton=pass|vpn|mail
 *
 * Reads onlinepgp/veille-cyber/YYYY-MM-DD/index.html, fills
 * scripts/veille/email-template.html and writes:
 *   scripts/veille/emails/email-YYYY-MM-DD.html   (HTML body for the Resend broadcast)
 *   scripts/veille/emails/email-YYYY-MM-DD.txt    (plain-text part)
 *   scripts/veille/emails/email-YYYY-MM-DD.json   (subject, preheader, from, segment, proton pick)
 * The mail is short: one intro line, the 3 to 5 most serious flaws (actively
 * exploited first, then CVSS), one line each, a button to the full article,
 * then a themed Proton affiliate box. The box is chosen by keyword scoring
 * on the whole recap (default: Proton Pass). Override with --proton=.
 * The {{{RESEND_UNSUBSCRIBE_URL}}} placeholder is kept as is: Resend fills it
 * for every recipient of a broadcast. No email is sent by this script.
 * The email needs a JPEG cover next to the article (cover-email.jpg, 1200x630),
 * because many mail clients cannot show WebP. It is created from cover.webp when
 * missing (needs python3 with Pillow).
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');
const SITE = path.join(ROOT, 'onlinepgp');
const args = Object.fromEntries(process.argv.slice(2).map((a) => a.replace(/^--/, '').split('=')));
const date = args.date;
const protonOverride = (args.proton || '').toLowerCase();
if (!/^\d{4}-\d{2}-\d{2}$/.test(date || '')) {
    console.error('Usage: node scripts/veille/build-email.mjs --date=YYYY-MM-DD [--proton=pass|vpn|mail]');
    process.exit(1);
}

export const NEWSLETTER = {
    from: 'OnlinePGP Security Watch <contact@onlinepgp.com>',
    replyTo: 'contact@onlinepgp.com',
    segmentId: '59b5b070-e3db-4a56-a79d-f86ab375d9f8',
};

// Same affiliate URLs as PR #38 (scripts/veille/generate.mjs, source=onlinepgp).
export const PROTON_AFFILIATE = {
    pass: {
        label: 'Proton Pass',
        url: 'https://go.getproton.me/aff_c?offer_id=38&aff_id=22558&url_id=1416&source=onlinepgp',
        title: 'Keep credentials in an encrypted vault',
        body: 'This week includes login bypasses, credential theft or a password manager incident. Proton Pass keeps passwords in an end-to-end encrypted vault. A free plan is available.',
        cta: 'Try Proton Pass',
    },
    vpn: {
        label: 'Proton VPN',
        url: 'https://go.getproton.me/aff_c?offer_id=26&aff_id=22558&url_id=397&source=onlinepgp',
        title: 'Protect your traffic on untrusted networks',
        body: 'This week leans toward network, router or surveillance risks. Proton VPN is a no-logs VPN, with a free plan.',
        cta: 'Try Proton VPN',
    },
    mail: {
        label: 'Proton Mail',
        url: 'https://go.getproton.me/aff_c?offer_id=76&aff_id=22558&url_id=1714&source=onlinepgp',
        title: 'Encrypted email with built-in OpenPGP',
        body: 'This week is about phishing, email or encryption. Proton Mail gives you encrypted email without managing keys by hand. A free plan is available.',
        cta: 'Try Proton Mail',
    },
};

// Phrase weights. Longer or more specific phrases score higher. Bare "network"
// is omitted on purpose, it shows up in too many unrelated write-ups.
const PROTON_KEYWORDS = {
    pass: [
        [/\bpassword managers?\b/g, 4],
        [/\bcredential theft\b/g, 4],
        [/\bcredentials? leaks?\b/g, 4],
        [/\bpassword leaks?\b/g, 4],
        [/\blogin bypass(?:es)?\b/g, 4],
        [/\bauthentication bypass(?:es)?\b/g, 4],
        [/\bauth bypass(?:es)?\b/g, 4],
        [/\bskip(?:ping)? the login\b/g, 4],
        [/\bbypass(?:es|ed|ing)? (?:the )?login\b/g, 4],
        [/\bwalk past the login\b/g, 4],
        [/\bstolen (?:passwords?|credentials?)\b/g, 3],
        [/\bpassword vaults?\b/g, 3],
        [/\blogin tokens?\b/g, 3],
        [/\blogin check\b/g, 3],
        [/\bcredential stuffing\b/g, 3],
        [/\baccount takeover\b/g, 2],
        [/\bsession tokens?\b/g, 2],
        [/\bpassphrases?\b/g, 2],
        [/\bcredentials?\b/g, 2],
        [/\bpasswords?\b/g, 2],
        [/\blogins?\b/g, 2],
        [/\bauthentication\b/g, 2],
        [/\b(?:\d+|two|multi)[\s-]?factor\b|\bmfa\b|\b2fa\b/g, 1],
    ],
    vpn: [
        [/\bpublic wi-?fi\b/g, 4],
        [/\bsurveillance\b/g, 4],
        [/\buntrusted networks?\b/g, 3],
        [/\bman[- ]in[- ]the[- ]middle\b|\bmitm\b/g, 3],
        [/\bpacket sniff\w*/g, 3],
        [/\btraffic intercept\w*/g, 3],
        [/\bwiretaps?\b/g, 3],
        [/\bwi-?fi\b/g, 3],
        [/\brouters?\b/g, 3],
        [/\bvpn\b/g, 3],
        [/\bdns hijack\w*/g, 2],
        [/\bfirewalls?\b/g, 2],
        [/\bisp\b/g, 2],
        [/\bprox(?:y|ies)\b/g, 1],
    ],
    mail: [
        [/\bphishing\b/g, 4],
        [/\bspear[\s-]?phish\w*/g, 4],
        [/\bspoofed emails?\b|\bemail spoof\w*/g, 4],
        [/\bencrypted emails?\b/g, 3],
        [/\bmalicious attachments?\b/g, 3],
        [/\bmail servers?\b/g, 3],
        [/\bmailboxes?\b/g, 3],
        [/\bpgp messages?\b/g, 2],
        [/\bopenpgp\b/g, 2],
        [/\bsmtp\b|\bimap\b/g, 2],
        [/\bemails?\b/g, 2],
        [/\be-mails?\b/g, 2],
    ],
};

const articleDir = path.join(SITE, 'veille-cyber', date);
const html = fs.readFileSync(path.join(articleDir, 'index.html'), 'utf8');
const tpl = fs.readFileSync(path.join(__dirname, 'email-template.html'), 'utf8');

const decode = (s) => s.replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&rsquo;/g, '’').replace(/&bull;/g, '•');
const stripTags = (s) => decode(s.replace(/<[^>]+>/g, '')).replace(/\s+/g, ' ').trim();
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const noDash = (s) => s.replace(/\s*[—–]\s*/g, ', ').replace(/--/g, ', ');
function clip(text, max) {
    if (text.length <= max) return text;
    const cut = text.slice(0, max);
    const end = Math.max(cut.lastIndexOf('. '), cut.lastIndexOf('! '), cut.lastIndexOf('? '));
    if (end > max * 0.45) return cut.slice(0, end + 1);
    return cut.slice(0, cut.lastIndexOf(' ')).replace(/[,;:]$/, '') + '...';
}

const campaign = `security-watch-${date}`;
const utm = (u) => `${u}${u.includes('?') ? '&' : '?'}utm_source=newsletter&utm_medium=email&utm_campaign=${campaign}`;
const issueUrl = `https://onlinepgp.com/veille-cyber/${date}/`;

const title = stripTags((html.match(/<h1>([\s\S]*?)<\/h1>/) || [])[1] || `Security Watch: week of ${date}`);
const coverAlt = decode((html.match(/class="article-hero-img[^"]*"[^>]*alt="([^"]*)"/) || [])[1] || 'OnlinePGP Security Watch cover');
const articleBody = html.split(/<article class="card article-content veille-article">/)[1] || '';
const beforeCards = articleBody.split(/<aside class="veille-cta"|<section id=/)[0];
const intro = [...beforeCards.matchAll(/<p>([\s\S]*?)<\/p>/g)].map((m) => stripTags(m[1])).slice(0, 2);

const badgeStyle = {
    critical: ['#362830', '#794146', '#f87171'], high: ['#362d28', '#865630', '#fb923c'],
    medium: ['#363424', '#866c2a', '#fbbf24'], low: ['#212a36', '#3b4653', '#86efac'], na: ['#212a36', '#3b4653', '#94a3b8'],
    exploited: ['#362830', '#794146', '#f87171'], patch: ['#163434', '#1f6453', '#34d399'],
    nopatch: ['#363424', '#866c2a', '#fbbf24'], other: ['#212a36', '#3b4653', '#94a3b8'],
};
const pill = (kind, label, mono = false) => {
    const [bg, border, color] = badgeStyle[kind] || badgeStyle.na;
    return `<span style="display:inline-block;padding-top:2px;padding-right:8px;padding-bottom:2px;padding-left:8px;margin-right:6px;margin-top:2px;background-color:${bg};border:1px solid ${border};border-radius:999px;font-size:11px;line-height:16px;font-weight:700;color:${color};${mono ? "font-family:'JetBrains Mono',Consolas,'Courier New',monospace;" : ''}white-space:nowrap;">${esc(label)}</span>`;
};

const tocNames = Object.fromEntries([...html.matchAll(/<a href="#([^"]+)"><span class="toc-name">([\s\S]*?)<\/span>/g)].map((m) => [m[1], stripTags(m[2])]));
const sections = [...articleBody.matchAll(/<section id="([^"]+)" class="cve-card"([^>]*)>([\s\S]*?)<\/section>/g)]
    .map((m) => [m[0], m[1], m[3], (m[2].match(/data-mail-rank="(\d+)"/) || [])[1]])
    .filter((m) => m[1] !== 'method' && /cve-meta-grid/.test(m[2]));

const items = sections.map(([, id, body, mailRank], index) => {
    const headline = stripTags((body.match(/<h2>([\s\S]*?)<\/h2>/) || [])[1] || id);
    const name = tocNames[id] || headline.split(':')[0];
    const scoreBadges = [...body.matchAll(/class="toc-badge toc-badge-(\w+)"[^>]*>([^<]+)</g)];
    let best = null;
    for (const [, kind, label] of scoreBadges) {
        const n = parseFloat(label);
        if (!best || (!Number.isNaN(n) && (Number.isNaN(parseFloat(best.label)) || n > parseFloat(best.label)))) best = { kind, label: label.trim() };
    }
    const status = body.match(/class="status-badge status-badge-(\w+)">([^<]+)</);
    const paras = [...body.matchAll(/<p>([\s\S]*?)<\/p>/g)].map((m) => stripTags(m[1]));
    const summary = paras.find((p) => !/^(Affected products|Sources?:|What to do)/i.test(p)) || '';
    const action = paras.find((p) => /^What to do:?/i.test(p)) || '';
    const cvss = best ? parseFloat(best.label) : NaN;
    const exploited = !!(status && (status[1] === 'exploited' || /exploited/i.test(status[2])));
    return {
        id, name, headline, best, index, mailRank: mailRank ? parseInt(mailRank, 10) : 0,
        status: status ? { kind: status[1], label: stripTags(status[2]) } : null,
        summary, action, cvss: Number.isNaN(cvss) ? -1 : cvss, exploited,
    };
});

function rankScore(it) {
    // Sections tagged data-mail-rank="N" (1 = first) lead the email, so a story that matters
    // to a broad audience can outrank a higher CVSS. Then actively exploited first, then
    // higher CVSS, then article order as a tie-break.
    if (it.mailRank) return 100000 - it.mailRank;
    return (it.exploited ? 1000 : 0) + it.cvss;
}
function selectTopItems(all, max = 5, min = 3) {
    const ranked = [...all].sort((a, b) => rankScore(b) - rankScore(a) || a.index - b.index);
    const take = Math.min(max, Math.max(min, ranked.length), ranked.length);
    return ranked.slice(0, take);
}

function scoreProton(text) {
    const hay = text.toLowerCase();
    const scores = { pass: 0, vpn: 0, mail: 0 };
    for (const [product, rules] of Object.entries(PROTON_KEYWORDS)) {
        for (const [re, weight] of rules) {
            const copy = new RegExp(re.source, re.flags);
            const hits = hay.match(copy);
            if (hits) scores[product] += hits.length * weight;
        }
    }
    return scores;
}

function pickProton(allItems, introParts, pageTitle, override) {
    const corpus = [
        pageTitle,
        ...introParts,
        ...allItems.flatMap((it) => [it.name, it.headline, it.summary, it.action, it.status?.label || '']),
    ].join('\n');
    const scores = scoreProton(corpus);
    if (override) {
        if (!PROTON_AFFILIATE[override]) {
            console.error('Invalid --proton value. Use pass, vpn or mail.');
            process.exit(1);
        }
        return { product: override, overridden: true, scores };
    }
    // Highest score wins. Ties, and a 0-0-0 score, fall back to Pass.
    let product = 'pass';
    for (const candidate of ['pass', 'vpn', 'mail']) {
        if (scores[candidate] > scores[product]) product = candidate;
    }
    return { product, overridden: false, scores };
}

function capitalize(s) {
    const i = s.search(/\S/);
    if (i < 0) return s;
    return s.slice(0, i) + s.slice(i, i + 1).toUpperCase() + s.slice(i + 1);
}

function oneLiner(it) {
    const headline = noDash(it.headline);
    const colon = headline.indexOf(':');
    let what = '';
    if (colon > 0) {
        const head = headline.slice(0, colon).trim();
        const tail = headline.slice(colon + 1).trim();
        if (!/^also\b/i.test(head) && tail.length >= 28) what = tail;
    }
    if (!what) {
        const sentences = noDash(it.summary).split(/(?<=[.!?])\s+/).filter(Boolean);
        what = sentences.find((s) => !/^(also|one more|similarly|finally)\b/i.test(s)) || sentences[0] || '';
    }
    // Drop a trailing CVE list after a colon, it is too long for one line.
    what = what.replace(/:\s*(CVE-|https?:).*$/i, '').trim();
    // Do not leave an ellipsis in front of the "Patch now" hint.
    if (what.length > 110) {
        const cut = what.slice(0, 110);
        const end = Math.max(cut.lastIndexOf('. '), cut.lastIndexOf('! '), cut.lastIndexOf('? '));
        what = end > 50 ? cut.slice(0, end + 1) : cut.slice(0, Math.max(0, cut.lastIndexOf(' '))).replace(/[,;:]$/, '');
    }
    what = what.replace(/\s*\.\s*$/, '');
    const noOfficialPatch = /no patch/i.test(it.status?.label || '') || /no official patch|no patch yet/i.test(it.action);
    let hint = 'See the article for what to do.';
    if (noOfficialPatch) hint = 'No official patch yet. Limit exposure now.';
    else if (it.exploited || it.status?.kind === 'patch' || /patch available/i.test(it.status?.label || '')) hint = it.mailRank ? 'Update now.' : 'Patch now.';
    return `${capitalize(what)}. ${hint}`;
}

function itemHtml(it, i) {
    const cvssLabel = it.best
        ? (Number.isNaN(parseFloat(it.best.label)) ? (it.best.label === '0-day' ? '0-day' : 'No CVSS') : `CVSS ${it.best.label}`)
        : '';
    const pills = [
        it.best && !(it.best.kind === 'na' && cvssLabel === 'No CVSS') ? pill(it.best.kind, cvssLabel, true) : '',
        it.status ? pill(it.status.kind, it.status.label === 'Actively exploited' ? 'Exploited' : it.status.label) : '',
    ].join('');
    return `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#0d151e" style="background-color:#0d151e;border:1px solid #223040;border-radius:12px;margin-bottom:10px;">
<tr><td style="padding-top:12px;padding-right:14px;padding-bottom:12px;padding-left:14px;">
<p style="margin-top:0;margin-right:0;margin-bottom:6px;margin-left:0;font-size:12px;line-height:16px;font-weight:700;color:#64748b;">${String(i + 1).padStart(2, '0')} &nbsp;<a href="${esc(utm(issueUrl) + '#' + it.id)}" style="color:#f1f5f9;text-decoration:none;font-size:14px;line-height:20px;font-weight:700;letter-spacing:0;">${esc(it.name)}</a></p>
<p style="margin-top:0;margin-right:0;margin-bottom:6px;margin-left:0;font-size:0;line-height:0;">${pills}</p>
<p style="margin-top:0;margin-right:0;margin-bottom:0;margin-left:0;font-size:14px;line-height:21px;color:#cbd5e1;">${esc(oneLiner(it))}</p>
</td></tr></table>`;
}

function protonBoxHtml(pick) {
    const p = PROTON_AFFILIATE[pick.product];
    const href = esc(p.url);
    return `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#0d151e" style="background-color:#0d151e;border:1px solid #1d6b52;border-radius:14px;">
<tr><td style="padding-top:18px;padding-right:20px;padding-bottom:18px;padding-left:20px;">
<p style="margin-top:0;margin-right:0;margin-bottom:4px;margin-left:0;font-size:11px;line-height:16px;letter-spacing:1px;text-transform:uppercase;font-weight:700;color:#34d399;">Partner offer</p>
<p style="margin-top:0;margin-right:0;margin-bottom:8px;margin-left:0;font-size:16px;line-height:22px;font-weight:700;color:#f1f5f9;">${esc(p.title)}</p>
<p style="margin-top:0;margin-right:0;margin-bottom:14px;margin-left:0;font-size:14px;line-height:21px;color:#94a3b8;">${esc(p.body)}</p>
<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>
<td align="center" bgcolor="#10b981" style="background-color:#10b981;background-image:linear-gradient(135deg,#10b981 0%,#34d399 100%);border-radius:12px;">
<a href="${href}" target="_blank" rel="sponsored noopener" style="display:inline-block;padding-top:11px;padding-right:20px;padding-bottom:11px;padding-left:20px;font-size:14px;line-height:19px;font-weight:700;color:#04130d;text-decoration:none;">${esc(p.cta)}</a>
</td>
</tr></table>
<p style="margin-top:10px;margin-right:0;margin-bottom:0;margin-left:0;font-size:12px;line-height:18px;color:#64748b;"><span style="color:#94a3b8;font-weight:700;">Affiliate link</span>. We may earn a commission if you sign up.</p>
</td></tr></table>`;
}

const topItems = selectTopItems(items);
const proton = pickProton(items, intro, title, protonOverride);
const exploitedCount = topItems.filter((it) => it.exploited).length;
// Hand-ranked weeks (data-mail-rank) are general-audience stories, not only flaws.
const broadWeek = topItems.some((it) => it.mailRank);
const introLine = broadWeek
    ? `A short look at the ${topItems.length} stories that matter most this week, in plain language.`
    : exploitedCount
        ? `A short look at the ${topItems.length} most serious flaws of the week, starting with those already used in the wild.`
        : `A short look at the ${topItems.length} most serious flaws of the week.`;
const introHtml = `<p style="margin-top:0;margin-right:0;margin-bottom:0;margin-left:0;font-size:15px;line-height:23px;color:#cbd5e1;">${esc(introLine)}</p>`;
const dateLabel = new Date(`${date}T12:00:00Z`).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric', timeZone: 'UTC' });
const shortTitle = broadWeek ? `The week's key stories` : `The week's most serious flaws`;
// The subject names the top products of the short list, so it matches the email body.
const subject = noDash(`Security Watch, ${dateLabel}: ${topItems.slice(0, 3).map((i) => i.name.split(' (')[0]).join(', ')} and more`);
const preheader = noDash(clip(`${topItems.length} ${broadWeek ? 'stories to know' : 'serious flaws to patch or watch'}, including ${topItems.slice(0, 2).map((i) => i.name.split(' (')[0]).join(' and ')}. Full details on the site.`, 140));

const coverJpg = path.join(articleDir, 'cover-email.jpg');
if (!fs.existsSync(coverJpg) && fs.existsSync(path.join(articleDir, 'cover.webp'))) {
    execFileSync('python3', ['-c', `from PIL import Image\nim=Image.open(${JSON.stringify(path.join(articleDir, 'cover.webp'))}).convert('RGB')\nim.thumbnail((1200,1200))\nim.save(${JSON.stringify(coverJpg)},quality=82,optimize=True,progressive=True)`]);
}

const fill = {
    SUBJECT: esc(subject), PREHEADER: esc(preheader), CAMPAIGN: campaign,
    ISSUE_URL: esc(utm(issueUrl)), COVER_URL: `https://onlinepgp.com/veille-cyber/${date}/cover-email.jpg`, COVER_ALT: esc(coverAlt),
    WEEK_LABEL: esc(`Weekly Security Watch · ${dateLabel}`), TITLE: esc(shortTitle),
    INTRO_HTML: introHtml, ITEMS_HTML: topItems.map(itemHtml).join('\n'),
    PROTON_HTML: protonBoxHtml(proton),
};
const out = tpl.replace(/%%([A-Z_]+)%%/g, (m, k) => (k in fill ? fill[k] : m));
if (/%%[A-Z_]+%%/.test(out)) throw new Error('Unfilled placeholder in email template');
if (/[—–]/.test(out.replace(/<!--[\s\S]*?-->/g, '')) || /--/.test(out.replace(/<!--[\s\S]*?-->/g, '').replace(/https?:\/\/[^\s"'<>]+/g, ''))) {
    // URLs and HTML comments may contain --. Visible copy must not.
    const visible = out.replace(/<!--[\s\S]*?-->/g, '').replace(/https?:\/\/[^\s"'<>]+/g, '').replace(/{{{[^}]+}}}/g, '');
    if (/[—–]/.test(visible) || /--/.test(visible)) throw new Error('Em dash or double dash slipped into the email copy');
}

const protonMeta = PROTON_AFFILIATE[proton.product];
const text = [
    `OnlinePGP Security Watch, ${dateLabel}`, '', shortTitle, '', introLine, '',
    ...topItems.flatMap((it, i) => [
        `${i + 1}. ${it.name}${it.best && !Number.isNaN(parseFloat(it.best.label)) ? ` (CVSS ${it.best.label})` : ''}${it.status ? `, ${it.status.label}` : ''}`,
        `   ${oneLiner(it)}`,
        `   ${utm(issueUrl)}#${it.id}`, '',
    ]),
    `Full roundup: ${utm(issueUrl)}`, '',
    `${protonMeta.title}`,
    protonMeta.body,
    `${protonMeta.cta} (affiliate link): ${protonMeta.url}`, '',
    'Unsubscribe: {{{RESEND_UNSUBSCRIBE_URL}}}', 'Privacy policy: https://onlinepgp.com/privacy/#newsletter', '',
].join('\n');

const outDir = path.join(__dirname, 'emails');
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, `email-${date}.html`), out);
fs.writeFileSync(path.join(outDir, `email-${date}.txt`), text);
fs.writeFileSync(path.join(outDir, `email-${date}.json`), JSON.stringify({
    subject, preheader, from: NEWSLETTER.from, replyTo: NEWSLETTER.replyTo, segmentId: NEWSLETTER.segmentId,
    items: topItems.length, itemsTotal: items.length,
    proton: {
        product: proton.product,
        label: protonMeta.label,
        overridden: proton.overridden,
        scores: proton.scores,
        url: protonMeta.url,
    },
    selected: topItems.map((it) => it.id),
}, null, 2) + '\n');
const why = proton.overridden
    ? `overridden with --proton=${proton.product}`
    : `scores pass=${proton.scores.pass} vpn=${proton.scores.vpn} mail=${proton.scores.mail}`;
console.log(`[DONE] scripts/veille/emails/email-${date}.html (${topItems.length} of ${items.length} items). Proton: ${protonMeta.label} (${why}). Subject: ${subject}`);
