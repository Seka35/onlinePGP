#!/usr/bin/env node
/**
 * Build the weekly Security Watch recap email from a published article.
 *
 *   node scripts/veille/build-email.mjs --date=YYYY-MM-DD
 *
 * Reads onlinepgp/veille-cyber/YYYY-MM-DD/index.html, fills
 * scripts/veille/email-template.html and writes:
 *   scripts/veille/emails/email-YYYY-MM-DD.html   (HTML body for the Resend broadcast)
 *   scripts/veille/emails/email-YYYY-MM-DD.txt    (plain-text part)
 *   scripts/veille/emails/email-YYYY-MM-DD.json   (subject, preheader, from, segment)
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
if (!/^\d{4}-\d{2}-\d{2}$/.test(date || '')) {
    console.error('Usage: node scripts/veille/build-email.mjs --date=YYYY-MM-DD');
    process.exit(1);
}

export const NEWSLETTER = {
    from: 'OnlinePGP Security Watch <contact@onlinepgp.com>',
    replyTo: 'contact@onlinepgp.com',
    segmentId: '59b5b070-e3db-4a56-a79d-f86ab375d9f8',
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
    return `<span style="display:inline-block;padding-top:2px;padding-right:8px;padding-bottom:2px;padding-left:8px;margin-right:6px;background-color:${bg};border:1px solid ${border};border-radius:999px;font-size:12px;line-height:17px;font-weight:700;color:${color};${mono ? "font-family:'JetBrains Mono',Consolas,'Courier New',monospace;" : ''}white-space:nowrap;">${esc(label)}</span>`;
};

const tocNames = Object.fromEntries([...html.matchAll(/<a href="#([^"]+)"><span class="toc-name">([\s\S]*?)<\/span>/g)].map((m) => [m[1], stripTags(m[2])]));
const sections = [...articleBody.matchAll(/<section id="([^"]+)" class="cve-card">([\s\S]*?)<\/section>/g)]
    .filter((m) => m[1] !== 'method' && /cve-meta-grid/.test(m[2]));

const items = sections.map(([, id, body]) => {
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
    return { id, name, headline, best, status: status ? { kind: status[1], label: stripTags(status[2]) } : null, summary, action };
});

const itemHtml = (it, i) => {
    const pills = [it.best ? pill(it.best.kind, Number.isNaN(parseFloat(it.best.label)) ? (it.best.label === '0-day' ? '0-day' : 'No CVSS') : `CVSS ${it.best.label}`, true) : '', it.status ? pill(it.status.kind, it.status.label) : ''].join('');
    const action = it.action ? `<p style="margin-top:8px;margin-right:0;margin-bottom:0;margin-left:0;font-size:14px;line-height:21px;color:#cbd5e1;"><strong style="color:#34d399;">What to do:</strong> ${esc(noDash(clip(it.action.replace(/^What to do:?\s*/i, ''), 230)))}</p>` : '';
    return `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#0d151e" style="background-color:#0d151e;border:1px solid #223040;border-radius:12px;margin-bottom:12px;">
<tr><td style="padding-top:16px;padding-right:18px;padding-bottom:16px;padding-left:18px;">
<p style="margin-top:0;margin-right:0;margin-bottom:8px;margin-left:0;font-size:12px;line-height:16px;font-weight:700;color:#64748b;">${String(i + 1).padStart(2, '0')} &nbsp;<span style="color:#f1f5f9;font-size:13px;letter-spacing:0.3px;">${esc(it.name)}</span></p>
<p style="margin-top:0;margin-right:0;margin-bottom:8px;margin-left:0;font-size:0;line-height:0;">${pills}</p>
<p style="margin-top:0;margin-right:0;margin-bottom:6px;margin-left:0;font-size:16px;line-height:23px;font-weight:700;color:#f1f5f9;"><a href="${esc(utm(issueUrl) + '#' + it.id)}" style="color:#f1f5f9;text-decoration:none;">${esc(noDash(it.headline))}</a></p>
<p style="margin-top:0;margin-right:0;margin-bottom:0;margin-left:0;font-size:14px;line-height:21px;color:#94a3b8;">${esc(noDash(clip(it.summary, 260)))}</p>
${action}
<p style="margin-top:10px;margin-right:0;margin-bottom:0;margin-left:0;font-size:13px;line-height:18px;"><a href="${esc(utm(issueUrl) + '#' + it.id)}" style="color:#34d399;text-decoration:none;font-weight:600;">Read more &rarr;</a></p>
</td></tr></table>`;
};


const introHtml = intro.map((p) => `<p style="margin-top:0;margin-right:0;margin-bottom:12px;margin-left:0;font-size:15px;line-height:24px;color:#cbd5e1;">${esc(noDash(p))}</p>`).join('\n');
const dateLabel = new Date(`${date}T12:00:00Z`).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric', timeZone: 'UTC' });
// The subject names the top products instead of counting items, so it never contradicts the cover image.
const subject = noDash(`Security Watch, ${dateLabel}: ${items.slice(0, 3).map((i) => i.name.split(' (')[0]).join(', ')} and more`);
const preheader = noDash(clip(`${items.slice(0, 4).map((i) => i.name).join(', ')} and more. ${intro[0] || ''}`, 140));

const coverJpg = path.join(articleDir, 'cover-email.jpg');
if (!fs.existsSync(coverJpg) && fs.existsSync(path.join(articleDir, 'cover.webp'))) {
    execFileSync('python3', ['-c', `from PIL import Image\nim=Image.open(${JSON.stringify(path.join(articleDir, 'cover.webp'))}).convert('RGB')\nim.thumbnail((1200,1200))\nim.save(${JSON.stringify(coverJpg)},quality=82,optimize=True,progressive=True)`]);
}

const fill = {
    SUBJECT: esc(subject), PREHEADER: esc(preheader), CAMPAIGN: campaign,
    ISSUE_URL: esc(utm(issueUrl)), COVER_URL: `https://onlinepgp.com/veille-cyber/${date}/cover-email.jpg`, COVER_ALT: esc(coverAlt),
    WEEK_LABEL: esc(`Weekly Security Watch · ${dateLabel}`), TITLE: esc(noDash(title)),
    INTRO_HTML: introHtml, ITEMS_HTML: items.map(itemHtml).join('\n'),
};
const out = tpl.replace(/%%([A-Z_]+)%%/g, (m, k) => (k in fill ? fill[k] : m));
if (/%%[A-Z_]+%%/.test(out)) throw new Error('Unfilled placeholder in email template');

const text = [
    `OnlinePGP Security Watch, ${dateLabel}`, '', noDash(title), '', ...intro.map(noDash).flatMap((p) => [p, '']),
    ...items.flatMap((it, i) => [
        `${i + 1}. ${it.name}${it.best ? ` (CVSS ${it.best.label})` : ''}${it.status ? `, ${it.status.label}` : ''}`,
        `   ${noDash(it.headline)}`,
        it.action ? `   What to do: ${noDash(clip(it.action.replace(/^What to do:?\s*/i, ''), 230))}` : null,
        `   ${utm(issueUrl)}#${it.id}`, '',
    ].filter((l) => l !== null)),
    `Full roundup: ${utm(issueUrl)}`, '',
    'Unsubscribe: {{{RESEND_UNSUBSCRIBE_URL}}}', 'Privacy policy: https://onlinepgp.com/privacy/#newsletter', '',
].join('\n');

const outDir = path.join(__dirname, 'emails');
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, `email-${date}.html`), out);
fs.writeFileSync(path.join(outDir, `email-${date}.txt`), text);
fs.writeFileSync(path.join(outDir, `email-${date}.json`), JSON.stringify({ subject, preheader, from: NEWSLETTER.from, replyTo: NEWSLETTER.replyTo, segmentId: NEWSLETTER.segmentId, items: items.length }, null, 2) + '\n');
console.log(`[DONE] scripts/veille/emails/email-${date}.html (${items.length} items). Subject: ${subject}`);
