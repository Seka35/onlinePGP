// Shared Subresource Integrity helpers for OnlinePGP.
// Used by scripts/build-integrity.mjs and scripts/veille/generate.mjs so that
// every same-origin <script src> and <link rel="stylesheet"> carries
// integrity="sha384-..." crossorigin="anonymous" computed from the file on disk.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export function sriFor(siteDir, urlPath) {
    const clean = urlPath.split('?')[0].split('#')[0];
    const file = path.join(siteDir, clean.replace(/^\//, ''));
    const buf = fs.readFileSync(file);
    return 'sha384-' + crypto.createHash('sha384').update(buf).digest('base64');
}

function stripAttrs(tag) {
    return tag
        .replace(/\s+integrity="[^"]*"/g, '')
        .replace(/\s+crossorigin(?:="[^"]*")?(?=[\s>\/])/g, '');
}

function addAttrs(tag, integrity) {
    // Insert right after the src/href attribute for a stable, readable order.
    return tag.replace(/(\s(?:src|href)="[^"]+")/, `$1 integrity="${integrity}" crossorigin="anonymous"`);
}

// Rewrite all same-origin script and stylesheet tags in an HTML string.
// Template placeholders such as ${STYLE_ASSET_VERSION} are left untouched.
export function applySri(html, siteDir) {
    const scriptRe = /<script\b[^>]*\ssrc="(\/(?!\/)[^"$]+)"[^>]*>/g;
    const linkRe = /<link\b[^>]*>/g;
    html = html.replace(scriptRe, (tag, src) => {
        try { return addAttrs(stripAttrs(tag), sriFor(siteDir, src)); } catch { return tag; }
    });
    html = html.replace(linkRe, (tag) => {
        if (!/\srel="stylesheet"/.test(tag)) return tag;
        const m = tag.match(/\shref="(\/(?!\/)[^"$]+)"/);
        if (!m) return tag;
        try { return addAttrs(stripAttrs(tag), sriFor(siteDir, m[1])); } catch { return tag; }
    });
    return html;
}
