/* onlinePGP GA4 event tracking.
 * Sends a few interaction events (guide card, Whop checkout, Buy Me a Coffee,
 * checklist, newsletter, Proton affiliate links, tool usage) to Google Analytics.
 * No cookies, no dependencies, and nothing typed by visitors is ever read or sent.
 */
(function () {
    'use strict';

    var WHOP_PLANS = {
        plan_LS2WhQeGsHu89: { product: 'traceless', price: 9 },
        plan_6xnsxlZfuxecN: { product: 'bundle', price: 14 },
        plan_YnZd23AbWr6p2: { product: 'kit', price: 7 },
        plan_ZROvNZy7HJzJo: { product: 'audit', price: 79 },
        plan_1TV7LHGNgdnuR: { product: 'advanced', price: 29 },
        plan_ArpRlkmOn71kY: { product: 'ai', price: 19 }
    };

    /* Primary action buttons per tool page. The homepage and the PGP pages share
     * the tabbed toolset, so each action is tracked as its own tool. */
    var TOOL_BUTTONS = [
        { sel: 'button[onclick="generateKeys()"]', tool: 'pgp-key-generator' },
        { sel: 'button[onclick="encryptMessage()"]', tool: 'encrypt' },
        { sel: 'button[onclick="decryptMessage()"]', tool: 'decrypt' },
        { sel: 'button[onclick="signMessage()"]', tool: 'sign' },
        { sel: 'button[onclick="verifyMessage()"]', tool: 'verify' },
        { sel: 'button[onclick="encodeBase64()"]', tool: 'base64' },
        { sel: 'button[onclick="decodeBase64()"]', tool: 'base64' },
        { sel: '#breachBtn', tool: 'data-breach-checker' },
        { sel: '#exifInput', tool: 'exif-remover' },
        { sel: '#exifCleanAll', tool: 'exif-remover' },
        { sel: 'button[onclick="computeAllHashes()"]', tool: 'hash-generator' },
        { sel: '#stegoEncodeBtn', tool: 'image-steganography' },
        { sel: '#stegoDecodeBtn', tool: 'image-steganography' },
        { sel: '#stegoAnaBtn', tool: 'image-steganography' },
        { sel: 'button[onclick="generatePassword()"]', tool: 'password-generator' },
        { sel: '#pwLeakBtn', tool: 'password-leak-checker' },
        { sel: 'button[onclick="encryptFilePgp()"]', tool: 'pgp-file-encryption' },
        { sel: 'button[onclick="decryptFilePgp()"]', tool: 'pgp-file-encryption' },
        { sel: 'button[onclick="generateRevocationCertificate()"]', tool: 'pgp-key-revocation-certificate' },
        { sel: 'button[onclick="inspectPgpKey()"]', tool: 'pgp-key-viewer' },
        { sel: '#qrGenerate', tool: 'pgp-qr-code' },
        { sel: 'button[onclick="verifyDetachedOrCleartext()"]', tool: 'verify-signature' },
        { sel: '#vmrInput', tool: 'video-metadata-remover' },
        { sel: '#vmrCleanAll', tool: 'video-metadata-remover' }
    ];

    var usedTools = {};

    function send(name, params) {
        if (typeof window.gtag !== 'function') return;
        try { window.gtag('event', name, params || {}); } catch (e) { /* never break the page */ }
    }

    function pagePath() { return window.location.pathname; }

    function closestLink(el) {
        while (el && el !== document) {
            if (el.tagName === 'A' && el.hasAttribute('href')) return el;
            el = el.parentNode;
        }
        return null;
    }

    function closestMatch(el, selector) {
        if (!el || el === document) return null;
        if (el.closest) return el.closest(selector);
        return null;
    }

    function guideAdPosition(link) {
        if (link.classList.contains('guide-ad-cover')) return 'cover';
        if (link.classList.contains('guide-ad-btn')) return 'primary_button';
        if (link.classList.contains('guide-ad-secondary')) return 'secondary_link';
        return 'text';
    }

    function onLinkActivate(event) {
        var link = closestLink(event.target);
        if (!link) return;
        var href = link.getAttribute('href') || '';

        if (closestMatch(link, 'aside.guide-ad')) {
            var target = href;
            try { target = new URL(href, window.location.href).pathname; } catch (e) { /* keep raw href */ }
            send('traceless_card_click', {
                link_target: target,
                link_position: guideAdPosition(link),
                page_path: pagePath()
            });
        }

        if (href.indexOf('whop.com/checkout/') !== -1) {
            var m = /whop\.com\/checkout\/(plan_[A-Za-z0-9]+)/.exec(href);
            var planId = m ? m[1] : '';
            var known = WHOP_PLANS[planId] || {};
            var all = document.querySelectorAll('a[href*="whop.com/checkout/"]');
            var index = Array.prototype.indexOf.call(all, link) + 1;
            var params = {
                plan_id: planId,
                currency: 'USD',
                page_path: pagePath(),
                button_index: index,
                transport_type: 'beacon'
            };
            if (known.product) { params.product = known.product; params.price = known.price; }
            send('whop_checkout_click', params);
        }

        if (href.indexOf('buymeacoffee.com/onlinepgp') !== -1) {
            send('bmc_click', {
                placement: link.classList.contains('support-cta-coffee') ? 'support_cta' : 'footer',
                page_path: pagePath(),
                transport_type: 'beacon'
            });
        }

        if (href.indexOf('go.getproton.me') !== -1) {
            send('proton_affiliate_click', {
                page_path: pagePath(),
                transport_type: 'beacon'
            });
        }

        if (link.hasAttribute('data-checklist-download')) {
            send('checklist_download', { page_path: pagePath() });
        }
    }

    function toolFor(el, eventType) {
        for (var i = 0; i < TOOL_BUTTONS.length; i++) {
            var rule = TOOL_BUTTONS[i];
            var match = closestMatch(el, rule.sel);
            if (!match) continue;
            if (eventType === 'change' && match.tagName !== 'INPUT') continue;
            if (eventType === 'click' && match.tagName === 'INPUT' && match.type === 'file') continue;
            return rule.tool;
        }
        return null;
    }

    function onToolAction(event) {
        var tool = toolFor(event.target, event.type);
        if (!tool || usedTools[tool]) return;
        usedTools[tool] = true;
        send('tool_used', { tool_name: tool, page_path: pagePath() });
    }

    function onNewsletterSuccess(event) {
        var form = event.target;
        if (!form || !form.classList || !form.classList.contains('newsletter-form')) return;
        send('newsletter_submit', { page_path: pagePath() });
    }

    document.addEventListener('click', onLinkActivate, true);
    document.addEventListener('auxclick', function (event) { if (event.button === 1) onLinkActivate(event); }, true);
    document.addEventListener('click', onToolAction, true);
    document.addEventListener('change', onToolAction, true);
    document.addEventListener('onlinepgp:newsletter-success', onNewsletterSuccess);

    if (pagePath().indexOf('/guide/checklist/ready/') === 0) {
        send('checklist_confirmed', { page_path: pagePath() });
    }
})();
