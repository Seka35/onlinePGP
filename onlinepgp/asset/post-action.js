/* onlinePGP post-action module.
 * 1. Sends tool_action_completed to GA4 every time a visitor finishes a free tool action.
 * 2. Reveals the contextual affiliate card of standalone tools only after the result is shown.
 * 3. Shows one small Traceless guide / Buy me a coffee card, once per visitor, about 1.2 s
 *    after a successful action. Never on page load. Nothing typed by visitors is read or sent.
 */
(function () {
    'use strict';

    var POPUP_KEY = 'onlinepgp_post_action_popup_v1';
    var POPUP_DELAY_MS = 1200;
    var BMC_URL = 'https://buymeacoffee.com/onlinepgp';

    var GUIDES = {
        traceless: {
            href: '/guide/',
            cover: '/static/guide/traceless-cover-480.webp',
            alt: 'Cover of the Traceless privacy guide PDF',
            eyebrow: 'Privacy guide · 88 page PDF',
            title: 'Go further with the Traceless guide',
            bullets: [
                'Clear actions in priority order for your accounts, phone and passwords',
                'Metadata, browsing, 2FA and PGP explained step by step',
                'A 30 day plan and printable checklists'
            ],
            cta: 'Get the Traceless Guide ($9)'
        },
        advanced: {
            href: '/guide/advanced/',
            cover: '/static/guide/traceless-advanced-cover-480.webp',
            alt: 'Cover of the Traceless Advanced field manual PDF',
            eyebrow: 'Field manual · 121 page PDF',
            title: 'Take your PGP setup further',
            bullets: [
                'Offline PGP keys and verification steps that hold up',
                'Hardened Linux, Tails, Whonix and Qubes, Tor in depth',
                'A verification step for every protection'
            ],
            cta: 'Get Traceless Advanced ($29)'
        }
    };

    function send(name, params) {
        if (typeof window.gtag !== 'function') return;
        try { window.gtag('event', name, params || {}); } catch (e) { /* never break the page */ }
    }

    function $(id) { return document.getElementById(id); }
    function hasClass(el, c) { return !!el && el.classList.contains(c); }
    function visible(el) { return !!el && !el.hidden; }
    function val(id) { var el = $(id); return el ? String(el.value || '').trim() : ''; }

    /* Each rule: tool name, action type, the elements to watch, and a check that returns
     * 'ok' (free value delivered), 'fail' (finished without value) or null (no result yet). */
    function statusRule(tool, action, statusId, okWhen) {
        return {
            tool: tool, action: action, watch: [statusId],
            check: function () {
                var s = $(statusId);
                if (!s) return null;
                if (okWhen) return okWhen() ? 'ok' : (hasClass(s, 'error') ? 'fail' : null);
                if (hasClass(s, 'success')) return 'ok';
                if (hasClass(s, 'error')) return 'fail';
                return null;
            }
        };
    }
    function leakRule(tool, outId) {
        return {
            tool: tool, action: 'check', watch: [outId],
            check: function () {
                var out = $(outId);
                if (!visible(out)) return null;
                if (out.querySelector('.leak-bad, .leak-good')) return 'ok';
                if (out.querySelector('.leak-error')) return 'fail';
                return null;
            }
        };
    }
    function stegoRule(action, statusId, resultId) {
        return {
            tool: 'image-steganography', action: action, watch: [statusId, resultId],
            check: function () {
                var s = $(statusId);
                if (hasClass(s, 'error')) return 'fail';
                return visible($(resultId)) && hasClass(s, 'success') ? 'ok' : null;
            }
        };
    }
    function cleanRule(tool, resultsId) {
        return {
            tool: tool, action: 'clean', watch: [resultsId], subtree: true,
            check: function () {
                var r = $(resultsId);
                return r && r.querySelector('.exif-result.is-done') ? 'ok' : null;
            }
        };
    }

    var RULES = [
        statusRule('encrypt', 'encrypt', 'statusEncrypt'),
        statusRule('decrypt', 'decrypt', 'statusDecrypt'),
        statusRule('sign', 'sign', 'statusSign'),
        statusRule('verify', 'verify', 'statusVerify'),
        statusRule('pgp-file-encryption', 'encrypt', 'encFileStatus'),
        statusRule('pgp-file-encryption', 'decrypt', 'decFileStatus'),
        leakRule('password-leak-checker', 'pwLeakResult'),
        leakRule('data-breach-checker', 'breachResult'),
        cleanRule('exif-remover', 'exifResults'),
        cleanRule('video-metadata-remover', 'vmrResults'),
        stegoRule('hide', 'stegoEncStatus', 'stegoEncResult'),
        stegoRule('reveal', 'stegoDecStatus', 'stegoDecResult')
    ];

    /* The visitor asked for the $9 guide, so every tool points to Traceless. */
    var PGP_TOOLS = {};
    function guideVariant(tool) { return PGP_TOOLS[tool] ? 'advanced' : 'traceless'; }

    /* Standalone tools whose affiliate card sits in the tool panel: show it with the result. */
    var CONTEXT_CARDS = {
        'password-leak-checker': 1, 'data-breach-checker': 1, 'password-generator': 1,
        'exif-remover': 1, 'video-metadata-remover': 1, 'image-steganography': 1, 'pgp-file-encryption': 1
    };

    function popupSeen() {
        try { return localStorage.getItem(POPUP_KEY) === '1'; } catch (e) { return false; }
    }
    function markPopupSeen() {
        try { localStorage.setItem(POPUP_KEY, '1'); } catch (e) { /* private mode: still once per page */ }
    }

    var popupEl = null;
    var popupTimer = null;
    var popupDone = false;
    var sessionShown = false;

    function el(tag, cls, text) {
        var n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text) n.textContent = text;
        return n;
    }

    function closePopup(reason, tool, variant) {
        if (!popupEl) return;
        var node = popupEl;
        popupEl = null;
        node.classList.remove('is-open');
        setTimeout(function () { if (node.parentNode) node.parentNode.removeChild(node); }, 220);
        document.removeEventListener('keydown', onKey);
        if (reason) send('post_action_popup_click', { button: reason, tool_name: tool, guide_variant: variant });
    }

    var onKey = function () {};

    function showPopup(tool) {
        if (popupDone || sessionShown || popupSeen()) return;
        sessionShown = true;
        markPopupSeen();
        var variant = guideVariant(tool);
        var g = GUIDES[variant];

        var card = el('aside', 'post-action-popup');
        card.setAttribute('role', 'dialog');
        card.setAttribute('aria-labelledby', 'postActionTitle');
        card.setAttribute('data-guide-variant', variant);

        var close = el('button', 'post-action-close');
        close.type = 'button';
        close.setAttribute('aria-label', 'Close');
        close.innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true" focusable="false"><path d="M6 6l12 12M18 6L6 18"/></svg>';

        var thanks = el('p', 'post-action-thanks');
        thanks.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M20 6L9 17l-5-5"/></svg>';
        thanks.appendChild(document.createTextNode('Done. This tool is 100% free.'));

        var figure = el('a', 'post-action-cover');
        figure.href = g.href;
        figure.setAttribute('tabindex', '-1');
        figure.setAttribute('aria-hidden', 'true');
        var img = document.createElement('img');
        img.src = g.cover;
        img.width = 480;
        img.height = 679;
        img.alt = '';
        img.decoding = 'async';
        figure.appendChild(img);

        var body = el('div', 'post-action-body');
        body.appendChild(thanks);
        body.appendChild(el('p', 'post-action-eyebrow', g.eyebrow));
        var title = el('p', 'post-action-title', g.title);
        title.id = 'postActionTitle';
        body.appendChild(title);
        var ul = el('ul', 'post-action-bullets');
        g.bullets.forEach(function (b) { ul.appendChild(el('li', null, b)); });
        body.appendChild(ul);

        var actions = el('div', 'post-action-actions');
        var guide = el('a', 'btn post-action-guide', g.cta);
        guide.href = g.href;
        var coffee = el('a', 'btn post-action-coffee');
        coffee.href = BMC_URL;
        coffee.target = '_blank';
        coffee.rel = 'noopener noreferrer';
        coffee.innerHTML = '<svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M17 8h1a4 4 0 1 1 0 8h-1"/><path d="M3 8h14v9a4 4 0 0 1-4 4H7a4 4 0 0 1-4-4Z"/><line x1="6" x2="6" y1="2" y2="4"/><line x1="10" x2="10" y1="2" y2="4"/><line x1="14" x2="14" y1="2" y2="4"/></svg>';
        coffee.appendChild(document.createTextNode('Buy me a coffee'));
        actions.appendChild(guide);
        actions.appendChild(coffee);

        card.appendChild(close);
        card.appendChild(figure);
        card.appendChild(body);
        card.appendChild(actions);
        document.body.appendChild(card);
        popupEl = card;

        close.addEventListener('click', function () { closePopup('dismiss', tool, variant); });
        guide.addEventListener('click', function () {
            send('post_action_popup_click', { button: 'guide', tool_name: tool, guide_variant: variant });
            setTimeout(function () { closePopup(null); }, 300);
        });
        coffee.addEventListener('click', function () {
            send('post_action_popup_click', { button: 'coffee', tool_name: tool, guide_variant: variant });
        });
        onKey = function (e) { if (e.key === 'Escape') closePopup('dismiss', tool, variant); };
        document.addEventListener('keydown', onKey);

        requestAnimationFrame(function () { requestAnimationFrame(function () { card.classList.add('is-open'); }); });
        send('post_action_popup_view', { tool_name: tool, guide_variant: variant });
    }

    function schedulePopup(tool) {
        if (popupDone || sessionShown || popupTimer || popupSeen()) return;
        popupTimer = setTimeout(function () {
            popupTimer = null;
                showPopup(tool);
        }, POPUP_DELAY_MS);
    }

    /* Contextual affiliate cards on standalone tools */
    function contextCards() {
        return Array.prototype.slice.call(document.querySelectorAll('.tool-panel > aside.proton-affiliate-card:not([data-proton-affiliate])'));
    }
    function partnerOf(link) {
        var label = (link.textContent || '').toLowerCase();
        var m = /proton\s+(pass|mail|vpn|drive|lumo)/.exec(label);
        if (m) return 'proton-' + m[1];
        var o = /offer_id=(\d+)/.exec(link.getAttribute('href') || '');
        return o ? 'proton-offer-' + o[1] : 'unknown';
    }
    var pageTool = null;
    function setupContextCards() {
        if (!pageTool || !CONTEXT_CARDS[pageTool]) return;
        contextCards().forEach(function (card) {
            card.classList.add('post-action-context');
            card.hidden = true;
            var link = card.querySelector('a[href*="go.getproton.me"]');
            if (link) {
                link.setAttribute('data-post-action-affiliate', partnerOf(link));
                link.addEventListener('click', function () {
                    send('contextual_affiliate_click', { partner: link.getAttribute('data-post-action-affiliate'), tool_name: pageTool });
                });
            }
        });
    }
    function revealContextCards() {
        contextCards().forEach(function (card) {
            if (card.hidden && card.classList.contains('post-action-context')) card.hidden = false;
        });
    }

    function complete(rule, state) {
        send('tool_action_completed', { tool_name: rule.tool, action_type: rule.action });
        if (state === 'ok') {
            revealContextCards();
            schedulePopup(rule.tool);
        }
    }

    function evaluate(rule) {
        var state = null;
        try { state = rule.check(); } catch (e) { state = null; }
        if (state === rule.last) return;
        var prev = rule.last;
        rule.last = state;
        if (state === 'ok') complete(rule, state);
    }

    function init() {
        var path = location.pathname;
        var active = RULES.filter(function (r) { return r.watch.some(function (id) { return !!$(id); }); });
        var pwOut = $('pwOutput');
        if (!active.length && !pwOut) return;

        var m = /^\/tools\/([a-z0-9-]+)\/?$/.exec(path);
        if (m) pageTool = m[1];
        else if (active.length) pageTool = active[0].tool;
        setupContextCards();

        active.forEach(function (rule) {
            rule.last = null;
            rule.watch.forEach(function (id) {
                var target = $(id);
                new MutationObserver(function () { evaluate(rule); }).observe(target, {
                    attributes: true, childList: true, characterData: true, subtree: true
                });
            });
        });

        /* Setting a textarea value from script fires no mutation, so poll after a key generation click. */
        var pubOut = $('publicKey');
        if (pubOut) {
            document.addEventListener('click', function (e) {
                var b = e.target && e.target.closest ? e.target.closest('button[onclick="generateKeys()"]') : null;
                if (!b) return;
                var before = pubOut.value;
                var n = 0;
                var t = setInterval(function () {
                    n++;
                    if (pubOut.value && pubOut.value !== before) {
                        clearInterval(t);
                        complete({ tool: 'pgp-key-generator', action: 'generate' }, 'ok');
                    } else if (n > 600) clearInterval(t);
                }, 250);
            }, true);
        }

        if (pwOut) {
            pageTool = pageTool || 'password-generator';
            setupContextCards();
            var lastValue = pwOut.value;
            var onPw = function () {
                if (pwOut.value && pwOut.value !== lastValue) {
                    lastValue = pwOut.value;
                    complete({ tool: 'password-generator', action: 'generate' }, 'ok');
                }
            };
            ['input', 'change'].forEach(function (ev) { pwOut.addEventListener(ev, onPw); });
            /* Programmatic value changes do not fire events: poll lightly after a generate click. */
            document.addEventListener('click', function (e) {
                var b = e.target && e.target.closest ? e.target.closest('button[onclick^="generatePass"]') : null;
                if (!b) return;
                var n = 0;
                var t = setInterval(function () { onPw(); if (++n > 10) clearInterval(t); }, 100);
            }, true);
        }
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
})();
