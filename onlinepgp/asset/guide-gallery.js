/* Product style preview gallery under the cover on the guide sales pages
 * (/guide/, /guide/advanced/, /guide/ai/). Progressive enhancement: without
 * this file every thumbnail is a plain link that opens the full page image.
 * With it, a thumbnail swaps the main image and the main image opens a full
 * screen lightbox (arrows, Escape, click on the backdrop, swipe).
 * No cookies, no storage, no network request other than the page images.
 */
(function () {
    'use strict';

    var galleries = document.querySelectorAll('[data-guide-gallery]');
    if (!galleries.length) return;

    var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    function buildLightbox() {
        var box = document.createElement('div');
        box.className = 'guide-lightbox';
        box.setAttribute('role', 'dialog');
        box.setAttribute('aria-modal', 'true');
        box.setAttribute('aria-label', 'Page preview, full screen');
        box.hidden = true;
        box.innerHTML =
            '<div class="guide-lightbox-bar">' +
                '<span class="guide-lightbox-count" data-lb-count aria-live="polite"></span>' +
                '<button type="button" class="guide-lightbox-btn guide-lightbox-close" data-lb-close aria-label="Close the preview">' +
                    '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true" focusable="false"><line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/></svg>' +
                '</button>' +
            '</div>' +
            '<button type="button" class="guide-lightbox-btn guide-lightbox-nav guide-lightbox-prev" data-lb-prev aria-label="Previous page">' +
                '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><polyline points="15 5 8 12 15 19"/></svg>' +
            '</button>' +
            '<figure class="guide-lightbox-figure">' +
                '<img class="guide-lightbox-img" data-lb-img alt="" decoding="async">' +
                '<figcaption class="guide-lightbox-caption" data-lb-caption></figcaption>' +
            '</figure>' +
            '<button type="button" class="guide-lightbox-btn guide-lightbox-nav guide-lightbox-next" data-lb-next aria-label="Next page">' +
                '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><polyline points="9 5 16 12 9 19"/></svg>' +
            '</button>';
        document.body.appendChild(box);
        return box;
    }

    var lb = null;
    var state = { items: [], index: 0, opener: null, onChange: null, scrollY: 0 };

    function renderLightbox() {
        var item = state.items[state.index];
        var img = lb.querySelector('[data-lb-img]');
        img.src = item.full;
        img.alt = item.alt;
        lb.querySelector('[data-lb-caption]').textContent = item.caption;
        lb.querySelector('[data-lb-count]').textContent = (state.index + 1) + ' / ' + state.items.length;
        // Preload neighbours so arrows feel instant.
        [state.index + 1, state.index - 1].forEach(function (i) {
            var n = state.items[(i + state.items.length) % state.items.length];
            if (n && n.full !== item.full) { var p = new Image(); p.src = n.full; }
        });
    }

    function step(delta) {
        var len = state.items.length;
        state.index = (state.index + delta + len) % len;
        renderLightbox();
        if (state.onChange) state.onChange(state.index);
    }

    function openLightbox(items, index, opener, onChange) {
        if (!lb) {
            lb = buildLightbox();
            lb.addEventListener('click', function (e) {
                if (e.target.closest('[data-lb-close]')) { closeLightbox(); return; }
                if (e.target.closest('[data-lb-prev]')) { step(-1); return; }
                if (e.target.closest('[data-lb-next]')) { step(1); return; }
                // Click on the backdrop or around the image closes the lightbox.
                if (!e.target.closest('.guide-lightbox-img') && !e.target.closest('.guide-lightbox-caption')) closeLightbox();
            });
            var startX = null, startY = null;
            lb.addEventListener('touchstart', function (e) {
                if (e.touches.length !== 1) { startX = null; return; }
                startX = e.touches[0].clientX; startY = e.touches[0].clientY;
            }, { passive: true });
            lb.addEventListener('touchend', function (e) {
                if (startX === null) return;
                var t = e.changedTouches[0];
                var dx = t.clientX - startX, dy = t.clientY - startY;
                startX = null;
                if (Math.abs(dx) > 50 && Math.abs(dx) > Math.abs(dy) * 1.5) step(dx < 0 ? 1 : -1);
            }, { passive: true });
        }
        state.items = items;
        state.index = index;
        state.opener = opener;
        state.onChange = onChange;
        state.scrollY = window.pageYOffset || 0;
        renderLightbox();
        lb.hidden = false;
        document.documentElement.classList.add('guide-lightbox-open');
        if (!reduceMotion) {
            lb.classList.remove('is-visible');
            void lb.offsetWidth;
            lb.classList.add('is-visible');
        } else {
            lb.classList.add('is-visible');
        }
        lb.querySelector('[data-lb-close]').focus();
    }

    function closeLightbox() {
        if (!lb || lb.hidden) return;
        lb.hidden = true;
        lb.classList.remove('is-visible');
        document.documentElement.classList.remove('guide-lightbox-open');
        if (state.opener && document.contains(state.opener)) state.opener.focus({ preventScroll: true });
    }

    document.addEventListener('keydown', function (e) {
        if (!lb || lb.hidden) return;
        if (e.key === 'Escape') { e.preventDefault(); closeLightbox(); }
        else if (e.key === 'ArrowLeft') { e.preventDefault(); step(-1); }
        else if (e.key === 'ArrowRight') { e.preventDefault(); step(1); }
        else if (e.key === 'Tab') {
            var focusables = Array.prototype.slice.call(lb.querySelectorAll('button'));
            var first = focusables[0], last = focusables[focusables.length - 1];
            if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
            else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
            else if (focusables.indexOf(document.activeElement) === -1) { e.preventDefault(); first.focus(); }
        }
    });

    Array.prototype.forEach.call(galleries, function (gallery) {
        var main = gallery.querySelector('[data-gallery-main]');
        var img = main && main.querySelector('img');
        var caption = gallery.querySelector('[data-gallery-caption]');
        var thumbs = Array.prototype.slice.call(gallery.querySelectorAll('[data-gallery-thumb]'));
        if (!main || !img || !thumbs.length) return;

        var items = thumbs.map(function (t) {
            return {
                full: t.getAttribute('data-full'),
                src: t.getAttribute('data-src'),
                srcset: t.getAttribute('data-srcset') || '',
                w: t.getAttribute('data-w'),
                h: t.getAttribute('data-h'),
                caption: t.getAttribute('data-caption') || '',
                alt: t.getAttribute('data-alt') || ''
            };
        });
        var current = 0;

        function select(index) {
            var item = items[index];
            if (!item) return;
            current = index;
            img.removeAttribute('fetchpriority');
            if (item.srcset) img.setAttribute('srcset', item.srcset);
            else img.removeAttribute('srcset');
            img.src = item.src;
            img.alt = item.alt;
            if (item.w) img.setAttribute('width', item.w);
            if (item.h) img.setAttribute('height', item.h);
            main.href = item.full;
            if (caption) caption.textContent = item.caption;
            thumbs.forEach(function (t, i) {
                if (i === index) t.setAttribute('aria-current', 'true');
                else t.removeAttribute('aria-current');
            });
            // On mobile the strip scrolls sideways: keep the selected thumbnail visible.
            var active = thumbs[index];
            if (active && active.scrollIntoView) {
                try { active.scrollIntoView({ behavior: reduceMotion ? 'auto' : 'smooth', inline: 'nearest', block: 'nearest' }); }
                catch (err) { active.scrollIntoView(false); }
            }
        }

        thumbs.forEach(function (t, i) {
            t.addEventListener('click', function (e) {
                if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
                e.preventDefault();
                select(i);
            });
            t.addEventListener('keydown', function (e) {
                var next = null;
                if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = (i + 1) % thumbs.length;
                else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = (i - 1 + thumbs.length) % thumbs.length;
                if (next === null) return;
                e.preventDefault();
                select(next);
                thumbs[next].focus();
            });
        });

        main.addEventListener('click', function (e) {
            if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
            e.preventDefault();
            openLightbox(items, current, main, select);
        });

        gallery.classList.add('is-enhanced');
    });
})();
