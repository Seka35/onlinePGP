/* onlinePGP free checklist signup.
 * Progressive enhancement. Without this file the form is a plain POST to
 * /api/checklist/subscribe.php and works the same. With it, the form is sent
 * with fetch and the answer is shown inline.
 * Only the email address is sent. No cookies, no third-party scripts.
 */
(function () {
    'use strict';

    function setStatus(form, text, kind) {
        var el = form.querySelector('.checklist-status');
        if (!el) return;
        el.textContent = text;
        el.className = 'checklist-status' + (kind ? ' is-' + kind : '');
    }

    function init(form) {
        var ts = form.querySelector('input[name="ts"]');
        if (ts) ts.value = String(Date.now());

        form.addEventListener('submit', function (event) {
            var email = form.querySelector('input[name="email"]');
            var consent = form.querySelector('input[name="consent"]');
            var button = form.querySelector('button[type="submit"]');

            if (!email.value.trim() || !email.checkValidity()) {
                event.preventDefault();
                setStatus(form, 'Please enter a valid email address.', 'error');
                email.setAttribute('aria-invalid', 'true');
                email.focus();
                return;
            }
            email.removeAttribute('aria-invalid');
            if (consent && !consent.checked) {
                event.preventDefault();
                setStatus(form, 'Please tick the box to confirm you want the checklist and the occasional emails.', 'error');
                consent.focus();
                return;
            }
            if (!window.fetch || !window.FormData) return; // let the plain form post go through

            event.preventDefault();
            button.disabled = true;
            form.setAttribute('aria-busy', 'true');
            setStatus(form, 'Sending...', 'pending');

            fetch(form.action, {
                method: 'POST',
                body: new FormData(form),
                credentials: 'same-origin',
                headers: { 'Accept': 'application/json' }
            }).then(function (res) {
                return res.json().catch(function () { return { ok: false }; });
            }).then(function (data) {
                if (data && data.ok) {
                    if (typeof window.gtag === 'function') {
                        window.gtag('event', 'checklist_submit', {
                            form_location: window.location.pathname === '/' ? 'home' : 'guide',
                            page_path: window.location.pathname
                        });
                    }
                    form.classList.add('is-done');
                    setStatus(form, data.message || 'Almost done. Check your inbox and click the link to get your checklist. Don\'t see it? Check your Promotions or Spam folder.', 'success');
                    var fields = form.querySelector('.checklist-fields');
                    if (fields) fields.hidden = true;
                    var status = form.querySelector('.checklist-status');
                    if (status) { status.setAttribute('tabindex', '-1'); status.focus(); }
                } else {
                    setStatus(form, (data && data.error) || 'Something went wrong. Please try again later.', 'error');
                }
            }).catch(function () {
                setStatus(form, 'Network error. Please check your connection and try again.', 'error');
            }).then(function () {
                button.disabled = false;
                form.removeAttribute('aria-busy');
            });
        });
    }

    /* "Ready" page: the download token comes in the URL fragment (never sent to the server). */
    function initDownload() {
        var link = document.querySelector('a[data-checklist-download]');
        if (!link) return;
        var m = /[#&]t=([0-9]{9,11}\.[A-Za-z0-9_-]{20,64})/.exec(window.location.hash || '');
        if (!m) return;
        link.setAttribute('href', '/api/checklist/download.php?t=' + m[1]);
        link.hidden = false;
        var fallback = document.querySelector('[data-checklist-fallback]');
        if (fallback) fallback.hidden = true;
        if (window.history && history.replaceState) {
            history.replaceState(null, '', window.location.pathname);
        }
    }

    function start() {
        var forms = document.querySelectorAll('form.checklist-form');
        for (var i = 0; i < forms.length; i++) init(forms[i]);
        initDownload();
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();
