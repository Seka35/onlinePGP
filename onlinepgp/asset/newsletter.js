/* OnlinePGP Security Watch newsletter signup.
 * Progressive enhancement for every form.newsletter-form: sends the form to
 * /api/newsletter/subscribe.php with fetch and shows the result inline.
 * Only the email address is sent. No cookies, no third-party scripts.
 */
(function () {
    'use strict';

    function setStatus(form, text, kind) {
        var el = form.querySelector('.newsletter-status');
        if (!el) return;
        el.textContent = text;
        el.className = 'newsletter-status' + (kind ? ' is-' + kind : '');
    }

    function init(form) {
        var ts = form.querySelector('input[name="ts"]');
        if (ts) ts.value = String(Date.now());

        form.addEventListener('submit', function (event) {
            event.preventDefault();
            var email = form.querySelector('input[name="email"]');
            var consent = form.querySelector('input[name="consent"]');
            var button = form.querySelector('button[type="submit"]');

            if (!email.value.trim() || !email.checkValidity()) {
                setStatus(form, 'Please enter a valid email address.', 'error');
                email.setAttribute('aria-invalid', 'true');
                email.focus();
                return;
            }
            email.removeAttribute('aria-invalid');
            if (consent && !consent.checked) {
                setStatus(form, 'Please tick the box to confirm you want the weekly email.', 'error');
                consent.focus();
                return;
            }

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
                    try { form.dispatchEvent(new CustomEvent('onlinepgp:newsletter-success', { bubbles: true })); } catch (e) { /* analytics only */ }
                    form.classList.add('is-done');
                    setStatus(form, data.message || 'Almost done. Check your inbox and click the link to confirm your subscription.', 'success');
                    var fields = form.querySelector('.newsletter-fields');
                    if (fields) fields.hidden = true;
                    var status = form.querySelector('.newsletter-status');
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

    function start() {
        var forms = document.querySelectorAll('form.newsletter-form');
        for (var i = 0; i < forms.length; i++) init(forms[i]);
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();
