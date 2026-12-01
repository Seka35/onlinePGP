/* OnlinePGP PWA helper: registers the service worker, shows a discreet
 * "Install app / Works offline" hint in the footer, and an offline badge. */
(function () {
    'use strict';
    var supportsSW = 'serviceWorker' in navigator && window.isSecureContext;

    if (supportsSW) {
        window.addEventListener('load', function () {
            navigator.serviceWorker.register('/sw.js', { scope: '/' }).catch(function () {});
        });
    }

    var deferredPrompt = null;
    var installBtn = null;
    var standalone = window.matchMedia && window.matchMedia('(display-mode: standalone)').matches;

    function buildHint() {
        var footer = document.querySelector('.site-footer .footer-inner');
        if (!footer || document.getElementById('pwa-hint')) return;
        var p = document.createElement('p');
        p.id = 'pwa-hint';
        p.className = 'pwa-hint';
        var icon = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M5 21h14"/></svg>';
        var text = supportsSW
            ? (standalone ? 'Running as an app. The PGP tools work offline.' : 'Works offline: the PGP tools keep working after your first visit, even without a connection.')
            : 'Tip: open this site over HTTPS in a modern browser to use it offline.';
        p.innerHTML = icon + '<span>' + text + '</span>';
        installBtn = document.createElement('button');
        installBtn.type = 'button';
        installBtn.className = 'pwa-install-btn';
        installBtn.textContent = 'Install app';
        installBtn.hidden = true;
        installBtn.addEventListener('click', function () {
            if (!deferredPrompt) return;
            deferredPrompt.prompt();
            deferredPrompt.userChoice.finally(function () {
                deferredPrompt = null;
                installBtn.hidden = true;
            });
        });
        p.appendChild(installBtn);
        footer.appendChild(p);
        if (deferredPrompt) installBtn.hidden = false;
    }

    window.addEventListener('beforeinstallprompt', function (e) {
        e.preventDefault();
        deferredPrompt = e;
        if (installBtn) installBtn.hidden = false;
    });
    window.addEventListener('appinstalled', function () {
        deferredPrompt = null;
        if (installBtn) installBtn.hidden = true;
    });

    var badge = null;
    function updateOnline() {
        if (!badge) {
            badge = document.createElement('div');
            badge.id = 'offline-indicator';
            badge.className = 'offline-indicator';
            badge.setAttribute('role', 'status');
            badge.setAttribute('aria-live', 'polite');
            badge.innerHTML = '<span class="offline-dot" aria-hidden="true"></span><span>You are offline. The PGP tools still work locally.</span>';
            document.body.appendChild(badge);
        }
        var offline = navigator.onLine === false;
        badge.hidden = !offline;
        document.documentElement.classList.toggle('is-offline', offline);
    }

    function init() {
        buildHint();
        updateOnline();
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
    window.addEventListener('online', updateOnline);
    window.addEventListener('offline', updateOnline);
})();
