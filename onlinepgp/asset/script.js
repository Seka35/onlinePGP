const TAB_HASHES = {
    keygen: 'tab-keygen',
    keys: 'tab-keygen',
    generate: 'tab-keygen',
    encrypt: 'tab-encrypt',
    decrypt: 'tab-decrypt',
    sign: 'tab-sign',
    verify: 'tab-verify'
};

const HASH_BY_TAB = {
    'tab-keygen': 'keygen',
    'tab-encrypt': 'encrypt',
    'tab-decrypt': 'decrypt',
    'tab-sign': 'sign',
    'tab-verify': 'verify'
};

function normalizePathname(pathname) {
    const path = (pathname || '/').replace(/\/+$/, '');
    return path === '' ? '/' : path;
}

function pathDefaultTab() {
    const path = normalizePathname(window.location.pathname);
    if (path === '/decrypt') return 'tab-decrypt';
    if (path === '/encrypt') return 'tab-encrypt';
    if (path === '/sign') return 'tab-sign';
    if (path === '/verify') return 'tab-verify';
    if (path === '/pgp-key-generator') return 'tab-keygen';
    return null;
}

function tabIdFromLocation() {
    const raw = (window.location.hash || '').replace(/^#/, '').toLowerCase();
    if (raw && TAB_HASHES[raw]) return TAB_HASHES[raw];
    return pathDefaultTab();
}

function syncTabHash(tabId) {
    const path = normalizePathname(window.location.pathname);
    if (path !== '/') return;
    const hash = HASH_BY_TAB[tabId];
    if (!hash) return;
    const next = '#' + hash;
    if (window.location.hash !== next) {
        if (history.replaceState) {
            history.replaceState(null, '', next);
        }
    }
}

function switchTab(tabId, options) {
    options = options || {};
    document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
    document.querySelectorAll('.tab-btn').forEach(b => {
        b.classList.remove('active');
        b.setAttribute('aria-selected', 'false');
    });
    const pane = document.getElementById(tabId);
    if (pane) pane.classList.add('active');
    const btn = document.querySelector(`[data-tab="${tabId}"]`);
    if (btn) {
        btn.classList.add('active');
        btn.setAttribute('aria-selected', 'true');
        if (options.scroll !== false) {
            const behavior = options.smooth === false ? 'auto' : 'smooth';
            btn.scrollIntoView({ behavior: behavior, inline: 'center', block: 'nearest' });
        }
    }
    if (options.updateHash !== false) {
        syncTabHash(tabId);
    }
}

function applyTabFromLocation() {
    if (!document.querySelector('.tool-tabs')) return;
    const tabId = tabIdFromLocation();
    if (tabId && document.getElementById(tabId)) {
        switchTab(tabId, { updateHash: false, scroll: false });
    }
}

const PROTON_DISMISS_PREFIX = 'opgp_proton_dismissed_';
const PROTON_DISMISS_MS = 7 * 24 * 60 * 60 * 1000;

function isProtonDismissed(kind) {
    try {
        const raw = localStorage.getItem(PROTON_DISMISS_PREFIX + kind);
        if (!raw) return false;
        if (Date.now() - Number(raw) < PROTON_DISMISS_MS) return true;
        localStorage.removeItem(PROTON_DISMISS_PREFIX + kind);
    } catch (_) {}
    return false;
}

function dismissProtonCard(card) {
    const kind = card.dataset.protonKind || 'mail';
    try {
        localStorage.setItem(PROTON_DISMISS_PREFIX + kind, String(Date.now()));
    } catch (_) {}
    document.querySelectorAll('[data-proton-affiliate="result"][data-proton-kind="' + kind + '"]').forEach(function (c) {
        c.hidden = true;
    });
    const prev = card.previousElementSibling;
    const target = prev && prev.matches('button, a, textarea') ? prev : card.closest('.tab-pane');
    if (target) {
        if (!target.matches('button, a, textarea')) target.setAttribute('tabindex', '-1');
        target.focus({ preventScroll: true });
    }
}

function ensureProtonDismissButton(card) {
    if (card.querySelector('.proton-affiliate-close')) return;
    const kind = card.dataset.protonKind || 'mail';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'proton-affiliate-close';
    btn.setAttribute('aria-label', 'Dismiss this ' + (kind === 'pass' ? 'Proton Pass' : 'Proton Mail') + ' suggestion for a few days');
    btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true" focusable="false"><path d="M6 6l12 12M18 6L6 18"/></svg>';
    btn.addEventListener('click', function () { dismissProtonCard(card); });
    card.appendChild(btn);
}

function setProtonResultCard(tabId, visible) {
    const pane = document.getElementById(tabId);
    if (!pane) return;
    const card = pane.querySelector('[data-proton-affiliate="result"]');
    if (!card) return;
    const show = visible && !isProtonDismissed(card.dataset.protonKind || 'mail');
    if (show) ensureProtonDismissButton(card);
    card.hidden = !show;
}

function setToolStatus(statusId, message, type) {
    const el = document.getElementById(statusId);
    if (!el) return;
    el.className = 'tool-status ' + (type || '');
    el.textContent = message;
}

function toggleSection(sectionId) {
    const sections = document.querySelectorAll('.section-content');
    sections.forEach(section => {
        if (section.id !== sectionId) {
            section.style.display = 'none';
        }
    });
    const selectedSection = document.getElementById(sectionId);
    if (selectedSection) {
        selectedSection.style.display = selectedSection.style.display === 'block' ? 'none' : 'block';
    }
}

async function encryptMessage() {
    try {
        const publicKey = document.getElementById("publicKeyEncrypt").value.trim();
        const plainText = document.getElementById("plainText").value;
        if (!publicKey || !plainText) {
            setToolStatus("statusEncrypt", "Please provide both a recipient public key and a message.", "warn");
            return;
        }
        const encryptionKeys = await openpgp.readKeys({ armoredKeys: publicKey });
        if (!encryptionKeys || !encryptionKeys.length) throw new Error("Invalid public key.");
        const cipherText = await openpgp.encrypt({
            message: await openpgp.createMessage({ text: plainText }),
            encryptionKeys,
            config: { aeadProtect: false }
        });
        document.getElementById("cipherText").value = cipherText;
        setToolStatus("statusEncrypt", "Message encrypted locally in your browser.", "success");
        setProtonResultCard("tab-encrypt", true);
    } catch (err) {
        setToolStatus("statusEncrypt", "Encryption failed: " + err.message, "error");
        setProtonResultCard("tab-encrypt", false);
    }
}

async function decryptMessage() {
    try {
        const privateKey = document.getElementById("privateKeyDecrypt").value.trim();
        const passphrase = document.getElementById("passphraseDecrypt").value;
        const cipherText = document.getElementById("cipherTextDecrypt").value.trim();
        if (!privateKey || !cipherText) {
            setToolStatus("statusDecrypt", "Please provide your private key and the encrypted message.", "warn");
            return;
        }
        let privateKeyObject = await openpgp.readPrivateKey({ armoredKey: privateKey });
        if (!privateKeyObject.isDecrypted()) {
            try {
                privateKeyObject = await openpgp.decryptKey({ privateKey: privateKeyObject, passphrase });
            } catch (_) {
                throw new Error("Incorrect passphrase for private key.");
            }
        }
        const message = await openpgp.readMessage({ armoredMessage: cipherText });
        const { data: decryptedText } = await openpgp.decrypt({
            message,
            decryptionKeys: privateKeyObject
        });
        document.getElementById("plainTextDecrypt").value = decryptedText;
        setToolStatus("statusDecrypt", "Message decrypted successfully.", "success");
        setProtonResultCard("tab-decrypt", true);
    } catch (err) {
        setToolStatus("statusDecrypt", "Decryption failed: " + err.message, "error");
        setProtonResultCard("tab-decrypt", false);
    }
}

async function signMessage() {
    try {
        const privateKey = document.getElementById("privateKeySign").value.trim();
        const passphrase = document.getElementById("passphraseSign").value;
        const plainText = document.getElementById("plainTextSign").value;
        if (!privateKey || !plainText) {
            setToolStatus("statusSign", "Please provide your private key and a message to sign.", "warn");
            return;
        }
        let privateKeyObject = await openpgp.readPrivateKey({ armoredKey: privateKey });
        if (!privateKeyObject.isDecrypted()) {
            try {
                privateKeyObject = await openpgp.decryptKey({ privateKey: privateKeyObject, passphrase });
            } catch (_) {
                throw new Error("Incorrect passphrase for private key.");
            }
        }
        const signedMessage = await openpgp.sign({
            message: await openpgp.createCleartextMessage({ text: plainText }),
            signingKeys: privateKeyObject
        });
        document.getElementById("signedMessage").value = signedMessage;
        setToolStatus("statusSign", "Message signed locally.", "success");
        setProtonResultCard("tab-sign", true);
    } catch (err) {
        setToolStatus("statusSign", "Signing failed: " + err.message, "error");
        setProtonResultCard("tab-sign", false);
    }
}

async function verifyMessage() {
    const verificationResult = document.getElementById("verifyResult");
    try {
        const publicKey = document.getElementById("publicKeyVerify").value.trim();
        const signedMessage = document.getElementById("signedMessageVerify").value.trim();
        if (!publicKey || !signedMessage) {
            setToolStatus("statusVerify", "Please provide the signer's public key and the signed message.", "warn");
            return;
        }
        const publicKeyObject = await openpgp.readKey({ armoredKey: publicKey });
        const verified = await openpgp.verify({
            message: await openpgp.readCleartextMessage({ cleartextMessage: signedMessage }),
            verificationKeys: publicKeyObject
        });
        let valid = false;
        if (verified.signatures && verified.signatures.length > 0) {
            try {
                await Promise.any(verified.signatures.map((s) => s.verified));
                valid = true;
            } catch (_) {
                valid = false;
            }
        }
        if (valid) {
            verificationResult.style.color = '#34d399';
            const userIds = publicKeyObject.getUserIDs();
            verificationResult.innerText = `Signed by ${userIds.join(', ')} \n Signature is valid.`;
            setToolStatus("statusVerify", "Signature verified.", "success");
            setProtonResultCard("tab-verify", true);
        } else {
            verificationResult.style.color = '#f87171';
            verificationResult.innerText = "Invalid signature.";
            setToolStatus("statusVerify", "Signature is invalid.", "error");
            setProtonResultCard("tab-verify", false);
        }
    } catch (err) {
        if (verificationResult) {
            verificationResult.style.color = '#f87171';
            verificationResult.innerText = "Invalid signature.";
        }
        setToolStatus("statusVerify", "Verification failed: " + err.message, "error");
        setProtonResultCard("tab-verify", false);
    }
}

async function generateKeys() {
    try {
        const name = document.getElementById("name").value.trim();
        const email = document.getElementById("email").value.trim();
        const passphrase = document.getElementById("passphrase").value;

        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(email)) {
            setToolStatus("statusKeygen", "Please enter a valid email address.", "error");
            return;
        }
        if (!passphrase) {
            setToolStatus("statusKeygen", "Warning: generating a key without a passphrase is not recommended. Add a strong passphrase to protect your private key.", "warn");
        } else {
            setToolStatus("statusKeygen", "Generating 2048-bit RSA key pair in your browser...", "success");
        }

        const { privateKey, publicKey } = await openpgp.generateKey({
            type: 'rsa',
            rsaBits: 2048,
            userIDs: [{ name: name || email, email }],
            passphrase: passphrase || undefined,
            format: 'armored',
            config: { v6Keys: false, aeadProtect: false }
        });

        document.getElementById("privateKey").value = privateKey;
        document.getElementById("publicKey").value = publicKey;
        if (passphrase) {
            setToolStatus("statusKeygen", "2048-bit RSA key pair generated locally. Download and back up your private key.", "success");
        }
        setProtonResultCard("tab-keygen", true);
    } catch (err) {
        setToolStatus("statusKeygen", "Key generation failed: " + err.message, "error");
        setProtonResultCard("tab-keygen", false);
    }
}

function copyToClipboard(elementId) {
    const copyText = document.getElementById(elementId);
    if (!copyText || !copyText.value) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(copyText.value).then(() => showCopyMessage("Copied to clipboard!"));
    } else {
        copyText.select();
        copyText.setSelectionRange(0, 99999);
        document.execCommand("copy");
        showCopyMessage("Copied to clipboard!");
    }
}

function showCopyMessage(message) {
    const messageElement = document.createElement('div');
    messageElement.textContent = message;
    messageElement.style.position = 'fixed';
    messageElement.style.bottom = '80px';
    messageElement.style.right = '20px';
    messageElement.style.backgroundColor = '#10b981';
    messageElement.style.color = '#052218';
    messageElement.style.fontWeight = '700';
    messageElement.style.padding = '10px 16px';
    messageElement.style.borderRadius = '10px';
    messageElement.style.zIndex = '1000';

    document.body.appendChild(messageElement);
    setTimeout(() => {
        if (messageElement.parentNode) document.body.removeChild(messageElement);
    }, 2000);
}

function downloadKey(elementId) {
    const key = document.getElementById(elementId).value;
    if (!key) return;
    const fileName = `${elementId}.txt`;
    const element = document.createElement('a');
    element.setAttribute('href', 'data:text/plain;charset=utf-8,' + encodeURIComponent(key));
    element.setAttribute('download', fileName);
    element.style.display = 'none';
    document.body.appendChild(element);
    element.click();
    document.body.removeChild(element);
}

function importKey(elementId) {
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = '.txt,.asc,.pgp,.gpg';
    input.onchange = async (event) => {
        const file = event.target.files[0];
        if (file) {
            const reader = new FileReader();
            reader.onload = (e) => {
                document.getElementById(elementId).value = e.target.result;
            };
            reader.readAsText(file);
        }
    };
    input.click();
}

// Feature flag: set to true to show "Security Watch" in the menu
const ENABLE_VEILLE_NAV = false;

function createVeilleSvg(size) {
    const svgNS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('width', String(size));
    svg.setAttribute('height', String(size));
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');

    const shield = document.createElementNS(svgNS, 'path');
    shield.setAttribute('d', 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z');
    const line = document.createElementNS(svgNS, 'path');
    line.setAttribute('d', 'M12 8v4');
    const dot = document.createElementNS(svgNS, 'circle');
    dot.setAttribute('cx', '12');
    dot.setAttribute('cy', '15.5');
    dot.setAttribute('r', '0.6');
    dot.setAttribute('fill', 'currentColor');

    svg.appendChild(shield);
    svg.appendChild(line);
    svg.appendChild(dot);
    return svg;
}

document.addEventListener('DOMContentLoaded', function () {
    applyTabFromLocation();
    window.addEventListener('hashchange', applyTabFromLocation);
    if (ENABLE_VEILLE_NAV) {
        const isVeillePage = window.location.pathname.startsWith('/veille-cyber/');

        const navLinks = document.querySelector('.nav-links');
        if (navLinks && !navLinks.querySelector('a[href="/veille-cyber/"]')) {
            const li = document.createElement('li');
            const a = document.createElement('a');
            a.href = '/veille-cyber/';
            a.className = 'nav-link-veille';
            if (isVeillePage) a.setAttribute('aria-current', 'page');
            a.appendChild(createVeilleSvg(16));
            const label = document.createElement('span');
            label.textContent = 'Security Watch';
            a.appendChild(label);
            li.appendChild(a);
            navLinks.appendChild(li);
        }

        const mobileTabbar = document.querySelector('.mobile-tabbar');
        if (mobileTabbar && !mobileTabbar.querySelector('a[href="/veille-cyber/"]')) {
            const a = document.createElement('a');
            a.href = '/veille-cyber/';
            a.setAttribute('aria-label', 'Security Watch');
            if (isVeillePage) a.setAttribute('aria-current', 'page');
            a.appendChild(createVeilleSvg(22));
            const sr = document.createElement('span');
            sr.className = 'sr-only';
            sr.textContent = 'Security Watch';
            a.appendChild(sr);
            mobileTabbar.appendChild(a);
        }

        const veilleHomeCard = document.getElementById('latest-cyber-watch');
        if (veilleHomeCard) veilleHomeCard.hidden = false;
    }

    const dd = document.querySelector('.nav-dropdown');
    if (!dd) return;
    const toggle = dd.querySelector('.nav-dropdown-toggle');
    const menu = dd.querySelector('.mega-menu');
    if (!toggle || !menu) return;
    const header = document.querySelector('.site-header');
    let closeTimer = null;

    function cancelClose() {
        if (closeTimer !== null) {
            clearTimeout(closeTimer);
            closeTimer = null;
        }
    }

    function setOpen(open, immediate) {
        if (open) {
            cancelClose();
            dd.classList.add('open');
            toggle.setAttribute('aria-expanded', 'true');
            return;
        }
        function closeNow() {
            dd.classList.remove('open');
            toggle.setAttribute('aria-expanded', 'false');
            closeTimer = null;
        }
        if (immediate) {
            cancelClose();
            closeNow();
            return;
        }
        cancelClose();
        closeTimer = setTimeout(closeNow, 250);
    }

    toggle.addEventListener('click', function (e) {
        e.preventDefault();
        setOpen(!dd.classList.contains('open'), true);
    });

    dd.addEventListener('mouseenter', function () { setOpen(true); });
    /* The mega menu is a descendant of the header but sits below it, and
       Tools is on the right while items span the full header width. Closing
       on .nav-dropdown mouseleave makes the panel collapse as soon as the
       pointer leaves the small trigger, including on a diagonal path toward
       a link. Close only when the pointer leaves the header (and thus the
       menu), and keep a short delay so a brief gap still stays open. */
    if (header) {
        header.addEventListener('mouseenter', function () {
            if (closeTimer !== null) cancelClose();
        });
        header.addEventListener('mouseleave', function () { setOpen(false); });
    } else {
        dd.addEventListener('mouseleave', function () { setOpen(false); });
    }
    dd.addEventListener('focusout', function (e) {
        if (!dd.contains(e.relatedTarget)) setOpen(false, true);
    });
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') setOpen(false, true);
    });
    document.addEventListener('click', function (e) {
        if (!dd.contains(e.target)) setOpen(false, true);
    });
});
