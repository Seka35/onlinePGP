const REVOKE_REASON_LABELS = {
    0: 'No reason specified',
    1: 'Key is superseded',
    2: 'Key material has been compromised',
    3: 'Key is retired and no longer used',
    32: 'User ID information is no longer valid'
};

function formatRevocationReason(flag, comment) {
    const label = Object.prototype.hasOwnProperty.call(REVOKE_REASON_LABELS, flag)
        ? REVOKE_REASON_LABELS[flag]
        : 'Reason code ' + flag;
    const text = (comment || '').trim();
    return text ? label + ' (' + text + ')' : label;
}

function resetRevocationOutput() {
    const outWrap = document.getElementById('revOutput');
    if (outWrap) outWrap.hidden = true;
    const cert = document.getElementById('revCert');
    const pub = document.getElementById('revokedPublicKey');
    const fp = document.getElementById('revFingerprint');
    const reasonOut = document.getElementById('revReasonOut');
    if (cert) cert.value = '';
    if (pub) pub.value = '';
    if (fp) fp.textContent = '';
    if (reasonOut) reasonOut.textContent = '';
}

async function generateRevocationCertificate() {
    const status = document.getElementById('revStatus');
    const raw = document.getElementById('revPrivateKey').value.trim();
    const passphrase = document.getElementById('revPassphrase').value;
    const reasonKey = document.getElementById('revReason').value;
    const comment = document.getElementById('revComment').value.trim();

    status.className = 'tool-status';
    status.textContent = '';
    resetRevocationOutput();

    if (!raw) {
        status.className = 'tool-status warn';
        status.textContent = 'Please paste your ASCII-armored PGP private key first.';
        return;
    }

    if (typeof openpgp === 'undefined') {
        status.className = 'tool-status error';
        status.textContent = 'OpenPGP.js is still loading. Please wait a moment and try again.';
        return;
    }

    try {
        const key = await openpgp.readKey({ armoredKey: raw });
        if (!key) throw new Error('No valid OpenPGP key found.');
        if (!key.isPrivate()) {
            status.className = 'tool-status error';
            status.textContent = 'A revocation certificate must be signed with the private key. You pasted a public key. Only the key owner can revoke it, unless a designated revoker was set on the key.';
            return;
        }

        let decrypted;
        try {
            decrypted = await openpgp.decryptKey({
                privateKey: key,
                passphrase: passphrase
            });
        } catch (err) {
            status.className = 'tool-status error';
            const msg = String(err.message || err);
            if (/passphrase/i.test(msg)) {
                status.textContent = 'Wrong passphrase. The private key could not be unlocked. Check for typos or Caps Lock and try again.';
            } else {
                status.textContent = 'Could not unlock the private key: ' + msg;
            }
            return;
        }

        const flag = openpgp.enums.reasonForRevocation[reasonKey];
        const result = await openpgp.revokeKey({
            key: decrypted,
            reasonForRevocation: {
                flag: flag,
                string: comment || ''
            },
            format: 'armored'
        });

        const revokedPublic = await openpgp.readKey({ armoredKey: result.publicKey });
        const certificate = await revokedPublic.getRevocationCertificate();
        if (!certificate) {
            throw new Error('The revoked key did not contain a revocation certificate.');
        }

        const fpHex = decrypted.getFingerprint().toUpperCase();
        const fpFormatted = fpHex.match(/.{1,4}/g).join(' ');

        document.getElementById('revCert').value = certificate;
        document.getElementById('revokedPublicKey').value = result.publicKey;
        document.getElementById('revFingerprint').textContent = fpFormatted;
        document.getElementById('revReasonOut').textContent = formatRevocationReason(flag, comment);
        document.getElementById('revOutput').hidden = false;

        status.className = 'tool-status success';
        status.textContent = 'Revocation certificate created locally in your browser. Download revoke.asc and keep it offline. Nothing has been published yet.';
    } catch (e) {
        status.className = 'tool-status error';
        status.textContent = 'Could not create the revocation certificate: ' + (e.message || e);
    }
}

function downloadRevocationFile(elementId, filename) {
    const text = document.getElementById(elementId).value;
    if (!text) return;
    const element = document.createElement('a');
    element.setAttribute('href', 'data:application/pgp-keys;charset=utf-8,' + encodeURIComponent(text));
    element.setAttribute('download', filename);
    element.style.display = 'none';
    document.body.appendChild(element);
    element.click();
    document.body.removeChild(element);
}

function clearRevocationForm() {
    const key = document.getElementById('revPrivateKey');
    const pass = document.getElementById('revPassphrase');
    const comment = document.getElementById('revComment');
    const status = document.getElementById('revStatus');
    if (key) key.value = '';
    if (pass) pass.value = '';
    if (comment) comment.value = '';
    resetRevocationOutput();
    if (status) {
        status.className = 'tool-status';
        status.textContent = '';
    }
}
