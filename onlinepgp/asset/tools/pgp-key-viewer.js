const REVOKE_REASON_LABELS = {
    0: 'No reason specified',
    1: 'Key is superseded',
    2: 'Key material has been compromised',
    3: 'Key is retired and no longer used',
    32: 'User ID information is no longer valid'
};

function escapeHtml(value) {
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

function formatRevocationReason(key) {
    const sigs = key.revocationSignatures || [];
    if (!sigs.length) return '';
    const sig = sigs[0];
    const flag = sig.reasonForRevocationFlag;
    const label = Object.prototype.hasOwnProperty.call(REVOKE_REASON_LABELS, flag)
        ? REVOKE_REASON_LABELS[flag]
        : 'Reason code ' + flag;
    const text = (sig.reasonForRevocationString || '').trim();
    return text ? label + ' (' + escapeHtml(text) + ')' : label;
}

async function inspectPgpKey() {
    const status = document.getElementById('kvStatus');
    const out = document.getElementById('kvOutput');
    const raw = document.getElementById('kvInput').value.trim();
    status.className = 'tool-status';
    out.innerHTML = '';

    if (!raw) {
        status.className = 'tool-status warn';
        status.textContent = 'Please paste an ASCII-armored PGP key first.';
        return;
    }

    try {
        const key = await openpgp.readKey({ armoredKey: raw });
        if (!key) throw new Error('No valid OpenPGP key found.');

        if (key.isPrivate()) {
            status.className = 'tool-status warn';
            status.textContent = 'Warning: You pasted a PRIVATE key. Never share your private key with anyone.';
        } else {
            status.className = 'tool-status success';
            status.textContent = 'Public key parsed locally in your browser.';
        }

        const fpHex = key.getFingerprint().toUpperCase();
        const fpFormatted = fpHex.match(/.{1,4}/g).join(' ');
        const keyId = key.getKeyID().toHex().toUpperCase();
        const algoInfo = key.keyPacket.getAlgorithmInfo();
        const algoStr = `${algoInfo.algorithm}${algoInfo.bits ? ' (' + algoInfo.bits + '-bit)' : algoInfo.curve ? ' (' + algoInfo.curve + ')' : ''}`;
        const created = key.getCreationTime() ? key.getCreationTime().toISOString().split('T')[0] : 'Unknown';
        let expires = 'Never';
        try {
            const expDate = await key.getExpirationTime();
            if (expDate && expDate !== Infinity) {
                expires = new Date(expDate).toISOString().split('T')[0];
            }
        } catch (_) {}

        let revoked = 'No';
        try {
            const isRev = await key.isRevoked();
            if (isRev) {
                revoked = 'Yes (REVOKED)';
                const reason = formatRevocationReason(key);
                if (reason) revoked += ': ' + reason;
            }
        } catch (_) {}

        const userIds = key.getUserIDs();
        const subkeys = key.getSubkeys().map(sk => {
            const sa = sk.keyPacket.getAlgorithmInfo();
            return `${sk.getKeyID().toHex().toUpperCase()} (${sa.algorithm}${sa.bits ? ' ' + sa.bits + '-bit' : sa.curve ? ' ' + sa.curve : ''})`;
        });

        out.innerHTML = `
            <div class="card" style="margin-top:1rem;">
                <p><strong>Key Type:</strong> ${key.isPrivate() ? 'Private Key' : 'Public Key'}</p>
                <p><strong>Fingerprint:</strong><br><code>${fpFormatted}</code></p>
                <p><strong>Long Key ID:</strong> <code>${keyId}</code></p>
                <p><strong>Algorithm:</strong> ${algoStr}</p>
                <p><strong>Created:</strong> ${created} &bull; <strong>Expires:</strong> ${expires}</p>
                <p><strong>Revoked:</strong> ${revoked}</p>
                <p><strong>User IDs:</strong> ${userIds.length ? userIds.map(u => `<code>${u.replace(/</g, '&lt;').replace(/>/g, '&gt;')}</code>`).join(', ') : 'None'}</p>
                <p><strong>Subkeys (${subkeys.length}):</strong> ${subkeys.length ? subkeys.map(s => `<code>${s}</code>`).join(', ') : 'None'}</p>
            </div>
        `;
    } catch (e) {
        status.className = 'tool-status error';
        status.textContent = 'Could not parse key: ' + e.message;
    }
}
