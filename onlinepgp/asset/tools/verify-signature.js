async function verifyDetachedOrCleartext() {
    const status = document.getElementById('vsStatus');
    const out = document.getElementById('vsResult');
    const pubText = document.getElementById('vsPubKey').value.trim();
    const clearText = document.getElementById('vsClearText').value.trim();
    const fileInput = document.getElementById('vsFileInput');
    const sigInput = document.getElementById('vsSigText').value.trim();

    out.textContent = '';
    if (!pubText) {
        status.className = 'tool-status warn';
        status.textContent = "Please paste the signer's public key.";
        return;
    }

    try {
        const pubKey = await openpgp.readKey({ armoredKey: pubText });
        const fp = pubKey.getFingerprint().toUpperCase().match(/.{1,4}/g).join(' ');

        let verified;
        if (fileInput.files && fileInput.files[0] && sigInput) {
            const bytes = new Uint8Array(await fileInput.files[0].arrayBuffer());
            const message = await openpgp.createMessage({ binary: bytes });
            const signature = await openpgp.readSignature({ armoredSignature: sigInput });
            verified = await openpgp.verify({ message, signature, verificationKeys: pubKey });
        } else if (clearText) {
            const message = await openpgp.readCleartextMessage({ cleartextMessage: clearText });
            verified = await openpgp.verify({ message, verificationKeys: pubKey });
        } else {
            status.className = 'tool-status warn';
            status.textContent = 'Provide either a clear-signed message OR a file + detached signature.';
            return;
        }

        let valid = false;
        let keyId = 'Unknown';
        if (verified.signatures && verified.signatures.length > 0) {
            try {
                await Promise.any(verified.signatures.map(async (s) => {
                    await s.verified;
                    if (s.keyID) keyId = s.keyID.toHex().toUpperCase();
                }));
                valid = true;
            } catch (_) {
                valid = false;
            }
        }
        if (valid) {
            status.className = 'tool-status success';
            status.textContent = 'Signature is VALID.';
            out.innerHTML = `<p style="color:#34d399;"><strong>Valid Signature</strong><br>Signer Key ID: <code>${keyId}</code><br>Public Key Fingerprint: <code>${fp}</code></p>`;
        } else {
            status.className = 'tool-status error';
            status.textContent = 'Signature is INVALID.';
            out.innerHTML = `<p style="color:#f87171;"><strong>Invalid Signature</strong> &mdash; The data was modified or signed with a different key.</p>`;
        }
    } catch (e) {
        status.className = 'tool-status error';
        status.textContent = 'Verification failed: ' + e.message;
    }
}
