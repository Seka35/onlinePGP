<div align="center">
  <a href="https://onlinepgp.com">
    <img src="onlinepgp/static/logo.webp" alt="OnlinePGP logo" width="120" height="120">
  </a>

  <h1>OnlinePGP</h1>

  <p><strong>A free, open source PGP toolkit that runs entirely in your browser.</strong></p>

  <p>Generate keys, encrypt and decrypt messages and files, sign and verify, and inspect public keys. Everything runs 100% client-side with <a href="https://openpgpjs.org/">OpenPGP.js</a>. Your keys and messages never leave your device.</p>

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-10b981.svg" alt="MIT license"></a>
    <a href="https://onlinepgp.com"><img src="https://img.shields.io/website?url=https%3A%2F%2Fonlinepgp.com&amp;up_message=onlinepgp.com&amp;up_color=10b981&amp;label=site" alt="Website status"></a>
    <a href="https://openpgpjs.org/"><img src="https://img.shields.io/badge/OpenPGP.js-included-5b8def.svg" alt="OpenPGP.js"></a>
    <a href="https://onlinepgp.com"><img src="https://img.shields.io/badge/crypto-100%25%20client--side-10b981.svg" alt="100% client-side"></a>
    <a href="https://github.com/Seka35/onlinePGP/stargazers"><img src="https://img.shields.io/github/stars/Seka35/onlinePGP" alt="GitHub stars"></a>
  </p>

  <p>
    <a href="https://onlinepgp.com">
      <img src="docs/how-it-works.gif" alt="Animated demo of OnlinePGP: generate keys, encrypt, decrypt, sign, and verify, all in your browser" width="900">
    </a>
  </p>

  <p><a href="https://onlinepgp.com"><strong>Try it live at onlinepgp.com</strong></a></p>

  <p><strong>Support us on Product Hunt</strong></p>
  <p>
    <a href="https://www.producthunt.com/posts/onlinepgp"><img src="https://api.producthunt.com/widgets/embed-image/v1/featured.svg?post_id=1335316&amp;theme=dark" alt="OnlinePGP - Free PGP encryption that never leaves your browser | Product Hunt" width="250" height="54" align="middle"></a>&nbsp;&nbsp;<a href="https://buymeacoffee.com/onlinepgp"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy me a coffee" height="54" align="middle"></a>
  </p>
</div>

## Why OnlinePGP

OnlinePGP started as a way to generate keys, encrypt a message, or verify a signature quickly, on machines where GnuPG was not installed. It has stayed focused on that idea: a static site, no account, and no server-side crypto.

- Has been the top Google result for "online pgp" for 3+ years
- Around 10k visits a month
- MIT licensed, free to use, fork, and self-host
- No signup and no tracking of your keys or messages

## Features

Client-side tools, all running locally in your browser. Each icon and name opens the live page.

| | Tool | What it does |
|:---:|:---|:---|
| <a href="https://onlinepgp.com/"><img src="onlinepgp/static/tools/thumbs/pgp-tool.webp" width="64" height="64" alt=""></a> | **[Online PGP Tool](https://onlinepgp.com/)** | Generate 2048-bit RSA key pairs, encrypt, decrypt, sign, and verify text messages. |
| <a href="https://onlinepgp.com/tools/pgp-key-viewer/"><img src="onlinepgp/static/tools/thumbs/pgp-key-viewer.webp" width="64" height="64" alt=""></a> | **[PGP Key Viewer](https://onlinepgp.com/tools/pgp-key-viewer/)** | Inspect fingerprint, key ID, algorithm, dates, user IDs, subkeys, and revocation status. |
| <a href="https://onlinepgp.com/tools/pgp-key-revocation-certificate/"><img src="onlinepgp/static/tools/thumbs/pgp-key-revocation-certificate.webp" width="64" height="64" alt=""></a> | **[PGP Revocation Certificate](https://onlinepgp.com/tools/pgp-key-revocation-certificate/)** | Create a revocation certificate for your PGP key in the browser, then keep `revoke.asc` offline. |
| <a href="https://onlinepgp.com/tools/pgp-file-encryption/"><img src="onlinepgp/static/tools/thumbs/pgp-file-encryption.webp" width="64" height="64" alt=""></a> | **[PGP File Encryption](https://onlinepgp.com/tools/pgp-file-encryption/)** | Encrypt or decrypt files locally using a PGP key or a symmetric passphrase. |
| <a href="https://onlinepgp.com/tools/verify-signature/"><img src="onlinepgp/static/tools/thumbs/verify-signature.webp" width="64" height="64" alt=""></a> | **[PGP Signature Verifier](https://onlinepgp.com/tools/verify-signature/)** | Verify detached (`.asc` / `.sig`) file signatures and clear-signed text messages. |
| <a href="https://onlinepgp.com/tools/pgp-qr-code/"><img src="onlinepgp/static/tools/thumbs/pgp-qr-code.webp" width="64" height="64" alt=""></a> | **[PGP QR Code Generator](https://onlinepgp.com/tools/pgp-qr-code/)** | Turn a fingerprint, public key, or keys.openpgp.org link into a scannable QR code for cards and key signing. |
| <a href="https://onlinepgp.com/tools/password-generator/"><img src="onlinepgp/static/tools/thumbs/password-generator.webp" width="64" height="64" alt=""></a> | **[Password & Passphrase Generator](https://onlinepgp.com/tools/password-generator/)** | Create cryptographically random passwords and passphrases, with an entropy meter. |
| <a href="https://onlinepgp.com/tools/password-leak-checker/"><img src="onlinepgp/static/tools/thumbs/password-leak-checker.webp" width="64" height="64" alt=""></a> | **[Password Leak Checker](https://onlinepgp.com/tools/password-leak-checker/)** | Check if a password appears in the Pwned Passwords breach list. Only the first 5 characters of its SHA-1 hash are sent (k-anonymity). |
| <a href="https://onlinepgp.com/tools/data-breach-checker/"><img src="onlinepgp/static/tools/thumbs/data-breach-checker.webp" width="64" height="64" alt=""></a> | **[Data Breach Checker](https://onlinepgp.com/tools/data-breach-checker/)** | Check if an email address appears in known data breaches. The address is sent from the browser to the free XposedOrNot API (no OnlinePGP server). |
| <a href="https://onlinepgp.com/tools/hash-generator/"><img src="onlinepgp/static/tools/thumbs/hash-generator.webp" width="64" height="64" alt=""></a> | **[Hash & Checksum Verifier](https://onlinepgp.com/tools/hash-generator/)** | Compute SHA-1, SHA-256, SHA-384, SHA-512, and MD5 for text or files, and verify checksums. |
| <a href="https://onlinepgp.com/tools/base64/"><img src="onlinepgp/static/tools/thumbs/base64.webp" width="64" height="64" alt=""></a> | **[Base64 Encoder / Decoder](https://onlinepgp.com/tools/base64/)** | UTF-8 safe Base64 encoding and decoding for text and files, with a URL-safe mode. |
| <a href="https://onlinepgp.com/tools/image-steganography/"><img src="onlinepgp/static/tools/thumbs/image-steganography.webp" width="64" height="64" alt=""></a> | **[Image Steganography](https://onlinepgp.com/tools/image-steganography/)** | Hide a text or small file inside a PNG image, with optional AES-256-GCM password encryption, and reveal it later. |
| <a href="https://onlinepgp.com/tools/exif-remover/"><img src="onlinepgp/static/tools/thumbs/exif-remover.webp" width="64" height="64" alt=""></a> | **[Metadata Remover and EXIF Viewer](https://onlinepgp.com/tools/exif-remover/)** | View and remove EXIF, GPS location, XMP and IPTC metadata from JPG, PNG and WebP photos, without re-encoding. |
| <a href="https://onlinepgp.com/tools/video-metadata-remover/"><img src="onlinepgp/static/tools/thumbs/video-metadata-remover.webp" width="64" height="64" alt=""></a> | **[Video Metadata Remover and Viewer](https://onlinepgp.com/tools/video-metadata-remover/)** | View and remove GPS location, device, dates and software metadata from MP4, MOV, M4V and 3GP videos, without re-encoding. |

The full list also lives on the [tools page](https://onlinepgp.com/tools/).

## Security model

All cryptographic operations run **100% client-side** in your browser, using [OpenPGP.js](https://openpgpjs.org/) and the Web Crypto API. There is no backend for crypto: private keys, passphrases, plaintext, and file contents are not uploaded to OnlinePGP servers.

Two tools need a third-party lookup, done directly from the browser: the Password Leak Checker sends only the first 5 characters of the SHA-1 hash to the Have I Been Pwned range API (k-anonymity), and the Data Breach Checker sends the email address to the free XposedOrNot API (breach data provided by [XposedOrNot](https://xposedornot.com/)).

You can confirm this yourself. Open your browser's developer tools, watch the network tab while you generate a key or encrypt a message, and read the source in this repository.

**Honest disclaimer:** running crypto from a website means trusting the JavaScript that site serves. For high stakes use, run OnlinePGP locally from this repo, or use GnuPG. The hosted site is meant for convenience, learning, and quick one-off tasks.

## Run locally

The site is static. Clone the repo and serve the `onlinepgp/` folder:

```bash
git clone https://github.com/Seka35/onlinePGP.git
cd onlinePGP/onlinepgp
python3 -m http.server 8000
```

Then open [http://127.0.0.1:8000](http://127.0.0.1:8000) in your browser. No build step and no server-side dependencies.

## Verify the project

The project key is published on [keys.openpgp.org](https://keys.openpgp.org/search?q=contact%40onlinepgp.com) for `contact@onlinepgp.com`.

**Fingerprint:** `27EB F294 F077 65D2 6FB2 232E 7BC4 8481 08DB 6435`

A signed announcement and the public key are in this repository:

- [SIGNED.md](SIGNED.md)
- [keys/onlinepgp-pubkey.asc](keys/onlinepgp-pubkey.asc)

You can verify the announcement in the [Verify tab](https://onlinepgp.com/tools/verify-signature/) on the site, or with GnuPG:

<details>
<summary>Verify the signed announcement with GnuPG</summary>

```bash
gpg --import keys/onlinepgp-pubkey.asc
gpg --verify keys/show-hn-announcement.asc
```

</details>

### Verify the live site

[onlinepgp.com/verify-this-site](https://onlinepgp.com/verify-this-site/) publishes the SHA-256 and SRI hash of every script and stylesheet, with an in-browser button that compares the live files with this repository. The site also serves a clear-signed [security.txt](https://onlinepgp.com/.well-known/security.txt) (RFC 9116) and the public key at [/pgp-key.asc](https://onlinepgp.com/pgp-key.asc).

### Integrity build step (required after any asset change)

Every same-origin `<script>` and stylesheet carries an `integrity="sha384-..."` attribute, and the service worker (`onlinepgp/sw.js`) precaches the tools for offline use. Both are generated:

```bash
node scripts/build-integrity.mjs           # rewrite SRI attributes, sw.js precache and published hashes
node scripts/build-integrity.mjs --check   # CI: fail if anything is stale (runs before every deploy)
node scripts/build-integrity.mjs --live    # compare https://onlinepgp.com with the published hashes
```

After editing a JS or CSS file: bump its `?v=` version in every page, run the script, and commit the result. The Hostinger CDN caches files for 7 days, so a file changed under an unchanged `?v=` URL would no longer match its integrity hash and browsers would block it. If that happens, purge the CDN cache in hPanel.

## Security Watch

OnlinePGP also publishes a weekly [Security Watch](https://onlinepgp.com/veille-cyber/) recap: critical CVEs, actively exploited vulnerabilities from the CISA KEV catalog, CERT-FR alerts, and practical remediation notes, written in plain language.

## Contributing

Issues and pull requests are welcome. A few guidelines:

- Keep cryptographic operations 100% client-side. Do not add a backend for keys, messages, or files.
- The live website is the static tree under `onlinepgp/`.
- If you think you have found a security issue, please email [contact@onlinepgp.com](mailto:contact@onlinepgp.com) rather than opening a public issue.

<details>
<summary>What's in this repository</summary>

```
onlinepgp/    Static website (serve this folder)
keys/         Project public key and signed announcement
scripts/      Helper scripts, including Security Watch
SIGNED.md     Signed project announcement
LICENSE       MIT license
```

</details>

## Support

OnlinePGP is free, open source, and self-funded. If it saved you time, an upvote or a coffee helps keep the project running.

**Support us on Product Hunt** (leave an upvote if you find it useful):

<p align="center">
  <a href="https://www.producthunt.com/posts/onlinepgp"><img src="https://api.producthunt.com/widgets/embed-image/v1/featured.svg?post_id=1335316&amp;theme=dark" alt="OnlinePGP - Free PGP encryption that never leaves your browser | Product Hunt" width="250" height="54" align="middle"></a>&nbsp;&nbsp;<a href="https://buymeacoffee.com/onlinepgp"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy me a coffee" height="54" align="middle"></a>
</p>

## License

Released under the [MIT License](LICENSE). Questions and feedback: [contact@onlinepgp.com](mailto:contact@onlinepgp.com).
