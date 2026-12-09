# Blog Image Generation Guide (`IMAGES.md`)

All blog images should be placed in `onlinepgp/static/blog/` as `.webp` files.
**Style:** Flat modern vector-style illustration, clean geometric shapes, dark slate (`#0f172a`, `#1e293b`), emerald green (`#10b981`), and crisp white/light-slate (`#f8fafc`) palette. **No text in any image.**

| Path | Size | Prompt |
| :--- | :--- | :--- |
| `/static/blog/what-is-pgp-hero.webp` | 1200x630 | Flat modern illustration of two people exchanging an encrypted envelope locked with a golden-emerald padlock, dark slate and emerald palette, clean geometric shapes, no text |
| `/static/blog/what-is-pgp-1.webp` | 900x500 | Flat modern diagram-style illustration of hybrid encryption: a small emerald key locking a document inside a larger slate vault, minimalist vector art, no text |
| `/static/blog/how-to-generate-pgp-key-hero.webp` | 1200x630 | Flat modern illustration of a browser window generating a pair of glowing emerald and slate cryptographic keys behind a shield, minimalist vector art, no text |
| `/static/blog/how-to-generate-pgp-key-1.webp` | 900x500 | Flat modern illustration of a secure password vault and USB hardware key on a clean desk, dark slate and emerald palette, no text |
| `/static/blog/how-to-encrypt-decrypt-pgp-hero.webp` | 1200x630 | Flat modern illustration of a plaintext document transforming into a locked emerald capsule and back into a readable document, dark slate background, no text |
| `/static/blog/how-to-encrypt-decrypt-pgp-1.webp` | 900x500 | Flat modern illustration of two connected browser windows with a padlock and key icon, minimalist vector art, no text |
| `/static/blog/pgp-vs-gpg-vs-openpgp-hero.webp` | 1200x630 | Flat modern illustration of three interlocking geometric gears representing standards and software in slate and emerald, no text |
| `/static/blog/pgp-vs-gpg-vs-openpgp-1.webp` | 900x500 | Flat modern illustration of an open blueprint scroll connected to a terminal window and a browser icon, no text |
| `/static/blog/how-to-share-public-key-verify-fingerprints-hero.webp` | 1200x630 | Flat modern illustration of two people comparing a glowing emerald fingerprint icon across a bridge, dark slate palette, no text |
| `/static/blog/how-to-share-public-key-verify-fingerprints-1.webp` | 900x500 | Flat modern illustration of a smartphone voice call verifying a cryptographic shield, minimalist vector art, no text |
| `/static/blog/common-pgp-mistakes-hero.webp` | 1200x630 | Flat modern illustration of a security shield with a warning triangle and a broken padlock, dark slate, emerald, and coral accents, no text |
| `/static/blog/common-pgp-mistakes-1.webp` | 900x500 | Flat modern illustration of an envelope with a locked body and an exposed header bar, minimalist vector art, no text |
| `/static/blog/pgp-for-email-hero.webp` | 1200x630 | Flat modern illustration of encrypted email envelopes flying between a laptop and a cloud server, dark slate and emerald palette, no text |
| `/static/blog/pgp-for-email-1.webp` | 900x500 | Flat modern illustration of a desktop email client window with a green padlock badge, minimalist vector art, no text |
| `/static/blog/is-online-pgp-safe-hero.webp` | 1200x630 | Flat modern illustration of a laptop browser running local cryptography inside a protective emerald dome, dark slate background, no text |
| `/static/blog/is-online-pgp-safe-1.webp` | 900x500 | Flat modern illustration of a browser developer network panel showing zero outgoing lines, minimalist vector art, no text |
| `/static/blog/proton-review-hero.webp` | 1200x630 | Flat modern illustration of a locked envelope inside a shield beside a key, dark slate and emerald palette, clean geometric shapes, no text |
| `/static/blog/proton-review-1.webp` | 900x500 | Flat modern illustration of three tiles showing an envelope, a globe with a lock, and a vault, representing encrypted mail, a VPN and a password manager, dark slate and emerald palette, no text |
| `/static/blog/how-to-decrypt-gpg-pgp-file-hero.webp` | 1200x630 | Flat modern illustration of a laptop beside a locked emerald folder and a document, dark slate and emerald palette, no text |
| `/static/blog/pgp-decrypt-needs-private-key-hero.webp` | 1200x630 | Flat modern illustration of an outlined public key beside a solid private key unlocking a padlock, dark slate and emerald palette, no text |
| `/static/blog/what-is-a-pgp-message-hero.webp` | 1200x630 | Flat modern illustration of an emerald capsule with geometric bars and a padlock, dark slate background, no text |
| `/static/blog/how-to-read-a-pgp-key-hero.webp` | 1200x630 | Flat modern illustration of a key card, magnifier, fingerprint, user badge and calendar, dark slate and emerald palette, no text |
| `/static/blog/igolder-alternative-hero.webp` | 1200x630 | Flat modern illustration of a dim unused browser window beside a glowing emerald lock and key window, dark slate and emerald palette, no logos, no text |
| `/static/blog/offshore-hosting-privacy-hero.webp` | 1200x630 | Flat modern illustration of a server rack inside an emerald shield standing on a globe with location pins, dark slate and emerald palette, clean geometric shapes, no text |
| `/static/blog/how-to-hide-secret-in-image-hero.webp` | 1200x630 | Flat modern illustration of a framed landscape picture with a stream of emerald pixels flowing out to form a key and a padlock, a small shield with a checkmark nearby, dark slate and emerald palette, no text |

## Tables in blog articles

Every table in a blog article must use the responsive stacked-card pattern: `table.compare-table.compare-table--stack` with `role` attributes, `th scope="col"` / `th scope="row"`, and a `data-label` on every `td` that repeats its column header. Below 720px each row renders as a card with no horizontal scroll. See the "Tableaux responsives" section in `scripts/veille/README.md` for the full markup.
