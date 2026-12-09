# Guide Veille Cyber : procédure de publication (agent externe)

Ce dossier contient le collecteur `generate.mjs` pour la section `/veille-cyber/` d'**onlinepgp.com**.

## 1. Collecte et tri des sources (sans clé LLM)

Exécuter le script Node (sans dépendance externe) :

```bash
node scripts/veille/generate.mjs --date=AAAA-MM-JJ
```

Sans `LLM_API_KEY`, le script :
1. Interroge les 7 derniers jours sur **CISA KEV**, **NVD API 2.0** (`CVSS >= 8.8`), **The Hacker News**, **BleepingComputer** et **CERT-FR**.
2. Déduplique par CVE et priorise : exploitation active (KEV) > score CVSS > produits très répandus.
3. Conserve 8 à 12 éléments max et écrit le résultat brut trié dans :
   `scripts/veille/out/AAAA-MM-JJ.json`

> Options utiles : `--dry-run` (n'écrit rien dans le dépôt si `LLM_API_KEY` est défini), `--sample` (données de test hors-ligne).

---

## 2. Création d'un récap par un agent externe

À partir de `scripts/veille/out/AAAA-MM-JJ.json` :

1. **Créer la page de la semaine** :
   - Copier `onlinepgp/veille-cyber/_template.html` vers `onlinepgp/veille-cyber/AAAA-MM-JJ/index.html`.
   - Remplacer tous les placeholders (`{{DATE}}`, `{{TITLE}}`, `{{META_DESCRIPTION}}`, `{{META_KEYWORDS}}`, `{{COVER_ALT}}`, et les blocs `<h2>` par faille).
   - Rédiger un texte **original en français** pour chaque faille (pas de copier-coller des sources) : CVE, CVSS, produits/versions touchés, statut d'exploitation, action recommandée, lien vers la source officielle.
   - Rédiger dans un langage simple, familier et clair (expliquer le jargon au premier usage). Pas de bloc d’« avis personnel ».
   - Ne jamais utiliser de tiret cadratin (—), de tiret demi-cadratin (–) ni de double tiret (--) dans le texte de l'article, les CTA, les balises meta, les titres, le JSON-LD, la page index ou le gabarit. Reformuler avec une virgule, un point, deux-points ou des parenthèses. Les plages de versions s'écrivent « 11.0 to 11.2 » (pas 11.0–11.2).
   - Sommaire compact (classe `.veille-toc` sur le `<details>`) : chaque entrée affiche uniquement le nom court du produit ou de la faille (pas le titre H2 long), plus une pastille CVSS (classes `.toc-badge` et `.toc-badge-critical`, `.toc-badge-high`, `.toc-badge-medium`, `.toc-badge-low` ou `.toc-badge-na`). Couleurs selon les seuils CVSS v3 : Critical 9.0 à 10.0 en rouge, High 7.0 à 8.9 en orange, Medium 4.0 à 6.9 en ambre, Low 0.1 à 3.9 en vert-gris. Prendre le score le plus élevé déjà indiqué sur la carte (plusieurs CVE : le max ; pour Traefik, le score CVSS v3 s'il y a aussi un v4). Ne jamais inventer un score. Sans score : pastille grise « N/A », ou « 0-day » si aucun CVE n'est encore attribué. Les liens de méthode n'ont pas de pastille. Une ligne par entrée, éventuellement deux colonnes entre 640px et 959px.
   - Carte meta sous chaque titre de faille (classe `.cve-meta-grid`) : un panneau bordé, fond légèrement plus clair que l'article, coins arrondis, avec trois cellules et un libellé en petites capitales (CVE, CVSS, Status). Les identifiants CVE sont des puces `<code>` qui passent à la ligne proprement. Le score CVSS reprend les mêmes pastilles que le sommaire (`.toc-badge` et `.toc-badge-critical`, `.toc-badge-high`, `.toc-badge-medium`, `.toc-badge-low` ou `.toc-badge-na`) ; la source, par exemple « (NVD) », reste en petit texte atténué (`.cve-meta-source`). Le statut est une pastille `.status-badge` : `.status-badge-exploited` (rouge, Actively exploited), `.status-badge-patch` (vert, Patch available), `.status-badge-nopatch` (ambre, No patch yet), `.status-badge-other` (gris, Incident ou autre). Trois colonnes à partir de 640px, empilées sur mobile. Ne jamais inventer une valeur : n'utiliser que ce qui figure déjà sur la carte. Le bloc méthodologique n'a pas de carte meta.
   - Le nom public de la rubrique est « Security Watch » (menu desktop, onglet mobile, fil d'Ariane, titres). L'URL reste `/veille-cyber/`.
   - Ajouter un bloc CTA `.veille-cta` après l'introduction, avec un lien interne vers **un seul** outil du site, choisi selon le sujet dominant de la semaine (pas de lien d'affiliation, pas de `rel="nofollow"`). Adapter le titre, la phrase et le `href`. S'en tenir aux pages qui existent vraiment :
     - Messages, fuites, confidentialité, incident sur un gestionnaire de mots de passe : `/` (outil PGP : générer des clés, chiffrer, déchiffrer, signer ou vérifier dans le navigateur)
     - Fichiers, sauvegardes, exfiltration : `/tools/pgp-file-encryption/`
     - Vol d'identifiants, mots de passe faibles : `/tools/password-generator/`
     - Supply chain, installeurs, sommes de contrôle : `/tools/hash-generator/`
     - Intégrité de signatures PGP : `/tools/verify-signature/`
     - Inspection d'une clé publique : `/tools/pgp-key-viewer/`
     - Échange et vérification de clé en personne (QR code d'empreinte) : `/tools/pgp-qr-code/`
     - Fuite de photos, géolocalisation, doxxing, métadonnées : `/tools/exif-remover/`
     - Fuite de vidéos, géolocalisation dans une vidéo, métadonnées MP4 ou MOV : `/tools/video-metadata-remover/`
     - Sauvegarde discrète d'un secret (clé privée, phrase de récupération) dans une image : `/tools/image-steganography/`
     Le texte du CTA doit reprendre uniquement les engagements du site (outil gratuit, 100 % côté client, clés, phrases secrètes et messages ne quittent pas l'appareil).
   - Optionnel, en fin d'article : un second bloc `.veille-cta-footer` avec 2 ou 3 liens internes vers d'autres outils existants. Chaque lien du bloc `.veille-cta-links` doit afficher l'icône de l'outil (miniature WebP 128x128 dans `/static/tools/thumbs/`, classe `.tool-link-icon`) à côté du libellé. Le générateur `generate.mjs` le fait via le tableau `TOOL_ICONS` (URL de l'outil vers le chemin de l'image) et les helpers `toolIconImg` / `toolChipHtml`. Si tu ajoutes un outil, mets aussi son entrée dans `TOOL_ICONS`. Maximum deux blocs CTA internes (sans lien d'affiliation). En plus, le générateur peut ajouter au plus un encadré d'affiliation Proton, décrit plus bas.
   - Vérifier les balises SEO : `<title>`, `<meta name="description">`, `<meta name="keywords">`, `<link rel="canonical">`, `og:image`, `twitter:image` et le JSON-LD `Article`.

2. **Ajouter l'image de couverture** :
   - Placer une image `1200x630` au format WebP dans :
     `onlinepgp/veille-cyber/AAAA-MM-JJ/cover.webp`
   - Toujours le même style : partir de `scripts/veille/cover-template.html` (fond sombre, titre « Weekly Vulnerability Roundup », date de la semaine, 3 stats, puces produits, sans logo ni nom du site). Remplir les champs `{{...}}`, faire la capture en 1200x630 avec Chrome headless (commande en tête du fichier), puis convertir en WebP.

3. **Mettre à jour l'index `onlinepgp/veille-cyber/index.html`** :
   - Insérer une nouvelle carte `<article class="blog-card">` **juste après** `<!-- VEILLE_CARDS_START -->` (ordre du plus récent au plus ancien), avec lien vers `/veille-cyber/AAAA-MM-JJ/` et miniature `cover.webp`.
   - Supprimer la carte placeholder initiale (« Premier récap hebdomadaire à venir ») si elle est encore présente.

4. **Mettre à jour le bandeau d'accueil `onlinepgp/index.html`** :
   - Remplacer le bloc entre `<!-- VEILLE_HOME_CARD_START -->` et `<!-- VEILLE_HOME_CARD_END -->` (placé au-dessus de la section « Learn PGP & Encryption Best Practices », hors de la grille `.blog-grid`) par le bandeau pleine largeur du dernier récap, classe `.veille-feature` :
     - image `cover.webp` à gauche (lien vers `/veille-cyber/AAAA-MM-JJ/`, ratio 1200x630 conservé, pas de recadrage) ;
     - à droite : libellé « Latest Cyber Watch • date », titre, résumé en 1 ou 2 lignes, bouton « Read this week's recap ».
   - Conserver `id="latest-cyber-watch" hidden` (affiché automatiquement quand `ENABLE_VEILLE_NAV = true`). Ne pas remettre cette carte dans la grille des guides.

5. **Mettre à jour `onlinepgp/sitemap.xml`** :
   - S'assurer que `https://onlinepgp.com/veille-cyber/` est présent.
   - Ajouter l'entrée de la semaine avant `</urlset>` :
     ```xml
     <url><loc>https://onlinepgp.com/veille-cyber/AAAA-MM-JJ/</loc><lastmod>AAAA-MM-JJ</lastmod><priority>0.8</priority></url>
     ```

6. **Ouvrir une Pull Request vers `main`** :
   - Créer une branche `veille/AAAA-MM-JJ`, commiter les fichiers (`index.html` de la semaine, `cover.webp`, `veille-cyber/index.html`, `onlinepgp/index.html`, `sitemap.xml`), et ouvrir une **Pull Request vers `main`** (jamais de push direct sur `main`).
   - Le propriétaire du site relit puis merge la PR, ce qui déclenche automatiquement le déploiement FTPS via `.github/workflows/deploy.yml`.

---

## Cache des assets CSS et JS

Les pages HTML lient les assets avec un paramètre `?v=...`. `styles.css` est en `20261209b` (`STYLE_ASSET_VERSION` dans `generate.mjs`, et le gabarit `_template.html`). `file-dropzone.js` et `pwa.js` restent en `20261201a` sur les pages déjà publiées (les nouvelles pages Veille suivront `STYLE_ASSET_VERSION`). `script.js` est en `20261207b` (`SCRIPT_ASSET_VERSION`). Les fichiers OpenPGP (`openpgp.min.js`, `pgp-file-encryption.js`, `pgp-key-viewer.js`, `verify-signature.js`) restent en `6.3.3`. Le cache Hostinger et les navigateurs peuvent garder un fichier jusqu'à 7 jours pour une même URL : si le contenu change sans nouveau `?v=`, le navigateur refuse le fichier (SRI). `node scripts/build-integrity.mjs` détecte ce cas (via `scripts/asset-version-lock.json`), augmente automatiquement le `?v=` (tampon du jour, par exemple `20261207a`) et met à jour les constantes du générateur. `node scripts/build-integrity.mjs --check` échoue tant que ce n'est pas fait (c'est le garde-fou lancé par deploy.yml).

### Intégrité (SRI), service worker et hashes publiés

Chaque `<script src>` et `<link rel="stylesheet">` local porte un attribut `integrity="sha384-..."` et `crossorigin="anonymous"`. `generate.mjs` le calcule lui même (via `scripts/lib/sri.mjs`) pour les pages qu'il écrit. **Après toute modification d'un fichier JS/CSS, d'une icône ou d'une page outil, lancer :**

```bash
node scripts/build-integrity.mjs          # réécrit SRI, ?v= si le contenu a changé, précache de onlinepgp/sw.js et hashes de /verify-this-site/
node scripts/build-integrity.mjs --check  # échoue si quelque chose est périmé (lancé par deploy.yml avant le FTP)
node scripts/build-integrity.mjs --live   # compare le site en ligne aux hashes publiés
```

Fragilité avec Hostinger : le CDN (hcdn) garde les fichiers 7 jours. Si un fichier change sans changer son `?v=`, le CDN peut servir l'ancienne version, dont le hash ne correspond plus à l'attribut `integrity` : le navigateur bloque alors le script et les outils cassent. Règle : toujours augmenter `?v=` quand un asset change, relancer `build-integrity.mjs`, puis vider le cache CDN dans hPanel si un doute subsiste. Le job `--live` du déploiement signale tout écart.

## Affiliation Proton et FlokiNET dans les récaps Security Watch

`generate.mjs` peut insérer au plus un encadré « Recommended tool » (classes `.recommended-box.proton-recommended`) juste avant le bloc `.veille-cta-footer`. Le produit est choisi automatiquement par mots-clés sur le titre, le résumé et les fiches de la semaine :

- Proton Pass : fuite de mots de passe ou d'identifiants, gestionnaire de mots de passe, passphrase
- Proton Mail : confidentialité de l'email, hameçonnage, messagerie chiffrée
- Proton VPN : pistage, surveillance réseau, FAI, Wi-Fi public
- FlokiNET (hébergement offshore, hors Proton) : DDoS, hébergement web, VPS, serveur dédié, panneaux d'hébergement (cPanel, Plesk, Proxmox...), registrar ou détournement de domaine, auto-hébergement, censure ou retrait de contenu. Lien d'affiliation `https://billing.flokinet.is/aff.php?aff=678`, classes `.recommended-box.flokinet-recommended`, avec un lien interne vers `/blog/offshore-hosting-privacy/`. Les mots « server » ou « denial of service » seuls ne comptent pas, car presque chaque récap CVE les contient.

Si aucun thème ne ressort clairement, aucun encadré n'est ajouté. Il n'y a pas de produit par défaut, et jamais plus d'un encadré d'affiliation (Proton ou FlokiNET) par article. Le lien utilise `rel="sponsored noopener"`, `target="_blank"` et un libellé visible « Affiliate link ». Le texte est en anglais, sans tiret cadratin, demi-cadratin ni double tiret.

Cet encadré est distinct des deux CTA internes vers les outils OnlinePGP, qui restent sans lien d'affiliation. Si tu rédiges la page à la main depuis `_template.html`, suis la même règle : une mention seulement si elle est pertinente, sinon n'ajoute rien. Un commentaire dans le gabarit rappelle l'emplacement.


## Tableaux responsives (blog et Security Watch)

Tout tableau dans un article du blog ou un récap Security Watch doit utiliser le motif « cartes empilées » : en dessous de 720px, chaque ligne devient une carte, sans défilement horizontal. Le générateur `generate.mjs` ne produit pas de tableau aujourd'hui ; si tu en ajoutes un (à la main ou dans le générateur), respecte ce balisage :

```html
<div class="table-wrap">
    <table class="compare-table compare-table--stack" role="table">
        <thead role="rowgroup">
            <tr role="row">
                <th scope="col" role="columnheader">Criterion</th>
                <th scope="col" role="columnheader" class="is-proton">Option mise en avant</th>
                <th scope="col" role="columnheader">Autre option</th>
            </tr>
        </thead>
        <tbody role="rowgroup">
            <tr role="row">
                <th scope="row" role="rowheader">Nom de la ligne</th>
                <td class="is-proton" data-label="Option mise en avant" role="cell">...</td>
                <td data-label="Autre option" role="cell">...</td>
            </tr>
        </tbody>
    </table>
</div>
```

- `data-label` sur chaque `td` reprend exactement le texte de l'en-tête de sa colonne (affiché avant la cellule sur mobile via `td::before`).
- Le `th scope="row"` sert de titre de carte. La colonne mise en avant garde la classe `is-proton` (fond vert et liseré à gauche sur mobile).
- Les rôles ARIA explicites gardent la sémantique de tableau quand le CSS change le `display` sur mobile.
- Sur desktop, le tableau reste un tableau classique. Vérifie à 390px que `scrollWidth == clientWidth`.

---

## Newsletter Security Watch (inscription et envoi hebdomadaire)

### Comment ça marche (sans base de données)

- Formulaire d'inscription (`aside.newsletter-box`) sur `/veille-cyber/`, sur chaque récap et dans le gabarit (`_template.html` et `newsletterBoxHtml()` dans `generate.mjs`, donc les futurs récaps l'ont automatiquement). JS : `/asset/newsletter.js` (version `NEWSLETTER_ASSET_VERSION` dans `generate.mjs`, à augmenter si le fichier change). CSS : bloc « Security Watch newsletter signup » de `styles.css`.
- `POST /api/newsletter/subscribe.php` : champs `email`, `consent`, `website` (honeypot, doit rester vide), `ts` (heure d'affichage du formulaire, remplie par le JS ; refus si envoi en moins de 3 s ou après 24 h). Vérifie l'origine (onlinepgp.com), le format et le DNS du domaine, puis applique des limites (5 requêtes par IP et par heure, 3 mails par adresse et par jour, 200 mails par jour au total). Envoie ensuite un mail de confirmation (double opt-in) depuis `contact@onlinepgp.com` avec un lien signé HMAC valable 48 h. Répond en JSON, même réponse que l'adresse soit déjà inscrite ou non.
- `GET /api/newsletter/confirm.php?e=...&x=...&s=...` : vérifie la signature et l'expiration, crée le contact Resend (`unsubscribed: false`) dans le segment, ou le réabonne et l'ajoute au segment s'il existe déjà, puis redirige vers `/newsletter/confirmed/` (ou `/newsletter/link-invalid/`).
- Le service worker ne met jamais `/api/` en cache (règle `BYPASS` de `sw.js`). `/api/.htaccess` bloque les fichiers `_*.php` et le listage.
- **Secrets** : clé API Resend et secret HMAC dans `~/domains/onlinepgp.com/onlinepgp-private/newsletter-config.php` sur Hostinger, **hors de `public_html`** (chmod 600). Jamais dans git. Le déploiement FTP ne s'ouvre que dans `public_html/` (`server-dir: ./`, `dangerous-clean-slate: false`), il ne peut donc ni lire ni supprimer ce dossier. Les compteurs anti-abus sont dans `onlinepgp-private/ratelimit/` (hachés, purgés après 48 h).
- Pour changer la clé : supprimer `newsletter-config.php` via le gestionnaire de fichiers hPanel, remettre temporairement `onlinepgp/api/newsletter/setup.php` (récupérable dans le commit ff4e2d3) avec le SHA-256 d'un nouveau jeton à usage unique, déployer, faire le POST, puis le retirer.

### Liste Resend

- Segment : **OnlinePGP Security Watch**, id `59b5b070-e3db-4a56-a79d-f86ab375d9f8` (les « Audiences » s'appellent désormais « Segments » chez Resend).
- Domaine d'envoi vérifié : `onlinepgp.com` (id `c1ebd813-34cf-4fe8-9a18-4ae2626745b1`).
- Templates visibles dans le dashboard Resend : « OnlinePGP Security Watch recap » et « OnlinePGP newsletter confirmation ».

### Construire le mail hebdomadaire

Le mail est court, en anglais, sur le thème sombre du site : une phrase d'intro, les 3 à 5 failles les plus graves (exploitation active d'abord, puis score CVSS, puis l'ordre de l'article en cas d'égalité), une ligne par faille, un bouton vers l'article complet, puis un encadré Proton en affiliation choisi selon le thème de la semaine.

1. Publier le récap de la semaine comme d'habitude (`onlinepgp/veille-cyber/AAAA-MM-JJ/`).
2. `node scripts/veille/build-email.mjs --date=AAAA-MM-JJ` : remplit `scripts/veille/email-template.html` (logo `https://onlinepgp.com/static/email/logo.png`, couverture JPEG `cover-email.jpg` créée depuis `cover.webp` si besoin, pastilles CVSS et statut, liens UTM `utm_source=newsletter&utm_medium=email&utm_campaign=security-watch-AAAA-MM-JJ`). Sorties : `scripts/veille/emails/email-AAAA-MM-JJ.html`, `.txt` et `.json` (sujet, preheader, expéditeur, segment, produit Proton retenu et scores). Commiter `cover-email.jpg` avec le récap, sinon l'image du mail sera cassée.
   - Choix Proton automatique, par score de mots-clés sur tout le récap (titre, intro, toutes les fiches, pas seulement les 5 du mail) : Proton Pass pour les fuites de mots de passe, le vol d'identifiants, les contournements de login ; Proton VPN pour le réseau, la surveillance, les failles routeur, VPN ou Wi-Fi ; Proton Mail pour le phishing, l'e-mail ou le chiffrement. À scores égaux, ou si rien ne ressort, le défaut est Pass.
   - Pour forcer un produit : `node scripts/veille/build-email.mjs --date=AAAA-MM-JJ --proton=pass` (ou `vpn`, ou `mail`).
   - Pour mettre en avant des sujets grand public dans le mail, ajouter `data-mail-rank="1"` (1 = premier) sur le `<section id="..." class="cve-card">` voulu : ces fiches passent avant le tri habituel (exploitation active, puis CVSS). Sans CVSS, la pastille n'est pas affichée dans le mail.
   - L'encadré est sous le bouton vers l'article, avec la mention « Affiliate link » et `rel="sponsored noopener"`. Les URLs sont celles de la PR #38 (`aff_id=22558`, `source=onlinepgp`).
   - Ne pas utiliser de tiret cadratin, de tiret demi-cadratin ni de double tiret dans le texte du mail.
3. Créer le broadcast Resend (MCP `create-broadcast` ou API `POST /broadcasts`) :
   - `segment_id` : `59b5b070-e3db-4a56-a79d-f86ab375d9f8`
   - `from` : `OnlinePGP Security Watch <contact@onlinepgp.com>`, `reply_to` : `contact@onlinepgp.com`
   - `subject` : celui du `.json` (format « Security Watch, Nov 29, 2026: Mitel MiCollab, Danfoss AK-SM 800A, Drupal core and more », sans tiret cadratin ni double tiret)
   - `html` / `text` : les fichiers générés. Ils contiennent `{{{RESEND_UNSUBSCRIBE_URL}}}`, que Resend remplace par le lien de désinscription en un clic de chaque destinataire. Ne jamais l'enlever.
   - `name` : `Security Watch AAAA-MM-JJ`
4. Toujours envoyer d'abord un aperçu à une seule adresse (`send-email` avec le même HTML, sujet préfixé `[Preview]`), puis `send-broadcast` seulement après le go explicite du propriétaire du site.
5. Avant le premier vrai envoi : retirer du segment les contacts de test.
