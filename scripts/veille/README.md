# Guide Veille Cyber — Procédure de publication (agent externe)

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
   - Conserver le bloc **L'avis de Tony (pentesteur)** avec le marqueur `<!-- AVIS_TONY -->` en haut de l'article.
   - Adapter le CTA principal `.veille-cta` (attribut `data-tool`, titre, phrase, lien relatif sans `rel="nofollow"`) selon le sujet dominant du récap :

| Sujet dominant du récap | `data-tool` | Lien relatif |
| --- | --- | --- |
| Faille messagerie, fuite de données, confidentialité | `pgp-encrypt` | `/` |
| Exfiltration / protection de fichiers, sauvegardes | `pgp-file-encryption` | `/tools/pgp-file-encryption/` |
| Vol d'identifiants, brute-force, mots de passe | `password-generator` | `/tools/password-generator/` |
| Supply chain, téléchargement de correctifs / ISO | `hash-generator` | `/tools/hash-generator/` |
| Usurpation, intégrité de paquets / signatures PGP | `verify-signature` | `/tools/verify-signature/` |
| Audit / inspection de clés publiques PGP | `pgp-key-viewer` | `/tools/pgp-key-viewer/` |

   - Conserver le bloc discret `.veille-cta-footer` en fin d'article (« Outils gratuits pour vous protéger ») avec 2 à 3 liens relatifs vers les outils du site (aucun lien d'affiliation, aucun `rel="nofollow"`).
   - Vérifier les balises SEO : `<title>`, `<meta name="description">`, `<meta name="keywords">`, `<link rel="canonical">`, `og:image`, `twitter:image` et le JSON-LD `Article`.

2. **Ajouter l'image de couverture** :
   - Placer une image `1200x630` au format WebP dans :
     `onlinepgp/veille-cyber/AAAA-MM-JJ/cover.webp`

3. **Mettre à jour l'index `onlinepgp/veille-cyber/index.html`** :
   - Insérer une nouvelle carte `<article class="blog-card">` **juste après** `<!-- VEILLE_CARDS_START -->` (ordre du plus récent au plus ancien), avec lien vers `/veille-cyber/AAAA-MM-JJ/` et miniature `cover.webp`.
   - Supprimer la carte placeholder initiale (« Premier récap hebdomadaire à venir ») si elle est encore présente.

4. **Mettre à jour la carte d'accueil `onlinepgp/index.html`** :
   - Remplacer le bloc entre `<!-- VEILLE_HOME_CARD_START -->` et `<!-- VEILLE_HOME_CARD_END -->` par la carte statique du dernier récap (`cover.webp`, date, titre, lien `/veille-cyber/AAAA-MM-JJ/`, bouton « Read this week's recap »), en conservant `id="latest-cyber-watch" hidden` (affiché automatiquement quand `ENABLE_VEILLE_NAV = true`).

5. **Mettre à jour `onlinepgp/sitemap.xml`** :
   - S'assurer que `https://onlinepgp.com/veille-cyber/` est présent.
   - Ajouter l'entrée de la semaine avant `</urlset>` :
     ```xml
     <url><loc>https://onlinepgp.com/veille-cyber/AAAA-MM-JJ/</loc><lastmod>AAAA-MM-JJ</lastmod><priority>0.8</priority></url>
     ```

6. **Ouvrir une Pull Request vers `main`** :
   - Créer une branche `veille/AAAA-MM-JJ`, commiter les fichiers (`index.html` de la semaine, `cover.webp`, `veille-cyber/index.html`, `onlinepgp/index.html`, `sitemap.xml`), et ouvrir une **Pull Request vers `main`** (jamais de push direct sur `main`).
   - Tony complète `<!-- AVIS_TONY -->` puis merge la PR, ce qui déclenche automatiquement le déploiement FTPS via `.github/workflows/deploy.yml`.
