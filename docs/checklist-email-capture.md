# Capture d'emails : checklist gratuite

Ce document décrit le fonctionnement de la checklist gratuite (Privacy Quick Checklist) derrière un formulaire email, sur `/guide/` et sur la page d'accueil.

## Parcours

1. Le visiteur saisit son email et coche la case de consentement (formulaire sur `/guide/#free-checklist` ou carte discrète sur la page d'accueil).
2. `POST /api/checklist/subscribe.php` valide la demande (honeypot, piège de temps, consentement, email valide avec contrôle DNS, limites de débit) et envoie un email de confirmation.
3. Le visiteur clique sur le lien. `GET /api/checklist/confirm.php` vérifie la signature, ajoute le contact au segment Resend « onlinePGP Checklist », envoie l'email de livraison, puis redirige vers `/guide/checklist/ready/` avec un bouton de téléchargement.
4. Le PDF n'est plus un fichier public. Il est servi par `GET /api/checklist/download.php?t=...` pour un jeton signé. Le fichier source est `api/checklist/_privacy-quick-checklist.pdf` (le préfixe `_` le rend inaccessible en direct grâce à `api/.htaccess`).
5. Chaque email de livraison contient un lien de désinscription (`unsubscribe.php`, avec page de confirmation et prise en charge du POST en un clic, RFC 8058). La désinscription retire le contact du segment « onlinePGP Checklist » seulement.

Le formulaire fonctionne sans JavaScript (POST classique puis redirection). `asset/checklist.js` ajoute l'envoi en `fetch` et les messages en ligne.

## Configuration serveur

Aucun nouveau secret. Le code réutilise le fichier hors racine web déjà utilisé par la Security Watch :

`~/domains/onlinepgp.com/onlinepgp-private/newsletter-config.php` (clé Resend et secret HMAC).

Les signatures utilisent un préfixe propre (`cl-confirm`, `cl-dl`, `cl-unsub`), donc un lien Security Watch ne peut pas servir ici et inversement.

## Anciens liens

Le PDF public `/static/guide/onlinepgp-privacy-quick-checklist.pdf` n'est plus dans le dépôt. Le déploiement FTP ne supprime pas les fichiers distants (`dangerous-clean-slate: false`). Un `.htaccess` dans `static/guide/` redirige donc l'ancienne URL vers le formulaire. Pour supprimer aussi le fichier sur le serveur, le faire à la main dans le gestionnaire de fichiers Hostinger, puis purger le cache du CDN.

## Après déploiement

- Vérifier que `https://onlinepgp.com/api/checklist/_privacy-quick-checklist.pdf` répond 403.
- Vérifier que l'ancienne URL du PDF redirige vers `/guide/#free-checklist`.
- Faire un test complet avec une adresse que tu contrôles : formulaire, email de confirmation, clic, email de livraison, téléchargement, désinscription.
