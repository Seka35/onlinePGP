# Séquence de relance pour la checklist (brouillon, rien n'est envoyé)

Objectif : transformer les inscrits à la checklist en acheteurs du guide Traceless, sans les saouler. Trois emails au maximum, puis un email occasionnel (par exemple un récap Security Watch) et jamais plus d'un message par semaine.

Les emails sont en anglais, comme le site. Chacun a un lien de désinscription (variable Resend `{{{RESEND_UNSUBSCRIBE_URL}}}` dans une diffusion ou une automation). Aucun email n'est envoyé tant que tu n'as pas dit go.

Mise en place possible : Resend Automations, déclenchée à l'ajout au segment « onlinePGP Checklist », avec des délais de 3, 7 et 14 jours. Sinon, trois diffusions manuelles sur le segment.

## Email 1, jour 3 : un premier pas concret

Objet : The 5 minute fix that stops most account takeovers

> Hi,
>
> A quick follow-up to your Privacy Quick Checklist. If you only do one thing this week, do this one: turn on two-factor authentication on your email account, then on your password manager. Your email is the key to every other account, so it is the first thing attackers go for.
>
> Use an authenticator app or a hardware key rather than SMS when you can.
>
> Done that? Tick it on the checklist and move to the next box.
>
> Seka, onlinePGP

Lien : aucun lien commercial. Il sert à gagner la confiance.

## Email 2, jour 7 : la valeur du guide

Objet : What the checklist does not cover

> Hi,
>
> The checklist gives you 24 actions on one page. The full Traceless guide goes further: 88 pages, 16 chapters, a 30 day action plan and 91 checklist items, including a step by step GrapheneOS chapter.
>
> It is written by a pentester, in plain language, and it is for people who want to understand the why, not only tick boxes.
>
> See what is inside (table of contents and sample pages): https://onlinepgp.com/guide/
>
> Seka, onlinePGP

Lien : la page `/guide/`, pas directement Whop (le visiteur voit les extraits avant d'acheter).

## Email 3, jour 14 : l'offre, sans pression

Objet : Launch price on Traceless ends soon

> Hi,
>
> A last note from me about the guide. Traceless is $9 at the launch price (regular price $12), one payment, instant PDF download, dark and printable editions included.
>
> If you like to work with sheets and cards, the Practical Kit adds a recovery sheet, an audit tracker and device hardening cards. If you would rather have an expert look at your own setup, there is a 1 to 1 privacy audit too.
>
> All options: https://onlinepgp.com/guide/#pricing
>
> That is the last promotional email you will get from me. After this, only the occasional useful one.
>
> Seka, onlinePGP

À vérifier avant d'envoyer : le prix de lancement et sa date de fin réelle. Ne pas écrire « ends soon » si la date n'est pas fixée.

## Idées pour la suite (un email toutes les 3 à 4 semaines)

- Un cas concret tiré de la Security Watch (une faille exploitée, ce qu'il faut faire).
- Un extrait d'un chapitre du guide (par exemple le chapitre GrapheneOS) avec un lien vers la page du guide.
- Une demande de retour : « Quelle partie de la checklist vous a bloqué ? » (les réponses nourrissent les futurs articles et le guide).

## Règles à garder

- Pas de date limite inventée, pas de fausse rareté.
- Consentement : les inscrits ont accepté « des emails occasionnels sur le guide et des conseils de confidentialité ». Les emails ci-dessus restent dans ce cadre.
- Mesure : regarder dans Resend les désinscriptions et, côté Whop, les ventes qui suivent chaque email. Si le taux de désinscription dépasse 1 % par email, raccourcir la séquence.
