# Politique de sécurité

ombra est un outil de chiffrement : nous traitons tout signalement de vulnérabilité en priorité.

## Signaler une vulnérabilité

**Ne publiez pas de ticket public.** Utilisez le signalement privé de GitHub : onglet *Security*
du dépôt, puis *Report a vulnerability*.

Indiquez si possible : la version (`ombra --version`), le système, les étapes de reproduction,
l'impact estimé et, le cas échéant, un fichier `.ombra` de démonstration **sans données réelles**.

## Ce qui se passe ensuite

| Étape | Délai visé |
|---|---|
| Accusé de réception | 3 jours ouvrés |
| Première évaluation (gravité, périmètre) | 10 jours ouvrés |
| Correctif et publication coordonnée | 90 jours maximum, moins si la faille est exploitée |

Nous créditons les personnes qui signalent (sauf demande contraire) dans l'avis de sécurité
publié (GitHub Security Advisory) et dans `CHANGELOG.md`.

## Versions prises en charge

Seule la dernière version publiée reçoit des correctifs de sécurité tant que le projet est en 0.x.
Le format de fichier v1 restera lisible par toutes les versions futures.

## Périmètre

Sont dans le périmètre : la cryptographie, le format (`docs/FORMAT.md`), l'extraction d'archives,
la gestion des secrets en mémoire et à l'écran, la chaîne de publication (CI, signatures).
Les limites déjà documentées dans `docs/THREAT_MODEL.md` (machine compromise, effacement sur SSD,
taille visible...) ne sont pas des vulnérabilités, mais toute amélioration est bienvenue.

## Vérifier un binaire publié

Chaque binaire publié est accompagné d'une attestation de provenance GitHub (Sigstore) et
d'une somme SHA-256. Voir la section « Vérifier un téléchargement » du `README.md`.
