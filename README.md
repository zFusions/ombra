# ombra

**Chiffrez vos fichiers et dossiers, simplement et solidement.**
Un outil en ligne de commande open source.

[English version](docs/README.en.md) · [Guide débutant](docs/GUIDE_FR.md) · [Modèle de menace](docs/THREAT_MODEL.md) · [Format](docs/FORMAT.md)

```text
$ ombra
? Menu ›
❯ Chiffrer           un fichier ou un dossier
  Déchiffrer         un fichier .ombra, même reçu
  Créer mon coffre   pour vos propres fichiers, 2 minutes
  Plus d'options     vérifier, mot de passe, secours
  Quitter
```

Vous avez reçu un fichier `.ombra` ? Suivez le
[guide débutant](docs/GUIDE_FR.md#2-ouvrir-un-fichier-reçu) : le fichier et son mot de passe
suffisent.

## Pourquoi cet outil

- **Pour tout le monde.** Lancez `ombra` sans argument : un menu en français vous guide.
  Aucune connaissance technique n'est nécessaire.
- **Aucune cryptographie maison.** XChaCha20-Poly1305, Argon2id, HKDF, HMAC-SHA256, X25519 et Ed25519,
  issus des bibliothèques auditées RustCrypto et dalek.
- **Rien n'est restitué s'il a été modifié.** Chaque bloc est authentifié ; un fichier altéré,
  tronqué ou piégé est refusé, et aucune donnée partielle n'est laissée sur le disque.
- **12 mots de secours**, notés une fois sur papier, rouvrent vos fichiers si vous oubliez le mot
  de passe ou perdez l'ordinateur.
- **Partage sans mot de passe** : chiffrez « pour Léo », son coffre ouvre le fichier. Vos contacts sont
  gardés dans votre coffre chiffré.
- **Expéditeur vérifié** : ombra affiche « Léo · signature vérifiée » ou vous avertit que l'expéditeur
  n'est pas prouvé.
- **Résistant aux ordinateurs quantiques** : le partage combine X25519 et ML-KEM-768 (X-Wing), le
  coffre n'utilise que des clés symétriques de 256 bits. La partie ML-KEM n'est pas encore auditée ; si
  elle cédait, X25519 protégerait encore.
- **Les noms et dates sont chiffrés**, pas seulement le contenu.
- **Pour les scripts aussi** : options complètes, `--json`, codes de sortie stables, aucun secret
  sur la sortie standard.
- **Un seul binaire** pour Windows, macOS et Linux, sans dépendance.
- **Honnête sur ses limites** : voir [ce qu'ombra ne protège pas](docs/THREAT_MODEL.md#4-limites-assumées).

## Installation

Téléchargez le binaire pour votre système depuis la page
[Releases](https://github.com/zFusions/ombra/releases), ou avec Rust installé :

```sh
cargo install --locked --git https://github.com/zFusions/ombra ombra
```

### Vérifier un téléchargement

Chaque binaire publié est construit par GitHub Actions et accompagné d'une attestation de
provenance signée (Sigstore). Avec la CLI GitHub :

```sh
gh attestation verify ombra-vX.Y.Z-x86_64-pc-windows-msvc.zip --repo zFusions/ombra
```

Remplacez `vX.Y.Z` par la version téléchargée. Vous pouvez aussi comparer la somme avec celle de
`SHA256SUMS.txt`, publié sur la même page (elle détecte une copie abîmée ; seule l'attestation
prouve l'origine) :

```sh
sha256sum --ignore-missing -c SHA256SUMS.txt        # Linux
shasum -a 256 ombra-*.tar.gz                        # macOS, à comparer à l'œil
```

```powershell
Get-FileHash ombra-vX.Y.Z-x86_64-pc-windows-msvc.zip   # Windows, à comparer à l'œil
```

### Avertissement au premier lancement

Les binaires ne sont pas encore signés auprès de Microsoft ou d'Apple. Windows affiche « Windows a
protégé votre ordinateur » : après vérification du téléchargement, « Informations complémentaires »
puis « Exécuter quand même ». Le Contrôle intelligent des applications, s'il est actif, peut bloquer
ombra sans recours. Sur Mac : Réglages Système, « Confidentialité et sécurité », « Ouvrir quand
même ».

## Premiers pas

Lancez simplement `ombra`. Ouvrir un fichier reçu ne demande aucune préparation. Pour protéger vos
propres fichiers, « Créer mon coffre » vous guide :

1. **12 mots de secours** à écrire sur papier. Ils récupèrent tout : mot de passe oublié,
   ordinateur perdu ou remplacé. Ils ne sont jamais enregistrés.
2. Une **vérification** de votre copie (quelques mots demandés).
3. Un **mot de passe**, le seul à retenir ensuite. Il protège le coffre sur cet ordinateur.

Le coffre est **lié à votre appareil** : son secret est gardé par le trousseau du système
(Gestionnaire d'identification Windows, Trousseau macOS, Secret Service sous Linux). Une copie de
`coffre.ombra` emportée ailleurs ne peut pas être attaquée, même avec votre mot de passe. Vos
fichiers chiffrés n'ont pas de mot de passe propre : seuls votre coffre ou vos 12 mots les ouvrent.

Sous Windows, glisser un ou plusieurs éléments sur l'icône de `ombra.exe` les chiffre, ou les ouvre
si ce sont des `.ombra`. `ombra integrate` active le double-clic sur les `.ombra` et ajoute ombra au
clic droit (`--remove` pour l'enlever).

Ensuite, chiffrer et déchiffrer ne demandent que ce mot de passe :

```sh
ombra setup                    # crée le coffre, ou de nouveaux 12 mots s'il existe déjà
ombra seal Documents           # crée Documents.ombra, protégé par votre coffre
ombra seal photo.jpg --no-vault  # mot de passe dédié, pour envoyer le fichier à quelqu'un
ombra address -o moi.txt       # votre adresse, à donner pour recevoir des fichiers
ombra contact add Léo leo.txt  # enregistre l'adresse reçue de Léo
ombra seal photo.jpg --to Léo  # Léo l'ouvre avec son coffre
ombra vault update Documents   # met à jour les anciens fichiers (nouveaux 12 mots, quantique)
ombra vault password           # change le mot de passe du coffre
ombra vault restore            # mot de passe oublié ou nouvel ordinateur : vos 12 mots
ombra open Documents.ombra     # restaure Documents/ après vérification complète
ombra open Documents.ombra --recovery  # ouvre avec vos 12 mots
ombra info Documents.ombra     # métadonnées publiques, sans aucun secret
ombra verify Documents.ombra   # vérifie l'intégrité sans rien écrire
ombra doctor                   # vérifie votre environnement
```

## Utilisation avancée et scripts

| Commande | Rôle |
|---|---|
| `ombra seal CHEMIN [-o SORTIE]` | chiffre un fichier, un dossier, ou l'entrée standard (`-`) |
| `ombra seal CHEMIN --no-vault --hide-name --kdf paranoid` | fichier à partager : mot de passe dédié, nom aléatoire, Argon2id 1 Gio |
| `ombra seal CHEMIN -k CLÉ` | ajoute un fichier clé, en plus du coffre s'il existe |
| `ombra open FICHIER [-o DEST]` | déchiffre et vérifie |
| `ombra info FICHIER` | métadonnées publiques |
| `ombra verify FICHIER [--quick]` | vérification complète (clé requise) ou structurelle |
| `ombra key new` | génère un fichier clé de 256 bits |
| `ombra key recovery-init` / `recovery-show` | crée ou affiche la clé de récupération |
| `ombra key recover FICHIER` | nouveau mot de passe grâce à la clé de récupération |
| `ombra key passphrase` | phrase de passe de 7 mots (liste EFF) |
| `ombra doctor` | diagnostic |
| `ombra help COMMANDE` | aide détaillée avec exemples |

Options utiles : `--json`, `-q`, `-y` (confirmations), `--dry-run`, `--force`, `--compress`,
`--kdf moderate|default|paranoid`, `-k FICHIER_CLÉ`, `--password-file`, `--recovery-file`.
Le mot de passe ne se passe jamais en argument (il apparaîtrait dans l'historique et la liste
des processus).

```sh
# Sauvegarde nocturne chiffrée avec un fichier clé, sans interaction
# (--no-password : le fichier clé seul, sans mot de passe ni coffre)
ombra --json seal /srv/data -o /backup/data.ombra -k /root/backup.key --no-password

# Flux : attention, avec -o - les données sortent au fil de l'eau,
# vérifiez toujours le code de sortie.
pg_dump base | ombra seal - -o - -k backup.key --no-password > base.sql.ombra
```

### Codes de sortie

| Code | Signification |
|---|---|
| 0 | succès |
| 1 | erreur (fichier introuvable, droits, disque plein...) |
| 2 | utilisation incorrecte ou saisie impossible |
| 3 | mauvais mot de passe ou mauvaise clé |
| 4 | intégrité : fichier modifié, endommagé, tronqué ou archive piégée |
| 5 | pas un fichier ombra, ou version non prise en charge |
| 130 | interrompu par Ctrl+C (aucun fichier partiel conservé) |

Les couleurs sont désactivées avec `--no-color`, `NO_COLOR=1` ou quand la sortie est redirigée.
Dans un terminal, ombra affiche des cadres et des pictogrammes ; `OMBRA_ASCII=1` force un affichage
en ASCII pur. Hors terminal (scripts, journaux), la sortie reste en lignes simples.

## Sécurité

- [Modèle de menace](docs/THREAT_MODEL.md) : garanties et limites.
- [Format de fichier](docs/FORMAT.md) : spécification complète et
  [vecteurs de test](crates/ombra-core/tests/vectors/manifest.txt).
- [Signaler une vulnérabilité](SECURITY.md).

**Statut : version 0.3, pas encore auditée par un tiers.**

## Développement

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
cargo +nightly fuzz run header        # depuis fuzz/ ; sous Windows, ajouter au PATH le
                                      # dossier MSVC contenant clang_rt.asan_dynamic-x86_64.dll
```

Structure : `crates/ombra-core` (cryptographie et format, sans E/S terminal),
`crates/ombra-cli` (interface), `fuzz/` (cibles cargo-fuzz), `docs/`.

## Licence

Au choix : [MIT](LICENSE-MIT) ou [Apache-2.0](LICENSE-APACHE).
Liste de mots des phrases de passe : EFF, CC BY 3.0 US (voir [NOTICE.md](NOTICE.md)).
