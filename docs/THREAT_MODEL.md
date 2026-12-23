# Modèle de menace d'ombra

Ce document dit noir sur blanc ce qu'ombra protège et ce qu'il ne protège pas.
Il s'applique au format v1 (`docs/FORMAT.md`) et à la version 0.3 de l'outil.

## 1. Ce que l'on protège

| Bien | Exemple |
|---|---|
| Contenu des fichiers | texte, images, bases de données |
| Noms, arborescence et dates | `Contrats/2026/client-X.pdf` |
| Intégrité | un fichier modifié ou incomplet n'est jamais restitué |
| Secrets d'accès | mot de passe, clé de récupération, fichier clé |

## 2. Adversaires considérés

| Adversaire | Capacités | Couvert |
|---|---|---|
| **A1. Voleur de stockage** | obtient une copie du `.ombra` (disque volé, cloud, sauvegarde, clé USB perdue) et dispose de beaucoup de puissance de calcul | **oui** |
| **A2. Intermédiaire actif** | modifie, tronque, réordonne, rejoue ou mélange des fichiers `.ombra` | **oui** (détection, refus explicite) |
| **A3. Archive piégée** | fabrique un `.ombra` valide (il connaît la clé, ex. un fichier qu'on vous envoie) contenant `../`, liens symboliques, noms réservés | **oui** (extraction défensive) |
| **A4. Fichier piégé contre les ressources** | en-tête demandant une dérivation Argon2 démesurée, ou archive compressée qui décompresse des téraoctets | **partiellement** (voir 4) |
| **A5. Logiciel malveillant sur votre machine** | lit la mémoire, enregistre le clavier, capture l'écran | **non** |
| **A6. Accès physique à la machine allumée** | lit la RAM, le swap, le fichier d'hibernation | **non** |
| **A7. Contrainte** | vous oblige à donner le mot de passe | **non** |
| **A8. Voleur du coffre** | copie `coffre.ombra` (sauvegarde, synchronisation cloud, disque) et l'attaque hors ligne | **oui** si le coffre est lié à l'appareil : il faut aussi le secret du trousseau de votre session |
| **A9. Configuration falsifiée** | un programme modifie `config.toml` pour y mettre sa propre clé de récupération | **oui** : en mode coffre, la clé de récupération est lue dans le coffre chiffré et authentifié. Si `coffre.ombra` disparaît, ombra s'arrête et propose la restauration au lieu d'utiliser `config.toml`. Un programme qui efface aussi l'empreinte du coffre dans `config.toml` relève de A5 |

## 3. Garanties

### Confidentialité (contre A1)

- Contenu chiffré par XChaCha20-Poly1305 avec une clé de 256 bits tirée au hasard pour chaque
  fichier. Sans l'une des méthodes d'accès, l'attaque directe est hors de portée.
- Le mot de passe est protégé par Argon2id (256 Mio, 3 passes par défaut), coûteux en mémoire pour
  ralentir les attaques par GPU et ASIC. **La sécurité dépend alors de la force du mot de passe** :
  ombra refuse les mots de passe faibles (moins de 12 caractères ou score zxcvbn inférieur à 3).
  Pour un fichier partagé, exposé sans limite de temps à une attaque hors ligne, l'exigence monte
  à 16 caractères et environ 10^16 essais estimés par zxcvbn ; le partage depuis le menu utilise
  Argon2id 1 Gio. La phrase générée compte 7 mots (environ 90 bits).
- Les mots de passe sont normalisés en Unicode NFC : un même mot de passe accentué donne la même
  clé quel que soit le clavier ou le système.
- La clé de récupération et le fichier clé ont 256 bits d'entropie : pas d'attaque par force brute.
- Les noms de fichiers, l'arborescence et les dates sont dans la partie chiffrée. Le **nom du
  fichier `.ombra` lui-même** reste visible : par défaut il reprend le nom d'origine
  (`Contrat.pdf.ombra`). Avec `--hide-name` (automatique pour un partage depuis le menu), il est
  aléatoire et le nom d'origine n'existe plus que dans la partie chiffrée.

### Intégrité (contre A2)

- Chaque bloc de 64 Kio porte un tag Poly1305 ; le compteur et le drapeau « dernier bloc » du
  STREAM détectent réorganisation, suppression, duplication et troncature.
- L'en-tête (paramètres, emplacements de clé) est authentifié par HMAC-SHA256.
- Mélanger l'en-tête d'un fichier avec les données d'un autre est détecté.
- `ombra open` écrit dans un emplacement temporaire et ne rend le résultat visible qu'après
  vérification complète. En cas d'échec, rien n'est conservé. **Exception** : avec `-o -`
  (sortie standard), les données partent au fil de l'eau ; un script doit vérifier le code de
  sortie (4 = intégrité compromise).

### Extraction (contre A3)

Seuls les fichiers ordinaires et les dossiers sont acceptés. Sont refusés, et l'archive entière
avec eux : chemins absolus, `..`, liens symboliques et physiques, fichiers spéciaux, entrées en
double, noms de plus de 255 caractères ou contenant des caractères de contrôle, plusieurs éléments
à la racine, plus de 256 dossiers imbriqués, en-têtes de plus de 256 Kio. Sous Windows s'ajoutent
les caractères interdits et les noms réservés (`CON`, `NUL`, `COM1`...) ; sous Windows et macOS, deux
noms identiques aux majuscules près. Rien n'est écrit hors du dossier de destination, et rien
n'écrase un fichier existant.

Les mêmes règles s'appliquent au chiffrement et à `verify` : ombra refuse de chiffrer un nom qu'il ne
pourrait pas rouvrir sur ce système, et avertit si un nom ne passera pas ailleurs.

Sous Windows, un `.ombra` téléchargé d'Internet transmet sa marque (« Mark of the Web ») aux fichiers
qui en sortent : Office et SmartScreen restent méfiants. exFAT et FAT32 ne conservent pas cette
marque.

## 4. Limites assumées

| Limite | Explication | Que faire |
|---|---|---|
| Machine compromise (A5, A6) | un logiciel espion voit le mot de passe et les données en clair | maintenir le système à jour, antivirus, ne pas déchiffrer sur une machine douteuse |
| Mémoire vive, swap, hibernation | ombra efface ses secrets (`zeroize`) et interdit les vidages mémoire en cas de plantage (Unix : limite à 0 ; Linux : processus non « dumpable »), mais le système peut avoir copié des pages sur disque, et les bibliothèques de saisie peuvent garder des copies temporaires | chiffrer le disque entier (BitLocker, FileVault, LUKS) |
| Effacement de l'original | `--delete-original` fait une suppression simple. Sur SSD, clé USB, système de fichiers journalisé ou copy-on-write, **aucun outil ne peut garantir** l'effacement physique | chiffrer le disque entier dès le départ |
| Fichiers temporaires en clair | `open` écrit le contenu déchiffré dans un fichier temporaire à côté de la destination ; en cas d'échec ou de Ctrl+C il est supprimé, sans effacement physique. Si la fenêtre est fermée ou l'ordinateur coupé pendant l'opération, il **reste sur le disque** (`.ombra-...`) ; ombra le signale à la prochaine ouverture dans le même dossier | déchiffrer sur un disque chiffré, laisser l'opération se terminer |
| Taille | la taille du contenu est visible : à l'octet près pour un flux brut, à 512 octets près pour un fichier ou dossier (archive) ; avec `--compress`, la taille compressée peut donner des indices sur le contenu | ne pas compresser des données sensibles à cette fuite |
| Nombre de méthodes d'accès | `info` montre les types d'accès (mot de passe, récupération, fichier clé) et les paramètres Argon2 | sans conséquence pour la confidentialité |
| `verify --quick` | contrôle une somme SHA-256 non secrète : détecte la corruption accidentelle, **pas** une modification volontaire | utiliser `verify` sans `--quick` |
| `key recover` | retire la signature de l'expéditeur, change les méthodes d'accès mais garde la clé de contenu : une **ancienne copie** du fichier s'ouvre encore avec l'ancien mot de passe | si un mot de passe est compromis, déchiffrer puis rechiffrer entièrement |
| Fichiers piégés coûteux (A4) | les paramètres Argon2 sont bornés (4 Gio, 64 passes) ; au-delà du profil `paranoid`, ombra demande confirmation avant de calculer. Une archive compressée fabriquée par quelqu'un qui connaît la clé peut remplir le disque lors de l'extraction (le dossier temporaire est supprimé en cas d'échec) | n'ouvrir que des fichiers de sources connues, surveiller l'espace disque |
| Suppression de l'original | `--delete-original` déchiffre et relit toute l'archive, compare le nombre de fichiers, de dossiers et d'octets avec l'original, et refuse si l'original contient des liens ou si la taille ou la date d'un fichier a changé depuis le chiffrement (contrôle refait après votre confirmation). Un programme qui modifie un fichier en gardant sa taille et sa date reste indétectable | ne pas modifier les fichiers pendant l'opération |
| Coffre personnel | un fichier chiffré avec le coffre ne s'ouvre qu'avec la clé personnelle (256 bits, dans le coffre) ou les 12 mots. Le coffre est protégé par Argon2id 1 Gio / 4 passes appliqué à HMAC(secret d'appareil, mot de passe). Un logiciel qui tourne dans votre session (A5) peut lire le trousseau et enregistrer le mot de passe : la liaison à l'appareil ne protège pas contre lui | garder la session saine ; en cas de doute, rechiffrer avec de nouveaux 12 mots |
| 12 mots de secours | qui les lit ouvre tous les fichiers du coffre, sur n'importe quel ordinateur ; ils ne sont jamais enregistrés par ombra | papier uniquement, rangé en lieu sûr. Feuille vue ou perdue : `ombra setup` crée de nouveaux mots, puis `ombra vault update` met à jour les anciens fichiers, et une copie déjà volée reste lisible avec les anciens mots |
| Adresse ombra | l'adresse ne permet que de chiffrer. ombra ne peut pas savoir à qui elle appartient : quelqu'un qui la remplace pendant son envoi recevrait des fichiers lisibles par lui | comparer l'empreinte au téléphone avant d'enregistrer le contact |
| Carnet de contacts | gardé dans le coffre chiffré et authentifié : remplacer l'adresse d'un contact demande le mot de passe, et ombra refuse de changer une adresse connue. Qui peut écrire sur le disque peut remettre une **ancienne copie** du coffre. Les 12 mots ne redonnent pas les contacts | revérifier l'empreinte en cas de doute |
| Expéditeur | un envoi par adresse fait avec un coffre est signé (Ed25519) : ombra nomme l'expéditeur s'il est dans vos contacts. Un fichier **non signé** (sans coffre, `--anonymous`) peut venir de n'importe qui, et un destinataire malhonnête peut retirer une signature. La signature ne dit rien de la date : un ancien fichier peut être renvoyé | se méfier de « non prouvé » et « inconnu », comparer l'empreinte au téléphone |
| La signature est une preuve | le destinataire peut montrer à d'autres que le fichier vient de vous | `--anonymous` pour un envoi que vous voulez pouvoir nier |
| Signature et quantique | Ed25519 n'est pas post-quantique : un futur ordinateur quantique pourrait fabriquer de fausses signatures, mais pas lire les fichiers | les signatures reçues d'ici là restent valables |
| Vol du coffre ouvert ou des 12 mots | donne aussi la clé de signature : le voleur peut envoyer en votre nom | nouveaux 12 mots, et prévenir vos contacts : votre adresse change |
| Mise à jour des anciens fichiers | `ombra vault update` change les accès sans changer la clé de contenu : une ancienne copie reste lisible avec les anciens 12 mots, et vulnérable au quantique si elle a un accès X25519 | si les mots ont été vus, considérer comme lisibles les copies déjà sorties |
| Intégration à Windows | l'association pointe vers l'emplacement d'`ombra.exe` : un programme capable de remplacer ce fichier serait lancé à sa place (relève de A5) | garder `ombra.exe` dans un dossier stable, pas dans Téléchargements |
| Obscurcissement | ombra ne « cache » rien par obscurcissement : cela n'ajoute aucune sécurité. Le format est public, la sécurité repose uniquement sur les secrets | sans objet |
| Perte de tous les accès | sans mot de passe, ni clé de récupération, ni fichier clé, les données sont **définitivement perdues** ; il n'existe aucune porte dérobée | créer la clé de récupération et la conserver hors ligne |
| Canaux auxiliaires | les implémentations RustCrypto sont écrites pour s'exécuter en temps constant, sans garantie formelle sur toutes les plateformes | pertinent surtout pour les machines partagées |
| Ordinateur quantique (« copier maintenant, déchiffrer plus tard ») | résistent : les fichiers du coffre (symétrique 256 bits), par mot de passe et par adresse (X25519 + ML-KEM-768). **Restent vulnérables** : les fichiers avec une clé de récupération `OMR1` (X25519 seul) et ceux créés avec un coffre avant la version 0.2. `ombra info` l'indique | `ombra vault update DOSSIER` pour les anciens fichiers |
| Jeunesse de ML-KEM | les bibliothèques `x-wing` et `ml-kem` n'ont **jamais été auditées**, et ML-KEM est un standard récent. La construction est hybride : si ML-KEM ou son code cédait, X25519 protégerait encore, comme avant | suivre les mises à jour d'ombra |

## 5. Hypothèses

- Le générateur aléatoire du système d'exploitation est sûr.
- Les primitives (XChaCha20-Poly1305, Argon2id, HKDF, HMAC-SHA256, X25519, Ed25519) et leurs
  implémentations RustCrypto et dalek sont correctes. Elles sont largement utilisées et ont été
  auditées (sauf ML-KEM et X-Wing, voir plus haut), mais **ombra lui-même n'a pas encore fait l'objet d'un audit externe**.
- Le binaire exécuté est bien celui publié (vérifier l'attestation de provenance, voir README).

## 6. Statut

Version 0.3, non auditée. Avant toute utilisation pour des données critiques, un audit externe
du format, du noyau `ombra-core` et de l'extraction est recommandé.
