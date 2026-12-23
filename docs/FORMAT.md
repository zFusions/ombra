# Format de fichier ombra, version 1

Statut : **brouillon v1**, figé dès la première release publique. Ce document suffit pour écrire
une implémentation indépendante. Les vecteurs de test sont dans
`crates/ombra-core/tests/vectors/`.

Aucune primitive cryptographique n'est inventée : le format
assemble des constructions standard, sur le modèle du format age.

## 1. Conventions

- Tous les entiers sont en **big-endian**, non signés.
- `||` désigne la concaténation.
- `HKDF(salt, ikm, info)` = HKDF-SHA256 (RFC 5869), sortie de 32 octets. `salt` vide = absent.
- `HMAC(k, m)` = HMAC-SHA256 (RFC 2104).
- `AEAD` = XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha), tag de 16 octets.
- Les chaînes d'étiquettes (`"ombra/v1/..."`) sont en ASCII, sans terminateur.

## 2. Vue d'ensemble

```
[ en-tête ][ bloc 0 ][ bloc 1 ] ... [ bloc N-1 (dernier) ][ somme finale 32 o ]
```

1. Une **clé de fichier** `FK` de 256 bits est tirée au hasard pour chaque fichier.
2. `FK` est enveloppée dans 1 à 8 **emplacements** : un par méthode d'accès (mot de passe,
   clé de récupération, fichier clé).
3. L'en-tête est authentifié par un HMAC dérivé de `FK`.
4. Le contenu est chiffré par blocs avec STREAM et une clé dérivée de `FK`.
5. Une somme SHA-256 finale permet de détecter une corruption accidentelle **sans clé**.

## 3. En-tête

| Décalage | Taille | Champ | Valeur / contrainte |
|---|---|---|---|
| 0 | 8 | `magic` | `89 4F 4D 42 0D 0A 1A 0A` (`\x89OMB\r\n\x1a\n`) |
| 8 | 2 | `version` | `1`. Toute autre valeur : rejet. |
| 10 | 2 | `suite` | `0x0001`. Toute autre valeur : rejet. |
| 12 | 1 | `chunk_log2` | 16 à 24. Taille de bloc `C = 2^chunk_log2`. Défaut 16 (64 Kio). |
| 13 | 1 | `flags` | bit 0 : archive tar ; bit 1 : zstd ; bit 2 : signé (section 7). Bits 3 à 7 : 0, sinon rejet. |
| 14 | 1 | `slot_count` | 1 à 8 |
| 15 | var | `slots` | `slot_count` emplacements (section 4) |
| | 16 | `payload_salt` | aléatoire |
| | 19 | `nonce_prefix` | aléatoire |
| | 32 | `header_mac` | section 5 |

Les 14 premiers octets forment le **préfixe**. L'en-tête ne contient ni nom de fichier, ni date, ni
taille du contenu.

## 4. Emplacements de clé

Chaque emplacement : `type (1) || len (2) || corps (len)`. `len` doit valoir exactement la taille
indiquée ci-dessous ; un type inconnu est rejeté.

Pour tous les types, le corps se termine par `nonce (24) || wrapped (48)`, avec
`wrapped = AEAD-Encrypt(KEK, nonce, aad, FK)` (32 octets chiffrés et un tag de 16 octets) et
`aad = "ombra/v1/slot" || type || corps sans wrapped`.

### 0x01 : mot de passe (len = 97)

```
m_kib (4) || t (4) || p (1) || salt (16) || nonce (24) || wrapped (48)
KEK = Argon2id v1.3 (password, salt, m_kib, t, p, sortie 32 octets)
```

`password` est l'encodage UTF-8 du mot de passe **normalisé en Unicode NFC**. À l'ouverture,
l'outil essaie aussi la saisie brute si elle diffère de sa forme NFC (fichiers antérieurs).

Bornes acceptées (à l'écriture comme à la lecture) : `19456 <= m_kib <= 4194304`,
`2 <= t <= 64`, `1 <= p <= 16` et `m_kib >= 8 * p`. Un mot de passe vide est refusé.
Profils de l'outil : modéré (65536, 3, 4), défaut (262144, 3, 4), paranoïaque (1048576, 4, 4).

### 0x02 : clé de récupération X25519 (len = 104)

```
ephemeral (32) || nonce (24) || wrapped (48)
```

Écriture : `e` aléatoire, `E = X25519(e, 9)`, `S = X25519(e, R)` où `R` est la clé publique de
récupération. Si `S` vaut zéro (point de petit ordre), l'opération est refusée.
`KEK = HKDF(salt = E || R, ikm = S, info = "ombra/v1/recovery")`.

Lecture : `S = X25519(r, E)`, `R = X25519(r, 9)`, même dérivation.

### 0x03 : fichier clé (len = 88)

```
salt (16) || nonce (24) || wrapped (48)
KEK = HKDF(salt, ikm = clé de 32 octets, info = "ombra/v1/keyfile")
```

### 0x04 : adresse de partage X-Wing (len = 1192)

```
ct (1120) || nonce (24) || wrapped (48)
KEK = HKDF(salt vide, ikm = ss, info = "ombra/v1/address")
```

`(ct, ss) = X-Wing.Encapsulate(adresse)`, avec 64 octets d'aléa neufs. X-Wing
(`draft-connolly-cfrg-xwing-kem`) combine ML-KEM-768 et X25519 : il faut casser **les deux** pour
retrouver `ss`. `ct` est authentifié par `aad`. À la lecture, un secret X25519 nul est refusé.

Un fichier ne contient **jamais** à la fois un emplacement `0x04` et un emplacement `0x02` : l'accès
X25519 seul annulerait la résistance au quantique. Cette règle s'impose à l'écriture.

Emplacement ajouté dans ombra 0.2 : une version antérieure refuse ces fichiers (type inconnu).

## 5. Authentification de l'en-tête

```
K_mac      = HKDF(salt vide, FK, "ombra/v1/header-mac")
header_mac = HMAC(K_mac, tous les octets de l'en-tête de magic à nonce_prefix inclus)
```

Un lecteur ouvre d'abord un emplacement, puis **doit** vérifier `header_mac` en temps constant
avant de déchiffrer le moindre bloc. Un emplacement ouvert suivi d'un MAC faux signifie un
en-tête modifié : erreur distincte de « mauvaise clé ».

## 6. Contenu (STREAM)

```
K_payload = HKDF(payload_salt, FK, "ombra/v1/payload")
nonce(i, last) = nonce_prefix (19) || i (4, big-endian) || last (1 : 0x00 ou 0x01)
bloc_i = AEAD-Encrypt(K_payload, nonce(i, last), aad vide, texte_clair_i)
```

C'est la construction STREAM-BE32 (Hoang, Reyhanitabar, Rogaway, Vizár, 2015).

- Tous les blocs sauf le dernier contiennent exactement `C` octets de texte clair (`C + 16` chiffrés).
- Le dernier bloc porte `last = 0x01` et contient de 0 à `C` octets de texte clair.
- Un dernier bloc vide n'est autorisé que si c'est l'unique bloc (contenu vide).
- `i` va de 0 à `2^32 - 2` ; la valeur `2^32 - 1` est interdite.

Le compteur et le drapeau final rendent détectables la réorganisation, la suppression, la
duplication et la troncature des blocs.

## 7. Expéditeur (si le bit 2 de `flags` est à 1)

Placé entre le dernier bloc et la somme finale, 144 octets :

```
D        = SHA-256(tous les octets, de magic à la fin du dernier bloc)
H_kem    = SHA-256(clé publique X-Wing de l'expéditeur, 1216 octets)
sig      = Ed25519(clé de signature, "ombra/v1/sender-signature" || H_kem || D)
K_sender = HKDF(payload_salt, FK, "ombra/v1/sender")
champ    = AEAD-Encrypt(K_sender, nonce nul, aad vide, clé Ed25519 (32) || H_kem (32) || sig (64))
```

- `K_sender` ne chiffre qu'un seul message : le nonce nul est sans danger.
- La signature couvre l'en-tête, donc la liste des accès : un destinataire ne peut ni changer le
  contenu, ni transmettre le fichier à un autre sous le nom de l'expéditeur.
- Le lecteur **doit** la vérifier avant de rendre le dernier bloc, en refusant les clés Ed25519 de
  petit ordre et les signatures non canoniques. Une signature fausse est une erreur, jamais « non signé ».
- Changer les accès d'un fichier (`rekey`) retire ce champ et remet le bit 2 à 0.
- Le fait que le fichier soit signé est visible ; l'expéditeur ne l'est qu'avec la clé du fichier.

Ajouté dans ombra 0.3 : une version antérieure refuse ces fichiers (indicateur inconnu).

## 8. Somme finale

`footer = SHA-256(tous les octets du fichier depuis magic jusqu'à la fin du dernier bloc)`.

Ce n'est **pas** une protection cryptographique : quelqu'un qui modifie le fichier peut la
recalculer. Elle sert à `ombra verify --quick` pour détecter une corruption accidentelle
(disque, transfert) sans clé. Le lecteur complet la vérifie aussi et refuse le fichier si elle est
fausse.

## 9. Découpage à la lecture

Un lecteur en flux garde une fenêtre de `C + 16 + 32 + 1` octets d'avance (144 de plus pour un
fichier signé, dont le champ expéditeur précède la somme finale) :

- si plus de `C + 16 + 32` octets restent, les `C + 16` premiers forment un bloc intermédiaire ;
- sinon, les 32 derniers octets sont la somme finale et ce qui précède est le dernier bloc
  (au moins 16 octets, sinon le fichier est tronqué).

## 10. Libération des données

Le texte clair d'un bloc n'est authentique qu'**après** la vérification de son tag, et l'ensemble
n'est complet qu'après le dernier bloc et la somme finale. Une implémentation doit écrire dans un
emplacement temporaire et ne le rendre visible qu'en cas de succès total.

## 11. Encodage texte des clés

`PRÉFIXE-XXXX-XXXX-...` : préfixe de 4 caractères, puis Base32 RFC 4648 (sans `=`) de
`clé (32) || somme (3)`, en groupes de 4 séparés par `-`.
`somme = SHA-256("ombra/v1/key-checksum/" || préfixe || clé)[0..3]`.

| Préfixe | Contenu |
|---|---|
| `OMR1` | secret de récupération X25519 (secret) |
| `OMP1` | clé publique de récupération (publique) |
| `OMK1` | fichier clé (secret) |
| `OMA1` | adresse de partage : clé X-Wing (1216) puis clé Ed25519 (32), publiques |

Une adresse a la même somme de contrôle, mais s'écrit `OMA1-` suivi de Base64 standard sans `=` (1673
caractères, majuscules et minuscules distinctes). Une clé Ed25519 de petit ordre est refusée. Dans un
fichier adresse, les lignes `#` et les retours à la ligne sont ignorés. Son **empreinte**, à comparer de
vive voix, est `Base32(SHA-256("ombra/v1/address-fingerprint" || H_kem || clé Ed25519)[0..15])` en groupes de 4.

À la lecture : espaces, `-` et `_` ignorés, casse ignorée ; après le préfixe, `0`, `1` et `8` sont lus
`O`, `I` et `B`.

## 12. Évolution du format

- Toute modification incompatible incrémente `version`. Un lecteur v1 rejette les autres versions.
- Un nouvel algorithme reçoit un nouvel identifiant de `suite`.
- Un futur lecteur v2 devra continuer à lire la v1 (compatibilité ascendante).

## Coffre personnel et 12 mots de secours

Le coffre n'introduit aucune primitive nouvelle : il réutilise le format v1.

- **Phrase** : 11 mots tirés uniformément (CSPRNG du système, tirage par rejet) dans la liste
  longue de l'EFF (7776 mots), soit ≈ 142 bits, plus un 12e mot de contrôle :
  `SHA-256("ombra/v1/phrase-checksum" ‖ indices des 11 mots en u16 BE)`, 3 premiers octets
  pris modulo 7776. Une faute de frappe ou une inversion est refusée au lieu de produire
  d'autres clés.
- **Dérivation** : `IKM` = les 12 indices en u16 big-endian (24 octets),
  `HKDF-SHA256(sel = "ombra/v1/phrase")`, puis :
  - `info = "ombra/v1/profile-key"` donne la clé personnelle (32 octets), utilisée comme
    emplacement « fichier clé » de chaque fichier chiffré avec le coffre ;
  - `info = "ombra/v1/recovery-secret"` donne le secret X25519 de récupération ; sa clé publique
    est enregistrée dans `config.toml`.
  L'entropie étant élevée, aucune dérivation lente n'est nécessaire.
- **Fichiers du coffre** : un seul emplacement `0x03`, avec la clé personnelle. Avant la version 0.2,
  ils avaient aussi un emplacement `0x02`, inutile (les 12 mots redonnent la clé personnelle) et seul
  vulnérable au quantique ; `ombra vault update` le retire.
- **Adresse de partage** : `HKDF(salt vide, clé personnelle, "ombra/v1/address-secret")` donne les 32
  octets de la clé secrète X-Wing, et `"ombra/v1/signing-secret"` la graine Ed25519. L'adresse se retrouve donc à partir des 12 mots.
- **Contacts** : lignes `contact OMA1-... Nom` dans le coffre, donc chiffrées et authentifiées.
- **Clés précédentes** : après de nouveaux 12 mots, le coffre contient plusieurs lignes `OMK1-...` ;
  la première est l'actuelle, les suivantes ne servent qu'à ouvrir les anciens fichiers.
- **Fichier `coffre.ombra`** (à côté de `config.toml`) : un fichier ombra v1 ordinaire dont le
  contenu est la clé personnelle (`OMK1-...`) **et** la clé publique de récupération (`OMP1-...`),
  donc authentifiée : en mode coffre, ombra ne lit jamais la clé de récupération dans
  `config.toml`. Un seul emplacement mot de passe, Argon2id **1 Gio, 4 passes** : tout autre
  en-tête est rejeté avant le moindre calcul Argon2 (un coffre substitué ne peut pas imposer un
  coût démesuré).
  Les 12 mots ne sont jamais écrits sur le disque.
- **Liaison à l'appareil** (par défaut) : un secret aléatoire de 256 bits est confié au trousseau
  du système (Gestionnaire d'identification Windows / DPAPI, Trousseau macOS, Secret Service),
  sous le nom `coffre-<empreinte>`, l'empreinte étant les 16 premiers octets de
  `SHA-256("ombra/v1/vault-id" ‖ OMP1-...)`. Le secret passé à Argon2id est
  `HMAC-SHA256(secret d'appareil, "ombra/v1/vault-password" ‖ mot de passe)`. Si le trousseau
  est indisponible, ombra refuse, sauf choix explicite (`--no-device-binding` ou confirmation).
  Lors d'une installation ou d'une restauration, le nouveau secret n'est enregistré qu'une fois
  le nouveau coffre écrit et synchronisé sur disque, juste avant qu'il ne remplace l'ancien.
- **Conséquences** : un fichier `.ombra` volé seul est protégé par 256 bits aléatoires. Une
  copie de `coffre.ombra` emportée sur une autre machine est inattaquable sans le secret
  d'appareil, même avec un mot de passe faible. Changer le mot de passe ne réécrit que
  `coffre.ombra`. Les 12 mots reconstruisent tout sur n'importe quel ordinateur.
