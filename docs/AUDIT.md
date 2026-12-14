# Audit interne d'ombra 0.1

Date : 14 décembre 2026. Périmètre : `ombra-core`, `ombra-cli`, format v1, chaîne de publication.
Cet audit est **interne** : il ne remplace pas un audit indépendant, recommandé avant tout usage
pour des données critiques.

## 1. Méthode

1. Relecture ligne à ligne du noyau cryptographique (`seal.rs`, `stream.rs`, `header.rs`, `kdf.rs`,
   `keys.rs`, `encoding.rs`) et des parties sensibles de la CLI (extraction, fichiers temporaires,
   secrets, suppression de l'original, déverrouillage).
2. Tests d'attaque automatisés : fichiers altérés, tronqués, archives piégées, mauvais secrets,
   paramètres Argon2 démesurés (`crates/ombra-cli/tests/cli.rs`, `seal_tests.rs`).
3. Fuzzing par couverture (libFuzzer via cargo-fuzz) des trois cibles de `fuzz/`.
4. Contrôle de la chaîne d'approvisionnement : `cargo deny` (licences, vulnérabilités, sources).

## 2. Défauts trouvés et corrigés

| # | Gravité | Défaut | Correction |
|---|---|---|---|
| 1 | Élevée | Un fichier qui rétrécissait pendant le chiffrement produisait une archive tar incohérente, acceptée par la vérification cryptographique : avec `--delete-original`, risque de perte de données | lecture à longueur exacte (`ExactLen`) : tout fichier modifié pendant la lecture fait échouer le chiffrement |
| 2 | Élevée | `--delete-original` ne vérifiait que l'authenticité, pas le contenu, et supprimait aussi les liens et fichiers spéciaux non archivés | l'archive est entièrement déchiffrée et relue ; nombre de fichiers, de dossiers et d'octets comparés à l'original, relu juste avant la suppression ; refus si l'original contient des liens ou a changé |
| 3 | Moyenne | Un en-tête piégé pouvait imposer jusqu'à 8 dérivations Argon2 de 4 Gio et 64 passes (déni de service) | au-delà du profil `paranoid`, avertissement et confirmation obligatoire (`-y` en mode script) |
| 4 | Faible | Noms réservés Windows incomplets (`COM¹`, `CONIN$`, `CON .txt`) | liste complétée, espaces finales ignorées |
| 5 | Faible | Fichier mot de passe enregistré par le Bloc-notes : la marque BOM faisait partie du mot de passe ; taille des fichiers secrets non bornée | BOM retiré ; fichiers secrets limités à 64 Kio et UTF-8 exigé |
| 6 | Moyenne | Dépendance `ctutils` 0.4.2 : RUSTSEC-2026-0385 (comparaisons pas en temps constant) | mise à jour en 0.4.9 ; `cargo deny` bloque désormais toute vulnérabilité connue en CI |
| 7 | Faible | Dépendance `option-ext` sous MPL-2.0 (copyleft) via `dirs` | `dirs` remplacé par quinze lignes de code |

Chaque correction est couverte par un test de non-régression.

## 3. Liste de contrôle

| Exigence | Statut | Preuve |
|---|---|---|
| Aucune cryptographie inventée | ✅ | RustCrypto (`chacha20poly1305`, `aead-stream`, `argon2`, `hkdf`, `hmac`, `sha2`) et `x25519-dalek` ; ombra ne fait qu'assembler des constructions publiées (STREAM, HKDF, encapsulation de clé AEAD) |
| Clé de fichier unique et aléatoire | ✅ | `FileKey::generate`, générateur du système |
| Nonces jamais réutilisés | ✅ | préfixe aléatoire de 19 octets + compteur, clé de contenu dérivée avec un sel par fichier ; nonces d'emplacement aléatoires de 24 octets sous des clés distinctes |
| Intégrité de chaque bloc, de l'ordre et de la fin | ✅ | STREAM (compteur + drapeau dernier bloc), tests de réordonnancement, troncature, duplication |
| En-tête authentifié | ✅ | HMAC-SHA256 vérifié avant tout déchiffrement ; test de mélange d'en-têtes |
| Aucun repli silencieux | ✅ | erreurs typées, codes de sortie 3, 4 et 5 distincts |
| Rien de visible avant vérification complète | ✅ | fichier ou dossier temporaire, renommage après succès seulement ; exception documentée pour `-o -` |
| Secrets effacés de la mémoire | ✅ partiel | `zeroize` sur clés, mots de passe et tampons ; les copies faites par le système, le terminal ou `dialoguer` échappent à ce contrôle (documenté) |
| Aucun secret dans la sortie standard, les journaux ou les arguments | ✅ | mot de passe jamais en argument ; phrase et clé de récupération seulement sur le terminal ou dans un fichier ; `Debug` masqué ; tests dédiés |
| Paramètres non fiables bornés | ✅ | Argon2, taille de bloc, nombre d'emplacements, longueurs d'emplacement, indicateurs inconnus refusés |
| Extraction sans évasion | ✅ | composants ordinaires uniquement, pas de liens, `create_new`, dossier temporaire neuf ; tests d'archives piégées |
| Opérations destructives confirmées, avec `--dry-run` | ✅ | `--delete-original`, `--force`, `key recover` sur place |
| Écriture atomique et Ctrl+C | ✅ | `AtomicFile` (synchronisation puis renommage), code 130, nettoyage |
| `clippy -D warnings` (pedantic) et tests | ✅ | CI |
| Licences permissives uniquement | ✅ | `cargo deny check licenses` |
| Binaires vérifiables | ✅ | attestation de provenance Sigstore et SHA-256 dans la release |

## 4. Résultats du fuzzing

libFuzzer avec AddressSanitizer (Windows, MSVC), 3 minutes par cible, sur le code final :

| Cible | Ce qui est vérifié | Exécutions | Résultat |
|---|---|---|---|
| `header` | aucune panique ; tout en-tête accepté se resérialise à l'identique | 3 451 242 | aucun défaut |
| `key_text` | décodage des clés saisies : aucune panique | 1 140 915 | aucun défaut |
| `open` | aucune panique ; un fichier valide altéré n'est **jamais** accepté | 2 505 488 | aucun défaut |

C'est un premier passage court. La CI exécute 2 minutes par cible à chaque modification et 30 minutes
chaque lundi ; les cas qui font échouer sont conservés comme artefacts.

## 5. Risques résiduels connus

Voir la section 4 de [THREAT_MODEL.md](THREAT_MODEL.md). Les principaux :

- **Pas d'audit externe** de l'assemblage cryptographique ni du format.
- Machine compromise, fichier d'échange et hibernation : hors de portée d'un outil applicatif.
- Effacement de l'original non garanti sur SSD, clé USB et systèmes copy-on-write.
- `-o -` écrit le clair au fil de l'eau : un script doit vérifier le code de sortie.
- `key recover` conserve la clé de contenu : les anciennes copies restent ouvrables avec l'ancien mot de passe.
- Mots de passe : aucune normalisation Unicode. Une même phrase saisie avec des accents composés
  différemment (macOS et Windows) donne une autre clé. Recommandation : phrases générées en ASCII.
- Fichiers clés sous Windows : les droits suivent ceux du dossier (pas d'équivalent à `chmod 600`).
- Extraction d'une archive compressée fabriquée par un détenteur de la clé : peut remplir le disque.

## 6. Recommandations avant la version 1.0

1. Audit externe du format et du noyau.
2. Fuzzing continu (OSS-Fuzz ou exécution prolongée planifiée, déjà prévue chaque semaine en CI).
3. Normalisation Unicode NFC des mots de passe, à introduire avant que le format v1 soit figé.
4. ACL restrictives explicites pour les fichiers clés sous Windows.
5. Traduction anglaise de l'interface.
