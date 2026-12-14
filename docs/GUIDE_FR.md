# Guide débutant ombra

Ce guide ne suppose aucune connaissance technique. Comptez deux minutes.

## 1. Ce que fait ombra

ombra transforme un fichier ou un dossier en un fichier `.ombra` illisible sans votre mot de passe.
Vous pouvez ensuite le copier sur une clé USB, l'envoyer ou le mettre dans le cloud : sans le mot
de passe, personne ne peut voir ni le contenu, ni les noms des fichiers.

## 2. Ouvrir un terminal

- **Windows** : touche Windows, tapez `Terminal`, Entrée.
- **macOS** : Cmd + Espace, tapez `Terminal`, Entrée.
- **Linux** : Ctrl + Alt + T sur la plupart des systèmes.

Tapez `ombra` puis Entrée. Un menu apparaît : déplacez-vous avec les flèches, validez avec Entrée,
quittez avec Échap.

## 3. Première fois : la clé de récupération

Choisissez **« Créer ma clé de récupération »**. ombra affiche une suite de caractères qui
commence par `OMR1-`.

1. Recopiez-la **sur papier**, lisiblement.
2. Rangez ce papier en lieu sûr (coffre, chez un proche de confiance), **pas** à côté de votre
   ordinateur ni dans un fichier.
3. ombra vous demande de retaper la fin pour vérifier, puis l'efface de l'écran.

Elle ne sera plus jamais affichée. Elle permet de rouvrir tous vos fichiers si vous oubliez un mot
de passe.

## 4. Chiffrer

Menu : **« Chiffrer un fichier ou un dossier »**.

1. Glissez-déposez le fichier ou le dossier dans la fenêtre du terminal, puis Entrée.
2. Choisissez **« Générer une phrase de passe »** (recommandé). ombra propose par exemple
   `lampe-orbite-sentier-pivoine-glacier-mardi-rivage`.
3. Notez-la, puis recopiez-la pour confirmer.

Résultat : à côté de votre dossier `Contrats` apparaît `Contrats.ombra`. **L'original n'est pas
supprimé** : faites-le vous-même une fois que vous avez vérifié que tout fonctionne.

## 5. Déchiffrer

Menu : **« Déchiffrer un fichier .ombra »**, glissez le fichier `.ombra`, indiquez le dossier de
destination (Entrée = dossier courant), tapez la phrase de passe.

ombra vérifie **tout** le fichier avant de vous rendre le moindre fichier. Si quelque chose a été
modifié ou abîmé, il refuse et le dit clairement.

## 6. En cas de problème

| Message | Que faire |
|---|---|
| « aucune clé fournie ne permet d'ouvrir ce fichier » | mot de passe incorrect : vérifiez majuscules et clavier. Oubli : `ombra open fichier.ombra --recovery` avec votre clé de récupération |
| « données corrompues, modifiées ou tronquées » | le fichier a été endommagé (copie incomplète, disque) : reprenez une sauvegarde |
| « déjà présent dans ... » | un dossier du même nom existe : choisissez une autre destination |
| « mot de passe refusé » | trop court ou trop prévisible : utilisez la phrase générée |

## 7. Les règles d'or

1. **Sans mot de passe ni clé de récupération, vos données sont perdues pour toujours.** Personne,
   pas même l'auteur d'ombra, ne peut les récupérer.
2. Gardez **une sauvegarde** de vos fichiers `.ombra` : un fichier abîmé est refusé, pas réparé.
3. ombra ne protège pas un ordinateur infecté par un logiciel espion.
4. Pour aller plus loin : `ombra doctor` vérifie votre installation et rappelle les bonnes
   pratiques.
