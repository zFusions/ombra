# Guide débutant ombra

Ce guide ne suppose aucune connaissance technique.

- Vous avez **reçu** un fichier `.ombra` ? Lisez les parties 1 et 2, c'est tout.
- Vous voulez **protéger vos fichiers** ? Lisez les parties 1 et 3.
- Vous voulez **envoyer** un fichier à quelqu'un ? Lisez les parties 1 et 4.

## 1. Installer et lancer ombra

Téléchargez l'archive de votre système sur la page
[Releases](https://github.com/zFusions/ombra/releases) :

| Système | Fichier |
|---|---|
| Windows | `ombra-v...-x86_64-pc-windows-msvc.zip` |
| Mac récent (puce Apple) | `ombra-v...-aarch64-apple-darwin.tar.gz` |
| Mac Intel | `ombra-v...-x86_64-apple-darwin.tar.gz` |
| Linux | `ombra-v...-x86_64-unknown-linux-musl.tar.gz` |

**Windows** : clic droit sur l'archive, « Extraire tout », puis double-clic sur `ombra.exe`.
Dans un terminal ouvert dans ce dossier, tapez `.\ombra`.

**Mac et Linux** : double-cliquez sur l'archive pour l'extraire, ouvrez un terminal dans le dossier
obtenu, tapez `./ombra`.

Un menu apparaît : flèches pour se déplacer, Entrée pour valider, Échap pour revenir.

### « Windows a protégé votre ordinateur »

ombra n'a pas encore de signature payante, Windows ne connaît donc pas son auteur. Vérifiez d'abord
que le fichier vient bien de la page Releases ci-dessus
([comment vérifier](../README.md#vérifier-un-téléchargement)), puis cliquez sur « Informations
complémentaires » et « Exécuter quand même ». Si « Contrôle intelligent des applications » le
bloque, il n'y a pas de bouton pour passer outre : ne désactivez pas cette protection pour ombra,
utilisez un autre ordinateur.

Sur Mac, si le système refuse d'ouvrir ombra : Réglages Système, « Confidentialité et sécurité »,
« Ouvrir quand même ».

## 2. Ouvrir un fichier reçu

Avec un mot de passe, vous n'avez **pas** besoin de créer un coffre. Il vous faut le fichier `.ombra` et le mot de passe
donné par l'expéditeur.

1. Menu : **« Déchiffrer »**. Sous Windows, vous pouvez aussi glisser le fichier `.ombra` sur
   l'icône de `ombra.exe`.
2. Glissez le fichier dans la fenêtre, puis Entrée.
3. Dossier de destination : Entrée pour garder celui proposé.
4. Tapez le mot de passe. Il ne s'affiche pas à l'écran, c'est normal.

ombra vérifie **tout** le fichier avant de vous rendre quoi que ce soit. Restez prudent avec le
contenu : ombra garantit qu'il n'a pas été modifié en route, pas que l'expéditeur est honnête.

Si le fichier a été envoyé à votre adresse ombra (partie 4), tapez simplement le mot de passe de
votre coffre.

Si ombra demande **12 mots** et que vous n'avez pas de coffre, l'expéditeur a choisi « Pour moi » par
erreur. Demandez-lui de
rechiffrer le fichier avec « Pour quelqu'un ». Ne lui demandez jamais ses 12 mots.

## 3. Protéger vos propres fichiers

### Créer votre coffre (une seule fois)

Menu : **« Créer mon coffre »**.

1. ombra affiche **12 mots de secours**. Recopiez-les **sur papier** et rangez la feuille en lieu
   sûr, pas à côté de l'ordinateur ni dans un fichier. Ils ouvrent tous vos fichiers : ne les
   donnez à personne.
2. ombra vous en redemande quelques-uns pour vérifier votre copie.
3. Choisissez un **mot de passe** : ce sera le seul à retenir.

### Plus rapide sous Windows

Menu : **« Plus d'options »**, **« Intégrer à Windows »**. Ensuite, double-cliquez sur un `.ombra` pour
l'ouvrir, ou faites un clic droit sur un fichier (Windows 11 : « Afficher d'autres options »). Placez
d'abord `ombra.exe` dans un dossier où il restera. Vous pouvez aussi glisser plusieurs fichiers à la
fois sur son icône.

### Chiffrer

1. Menu : **« Chiffrer »**, glissez le fichier ou le dossier dans la fenêtre, puis Entrée.
2. Choisissez **« Pour moi »** et tapez le mot de passe de votre coffre.

À côté de `Contrats` apparaît `Contrats.ombra`. **L'original n'est pas supprimé** : faites-le
vous-même après avoir vérifié que le fichier `.ombra` s'ouvre.

### Déchiffrer

Menu : **« Déchiffrer »**, glissez le fichier, tapez le mot de passe de votre coffre. Si l'original
est toujours là, ombra propose un nouveau dossier : il n'écrase jamais un fichier.

### Mot de passe oublié, ordinateur perdu ou remplacé

Menu : **« Plus d'options »**, puis **« Mot de passe oublié »** (**« J'ai déjà mes 12 mots »** sur un
nouvel ordinateur). Tapez vos 12 mots et choisissez un nouveau mot de passe.

### Feuille perdue ou vue par quelqu'un

Menu : **« Plus d'options »**, puis **« Nouveaux 12 mots »**. Vos anciens fichiers s'ouvrent
toujours avec votre coffre sur cet ordinateur, mais **pas avec les nouveaux mots** : choisissez
sans attendre **« Mettre à jour mes fichiers »** et indiquez leur dossier. Si vous oubliez le mot de
passe du coffre avant de l'avoir fait, seuls les anciens mots les ouvriront encore. Une copie déjà volée reste lisible par qui connaît les anciens mots.

## 4. Envoyer un fichier à quelqu'un

### Avec son adresse ombra (le plus simple et le plus sûr)

Le destinataire doit avoir créé son coffre (partie 3).

1. Il choisit **« Mon adresse »** et vous envoie le petit fichier créé. Il n'est pas secret.
2. Menu : **« Chiffrer »**, glissez votre fichier, **« Pour quelqu'un, avec son adresse ombra »**, puis
   glissez le sien.
3. ombra affiche une **empreinte**. Appelez-le : son écran « Mon adresse » doit montrer la même.
   Donnez-lui un nom : la prochaine fois, il suffira de le choisir dans la liste.
4. Envoyez le fichier `.ombra` : il l'ouvre avec le mot de passe de son coffre. Aucun mot de passe à
   transmettre.

À l'ouverture, ombra indique qui a envoyé le fichier :

| Ligne « Expéditeur » | Sens |
|---|---|
| « Léo · signature vérifiée » | le fichier vient bien de Léo |
| « inconnu » | signé par quelqu'un qui n'est pas dans vos contacts : comparez l'empreinte au téléphone |
| « non prouvé » | n'importe qui a pu l'envoyer : demandez à la personne avant d'ouvrir ce qu'il contient |

**« Mes contacts »** permet d'en ajouter ou d'en supprimer. Après un mot de passe oublié, vos fichiers
reviennent avec les 12 mots, mais les contacts sont à ajouter de nouveau.

### Avec un mot de passe

1. Menu : **« Chiffrer »**, glissez le fichier, choisissez **« Pour quelqu'un, avec un mot de
   passe »**.
2. Laissez ombra **générer le mot de passe** (recommandé), notez-le, recopiez-le pour confirmer.
3. Envoyez le fichier `.ombra`. Son nom est aléatoire pour ne rien révéler.
4. Donnez le mot de passe **par un autre moyen** : au téléphone si le fichier part par e-mail.
5. Le destinataire suit la partie 2 de ce guide.

Ce fichier ne s'ouvre ni avec votre coffre ni avec vos 12 mots : gardez l'original ou notez le mot
de passe.

## 5. En cas de problème

| Message | Que faire |
|---|---|
| « aucune clé fournie ne permet d'ouvrir ce fichier » | mot de passe incorrect : vérifiez les majuscules et la disposition du clavier |
| « le coffre de cet ordinateur a disparu » | Plus d'options, « J'ai déjà mes 12 mots » |
| « signature de l'expéditeur invalide » | le fichier a été changé ou envoyé sous un faux nom : prévenez la personne |
| « données corrompues, modifiées ou tronquées » | copie incomplète ou disque abîmé : reprenez une sauvegarde ou redemandez le fichier |
| « déjà présent dans ... » | un élément du même nom existe : choisissez un autre dossier |
| « ombra ne pourrait pas rouvrir ces noms » | certains noms sont interdits sur votre système : renommez les fichiers cités |
| « archive refusée » | le fichier contient un nom interdit ou suspect ; s'il vient d'un Mac ou de Linux, ouvrez-le là-bas |
| « Reste d'une opération interrompue » | la fenêtre a été fermée trop tôt. Ce dossier peut contenir des données déchiffrées : supprimez-le si aucun autre ombra n'est en cours |

## 6. Les règles d'or

1. **Sans mot de passe ni 12 mots, vos données sont perdues pour toujours.** Personne, pas même
   l'auteur d'ombra, ne peut les récupérer.
2. Gardez **une sauvegarde** de vos fichiers `.ombra` : un fichier abîmé est refusé, pas réparé.
3. ombra ne protège pas un ordinateur infecté par un logiciel espion.
4. Laissez une opération se terminer avant de fermer la fenêtre. Pour l'arrêter : Ctrl + C.
