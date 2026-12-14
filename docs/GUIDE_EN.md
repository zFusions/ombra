# ombra beginner's guide

No technical knowledge needed. It takes about two minutes.

> The ombra interface is in French for now. This guide gives the French labels you will see,
> with their meaning.

## 1. What ombra does

ombra turns a file or folder into a `.ombra` file that cannot be read without your password. You can
then copy it to a USB stick, send it or upload it: without the password, nobody can see the content
or even the file names.

## 2. Open a terminal

- **Windows**: Windows key, type `Terminal`, Enter.
- **macOS**: Cmd + Space, type `Terminal`, Enter.
- **Linux**: Ctrl + Alt + T on most systems.

Type `ombra` and press Enter. A menu appears: use the arrow keys, Enter to choose, Esc to quit.

## 3. First time: the recovery key

Choose **"Créer ma clé de récupération"** (create my recovery key). ombra shows a code starting
with `OMR1-`.

1. Write it down **on paper**, clearly.
2. Keep the paper somewhere safe (a safe, a trusted relative), **not** next to your computer and not
   in a file.
3. ombra asks you to type its end to check, then erases it from the screen.

It is never shown again. It reopens all your files if you forget a password.

## 4. Encrypt

Menu: **"Chiffrer un fichier ou un dossier"** (encrypt a file or folder).

1. Drag and drop the file or folder into the terminal window, then Enter.
2. Choose **"Générer une phrase de passe"** (generate a passphrase, recommended), for example
   `lamp-orbit-trail-peony-glacier-tuesday-shore`.
3. Write it down, then type it again to confirm.

Result: `Contracts.ombra` appears next to your `Contracts` folder. **The original is not deleted**:
delete it yourself once you have checked that everything works.

## 5. Decrypt

Menu: **"Déchiffrer un fichier .ombra"** (decrypt), drop the `.ombra` file, choose the destination folder
(Enter = current folder), type the passphrase.

ombra checks the **whole** file before giving back a single file. If anything was modified or
damaged, it refuses and says so.

## 6. Troubleshooting

| Message | Meaning and fix |
|---|---|
| "aucune clé fournie ne permet d'ouvrir ce fichier" | wrong password: check caps lock and keyboard layout. Forgotten: `ombra open file.ombra --recovery` with your recovery key |
| "données corrompues, modifiées ou tronquées" | the file was damaged (incomplete copy, disk): use a backup |
| "déjà présent dans ..." | a folder with that name exists: choose another destination |
| "mot de passe refusé" | too short or too predictable: use the generated passphrase |

## 7. Golden rules

1. **Without the password or the recovery key, your data is lost forever.** Nobody, not even
   the author of ombra, can recover it.
2. Keep **a backup** of your `.ombra` files: a damaged file is refused, not repaired.
3. ombra does not protect a computer infected with spyware.
4. `ombra doctor` checks your setup and reminds you of good practices.
