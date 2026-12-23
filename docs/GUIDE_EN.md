# ombra beginner's guide

No technical knowledge needed.

- You **received** a `.ombra` file? Read parts 1 and 2, that is all.
- You want to **protect your own files**? Read parts 1 and 3.
- You want to **send** a file to someone? Read parts 1 and 4.

> The ombra interface is in French for now. This guide gives the French labels you will see,
> with their meaning.

## 1. Install and start ombra

Download the archive for your system from the
[Releases](https://github.com/zFusions/ombra/releases) page:

| System | File |
|---|---|
| Windows | `ombra-v...-x86_64-pc-windows-msvc.zip` |
| Recent Mac (Apple chip) | `ombra-v...-aarch64-apple-darwin.tar.gz` |
| Intel Mac | `ombra-v...-x86_64-apple-darwin.tar.gz` |
| Linux | `ombra-v...-x86_64-unknown-linux-musl.tar.gz` |

**Windows**: right-click the archive, "Extract All", then double-click `ombra.exe`. In a terminal
opened in that folder, type `.\ombra`.

**Mac and Linux**: double-click the archive to extract it, open a terminal in the resulting folder,
type `./ombra`.

A menu appears: arrow keys to move, Enter to choose, Esc to go back.

### "Windows protected your PC"

ombra has no paid signature yet, so Windows does not know its author. First check that the file
really comes from the Releases page above ([how to verify](README.en.md#install)), then click "More
info" and "Run anyway". If Smart App Control blocks it, there is no button to bypass it: do not turn
that protection off for ombra, use another computer.

On a Mac, if the system refuses to open ombra: System Settings, "Privacy & Security", "Open Anyway".

## 2. Open a file you received

With a password, you do **not** need to create a vault. You need the `.ombra` file and the password given by the
sender.

1. Menu: **"Déchiffrer"** (decrypt). On Windows you can also drop the `.ombra` file onto the
   `ombra.exe` icon.
2. Drop the file into the window, then Enter.
3. "Dossier de destination" (destination folder): Enter to keep the suggested one.
4. Type the password. It is not shown on screen, that is normal.

ombra checks the **whole** file before giving anything back. Stay careful with the content: ombra
guarantees it was not modified on the way, not that the sender is honest.

If the file was sent to your ombra address (part 4), just type your vault password.

If ombra asks for **12 words** ("12 mots") and you have no vault, the sender chose "Pour moi" (for me) by mistake. Ask
them to encrypt the file again with "Pour quelqu'un" (for someone). Never ask for their 12 words.

## 3. Protect your own files

### Create your vault (once)

Menu: **"Créer mon coffre"** (create my vault).

1. ombra shows **12 recovery words**. Write them down **on paper** and keep the sheet somewhere
   safe, not next to the computer and not in a file. They open all your files: give them to nobody.
2. ombra asks for a few of them to check your copy.
3. Choose a **password**: it is the only one to remember.

### Faster on Windows

Menu: **"Plus d'options"**, **"Intégrer à Windows"**. Then double-click a `.ombra` file to open it, or
right-click any file (Windows 11: "Show more options"). First put `ombra.exe` in a folder where it
will stay. You can also drop several files at once onto its icon.

### Encrypt

1. Menu: **"Chiffrer"** (encrypt), drop the file or folder into the window, then Enter.
2. Choose **"Pour moi"** (for me) and type your vault password.

`Contracts.ombra` appears next to `Contracts`. **The original is not deleted**: delete it yourself
once you have checked that the `.ombra` file opens.

### Decrypt

Menu: **"Déchiffrer"** (decrypt), drop the file, type your vault password. If the original is still
there, ombra suggests a new folder: it never overwrites a file.

### Forgotten password, lost or new computer

Menu: **"Plus d'options"** (more options), then **"Mot de passe oublié"** (forgotten password), or
**"J'ai déjà mes 12 mots"** (I already have my 12 words) on a new computer. Type your 12 words and choose a
new password.

### Sheet lost or seen by someone

Menu: **"Plus d'options"**, then **"Nouveaux 12 mots"** (new 12 words). Your old files still open
with your vault on this computer, but **not with the new words**: choose
**"Mettre à jour mes fichiers"** (update my files) without delay and give their folder. If you forget the vault password before that, only the old words will still open
them. A copy that was already stolen can still be read by anyone who knows the old words.

## 4. Send a file to someone

### With their ombra address (simplest and safest)

The recipient must have created a vault (part 3).

1. They choose **"Mon adresse"** (my address) and send you the small file it creates. It is not secret.
2. Menu: **"Chiffrer"**, drop your file, **"Pour quelqu'un, avec son adresse ombra"**, then drop theirs.
3. ombra shows a **fingerprint** ("Empreinte"). Call them: their "Mon adresse" screen must show the
   same one. Give them a name: next time, just pick it from the list.
4. Send the `.ombra` file: they open it with their vault password. No password to pass on.

When you open a file, ombra tells you who sent it ("Expéditeur"):

| "Expéditeur" line | Meaning |
|---|---|
| "Léo · signature vérifiée" | the file really comes from Léo |
| "inconnu" (unknown) | signed by someone who is not in your contacts: compare the fingerprint by phone |
| "non prouvé" (not proven) | anyone could have sent it: ask the person before opening what is inside |

**"Mes contacts"** (my contacts) lets you add or remove people. After a forgotten password, the 12 words
bring your files back, but contacts must be added again.

### With a password

1. Menu: **"Chiffrer"**, drop the file, choose **"Pour quelqu'un, avec un mot de passe"** (for someone,
   with a password).
2. Let ombra **generate the password** (recommended), write it down, type it again to confirm.
3. Send the `.ombra` file. Its name is random so that it reveals nothing.
4. Give the password **another way**: by phone if the file goes by email.
5. The recipient follows part 2 of this guide.

This file opens neither with your vault nor with your 12 words: keep the original or write down the
password.

## 5. Troubleshooting

| Message | Meaning and fix |
|---|---|
| "aucune clé fournie ne permet d'ouvrir ce fichier" | wrong password: check caps lock and keyboard layout |
| "le coffre de cet ordinateur a disparu" | the vault file is missing: "Plus d'options", "J'ai déjà mes 12 mots" |
| "données corrompues, modifiées ou tronquées" | incomplete copy or damaged disk: use a backup or ask for the file again |
| "déjà présent dans ..." | an item with that name exists: choose another folder |
| "ombra ne pourrait pas rouvrir ces noms" | some names are forbidden on your system: rename the listed files |
| "archive refusée" | the file contains a forbidden or suspicious name; if it comes from a Mac or Linux, open it there |
| "Reste d'une opération interrompue" | the window was closed too early. This folder may contain decrypted data: delete it if no other ombra is running |

## 6. Golden rules

1. **Without the password or the 12 words, your data is lost forever.** Nobody, not even the author
   of ombra, can recover it.
2. Keep **a backup** of your `.ombra` files: a damaged file is refused, not repaired.
3. ombra does not protect a computer infected with spyware.
4. Let an operation finish before closing the window. To stop it: Ctrl + C.
