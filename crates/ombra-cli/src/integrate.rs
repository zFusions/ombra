//! Intégration à l'Explorateur Windows, pour l'utilisateur actuel seulement (HKCU, sans droits
//! d'administrateur) : double-clic sur un `.ombra`, clic droit sur un fichier ou un dossier.

use std::path::Path;

use serde_json::json;

use crate::errors::CliError;
use crate::ui::Ui;

const CLASSES: &str = r"HKCU\Software\Classes";
const TYPE_KEY: &str = "ombra.sealed";
const MENU_KEYS: [&str; 2] = [r"*\shell\ombra", r"Directory\shell\ombra"];

/// Clés à écrire : (chemin sous `CLASSES`, valeur par défaut).
fn entries(exe: &Path) -> Vec<(String, String)> {
    // Guillemets obligatoires : sans eux, un chemin avec espace lancerait un autre programme.
    let command = format!("\"{}\" \"%1\"", exe.display());
    let mut out = vec![
        (TYPE_KEY.into(), "Fichier chiffré ombra".into()),
        (format!(r"{TYPE_KEY}\shell\open\command"), command.clone()),
        (".ombra".into(), TYPE_KEY.into()),
    ];
    for key in MENU_KEYS {
        out.push((key.into(), "Chiffrer ou déchiffrer avec ombra".into()));
        out.push((format!(r"{key}\command"), command.clone()));
    }
    out
}

/// `reg.exe` du système, par son chemin complet : jamais un `reg.exe` posé à côté d'ombra.
fn reg(args: &[&str]) -> Result<bool, CliError> {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    std::process::Command::new(Path::new(&root).join(r"System32\reg.exe"))
        .args(args)
        .output()
        .map(|o| o.status.success())
        .map_err(|e| CliError::io("lancement de reg.exe", &e))
}

pub fn run(ui: &Ui, remove: bool) -> Result<(), CliError> {
    if !cfg!(windows) {
        return Err(CliError::usage(
            "cette intégration n'existe que sous Windows",
            "utilisez le menu d'ombra ou la ligne de commande",
        ));
    }
    if remove {
        // Une clé déjà absente n'est pas une erreur. `.ombra` garde ce que Windows y a ajouté.
        for key in [TYPE_KEY, MENU_KEYS[0], MENU_KEYS[1]] {
            reg(&["delete", &format!(r"{CLASSES}\{key}"), "/f"])?;
        }
        reg(&["delete", &format!(r"{CLASSES}\.ombra"), "/ve", "/f"])?;
        ui.success("Intégration à Windows retirée.");
    } else {
        let exe = std::env::current_exe()
            .map_err(|e| CliError::io("recherche du programme ombra", &e))?;
        for (key, value) in entries(&exe) {
            let key = format!(r"{CLASSES}\{key}");
            if !reg(&["add", &key, "/ve", "/d", &value, "/f"])? {
                return Err(CliError::with_hint(
                    format!("écriture refusée dans le registre : {key}"),
                    "ombra integrate --remove annule ce qui a été fait",
                ));
            }
        }
        ui.success("Double-clic sur un .ombra et clic droit « Chiffrer ou déchiffrer avec ombra » activés.");
        ui.detail("Windows 11 : clic droit, puis « Afficher d'autres options ».");
        ui.detail(&format!(
            "Si vous déplacez {}, refaites cette étape.",
            exe.display()
        ));
    }
    ui.emit_json(&json!({"ok": true, "command": "integrate", "removed": remove}));
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn chemins_entre_guillemets() {
        let all = super::entries(std::path::Path::new(r"C:\Mes outils\ombra.exe"));
        let commands: Vec<_> = all.iter().filter(|(k, _)| k.ends_with("command")).collect();
        assert_eq!(commands.len(), 3);
        for (_, value) in commands {
            assert_eq!(value, r#""C:\Mes outils\ombra.exe" "%1""#);
        }
    }
}
