//! Affichage : messages sobres sur stderr, JSON sur stdout, barres de progression, questions.

use std::io::IsTerminal;
use std::time::Duration;

use console::{Emoji, Term, style};
use dialoguer::theme::ColorfulTheme;
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};

use crate::errors::CliError;

static OK: Emoji<'_, '_> = Emoji("✔ ", "OK ");
static WARN: Emoji<'_, '_> = Emoji("⚠ ", "! ");
static INFO: Emoji<'_, '_> = Emoji("› ", "> ");
static FAIL: Emoji<'_, '_> = Emoji("✖ ", "X ");

/// Contexte d'affichage partagé par toutes les commandes.
pub struct Ui {
    pub json: bool,
    pub quiet: bool,
    pub assume_yes: bool,
    interactive: bool,
    theme: ColorfulTheme,
}

impl Ui {
    pub fn new(json: bool, quiet: bool, assume_yes: bool, no_color: bool) -> Self {
        let env_no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        if no_color || env_no_color || json {
            console::set_colors_enabled(false);
            console::set_colors_enabled_stderr(false);
        }
        let interactive = !json && std::io::stdin().is_terminal() && Term::stderr().is_term();
        Self {
            json,
            quiet,
            assume_yes,
            interactive,
            theme: ColorfulTheme::default(),
        }
    }

    /// Vrai si l'on peut poser des questions à l'utilisateur.
    pub fn interactive(&self) -> bool {
        self.interactive
    }

    fn human(&self) -> bool {
        !self.json && !self.quiet
    }

    pub fn success(&self, msg: &str) {
        if self.human() {
            eprintln!("{}{}", style(OK).green().bold(), msg);
        }
    }

    pub fn info(&self, msg: &str) {
        if self.human() {
            eprintln!("{}{}", style(INFO).cyan(), msg);
        }
    }

    /// Ligne de détail, discrète.
    pub fn detail(&self, msg: &str) {
        if self.human() {
            eprintln!("  {}", style(msg).dim());
        }
    }

    pub fn warn(&self, msg: &str) {
        if !self.json {
            eprintln!("{}{}", style(WARN).yellow().bold(), style(msg).yellow());
        }
    }

    pub fn title(&self, msg: &str) {
        if self.human() {
            eprintln!("\n{}", style(msg).bold());
        }
    }

    pub fn blank(&self) {
        if self.human() {
            eprintln!();
        }
    }

    /// Affiche une erreur avec sa cause et la solution proposée.
    pub fn error(&self, message: &str, hint: Option<&str>) {
        eprintln!(
            "{}{}",
            style(FAIL).red().bold(),
            style(message).red().bold()
        );
        if let Some(h) = hint {
            eprintln!("  {} {}", style("Solution :").bold(), h);
        }
    }

    /// Écrit un résultat JSON sur stdout (mode --json uniquement).
    pub fn emit_json(&self, value: &serde_json::Value) {
        if self.json {
            println!("{value}");
        }
    }

    /// Barre de progression en octets (masquée hors terminal, en --json ou --quiet).
    pub fn progress(&self, total: Option<u64>, msg: &str) -> ProgressBar {
        if !self.human() || !Term::stderr().is_term() {
            return ProgressBar::hidden();
        }
        let pb = match total {
            Some(t) => {
                let pb = ProgressBar::with_draw_target(Some(t), ProgressDrawTarget::stderr());
                pb.set_style(
                    ProgressStyle::with_template(
                        "  {msg} {bar:32.cyan/blue} {bytes}/{total_bytes} · {bytes_per_sec} · {eta}",
                    )
                    .unwrap_or_else(|_| ProgressStyle::default_bar())
                    .progress_chars("━╸─"),
                );
                pb
            }
            None => {
                let pb = ProgressBar::with_draw_target(None, ProgressDrawTarget::stderr());
                pb.set_style(
                    ProgressStyle::with_template(
                        "  {spinner:.cyan} {msg} {bytes} · {bytes_per_sec}",
                    )
                    .unwrap_or_else(|_| ProgressStyle::default_spinner()),
                );
                pb
            }
        };
        pb.set_message(msg.to_string());
        pb.enable_steady_tick(Duration::from_millis(120));
        pb
    }

    /// Indicateur d'attente pour les étapes longues sans taille connue (Argon2).
    pub fn spinner(&self, msg: &str) -> ProgressBar {
        if !self.human() || !Term::stderr().is_term() {
            return ProgressBar::hidden();
        }
        let pb = ProgressBar::with_draw_target(None, ProgressDrawTarget::stderr());
        pb.set_style(
            ProgressStyle::with_template("  {spinner:.cyan} {msg}")
                .unwrap_or_else(|_| ProgressStyle::default_spinner()),
        );
        pb.set_message(msg.to_string());
        pb.enable_steady_tick(Duration::from_millis(100));
        pb
    }

    fn need_interactive(&self, what: &str) -> Result<(), CliError> {
        if self.interactive {
            Ok(())
        } else {
            Err(CliError::usage(
                format!("{what} : aucune saisie possible en mode non interactif"),
                "fournissez l'information par une option (voir ombra help), ou --yes pour confirmer",
            ))
        }
    }

    /// Demande une confirmation. `--yes` répond oui ; sans terminal, c'est une erreur.
    pub fn confirm(&self, prompt: &str, default: bool) -> Result<bool, CliError> {
        if self.assume_yes {
            return Ok(true);
        }
        self.need_interactive("confirmation requise")?;
        dialoguer::Confirm::with_theme(&self.theme)
            .with_prompt(prompt)
            .default(default)
            .interact()
            .map_err(CliError::prompt)
    }

    pub fn input(&self, prompt: &str, default: Option<&str>) -> Result<String, CliError> {
        self.need_interactive("saisie requise")?;
        let mut q = dialoguer::Input::<String>::with_theme(&self.theme).with_prompt(prompt);
        if let Some(d) = default {
            q = q.default(d.to_string());
        }
        q.interact_text().map_err(CliError::prompt)
    }

    pub fn select(
        &self,
        prompt: &str,
        items: &[&str],
        default: usize,
    ) -> Result<Option<usize>, CliError> {
        self.need_interactive("choix requis")?;
        dialoguer::Select::with_theme(&self.theme)
            .with_prompt(prompt)
            .items(items)
            .default(default)
            .interact_opt()
            .map_err(CliError::prompt)
    }

    /// Saisie masquée. Le résultat doit être placé dans un `Zeroizing` par l'appelant.
    pub fn secret(&self, prompt: &str, confirm: Option<&str>) -> Result<String, CliError> {
        self.need_interactive("secret requis")?;
        let mut q = dialoguer::Password::with_theme(&self.theme).with_prompt(prompt);
        if let Some(c) = confirm {
            q = q.with_confirmation(c, "Les deux saisies ne correspondent pas, recommencez.");
        }
        q.interact().map_err(CliError::prompt)
    }
}

/// Taille lisible en unités françaises (o, Kio, Mio, Gio, Tio).
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["o", "Kio", "Mio", "Gio", "Tio"];
    if n < 1024 {
        return format!("{n} o");
    }
    #[allow(clippy::cast_precision_loss)]
    let mut v = n as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    let s = if v >= 100.0 {
        format!("{v:.0}")
    } else {
        format!("{v:.1}")
    };
    format!(
        "{} {}",
        s.replace('.', ","),
        UNITS.get(unit).copied().unwrap_or("o")
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn tailles_en_francais() {
        assert_eq!(super::bytes(18), "18 o");
        assert_eq!(super::bytes(3300), "3,2 Kio");
        assert_eq!(super::bytes(256 * 1024 * 1024), "256 Mio");
    }
}
