//! Affichage : messages sobres sur stderr, JSON sur stdout, barres de progression, questions.

use std::io::IsTerminal;
use std::time::Duration;

use console::{Emoji, Style, Term, style};
use dialoguer::theme::ColorfulTheme;
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};

use crate::errors::CliError;
use crate::render::{self, Row, Tone};

static OK: Emoji<'_, '_> = Emoji("✔ ", "OK ");
static WARN: Emoji<'_, '_> = Emoji("▲ ", "! ");
static INFO: Emoji<'_, '_> = Emoji("› ", "> ");
static FAIL: Emoji<'_, '_> = Emoji("✖ ", "X ");

/// Contexte d'affichage partagé par toutes les commandes.
pub struct Ui {
    pub json: bool,
    pub quiet: bool,
    pub assume_yes: bool,
    interactive: bool,
    /// Terminal capable d'afficher cadres et couleurs (sinon : lignes sobres pour les journaux).
    rich: bool,
    /// Caractères Unicode (cadres arrondis, symboles) ; sinon ASCII.
    fancy: bool,
    /// Mode guidé : chaque écran efface le précédent et porte son propre en-tête.
    guided: std::cell::Cell<bool>,
    theme: ColorfulTheme,
}

/// Unicode (cadres, ✔) : tous les terminaux modernes, y compris la console Windows 10+.
/// `OMBRA_ASCII=1` force l'affichage ASCII.
fn unicode_support() -> bool {
    let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    !(set("OMBRA_ASCII") || std::env::var("TERM").is_ok_and(|t| t == "dumb"))
}

/// Efface l'écran ET l'historique de défilement : un secret affiché ne doit pas rester accessible.
const CLEAR_ALL: &str = "\x1b[H\x1b[2J\x1b[3J";

/// Thème des questions : flèche cyan, élément actif en gras, réponses en vert.
fn theme(fancy: bool) -> ColorfulTheme {
    let (prompt, active, inactive, ok, err) = if fancy {
        ("?", "❯", " ", "✔", "✖")
    } else {
        ("?", ">", " ", "ok", "x")
    };
    ColorfulTheme {
        prompt_prefix: style(prompt.to_string()).for_stderr().cyan().bold(),
        prompt_suffix: style(if fancy { "›" } else { ">" }.to_string())
            .for_stderr()
            .black()
            .bright(),
        success_prefix: style(ok.to_string()).for_stderr().green().bold(),
        success_suffix: style("·".to_string()).for_stderr().black().bright(),
        error_prefix: style(err.to_string()).for_stderr().red().bold(),
        active_item_prefix: style(active.to_string()).for_stderr().cyan().bold(),
        inactive_item_prefix: style(inactive.to_string()).for_stderr(),
        active_item_style: Style::new().for_stderr().cyan().bold(),
        inactive_item_style: Style::new().for_stderr(),
        values_style: Style::new().for_stderr().green(),
        hint_style: Style::new().for_stderr().black().bright(),
        ..ColorfulTheme::default()
    }
}

impl Ui {
    pub fn new(json: bool, quiet: bool, assume_yes: bool, no_color: bool) -> Self {
        let env_no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        if no_color || env_no_color || json {
            console::set_colors_enabled(false);
            console::set_colors_enabled_stderr(false);
        }
        let term = Term::stderr();
        let interactive = !json && std::io::stdin().is_terminal() && term.is_term();
        let rich = !json && !quiet && term.is_term();
        let fancy = unicode_support();
        Self {
            json,
            quiet,
            assume_yes,
            interactive,
            rich,
            fancy,
            guided: std::cell::Cell::new(false),
            theme: theme(fancy),
        }
    }

    /// Vrai si l'on peut poser des questions à l'utilisateur.
    pub fn interactive(&self) -> bool {
        self.interactive
    }

    fn human(&self) -> bool {
        !self.json && !self.quiet
    }

    fn indent(&self) -> &'static str {
        if self.rich { "  " } else { "" }
    }

    pub fn success(&self, msg: &str) {
        if self.human() {
            eprintln!(
                "{}{}{}",
                self.indent(),
                style(OK).for_stderr().green().bold(),
                msg
            );
        }
    }

    pub fn info(&self, msg: &str) {
        if self.human() {
            eprintln!(
                "{}{}{}",
                self.indent(),
                style(INFO).for_stderr().cyan(),
                msg
            );
        }
    }

    /// Ligne de détail, discrète.
    pub fn detail(&self, msg: &str) {
        if self.human() {
            eprintln!("{}  {}", self.indent(), style(msg).for_stderr().dim());
        }
    }

    pub fn warn(&self, msg: &str) {
        if !self.json {
            eprintln!(
                "{}{}{}",
                self.indent(),
                style(WARN).for_stderr().yellow().bold(),
                style(msg).for_stderr().yellow()
            );
        }
    }

    pub fn title(&self, msg: &str) {
        if self.human() {
            eprintln!("\n{}{}", self.indent(), style(msg).for_stderr().bold());
        }
    }

    /// Caractères Unicode disponibles.
    pub fn fancy(&self) -> bool {
        self.fancy
    }

    /// Active le mode guidé (écrans successifs, sans en-tête de commande).
    pub fn set_guided(&self, on: bool) {
        self.guided.set(on);
    }

    /// Efface tout l'affichage, historique compris (mode riche uniquement).
    pub fn clear(&self) {
        if self.rich {
            eprint!("{CLEAR_ALL}");
        }
    }

    /// Nouvel écran : efface l'affichage et pose un en-tête net.
    pub fn screen(&self, title: &str) {
        if !self.rich {
            self.header(title);
            return;
        }
        self.clear();
        let width = self.inner_width() + 4;
        let left = format!(" ombra  {}  {title}", if self.fancy { "›" } else { ">" });
        let version = format!("v{} ", env!("CARGO_PKG_VERSION"));
        let pad = width.saturating_sub(console::measure_text_width(&left) + version.len());
        eprintln!();
        eprintln!(
            "  {}{}{}",
            style(&left).for_stderr().bold(),
            " ".repeat(pad),
            style(version).for_stderr().dim()
        );
        eprintln!(
            "  {}",
            style(if self.fancy { "━" } else { "=" }.repeat(width))
                .for_stderr()
                .cyan()
        );
    }

    /// Écran d'une étape : en-tête puis fil d'étapes.
    pub fn screen_steps(&self, title: &str, labels: &[&str], current: usize) {
        self.screen(title);
        if self.rich {
            eprintln!("  {}", render::steps(labels, current, self.fancy));
        }
    }

    /// Attend Entrée (vrai) ou Échap (faux). Sans terminal : continue.
    pub fn pause(&self, message: &str) -> Result<bool, CliError> {
        if !self.interactive {
            return Ok(true);
        }
        let term = Term::stderr();
        eprintln!();
        eprintln!(
            "  {} {}",
            style(message).for_stderr().dim(),
            style(if self.fancy {
                "↵ Entrée"
            } else {
                "[Entrée]"
            })
            .for_stderr()
            .cyan()
        );
        loop {
            match term.read_key() {
                Ok(console::Key::Enter) => return Ok(true),
                Ok(console::Key::Escape) => return Ok(false),
                Ok(_) => {}
                Err(e) => return Err(CliError::io("lecture du clavier", &e)),
            }
        }
    }

    fn inner_width(&self) -> usize {
        let cols = usize::from(Term::stderr().size().1);
        render::panel_inner_width(if cols == 0 { 80 } else { cols })
    }

    /// Lignes d'un cadre, prêtes à afficher (indentées).
    pub fn panel_lines(&self, title: &str, tone: Tone, rows: &[Row]) -> Vec<String> {
        render::panel(title, tone, rows, self.inner_width(), self.fancy)
            .into_iter()
            .map(|l| format!("  {l}"))
            .collect()
    }

    /// Carte de résultat : cadre en mode riche, lignes sobres sinon.
    pub fn card(&self, title: &str, tone: Tone, rows: &[Row]) {
        if !self.human() {
            return;
        }
        if self.rich {
            eprintln!();
            for l in self.panel_lines(title, tone, rows) {
                eprintln!("{l}");
            }
            return;
        }
        match tone {
            Tone::Success => self.success(title),
            Tone::Warn | Tone::Danger => self.warn(title),
            Tone::Accent | Tone::Muted => self.info(title),
        }
        for row in rows {
            match row {
                Row::Blank => {}
                Row::Text(t) | Row::Note(t) | Row::Strong(t, _) => self.detail(t),
                Row::Bullet(t) => self.detail(&format!("• {t}")),
                Row::Kv { label, value, .. } => self.detail(&format!("{label} : {value}")),
            }
        }
    }

    /// Affiche un cadre contenant un secret (toujours, même en --quiet : l'utilisateur doit le lire).
    /// Retourne le nombre de lignes écrites, pour pouvoir les effacer ensuite.
    pub fn show_secret(&self, title: &str, rows: &[Row]) -> usize {
        let lines = zeroize::Zeroizing::new(self.panel_lines(title, Tone::Warn, rows));
        eprintln!();
        for l in lines.iter() {
            eprintln!("{l}");
        }
        eprintln!();
        lines.len() + 2
    }

    /// En-tête d'une commande : « ◆ ombra › Chiffrement » (mode riche uniquement).
    pub fn header(&self, what: &str) {
        if self.rich && !self.guided.get() {
            let mark = if self.fancy { "◆" } else { "*" };
            let sep = if self.fancy { "›" } else { ">" };
            eprintln!();
            eprintln!(
                "  {} {} {} {}",
                style(mark).for_stderr().cyan().bold(),
                style("ombra").for_stderr().bold(),
                style(sep).for_stderr().dim(),
                style(what).for_stderr().bold()
            );
        }
    }

    /// Bannière du mode guidé.
    pub fn banner(&self, status: &[(Tone, String)]) {
        if !self.human() {
            return;
        }
        self.clear();
        eprintln!();
        for l in render::logo(self.fancy) {
            eprintln!("  {l}");
        }
        eprintln!(
            "  {}  {}",
            style("Vos fichiers, scellés.").for_stderr().dim(),
            style(format!("v{}", env!("CARGO_PKG_VERSION")))
                .for_stderr()
                .dim()
        );
        eprintln!();
        for (tone, text) in status {
            let icon = match (tone, self.fancy) {
                (Tone::Success, true) => "✔",
                (Tone::Warn | Tone::Danger, true) => "▲",
                (_, true) => "•",
                (Tone::Success, false) => "ok",
                (_, false) => "!",
            };
            eprintln!("  {} {}", tone.paint(icon), text);
        }
        if !status.is_empty() {
            eprintln!();
        }
    }

    /// Affiche une erreur avec sa cause et la solution proposée.
    pub fn error(&self, message: &str, hint: Option<&str>) {
        if self.rich {
            let mut rows = vec![Row::Strong(capitalize(message), Tone::Danger)];
            if let Some(h) = hint {
                rows.push(Row::Blank);
                rows.push(Row::kv("Solution", capitalize(h)));
            }
            eprintln!();
            for l in self.panel_lines("Échec", Tone::Danger, &rows) {
                eprintln!("{l}");
            }
            return;
        }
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
                        "  {spinner:.cyan} {msg:13} {bar:30.cyan/blue} {percent:>3} %  {bytes:>9} / {total_bytes}  {bytes_per_sec:>11}  reste {eta}",
                    )
                    .unwrap_or_else(|_| ProgressStyle::default_bar())
                    .progress_chars(if self.fancy { "━╸─" } else { "=>-" }),
                );
                pb
            }
            None => {
                let pb = ProgressBar::with_draw_target(None, ProgressDrawTarget::stderr());
                pb.set_style(
                    ProgressStyle::with_template(
                        "  {spinner:.cyan} {msg:13} {bytes:>9}  {bytes_per_sec:>11}  {elapsed}",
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

/// Texte venu d'un fichier reçu, sans danger pour l'affichage : ni commande de terminal, ni
/// caractère qui inverse le sens de lecture (`facture[U+202E]fdp.exe` se lirait `factureexe.pdf`).
pub fn printable(s: &str) -> String {
    s.replace(
        |c: char| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'),
        "\u{fffd}",
    )
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
        .unwrap_or_default()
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
    fn noms_pieges_affiches_sans_danger() {
        assert_eq!(
            super::printable("a\u{1b}[2Jb\u{202e}é"),
            "a\u{fffd}[2Jb\u{fffd}é"
        );
    }

    #[test]
    fn tailles_en_francais() {
        assert_eq!(super::bytes(18), "18 o");
        assert_eq!(super::bytes(3300), "3,2 Kio");
        assert_eq!(super::bytes(256 * 1024 * 1024), "256 Mio");
    }
}
