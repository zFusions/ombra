//! Rendu riche pour le terminal : cadres, lignes clé/valeur, logo, étapes.
//!
//! Fonctions pures (aucune écriture) pour pouvoir les tester ; `Ui` décide quand les utiliser.
//! Le texte est découpé AVANT d'être coloré : les séquences ANSI ne faussent jamais les largeurs.

use console::{measure_text_width, style};

/// Couleur d'accent d'un élément.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Accent,
    Success,
    Warn,
    Danger,
    Muted,
}

impl Tone {
    pub fn paint(self, text: &str) -> String {
        let s = style(text).for_stderr();
        match self {
            Self::Accent => s.cyan(),
            Self::Success => s.green(),
            Self::Warn => s.yellow(),
            Self::Danger => s.red(),
            Self::Muted => s.dim(),
        }
        .to_string()
    }

    fn icon(self, fancy: bool) -> &'static str {
        match (self, fancy) {
            (Self::Success, true) => "✔",
            (Self::Warn, true) => "▲",
            (Self::Danger, true) => "✖",
            (Self::Accent | Self::Muted, true) => "◆",
            (Self::Success, false) => "OK",
            (Self::Warn, false) => "!",
            (Self::Danger, false) => "X",
            (Self::Accent | Self::Muted, false) => "*",
        }
    }
}

/// Une ligne du contenu d'un cadre.
#[derive(Debug, Clone)]
pub enum Row {
    /// Texte courant.
    Text(String),
    /// Texte mis en valeur.
    Strong(String, Tone),
    /// Texte discret.
    Note(String),
    /// Étiquette alignée et valeur.
    Kv {
        label: String,
        value: String,
        tone: Option<Tone>,
    },
    /// Puce.
    Bullet(String),
    /// Ligne vide.
    Blank,
}

impl Row {
    pub fn kv(label: &str, value: impl Into<String>) -> Self {
        Self::Kv {
            label: label.to_string(),
            value: value.into(),
            tone: None,
        }
    }

    pub fn kv_tone(label: &str, value: impl Into<String>, tone: Tone) -> Self {
        Self::Kv {
            label: label.to_string(),
            value: value.into(),
            tone: Some(tone),
        }
    }

    pub fn text(s: impl Into<String>) -> Self {
        Self::Text(s.into())
    }

    pub fn note(s: impl Into<String>) -> Self {
        Self::Note(s.into())
    }

    pub fn bullet(s: impl Into<String>) -> Self {
        Self::Bullet(s.into())
    }
}

/// Découpe `text` en lignes d'au plus `width` colonnes (coupure aux espaces, puis forcée).
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(8);
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split(' ') {
        let mut word = word.to_string();
        loop {
            let sep = usize::from(!current.is_empty());
            if measure_text_width(&current) + sep + measure_text_width(&word) <= width {
                if sep == 1 {
                    current.push(' ');
                }
                current.push_str(&word);
                break;
            }
            if !current.is_empty() {
                lines.push(std::mem::take(&mut current));
                continue;
            }
            // Mot plus long qu'une ligne : coupure forcée.
            let mut head = String::new();
            let mut rest = String::new();
            for c in word.chars() {
                if rest.is_empty()
                    && measure_text_width(&head) + measure_text_width(&c.to_string()) <= width
                {
                    head.push(c);
                } else {
                    rest.push(c);
                }
            }
            lines.push(head);
            word = rest;
            if word.is_empty() {
                break;
            }
        }
    }
    if !current.is_empty() || lines.is_empty() {
        lines.push(current);
    }
    lines
}

struct Border {
    tl: &'static str,
    tr: &'static str,
    bl: &'static str,
    br: &'static str,
    h: &'static str,
    v: &'static str,
    bullet: &'static str,
}

const ROUND: Border = Border {
    tl: "╭",
    tr: "╮",
    bl: "╰",
    br: "╯",
    h: "─",
    v: "│",
    bullet: "•",
};

const ASCII: Border = Border {
    tl: "+",
    tr: "+",
    bl: "+",
    br: "+",
    h: "-",
    v: "|",
    bullet: "-",
};

/// Largeur utile d'un cadre pour un terminal de `cols` colonnes.
pub fn panel_inner_width(cols: usize) -> usize {
    cols.saturating_sub(8).clamp(30, 74)
}

/// Lignes (avec couleurs) d'un cadre titré. Toutes ont la même largeur visible.
pub fn panel(title: &str, tone: Tone, rows: &[Row], inner: usize, fancy: bool) -> Vec<String> {
    let b = if fancy { &ROUND } else { &ASCII };
    let label_w = rows
        .iter()
        .filter_map(|r| match r {
            Row::Kv { label, .. } => Some(measure_text_width(label)),
            _ => None,
        })
        .max()
        .unwrap_or(0)
        .min(inner / 3);

    // Contenu : (texte brut, style à appliquer)
    let mut body: Vec<String> = Vec::new();
    let mut push = |raw: &str, painted: String| {
        let pad = inner.saturating_sub(measure_text_width(raw));
        body.push(format!(
            "{} {}{} {}",
            tone.paint(b.v),
            painted,
            " ".repeat(pad),
            tone.paint(b.v)
        ));
    };
    for row in rows {
        match row {
            Row::Blank => push("", String::new()),
            Row::Text(t) => {
                for l in wrap(t, inner) {
                    push(&l, l.clone());
                }
            }
            Row::Note(t) => {
                for l in wrap(t, inner) {
                    push(&l, Tone::Muted.paint(&l));
                }
            }
            Row::Strong(t, tn) => {
                for l in wrap(t, inner) {
                    push(&l, style(tn.paint(&l)).for_stderr().bold().to_string());
                }
            }
            Row::Bullet(t) => {
                for (i, l) in wrap(t, inner.saturating_sub(2)).into_iter().enumerate() {
                    let lead = if i == 0 { b.bullet } else { " " };
                    let raw = format!("{lead} {l}");
                    push(&raw, format!("{} {l}", tone.paint(lead)));
                }
            }
            Row::Kv {
                label,
                value,
                tone: vt,
            } => {
                let value_w = inner.saturating_sub(label_w + 2).max(8);
                for (i, l) in wrap(value, value_w).into_iter().enumerate() {
                    let lab = if i == 0 { label.as_str() } else { "" };
                    let lab_pad = label_w.saturating_sub(measure_text_width(lab));
                    let raw = format!("{lab}{}  {l}", " ".repeat(lab_pad));
                    let val = vt.map_or_else(|| l.clone(), |t| t.paint(&l));
                    push(
                        &raw,
                        format!("{}{}  {val}", Tone::Muted.paint(lab), " ".repeat(lab_pad)),
                    );
                }
            }
        }
    }

    // Titre dans la bordure supérieure.
    let icon = tone.icon(fancy);
    let title_raw = format!(" {icon} {title} ");
    let title_w = measure_text_width(&title_raw).min(inner);
    let title_shown = if measure_text_width(&title_raw) > inner {
        wrap(&title_raw, inner)
            .into_iter()
            .next()
            .unwrap_or_default()
    } else {
        title_raw
    };
    let rest = (inner + 2).saturating_sub(title_w + 1);
    let mut out = Vec::with_capacity(body.len() + 2);
    out.push(format!(
        "{}{}{}{}",
        tone.paint(&format!("{}{}", b.tl, b.h)),
        style(tone.paint(&title_shown)).for_stderr().bold(),
        tone.paint(&b.h.repeat(rest)),
        tone.paint(b.tr)
    ));
    out.extend(body);
    out.push(tone.paint(&format!("{}{}{}", b.bl, b.h.repeat(inner + 2), b.br)));
    out
}

const ART: [&str; 2] = ["█▀█ █▀▄▀█ █▄▄ █▀█ ▄▀█", "█▄█ █ ▀ █ █▄█ █▀▄ █▀█"];
const GRADIENT: [u8; 7] = [51, 45, 39, 33, 63, 99, 135];

/// Logo « OMBRA » en dégradé (256 couleurs), ou texte simple.
pub fn logo(fancy: bool) -> Vec<String> {
    if !fancy {
        return vec!["O M B R A".to_string()];
    }
    ART.iter()
        .map(|line| {
            let n = line.chars().count().max(1);
            line.chars()
                .enumerate()
                .map(|(i, c)| {
                    let idx = i * (GRADIENT.len() - 1) / (n - 1).max(1);
                    let color = GRADIENT.get(idx).copied().unwrap_or(51);
                    style(c.to_string())
                        .for_stderr()
                        .color256(color)
                        .bold()
                        .to_string()
                })
                .collect()
        })
        .collect()
}

/// Fil d'étapes : « ✔ Analyse ── ● Protection ── ○ Chiffrement ».
pub fn steps(labels: &[&str], current: usize, fancy: bool) -> String {
    let (done, now, todo, sep) = if fancy {
        ("✔", "●", "○", " ── ")
    } else {
        ("[x]", "[>]", "[ ]", " -- ")
    };
    labels
        .iter()
        .enumerate()
        .map(|(i, l)| match i.cmp(&current) {
            std::cmp::Ordering::Less => Tone::Success.paint(&format!("{done} {l}")),
            std::cmp::Ordering::Equal => style(format!("{now} {l}"))
                .for_stderr()
                .cyan()
                .bold()
                .to_string(),
            std::cmp::Ordering::Greater => Tone::Muted.paint(&format!("{todo} {l}")),
        })
        .collect::<Vec<_>>()
        .join(&Tone::Muted.paint(sep))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn decoupage() {
        assert_eq!(wrap("un deux trois", 7), vec!["un deux", "trois"]);
        assert_eq!(wrap("abcdefghijkl", 8), vec!["abcdefgh", "ijkl"]);
        assert_eq!(wrap("", 10), vec![""]);
    }

    #[test]
    fn cadre_rectangulaire() {
        console::set_colors_enabled_stderr(false);
        for fancy in [true, false] {
            let lines = panel(
                "Chiffré",
                Tone::Success,
                &[
                    Row::kv(
                        "Fichier",
                        "C:\\Users\\quelquun\\Documents\\un-tres-long-nom-de-dossier\\Contrats-2026.ombra",
                    ),
                    Row::kv_tone("Accès", "mot de passe · clé de récupération", Tone::Accent),
                    Row::Blank,
                    Row::bullet(
                        "une puce assez longue pour être coupée en plusieurs morceaux dans le cadre",
                    ),
                    Row::note("Note discrète"),
                    Row::Strong("OMR1-ABCD-EFGH".into(), Tone::Accent),
                ],
                40,
                fancy,
            );
            let w = measure_text_width(&lines[0]);
            assert_eq!(w, 44);
            for l in &lines {
                assert_eq!(measure_text_width(l), w, "{l}");
            }
        }
    }
}
