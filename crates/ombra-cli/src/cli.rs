//! Définition des commandes (aide intégrée en français).

use std::path::PathBuf;

use clap::{
    Arg, ArgAction, Args, Command as ClapCommand, CommandFactory, Parser, Subcommand, ValueEnum,
};

use ombra_core::Argon2Params;

const HELP_TEMPLATE: &str = "\
{before-help}{name} {version}
{about-with-newline}
Utilisation : {usage}

{all-args}{after-help}";

const SUB_HELP_TEMPLATE: &str = "\
{before-help}{about-with-newline}
Utilisation : {usage}

{all-args}{after-help}";

const EXAMPLES_MAIN: &str = "\
Pour commencer :
  ombra                        mode guidé (menu)
  ombra setup                  crée votre coffre (ou de nouveaux 12 mots s'il existe)

Ensuite :
  ombra seal Documents         chiffre le dossier Documents avec votre coffre
  ombra open Documents.ombra   déchiffre et vérifie l'intégrité
  ombra info Documents.ombra   métadonnées publiques (aucun secret)
  ombra help seal              aide détaillée d'une commande";

const EXAMPLES_SEAL: &str = "\
Exemples :
  ombra seal photo.jpg   crée photo.jpg.ombra (mot de passe demandé)
  ombra seal Projets -o /sauvegarde/projets.ombra --compress
  ombra seal rapport.pdf -k ma.key --no-password
  ombra seal photo.jpg --to Léo   pour un contact, sans mot de passe à transmettre
  tar -c dossier | ombra seal - -o dossier.tar.ombra --password-file mdp.txt

Le nom des fichiers, leurs dates et leur arborescence sont chiffrés avec le contenu.";

const EXAMPLES_OPEN: &str = "\
Exemples :
  ombra open photo.jpg.ombra   restaure photo.jpg dans le dossier courant
  ombra open Projets.ombra -o restauration/
  ombra open rapport.pdf.ombra -k ma.key
  ombra open Projets.ombra --recovery   ouvre avec la clé de récupération

Rien n'est écrit tant que l'intégrité complète n'a pas été vérifiée.";

const EXAMPLES_VERIFY: &str = "\
Exemples :
  ombra verify Projets.ombra           vérification cryptographique complète (clé requise)
  ombra verify Projets.ombra --quick   contrôle de structure sans clé

--quick détecte une corruption accidentelle (disque, transfert) mais PAS une
modification volontaire : seule la vérification complète le garantit.";

const EXAMPLES_VAULT: &str = "\
Exemples :
  ombra vault status     état du coffre sur cet ordinateur
  ombra vault password   change le mot de passe du coffre
  ombra vault update Documents   anciens fichiers ouvrables avec les nouveaux 12 mots
  ombra vault restore    mot de passe oublié ou nouvel ordinateur : vos 12 mots suffisent

Les 12 mots ne sont jamais enregistrés : seule la clé qu'ils produisent est gardée,
chiffrée par votre mot de passe.";

const EXAMPLES_KEY: &str = "\
Exemples :
  ombra key recovery-init           crée votre clé de récupération (une seule fois)
  ombra key new -o perso.key        génère un fichier clé de 256 bits
  ombra key passphrase              propose une phrase de passe de 7 mots
  ombra key recover Projets.ombra   définit un nouveau mot de passe grâce à la clé de récupération";

/// Chiffrement simple et robuste de fichiers et dossiers.
#[derive(Debug, Parser)]
#[command(
    name = "ombra",
    version,
    about = "Chiffrement simple et robuste de fichiers et dossiers.",
    after_help = EXAMPLES_MAIN,
    disable_help_flag = true,
    disable_version_flag = true,
    disable_help_subcommand = true,
    subcommand_help_heading = "Commandes",
    subcommand_value_name = "COMMANDE",
)]
pub struct Cli {
    /// Commande à exécuter (sans commande : mode guidé).
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Sortie JSON sur la sortie standard, pour les scripts.
    #[arg(long, global = true, help_heading = "Options globales")]
    pub json: bool,

    /// Désactive les couleurs (équivaut à `NO_COLOR=1`).
    #[arg(long, global = true, help_heading = "Options globales")]
    pub no_color: bool,

    /// N'affiche que les erreurs.
    #[arg(short, long, global = true, help_heading = "Options globales")]
    pub quiet: bool,

    /// Répond oui aux confirmations (indispensable en mode non interactif).
    #[arg(short = 'y', long, global = true, help_heading = "Options globales")]
    pub yes: bool,
}

/// Commandes disponibles.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Chiffre un fichier ou un dossier.
    #[command(after_help = EXAMPLES_SEAL)]
    Seal(SealArgs),
    /// Déchiffre un fichier .ombra après vérification complète de son intégrité.
    #[command(after_help = EXAMPLES_OPEN)]
    Open(OpenArgs),
    /// Affiche les métadonnées publiques d'un fichier .ombra (jamais de secret).
    Info(InfoArgs),
    /// Vérifie l'intégrité d'un fichier .ombra sans rien écrire sur le disque.
    #[command(after_help = EXAMPLES_VERIFY)]
    Verify(VerifyArgs),
    /// Crée votre coffre personnel : 12 mots de secours et un mot de passe. S'il existe déjà,
    /// propose de nouveaux 12 mots (feuille perdue ou vue par quelqu'un).
    Setup,
    /// Affiche votre adresse ombra : donnez-la pour recevoir des fichiers sans mot de passe.
    Address {
        /// Écrit l'adresse dans ce fichier, à envoyer tel quel.
        #[arg(short, long, value_name = "FICHIER")]
        output: Option<PathBuf>,
        /// Lit le mot de passe du coffre dans ce fichier (scripts).
        #[arg(long, value_name = "FICHIER")]
        vault_password_file: Option<PathBuf>,
    },
    /// Gère vos contacts, gardés dans votre coffre chiffré.
    #[command(subcommand)]
    Contact(ContactCommand),
    /// Windows : ouvre les .ombra d'un double-clic et ajoute ombra au clic droit.
    Integrate {
        /// Retire l'intégration.
        #[arg(long)]
        remove: bool,
    },
    /// Gère votre coffre : état, mot de passe, restauration avec les 12 mots.
    #[command(subcommand, after_help = EXAMPLES_VAULT)]
    Vault(VaultCommand),
    /// Gère les clés : récupération, fichier clé, phrase de passe.
    #[command(subcommand, after_help = EXAMPLES_KEY)]
    Key(KeyCommand),
    /// Vérifie l'environnement et rappelle les bonnes pratiques.
    Doctor,
    /// Affiche l'aide générale ou celle d'une commande.
    Help {
        /// Commande (et sous-commande) dont afficher l'aide.
        #[arg(value_name = "COMMANDE")]
        command: Vec<String>,
    },
}

/// Profil de coût de la dérivation du mot de passe (Argon2id).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KdfProfile {
    /// 64 Mio, 3 passes : machines modestes.
    Moderate,
    /// 256 Mio, 3 passes : recommandé.
    Default,
    /// 1 Gio, 4 passes : protection maximale, plus lent.
    Paranoid,
}

impl KdfProfile {
    pub fn params(self) -> Argon2Params {
        match self {
            Self::Moderate => Argon2Params::MODERATE,
            Self::Default => Argon2Params::DEFAULT,
            Self::Paranoid => Argon2Params::PARANOID,
        }
    }

    /// Nom affiché du profil.
    pub fn label(self) -> &'static str {
        match self {
            Self::Moderate => "modéré (64 Mio)",
            Self::Default => "standard (256 Mio)",
            Self::Paranoid => "renforcé (1 Gio)",
        }
    }
}

/// Moyens de déverrouillage.
#[derive(Debug, Clone, Default, Args)]
pub struct UnlockArgs {
    /// Fichier clé (créé par `ombra key new`). Option répétable.
    #[arg(short = 'k', long = "key-file", value_name = "FICHIER")]
    pub key_files: Vec<PathBuf>,
    /// Lit le mot de passe dans ce fichier (première ligne). Jamais en argument direct.
    #[arg(long, value_name = "FICHIER")]
    pub password_file: Option<PathBuf>,
    /// Utilise la clé de récupération (saisie masquée).
    #[arg(long)]
    pub recovery: bool,
    /// Lit vos 12 mots (ou la clé de récupération) dans ce fichier.
    #[arg(long, value_name = "FICHIER")]
    pub recovery_file: Option<PathBuf>,
    /// Lit le mot de passe du coffre dans ce fichier (scripts).
    #[arg(long, value_name = "FICHIER")]
    pub vault_password_file: Option<PathBuf>,
    /// N'essaie pas d'ouvrir le fichier avec votre coffre.
    #[arg(long)]
    pub no_vault: bool,
}

/// Arguments de `seal`.
#[derive(Debug, Clone, Args)]
pub struct SealArgs {
    /// Fichier ou dossier à chiffrer (`-` pour l'entrée standard).
    #[arg(value_name = "CHEMIN")]
    pub path: PathBuf,
    /// Fichier produit (par défaut : CHEMIN.ombra ; `-` pour la sortie standard).
    #[arg(short, long, value_name = "SORTIE")]
    pub output: Option<PathBuf>,
    /// Ajoute un accès par fichier clé, en plus de votre coffre s'il existe. Option répétable.
    #[arg(short = 'k', long = "key-file", value_name = "FICHIER")]
    pub key_files: Vec<PathBuf>,
    /// Lit le mot de passe dans ce fichier (première ligne).
    #[arg(long, value_name = "FICHIER")]
    pub password_file: Option<PathBuf>,
    /// Chiffre pour une autre personne : nom d'un contact, ou adresse `OMA1-...`. Option répétable.
    #[arg(long, value_name = "CONTACT")]
    pub to: Vec<String>,
    /// Chiffre pour l'adresse contenue dans ce fichier. Option répétable.
    #[arg(long, value_name = "FICHIER")]
    pub to_file: Vec<PathBuf>,
    /// Ne signe pas l'envoi : le destinataire verra « expéditeur non prouvé ».
    #[arg(long)]
    pub anonymous: bool,
    /// N'ajoute pas d'accès par mot de passe (un fichier clé est alors requis).
    #[arg(long)]
    pub no_password: bool,
    /// Lit le mot de passe du coffre dans ce fichier (scripts).
    #[arg(long, value_name = "FICHIER")]
    pub vault_password_file: Option<PathBuf>,
    /// Protège ce fichier par un mot de passe dédié plutôt que par votre coffre (pour le partager).
    #[arg(long)]
    pub no_vault: bool,
    /// N'ajoute pas l'accès par clé de récupération.
    #[arg(long)]
    pub no_recovery: bool,
    /// Coût de la dérivation du mot de passe : moderate, default (par défaut) ou paranoid.
    #[arg(long, value_enum, default_value_t = KdfProfile::Default)]
    pub kdf: KdfProfile,
    /// Compresse avant de chiffrer (zstd). La taille compressée peut révéler des indices sur le contenu.
    #[arg(long)]
    pub compress: bool,
    /// Taille des blocs en puissance de 2 (16 = 64 Kio par défaut, 24 = 16 Mio). Usage expert.
    #[arg(long, value_name = "N", default_value_t = ombra_core::DEFAULT_CHUNK_LOG2,
          value_parser = clap::value_parser!(u8).range(16..=24))]
    pub chunk_log2: u8,
    /// Donne au fichier chiffré un nom aléatoire : le nom d'origine (restauré au déchiffrement)
    /// ne reste visible que dans la partie chiffrée. Recommandé avant de publier un fichier.
    #[arg(long, conflicts_with = "output")]
    pub hide_name: bool,
    /// Supprime l'original après vérification du fichier chiffré (confirmation demandée).
    #[arg(long)]
    pub delete_original: bool,
    /// Montre ce qui serait fait, sans rien écrire ni supprimer.
    #[arg(long)]
    pub dry_run: bool,
    /// Autorise le remplacement d'un fichier de sortie existant (confirmation demandée).
    #[arg(long)]
    pub force: bool,
}

impl SealArgs {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            output: None,
            key_files: Vec::new(),
            password_file: None,
            to: Vec::new(),
            to_file: Vec::new(),
            no_password: false,
            vault_password_file: None,
            no_vault: false,
            anonymous: false,
            no_recovery: false,
            kdf: KdfProfile::Default,
            compress: false,
            chunk_log2: ombra_core::DEFAULT_CHUNK_LOG2,
            hide_name: false,
            delete_original: false,
            dry_run: false,
            force: false,
        }
    }
}

/// Arguments de `open`.
#[derive(Debug, Clone, Args)]
pub struct OpenArgs {
    /// Fichier .ombra à déchiffrer (`-` pour l'entrée standard).
    #[arg(value_name = "FICHIER")]
    pub file: PathBuf,
    /// Dossier de destination (archives) ou fichier produit (`-` pour la sortie standard).
    #[arg(short, long, value_name = "SORTIE")]
    pub output: Option<PathBuf>,
    #[command(flatten)]
    pub unlock: UnlockArgs,
    /// Autorise le remplacement d'un fichier de sortie existant (confirmation demandée).
    #[arg(long)]
    pub force: bool,
    /// Montre ce qui serait fait, sans rien déchiffrer ni écrire.
    #[arg(long)]
    pub dry_run: bool,
}

impl OpenArgs {
    pub fn new(file: PathBuf, output: Option<PathBuf>) -> Self {
        Self {
            file,
            output,
            unlock: UnlockArgs::default(),
            force: false,
            dry_run: false,
        }
    }
}

/// Arguments de `info`.
#[derive(Debug, Clone, Args)]
pub struct InfoArgs {
    /// Fichier .ombra.
    #[arg(value_name = "FICHIER")]
    pub file: PathBuf,
}

/// Arguments de `verify`.
#[derive(Debug, Clone, Args)]
pub struct VerifyArgs {
    /// Fichier .ombra à vérifier.
    #[arg(value_name = "FICHIER")]
    pub file: PathBuf,
    /// Contrôle de structure sans clé (ne détecte pas une modification volontaire).
    #[arg(long)]
    pub quick: bool,
    #[command(flatten)]
    pub unlock: UnlockArgs,
}

/// Sous-commandes de `contact`.
#[derive(Debug, Subcommand)]
pub enum ContactCommand {
    /// Enregistre l'adresse ombra d'une personne.
    Add {
        /// Nom du contact.
        #[arg(value_name = "NOM")]
        name: String,
        /// Fichier adresse reçu, ou adresse `OMA1-...`.
        #[arg(value_name = "ADRESSE")]
        address: String,
        /// Lit le mot de passe du coffre dans ce fichier.
        #[arg(long, value_name = "FICHIER")]
        vault_password_file: Option<PathBuf>,
    },
    /// Liste vos contacts et leur empreinte.
    List {
        /// Lit le mot de passe du coffre dans ce fichier.
        #[arg(long, value_name = "FICHIER")]
        vault_password_file: Option<PathBuf>,
    },
    /// Supprime un contact.
    Remove {
        /// Nom du contact.
        #[arg(value_name = "NOM")]
        name: String,
        /// Lit le mot de passe du coffre dans ce fichier.
        #[arg(long, value_name = "FICHIER")]
        vault_password_file: Option<PathBuf>,
    },
}

/// Sous-commandes de `vault`.
#[derive(Debug, Subcommand)]
pub enum VaultCommand {
    /// Affiche l'état du coffre sur cet ordinateur.
    Status,
    /// Change le mot de passe du coffre (vos fichiers ne changent pas).
    Password {
        /// Lit le mot de passe actuel dans ce fichier.
        #[arg(long, value_name = "FICHIER")]
        vault_password_file: Option<PathBuf>,
        /// Lit le nouveau mot de passe dans ce fichier.
        #[arg(long, value_name = "FICHIER")]
        password_file: Option<PathBuf>,
    },
    /// Met à jour les anciens fichiers .ombra d'un dossier : après de nouveaux 12 mots, ou pour les
    /// rendre résistants au quantique (fichiers d'avant la version 0.2).
    Update {
        /// Dossier à parcourir (sous-dossiers compris).
        #[arg(value_name = "DOSSIER")]
        folder: PathBuf,
        /// Lit le mot de passe du coffre dans ce fichier.
        #[arg(long, value_name = "FICHIER")]
        vault_password_file: Option<PathBuf>,
        /// Montre ce qui serait mis à jour, sans rien écrire.
        #[arg(long)]
        dry_run: bool,
    },
    /// Restaure le coffre avec vos 12 mots (mot de passe oublié, nouvel ordinateur).
    Restore {
        /// Lit les 12 mots dans ce fichier.
        #[arg(long, value_name = "FICHIER")]
        phrase_file: Option<PathBuf>,
        /// Lit le nouveau mot de passe dans ce fichier.
        #[arg(long, value_name = "FICHIER")]
        password_file: Option<PathBuf>,
        /// Ne lie pas le coffre à cet appareil (déconseillé : mot de passe seul).
        #[arg(long)]
        no_device_binding: bool,
    },
}

/// Sous-commandes de `key`.
#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Génère un fichier clé aléatoire de 256 bits.
    New {
        /// Fichier à créer (par défaut : ombra.key).
        #[arg(short, long, value_name = "FICHIER", default_value = "ombra.key")]
        output: PathBuf,
    },
    /// Crée votre clé de récupération et enregistre sa partie publique.
    RecoveryInit {
        /// Remplace une clé de récupération déjà configurée.
        #[arg(long)]
        force: bool,
    },
    /// Affiche la clé publique de récupération configurée (information non secrète).
    RecoveryShow,
    /// Définit un nouveau mot de passe sur un fichier grâce à la clé de récupération.
    Recover {
        /// Fichier .ombra concerné.
        #[arg(value_name = "FICHIER")]
        file: PathBuf,
        /// Écrit le résultat ailleurs au lieu de remplacer le fichier.
        #[arg(short, long, value_name = "SORTIE")]
        output: Option<PathBuf>,
        /// Lit la clé de récupération dans ce fichier.
        #[arg(long, value_name = "FICHIER")]
        recovery_file: Option<PathBuf>,
        /// Lit le nouveau mot de passe dans ce fichier.
        #[arg(long, value_name = "FICHIER")]
        password_file: Option<PathBuf>,
        /// Conserve aussi un accès par ce fichier clé. Option répétable.
        #[arg(short = 'k', long = "key-file", value_name = "FICHIER")]
        key_files: Vec<PathBuf>,
        /// Coût de la dérivation du nouveau mot de passe : moderate, default (par défaut) ou paranoid.
        #[arg(long, value_enum, default_value_t = KdfProfile::Default)]
        kdf: KdfProfile,
        /// Montre ce qui serait fait, sans rien écrire.
        #[arg(long)]
        dry_run: bool,
    },
    /// Génère une phrase de passe lisible (liste de mots EFF).
    Passphrase {
        /// Nombre de mots, de 5 à 20 (par défaut 7, soit ≈ 90 bits d'entropie).
        #[arg(long, default_value_t = 7, value_parser = clap::value_parser!(u8).range(5..=20))]
        words: u8,
        /// Écrit la phrase dans ce fichier au lieu de l'afficher.
        #[arg(short, long, value_name = "FICHIER")]
        output: Option<PathBuf>,
    },
}

/// Applique les libellés français à toute l'arborescence de commandes.
fn localize(cmd: ClapCommand) -> ClapCommand {
    cmd.help_template(SUB_HELP_TEMPLATE)
        .next_help_heading("Options")
        .disable_help_flag(true)
        // Les valeurs par défaut sont indiquées en français dans chaque description.
        .mut_args(|a| {
            if a.get_action().takes_values() {
                a.hide_default_value(true).hide_possible_values(true)
            } else {
                a
            }
        })
        .mut_subcommands(localize)
}

/// Commande clap complète, localisée.
pub fn command() -> ClapCommand {
    localize(Cli::command())
        .bin_name("ombra")
        .help_template(HELP_TEMPLATE)
        .arg(
            Arg::new("help")
                .short('h')
                .long("help")
                .help("Affiche l'aide")
                .action(ArgAction::Help)
                .help_heading("Options globales")
                .global(true),
        )
        .arg(
            Arg::new("version")
                .short('V')
                .long("version")
                .help("Affiche la version")
                .action(ArgAction::Version)
                .help_heading("Options globales"),
        )
}

#[cfg(test)]
mod tests {
    #[test]
    fn configuration_clap_valide() {
        super::command().debug_assert();
    }
}
