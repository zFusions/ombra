//! Erreurs du noyau. Chaque échec est explicite : aucun repli silencieux.

/// Résultat du noyau ombra.
pub type Result<T> = core::result::Result<T, Error>;

/// Toutes les erreurs possibles du noyau.
///
/// Les messages sont en français et ne contiennent jamais de secret.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Erreur d'entrée/sortie du système.
    #[error("erreur d'entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
    /// La signature (magic number) est absente.
    #[error("ce fichier n'est pas un fichier ombra (signature absente)")]
    NotOmbra,
    /// Version de format inconnue.
    #[error("version de format {0} non prise en charge (cette version d'ombra lit la version 1)")]
    UnsupportedVersion(u16),
    /// Suite cryptographique inconnue.
    #[error("suite cryptographique {0:#06x} inconnue")]
    UnsupportedSuite(u16),
    /// Type d'emplacement de clé inconnu.
    #[error("type d'emplacement de clé {0:#04x} inconnu")]
    UnsupportedSlot(u8),
    /// En-tête structurellement invalide.
    #[error("en-tête invalide : {0}")]
    MalformedHeader(&'static str),
    /// Flux chiffré structurellement invalide.
    #[error("données chiffrées invalides : {0}")]
    MalformedPayload(&'static str),
    /// Paramètres refusés (hors des bornes de sécurité).
    #[error("paramètres invalides : {0}")]
    InvalidParams(&'static str),
    /// Aucune des clés fournies n'ouvre le fichier.
    #[error(
        "aucune clé fournie ne permet d'ouvrir ce fichier \
         (mot de passe, clé de récupération ou fichier clé incorrect)"
    )]
    NoMatchingKey,
    /// La clé est bonne mais l'en-tête a été modifié.
    #[error("l'en-tête a été modifié ou corrompu (échec d'authentification)")]
    HeaderAuthFailed,
    /// Un bloc de données ne s'authentifie pas.
    #[error(
        "données corrompues, modifiées ou tronquées au bloc {chunk} (échec d'authentification)"
    )]
    PayloadAuthFailed {
        /// Index du bloc fautif (à partir de 0).
        chunk: u32,
    },
    /// Le fichier s'arrête avant la fin du flux chiffré.
    #[error("fichier tronqué : la fin des données chiffrées est manquante")]
    Truncated,
    /// La somme de contrôle finale ne correspond pas.
    #[error("somme de contrôle finale incorrecte : fichier corrompu")]
    ChecksumMismatch,
    /// La signature de l'expéditeur est fausse.
    #[error("signature de l'expéditeur invalide : ce fichier ne vient pas de qui il prétend")]
    SenderAuthFailed,
    /// Clé texte mal saisie ou mal formée.
    #[error("clé mal formée : {0}")]
    InvalidKeyEncoding(&'static str),
    /// Phrase de secours mal saisie (mot inconnu, nombre de mots, contrôle).
    #[error("phrase de secours invalide : {0}")]
    InvalidPhrase(String),
    /// Le générateur aléatoire du système a échoué.
    #[error("la génération d'aléa du système a échoué")]
    Rng,
    /// Le fichier dépasse la limite du format v1 (2^32 blocs).
    #[error("fichier trop volumineux pour le format v1")]
    TooLarge,
    /// Mémoire insuffisante pour dériver la clé (Argon2id).
    #[error("mémoire insuffisante pour vérifier le mot de passe")]
    OutOfMemory,
    /// Échec interne d'une primitive (ne devrait jamais arriver).
    #[error("échec interne d'une primitive cryptographique")]
    Crypto,
}
