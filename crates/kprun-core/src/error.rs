use std::io;
use std::path::PathBuf;

pub type Result<T> = std::result::Result<T, KprunError>;

#[derive(Debug, thiserror::Error)]
pub enum KprunError {
    #[error("database not found at {0}; run `kprun init`")]
    DatabaseNotFound(PathBuf),
    #[error("entry '{0}' not found")]
    EntryNotFound(String),
    #[error("failed to unlock vault")]
    UnlockFailed,
    #[error("database is locked; close KeePassXC or retry")]
    DatabaseLocked,
    #[error("invalid KEY=VALUE pair: missing '='")]
    InvalidKeyVal,
    #[error("invalid KEY=VALUE pair: empty key")]
    EmptyKey,
    #[error("multiple entries share the title '{0}'; titles must be unique")]
    DuplicateEntry(String),
    #[error("master password too short: minimum {0} characters required")]
    WeakPassword(usize),
    #[error("template references unknown field '{0}' (not present on the vault entry)")]
    UnknownTemplateField(String),
    #[error("malformed template: {0}")]
    MalformedTemplate(String),
    #[error("cannot unlock vault non-interactively; store the master password with `kprun init` or set KPRUN_KEYFILE for a keyfile-only vault")]
    NonInteractiveUnlock,
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("failed to open vault: {0}")]
    VaultOpen(String),
    #[error("{0}")]
    Keyring(#[from] keyring::v1::Error),
    #[error("{0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Other(String),
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io;
    use std::path::PathBuf;

    use super::KprunError;

    /// Characterization tests pinning `thiserror`-generated `Display` messages
    /// and `Error::source()` chains across `thiserror` upgrades.
    #[test]
    fn display_formats_all_variants_as_documented() {
        assert_eq!(
            KprunError::DatabaseNotFound(PathBuf::from("vault.kdbx")).to_string(),
            "database not found at vault.kdbx; run `kprun init`"
        );
        assert_eq!(
            KprunError::EntryNotFound("github".into()).to_string(),
            "entry 'github' not found"
        );
        assert_eq!(
            KprunError::UnlockFailed.to_string(),
            "failed to unlock vault"
        );
        assert_eq!(
            KprunError::DatabaseLocked.to_string(),
            "database is locked; close KeePassXC or retry"
        );
        assert_eq!(
            KprunError::InvalidKeyVal.to_string(),
            "invalid KEY=VALUE pair: missing '='"
        );
        assert_eq!(
            KprunError::EmptyKey.to_string(),
            "invalid KEY=VALUE pair: empty key"
        );
        assert_eq!(
            KprunError::DuplicateEntry("openai".into()).to_string(),
            "multiple entries share the title 'openai'; titles must be unique"
        );
        assert_eq!(
            KprunError::WeakPassword(12).to_string(),
            "master password too short: minimum 12 characters required"
        );
        assert_eq!(
            KprunError::UnknownTemplateField("API_KEY".into()).to_string(),
            "template references unknown field 'API_KEY' (not present on the vault entry)"
        );
        assert_eq!(
            KprunError::MalformedTemplate("unclosed".into()).to_string(),
            "malformed template: unclosed"
        );
        assert_eq!(
            KprunError::NonInteractiveUnlock.to_string(),
            "cannot unlock vault non-interactively; store the master password with `kprun init` or set KPRUN_KEYFILE for a keyfile-only vault"
        );
        assert_eq!(
            KprunError::VaultOpen("Incorrect key".into()).to_string(),
            "failed to open vault: Incorrect key"
        );
        assert_eq!(KprunError::Other("boom".into()).to_string(), "boom");
    }

    #[test]
    fn from_variants_preserve_display_and_error_source() {
        let io_err: KprunError = io::Error::new(io::ErrorKind::PermissionDenied, "denied").into();
        assert_eq!(io_err.to_string(), "denied");
        assert!(io_err.source().is_some());

        let kr_err: KprunError = keyring::v1::Error::NoEntry.into();
        assert_eq!(kr_err.to_string(), keyring::v1::Error::NoEntry.to_string());
        assert!(kr_err.source().is_some());

        let json_err: KprunError = serde_json::from_str::<serde_json::Value>("{")
            .unwrap_err()
            .into();
        assert!(!json_err.to_string().is_empty());
        assert!(json_err.source().is_some());

        // Plain string-wrapped variants have no underlying source.
        assert!(KprunError::VaultOpen("Incorrect key".into())
            .source()
            .is_none());
        assert!(KprunError::Other("boom".into()).source().is_none());
    }
}
