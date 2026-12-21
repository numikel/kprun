use std::io::Write;
use std::path::Path;

use chrono::Local;
use serde::Serialize;

use crate::config::Config;
use crate::Result;

#[derive(Debug, Clone, Serialize)]
pub struct AuditRecord {
    pub ts: String,
    pub pid: u32,
    /// Non-identifying vault identifier (truncated SHA-256 of the canonical
    /// db path) — never the raw path, which would embed the OS username.
    pub db_id: String,
    pub entries: Vec<String>,
    pub injected_keys: Vec<String>,
    pub command: Option<String>,
}

impl AuditRecord {
    pub fn new(
        db_path: &Path,
        entries: Vec<String>,
        injected_keys: Vec<String>,
        command: Option<String>,
    ) -> Self {
        Self {
            ts: Local::now().format("%Y-%m-%dT%H:%M:%S%z").to_string(),
            pid: std::process::id(),
            db_id: crate::unlock::vault_id(db_path),
            entries,
            injected_keys,
            command,
        }
    }
}

/// Rotate the audit log when it reaches this size. One rotated file
/// (`access.log.1`) is kept, capping total retention at ~2x this value.
const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

/// If `path` is at least `max_bytes`, rename it to `<path>.1`, replacing any
/// previous rotation. Renaming keeps the file's owner-only permissions; the
/// fresh log is created owner-only by `open_append_restricted`.
fn rotate_if_needed(path: &Path, max_bytes: u64) -> Result<()> {
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(()); // no log yet
    };
    if meta.len() < max_bytes {
        return Ok(());
    }
    let mut rotated = path.as_os_str().to_owned();
    rotated.push(".1");
    let rotated = std::path::PathBuf::from(rotated);
    if rotated.exists() {
        // Windows rename fails onto an existing file; remove first.
        std::fs::remove_file(&rotated)?;
    }
    std::fs::rename(path, &rotated)?;
    Ok(())
}

pub fn log_access(cfg: &Config, record: &AuditRecord) -> Result<()> {
    cfg.ensure_parent_dirs(&cfg.log_path)?;
    rotate_if_needed(&cfg.log_path, MAX_LOG_BYTES)?;
    let line = serde_json::to_string(record)?;
    let mut f = crate::secure_fs::open_append_restricted(&cfg.log_path)?;
    writeln!(f, "{line}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::path::Path;
    use tempfile::tempdir;

    #[test]
    fn appends_json_line_without_values() {
        let dir = tempdir().unwrap();
        let log = dir.path().join("access.log");
        let cfg = Config::from_env_overrides(None, None, Some(log.clone()));
        log_access(
            &cfg,
            &AuditRecord::new(
                Path::new("/db.kdbx"),
                vec!["openai".into()],
                vec!["OPENAI_API_KEY".into()],
                Some("python".into()),
            ),
        )
        .unwrap();
        let content = std::fs::read_to_string(log).unwrap();
        assert!(content.contains("OPENAI_API_KEY"));
        assert!(!content.contains("sk-"));
    }

    #[cfg(unix)]
    #[test]
    fn audit_log_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let log = dir.path().join("access.log");
        let cfg = Config::from_env_overrides(None, None, Some(log.clone()));
        log_access(
            &cfg,
            &AuditRecord::new(
                Path::new("/db.kdbx"),
                vec!["x".into()],
                vec!["K".into()],
                None,
            ),
        )
        .unwrap();
        let mode = std::fs::metadata(&log).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn record_contains_db_id_not_path() {
        let dir = tempdir().unwrap();
        let log = dir.path().join("access.log");
        let db = dir.path().join("secrets.kdbx");
        let cfg = Config::from_env_overrides(None, None, Some(log.clone()));
        log_access(
            &cfg,
            &AuditRecord::new(
                &db,
                vec!["openai".into()],
                vec!["OPENAI_API_KEY".into()],
                None,
            ),
        )
        .unwrap();
        let content = std::fs::read_to_string(log).unwrap();
        let record: serde_json::Value =
            serde_json::from_str(content.lines().next().unwrap()).unwrap();
        let db_id = record["db_id"].as_str().unwrap();
        assert_eq!(db_id.len(), 16);
        assert!(db_id.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(db_id, crate::unlock::vault_id(&db));
        assert!(record.get("db").is_none());
        // No component of the real filesystem path (and thus no OS username)
        // may appear anywhere in the line.
        let db_str = db.to_string_lossy();
        assert!(!content.contains(&*db_str));
    }

    #[test]
    fn same_path_yields_same_db_id() {
        let p = std::path::Path::new("/db.kdbx");
        let a = AuditRecord::new(p, vec![], vec![], None);
        let b = AuditRecord::new(p, vec![], vec![], None);
        assert_eq!(a.db_id, b.db_id);
    }

    /// Pin the serialized `ts` format contract (`%Y-%m-%dT%H:%M:%S%z`) so
    /// downstream log parsers and `chrono` upgrades preserve exact output.
    #[test]
    fn written_timestamp_matches_expected_format_contract() {
        let dir = tempdir().unwrap();
        let log = dir.path().join("access.log");
        let cfg = Config::from_env_overrides(None, None, Some(log.clone()));
        log_access(
            &cfg,
            &AuditRecord::new(
                Path::new("/db.kdbx"),
                vec!["openai".into()],
                vec!["OPENAI_API_KEY".into()],
                None,
            ),
        )
        .unwrap();
        let content = std::fs::read_to_string(&log).unwrap();
        let record: serde_json::Value =
            serde_json::from_str(content.lines().next().unwrap()).unwrap();
        let ts = record["ts"].as_str().unwrap();
        let parsed = chrono::DateTime::parse_from_str(ts, "%Y-%m-%dT%H:%M:%S%z")
            .unwrap_or_else(|e| panic!("timestamp '{ts}' failed to parse: {e}"));
        assert_eq!(parsed.format("%Y-%m-%dT%H:%M:%S%z").to_string(), ts);
    }

    #[test]
    fn audit_record_pins_exact_json_keys_and_timestamp_shape() {
        let dir = tempdir().unwrap();
        let log = dir.path().join("access.log");
        let cfg = Config::from_env_overrides(None, None, Some(log.clone()));
        log_access(
            &cfg,
            &AuditRecord::new(
                Path::new("/db.kdbx"),
                vec!["openai".into()],
                vec!["OPENAI_API_KEY".into()],
                None,
            ),
        )
        .unwrap();
        let content = std::fs::read_to_string(&log).unwrap();
        let record: serde_json::Value =
            serde_json::from_str(content.lines().next().unwrap()).unwrap();

        let obj = record
            .as_object()
            .expect("audit record must be a JSON object");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec!["command", "db_id", "entries", "injected_keys", "pid", "ts"]
        );
        assert!(
            record["command"].is_null(),
            "command must be serialized as null"
        );

        let ts = record["ts"].as_str().unwrap();
        let bytes = ts.as_bytes();
        assert_eq!(ts.len(), 24, "unexpected timestamp length for '{ts}'");
        assert_eq!(bytes[4], b'-');
        assert_eq!(bytes[7], b'-');
        assert_eq!(bytes[10], b'T');
        assert_eq!(bytes[13], b':');
        assert_eq!(bytes[16], b':');
        assert!(
            bytes[19] == b'+' || bytes[19] == b'-',
            "expected '+' or '-' at byte 19 in '{ts}'"
        );
        for (i, &b) in bytes.iter().enumerate() {
            if matches!(i, 4 | 7 | 10 | 13 | 16 | 19) {
                continue;
            }
            assert!(
                b.is_ascii_digit(),
                "expected ASCII digit at byte {i} in '{ts}'"
            );
        }
    }

    #[test]
    fn rotate_if_needed_below_threshold_is_noop() {
        let dir = tempdir().unwrap();
        let log = dir.path().join("access.log");
        std::fs::write(&log, "small").unwrap();
        rotate_if_needed(&log, 1024).unwrap();
        assert!(log.exists());
        assert!(!dir.path().join("access.log.1").exists());
    }

    #[test]
    fn rotate_if_needed_renames_and_replaces_old_rotation() {
        let dir = tempdir().unwrap();
        let log = dir.path().join("access.log");
        let rotated = dir.path().join("access.log.1");
        std::fs::write(&rotated, "ancient").unwrap();
        std::fs::write(&log, "current-content").unwrap();
        rotate_if_needed(&log, 1).unwrap();
        assert!(!log.exists());
        assert_eq!(
            std::fs::read_to_string(&rotated).unwrap(),
            "current-content"
        );
    }

    #[test]
    fn log_access_appends_fresh_file_after_rotation() {
        let dir = tempdir().unwrap();
        let log = dir.path().join("access.log");
        let cfg = Config::from_env_overrides(None, None, Some(log.clone()));
        std::fs::write(&log, "old-line\n").unwrap();
        rotate_if_needed(&log, 1).unwrap();
        log_access(
            &cfg,
            &AuditRecord::new(
                Path::new("/db.kdbx"),
                vec!["x".into()],
                vec!["K".into()],
                None,
            ),
        )
        .unwrap();
        let fresh = std::fs::read_to_string(&log).unwrap();
        assert_eq!(fresh.lines().count(), 1);
        assert!(!fresh.contains("old-line"));
        let rotated = std::fs::read_to_string(dir.path().join("access.log.1")).unwrap();
        assert_eq!(rotated, "old-line\n");
    }

    #[cfg(unix)]
    #[test]
    fn rotated_file_keeps_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let log = dir.path().join("access.log");
        let cfg = Config::from_env_overrides(None, None, Some(log.clone()));
        // Create through the normal path so the file starts at 0600.
        log_access(
            &cfg,
            &AuditRecord::new(
                Path::new("/db.kdbx"),
                vec!["x".into()],
                vec!["K".into()],
                None,
            ),
        )
        .unwrap();
        rotate_if_needed(&log, 1).unwrap();
        let mode = std::fs::metadata(dir.path().join("access.log.1"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
