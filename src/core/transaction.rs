//! All-or-nothing mutation of the OpenLiteSpeed config tree.
//!
//! Every command that changes OLS state goes through [`Transaction::run`]: it snapshots
//! `httpd_config.conf`, records each file/dir it touches, validates with
//! `openlitespeed -t`, reloads, and restores everything if *any* step fails.

use crate::core::fs_ops::{atomic_write_file, ensure_dir, FileAttrs};
use crate::core::model::{OlspError, Result, RuntimePaths};
use crate::core::ols_ctl::{reload, test_config, ConfigTestOutcome};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_BACKUPS: usize = 20;
const BACKUP_PREFIX: &str = "httpd_config.conf.";
const BACKUP_SUFFIX: &str = ".bak";

pub struct Transaction<'a> {
    paths: &'a RuntimePaths,
    attrs: FileAttrs,
    main_backup: PathBuf,
    created_dirs: Vec<PathBuf>,
    created_files: Vec<PathBuf>,
    overwritten_files: Vec<(PathBuf, Vec<u8>)>,
    /// (original location, stash location) of directories removed in this transaction.
    stashed_dirs: Vec<(PathBuf, PathBuf)>,
}

impl<'a> Transaction<'a> {
    /// Snapshot, apply the caller's changes, validate, reload. On any error every change
    /// is reverted and the original error is returned.
    pub fn run<F>(paths: &'a RuntimePaths, attrs: FileAttrs, apply: F) -> Result<()>
    where
        F: FnOnce(&mut Transaction<'a>) -> Result<()>,
    {
        let mut tx = Self::begin(paths, attrs)?;
        let outcome = apply(&mut tx).and_then(|()| tx.validate_and_reload());
        match outcome {
            Ok(()) => {
                tx.discard_stashes();
                Ok(())
            }
            Err(err) => {
                tx.rollback_reporting_failures();
                Err(err)
            }
        }
    }

    fn begin(paths: &'a RuntimePaths, attrs: FileAttrs) -> Result<Self> {
        let main_backup = snapshot_main_config(&paths.main_config, &paths.backup_dir)?;
        Ok(Self {
            paths,
            attrs,
            main_backup,
            created_dirs: Vec::new(),
            created_files: Vec::new(),
            overwritten_files: Vec::new(),
            stashed_dirs: Vec::new(),
        })
    }

    pub fn create_dir(&mut self, dir: &Path) -> Result<()> {
        if ensure_dir(dir, self.attrs.for_dir())? {
            self.created_dirs.push(dir.to_path_buf());
        }
        Ok(())
    }

    pub fn write_file(&mut self, path: &Path, content: &[u8]) -> Result<()> {
        self.remember_original(path)?;
        atomic_write_file(path, content, self.attrs.for_file())
    }

    /// Move `dir` aside (same parent => same filesystem => atomic rename). It is deleted
    /// only after the transaction commits, so rollback can always put it back.
    pub fn remove_dir(&mut self, dir: &Path) -> Result<()> {
        let stash = stash_path_for(dir)?;
        fs::rename(dir, &stash).map_err(|e| {
            OlspError::General(format!(
                "failed to move '{}' aside for removal: {}",
                dir.display(),
                e
            ))
        })?;
        self.stashed_dirs.push((dir.to_path_buf(), stash));
        Ok(())
    }

    fn remember_original(&mut self, path: &Path) -> Result<()> {
        let is_main_config = path == self.paths.main_config;
        let already_recorded = self.created_files.iter().any(|p| p == path)
            || self.overwritten_files.iter().any(|(p, _)| p == path);
        if is_main_config || already_recorded {
            return Ok(());
        }
        if path.exists() {
            self.overwritten_files
                .push((path.to_path_buf(), fs::read(path)?));
        } else {
            self.created_files.push(path.to_path_buf());
        }
        Ok(())
    }

    fn validate_and_reload(&self) -> Result<()> {
        match test_config(self.paths)? {
            ConfigTestOutcome::Clean => {}
            ConfigTestOutcome::Warning(warn) if warn.is_empty() => {}
            ConfigTestOutcome::Warning(warn) => {
                eprintln!("warning: openlitespeed -t reported warnings:\n{}", warn);
            }
            ConfigTestOutcome::Fatal(err_msg) => return Err(OlspError::OlsConfigFailed(err_msg)),
        }
        reload(self.paths)
            .map(|_| ())
            .map_err(|e| OlspError::General(format!("{}; all changes were rolled back", e)))
    }

    fn rollback_reporting_failures(&self) {
        let failures = self.rollback();
        if failures.is_empty() {
            return;
        }
        eprintln!(
            "CRITICAL: rollback incomplete; restore manually from '{}':",
            self.main_backup.display()
        );
        for failure in failures {
            eprintln!("  - {}", failure);
        }
    }

    /// Best effort: every step runs even if an earlier one fails; failures are returned.
    fn rollback(&self) -> Vec<String> {
        let mut failures = Vec::new();
        let mut note = |step: &str, path: &Path, res: std::result::Result<(), String>| {
            if let Err(e) = res {
                failures.push(format!("{} '{}': {}", step, path.display(), e));
            }
        };

        let main = &self.paths.main_config;
        note(
            "restore",
            main,
            self.restore_main_config().map_err(|e| e.to_string()),
        );
        for (path, original) in self.overwritten_files.iter().rev() {
            let res = atomic_write_file(path, original, self.attrs.for_file());
            note("restore", path, res.map_err(|e| e.to_string()));
        }
        for path in self.created_files.iter().rev() {
            note(
                "remove",
                path,
                remove_if_exists(path, |p| fs::remove_file(p)),
            );
        }
        for dir in self.created_dirs.iter().rev() {
            note(
                "remove",
                dir,
                remove_if_exists(dir, |p| fs::remove_dir_all(p)),
            );
        }
        for (original, stash) in self.stashed_dirs.iter().rev() {
            note(
                "restore",
                original,
                fs::rename(stash, original).map_err(|e| e.to_string()),
            );
        }
        failures
    }

    fn restore_main_config(&self) -> Result<()> {
        let original = fs::read(&self.main_backup)?;
        atomic_write_file(&self.paths.main_config, &original, self.attrs.for_file())
    }

    fn discard_stashes(&self) {
        for (_, stash) in &self.stashed_dirs {
            let _ = fs::remove_dir_all(stash);
        }
    }
}

fn remove_if_exists<F>(path: &Path, remove: F) -> std::result::Result<(), String>
where
    F: Fn(&Path) -> std::io::Result<()>,
{
    if !path.exists() {
        return Ok(());
    }
    remove(path).map_err(|e| e.to_string())
}

fn stash_path_for(dir: &Path) -> Result<PathBuf> {
    let parent = dir.parent().ok_or_else(|| {
        OlspError::General(format!("'{}' has no parent directory", dir.display()))
    })?;
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(parent.join(format!(
        ".{}.olsp-stash.{}.{}",
        name,
        std::process::id(),
        epoch_nanos()
    )))
}

fn epoch_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Snapshot `httpd_config.conf` into `backup_dir` and keep only the newest [`MAX_BACKUPS`].
pub fn snapshot_main_config(main_config: &Path, backup_dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(backup_dir)?;
    let backup_path = backup_dir.join(format!(
        "{}{}{}",
        BACKUP_PREFIX,
        epoch_nanos(),
        BACKUP_SUFFIX
    ));
    fs::copy(main_config, &backup_path)?;
    prune_old_backups(backup_dir, MAX_BACKUPS);
    Ok(backup_path)
}

fn prune_old_backups(backup_dir: &Path, retain: usize) {
    let Ok(entries) = fs::read_dir(backup_dir) else {
        return;
    };
    let mut backups: Vec<(SystemTime, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| is_backup_file(p))
        .map(|p| {
            let mtime = fs::metadata(&p)
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);
            (mtime, p)
        })
        .collect();

    if backups.len() <= retain {
        return;
    }
    backups.sort_by_key(|(mtime, _)| *mtime);
    let excess = backups.len() - retain;
    for (_, path) in backups.into_iter().take(excess) {
        let _ = fs::remove_file(path);
    }
}

fn is_backup_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with(BACKUP_PREFIX) && n.ends_with(BACKUP_SUFFIX))
}
