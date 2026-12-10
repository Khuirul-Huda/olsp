use crate::core::model::{OlspConfig, OlspError, Result, RuntimePaths};
use nix::fcntl::{Flock, FlockArg};
use nix::sys::stat::{fchmod, Mode};
use nix::unistd::{fchown, geteuid, Gid, Group, Uid, User};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const PERMISSION_BITS: u32 = 0o7777;
/// Used only when the OLS install gives us nothing to inherit from.
const FALLBACK_FILE_MODE: u32 = 0o640;
const FALLBACK_DIR_MODE: u32 = 0o750;
const PUBLIC_FILE_MODE: u32 = 0o644;
const EXECUTABLE_MODE: u32 = 0o755;

/// Fail fast with exit code 3 if EUID != 0 (bypassed only when `--dry-run` + custom `--lsws-root`).
pub fn check_privileges(paths: &RuntimePaths) -> Result<()> {
    if geteuid().is_root() {
        return Ok(());
    }
    if paths.dry_run && paths.custom_lsws_root {
        return Ok(());
    }
    Err(OlspError::PermissionDenied(
        "olsp must be run as root (or with sudo). Use --dry-run with a custom --lsws-root to preview without root."
            .into(),
    ))
}

/// Exclusive advisory lock guard on `/run/olsp.lock` (released on drop).
pub struct LockGuard {
    _flock: Flock<File>,
}

impl LockGuard {
    pub fn acquire(lock_path: &Path) -> Result<Self> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|e| {
                OlspError::General(format!(
                    "failed to open lock file '{}': {}",
                    lock_path.display(),
                    e
                ))
            })?;

        let flock = Flock::lock(file, FlockArg::LockExclusive).map_err(|(_, errno)| {
            OlspError::General(format!(
                "failed to acquire exclusive lock on '{}': {}",
                lock_path.display(),
                errno
            ))
        })?;

        Ok(Self { _flock: flock })
    }
}

/// Target ownership inherited from `httpd_config.conf` (fallback `lsadm:lsadm`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileOwner {
    pub uid: Uid,
    pub gid: Gid,
}

impl FileOwner {
    pub fn detect_from_main_config(main_config: &Path) -> Self {
        if let Ok(meta) = fs::metadata(main_config) {
            return Self {
                uid: Uid::from_raw(meta.uid()),
                gid: Gid::from_raw(meta.gid()),
            };
        }
        let uid = User::from_name("lsadm")
            .ok()
            .flatten()
            .map(|u| u.uid)
            .unwrap_or_else(geteuid);
        let gid = Group::from_name("lsadm")
            .ok()
            .flatten()
            .map(|g| g.gid)
            .unwrap_or_else(nix::unistd::getegid);
        Self { uid, gid }
    }
}

/// Ownership and mode a single write must end up with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteAttrs {
    pub owner: Option<FileOwner>,
    pub mode: u32,
}

impl WriteAttrs {
    /// World-readable file owned by whoever runs olsp (e.g. `/etc/olsp/config.toml`).
    pub fn public_file() -> Self {
        Self {
            owner: None,
            mode: PUBLIC_FILE_MODE,
        }
    }

    pub fn executable() -> Self {
        Self {
            owner: None,
            mode: EXECUTABLE_MODE,
        }
    }
}

/// OLS config files are typically `lsadm:nogroup 0640` inside `0750` dirs. Everything olsp
/// writes into the OLS tree inherits those attributes so WebAdmin and OLS see consistent
/// permissions and we never widen access to config files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileAttrs {
    pub owner: FileOwner,
    pub file_mode: u32,
    pub dir_mode: u32,
}

impl FileAttrs {
    pub fn detect(paths: &RuntimePaths) -> Self {
        Self {
            owner: FileOwner::detect_from_main_config(&paths.main_config),
            file_mode: mode_of(&paths.main_config).unwrap_or(FALLBACK_FILE_MODE),
            dir_mode: mode_of(&paths.vhosts_dir).unwrap_or(FALLBACK_DIR_MODE),
        }
    }

    pub fn for_file(&self) -> WriteAttrs {
        WriteAttrs {
            owner: Some(self.owner),
            mode: self.file_mode,
        }
    }

    pub fn for_dir(&self) -> WriteAttrs {
        WriteAttrs {
            owner: Some(self.owner),
            mode: self.dir_mode,
        }
    }
}

fn mode_of(path: &Path) -> Option<u32> {
    fs::metadata(path)
        .ok()
        .map(|meta| meta.permissions().mode() & PERMISSION_BITS)
}

/// Atomic same-directory file write:
/// temp file in SAME dir -> `write_all` -> `fchown` -> `fchmod` -> `sync_all` -> `rename` -> `fsync(parent_dir)`
pub fn atomic_write_file(target_path: &Path, content: &[u8], attrs: WriteAttrs) -> Result<()> {
    let parent = target_path.parent().ok_or_else(|| {
        OlspError::General(format!(
            "target path '{}' has no parent directory",
            target_path.display()
        ))
    })?;
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            OlspError::General(format!("invalid file name '{}'", target_path.display()))
        })?;

    let tmp_path = parent.join(format!(
        ".{}.olsp.tmp.{}.{}",
        file_name,
        std::process::id(),
        unique_suffix()
    ));

    let write_res = write_then_rename(&tmp_path, target_path, content, attrs);
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn write_then_rename(
    tmp_path: &Path,
    target: &Path,
    content: &[u8],
    attrs: WriteAttrs,
) -> Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(tmp_path)?;
    file.write_all(content)?;
    apply_attrs(&file, tmp_path, attrs)?;
    file.sync_all()?;
    drop(file);

    fs::rename(tmp_path, target)?;
    if let Some(parent) = target.parent() {
        fsync_dir(parent);
    }
    Ok(())
}

fn apply_attrs(file: &File, path: &Path, attrs: WriteAttrs) -> Result<()> {
    if let Some(own) = attrs.owner {
        if let Err(e) = fchown(file.as_raw_fd(), Some(own.uid), Some(own.gid)) {
            // Unmapped uid/gid inside unprivileged user namespaces yields EINVAL/EPERM;
            // the write itself is still correct, so only unexpected errors are fatal.
            if e != nix::errno::Errno::EINVAL && e != nix::errno::Errno::EPERM {
                return Err(OlspError::General(format!(
                    "fchown failed on '{}': {}",
                    path.display(),
                    e
                )));
            }
        }
    }
    fchmod(file.as_raw_fd(), Mode::from_bits_truncate(attrs.mode))
        .map_err(|e| OlspError::General(format!("fchmod failed on '{}': {}", path.display(), e)))
}

fn unique_suffix() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Best-effort durability barrier for a rename; failure only weakens crash safety.
pub fn fsync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

/// Create `dir` (and missing parents) with the given attributes. Returns true when `dir`
/// itself was created. Existing directories are left untouched so olsp never re-owns
/// or re-permissions directories the operator manages.
pub fn ensure_dir(dir: &Path, attrs: WriteAttrs) -> Result<bool> {
    if dir.exists() {
        return Ok(false);
    }
    fs::create_dir_all(dir)?;
    let handle = File::open(dir)?;
    if let Some(own) = attrs.owner {
        let _ = fchown(handle.as_raw_fd(), Some(own.uid), Some(own.gid));
    }
    fchmod(handle.as_raw_fd(), Mode::from_bits_truncate(attrs.mode))
        .map_err(|e| OlspError::General(format!("fchmod failed on '{}': {}", dir.display(), e)))?;
    Ok(true)
}

/// Load `/etc/olsp/config.toml` if present, otherwise return default config.
pub fn load_cli_config(path: &Path) -> Result<OlspConfig> {
    if !path.exists() {
        return Ok(OlspConfig::default());
    }
    let raw = fs::read_to_string(path)?;
    toml::from_str(&raw).map_err(|e| {
        OlspError::General(format!(
            "failed to parse CLI config '{}': {}",
            path.display(),
            e
        ))
    })
}

/// Save `/etc/olsp/config.toml` atomically.
pub fn save_cli_config(path: &Path, cfg: &OlspConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = toml::to_string_pretty(cfg)
        .map_err(|e| OlspError::General(format!("failed to serialize config.toml: {}", e)))?;
    atomic_write_file(path, body.as_bytes(), WriteAttrs::public_file())
}
