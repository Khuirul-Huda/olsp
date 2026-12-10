use crate::core::fs_ops::{atomic_write_file, FileOwner, WriteAttrs};
use crate::core::model::{OlspError, Result, RuntimePaths};
use crate::core::templates::render_renewal_hook;
use std::ffi::OsString;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use x509_parser::pem::parse_x509_pem;

const SECONDS_PER_DAY: i64 = 86_400;

/// Detect if caller supplied an explicit Certbot authenticator (e.g. `--dns-cloudflare`,
/// `--authenticator`, `-a`, `--standalone`, `--manual`), in which case we omit `--webroot -w`.
fn has_custom_authenticator(extra_args: &[String]) -> bool {
    extra_args.iter().any(|arg| {
        arg == "-a"
            || arg == "--authenticator"
            || arg.starts_with("--authenticator=")
            || arg.starts_with("--dns-")
            || arg == "--standalone"
            || arg == "--manual"
            || arg == "--apache"
            || arg == "--nginx"
            || arg == "--webroot"
    })
}

/// Everything Certbot needs to issue one certificate.
#[derive(Debug, Clone)]
pub struct CertRequest<'a> {
    pub domain: &'a str,
    pub aliases: &'a [String],
    pub email: &'a str,
    pub staging: bool,
    pub force_renew: bool,
    pub extra_args: &'a [String],
}

/// Single source of truth for the `certbot certonly` argv (used for execution and dry-run).
fn issue_args(paths: &RuntimePaths, req: &CertRequest) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["certonly".into()];
    if !has_custom_authenticator(req.extra_args) {
        args.extend([
            "--webroot".into(),
            "-w".into(),
            paths.acme_webroot.clone().into(),
        ]);
    }
    args.extend([
        "--cert-name".into(),
        req.domain.into(),
        "-d".into(),
        req.domain.into(),
    ]);
    for alias in req.aliases {
        args.extend(["-d".into(), alias.into()]);
    }
    args.extend([
        "--non-interactive".into(),
        "--agree-tos".into(),
        "-m".into(),
        req.email.into(),
    ]);
    if req.staging {
        args.push("--test-cert".into());
    }
    if req.force_renew {
        args.push("--force-renewal".into());
    }
    args.extend(req.extra_args.iter().map(OsString::from));
    args
}

/// Issue a Let's Encrypt certificate using Certbot (argv only, never a shell).
pub fn issue_cert(paths: &RuntimePaths, req: &CertRequest) -> Result<()> {
    let mut cmd = Command::new(&paths.certbot_bin);
    cmd.args(issue_args(paths, req));

    if paths.verbose {
        eprintln!("[exec] {:?}", cmd);
    }

    let output = cmd.output().map_err(|e| {
        OlspError::CertbotFailed(format!(
            "failed to execute '{}': {}",
            paths.certbot_bin.display(),
            e
        ))
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if stderr.is_empty() { stdout } else { stderr };
        return Err(OlspError::CertbotFailed(detail));
    }

    Ok(())
}

/// Delete a Let's Encrypt certificate via `certbot delete --non-interactive --cert-name <domain>`.
pub fn delete_cert(paths: &RuntimePaths, domain: &str) -> Result<()> {
    let mut cmd = Command::new(&paths.certbot_bin);
    cmd.arg("delete")
        .arg("--non-interactive")
        .arg("--cert-name")
        .arg(domain);

    if paths.verbose {
        eprintln!("[exec] {:?}", cmd);
    }

    let output = cmd.output().map_err(|e| {
        OlspError::General(format!(
            "failed to execute '{}': {}",
            paths.certbot_bin.display(),
            e
        ))
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(OlspError::General(format!(
            "certbot delete failed for '{}': {}",
            domain, stderr
        )));
    }
    Ok(())
}

/// Install executable Certbot deploy hook (`chmod 0755`).
pub fn install_renewal_hook(paths: &RuntimePaths) -> Result<()> {
    if let Some(parent) = paths.renewal_hook.parent() {
        fs::create_dir_all(parent)?;
    }
    let script = render_renewal_hook(&paths.lswsctrl_bin.display().to_string());
    atomic_write_file(
        &paths.renewal_hook,
        script.as_bytes(),
        WriteAttrs::executable(),
    )?;
    Ok(())
}

/// Check if renewal hook exists and has executable bit set.
pub fn check_renewal_hook(hook_path: &Path) -> (bool, bool) {
    match fs::metadata(hook_path) {
        Ok(meta) => {
            let executable = (meta.permissions().mode() & 0o111) != 0;
            (true, executable)
        }
        Err(_) => (false, false),
    }
}

/// Parse an X.509 PEM certificate file and return days remaining until `not_after`.
pub fn cert_days_remaining(cert_path: &Path) -> Result<i64> {
    let pem_bytes = fs::read(cert_path)?;
    let (_, pem) = parse_x509_pem(&pem_bytes).map_err(|e| {
        OlspError::General(format!(
            "failed to parse PEM certificate '{}': {:?}",
            cert_path.display(),
            e
        ))
    })?;
    let cert = pem.parse_x509().map_err(|e| {
        OlspError::General(format!(
            "failed to parse X.509 certificate '{}': {:?}",
            cert_path.display(),
            e
        ))
    })?;

    let not_after_ts = cert.validity().not_after.timestamp();
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Ok(whole_days_left(not_after_ts - now_ts))
}

/// Check whether an existing certificate at `cert_path` and `key_path` is present and valid (> 0 days left).
pub fn is_cert_present_and_valid(cert_path: &Path, key_path: &Path) -> bool {
    if !cert_path.exists() || !key_path.exists() {
        return false;
    }
    matches!(cert_days_remaining(cert_path), Ok(days) if days > 0)
}

/// Generate a self-signed fallback certificate for the HTTPS listener via `openssl` (zero `sh -c`).
pub fn generate_fallback_cert(paths: &RuntimePaths, owner: FileOwner) -> Result<()> {
    let key_path = paths.fallback_key.as_path();
    let cert_path = paths.fallback_crt.as_path();
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut cmd = Command::new("openssl");
    cmd.arg("req")
        .arg("-x509")
        .arg("-newkey")
        .arg("rsa:2048")
        .arg("-nodes")
        .arg("-keyout")
        .arg(key_path)
        .arg("-out")
        .arg(cert_path)
        .arg("-days")
        .arg("3650")
        .arg("-subj")
        .arg("/CN=olsp-fallback.local");

    if paths.verbose {
        eprintln!("[exec] {:?}", cmd);
    }

    let output = cmd.output().map_err(|e| {
        OlspError::General(format!(
            "failed to run openssl to generate fallback certificate: {}",
            e
        ))
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(OlspError::General(format!(
            "openssl fallback certificate generation failed: {}",
            stderr
        )));
    }

    restrict_fallback_cert_files(paths, owner);
    Ok(())
}

/// Fallback key must not be world-readable; both files belong to the OLS config owner.
fn restrict_fallback_cert_files(paths: &RuntimePaths, owner: FileOwner) {
    for (path, mode) in [(&paths.fallback_key, 0o600), (&paths.fallback_crt, 0o644)] {
        if let Ok(f) = fs::File::open(path) {
            let _ = nix::unistd::fchown(f.as_raw_fd(), Some(owner.uid), Some(owner.gid));
            let _ = nix::sys::stat::fchmod(
                f.as_raw_fd(),
                nix::sys::stat::Mode::from_bits_truncate(mode),
            );
        }
    }
}

/// Human-readable certbot command preview for `--dry-run`.
pub fn format_certbot_command(paths: &RuntimePaths, req: &CertRequest) -> String {
    let mut parts = vec![paths.certbot_bin.display().to_string()];
    parts.extend(
        issue_args(paths, req)
            .iter()
            .map(|a| a.to_string_lossy().into_owned()),
    );
    parts.join(" ")
}

/// Whole days until `not_after`, rounded down so an already-expired cert is negative.
pub fn whole_days_left(secs_left: i64) -> i64 {
    secs_left.div_euclid(SECONDS_PER_DAY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_by_one_hour_counts_as_negative_days() {
        assert_eq!(whole_days_left(-3_600), -1);
        assert_eq!(whole_days_left(3_600), 0);
        assert_eq!(whole_days_left(SECONDS_PER_DAY), 1);
    }
}
