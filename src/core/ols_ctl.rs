use crate::core::model::{OlspError, Result, RuntimePaths};
use std::os::unix::process::ExitStatusExt;
use std::process::Command;

#[derive(Debug, Clone)]
pub enum ConfigTestOutcome {
    Clean,
    Warning(String),
    Fatal(String),
}

/// Run `<lsws_root>/bin/openlitespeed -t` without shell interpolation.
/// - Exit 0 => Clean
/// - Exit 1 => Warning (log stderr, proceed)
/// - Exit 2 (or other/spawn error) => Fatal (rollback & exit 4)
pub fn test_config(paths: &RuntimePaths) -> Result<ConfigTestOutcome> {
    if paths.verbose {
        eprintln!("[exec] {} -t", paths.ols_bin.display());
    }

    let output = Command::new(&paths.ols_bin)
        .arg("-t")
        .output()
        .map_err(|e| {
            OlspError::OlsConfigFailed(format!(
                "failed to execute '{} -t': {}",
                paths.ols_bin.display(),
                e
            ))
        })?;

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let combined = match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout,
        (true, false) => stderr,
        (false, false) => format!("{}\n{}", stdout, stderr),
    };

    match output.status.code() {
        Some(0) => Ok(ConfigTestOutcome::Clean),
        Some(1) => Ok(ConfigTestOutcome::Warning(combined)),
        Some(2) => Ok(ConfigTestOutcome::Fatal(combined)),
        Some(other) => Ok(ConfigTestOutcome::Fatal(format!(
            "openlitespeed -t exited with unexpected status {}: {}",
            other, combined
        ))),
        None => Ok(ConfigTestOutcome::Fatal(format!(
            "openlitespeed -t crashed (signal {}) instead of validating the config, so olsp \
             made no changes. OpenLiteSpeed 1.7.19 does this on every run; upgrade OpenLiteSpeed. {}",
            output.status.signal().unwrap_or_default(),
            combined
        ))),
    }
}

/// Run `<lsws_root>/bin/lswsctrl reload` without shell interpolation.
pub fn reload(paths: &RuntimePaths) -> Result<String> {
    if paths.verbose {
        eprintln!("[exec] {} reload", paths.lswsctrl_bin.display());
    }

    let output = Command::new(&paths.lswsctrl_bin)
        .arg("reload")
        .output()
        .map_err(|e| {
            OlspError::General(format!(
                "failed to execute '{} reload': {}",
                paths.lswsctrl_bin.display(),
                e
            ))
        })?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if !output.status.success() {
        return Err(OlspError::General(format!(
            "lswsctrl reload failed (exit {:?}): {} {}",
            output.status.code(),
            stdout,
            stderr
        )));
    }
    Ok(if stdout.is_empty() { stderr } else { stdout })
}

/// Run `<lsws_root>/bin/lswsctrl status` without shell interpolation.
pub fn status(paths: &RuntimePaths) -> Result<(bool, String)> {
    if paths.verbose {
        eprintln!("[exec] {} status", paths.lswsctrl_bin.display());
    }

    let output = Command::new(&paths.lswsctrl_bin)
        .arg("status")
        .output()
        .map_err(|e| {
            OlspError::General(format!(
                "failed to execute '{} status': {}",
                paths.lswsctrl_bin.display(),
                e
            ))
        })?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let msg = if stdout.is_empty() { stderr } else { stdout };
    let running = output.status.success() && !msg.to_ascii_lowercase().contains("not running");
    Ok((running, msg))
}
