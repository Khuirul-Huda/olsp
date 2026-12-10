//! `olsp doctor` — health checks across OpenLiteSpeed and every managed proxy.

use super::inspect::collect_vhosts;
use super::CommandOutcome;
use crate::core::certbot::check_renewal_hook;
use crate::core::config_parser::ConfigDoc;
use crate::core::fs_ops::{check_privileges, FileOwner};
use crate::core::model::{CheckStatus, DoctorCheck, DoctorReport, Result, RuntimePaths, VhostInfo};
use crate::core::ols_ctl::{status, test_config, ConfigTestOutcome};
use std::fs;
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::time::Duration;

const UPSTREAM_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const CERT_EXPIRY_WARNING_DAYS: i64 = 14;

#[derive(Default)]
struct Report {
    checks: Vec<DoctorCheck>,
}

impl Report {
    fn add(&mut self, category: &str, name: &str, outcome: (CheckStatus, String)) {
        let (status, message) = outcome;
        self.checks.push(DoctorCheck {
            category: category.into(),
            name: name.into(),
            status,
            message,
        });
    }

    fn finish(self) -> DoctorReport {
        let healthy = self.checks.iter().all(|c| c.status != CheckStatus::Fail);
        DoctorReport {
            healthy,
            checks: self.checks,
        }
    }
}

pub fn run_doctor(paths: &RuntimePaths) -> Result<CommandOutcome> {
    check_privileges(paths)?;
    let mut report = Report::default();

    report.add("ols", "process_status", process_status(paths));
    report.add("ols", "config_syntax", config_syntax(paths));
    report.add("ssl", "renewal_hook", renewal_hook(paths));
    if let Ok(main_content) = fs::read_to_string(&paths.main_config) {
        let value = ConfigDoc::parse(&main_content)
            .use_ip_in_proxy_header()
            .unwrap_or_else(|| "unset (0)".into());
        let message = format!(
            "useIpInProxyHeader = {} (set to 1 or 2 if behind Cloudflare/CDN)",
            value
        );
        report.add("ols", "useIpInProxyHeader", (CheckStatus::Info, message));
    }

    let expected_owner = FileOwner::detect_from_main_config(&paths.main_config);
    for vhost in collect_vhosts(paths, false).unwrap_or_default() {
        if let Some(outcome) = ownership(&vhost, expected_owner) {
            report.add("ownership", &vhost.name, outcome);
        }
        if let Some(target) = &vhost.target {
            report.add("upstream", &vhost.name, upstream(target));
        }
        if vhost.ssl_enabled {
            report.add("ssl", &vhost.name, certificate(&vhost));
        }
    }
    Ok(CommandOutcome::Doctor(report.finish()))
}

fn process_status(paths: &RuntimePaths) -> (CheckStatus, String) {
    match status(paths) {
        Ok((true, msg)) => (CheckStatus::Ok, msg),
        Ok((false, msg)) => (CheckStatus::Fail, msg),
        Err(e) => (CheckStatus::Fail, e.to_string()),
    }
}

fn config_syntax(paths: &RuntimePaths) -> (CheckStatus, String) {
    match test_config(paths) {
        Ok(ConfigTestOutcome::Clean) => {
            (CheckStatus::Ok, "openlitespeed -t passed (exit 0)".into())
        }
        Ok(ConfigTestOutcome::Warning(w)) => (
            CheckStatus::Warn,
            format!("openlitespeed -t passed with warnings (exit 1): {}", w),
        ),
        Ok(ConfigTestOutcome::Fatal(f)) => (
            CheckStatus::Fail,
            format!("openlitespeed -t failed (exit 2): {}", f),
        ),
        Err(e) => (CheckStatus::Fail, e.to_string()),
    }
}

fn renewal_hook(paths: &RuntimePaths) -> (CheckStatus, String) {
    let hook = paths.renewal_hook.display();
    match check_renewal_hook(&paths.renewal_hook) {
        (true, true) => (
            CheckStatus::Ok,
            format!("Executable hook present at {}", hook),
        ),
        (true, false) => (
            CheckStatus::Warn,
            format!(
                "Hook exists at {} but is NOT executable (chmod +x required)",
                hook
            ),
        ),
        (false, _) => (
            CheckStatus::Warn,
            format!("Certbot deploy hook missing at {} (run `olsp init`)", hook),
        ),
    }
}

fn ownership(vhost: &VhostInfo, expected: FileOwner) -> Option<(CheckStatus, String)> {
    let meta = fs::metadata(&vhost.config_file).ok()?;
    let actual = format!("{}:{}", meta.uid(), meta.gid());
    let wanted = format!("{}:{}", expected.uid.as_raw(), expected.gid.as_raw());
    Some(if actual == wanted {
        (
            CheckStatus::Ok,
            format!("{} owned by {}", vhost.config_file, actual),
        )
    } else {
        (
            CheckStatus::Warn,
            format!(
                "{} owned by {} (expected {})",
                vhost.config_file, actual, wanted
            ),
        )
    })
}

fn upstream(target: &str) -> (CheckStatus, String) {
    match probe_upstream(target, UPSTREAM_PROBE_TIMEOUT) {
        Ok(()) => (CheckStatus::Ok, format!("Upstream {} reachable", target)),
        Err(e) => (
            CheckStatus::Fail,
            format!("Upstream {} unreachable: {}", target, e),
        ),
    }
}

fn certificate(vhost: &VhostInfo) -> (CheckStatus, String) {
    match vhost.ssl_days_remaining {
        Some(days) if days < 0 => (
            CheckStatus::Fail,
            format!("Certificate EXPIRED ({} days)", days),
        ),
        Some(days) if days < CERT_EXPIRY_WARNING_DAYS => (
            CheckStatus::Warn,
            format!(
                "Certificate expires in {} days (< {}d)",
                days, CERT_EXPIRY_WARNING_DAYS
            ),
        ),
        Some(days) => (
            CheckStatus::Ok,
            format!("Certificate valid ({} days remaining)", days),
        ),
        None => (
            CheckStatus::Fail,
            format!(
                "Unable to read/parse certificate at {}",
                vhost.ssl_cert_path.as_deref().unwrap_or("<missing>")
            ),
        ),
    }
}

fn probe_upstream(target: &str, timeout: Duration) -> std::result::Result<(), String> {
    if let Some(uds_path) = target.strip_prefix("uds://") {
        return UnixStream::connect(uds_path)
            .map(|_| ())
            .map_err(|e| e.to_string());
    }
    let host_port = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        .unwrap_or(target);
    let addrs: Vec<_> = host_port
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .collect();
    let mut last_err = "no resolved socket address".to_string();
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(_) => return Ok(()),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(last_err)
}
