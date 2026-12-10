//! Read-only commands: `olsp ls`, `olsp show`, plus `olsp reload`.

use super::shared::{dry_run, ols_apply_commands, resolve_vhconf_path};
use super::CommandOutcome;
use crate::core::certbot::cert_days_remaining;
use crate::core::config_parser::ConfigDoc;
use crate::core::fs_ops::check_privileges;
use crate::core::model::{OlspError, Result, RuntimePaths, VhostInfo};
use crate::core::ols_ctl::{reload, test_config, ConfigTestOutcome};
use crate::core::vhconf::parse_vhconf;
use std::fs;
use std::path::Path;

/// Build `VhostInfo` for every virtualhost (only proxies unless `include_all`).
pub fn collect_vhosts(paths: &RuntimePaths, include_all: bool) -> Result<Vec<VhostInfo>> {
    let doc = ConfigDoc::parse(&fs::read_to_string(&paths.main_config)?);
    let mut results = Vec::new();

    for entry in doc.list_virtualhosts() {
        let vhconf_path = resolve_vhconf_path(paths, &entry.name, entry.config_file.as_deref());
        let parsed = fs::read_to_string(&vhconf_path)
            .map(|c| parse_vhconf(&c))
            .unwrap_or_default();
        if !include_all && !parsed.is_proxy {
            continue;
        }

        let (listeners, mapped_domains) = doc.vhost_listener_info(&entry.name);
        let aliases = mapped_domains
            .into_iter()
            .filter(|d| !d.eq_ignore_ascii_case(&entry.name))
            .collect();
        let ssl_days_remaining = parsed
            .ssl_cert_file
            .as_deref()
            .and_then(|p| cert_days_remaining(Path::new(p)).ok());

        results.push(VhostInfo {
            name: entry.name,
            config_file: vhconf_path.display().to_string(),
            is_proxy: parsed.is_proxy,
            aliases,
            target: parsed.target,
            proxy_path: parsed.proxy_path,
            timeout_secs: parsed.init_timeout,
            max_conns: parsed.max_conns,
            retry_timeout: parsed.retry_timeout,
            resp_buffer: parsed.resp_buffer,
            keep_alive_timeout: parsed.keep_alive_timeout,
            enable_gzip: parsed.enable_gzip,
            extra_headers: parsed.extra_headers,
            ssl_enabled: parsed.ssl_enabled,
            ssl_cert_path: parsed.ssl_cert_file,
            ssl_days_remaining,
            redirect_https: parsed.redirect_https,
            ws_enabled: parsed.ws_enabled,
            ws_path: parsed.ws_path,
            listeners,
        });
    }
    Ok(results)
}

/// `olsp ls`
pub fn run_ls(paths: &RuntimePaths, include_all: bool) -> Result<CommandOutcome> {
    check_privileges(paths)?;
    Ok(CommandOutcome::VhostList(collect_vhosts(
        paths,
        include_all,
    )?))
}

/// `olsp show <DOMAIN> [--raw]`
pub fn run_show(paths: &RuntimePaths, domain_raw: &str, raw: bool) -> Result<CommandOutcome> {
    check_privileges(paths)?;
    let info = collect_vhosts(paths, true)?
        .into_iter()
        .find(|v| v.name.eq_ignore_ascii_case(domain_raw))
        .ok_or_else(|| OlspError::Validation(format!("virtualhost '{}' not found", domain_raw)))?;
    let raw_text = match raw {
        true => Some(fs::read_to_string(&info.config_file)?),
        false => None,
    };
    Ok(CommandOutcome::VhostDetail {
        info,
        raw: raw_text,
    })
}

/// `olsp reload`
pub fn run_reload(paths: &RuntimePaths) -> Result<CommandOutcome> {
    check_privileges(paths)?;
    if paths.dry_run {
        return Ok(CommandOutcome::DryRun(dry_run(
            "reload".into(),
            Vec::new(),
            ols_apply_commands(paths),
        )));
    }

    match test_config(paths)? {
        ConfigTestOutcome::Clean => {}
        ConfigTestOutcome::Warning(warn) if warn.is_empty() => {}
        ConfigTestOutcome::Warning(warn) => {
            eprintln!("warning: openlitespeed -t reported warnings:\n{}", warn)
        }
        ConfigTestOutcome::Fatal(err) => return Err(OlspError::OlsConfigFailed(err)),
    }

    let msg = reload(paths)?;
    Ok(CommandOutcome::Message(if msg.is_empty() {
        "OpenLiteSpeed reloaded successfully".into()
    } else {
        msg
    }))
}
