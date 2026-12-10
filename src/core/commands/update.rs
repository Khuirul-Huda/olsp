//! `olsp update <DOMAIN>` — change tuning, target, WebSocket, headers or redirect.

use super::shared::{
    dry_run, load_proxy_vhost, lock_unless_dry_run, ols_apply_commands, planned_diff,
};
use super::CommandOutcome;
use crate::core::config_parser::ConfigDoc;
use crate::core::fs_ops::{check_privileges, FileAttrs};
use crate::core::model::{OlspError, ProxySpec, Result, RuntimePaths, TargetAddr};
use crate::core::templates::render_vhconf;
use crate::core::transaction::Transaction;
use crate::core::validation::{
    validate_domain, validate_header_line, validate_proxy_path, validate_resp_buffer,
    validate_target, validate_ws_path, verify_vhost_containment, TargetPolicy,
};
use std::fs;

#[derive(Debug, Clone, Default)]
pub struct UpdateOptions {
    pub domain: String,
    pub target: Option<String>,
    pub proxy_path: Option<String>,
    pub timeout: Option<u32>,
    pub max_conns: Option<u32>,
    pub retry_timeout: Option<u32>,
    pub resp_buffer: Option<u8>,
    pub keep_alive_timeout: Option<u32>,
    pub clear_keep_alive_timeout: bool,
    pub gzip: Option<bool>,
    pub headers: Vec<String>,
    pub clear_headers: bool,
    pub ws: Option<bool>,
    pub ws_path: Option<String>,
    pub redirect: Option<bool>,
    pub allow_loopback_ols: bool,
    /// Overwrite a vhconf.conf that was edited outside olsp.
    pub force: bool,
}

impl UpdateOptions {
    fn changes_nothing(&self) -> bool {
        self.target.is_none()
            && self.proxy_path.is_none()
            && self.timeout.is_none()
            && self.max_conns.is_none()
            && self.retry_timeout.is_none()
            && self.resp_buffer.is_none()
            && self.keep_alive_timeout.is_none()
            && !self.clear_keep_alive_timeout
            && self.gzip.is_none()
            && self.headers.is_empty()
            && !self.clear_headers
            && self.ws.is_none()
            && self.ws_path.is_none()
            && self.redirect.is_none()
    }
}

pub fn run_update(paths: &RuntimePaths, opts: UpdateOptions) -> Result<CommandOutcome> {
    check_privileges(paths)?;
    let domain = validate_domain(&opts.domain)?;
    if opts.changes_nothing() {
        return Err(OlspError::Validation(
            "nothing to update; specify at least one proxy setting flag".into(),
        ));
    }

    verify_vhost_containment(&paths.vhosts_dir, &domain)?;
    let _lock = lock_unless_dry_run(paths)?;
    let doc = ConfigDoc::parse(&fs::read_to_string(&paths.main_config)?);
    let vhost = load_proxy_vhost(paths, &doc, &domain)?;
    let current = vhost.current_spec(paths)?;
    vhost.ensure_no_foreign_edits(&current, opts.force)?;

    let spec = apply_changes(current, &opts)?;
    let new_vhconf = render_vhconf(&spec);

    if paths.dry_run {
        return Ok(CommandOutcome::DryRun(dry_run(
            format!("update {}", domain),
            vec![planned_diff(
                &vhost.vhconf_path,
                vhost.content.clone(),
                new_vhconf,
            )],
            ols_apply_commands(paths),
        )));
    }

    Transaction::run(paths, FileAttrs::detect(paths), |tx| {
        tx.write_file(&vhost.vhconf_path, new_vhconf.as_bytes())
    })?;

    Ok(CommandOutcome::Message(format!(
        "Updated proxy '{}' (target={}, max_conns={}, timeout={}s, resp_buffer={}, gzip={}, ws={}, redirect={})",
        domain,
        spec.target,
        spec.max_conns,
        spec.timeout_secs,
        spec.resp_buffer,
        spec.enable_gzip,
        spec.ws_enabled,
        spec.redirect_https
    )))
}

fn apply_changes(current: ProxySpec, opts: &UpdateOptions) -> Result<ProxySpec> {
    let mut spec = current;
    spec.ws_enabled = opts.ws.unwrap_or(spec.ws_enabled);
    spec.target = updated_target(&spec, opts)?;

    if let Some(path) = &opts.proxy_path {
        spec.proxy_path = validate_proxy_path(path)?;
    }
    if let Some(path) = &opts.ws_path {
        spec.ws_path = validate_ws_path(path)?;
    }
    spec.timeout_secs = opts.timeout.unwrap_or(spec.timeout_secs);
    spec.max_conns = opts.max_conns.unwrap_or(spec.max_conns);
    if spec.max_conns == 0 {
        return Err(OlspError::Validation("--max-conns must be >= 1".into()));
    }
    spec.retry_timeout = opts.retry_timeout.unwrap_or(spec.retry_timeout);
    spec.resp_buffer = validate_resp_buffer(opts.resp_buffer.unwrap_or(spec.resp_buffer))?;
    spec.keep_alive_timeout = match opts.clear_keep_alive_timeout {
        true => None,
        false => opts.keep_alive_timeout.or(spec.keep_alive_timeout),
    };
    spec.enable_gzip = opts.gzip.unwrap_or(spec.enable_gzip);
    spec.extra_headers = updated_headers(spec.extra_headers, opts)?;

    spec.redirect_https = opts.redirect.unwrap_or(spec.redirect_https);
    if spec.redirect_https && !spec.ssl_enabled {
        return Err(OlspError::Validation(format!(
            "cannot enable --redirect true on '{}' because SSL is not enabled yet (run `olsp ssl {}` first)",
            spec.domain, spec.domain
        )));
    }
    Ok(spec)
}

/// The loopback-port guard protects against *choosing* a dangerous target; an existing
/// target the operator already approved is only re-checked for WebSocket compatibility.
fn updated_target(spec: &ProxySpec, opts: &UpdateOptions) -> Result<TargetAddr> {
    let is_new_target = opts.target.is_some();
    let raw = opts
        .target
        .as_deref()
        .unwrap_or_else(|| spec.target.as_ols_address());
    let policy = TargetPolicy {
        ws_enabled: spec.ws_enabled,
        allow_loopback_ols: opts.allow_loopback_ols || !is_new_target,
    };
    let (target, warning) = validate_target(raw, policy)?;
    if is_new_target {
        if let Some(w) = warning {
            eprintln!("{}", w);
        }
    }
    Ok(target)
}

fn updated_headers(current: Vec<String>, opts: &UpdateOptions) -> Result<Vec<String>> {
    if opts.clear_headers {
        return Ok(Vec::new());
    }
    if opts.headers.is_empty() {
        return Ok(current);
    }
    opts.headers
        .iter()
        .map(|h| validate_header_line(h))
        .collect()
}
