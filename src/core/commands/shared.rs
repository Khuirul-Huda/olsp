//! Lookups and checks shared by several commands.

use crate::core::config_parser::{Collision, ConfigDoc};
use crate::core::fs_ops::{load_cli_config, LockGuard};
use crate::core::model::{
    DryRunPlan, OlspError, PlannedDiff, ProxyDefaults, ProxySpec, Result, RuntimePaths,
};
use crate::core::templates::{render_vhconf, render_vhconf_legacy};
use crate::core::validation::{validate_email, validate_target, TargetPolicy};
use crate::core::vhconf::{has_foreign_edits, parse_vhconf, ParsedVhconf, ACME_CHALLENGE_URI};
use std::fs;
use std::path::{Path, PathBuf};

/// Resolve HTTP & HTTPS listener names using CLI flag -> config.toml -> auto-detection.
pub fn resolve_listeners(
    paths: &RuntimePaths,
    doc: &ConfigDoc,
) -> Result<(Option<String>, Option<String>)> {
    let cli_cfg = load_cli_config(&paths.cli_config)?;
    let (detected_http, detected_https) = doc.detect_listeners();

    let http = paths
        .http_listener_override
        .clone()
        .or(cli_cfg.http_listener)
        .or(detected_http);
    let https = paths
        .https_listener_override
        .clone()
        .or(cli_cfg.https_listener)
        .or(detected_https);
    Ok((http, https))
}

/// Fail before any side effect (Certbot, writes) when a configured listener name is wrong.
pub(crate) fn require_listener(doc: &ConfigDoc, name: &str) -> Result<String> {
    doc.find_listener(name).map(|l| l.name).ok_or_else(|| {
        OlspError::Validation(format!(
            "listener '{}' not found in httpd_config.conf (check --http-listener/--https-listener and /etc/olsp/config.toml)",
            name
        ))
    })
}

pub(crate) fn resolve_email(paths: &RuntimePaths, override_email: Option<&str>) -> Result<String> {
    if let Some(e) = override_email {
        return validate_email(e);
    }
    match load_cli_config(&paths.cli_config)?.default_email {
        Some(e) => validate_email(&e),
        None => Err(OlspError::Validation(
            "Certbot email is required; pass --email <ADDR> or run `olsp init --email <ADDR>` first"
                .into(),
        )),
    }
}

pub(crate) fn resolve_vhconf_path(
    paths: &RuntimePaths,
    vhost_name: &str,
    config_file: Option<&str>,
) -> PathBuf {
    let Some(cf) = config_file else {
        return paths.vhconf_path(vhost_name);
    };
    let expanded = PathBuf::from(
        cf.replace("$SERVER_ROOT", &paths.lsws_root.display().to_string())
            .replace("$VH_NAME", vhost_name),
    );
    if expanded.is_absolute() {
        expanded
    } else {
        paths.lsws_root.join(expanded)
    }
}

/// Read and parse `httpd_config.conf` for editing. Returns the original text too, so
/// callers can diff or snapshot it.
pub(crate) fn read_editable_main_config(paths: &RuntimePaths) -> Result<(String, ConfigDoc)> {
    let text = fs::read_to_string(&paths.main_config)?;
    let doc = ConfigDoc::parse(&text);
    if doc.unbalanced_braces_at_eof() {
        return Err(OlspError::Validation(format!(
            "'{}' ends inside an unclosed block or heredoc; fix it before olsp edits it              (anything appended would be swallowed by that block)",
            paths.main_config.display()
        )));
    }
    Ok((text, doc))
}

pub(crate) fn lock_unless_dry_run(paths: &RuntimePaths) -> Result<Option<LockGuard>> {
    if paths.dry_run {
        return Ok(None);
    }
    LockGuard::acquire(&paths.lock_file).map(Some)
}

pub(crate) fn collision_error(collisions: &[Collision]) -> OlspError {
    let details: Vec<String> = collisions
        .iter()
        .map(|c| {
            format!(
                "'{}' already mapped to vhost '{}' in listener '{}'",
                c.domain, c.existing_vhost, c.listener
            )
        })
        .collect();
    OlspError::DomainCollision(details.join("; "))
}

pub(crate) fn planned_diff(path: &Path, old_content: String, new_content: String) -> PlannedDiff {
    PlannedDiff {
        path: path.display().to_string(),
        old_content,
        new_content,
    }
}

pub(crate) fn ols_apply_commands(paths: &RuntimePaths) -> Vec<String> {
    vec![
        format!("{} -t", paths.ols_bin.display()),
        format!("{} reload", paths.lswsctrl_bin.display()),
    ]
}

pub(crate) fn dry_run(
    action: String,
    diffs: Vec<PlannedDiff>,
    commands: Vec<String>,
) -> DryRunPlan {
    DryRunPlan {
        action,
        diffs,
        commands,
    }
}

/// An existing olsp proxy vhost as currently found on disk.
pub(crate) struct ProxyVhost {
    pub domain: String,
    pub vhconf_path: PathBuf,
    pub content: String,
    pub parsed: ParsedVhconf,
    /// Mapped domains other than the primary, across all listeners.
    pub aliases: Vec<String>,
}

pub(crate) fn load_proxy_vhost(
    paths: &RuntimePaths,
    doc: &ConfigDoc,
    domain: &str,
) -> Result<ProxyVhost> {
    let entry = doc
        .list_virtualhosts()
        .into_iter()
        .find(|v| v.name.eq_ignore_ascii_case(domain))
        .ok_or_else(|| OlspError::Validation(format!("virtualhost '{}' not found", domain)))?;

    let vhconf_path = resolve_vhconf_path(paths, domain, entry.config_file.as_deref());
    let content = fs::read_to_string(&vhconf_path).map_err(|e| {
        OlspError::General(format!(
            "cannot read vhconf.conf for '{}' at '{}': {}",
            domain,
            vhconf_path.display(),
            e
        ))
    })?;
    let parsed = parse_vhconf(&content);
    if !parsed.is_proxy {
        return Err(OlspError::Validation(format!(
            "virtualhost '{}' is not an olsp reverse proxy vhost",
            domain
        )));
    }

    let (_, mapped) = doc.vhost_listener_info(domain);
    let aliases = mapped
        .into_iter()
        .filter(|d| !d.eq_ignore_ascii_case(domain))
        .collect();
    Ok(ProxyVhost {
        domain: domain.to_string(),
        vhconf_path,
        content,
        parsed,
        aliases,
    })
}

impl ProxyVhost {
    /// The spec olsp would render for this vhost *as it is now* (missing values fall back
    /// to built-in defaults). Commands start from this and apply their changes on top.
    pub fn current_spec(&self, paths: &RuntimePaths) -> Result<ProxySpec> {
        let p = &self.parsed;
        let builtin = ProxyDefaults::default();
        let raw_target = p.target.as_deref().ok_or_else(|| {
            OlspError::General(format!(
                "could not determine proxy target for '{}'",
                self.domain
            ))
        })?;
        let existing_target = TargetPolicy {
            ws_enabled: p.ws_enabled,
            allow_loopback_ols: true,
        };
        let (target, _) = validate_target(raw_target, existing_target)?;

        Ok(ProxySpec {
            domain: self.domain.clone(),
            aliases: self.aliases.clone(),
            target,
            proxy_path: p.proxy_path.clone().unwrap_or(builtin.proxy_path),
            timeout_secs: p.init_timeout.unwrap_or(builtin.timeout),
            max_conns: p.max_conns.unwrap_or(builtin.max_conns),
            retry_timeout: p.retry_timeout.unwrap_or(builtin.retry_timeout),
            resp_buffer: p.resp_buffer.unwrap_or(builtin.resp_buffer),
            keep_alive_timeout: p.keep_alive_timeout,
            enable_gzip: p.enable_gzip.unwrap_or(builtin.gzip),
            extra_headers: p.extra_headers.clone(),
            ws_enabled: p.ws_enabled,
            ws_path: p.ws_path.clone().unwrap_or(builtin.ws_path),
            ssl_enabled: p.ssl_enabled,
            redirect_https: p.redirect_https,
            empty_docroot: p
                .doc_root
                .clone()
                .unwrap_or_else(|| paths.empty_docroot.display().to_string()),
            acme_webroot: self.acme_webroot(paths),
            ssl_key_file: p.ssl_key_file.clone(),
            ssl_cert_file: p.ssl_cert_file.clone(),
        })
    }

    fn acme_webroot(&self, paths: &RuntimePaths) -> String {
        self.parsed
            .acme_location
            .as_deref()
            .and_then(|loc| loc.strip_suffix(ACME_CHALLENGE_URI))
            .map(str::to_string)
            .unwrap_or_else(|| paths.acme_webroot.display().to_string())
    }

    /// olsp regenerates the whole vhconf.conf; refuse to silently drop blocks or values
    /// someone added by hand or via WebAdmin unless the operator passes `--force`.
    pub fn ensure_no_foreign_edits(&self, current: &ProxySpec, force: bool) -> Result<()> {
        let written_by_olsp = [render_vhconf(current), render_vhconf_legacy(current)]
            .iter()
            .any(|expected| !has_foreign_edits(&self.content, expected));
        if force || written_by_olsp {
            return Ok(());
        }
        Err(OlspError::Validation(format!(
            "'{}' was modified outside olsp; regenerating it would discard those changes. \
             Review it (olsp show {} --raw), then re-run with --force to overwrite",
            self.vhconf_path.display(),
            self.domain
        )))
    }
}
