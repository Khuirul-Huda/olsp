//! `olsp config show|set|reset` — persistent defaults in `/etc/olsp/config.toml`.

use super::shared::{dry_run, planned_diff};
use super::CommandOutcome;
use crate::core::fs_ops::{check_privileges, load_cli_config, save_cli_config};
use crate::core::model::{OlspConfig, OlspError, ProxyDefaults, Result, RuntimePaths};
use crate::core::validation::{
    validate_certbot_args, validate_email, validate_proxy_path, validate_resp_buffer,
    validate_ws_path,
};
use std::fs;

#[derive(Debug, Clone, Default)]
pub struct ConfigSetOptions {
    pub email: Option<String>,
    pub http_listener: Option<String>,
    pub https_listener: Option<String>,
    pub timeout: Option<u32>,
    pub max_conns: Option<u32>,
    pub retry_timeout: Option<u32>,
    pub resp_buffer: Option<u8>,
    pub keep_alive_timeout: Option<u32>,
    pub clear_keep_alive_timeout: bool,
    pub gzip: Option<bool>,
    pub ws: Option<bool>,
    pub ws_path: Option<String>,
    pub proxy_path: Option<String>,
    pub redirect: Option<bool>,
    pub certbot_args: Vec<String>,
    pub clear_certbot_args: bool,
}

/// `olsp config show`
pub fn run_config_show(paths: &RuntimePaths) -> Result<CommandOutcome> {
    check_privileges(paths)?;
    let cfg = load_cli_config(&paths.cli_config)?;
    Ok(CommandOutcome::ConfigShow(cfg))
}

/// `olsp config set ...`
pub fn run_config_set(paths: &RuntimePaths, opts: ConfigSetOptions) -> Result<CommandOutcome> {
    check_privileges(paths)?;

    let mut cfg = load_cli_config(&paths.cli_config)?;

    if let Some(ref e) = opts.email {
        cfg.default_email = Some(validate_email(e)?);
    }
    if let Some(l) = opts.http_listener {
        cfg.http_listener = Some(l);
    }
    if let Some(l) = opts.https_listener {
        cfg.https_listener = Some(l);
    }
    if let Some(t) = opts.timeout {
        cfg.defaults.timeout = t;
    }
    if let Some(mc) = opts.max_conns {
        if mc == 0 {
            return Err(OlspError::Validation("--max-conns must be >= 1".into()));
        }
        cfg.defaults.max_conns = mc;
    }
    if let Some(rt) = opts.retry_timeout {
        cfg.defaults.retry_timeout = rt;
    }
    if let Some(rb) = opts.resp_buffer {
        cfg.defaults.resp_buffer = validate_resp_buffer(rb)?;
    }
    if opts.clear_keep_alive_timeout {
        cfg.defaults.keep_alive_timeout = None;
    } else if let Some(ka) = opts.keep_alive_timeout {
        cfg.defaults.keep_alive_timeout = Some(ka);
    }
    if let Some(g) = opts.gzip {
        cfg.defaults.gzip = g;
    }
    if let Some(w) = opts.ws {
        cfg.defaults.ws = w;
    }
    if let Some(ref wp) = opts.ws_path {
        cfg.defaults.ws_path = validate_ws_path(wp)?;
    }
    if let Some(ref pp) = opts.proxy_path {
        cfg.defaults.proxy_path = validate_proxy_path(pp)?;
    }
    if let Some(r) = opts.redirect {
        cfg.defaults.redirect = r;
    }
    if opts.clear_certbot_args {
        cfg.defaults.certbot_args.clear();
    } else if !opts.certbot_args.is_empty() {
        cfg.defaults.certbot_args = validate_certbot_args(&opts.certbot_args)?;
    }

    save_or_preview(paths, ConfigChange::Set, &cfg)
}

/// `olsp config reset`
pub fn run_config_reset(paths: &RuntimePaths) -> Result<CommandOutcome> {
    check_privileges(paths)?;
    let mut cfg = load_cli_config(&paths.cli_config)?;
    cfg.defaults = ProxyDefaults::default();

    save_or_preview(paths, ConfigChange::Reset, &cfg)
}

#[derive(Clone, Copy)]
enum ConfigChange {
    Set,
    Reset,
}

impl ConfigChange {
    fn action(self) -> &'static str {
        match self {
            ConfigChange::Set => "config set",
            ConfigChange::Reset => "config reset",
        }
    }

    fn done_message(self, path: &std::path::Path) -> String {
        match self {
            ConfigChange::Set => format!("Updated defaults in {}", path.display()),
            ConfigChange::Reset => format!(
                "Reset [defaults] in {} to built-in standard values",
                path.display()
            ),
        }
    }
}

fn save_or_preview(
    paths: &RuntimePaths,
    change: ConfigChange,
    cfg: &OlspConfig,
) -> Result<CommandOutcome> {
    if !paths.dry_run {
        save_cli_config(&paths.cli_config, cfg)?;
        return Ok(CommandOutcome::Message(
            change.done_message(&paths.cli_config),
        ));
    }
    let old_content = fs::read_to_string(&paths.cli_config).unwrap_or_default();
    let new_content = toml::to_string_pretty(cfg)
        .map_err(|e| OlspError::General(format!("failed to serialize config: {}", e)))?;
    Ok(CommandOutcome::DryRun(dry_run(
        change.action().into(),
        vec![planned_diff(&paths.cli_config, old_content, new_content)],
        Vec::new(),
    )))
}
