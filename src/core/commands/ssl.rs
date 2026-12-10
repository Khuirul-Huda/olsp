//! `olsp ssl <DOMAIN>` — idempotent certificate provisioning and HTTPS promotion.

use super::shared::{
    collision_error, dry_run, load_proxy_vhost, lock_unless_dry_run, ols_apply_commands,
    planned_diff, read_editable_main_config, require_listener, resolve_email, resolve_listeners,
};
use super::CommandOutcome;
use crate::core::certbot::{
    format_certbot_command, is_cert_present_and_valid, issue_cert, CertRequest,
};
use crate::core::config_parser::ConfigDoc;
use crate::core::fs_ops::{check_privileges, load_cli_config, FileAttrs};
use crate::core::model::{OlspError, ProxySpec, Result, RuntimePaths};
use crate::core::templates::render_vhconf;
use crate::core::transaction::Transaction;
use crate::core::validation::{validate_certbot_args, validate_domain, verify_vhost_containment};

#[derive(Debug, Clone, Default)]
pub struct SslOptions {
    pub domain: String,
    pub staging: bool,
    pub force_renew: bool,
    pub no_redirect: bool,
    pub email: Option<String>,
    pub certbot_args: Vec<String>,
    /// Overwrite a vhconf.conf that was edited outside olsp.
    pub force: bool,
}

pub fn run_ssl(paths: &RuntimePaths, opts: SslOptions) -> Result<CommandOutcome> {
    check_privileges(paths)?;
    let cli_cfg = load_cli_config(&paths.cli_config)?;
    let domain = validate_domain(&opts.domain)?;
    let mut certbot_args = validate_certbot_args(&cli_cfg.defaults.certbot_args)?;
    certbot_args.extend(validate_certbot_args(&opts.certbot_args)?);

    verify_vhost_containment(&paths.vhosts_dir, &domain)?;
    let _lock = lock_unless_dry_run(paths)?;

    let (main_orig, mut doc) = read_editable_main_config(paths)?;
    let https_listener = resolve_https_listener(paths, &doc)?;
    let vhost = load_proxy_vhost(paths, &doc, &domain)?;
    let current = vhost.current_spec(paths)?;
    vhost.ensure_no_foreign_edits(&current, opts.force)?;

    let all_domains = current.all_domains();
    let collisions = doc.find_domain_collisions(&https_listener, &all_domains, Some(&domain));
    if !collisions.is_empty() {
        return Err(collision_error(&collisions));
    }

    let key_path = paths.cert_privkey_path(&domain);
    let cert_path = paths.cert_fullchain_path(&domain);
    let need_certbot = opts.force_renew || !is_cert_present_and_valid(&cert_path, &key_path);
    let email = match need_certbot {
        true => Some(resolve_email(paths, opts.email.as_deref())?),
        false => None,
    };
    let cert = email.as_deref().map(|email| CertRequest {
        domain: &domain,
        aliases: &current.aliases,
        email,
        staging: opts.staging,
        force_renew: opts.force_renew,
        extra_args: &certbot_args,
    });

    let mut spec = current.clone();
    spec.redirect_https =
        redirect_after_promotion(&current, cli_cfg.defaults.redirect) && !opts.no_redirect;
    spec.ssl_enabled = true;
    spec.ssl_key_file = Some(key_path.display().to_string());
    spec.ssl_cert_file = Some(cert_path.display().to_string());
    let new_vhconf = render_vhconf(&spec);
    doc.add_listener_map(&https_listener, &domain, &all_domains)?;
    let new_main = doc.to_string_preserving();

    if paths.dry_run {
        let mut commands = Vec::new();
        commands.extend(cert.iter().map(|c| format_certbot_command(paths, c)));
        commands.extend(ols_apply_commands(paths));
        return Ok(CommandOutcome::DryRun(dry_run(
            format!("ssl {}", domain),
            vec![
                planned_diff(&vhost.vhconf_path, vhost.content.clone(), new_vhconf),
                planned_diff(&paths.main_config, main_orig, new_main),
            ],
            commands,
        )));
    }

    if let Some(cert) = &cert {
        issue_cert(paths, cert)?;
    }
    Transaction::run(paths, FileAttrs::detect(paths), |tx| {
        tx.write_file(&vhost.vhconf_path, new_vhconf.as_bytes())?;
        tx.write_file(&paths.main_config, new_main.as_bytes())
    })?;

    Ok(CommandOutcome::Message(format!(
        "SSL enabled for '{}'{}",
        domain,
        if need_certbot {
            " (certificate issued)"
        } else {
            " (reused existing valid certificate)"
        }
    )))
}

fn resolve_https_listener(paths: &RuntimePaths, doc: &ConfigDoc) -> Result<String> {
    let (_, https) = resolve_listeners(paths, doc)?;
    let https = https.ok_or_else(|| {
        OlspError::General(
            "no HTTPS (port 443) listener found; pass --https-listener or run `olsp init --create-listeners`"
                .into(),
        )
    })?;
    require_listener(doc, &https)
}

/// Re-running `ssl` on an already-HTTPS vhost keeps the operator's redirect choice;
/// the configured default only applies the first time SSL is enabled.
fn redirect_after_promotion(current: &ProxySpec, default_redirect: bool) -> bool {
    if current.ssl_enabled {
        current.redirect_https
    } else {
        default_redirect
    }
}
