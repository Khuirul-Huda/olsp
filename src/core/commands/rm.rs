//! `olsp rm <DOMAIN>` — remove a proxy vhost, its listener maps and its config dir.

use super::shared::{
    dry_run, lock_unless_dry_run, ols_apply_commands, planned_diff, read_editable_main_config,
    resolve_vhconf_path,
};
use super::CommandOutcome;
use crate::core::certbot::delete_cert;
use crate::core::fs_ops::{check_privileges, FileAttrs};
use crate::core::model::{OlspError, Result, RuntimePaths};
use crate::core::transaction::Transaction;
use crate::core::validation::{validate_domain, verify_vhost_containment};
use crate::core::vhconf::parse_vhconf;
use std::fs;

#[derive(Debug, Clone, Default)]
pub struct RmOptions {
    pub domain: String,
    pub purge_ssl: bool,
    pub force: bool,
}

pub fn run_rm(paths: &RuntimePaths, opts: RmOptions) -> Result<CommandOutcome> {
    check_privileges(paths)?;
    let domain = validate_domain(&opts.domain)?;
    let _lock = lock_unless_dry_run(paths)?;
    let (main_orig, mut doc) = read_editable_main_config(paths)?;

    let entry = doc
        .list_virtualhosts()
        .into_iter()
        .find(|v| v.name.eq_ignore_ascii_case(&domain))
        .ok_or_else(|| OlspError::Validation(format!("virtualhost '{}' not found", domain)))?;
    let vhconf_path = resolve_vhconf_path(paths, &domain, entry.config_file.as_deref());
    let is_proxy = fs::read_to_string(&vhconf_path)
        .map(|c| parse_vhconf(&c).is_proxy)
        .unwrap_or(false);
    if !is_proxy && !opts.force {
        return Err(OlspError::Validation(format!(
            "refusing to delete non-proxy virtualhost '{}' (no `type proxy` extprocessor found); pass --force to override",
            domain
        )));
    }

    let vhost_dir = verify_vhost_containment(&paths.vhosts_dir, &domain)?;
    doc.remove_vhost_from_all_listeners(&domain);
    doc.remove_virtualhost(&domain);
    let main_new = doc.to_string_preserving();

    if paths.dry_run {
        let mut commands = vec![format!("rm -rf {}", vhost_dir.display())];
        commands.extend(ols_apply_commands(paths));
        if opts.purge_ssl {
            commands.push(format!(
                "{} delete --non-interactive --cert-name {}",
                paths.certbot_bin.display(),
                domain
            ));
        }
        return Ok(CommandOutcome::DryRun(dry_run(
            format!("rm {}", domain),
            vec![planned_diff(&paths.main_config, main_orig, main_new)],
            commands,
        )));
    }

    Transaction::run(paths, FileAttrs::detect(paths), |tx| {
        if vhost_dir.exists() {
            tx.remove_dir(&vhost_dir)?;
        }
        tx.write_file(&paths.main_config, main_new.as_bytes())
    })?;

    if opts.purge_ssl {
        delete_cert(paths, &domain)?;
    }
    Ok(CommandOutcome::Message(format!(
        "Removed virtualhost '{}'{}",
        domain,
        if opts.purge_ssl {
            " and purged SSL certificate"
        } else {
            ""
        }
    )))
}
