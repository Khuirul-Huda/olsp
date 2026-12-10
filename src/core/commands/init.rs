//! `olsp init` — one-time server preparation.

use super::add::PUBLIC_DIR_MODE;
use super::shared::{
    dry_run, lock_unless_dry_run, ols_apply_commands, planned_diff, read_editable_main_config,
    resolve_listeners,
};
use super::CommandOutcome;
use crate::core::certbot::{generate_fallback_cert, install_renewal_hook};
use crate::core::config_parser::ConfigDoc;
use crate::core::fs_ops::{
    check_privileges, ensure_dir, load_cli_config, save_cli_config, FileAttrs, WriteAttrs,
};
use crate::core::model::{OlspError, Result, RuntimePaths};
use crate::core::templates::{render_http_listener, render_https_listener};
use crate::core::transaction::Transaction;
use crate::core::validation::validate_email;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct InitOptions {
    pub email: Option<String>,
    pub create_listeners: bool,
}

/// What `init` decided to add to `httpd_config.conf`.
#[derive(Default)]
struct ListenerChanges {
    created_http: bool,
    created_https: bool,
    notes: Vec<String>,
}

pub fn run_init(paths: &RuntimePaths, opts: InitOptions) -> Result<CommandOutcome> {
    check_privileges(paths)?;
    for (what, path) in [
        ("OpenLiteSpeed binary", &paths.ols_bin),
        ("lswsctrl binary", &paths.lswsctrl_bin),
        ("httpd_config.conf", &paths.main_config),
    ] {
        require_exists(what, path)?;
    }
    let email = opts.email.as_deref().map(validate_email).transpose()?;

    let _lock = lock_unless_dry_run(paths)?;
    let (main_orig, mut doc) = read_editable_main_config(paths)?;
    let mut changes = plan_listeners(paths, &mut doc, opts.create_listeners)?;
    let main_new = doc.to_string_preserving();

    if paths.dry_run {
        let diffs = match main_new != main_orig {
            true => vec![planned_diff(&paths.main_config, main_orig, main_new)],
            false => Vec::new(),
        };
        return Ok(CommandOutcome::DryRun(dry_run(
            "init".into(),
            diffs,
            dry_run_commands(paths, &changes),
        )));
    }

    let attrs = FileAttrs::detect(paths);
    prepare_directories(paths, attrs)?;
    install_renewal_hook(paths)?;
    changes.notes.push(format!(
        "Installed Certbot deploy hook: {}",
        paths.renewal_hook.display()
    ));

    if let Some(email) = email {
        let mut cfg = load_cli_config(&paths.cli_config)?;
        cfg.default_email = Some(email.clone());
        save_cli_config(&paths.cli_config, &cfg)?;
        changes.notes.push(format!(
            "Saved default Certbot email ({}) to {}",
            email,
            paths.cli_config.display()
        ));
    }

    let fallback_missing = !paths.fallback_key.exists() || !paths.fallback_crt.exists();
    if changes.created_https && fallback_missing {
        generate_fallback_cert(paths, attrs.owner)?;
    }
    if main_new != main_orig {
        Transaction::run(paths, attrs, |tx| {
            tx.write_file(&paths.main_config, main_new.as_bytes())
        })?;
    }
    Ok(CommandOutcome::Message(changes.notes.join("\n")))
}

fn require_exists(what: &str, path: &Path) -> Result<()> {
    if path.exists() {
        return Ok(());
    }
    Err(OlspError::General(format!(
        "{} not found at '{}'",
        what,
        path.display()
    )))
}

fn plan_listeners(
    paths: &RuntimePaths,
    doc: &mut ConfigDoc,
    create: bool,
) -> Result<ListenerChanges> {
    let (http, https) = resolve_listeners(paths, doc)?;
    let mut changes = ListenerChanges::default();

    match http {
        Some(name) => changes
            .notes
            .push(format!("Detected HTTP listener: {}", name)),
        None if create => {
            let name = doc.unused_listener_name("HTTP");
            doc.append_listener(&render_http_listener(&name));
            changes.created_http = true;
            changes
                .notes
                .push(format!("Created HTTP listener '{}' (*:80)", name));
        }
        None => changes.notes.push(
            "No port 80 HTTP listener detected (re-run with --create-listeners to create one)"
                .into(),
        ),
    }

    match https {
        Some(name) => {
            changes
                .notes
                .push(format!("Detected HTTPS listener: {}", name));
            let missing_cert = doc
                .find_listener(&name)
                .is_some_and(|l| l.key_file.is_none() || l.cert_file.is_none());
            if missing_cert {
                changes.notes.push(format!(
                    "WARNING: HTTPS listener '{}' is missing fallback keyFile/certFile",
                    name
                ));
            }
        }
        None if create => {
            let name = doc.unused_listener_name("HTTPS");
            doc.append_listener(&render_https_listener(
                &name,
                &paths.fallback_key.display().to_string(),
                &paths.fallback_crt.display().to_string(),
            ));
            changes.created_https = true;
            changes.notes.push(format!(
                "Created HTTPS listener '{}' (*:443) with self-signed fallback cert",
                name
            ));
        }
        None => changes.notes.push(
            "No port 443 HTTPS listener detected (re-run with --create-listeners to create one)"
                .into(),
        ),
    }
    Ok(changes)
}

fn prepare_directories(paths: &RuntimePaths, attrs: FileAttrs) -> Result<()> {
    let public_dir = WriteAttrs {
        owner: Some(attrs.owner),
        mode: PUBLIC_DIR_MODE,
    };
    ensure_dir(&paths.empty_docroot, public_dir)?;
    ensure_dir(
        &paths.acme_webroot.join(".well-known/acme-challenge"),
        public_dir,
    )?;
    fs::create_dir_all(&paths.backup_dir)?;
    Ok(())
}

fn dry_run_commands(paths: &RuntimePaths, changes: &ListenerChanges) -> Vec<String> {
    let mut commands = vec![
        format!("mkdir -p {}", paths.empty_docroot.display()),
        format!("mkdir -p {}", paths.acme_webroot.display()),
        format!("mkdir -p {}", paths.backup_dir.display()),
        format!("install -m 0755 {}", paths.renewal_hook.display()),
    ];
    if changes.created_https {
        commands.push(format!(
            "openssl req -x509 ... -keyout {} -out {}",
            paths.fallback_key.display(),
            paths.fallback_crt.display()
        ));
    }
    if changes.created_http || changes.created_https {
        commands.extend(ols_apply_commands(paths));
    }
    commands
}
