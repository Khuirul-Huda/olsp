//! `olsp add <DOMAIN> <TARGET>` — two-stage onboarding: HTTP bootstrap, then optional
//! Certbot issuance and HTTPS promotion.

use super::shared::{
    collision_error, dry_run, lock_unless_dry_run, ols_apply_commands, planned_diff,
    read_editable_main_config, require_listener, resolve_email, resolve_listeners,
};
use super::CommandOutcome;
use crate::core::certbot::{format_certbot_command, issue_cert, CertRequest};
use crate::core::config_parser::ConfigDoc;
use crate::core::fs_ops::{check_privileges, ensure_dir, load_cli_config, FileAttrs, WriteAttrs};
use crate::core::model::{OlspError, ProxySpec, Result, RuntimePaths};
use crate::core::templates::{render_vhconf, render_virtualhost_block};
use crate::core::transaction::Transaction;
use crate::core::validation::{
    validate_aliases, validate_certbot_args, validate_domain, validate_header_line,
    validate_proxy_path, validate_resp_buffer, validate_target, validate_ws_path,
    verify_vhost_containment, TargetPolicy,
};
use std::fs;

/// Web roots served to the public must stay traversable by the OLS worker user.
pub(crate) const PUBLIC_DIR_MODE: u32 = 0o755;

#[derive(Debug, Clone, Default)]
pub struct AddOptions {
    pub domain: String,
    pub target: String,
    pub aliases: Vec<String>,
    pub ssl: bool,
    pub staging: bool,
    pub ws: Option<bool>,
    pub ws_path: Option<String>,
    pub proxy_path: Option<String>,
    pub timeout: Option<u32>,
    pub max_conns: Option<u32>,
    pub retry_timeout: Option<u32>,
    pub resp_buffer: Option<u8>,
    pub keep_alive_timeout: Option<u32>,
    pub no_gzip: bool,
    pub headers: Vec<String>,
    pub no_redirect: bool,
    pub email: Option<String>,
    pub certbot_args: Vec<String>,
    pub allow_loopback_ols: bool,
    pub force: bool,
}

/// Validated, defaults-applied form of [`AddOptions`].
struct AddRequest {
    spec: ProxySpec,
    redirect_https: bool,
    ssl: Option<SslRequest>,
    force: bool,
}

struct SslRequest {
    email: String,
    staging: bool,
    certbot_args: Vec<String>,
}

impl AddRequest {
    fn domain(&self) -> &str {
        &self.spec.domain
    }

    fn cert_request(&self) -> Option<CertRequest<'_>> {
        self.ssl.as_ref().map(|ssl| CertRequest {
            domain: &self.spec.domain,
            aliases: &self.spec.aliases,
            email: &ssl.email,
            staging: ssl.staging,
            force_renew: false,
            extra_args: &ssl.certbot_args,
        })
    }
}

struct Listeners {
    http: String,
    https: Option<String>,
}

pub fn run_add(paths: &RuntimePaths, opts: AddOptions) -> Result<CommandOutcome> {
    check_privileges(paths)?;
    let request = build_request(paths, &opts)?;
    verify_vhost_containment(&paths.vhosts_dir, request.domain())?;
    let _lock = lock_unless_dry_run(paths)?;

    let (main_orig, doc) = read_editable_main_config(paths)?;
    let listeners = resolve_add_listeners(paths, &doc, request.ssl.is_some())?;
    ensure_domains_free(&doc, &request, &listeners)?;

    let vh_block = render_virtualhost_block(request.domain(), &request.spec.empty_docroot);
    let mut stage1_doc = doc.clone();
    stage1_doc.upsert_virtualhost(request.domain(), &vh_block);
    stage1_doc.add_listener_map(
        &listeners.http,
        request.domain(),
        &request.spec.all_domains(),
    )?;

    let stage3 = listeners
        .https
        .as_deref()
        .map(|https| stage3_plan(paths, &request, &stage1_doc, https))
        .transpose()?;

    if paths.dry_run {
        return Ok(dry_run_outcome(
            paths,
            &request,
            main_orig,
            &stage1_doc,
            stage3,
        ));
    }

    bootstrap_http(paths, &request, &stage1_doc)?;
    let (Some(cert), Some((vhconf, main))) = (request.cert_request(), stage3) else {
        return Ok(CommandOutcome::Message(format!(
            "Added HTTP reverse proxy '{}' -> {}",
            request.domain(),
            request.spec.target
        )));
    };

    if let Err(e) = issue_cert(paths, &cert) {
        eprintln!(
            "HTTP proxy is live. Once DNS points here, run: olsp ssl {}",
            request.domain()
        );
        return Err(e);
    }
    promote_https(paths, &request, &vhconf, &main)?;

    Ok(CommandOutcome::Message(format!(
        "Added HTTPS reverse proxy '{}' -> {} (SSL active, {})",
        request.domain(),
        request.spec.target,
        if request.redirect_https {
            "HTTP->HTTPS 301 redirect enabled"
        } else {
            "no HTTP redirect"
        }
    )))
}

fn build_request(paths: &RuntimePaths, opts: &AddOptions) -> Result<AddRequest> {
    let cli_cfg = load_cli_config(&paths.cli_config)?;
    let defs = &cli_cfg.defaults;

    let domain = validate_domain(&opts.domain)?;
    let aliases = validate_aliases(&domain, &opts.aliases)?;
    let ws_enabled = opts.ws.unwrap_or(defs.ws);
    let max_conns = opts.max_conns.unwrap_or(defs.max_conns);
    if max_conns == 0 {
        return Err(OlspError::Validation("--max-conns must be >= 1".into()));
    }
    let extra_headers = opts
        .headers
        .iter()
        .map(|h| validate_header_line(h))
        .collect::<Result<Vec<_>>>()?;

    let policy = TargetPolicy {
        ws_enabled,
        allow_loopback_ols: opts.allow_loopback_ols,
    };
    let (target, warning) = validate_target(&opts.target, policy)?;
    if let Some(w) = warning {
        eprintln!("{}", w);
    }

    let ssl = if opts.ssl {
        let mut certbot_args = validate_certbot_args(&defs.certbot_args)?;
        certbot_args.extend(validate_certbot_args(&opts.certbot_args)?);
        Some(SslRequest {
            email: resolve_email(paths, opts.email.as_deref())?,
            staging: opts.staging,
            certbot_args,
        })
    } else {
        None
    };

    let spec = ProxySpec {
        domain,
        aliases,
        target,
        proxy_path: validate_proxy_path(opts.proxy_path.as_deref().unwrap_or(&defs.proxy_path))?,
        timeout_secs: opts.timeout.unwrap_or(defs.timeout),
        max_conns,
        retry_timeout: opts.retry_timeout.unwrap_or(defs.retry_timeout),
        resp_buffer: validate_resp_buffer(opts.resp_buffer.unwrap_or(defs.resp_buffer))?,
        keep_alive_timeout: opts.keep_alive_timeout.or(defs.keep_alive_timeout),
        enable_gzip: defs.gzip && !opts.no_gzip,
        extra_headers,
        ws_enabled,
        ws_path: validate_ws_path(opts.ws_path.as_deref().unwrap_or(&defs.ws_path))?,
        ssl_enabled: false,
        redirect_https: false,
        empty_docroot: paths.empty_docroot.display().to_string(),
        acme_webroot: paths.acme_webroot.display().to_string(),
        ssl_key_file: None,
        ssl_cert_file: None,
    };

    Ok(AddRequest {
        spec,
        redirect_https: defs.redirect && !opts.no_redirect,
        ssl,
        force: opts.force,
    })
}

fn resolve_add_listeners(
    paths: &RuntimePaths,
    doc: &ConfigDoc,
    needs_https: bool,
) -> Result<Listeners> {
    let (http, https) = resolve_listeners(paths, doc)?;
    let http = http.ok_or_else(|| {
        OlspError::General(
            "no HTTP (port 80) listener found; pass --http-listener or run `olsp init --create-listeners`"
                .into(),
        )
    })?;
    let http = require_listener(doc, &http)?;

    if !needs_https {
        return Ok(Listeners { http, https: None });
    }
    let https = https.ok_or_else(|| {
        OlspError::General(
            "no HTTPS (port 443) listener found for --ssl; pass --https-listener or run `olsp init --create-listeners`"
                .into(),
        )
    })?;
    Ok(Listeners {
        http,
        https: Some(require_listener(doc, &https)?),
    })
}

fn ensure_domains_free(doc: &ConfigDoc, request: &AddRequest, listeners: &Listeners) -> Result<()> {
    let domain = request.domain();
    let vhost_exists = doc
        .list_virtualhosts()
        .iter()
        .any(|v| v.name.eq_ignore_ascii_case(domain));
    if vhost_exists && !request.force {
        return Err(OlspError::DomainCollision(format!(
            "virtualhost '{}' already exists (pass --force to overwrite)",
            domain
        )));
    }

    let all_domains = request.spec.all_domains();
    let exclude = request.force.then_some(domain);
    let collisions: Vec<_> = std::iter::once(&listeners.http)
        .chain(listeners.https.iter())
        .flat_map(|listener| doc.find_domain_collisions(listener, &all_domains, exclude))
        .collect();
    if collisions.is_empty() {
        Ok(())
    } else {
        Err(collision_error(&collisions))
    }
}

/// Rendered (vhconf, httpd_config) for the HTTPS promotion stage.
fn stage3_plan(
    paths: &RuntimePaths,
    request: &AddRequest,
    stage1_doc: &ConfigDoc,
    https: &str,
) -> Result<(String, String)> {
    let domain = request.domain();
    let mut spec = request.spec.clone();
    spec.ssl_enabled = true;
    spec.redirect_https = request.redirect_https;
    spec.ssl_key_file = Some(paths.cert_privkey_path(domain).display().to_string());
    spec.ssl_cert_file = Some(paths.cert_fullchain_path(domain).display().to_string());

    let mut doc = stage1_doc.clone();
    doc.add_listener_map(https, domain, &spec.all_domains())?;
    Ok((render_vhconf(&spec), doc.to_string_preserving()))
}

fn dry_run_outcome(
    paths: &RuntimePaths,
    request: &AddRequest,
    main_orig: String,
    stage1_doc: &ConfigDoc,
    stage3: Option<(String, String)>,
) -> CommandOutcome {
    let vhconf_path = paths.vhconf_path(request.domain());
    let old_vhconf = fs::read_to_string(&vhconf_path).unwrap_or_default();
    let apply = ols_apply_commands(paths).join(" && ");

    let (final_vhconf, final_main, commands) = match (stage3, request.cert_request()) {
        (Some((vhconf, main)), Some(cert)) => (
            vhconf,
            main,
            vec![
                format!("[Stage 1] {}", apply),
                format!("[Stage 2] {}", format_certbot_command(paths, &cert)),
                format!("[Stage 3] {}", apply),
            ],
        ),
        _ => (
            render_vhconf(&request.spec),
            stage1_doc.to_string_preserving(),
            ols_apply_commands(paths),
        ),
    };

    CommandOutcome::DryRun(dry_run(
        format!("add {}", request.domain()),
        vec![
            planned_diff(&vhconf_path, old_vhconf, final_vhconf),
            planned_diff(&paths.main_config, main_orig, final_main),
        ],
        commands,
    ))
}

fn bootstrap_http(
    paths: &RuntimePaths,
    request: &AddRequest,
    stage1_doc: &ConfigDoc,
) -> Result<()> {
    let attrs = FileAttrs::detect(paths);
    let public_dir = WriteAttrs {
        owner: Some(attrs.owner),
        mode: PUBLIC_DIR_MODE,
    };
    ensure_dir(&paths.empty_docroot, public_dir)?;
    ensure_dir(
        &paths.acme_webroot.join(".well-known/acme-challenge"),
        public_dir,
    )?;

    let vhost_dir = verify_vhost_containment(&paths.vhosts_dir, request.domain())?;
    let vhconf = render_vhconf(&request.spec);
    let main = stage1_doc.to_string_preserving();
    Transaction::run(paths, attrs, |tx| {
        tx.create_dir(&vhost_dir)?;
        tx.write_file(&vhost_dir.join("vhconf.conf"), vhconf.as_bytes())?;
        tx.write_file(&paths.main_config, main.as_bytes())
    })
}

fn promote_https(
    paths: &RuntimePaths,
    request: &AddRequest,
    vhconf: &str,
    main: &str,
) -> Result<()> {
    let vhconf_path = paths.vhconf_path(request.domain());
    Transaction::run(paths, FileAttrs::detect(paths), |tx| {
        tx.write_file(&vhconf_path, vhconf.as_bytes())?;
        tx.write_file(&paths.main_config, main.as_bytes())
    })
}
