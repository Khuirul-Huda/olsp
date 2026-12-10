use crate::cli::output::render_outcome;
use crate::cli::{Cli, Commands, ConfigAction};
use crate::core::model::{OlspError, Result, RuntimePaths};
use crate::core::{
    run_add, run_config_reset, run_config_set, run_config_show, run_doctor, run_init, run_ls,
    run_reload, run_rm, run_show, run_ssl, run_update, AddOptions, CommandOutcome,
    ConfigSetOptions, InitOptions, RmOptions, SslOptions, UpdateOptions,
};
use std::io::{self, Write};
use std::path::PathBuf;

pub fn dispatch(cli: Cli) -> Result<()> {
    let custom_lsws_root = cli.lsws_root.is_some();
    let lsws_root = cli
        .lsws_root
        .unwrap_or_else(|| PathBuf::from("/usr/local/lsws"));

    let paths = RuntimePaths::from_flags(
        lsws_root,
        custom_lsws_root,
        cli.http_listener,
        cli.https_listener,
        cli.dry_run,
        cli.json,
        cli.verbose,
    );

    let outcome = match cli.command {
        Commands::Init(args) => run_init(
            &paths,
            InitOptions {
                email: args.email,
                create_listeners: args.create_listeners,
            },
        )?,
        Commands::Add(args) => {
            let ws_opt = if args.ws {
                Some(true)
            } else if args.no_ws {
                Some(false)
            } else {
                None
            };
            run_add(
                &paths,
                AddOptions {
                    domain: args.domain,
                    target: args.target,
                    aliases: args.aliases,
                    ssl: args.ssl,
                    staging: args.staging,
                    ws: ws_opt,
                    ws_path: args.ws_path,
                    proxy_path: args.proxy_path,
                    timeout: args.timeout,
                    max_conns: args.max_conns,
                    retry_timeout: args.retry_timeout,
                    resp_buffer: args.resp_buffer,
                    keep_alive_timeout: args.keep_alive_timeout,
                    no_gzip: args.no_gzip,
                    headers: args.headers,
                    no_redirect: args.no_redirect,
                    email: args.email,
                    certbot_args: args.certbot_args,
                    allow_loopback_ols: args.allow_loopback_ols,
                    force: args.force,
                },
            )?
        }
        Commands::Rm(args) => {
            if !args.yes && !paths.dry_run {
                confirm_delete(&args.domain)?;
            }
            run_rm(
                &paths,
                RmOptions {
                    domain: args.domain,
                    purge_ssl: args.purge_ssl,
                    force: args.force,
                },
            )?
        }
        Commands::Ls(args) => run_ls(&paths, args.all)?,
        Commands::Ssl(args) => run_ssl(
            &paths,
            SslOptions {
                domain: args.domain,
                staging: args.staging,
                force_renew: args.force_renew,
                no_redirect: args.no_redirect,
                email: args.email,
                certbot_args: args.certbot_args,
                force: args.force,
            },
        )?,
        Commands::Update(args) => run_update(
            &paths,
            UpdateOptions {
                domain: args.domain,
                target: args.target,
                proxy_path: args.proxy_path,
                timeout: args.timeout,
                max_conns: args.max_conns,
                retry_timeout: args.retry_timeout,
                resp_buffer: args.resp_buffer,
                keep_alive_timeout: args.keep_alive_timeout,
                clear_keep_alive_timeout: args.clear_keep_alive_timeout,
                gzip: args.gzip,
                headers: args.headers,
                clear_headers: args.clear_headers,
                ws: args.ws,
                ws_path: args.ws_path,
                redirect: args.redirect,
                allow_loopback_ols: args.allow_loopback_ols,
                force: args.force,
            },
        )?,
        Commands::Show(args) => run_show(&paths, &args.domain, args.raw)?,
        Commands::Doctor => run_doctor(&paths)?,
        Commands::Reload => run_reload(&paths)?,
        Commands::Config(args) => match args.action {
            ConfigAction::Show => run_config_show(&paths)?,
            ConfigAction::Reset => run_config_reset(&paths)?,
            ConfigAction::Set(set_args) => run_config_set(
                &paths,
                ConfigSetOptions {
                    email: set_args.email,
                    http_listener: set_args.http_listener,
                    https_listener: set_args.https_listener,
                    timeout: set_args.timeout,
                    max_conns: set_args.max_conns,
                    retry_timeout: set_args.retry_timeout,
                    resp_buffer: set_args.resp_buffer,
                    keep_alive_timeout: set_args.keep_alive_timeout,
                    clear_keep_alive_timeout: set_args.clear_keep_alive_timeout,
                    gzip: set_args.gzip,
                    ws: set_args.ws,
                    ws_path: set_args.ws_path,
                    proxy_path: set_args.proxy_path,
                    redirect: set_args.redirect,
                    certbot_args: set_args.certbot_args,
                    clear_certbot_args: set_args.clear_certbot_args,
                },
            )?,
        },
    };

    let doctor_unhealthy = matches!(&outcome, CommandOutcome::Doctor(r) if !r.healthy);
    render_outcome(&outcome, paths.json);

    if doctor_unhealthy {
        return Err(OlspError::General(
            "doctor reported one or more failed checks".into(),
        ));
    }

    Ok(())
}

fn confirm_delete(domain: &str) -> Result<()> {
    eprint!("Remove virtualhost '{}'? [y/N]: ", domain);
    io::stderr().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let ans = input.trim().to_ascii_lowercase();
    if ans == "y" || ans == "yes" {
        Ok(())
    } else {
        Err(OlspError::General("aborted by user".into()))
    }
}
