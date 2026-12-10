use crate::core::model::{DoctorReport, DryRunPlan, OlspConfig, VhostInfo};
use crate::core::CommandOutcome;
use comfy_table::{presets::UTF8_FULL_CONDENSED, ContentArrangement, Table};
use similar::TextDiff;

pub fn render_outcome(outcome: &CommandOutcome, json: bool) {
    if json {
        render_json(outcome);
        return;
    }

    match outcome {
        CommandOutcome::DryRun(plan) => render_dry_run(plan),
        CommandOutcome::Message(msg) => println!("{}", msg),
        CommandOutcome::VhostList(list) => render_vhost_table(list),
        CommandOutcome::VhostDetail { info, raw } => render_vhost_detail(info, raw.as_deref()),
        CommandOutcome::Doctor(report) => render_doctor_report(report),
        CommandOutcome::ConfigShow(cfg) => render_config(cfg),
    }
}

fn render_json(outcome: &CommandOutcome) {
    let val = match outcome {
        CommandOutcome::DryRun(plan) => serde_json::to_value(plan),
        CommandOutcome::Message(msg) => Ok(serde_json::json!({ "status": "ok", "message": msg })),
        CommandOutcome::VhostList(list) => serde_json::to_value(list),
        CommandOutcome::VhostDetail { info, raw } => Ok(serde_json::json!({
            "vhost": info,
            "raw": raw,
        })),
        CommandOutcome::Doctor(report) => serde_json::to_value(report),
        CommandOutcome::ConfigShow(cfg) => serde_json::to_value(cfg),
    };
    match val {
        Ok(v) => println!(
            "{}",
            serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".into())
        ),
        Err(e) => eprintln!("failed to serialize JSON output: {}", e),
    }
}

fn render_dry_run(plan: &DryRunPlan) {
    println!("=== DRY RUN: {} ===", plan.action);
    for diff in &plan.diffs {
        let text_diff = TextDiff::from_lines(&diff.old_content, &diff.new_content);
        let unified = text_diff
            .unified_diff()
            .header(&format!("a/{}", diff.path), &format!("b/{}", diff.path))
            .to_string();
        if unified.is_empty() {
            println!("(no changes to {})", diff.path);
        } else {
            print!("{}", unified);
        }
    }
    if !plan.commands.is_empty() {
        println!("\nPlanned commands:");
        for cmd in &plan.commands {
            println!("  $ {}", cmd);
        }
    }
}

fn render_vhost_table(list: &[VhostInfo]) {
    if list.is_empty() {
        println!("No virtual hosts found.");
        return;
    }

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec!["DOMAIN", "ALIASES", "TARGET", "SSL", "WS"]);

    for vh in list {
        let aliases = if vh.aliases.is_empty() {
            "-".into()
        } else {
            vh.aliases.join(", ")
        };
        let target = vh.target.clone().unwrap_or_else(|| {
            if vh.is_proxy {
                "-".into()
            } else {
                "(non-proxy)".into()
            }
        });
        let ssl = if vh.ssl_enabled {
            match vh.ssl_days_remaining {
                Some(d) => format!("{}d", d),
                None => "enabled".into(),
            }
        } else {
            "none".into()
        };
        let ws = if vh.ws_enabled {
            vh.ws_path.clone().unwrap_or_else(|| "yes".into())
        } else {
            "no".into()
        };
        table.add_row(vec![vh.name.clone(), aliases, target, ssl, ws]);
    }

    println!("{}", table);
}

fn render_vhost_detail(info: &VhostInfo, raw: Option<&str>) {
    if let Some(raw_text) = raw {
        print!("{}", raw_text);
        return;
    }

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec!["FIELD", "VALUE"]);

    table.add_row(vec!["Domain", &info.name]);
    table.add_row(vec![
        "Type",
        if info.is_proxy { "proxy" } else { "non-proxy" },
    ]);
    table.add_row(vec!["Config File", &info.config_file]);
    table.add_row(vec![
        "Listeners",
        &if info.listeners.is_empty() {
            "-".to_string()
        } else {
            info.listeners.join(", ")
        },
    ]);
    table.add_row(vec![
        "Aliases",
        &if info.aliases.is_empty() {
            "-".to_string()
        } else {
            info.aliases.join(", ")
        },
    ]);
    table.add_row(vec!["Target", info.target.as_deref().unwrap_or("-")]);
    table.add_row(vec![
        "Proxy Path",
        info.proxy_path.as_deref().unwrap_or("/"),
    ]);
    table.add_row(vec![
        "Max Conns",
        &info
            .max_conns
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".into()),
    ]);
    table.add_row(vec![
        "Init Timeout",
        &info
            .timeout_secs
            .map(|t| format!("{}s", t))
            .unwrap_or_else(|| "-".into()),
    ]);
    table.add_row(vec![
        "Retry Timeout",
        &info
            .retry_timeout
            .map(|t| format!("{}s", t))
            .unwrap_or_else(|| "-".into()),
    ]);
    table.add_row(vec![
        "Resp Buffer",
        &info
            .resp_buffer
            .map(|b| match b {
                0 => "0 (off/stream)".into(),
                1 => "1 (on)".into(),
                2 => "2 (headers-only)".into(),
                n => n.to_string(),
            })
            .unwrap_or_else(|| "-".into()),
    ]);
    if let Some(ka) = info.keep_alive_timeout {
        table.add_row(vec!["Keep-Alive Timeout", &format!("{}s", ka)]);
    }
    table.add_row(vec![
        "Gzip",
        &info
            .enable_gzip
            .map(|g| if g { "enabled" } else { "disabled" }.to_string())
            .unwrap_or_else(|| "-".into()),
    ]);
    if !info.extra_headers.is_empty() {
        table.add_row(vec!["Extra Headers", &info.extra_headers.join("; ")]);
    }
    table.add_row(vec![
        "WebSocket",
        &if info.ws_enabled {
            format!("enabled ({})", info.ws_path.as_deref().unwrap_or("/"))
        } else {
            "disabled".into()
        },
    ]);
    table.add_row(vec![
        "SSL",
        &if info.ssl_enabled {
            match info.ssl_days_remaining {
                Some(d) => format!("enabled ({} days remaining)", d),
                None => "enabled (cert unreadable)".into(),
            }
        } else {
            "none".into()
        },
    ]);
    table.add_row(vec![
        "HTTPS Redirect",
        if info.redirect_https { "yes" } else { "no" },
    ]);

    println!("{}", table);
}

fn render_doctor_report(report: &DoctorReport) {
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec!["STATUS", "CATEGORY", "CHECK", "DETAILS"]);

    for c in &report.checks {
        table.add_row(vec![
            c.status.to_string(),
            c.category.clone(),
            c.name.clone(),
            c.message.clone(),
        ]);
    }
    println!("{}", table);
    println!(
        "Overall health: {}",
        if report.healthy {
            "HEALTHY"
        } else {
            "ISSUES DETECTED"
        }
    );
}

fn render_config(cfg: &OlspConfig) {
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec!["SETTING", "DEFAULT VALUE"]);

    table.add_row(vec![
        "default_email",
        cfg.default_email.as_deref().unwrap_or("(unset)"),
    ]);
    table.add_row(vec![
        "http_listener",
        cfg.http_listener.as_deref().unwrap_or("(auto-detect)"),
    ]);
    table.add_row(vec![
        "https_listener",
        cfg.https_listener.as_deref().unwrap_or("(auto-detect)"),
    ]);
    table.add_row(vec!["defaults.proxy_path", &cfg.defaults.proxy_path]);
    table.add_row(vec![
        "defaults.timeout",
        &format!("{}s", cfg.defaults.timeout),
    ]);
    table.add_row(vec![
        "defaults.max_conns",
        &cfg.defaults.max_conns.to_string(),
    ]);
    table.add_row(vec![
        "defaults.retry_timeout",
        &format!("{}s", cfg.defaults.retry_timeout),
    ]);
    table.add_row(vec![
        "defaults.resp_buffer",
        &cfg.defaults.resp_buffer.to_string(),
    ]);
    table.add_row(vec![
        "defaults.keep_alive_timeout",
        &cfg.defaults
            .keep_alive_timeout
            .map(|v| format!("{}s", v))
            .unwrap_or_else(|| "(unset)".into()),
    ]);
    table.add_row(vec![
        "defaults.gzip",
        if cfg.defaults.gzip { "true" } else { "false" },
    ]);
    table.add_row(vec![
        "defaults.ws",
        if cfg.defaults.ws { "true" } else { "false" },
    ]);
    table.add_row(vec!["defaults.ws_path", &cfg.defaults.ws_path]);
    table.add_row(vec![
        "defaults.redirect",
        if cfg.defaults.redirect {
            "true"
        } else {
            "false"
        },
    ]);
    table.add_row(vec![
        "defaults.certbot_args",
        &if cfg.defaults.certbot_args.is_empty() {
            "(none)".to_string()
        } else {
            cfg.defaults.certbot_args.join(" ")
        },
    ]);

    println!("{}", table);
}
