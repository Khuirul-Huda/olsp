pub mod commands;
pub mod output;

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

/// OpenLiteSpeed Proxy (olsp) — 1-click CLI reverse proxy onboarding for OpenLiteSpeed
#[derive(Debug, Parser)]
#[command(name = "olsp", version, about, long_about = None)]
pub struct Cli {
    /// Override /usr/local/lsws
    #[arg(long, global = true, env = "OLSP_LSWS_ROOT")]
    pub lsws_root: Option<PathBuf>,

    /// Override port 80 listener name
    #[arg(long, global = true, env = "OLSP_HTTP_LISTENER")]
    pub http_listener: Option<String>,

    /// Override port 443 listener name
    #[arg(long, global = true, env = "OLSP_HTTPS_LISTENER")]
    pub https_listener: Option<String>,

    /// Output structured JSON to stdout
    #[arg(long, global = true)]
    pub json: bool,

    /// Print unified diff & planned commands without writing
    #[arg(long, global = true)]
    pub dry_run: bool,

    /// Print subprocess commands and debug details
    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// One-time server preparation and verification
    Init(InitArgs),

    /// Onboard a new reverse proxy virtual host
    Add(AddArgs),

    /// Remove a reverse proxy virtual host and listener mappings
    Rm(RmArgs),

    /// List managed reverse proxy virtual hosts
    Ls(LsArgs),

    /// Provision or promote Let's Encrypt SSL for an existing virtual host
    Ssl(SslArgs),

    /// Update proxy tuning, target, WebSocket, headers, or redirect flags on an existing proxy
    Update(UpdateArgs),

    /// Show parsed metadata, listener mappings, and certificate status for a vhost
    Show(ShowArgs),

    /// Run health checks across OpenLiteSpeed and all managed proxies
    Doctor,

    /// Validate OpenLiteSpeed configuration and trigger graceful reload
    Reload,

    /// View or modify persistent standard defaults in /etc/olsp/config.toml
    Config(ConfigArgs),
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Default Certbot email (saved to /etc/olsp/config.toml)
    #[arg(long)]
    pub email: Option<String>,

    /// Create HTTP (*:80) and HTTPS (*:443 with self-signed fallback cert) listeners if missing
    #[arg(long)]
    pub create_listeners: bool,
}

#[derive(Debug, Args)]
pub struct AddArgs {
    /// Primary FQDN (e.g., api.example.com)
    pub domain: String,

    /// Upstream target: [http://|https://]host:port or uds:///path
    pub target: String,

    /// Additional domain alias (repeatable, e.g., www.example.com)
    #[arg(long = "alias")]
    pub aliases: Vec<String>,

    /// Issue Let's Encrypt cert via Certbot and map HTTPS
    #[arg(long)]
    pub ssl: bool,

    /// Use Let's Encrypt staging server (--test-cert)
    #[arg(long)]
    pub staging: bool,

    /// Enable WebSocket proxy (rejected if target is https://)
    #[arg(long)]
    pub ws: bool,

    /// Disable WebSocket proxy (overrides default if ws=true in config.toml)
    #[arg(long, conflicts_with = "ws")]
    pub no_ws: bool,

    /// WebSocket URI path (defaults to config.toml or "/")
    #[arg(long)]
    pub ws_path: Option<String>,

    /// Proxy context URI mount path (defaults to config.toml or "/")
    #[arg(long = "path")]
    pub proxy_path: Option<String>,

    /// Upstream initTimeout in seconds (defaults to config.toml or 60)
    #[arg(long)]
    pub timeout: Option<u32>,

    /// Upstream maxConns in extprocessor (defaults to config.toml or 100)
    #[arg(long)]
    pub max_conns: Option<u32>,

    /// Upstream retryTimeout in seconds (defaults to config.toml or 0)
    #[arg(long)]
    pub retry_timeout: Option<u32>,

    /// Upstream respBuffer mode: 0=off/stream, 1=on, 2=headers-only (defaults to config.toml or 0)
    #[arg(long)]
    pub resp_buffer: Option<u8>,

    /// Persistent connection keep-alive timeout in seconds (pcKeepAliveTimeout)
    #[arg(long)]
    pub keep_alive_timeout: Option<u32>,

    /// Disable gzip compression (enableGzip 0)
    #[arg(long)]
    pub no_gzip: bool,

    /// Extra response/request header directive inside proxy context (repeatable, e.g. "set X-Frame-Options SAMEORIGIN")
    #[arg(long = "header")]
    pub headers: Vec<String>,

    /// Keep HTTP active without 301 redirect to HTTPS
    #[arg(long)]
    pub no_redirect: bool,

    /// Override Certbot email for this command
    #[arg(long)]
    pub email: Option<String>,

    /// Additional argument passed verbatim to Certbot (repeatable, e.g. --certbot-arg=--key-type --certbot-arg=ecdsa)
    #[arg(long = "certbot-arg", allow_hyphen_values = true)]
    pub certbot_args: Vec<String>,

    /// Override safety block for targets on loopback ports 80/443/7080
    #[arg(long)]
    pub allow_loopback_ols: bool,

    /// Overwrite if proxy vhost already exists
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct RmArgs {
    /// Primary domain / virtualhost name to remove
    pub domain: String,

    /// Run `certbot delete --non-interactive --cert-name <DOMAIN>` after OLS reload succeeds
    #[arg(long)]
    pub purge_ssl: bool,

    /// Allow removing non-proxy virtualhosts
    #[arg(long)]
    pub force: bool,

    /// Skip confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct LsArgs {
    /// Include non-proxy (PHP/static) virtualhosts
    #[arg(long)]
    pub all: bool,
}

#[derive(Debug, Args)]
pub struct SslArgs {
    /// Primary domain / virtualhost name
    pub domain: String,

    /// Use Let's Encrypt staging server (--test-cert)
    #[arg(long)]
    pub staging: bool,

    /// Pass --force-renewal to Certbot
    #[arg(long)]
    pub force_renew: bool,

    /// Attach SSL without HTTP -> HTTPS 301 redirect rule
    #[arg(long)]
    pub no_redirect: bool,

    /// Override Certbot email
    #[arg(long)]
    pub email: Option<String>,

    /// Additional argument passed verbatim to Certbot (repeatable, e.g. --certbot-arg=--dns-cloudflare)
    #[arg(long = "certbot-arg", allow_hyphen_values = true)]
    pub certbot_args: Vec<String>,

    /// Regenerate vhconf.conf even if it was edited outside olsp (discards those edits)
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Primary domain / virtualhost name
    pub domain: String,

    /// Change upstream target address
    #[arg(long)]
    pub target: Option<String>,

    /// Change proxy context URI mount path
    #[arg(long = "path")]
    pub proxy_path: Option<String>,

    /// Update initTimeout in seconds
    #[arg(long)]
    pub timeout: Option<u32>,

    /// Update maxConns
    #[arg(long)]
    pub max_conns: Option<u32>,

    /// Update retryTimeout in seconds
    #[arg(long)]
    pub retry_timeout: Option<u32>,

    /// Update respBuffer (0=off, 1=on, 2=headers-only)
    #[arg(long)]
    pub resp_buffer: Option<u8>,

    /// Update pcKeepAliveTimeout in seconds
    #[arg(long)]
    pub keep_alive_timeout: Option<u32>,

    /// Clear pcKeepAliveTimeout directive
    #[arg(long, conflicts_with = "keep_alive_timeout")]
    pub clear_keep_alive_timeout: bool,

    /// Enable or disable gzip compression
    #[arg(long)]
    pub gzip: Option<bool>,

    /// Replace extraHeaders list inside proxy context (repeatable)
    #[arg(long = "header")]
    pub headers: Vec<String>,

    /// Clear all extraHeaders from proxy context
    #[arg(long, conflicts_with = "headers")]
    pub clear_headers: bool,

    /// Enable or disable WebSocket block
    #[arg(long)]
    pub ws: Option<bool>,

    /// Update WebSocket URI path
    #[arg(long)]
    pub ws_path: Option<String>,

    /// Enable or disable HTTP -> HTTPS redirect
    #[arg(long)]
    pub redirect: Option<bool>,

    /// Override safety block for targets on loopback ports 80/443/7080
    #[arg(long)]
    pub allow_loopback_ols: bool,

    /// Regenerate vhconf.conf even if it was edited outside olsp (discards those edits)
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct ShowArgs {
    /// Primary domain / virtualhost name
    pub domain: String,

    /// Print raw vhconf.conf
    #[arg(long)]
    pub raw: bool,
}

#[derive(Debug, Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub action: ConfigAction,
}

#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Show current persistent configuration and standard proxy defaults
    Show,

    /// Update persistent default settings in /etc/olsp/config.toml
    Set(ConfigSetArgs),

    /// Reset [defaults] back to built-in standard values
    Reset,
}

#[derive(Debug, Args)]
pub struct ConfigSetArgs {
    /// Default Certbot email address
    #[arg(long)]
    pub email: Option<String>,

    /// Default HTTP listener name
    #[arg(long)]
    pub http_listener: Option<String>,

    /// Default HTTPS listener name
    #[arg(long)]
    pub https_listener: Option<String>,

    /// Default initTimeout in seconds
    #[arg(long)]
    pub timeout: Option<u32>,

    /// Default maxConns
    #[arg(long)]
    pub max_conns: Option<u32>,

    /// Default retryTimeout in seconds
    #[arg(long)]
    pub retry_timeout: Option<u32>,

    /// Default respBuffer (0=off, 1=on, 2=headers-only)
    #[arg(long)]
    pub resp_buffer: Option<u8>,

    /// Default pcKeepAliveTimeout in seconds
    #[arg(long)]
    pub keep_alive_timeout: Option<u32>,

    /// Clear default pcKeepAliveTimeout
    #[arg(long, conflicts_with = "keep_alive_timeout")]
    pub clear_keep_alive_timeout: bool,

    /// Default enableGzip (true/false)
    #[arg(long)]
    pub gzip: Option<bool>,

    /// Default WebSocket enabled (true/false)
    #[arg(long)]
    pub ws: Option<bool>,

    /// Default WebSocket URI path
    #[arg(long)]
    pub ws_path: Option<String>,

    /// Default proxy context URI mount path
    #[arg(long = "path")]
    pub proxy_path: Option<String>,

    /// Default HTTP -> HTTPS 301 redirect (true/false)
    #[arg(long)]
    pub redirect: Option<bool>,

    /// Default extra Certbot arguments (repeatable, replaces saved list)
    #[arg(long = "certbot-arg", allow_hyphen_values = true)]
    pub certbot_args: Vec<String>,

    /// Clear default extra Certbot arguments
    #[arg(long, conflicts_with = "certbot_args")]
    pub clear_certbot_args: bool,
}
