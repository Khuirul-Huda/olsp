use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;
use thiserror::Error;

/// Standard OLSP exit codes (Section 5.3)
pub const EXIT_OK: i32 = 0;
pub const EXIT_GENERAL: i32 = 1;
pub const EXIT_VALIDATION: i32 = 2;
pub const EXIT_PERMISSION: i32 = 3;
pub const EXIT_OLS_CONFIG_FAILED: i32 = 4;
pub const EXIT_CERTBOT_FAILED: i32 = 5;

#[derive(Debug, Error)]
pub enum OlspError {
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("domain collision: {0}")]
    DomainCollision(String),

    #[error("OLS config test (openlitespeed -t) failed; changes rolled back:\n{0}")]
    OlsConfigFailed(String),

    #[error("Certbot SSL issuance failed: {0}")]
    CertbotFailed(String),

    #[error("{0}")]
    General(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl OlspError {
    pub fn exit_code(&self) -> i32 {
        match self {
            OlspError::PermissionDenied(_) => EXIT_PERMISSION,
            OlspError::Validation(_) | OlspError::DomainCollision(_) => EXIT_VALIDATION,
            OlspError::OlsConfigFailed(_) => EXIT_OLS_CONFIG_FAILED,
            OlspError::CertbotFailed(_) => EXIT_CERTBOT_FAILED,
            OlspError::General(_) | OlspError::Io(_) => EXIT_GENERAL,
        }
    }
}

pub type Result<T> = std::result::Result<T, OlspError>;

/// Resolved runtime paths (defaults match Section 3, overridable via flags/env)
#[derive(Debug, Clone)]
pub struct RuntimePaths {
    pub lsws_root: PathBuf,
    pub main_config: PathBuf,
    pub vhosts_dir: PathBuf,
    pub fallback_key: PathBuf,
    pub fallback_crt: PathBuf,
    pub empty_docroot: PathBuf,
    pub acme_webroot: PathBuf,
    pub lock_file: PathBuf,
    pub backup_dir: PathBuf,
    pub cli_config: PathBuf,
    pub ols_bin: PathBuf,
    pub lswsctrl_bin: PathBuf,
    pub certbot_bin: PathBuf,
    pub renewal_hook: PathBuf,
    pub letsencrypt_live_dir: PathBuf,
    pub http_listener_override: Option<String>,
    pub https_listener_override: Option<String>,
    pub dry_run: bool,
    pub json: bool,
    pub verbose: bool,
    pub custom_lsws_root: bool,
}

impl RuntimePaths {
    pub fn from_flags(
        lsws_root: PathBuf,
        custom_lsws_root: bool,
        http_listener_override: Option<String>,
        https_listener_override: Option<String>,
        dry_run: bool,
        json: bool,
        verbose: bool,
    ) -> Self {
        let env_path = |key: &str, default: &str| -> PathBuf {
            std::env::var_os(key)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(default))
        };

        let main_config = lsws_root.join("conf/httpd_config.conf");
        let vhosts_dir = lsws_root.join("conf/vhosts");
        let fallback_key = lsws_root.join("conf/olsp-fallback.key");
        let fallback_crt = lsws_root.join("conf/olsp-fallback.crt");
        let ols_bin = lsws_root.join("bin/openlitespeed");
        let lswsctrl_bin = lsws_root.join("bin/lswsctrl");

        Self {
            lsws_root,
            main_config,
            vhosts_dir,
            fallback_key,
            fallback_crt,
            empty_docroot: env_path("OLSP_EMPTY_DOCROOT", "/var/www/olsp-empty"),
            acme_webroot: env_path("OLSP_ACME_WEBROOT", "/var/www/olsp-acme"),
            lock_file: env_path("OLSP_LOCK_FILE", "/run/olsp.lock"),
            backup_dir: env_path("OLSP_BACKUP_DIR", "/var/backups/olsp"),
            cli_config: env_path("OLSP_CONFIG_PATH", "/etc/olsp/config.toml"),
            ols_bin,
            lswsctrl_bin,
            certbot_bin: env_path("OLSP_CERTBOT_BIN", "/usr/bin/certbot"),
            renewal_hook: env_path(
                "OLSP_RENEWAL_HOOK",
                "/etc/letsencrypt/renewal-hooks/deploy/olsp-reload.sh",
            ),
            letsencrypt_live_dir: env_path("OLSP_LETSENCRYPT_LIVE_DIR", "/etc/letsencrypt/live"),
            http_listener_override,
            https_listener_override,
            dry_run,
            json,
            verbose,
            custom_lsws_root,
        }
    }

    pub fn vhost_dir(&self, domain: &str) -> PathBuf {
        self.vhosts_dir.join(domain)
    }

    pub fn vhconf_path(&self, domain: &str) -> PathBuf {
        self.vhost_dir(domain).join("vhconf.conf")
    }

    pub fn cert_privkey_path(&self, domain: &str) -> PathBuf {
        self.letsencrypt_live_dir.join(domain).join("privkey.pem")
    }

    pub fn cert_fullchain_path(&self, domain: &str) -> PathBuf {
        self.letsencrypt_live_dir.join(domain).join("fullchain.pem")
    }
}

/// Standard default proxy & Certbot settings stored under `[defaults]` in `/etc/olsp/config.toml`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyDefaults {
    pub timeout: u32,
    pub max_conns: u32,
    pub retry_timeout: u32,
    pub resp_buffer: u8,
    pub keep_alive_timeout: Option<u32>,
    pub gzip: bool,
    pub ws: bool,
    pub ws_path: String,
    pub redirect: bool,
    pub proxy_path: String,
    pub certbot_args: Vec<String>,
}

impl Default for ProxyDefaults {
    fn default() -> Self {
        Self {
            timeout: 60,
            max_conns: 100,
            retry_timeout: 0,
            resp_buffer: 0,
            keep_alive_timeout: None,
            gzip: true,
            ws: false,
            ws_path: "/".to_string(),
            redirect: true,
            proxy_path: "/".to_string(),
            certbot_args: Vec::new(),
        }
    }
}

/// Persistent CLI config stored at `/etc/olsp/config.toml`
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OlspConfig {
    pub default_email: Option<String>,
    pub http_listener: Option<String>,
    pub https_listener: Option<String>,
    pub defaults: ProxyDefaults,
}

/// Validated upstream proxy target
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum TargetAddr {
    Tcp {
        scheme: Option<String>,
        host: String,
        port: u16,
        /// Exact string written into OLS `address` directive
        raw: String,
    },
    Uds {
        path: String,
        /// Exact string written into OLS `address` directive (`uds:///...`)
        raw: String,
    },
}

impl TargetAddr {
    pub fn as_ols_address(&self) -> &str {
        match self {
            TargetAddr::Tcp { raw, .. } => raw,
            TargetAddr::Uds { raw, .. } => raw,
        }
    }

    /// Address for an OLS `websocket` block. OpenLiteSpeed parses it with
    /// `GSockAddr::parseAddr`, which only accepts `host:port`, `[v6]:port` or an absolute
    /// UDS path (plus `wss://` since 1.8); a scheme prefix such as `http://` or `uds://`
    /// makes the WebSocket handshake fail at runtime.
    pub fn as_ols_websocket_address(&self) -> String {
        match self {
            TargetAddr::Tcp { host, port, .. } => format!("{}:{}", host, port),
            TargetAddr::Uds { path, .. } => path.clone(),
        }
    }

    pub fn is_https(&self) -> bool {
        matches!(
            self,
            TargetAddr::Tcp {
                scheme: Some(s),
                ..
            } if s.eq_ignore_ascii_case("https")
        )
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_ols_address())
    }
}

/// Specification for rendering a proxy virtual host
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxySpec {
    pub domain: String,
    pub aliases: Vec<String>,
    pub target: TargetAddr,
    pub proxy_path: String,
    pub timeout_secs: u32,
    pub max_conns: u32,
    pub retry_timeout: u32,
    pub resp_buffer: u8,
    pub keep_alive_timeout: Option<u32>,
    pub enable_gzip: bool,
    pub extra_headers: Vec<String>,
    pub ws_enabled: bool,
    pub ws_path: String,
    pub ssl_enabled: bool,
    pub redirect_https: bool,
    pub empty_docroot: String,
    pub acme_webroot: String,
    pub ssl_key_file: Option<String>,
    pub ssl_cert_file: Option<String>,
}

impl ProxySpec {
    pub fn extprocessor_name(&self) -> String {
        domain_to_extprocessor_name(&self.domain)
    }

    pub fn all_domains(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(1 + self.aliases.len());
        out.push(self.domain.clone());
        out.extend(self.aliases.iter().cloned());
        out
    }
}

/// Convert domain like `api.example.com` -> `proxy_api_example_com`
pub fn domain_to_extprocessor_name(domain: &str) -> String {
    let mut slug = String::with_capacity(domain.len() + 6);
    slug.push_str("proxy_");
    for ch in domain.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else {
            slug.push('_');
        }
    }
    slug
}

/// Parsed virtual host metadata for `olsp ls` and `olsp show`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VhostInfo {
    pub name: String,
    pub config_file: String,
    pub is_proxy: bool,
    pub aliases: Vec<String>,
    pub target: Option<String>,
    pub proxy_path: Option<String>,
    pub timeout_secs: Option<u32>,
    pub max_conns: Option<u32>,
    pub retry_timeout: Option<u32>,
    pub resp_buffer: Option<u8>,
    pub keep_alive_timeout: Option<u32>,
    pub enable_gzip: Option<bool>,
    pub extra_headers: Vec<String>,
    pub ssl_enabled: bool,
    pub ssl_cert_path: Option<String>,
    pub ssl_days_remaining: Option<i64>,
    pub redirect_https: bool,
    pub ws_enabled: bool,
    pub ws_path: Option<String>,
    pub listeners: Vec<String>,
}

/// Single check item inside `olsp doctor`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub category: String,
    pub name: String,
    pub status: CheckStatus,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
    Info,
}

impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckStatus::Ok => f.write_str("OK"),
            CheckStatus::Warn => f.write_str("WARN"),
            CheckStatus::Fail => f.write_str("FAIL"),
            CheckStatus::Info => f.write_str("INFO"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub checks: Vec<DoctorCheck>,
}

/// Planned file change for `--dry-run` unified diff display
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedDiff {
    pub path: String,
    pub old_content: String,
    pub new_content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunPlan {
    pub action: String,
    pub diffs: Vec<PlannedDiff>,
    pub commands: Vec<String>,
}
