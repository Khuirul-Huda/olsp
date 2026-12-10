use crate::core::model::{OlspError, Result};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

pub use crate::core::target_validation::{validate_target, TargetPolicy};

/// Validate and canonicalize an FQDN (lowercase).
pub fn validate_domain(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OlspError::Validation("domain cannot be empty".into()));
    }
    if trimmed.len() > 253 {
        return Err(OlspError::Validation(format!(
            "domain '{}' exceeds maximum FQDN length of 253 characters",
            trimmed
        )));
    }
    if trimmed.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '/' | '\\' | '"' | '\'' | '{' | '}' | '#' | ';' | '*')
    }) {
        return Err(OlspError::Validation(format!(
            "domain '{}' contains illegal characters",
            trimmed
        )));
    }
    if trimmed.contains("..") || trimmed.starts_with('.') || trimmed.ends_with('.') {
        return Err(OlspError::Validation(format!(
            "domain '{}' has invalid dot placement",
            trimmed
        )));
    }

    let canonical = trimmed.to_ascii_lowercase();
    let labels: Vec<&str> = canonical.split('.').collect();
    if labels.len() < 2 {
        return Err(OlspError::Validation(format!(
            "domain '{}' must be a valid FQDN with at least two labels (e.g. api.example.com)",
            trimmed
        )));
    }

    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(OlspError::Validation(format!(
                "domain '{}' has label '{}' with invalid length (must be 1..=63)",
                trimmed, label
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(OlspError::Validation(format!(
                "domain '{}' has label '{}' starting or ending with '-'",
                trimmed, label
            )));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(OlspError::Validation(format!(
                "domain '{}' contains non-LDH characters in label '{}'",
                trimmed, label
            )));
        }
    }

    if let Some(tld) = labels.last() {
        if tld.bytes().all(|b| b.is_ascii_digit()) {
            return Err(OlspError::Validation(format!(
                "domain '{}' cannot have an all-numeric TLD '{}'",
                trimmed, tld
            )));
        }
    }

    Ok(canonical)
}

/// Validate primary domain and aliases, returning canonicalized deduplicated aliases.
pub fn validate_aliases(primary_domain: &str, raw_aliases: &[String]) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    seen.insert(primary_domain.to_string());
    let mut out = Vec::with_capacity(raw_aliases.len());

    for raw in raw_aliases {
        let alias = validate_domain(raw)?;
        if !seen.insert(alias.clone()) {
            return Err(OlspError::Validation(format!(
                "duplicate domain/alias '{}'",
                alias
            )));
        }
        out.push(alias);
    }
    Ok(out)
}

/// Validate WebSocket URI path (must start with `/`, no whitespace, braces, `#`, or quotes).
pub fn validate_ws_path(path: &str) -> Result<String> {
    validate_uri_path(path, "WebSocket")
}

/// Validate proxy context URI path (e.g., `/`, `/api`, `/v1/`).
pub fn validate_proxy_path(path: &str) -> Result<String> {
    validate_uri_path(path, "proxy")
}

fn validate_uri_path(path: &str, kind: &str) -> Result<String> {
    if !path.starts_with('/') {
        return Err(OlspError::Validation(format!(
            "{} path '{}' must start with '/'",
            kind, path
        )));
    }
    if path.chars().any(|c| {
        c.is_whitespace() || c.is_control() || matches!(c, '{' | '}' | '#' | '"' | '\'' | ';')
    }) {
        return Err(OlspError::Validation(format!(
            "{} path '{}' contains illegal characters",
            kind, path
        )));
    }
    Ok(path.to_string())
}

/// Validate `respBuffer` value (OpenLiteSpeed accepts 0 = off/stream, 1 = on, 2 = headers only).
pub fn validate_resp_buffer(val: u8) -> Result<u8> {
    if val <= 2 {
        Ok(val)
    } else {
        Err(OlspError::Validation(format!(
            "invalid --resp-buffer '{}' (must be 0 = off, 1 = on, or 2 = headers only)",
            val
        )))
    }
}

/// Validate an OLS `extraHeaders` directive line (e.g. `set X-Frame-Options SAMEORIGIN` or `X-Custom: val`).
/// Rejects newlines, control chars, or heredoc terminator injection (`END_headers`).
pub fn validate_header_line(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OlspError::Validation("header line cannot be empty".into()));
    }
    if trimmed
        .chars()
        .any(|c| c == '\n' || c == '\r' || c.is_control())
    {
        return Err(OlspError::Validation(format!(
            "header '{}' cannot contain control characters or newlines",
            trimmed
        )));
    }
    if trimmed.contains("END_headers") {
        return Err(OlspError::Validation(
            "header line cannot contain 'END_headers'".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate extra Certbot CLI arguments (no empty strings or NUL/newline chars).
pub fn validate_certbot_args(args: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        if arg.is_empty() {
            return Err(OlspError::Validation(
                "--certbot-arg cannot be empty".into(),
            ));
        }
        if arg.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
            return Err(OlspError::Validation(format!(
                "--certbot-arg '{}' contains illegal control characters",
                arg
            )));
        }
        out.push(arg.clone());
    }
    Ok(out)
}

/// Validate email address lightly for Certbot
pub fn validate_email(email: &str) -> Result<String> {
    let trimmed = email.trim();
    if trimmed.is_empty()
        || !trimmed.contains('@')
        || trimmed.starts_with('@')
        || trimmed.ends_with('@')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(OlspError::Validation(format!(
            "invalid email address '{}'",
            email
        )));
    }
    Ok(trimmed.to_string())
}

/// Symlink containment check:
/// Verify `<vhosts_dir>/<domain>` resolves strictly inside `<vhosts_dir>` without traversing symlinks.
pub fn verify_vhost_containment(vhosts_dir: &Path, domain: &str) -> Result<PathBuf> {
    let domain_path = Path::new(domain);
    let mut comps = domain_path.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => {
            return Err(OlspError::Validation(format!(
                "unsafe vhost directory name '{}'",
                domain
            )));
        }
    }

    if let Ok(meta) = std::fs::symlink_metadata(vhosts_dir) {
        if meta.file_type().is_symlink() {
            return Err(OlspError::Validation(format!(
                "vhosts directory '{}' is a symlink; refusing to write",
                vhosts_dir.display()
            )));
        }
    }

    let candidate = vhosts_dir.join(domain);

    if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
        if meta.file_type().is_symlink() {
            return Err(OlspError::Validation(format!(
                "vhost path '{}' is a symlink; refusing symlink traversal",
                candidate.display()
            )));
        }
        let canon_base = std::fs::canonicalize(vhosts_dir)?;
        let canon_target = std::fs::canonicalize(&candidate)?;
        if !canon_target.starts_with(&canon_base) || canon_target == canon_base {
            return Err(OlspError::Validation(format!(
                "vhost path '{}' escapes vhosts directory '{}'",
                candidate.display(),
                vhosts_dir.display()
            )));
        }
    }

    let vhconf = candidate.join("vhconf.conf");
    if let Ok(meta) = std::fs::symlink_metadata(&vhconf) {
        if meta.file_type().is_symlink() {
            return Err(OlspError::Validation(format!(
                "vhconf file '{}' is a symlink; refusing symlink traversal",
                vhconf.display()
            )));
        }
    }

    Ok(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_domains_canonicalize() {
        assert_eq!(
            validate_domain("API.Example.COM").unwrap(),
            "api.example.com"
        );
        assert_eq!(validate_domain("a-1.b-2.co.id").unwrap(), "a-1.b-2.co.id");
    }

    #[test]
    fn invalid_domains_rejected() {
        for bad in [
            "",
            "localhost",
            "../etc/passwd",
            "bad/domain.com",
            "bad\\domain.com",
            "bad..domain.com",
            "-lead.example.com",
            "trail-.example.com",
            "has space.com",
            "brace{}.com",
            "quote\".com",
            "123.456",
            "*.example.com",
        ] {
            assert!(
                validate_domain(bad).is_err(),
                "expected '{}' to be rejected",
                bad
            );
        }
    }

    #[test]
    fn validates_new_proxy_and_certbot_guards() {
        assert_eq!(validate_resp_buffer(0).unwrap(), 0);
        assert_eq!(validate_resp_buffer(2).unwrap(), 2);
        assert!(validate_resp_buffer(3).is_err());

        assert_eq!(
            validate_header_line("set X-Frame-Options SAMEORIGIN").unwrap(),
            "set X-Frame-Options SAMEORIGIN"
        );
        assert!(validate_header_line("bad\nEND_headers").is_err());
        assert!(validate_certbot_args(&["--key-type".into(), "ecdsa".into()]).is_ok());
        assert!(validate_certbot_args(&["".into()]).is_err());
    }
}
