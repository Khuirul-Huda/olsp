//! Upstream target (`[scheme://]host:port` or `uds:///path`) validation.

use crate::core::model::{OlspError, Result, TargetAddr};
use std::net::IpAddr;

/// Ports OpenLiteSpeed itself listens on locally; proxying to them loops back into OLS.
const LOOPBACK_OLS_PORTS: [u16; 3] = [80, 443, 7080];

/// Which guards apply when validating an upstream target.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TargetPolicy {
    /// WebSocket proxying is requested (OLS cannot proxy WebSocket to https:// upstreams).
    pub ws_enabled: bool,
    /// Operator explicitly allowed proxying to OLS's own loopback ports (80/443/7080).
    pub allow_loopback_ols: bool,
}

/// Validate upstream target and enforce security/compatibility guards.
pub fn validate_target(raw: &str, policy: TargetPolicy) -> Result<(TargetAddr, Option<String>)> {
    let TargetPolicy {
        ws_enabled,
        allow_loopback_ols,
    } = policy;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OlspError::Validation("target cannot be empty".into()));
    }
    if trimmed.chars().any(|c| {
        c.is_whitespace() || c.is_control() || matches!(c, '{' | '}' | '#' | '"' | '\'' | ';')
    }) {
        return Err(OlspError::Validation(format!(
            "target '{}' contains illegal characters",
            trimmed
        )));
    }

    if let Some(rest) = trimmed.strip_prefix("uds://") {
        if !rest.starts_with('/') || rest.len() < 2 {
            return Err(OlspError::Validation(format!(
                "UDS target '{}' must specify an absolute path (e.g. uds:///run/app.sock)",
                trimmed
            )));
        }
        if rest.contains("..") {
            return Err(OlspError::Validation(format!(
                "UDS target '{}' cannot contain '..'",
                trimmed
            )));
        }
        return Ok((
            TargetAddr::Uds {
                path: rest.to_string(),
                raw: trimmed.to_string(),
            },
            None,
        ));
    }

    let (scheme, host_port) = if let Some(rest) = trimmed.strip_prefix("http://") {
        (Some("http".to_string()), rest)
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        (Some("https".to_string()), rest)
    } else if trimmed.contains("://") {
        return Err(OlspError::Validation(format!(
            "unsupported target scheme in '{}'; expected http://, https://, uds://, or host:port",
            trimmed
        )));
    } else {
        (None, trimmed)
    };

    if ws_enabled && scheme.as_deref() == Some("https") {
        return Err(OlspError::Validation(
            "--ws is not supported with https:// upstream targets (OpenLiteSpeed does not support wss:// upstream backends)".into(),
        ));
    }

    if host_port.contains('/') || host_port.contains('?') {
        return Err(OlspError::Validation(format!(
            "target '{}' must be host:port without URI path or query string",
            trimmed
        )));
    }

    let (host, port_str) = if let Some(after_bracket) = host_port.strip_prefix('[') {
        let close_idx = after_bracket.find(']').ok_or_else(|| {
            OlspError::Validation(format!("unclosed IPv6 bracket in target '{}'", trimmed))
        })?;
        let ipv6_host = &after_bracket[..close_idx];
        let remainder = &after_bracket[close_idx + 1..];
        let port_part = remainder.strip_prefix(':').ok_or_else(|| {
            OlspError::Validation(format!(
                "target '{}' must include an explicit :port (1..=65535)",
                trimmed
            ))
        })?;
        if ipv6_host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(OlspError::Validation(format!(
                "invalid IPv6 address '[{}]' in target '{}'",
                ipv6_host, trimmed
            )));
        }
        (format!("[{}]", ipv6_host), port_part)
    } else {
        let colon_idx = host_port.rfind(':').ok_or_else(|| {
            OlspError::Validation(format!(
                "target '{}' must include an explicit :port (1..=65535)",
                trimmed
            ))
        })?;
        let h = &host_port[..colon_idx];
        let p = &host_port[colon_idx + 1..];
        if h.is_empty() {
            return Err(OlspError::Validation(format!(
                "missing host in target '{}'",
                trimmed
            )));
        }
        validate_target_host(h)?;
        (h.to_ascii_lowercase(), p)
    };

    let port: u16 = port_str.parse::<u16>().map_err(|_| {
        OlspError::Validation(format!(
            "invalid port '{}' in target '{}' (must be 1..=65535)",
            port_str, trimmed
        ))
    })?;
    if port == 0 {
        return Err(OlspError::Validation(format!(
            "port 0 is not allowed in target '{}'",
            trimmed
        )));
    }

    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    let is_loopback = unbracketed.eq_ignore_ascii_case("localhost")
        || unbracketed
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);

    if is_loopback && LOOPBACK_OLS_PORTS.contains(&port) && !allow_loopback_ols {
        return Err(OlspError::Validation(format!(
            "refusing to proxy to loopback OLS port '{}' ({}); pass --allow-loopback-ols to override",
            port, trimmed
        )));
    }

    let warning = if unbracketed.eq_ignore_ascii_case("localhost") {
        Some(format!(
            "warning: target host 'localhost' may resolve to IPv6 '::1' and cause 503 errors if your app binds only to IPv4; consider using '127.0.0.1:{}' instead",
            port
        ))
    } else {
        None
    };

    let normalized_raw = match &scheme {
        Some(s) => format!("{}://{}:{}", s, host, port),
        None => format!("{}:{}", host, port),
    };

    Ok((
        TargetAddr::Tcp {
            scheme,
            host,
            port,
            raw: normalized_raw,
        },
        warning,
    ))
}

fn validate_target_host(host: &str) -> Result<()> {
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if host.len() > 253 {
        return Err(OlspError::Validation(format!(
            "target host '{}' exceeds 253 characters",
            host
        )));
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(OlspError::Validation(format!(
            "invalid target host '{}'",
            host
        )));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(OlspError::Validation(format!(
                "invalid target host '{}'",
                host
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(ws_enabled: bool, allow_loopback_ols: bool) -> TargetPolicy {
        TargetPolicy {
            ws_enabled,
            allow_loopback_ols,
        }
    }

    #[test]
    fn target_validation_and_guards() {
        let (t, w) = validate_target("127.0.0.1:3000", policy(true, false)).unwrap();
        assert_eq!(t.as_ols_address(), "127.0.0.1:3000");
        assert!(w.is_none());

        let (t, w) = validate_target("http://localhost:8080", policy(false, false)).unwrap();
        assert_eq!(t.as_ols_address(), "http://localhost:8080");
        assert!(w.is_some());

        let (t, _) = validate_target("uds:///run/app/gunicorn.sock", policy(true, false)).unwrap();
        assert_eq!(t.as_ols_address(), "uds:///run/app/gunicorn.sock");

        let (t, _) = validate_target("[::1]:9000", policy(false, false)).unwrap();
        assert_eq!(t.as_ols_address(), "[::1]:9000");

        assert!(validate_target("https://backend.local:8443", policy(true, false)).is_err());
        assert!(validate_target("https://backend.local:8443", policy(false, false)).is_ok());

        assert!(validate_target("127.0.0.1:80", policy(false, false)).is_err());
        assert!(validate_target("127.0.0.1:443", policy(false, false)).is_err());
        assert!(validate_target("localhost:7080", policy(false, false)).is_err());
        assert!(validate_target("[::1]:80", policy(false, false)).is_err());
        assert!(validate_target("127.0.0.1:80", policy(false, true)).is_ok());
    }
}
