use crate::core::model::ProxySpec;

/// Render the `virtualhost <domain> { ... }` block for `httpd_config.conf` (Section 3.1).
/// `enableScript 1` is REQUIRED in OLS for vhost-level proxy `extprocessor` handlers.
pub fn render_virtualhost_block(domain: &str, empty_docroot: &str) -> String {
    format!(
        "virtualhost {domain} {{\n\
         \x20 vhRoot                  {empty_docroot}\n\
         \x20 configFile              $SERVER_ROOT/conf/vhosts/{domain}/vhconf.conf\n\
         \x20 allowSymbolLink         1\n\
         \x20 enableScript            1\n\
         \x20 restrained              1\n\
         }}\n"
    )
}

/// Render a full native OpenLiteSpeed `vhconf.conf` with configurable proxy tuning directives.
/// vhconf.conf exactly as olsp 0.2.0 and earlier wrote it: the `websocket` block repeated
/// the full proxy target (`http://...`, `uds://...`), which OpenLiteSpeed cannot parse.
/// Used only to recognise those files as olsp-generated.
pub fn render_vhconf_legacy(spec: &ProxySpec) -> String {
    let current = render_vhconf(spec);
    if !spec.ws_enabled {
        return current;
    }
    let field = |value: &str| {
        format!(
            "websocket {} {{\n  address                 {}\n",
            spec.ws_path, value
        )
    };
    current.replace(
        &field(&spec.target.as_ols_websocket_address()),
        &field(spec.target.as_ols_address()),
    )
}

pub fn render_vhconf(spec: &ProxySpec) -> String {
    let ext_name = spec.extprocessor_name();
    let target = spec.target.as_ols_address();
    let acme_loc = format!(
        "{}/.well-known/acme-challenge/",
        spec.acme_webroot.trim_end_matches('/')
    );
    let gzip_flag = if spec.enable_gzip { 1 } else { 0 };
    let proxy_path = if spec.proxy_path.is_empty() {
        "/"
    } else {
        &spec.proxy_path
    };

    let mut out = String::new();
    out.push_str(&format!(
        "docRoot                   {}\n\
         enableGzip                {}\n\n\
         context /.well-known/acme-challenge/ {{\n\
         \x20 location                {}\n\
         \x20 allowBrowse             1\n\
         }}\n\n\
         extprocessor {} {{\n\
         \x20 type                    proxy\n\
         \x20 address                 {}\n\
         \x20 maxConns                {}\n\
         \x20 initTimeout             {}\n\
         \x20 retryTimeout            {}\n\
         \x20 respBuffer              {}\n",
        spec.empty_docroot,
        gzip_flag,
        acme_loc,
        ext_name,
        target,
        spec.max_conns,
        spec.timeout_secs,
        spec.retry_timeout,
        spec.resp_buffer,
    ));

    if let Some(ka) = spec.keep_alive_timeout {
        out.push_str(&format!("  pcKeepAliveTimeout      {}\n", ka));
    }

    out.push_str("}\n\n");

    out.push_str(&format!(
        "context {} {{\n\
         \x20 type                    proxy\n\
         \x20 handler                 {}\n\
         \x20 addDefaultCharset       off\n",
        proxy_path, ext_name
    ));

    if !spec.extra_headers.is_empty() {
        out.push_str("  extraHeaders            <<<END_headers\n");
        for h in &spec.extra_headers {
            out.push_str(&format!("    {}\n", h));
        }
        out.push_str("  END_headers\n");
    }

    out.push_str("}\n");

    if spec.ws_enabled {
        out.push_str(&format!(
            "\nwebsocket {} {{\n\
             \x20 address                 {}\n\
             }}\n",
            spec.ws_path,
            spec.target.as_ols_websocket_address()
        ));
    }

    if spec.ssl_enabled && spec.redirect_https {
        out.push_str(
            "\nrewrite {\n\
             \x20 enable                  1\n\
             \x20 autoLoadHtaccess        0\n\
             \x20 rules                   <<<END_rules\n\
             \x20   RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/\n\
             \x20   RewriteCond %{HTTPS} !=on\n\
             \x20   RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]\n\
             \x20 END_rules\n\
             }\n",
        );
    }

    if spec.ssl_enabled {
        let key_file = spec
            .ssl_key_file
            .clone()
            .unwrap_or_else(|| format!("/etc/letsencrypt/live/{}/privkey.pem", spec.domain));
        let cert_file = spec
            .ssl_cert_file
            .clone()
            .unwrap_or_else(|| format!("/etc/letsencrypt/live/{}/fullchain.pem", spec.domain));
        out.push_str(&format!(
            "\nvhssl {{\n\
             \x20 keyFile                 {}\n\
             \x20 certFile                {}\n\
             \x20 certChain               1\n\
             }}\n",
            key_file, cert_file
        ));
    }

    out
}

/// Render a default HTTP listener block (`*:80`) for `olsp init --create-listeners`.
pub fn render_http_listener(name: &str) -> String {
    format!(
        "listener {name} {{\n\
         \x20 address                 *:80\n\
         \x20 secure                  0\n\
         }}\n"
    )
}

/// Render a default HTTPS listener block (`*:443`) with fallback cert for `olsp init --create-listeners`.
pub fn render_https_listener(name: &str, key_path: &str, cert_path: &str) -> String {
    format!(
        "listener {name} {{\n\
         \x20 address                 *:443\n\
         \x20 secure                  1\n\
         \x20 keyFile                 {key_path}\n\
         \x20 certFile                {cert_path}\n\
         \x20 certChain               1\n\
         }}\n"
    )
}

/// Render the Certbot renewal deploy hook script.
pub fn render_renewal_hook(lswsctrl_path: &str) -> String {
    format!(
        "#!/bin/sh\n\
         # Installed by olsp — reloads OpenLiteSpeed after Let's Encrypt certificate renewal\n\
         set -eu\n\
         \"{lswsctrl_path}\" reload\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::target_validation::{validate_target, TargetPolicy};

    fn ws_spec(target: &str) -> ProxySpec {
        let policy = TargetPolicy {
            ws_enabled: true,
            allow_loopback_ols: false,
        };
        ProxySpec {
            domain: "app.example.com".into(),
            aliases: Vec::new(),
            target: validate_target(target, policy).unwrap().0,
            proxy_path: "/".into(),
            timeout_secs: 60,
            max_conns: 100,
            retry_timeout: 0,
            resp_buffer: 0,
            keep_alive_timeout: None,
            enable_gzip: true,
            extra_headers: Vec::new(),
            ws_enabled: true,
            ws_path: "/ws".into(),
            ssl_enabled: false,
            redirect_https: false,
            empty_docroot: "/var/www/olsp-empty".into(),
            acme_webroot: "/var/www/olsp-acme".into(),
            ssl_key_file: None,
            ssl_cert_file: None,
        }
    }

    fn websocket_address(vhconf: &str) -> &str {
        let block = &vhconf[vhconf.find("websocket /ws {").unwrap()..];
        let line = block.lines().nth(1).unwrap();
        line.trim().strip_prefix("address").unwrap().trim()
    }

    #[test]
    fn websocket_address_never_carries_a_scheme() {
        let cases = [
            ("127.0.0.1:3000", "127.0.0.1:3000"),
            ("http://127.0.0.1:3000", "127.0.0.1:3000"),
            ("[::1]:3000", "[::1]:3000"),
            ("uds:///run/app.sock", "/run/app.sock"),
        ];
        for (target, expected) in cases {
            assert_eq!(
                websocket_address(&render_vhconf(&ws_spec(target))),
                expected,
                "{target}"
            );
        }
    }

    #[test]
    fn legacy_rendering_repeats_the_full_target() {
        let spec = ws_spec("uds:///run/app.sock");
        assert_eq!(
            websocket_address(&render_vhconf_legacy(&spec)),
            "uds:///run/app.sock"
        );
    }
}
