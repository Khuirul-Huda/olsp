use olsp::core::config_parser::ConfigDoc;
use olsp::core::fs_ops::{atomic_write_file, WriteAttrs};
use olsp::core::model::{domain_to_extprocessor_name, ProxySpec, TargetAddr};
use olsp::core::templates::{render_vhconf, render_virtualhost_block};
use olsp::core::validation::{validate_target, verify_vhost_containment, TargetPolicy};
use olsp::core::vhconf::parse_vhconf;
use std::os::unix::fs::symlink;

const FIXTURE_HTTPD: &str = include_str!("fixtures/httpd_config.conf");
const FIXTURE_VHCONF: &str = include_str!("fixtures/vhconf_proxy.conf");

#[test]
fn round_trip_byte_for_byte_preservation() {
    let doc = ConfigDoc::parse(FIXTURE_HTTPD);
    assert_eq!(doc.to_string_preserving(), FIXTURE_HTTPD);
}

#[test]
fn detects_listeners_and_case_insensitive_vhosts_across_heredocs() {
    let doc = ConfigDoc::parse(FIXTURE_HTTPD);
    let (http, https) = doc.detect_listeners();
    assert_eq!(http.as_deref(), Some("HTTP"));
    assert_eq!(https.as_deref(), Some("HTTPS"));

    let vhosts = doc.list_virtualhosts();
    let names: Vec<&str> = vhosts.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(names, vec!["Example", "existing.example.com"]);
    assert_eq!(doc.use_ip_in_proxy_header().as_deref(), Some("1"));
}

#[test]
fn detects_domain_collisions_case_insensitively() {
    let doc = ConfigDoc::parse(FIXTURE_HTTPD);
    let collisions = doc.find_domain_collisions(
        "HTTP",
        &["WWW.EXISTING.EXAMPLE.COM".into(), "new.example.com".into()],
        None,
    );
    assert_eq!(collisions.len(), 1);
    assert_eq!(collisions[0].domain, "www.existing.example.com");
    assert_eq!(collisions[0].existing_vhost, "existing.example.com");

    let no_collisions = doc.find_domain_collisions(
        "HTTP",
        &["www.existing.example.com".into()],
        Some("existing.example.com"),
    );
    assert!(no_collisions.is_empty());
}

#[test]
fn upsert_and_remove_virtualhost_preserves_untouched_lines() {
    let mut doc = ConfigDoc::parse(FIXTURE_HTTPD);
    let block = render_virtualhost_block("api.example.com", "/var/www/olsp-empty");
    doc.upsert_virtualhost("api.example.com", &block);
    doc.add_listener_map(
        "HTTP",
        "api.example.com",
        &["api.example.com".into(), "www.api.example.com".into()],
    )
    .unwrap();

    let mutated = doc.to_string_preserving();
    assert!(mutated.contains("RewriteCond %{HTTP_HOST} ^{bad_brace_test}$"));
    assert!(mutated.contains("virtualhost api.example.com {"));
    assert!(mutated
        .contains("map                     api.example.com api.example.com, www.api.example.com"));

    assert!(doc.remove_listener_map("HTTP", "api.example.com"));
    assert!(doc.remove_virtualhost("api.example.com"));
    assert_eq!(doc.to_string_preserving(), FIXTURE_HTTPD);
}

#[test]
fn parses_camelcase_vhconf_with_heredoc_braces() {
    let parsed = parse_vhconf(FIXTURE_VHCONF);
    assert!(parsed.is_proxy);
    assert_eq!(
        parsed.proxy_extprocessor_name.as_deref(),
        Some("proxy_existing_example_com")
    );
    assert_eq!(parsed.target.as_deref(), Some("127.0.0.1:4000"));
    assert_eq!(parsed.max_conns, Some(100));
    assert_eq!(parsed.init_timeout, Some(90));
    assert_eq!(parsed.retry_timeout, Some(0));
    assert_eq!(parsed.resp_buffer, Some(0));
    assert_eq!(parsed.enable_gzip, Some(true));
    assert!(parsed.ws_enabled);
    assert_eq!(parsed.ws_path.as_deref(), Some("/ws"));
    assert!(parsed.ssl_enabled);
    assert!(parsed.redirect_https);
}

#[test]
fn template_render_round_trips_extended_proxy_tuning() {
    let spec = ProxySpec {
        domain: "app.example.org".into(),
        aliases: vec!["www.app.example.org".into()],
        target: TargetAddr::Tcp {
            scheme: None,
            host: "127.0.0.1".into(),
            port: 8080,
            raw: "127.0.0.1:8080".into(),
        },
        proxy_path: "/api".into(),
        timeout_secs: 120,
        max_conns: 250,
        retry_timeout: 5,
        resp_buffer: 2,
        keep_alive_timeout: Some(45),
        enable_gzip: false,
        extra_headers: vec![
            "set X-Frame-Options SAMEORIGIN".into(),
            "set X-Powered-By olsp".into(),
        ],
        ws_enabled: true,
        ws_path: "/socket.io".into(),
        ssl_enabled: true,
        redirect_https: true,
        empty_docroot: "/var/www/olsp-empty".into(),
        acme_webroot: "/var/www/olsp-acme".into(),
        ssl_key_file: Some("/etc/letsencrypt/live/app.example.org/privkey.pem".into()),
        ssl_cert_file: Some("/etc/letsencrypt/live/app.example.org/fullchain.pem".into()),
    };

    assert_eq!(
        domain_to_extprocessor_name(&spec.domain),
        "proxy_app_example_org"
    );

    let rendered = render_vhconf(&spec);
    let parsed = parse_vhconf(&rendered);
    assert!(parsed.is_proxy);
    assert_eq!(parsed.target.as_deref(), Some("127.0.0.1:8080"));
    assert_eq!(parsed.proxy_path.as_deref(), Some("/api"));
    assert_eq!(parsed.max_conns, Some(250));
    assert_eq!(parsed.init_timeout, Some(120));
    assert_eq!(parsed.retry_timeout, Some(5));
    assert_eq!(parsed.resp_buffer, Some(2));
    assert_eq!(parsed.keep_alive_timeout, Some(45));
    assert_eq!(parsed.enable_gzip, Some(false));
    assert_eq!(
        parsed.extra_headers,
        vec![
            "set X-Frame-Options SAMEORIGIN".to_string(),
            "set X-Powered-By olsp".to_string()
        ]
    );
    assert!(parsed.ws_enabled);
    assert_eq!(parsed.ws_path.as_deref(), Some("/socket.io"));
    assert!(parsed.ssl_enabled);
    assert!(parsed.redirect_https);
}

#[test]
fn rejects_symlink_escape_in_vhosts_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let vhosts = tmp.path().join("vhosts");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&vhosts).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    symlink(&outside, vhosts.join("evil.example.com")).unwrap();
    assert!(verify_vhost_containment(&vhosts, "evil.example.com").is_err());
    assert!(verify_vhost_containment(&vhosts, "safe.example.com").is_ok());
}

#[test]
fn atomic_write_leaves_no_temp_files() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("vhconf.conf");
    atomic_write_file(
        &target,
        b"docRoot /var/www/olsp-empty\n",
        WriteAttrs::public_file(),
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "docRoot /var/www/olsp-empty\n"
    );
    let entries: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(entries, vec!["vhconf.conf"]);
}

#[test]
fn rejects_wss_and_loopback_ols_ports() {
    assert!(validate_target(
        "https://10.0.0.5:8443",
        TargetPolicy {
            ws_enabled: true,
            allow_loopback_ols: false
        }
    )
    .is_err());
    assert!(validate_target(
        "127.0.0.1:7080",
        TargetPolicy {
            ws_enabled: false,
            allow_loopback_ols: false
        }
    )
    .is_err());
    assert!(validate_target(
        "127.0.0.1:7080",
        TargetPolicy {
            ws_enabled: false,
            allow_loopback_ols: true
        }
    )
    .is_ok());
}

/// Grammar facts taken from OpenLiteSpeed's `src/main/plainconf.cpp` and confirmed on
/// OLS 1.9.5 (an inline comment after `{` makes OLS drop the whole listener).
mod ols_grammar {
    use olsp::core::config_parser::ConfigDoc;

    #[test]
    fn brace_must_end_the_line_to_open_a_block() {
        let doc = ConfigDoc::parse("listener HTTP { # comment\n  address *:80\n}\n");
        assert!(doc.list_listeners().is_empty());
    }

    #[test]
    fn hash_inside_a_line_is_part_of_the_value() {
        let doc = ConfigDoc::parse("useIpInProxyHeader 2 # not a comment\n");
        assert_eq!(
            doc.use_ip_in_proxy_header().as_deref(),
            Some("2 # not a comment")
        );
    }

    #[test]
    fn braces_inside_a_value_do_not_change_depth() {
        let text = "rewrite {\n  rules RewriteRule ^ https://%{HTTP_HOST}{x [R]\n}\nlistener HTTP {\n  address *:80\n}\n";
        let doc = ConfigDoc::parse(text);
        assert_eq!(doc.detect_listeners().0.as_deref(), Some("HTTP"));
    }

    #[test]
    fn heredoc_end_marker_is_case_insensitive() {
        let text = "rewrite {\n  rules <<<END_rules\n  }\n  end_RULES\n}\nlistener HTTP {\n  address *:80\n}\n";
        let doc = ConfigDoc::parse(text);
        assert_eq!(doc.detect_listeners().0.as_deref(), Some("HTTP"));
        assert!(!doc.unbalanced_braces_at_eof());
    }

    #[test]
    fn closing_brace_can_be_followed_by_the_next_block() {
        let doc =
            ConfigDoc::parse("listener A {\n  address *:80\n} listener B {\n  address *:443\n}\n");
        let names: Vec<String> = doc.list_listeners().into_iter().map(|l| l.name).collect();
        assert_eq!(names, ["A", "B"]);
    }
}
