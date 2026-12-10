//! Deterministic fuzzing of the OLS config parser with randomly assembled fragments
//! (heredocs, comments, stray braces, CRLF, unicode). No extra dependencies.

use olsp::core::config_parser::ConfigDoc;
use olsp::core::templates::render_virtualhost_block;
use olsp::core::vhconf::parse_vhconf;

const ITERATIONS: usize = 20_000;
const FUZZ_VHOST: &str = "fuzz.example.com";

const FRAGMENTS: &[&str] = &[
    "listener HTTP {\n  address *:80\n  map Example *\n}\n",
    "listener HTTPS{\n  address [::]:443\n  secure 1\n}\n",
    "virtualHost Example{\n  vhRoot Example/\n  configFile conf/vhosts/Example/vhconf.conf\n}\n",
    "rewrite {\n  rules <<<END_rules\n  RewriteRule ^{weird}$ - [L]\n  }}}\n  END_rules\n}\n",
    "extprocessor p {\n  type proxy\n  address 127.0.0.1:1\n}\n",
    "context / {\n  extraHeaders <<<END_headers\n  set X-A {b}\n  END_headers\n}\n",
    "# comment with { brace\n",
    "useIpInProxyHeader 1 # trailing comment }\n",
    "pcKeepAliveTimeout\n",
    "\n",
    "\r\n",
    "tuning{\r\n  maxConnections 1\r\n}\r\n",
    "module cache {\n  ls_enabled 1\n\n}\n",
    "vhTemplate docker {\n  member localhost {\n    vhDomain localhost, *\n  }\n}\n",
    "serverName ünïcødé-✓\n",
    "map orphan a.example.com\n",
    "}\n",
    "{\n",
    "x <<<NEVER_CLOSED\n",
    "",
];

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn random_config(rng: &mut XorShift) -> String {
    let parts = rng.below(12);
    (0..parts)
        .map(|_| FRAGMENTS[rng.below(FRAGMENTS.len())])
        .collect()
}

fn exercise_every_query(doc: &ConfigDoc) {
    let _ = doc.top_level_blocks();
    let _ = doc.list_listeners();
    let _ = doc.list_virtualhosts();
    let _ = doc.detect_listeners();
    let _ = doc.use_ip_in_proxy_header();
    let _ = doc.find_domain_collisions("HTTP", &["a.example.com".into()], None);
    let _ = doc.vhost_listener_info("Example");
}

#[test]
fn parser_never_panics_and_round_trips_bytes() {
    let mut rng = XorShift(0x5eed_0f01_5b00);
    for _ in 0..ITERATIONS {
        let text = random_config(&mut rng);
        let doc = ConfigDoc::parse(&text);
        assert_eq!(doc.to_string_preserving(), text);
        exercise_every_query(&doc);
        let _ = parse_vhconf(&text);

        let mut edited = doc.clone();
        let _ = edited.add_listener_map("HTTP", FUZZ_VHOST, &[FUZZ_VHOST.into()]);
        let _ = edited.remove_listener_map("HTTP", FUZZ_VHOST);
        let _ = edited.remove_vhost_from_all_listeners("Example");
    }
}

#[test]
fn added_vhost_is_always_found_again_unless_guard_rejects_config() {
    let mut rng = XorShift(0xdead_beef);
    let block = render_virtualhost_block(FUZZ_VHOST, "/var/www/olsp-empty");
    for _ in 0..ITERATIONS {
        let text = random_config(&mut rng);
        let mut doc = ConfigDoc::parse(&text);
        if doc.unbalanced_braces_at_eof() {
            continue;
        }
        doc.upsert_virtualhost(FUZZ_VHOST, &block);
        let found = doc.list_virtualhosts().iter().any(|v| v.name == FUZZ_VHOST);
        assert!(found, "added vhost invisible to parser in:\n{text}");
        assert!(doc.remove_virtualhost(FUZZ_VHOST));
    }
}

#[test]
fn vhost_appended_after_unclosed_brace_is_detected_as_unsafe() {
    let unbalanced = "listener HTTP {\n  address *:80\n";
    let doc = ConfigDoc::parse(unbalanced);
    assert!(
        doc.unbalanced_braces_at_eof(),
        "olsp must refuse to edit a config whose blocks are not closed"
    );
    assert!(!ConfigDoc::parse("listener HTTP {\n}\n").unbalanced_braces_at_eof());
}
