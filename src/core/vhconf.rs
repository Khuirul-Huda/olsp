//! Reading olsp-managed `vhconf.conf` files and detecting edits made outside olsp.

use crate::core::config_parser::{BlockSpan, ConfigDoc};
use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
pub struct ParsedVhconf {
    pub doc_root: Option<String>,
    pub enable_gzip: Option<bool>,
    pub is_proxy: bool,
    pub proxy_extprocessor_name: Option<String>,
    pub proxy_path: Option<String>,
    pub target: Option<String>,
    pub max_conns: Option<u32>,
    pub init_timeout: Option<u32>,
    pub retry_timeout: Option<u32>,
    pub resp_buffer: Option<u8>,
    pub keep_alive_timeout: Option<u32>,
    pub extra_headers: Vec<String>,
    pub ws_enabled: bool,
    pub ws_path: Option<String>,
    pub ws_address: Option<String>,
    /// `location` of the ACME challenge context (`<webroot>/.well-known/acme-challenge/`).
    pub acme_location: Option<String>,
    pub ssl_enabled: bool,
    pub ssl_key_file: Option<String>,
    pub ssl_cert_file: Option<String>,
    pub redirect_https: bool,
}

/// Parse a `vhconf.conf` file into structured proxy metadata.
pub fn parse_vhconf(content: &str) -> ParsedVhconf {
    let doc = ConfigDoc::parse(content);
    let mut parsed = ParsedVhconf {
        doc_root: doc.top_level_directive("docRoot"),
        enable_gzip: doc
            .top_level_directive("enableGzip")
            .map(|v| v.trim() == "1"),
        ..Default::default()
    };

    for span in doc.top_level_blocks() {
        let directives: HashMap<String, String> = doc
            .block_directives(&span)
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect();
        match span.keyword.to_ascii_lowercase().as_str() {
            "extprocessor" => read_proxy_extprocessor(&mut parsed, &span, &directives),
            "context" => read_proxy_context(&mut parsed, &doc, &span, &directives),
            "websocket" => {
                parsed.ws_enabled = true;
                parsed.ws_path = Some(path_or_root(&span.name));
                parsed.ws_address = directives.get("address").cloned();
            }
            "vhssl" => {
                parsed.ssl_enabled = true;
                parsed.ssl_key_file = directives.get("keyfile").cloned();
                parsed.ssl_cert_file = directives.get("certfile").cloned();
            }
            "rewrite" => parsed.redirect_https |= is_https_redirect(&doc, &span, &directives),
            _ => {}
        }
    }
    parsed
}

fn is_type_proxy(directives: &HashMap<String, String>) -> bool {
    directives
        .get("type")
        .is_some_and(|v| v.eq_ignore_ascii_case("proxy"))
}

fn path_or_root(name: &str) -> String {
    if name.is_empty() {
        "/".to_string()
    } else {
        name.to_string()
    }
}

fn read_proxy_extprocessor(
    parsed: &mut ParsedVhconf,
    span: &BlockSpan,
    d: &HashMap<String, String>,
) {
    if !is_type_proxy(d) {
        return;
    }
    let number = |key: &str| d.get(key).and_then(|v| v.parse::<u32>().ok());
    parsed.is_proxy = true;
    parsed.proxy_extprocessor_name = Some(span.name.clone());
    parsed.target = d.get("address").cloned();
    parsed.max_conns = number("maxconns");
    parsed.init_timeout = number("inittimeout");
    parsed.retry_timeout = number("retrytimeout");
    parsed.resp_buffer = d.get("respbuffer").and_then(|v| v.parse::<u8>().ok());
    parsed.keep_alive_timeout = number("pckeepalivetimeout");
}

pub const ACME_CHALLENGE_URI: &str = "/.well-known/acme-challenge/";

fn read_proxy_context(
    parsed: &mut ParsedVhconf,
    doc: &ConfigDoc,
    span: &BlockSpan,
    d: &HashMap<String, String>,
) {
    if span.name == ACME_CHALLENGE_URI {
        parsed.acme_location = d.get("location").cloned();
        return;
    }
    if !is_type_proxy(d) {
        return;
    }
    parsed.proxy_path = Some(path_or_root(&span.name));
    parsed.extra_headers = heredoc_lines(doc, span, "extraHeaders");
}

fn is_https_redirect(doc: &ConfigDoc, span: &BlockSpan, d: &HashMap<String, String>) -> bool {
    let enabled = d.get("enable").is_some_and(|v| v.trim() == "1");
    if !enabled {
        return false;
    }
    let block_text: String = doc.lines[span.start_line..=span.end_line].concat();
    block_text.contains("https://%{HTTP_HOST}") || block_text.contains("RewriteCond %{HTTPS} !=on")
}

/// Lines inside a named heredoc directive (e.g. `extraHeaders <<<END_headers`) of a block.
/// Values of `directive_name` inside `span`: the body lines of `name <<<END` heredocs
/// and the value of single-line `name value` directives.
fn heredoc_lines(doc: &ConfigDoc, span: &BlockSpan, directive_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in doc.code_lines_in(span.line_range()) {
        let Some((key, value)) = line.directive_at(1) else {
            continue;
        };
        if !key.eq_ignore_ascii_case(directive_name) {
            continue;
        }
        match line.heredoc_body {
            Some(body) => out.extend(
                doc.lines[body]
                    .iter()
                    .map(|l| l.trim())
                    .filter(|l| !l.is_empty())
                    .map(String::from),
            ),
            None => out.push(value.to_string()),
        }
    }
    out
}

/// True when `actual` differs from what olsp itself would write (`expected`) in anything
/// other than formatting: indentation, spacing, blank lines and keyword case are ignored,
/// so a vhconf re-saved by WebAdmin still counts as unmodified.
pub fn has_foreign_edits(actual: &str, expected: &str) -> bool {
    normalized_lines(actual) != normalized_lines(expected)
}

fn normalized_lines(text: &str) -> Vec<String> {
    text.lines().filter_map(normalize_line).collect()
}

/// Collapse whitespace and lowercase the leading keyword (OLS keywords are case-insensitive).
fn normalize_line(line: &str) -> Option<String> {
    let mut tokens = line.split_whitespace();
    let mut normalized = tokens.next()?.to_ascii_lowercase();
    for token in tokens {
        normalized.push(' ');
        normalized.push_str(token);
    }
    Some(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGINAL: &str = "docRoot /x\n\nextprocessor p {\n  type proxy\n}\n";

    #[test]
    fn webadmin_reformatting_is_not_a_foreign_edit() {
        let resaved = "docRoot    /x\nextProcessor p {\n    type    proxy\n}\n";
        assert!(!has_foreign_edits(resaved, ORIGINAL));
    }

    #[test]
    fn added_block_is_a_foreign_edit() {
        let edited = format!(
            "{}accesslog /var/log/x.log {{\n  useServer 0\n}}\n",
            ORIGINAL
        );
        assert!(has_foreign_edits(&edited, ORIGINAL));
    }

    #[test]
    fn changed_value_is_a_foreign_edit() {
        let edited = ORIGINAL.replace("type proxy", "type lsapi");
        assert!(has_foreign_edits(&edited, ORIGINAL));
    }
}
