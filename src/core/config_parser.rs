//! Line-oriented, case-insensitive, heredoc-safe, brace-aware model of OLS config files.
//! Untouched lines are preserved byte-for-byte.

use std::ops::{Range, RangeInclusive};

/// Parsed top-level block span in an OLS config file (line indices into `lines`).
#[derive(Debug, Clone)]
pub struct BlockSpan {
    pub keyword: String,
    pub name: String,
    /// Inclusive start line index
    pub start_line: usize,
    /// Inclusive end line index
    pub end_line: usize,
}

impl BlockSpan {
    pub(crate) fn lines(&self) -> RangeInclusive<usize> {
        self.start_line..=self.end_line
    }

    pub(crate) fn line_range(&self) -> Range<usize> {
        self.start_line..self.end_line + 1
    }

    pub(crate) fn is(&self, keyword: &str, name: &str) -> bool {
        self.keyword.eq_ignore_ascii_case(keyword) && self.name.eq_ignore_ascii_case(name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualHostEntry {
    pub name: String,
    pub vh_root: Option<String>,
    pub config_file: Option<String>,
    pub enable_script: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerEntry {
    pub name: String,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub secure: bool,
    pub key_file: Option<String>,
    pub cert_file: Option<String>,
    /// Pairs of (vhost_name, mapped_domains)
    pub maps: Vec<(String, Vec<String>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collision {
    pub listener: String,
    pub domain: String,
    pub existing_vhost: String,
}

/// One config line outside any heredoc body, classified the way OpenLiteSpeed's
/// `plainconf.cpp` does it (see [`code_lines`]).
pub(crate) struct CodeLine<'a> {
    pub index: usize,
    /// Trimmed line; empty for blank and `#` comment lines.
    pub code: &'a str,
    /// Brace depth in effect before this line.
    pub depth: i32,
    pub opens: i32,
    pub closes: i32,
    /// Lines of the heredoc this line starts (`key <<<DELIM`), excluding the end marker.
    pub heredoc_body: Option<Range<usize>>,
}

impl<'a> CodeLine<'a> {
    /// `key value` directive sitting directly at `depth` (not a block open/close line).
    pub fn directive_at(&self, depth: i32) -> Option<(&'a str, &'a str)> {
        let is_plain_line = self.opens == 0 && self.closes == 0;
        if self.depth == depth && is_plain_line {
            split_directive(self.code)
        } else {
            None
        }
    }

    /// The line without the leading `}` that closed the previous block.
    pub fn after_closes(&self) -> &'a str {
        strip_leading_closes(self.code).0
    }

    pub fn depth_after_closes(&self) -> i32 {
        (self.depth - self.closes).max(0)
    }

    pub fn depth_after(&self) -> i32 {
        self.depth_after_closes() + self.opens
    }
}

/// Walk `range` of `lines` with OpenLiteSpeed's grammar (`src/main/plainconf.cpp`):
/// - lines are trimmed; a line *starting* with `#` is a comment (there are no trailing
///   comments: `#` later in a line is part of the value);
/// - `key <<<DELIM` starts a heredoc ended by a line equal to `DELIM` (case-insensitive);
/// - `}` closes a block only at the start of a line (the rest is parsed again), and `{`
///   opens one only as the last character after a block name. Braces anywhere else,
///   such as `%{HTTP_HOST}`, are part of a value.
pub(crate) fn code_lines(lines: &[String], range: Range<usize>) -> Vec<CodeLine<'_>> {
    let end = range.end;
    let mut out: Vec<CodeLine> = Vec::new();
    let mut depth = 0;
    let mut open_heredoc: Option<(usize, String)> = None;

    for index in range {
        let trimmed = lines[index].trim();
        if let Some((starter, delim)) = &open_heredoc {
            if trimmed.eq_ignore_ascii_case(delim) {
                out[*starter].heredoc_body = Some(out[*starter].index + 1..index);
                open_heredoc = None;
            }
            continue;
        }

        let code = if is_comment_or_blank(trimmed) {
            ""
        } else {
            trimmed
        };
        let (rest, closes) = strip_leading_closes(code);
        let opens = i32::from(opens_block(rest));
        let line = CodeLine {
            index,
            code,
            depth,
            opens,
            closes,
            heredoc_body: None,
        };
        depth = line.depth_after();
        if let Some(delim) = detect_heredoc_start(code) {
            open_heredoc = Some((out.len(), delim));
        }
        out.push(line);
    }

    if let Some((starter, _)) = open_heredoc {
        out[starter].heredoc_body = Some(out[starter].index + 1..end);
    }
    out
}

fn is_comment_or_blank(trimmed: &str) -> bool {
    trimmed.starts_with('#') || trimmed.chars().all(|c| "# \t\r\n\\".contains(c))
}

/// Leading `}` characters (each closes one block) and what follows them.
fn strip_leading_closes(code: &str) -> (&str, i32) {
    let mut rest = code;
    let mut closes = 0;
    while let Some(after) = rest.strip_prefix('}') {
        closes += 1;
        rest = after.trim_start();
    }
    (rest, closes)
}

fn opens_block(rest: &str) -> bool {
    rest.strip_suffix('{')
        .is_some_and(|name| !name.trim().is_empty())
}

/// `key <<<DELIM` starts a heredoc terminated by a line equal to `DELIM`.
pub(crate) fn detect_heredoc_start(code: &str) -> Option<String> {
    let idx = code.find("<<<")?;
    let delim = code[idx + 3..].trim();
    (idx > 0 && !delim.is_empty()).then(|| delim.to_string())
}

#[derive(Debug, Clone)]
pub struct ConfigDoc {
    pub(crate) lines: Vec<String>,
}

impl ConfigDoc {
    pub fn parse(content: &str) -> Self {
        Self {
            lines: content.split_inclusive('\n').map(String::from).collect(),
        }
    }

    pub fn to_string_preserving(&self) -> String {
        self.lines.concat()
    }

    pub(crate) fn all_lines(&self) -> Range<usize> {
        0..self.lines.len()
    }

    pub(crate) fn code_lines_in(&self, range: Range<usize>) -> Vec<CodeLine<'_>> {
        code_lines(&self.lines, range)
    }

    /// True when a block or heredoc is still open at end of file. Anything olsp appends
    /// would then land *inside* that block and be invisible to later parsing, so
    /// commands refuse to edit such a file.
    pub fn unbalanced_braces_at_eof(&self) -> bool {
        let lines = self.code_lines_in(self.all_lines());
        let ends_inside_block = lines.last().is_some_and(|l| l.depth_after() > 0);
        let unterminated_heredoc = lines
            .iter()
            .filter_map(|l| l.heredoc_body.as_ref())
            .any(|body| body.end == self.lines.len());
        ends_inside_block || unterminated_heredoc
    }

    /// Scan all top-level blocks (depth 0 -> 1 -> 0) respecting heredocs and `#` comments.
    pub fn top_level_blocks(&self) -> Vec<BlockSpan> {
        let mut blocks = Vec::new();
        let mut current: Option<(String, String, usize)> = None;

        for line in self.code_lines_in(self.all_lines()) {
            let at_top_level = line.depth_after_closes() == 0;
            if line.closes > 0 && at_top_level {
                if let Some((keyword, name, start_line)) = current.take() {
                    blocks.push(BlockSpan {
                        keyword,
                        name,
                        start_line,
                        end_line: line.index,
                    });
                }
            }
            if line.opens > 0 && at_top_level {
                current = parse_block_header(line.after_closes())
                    .map(|(keyword, name)| (keyword, name, line.index));
            }
        }
        blocks
    }

    pub(crate) fn find_block(&self, keyword: &str, name: &str) -> Option<BlockSpan> {
        self.top_level_blocks()
            .into_iter()
            .find(|b| b.is(keyword, name))
    }

    /// `key value` directives directly inside a top-level block (heredocs & sub-blocks ignored).
    pub(crate) fn block_directives(&self, span: &BlockSpan) -> Vec<(String, String)> {
        self.code_lines_in(span.line_range())
            .iter()
            .filter_map(|line| line.directive_at(1))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// List all `virtualhost` blocks in `httpd_config.conf`.
    pub fn list_virtualhosts(&self) -> Vec<VirtualHostEntry> {
        self.top_level_blocks()
            .into_iter()
            .filter(|span| span.keyword.eq_ignore_ascii_case("virtualhost"))
            .map(|span| self.virtualhost_entry(span))
            .collect()
    }

    fn virtualhost_entry(&self, span: BlockSpan) -> VirtualHostEntry {
        let mut entry = VirtualHostEntry {
            name: span.name.clone(),
            vh_root: None,
            config_file: None,
            enable_script: None,
        };
        for (k, v) in self.block_directives(&span) {
            match k.to_ascii_lowercase().as_str() {
                "vhroot" => entry.vh_root = Some(v),
                "configfile" => entry.config_file = Some(v),
                "enablescript" => entry.enable_script = Some(v),
                _ => {}
            }
        }
        entry
    }

    /// Insert or replace a `virtualhost <name> { ... }` block.
    pub fn upsert_virtualhost(&mut self, name: &str, block_str: &str) {
        let new_lines = split_preserving_lines(block_str);
        if let Some(span) = self.find_block("virtualhost", name) {
            self.lines.splice(span.lines(), new_lines);
            return;
        }
        self.ensure_trailing_blank_separator();
        self.lines.extend(new_lines);
    }

    /// Remove a `virtualhost <name> { ... }` block. Returns true if removed.
    pub fn remove_virtualhost(&mut self, name: &str) -> bool {
        let Some(span) = self.find_block("virtualhost", name) else {
            return false;
        };
        let start = if self.owns_separator_before(span.start_line) {
            span.start_line - 1
        } else {
            span.start_line
        };
        self.lines.drain(start..=span.end_line);
        true
    }

    /// A single blank line right before `line` is treated as this block's separator
    /// (the one `upsert_virtualhost` adds). When there are several blank lines, they
    /// belong to the surrounding file and are kept.
    fn owns_separator_before(&self, line: usize) -> bool {
        let is_blank = |idx: usize| self.lines[idx].trim().is_empty();
        let has_blank_before = line >= 1 && is_blank(line - 1);
        let blank_is_single = line < 2 || !is_blank(line - 2);
        has_blank_before && blank_is_single
    }

    /// Read global `useIpInProxyHeader` directive value (top-level depth 0).
    pub fn use_ip_in_proxy_header(&self) -> Option<String> {
        self.top_level_directive("useIpInProxyHeader")
    }

    pub(crate) fn top_level_directive(&self, key: &str) -> Option<String> {
        self.code_lines_in(self.all_lines())
            .iter()
            .filter_map(|line| line.directive_at(0))
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.to_string())
    }

    pub(crate) fn ensure_trailing_blank_separator(&mut self) {
        if let Some(last) = self.lines.last_mut() {
            if !last.ends_with('\n') {
                last.push('\n');
            }
            if !last.trim().is_empty() {
                self.lines.push("\n".to_string());
            }
        }
    }
}

pub(crate) fn split_preserving_lines(s: &str) -> Vec<String> {
    let mut lines: Vec<String> = s.split_inclusive('\n').map(String::from).collect();
    if let Some(last) = lines.last_mut() {
        if !last.ends_with('\n') {
            last.push('\n');
        }
    }
    lines
}

/// `keyword name {` -> (keyword, name). Callers pass a line that ends with `{`.
fn parse_block_header(line: &str) -> Option<(String, String)> {
    let before_brace = line.strip_suffix('{')?.trim();
    let mut parts = before_brace.splitn(2, char::is_whitespace);
    let keyword = parts.next().filter(|k| !k.is_empty())?.to_string();
    let name = parts.next().unwrap_or("").trim().to_string();
    Some((keyword, name))
}

pub(crate) fn split_directive(trimmed: &str) -> Option<(&str, &str)> {
    let mut iter = trimmed.splitn(2, char::is_whitespace);
    let k = iter.next()?.trim();
    let v = iter.next()?.trim();
    if k.is_empty() || v.is_empty() {
        None
    } else {
        Some((k, v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCK: &str = "virtualhost a.example.com {\n  vhRoot /x\n}\n";

    #[test]
    fn upsert_then_remove_restores_file_without_trailing_blank_line() {
        let original = "listener HTTP {\n  address *:80\n}\n";
        let mut doc = ConfigDoc::parse(original);
        doc.upsert_virtualhost("a.example.com", BLOCK);
        assert!(doc.remove_virtualhost("a.example.com"));
        assert_eq!(doc.to_string_preserving(), original);
    }

    #[test]
    fn upsert_then_remove_keeps_multiple_trailing_blank_lines() {
        let original = "listener HTTP {\n  address *:80\n}\n\n\n";
        let mut doc = ConfigDoc::parse(original);
        doc.upsert_virtualhost("a.example.com", BLOCK);
        assert!(doc.remove_virtualhost("a.example.com"));
        assert_eq!(doc.to_string_preserving(), original);
    }

    #[test]
    fn empty_document_has_no_blocks_or_directives() {
        let doc = ConfigDoc::parse("");
        assert!(doc.top_level_blocks().is_empty());
        assert!(doc.use_ip_in_proxy_header().is_none());
    }
}
