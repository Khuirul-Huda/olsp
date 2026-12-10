//! Listener queries and `map` editing on [`ConfigDoc`] (`httpd_config.conf`).

use crate::core::config_parser::{
    split_preserving_lines, BlockSpan, Collision, ConfigDoc, ListenerEntry,
};
use crate::core::model::{OlspError, Result};
use std::collections::HashSet;

impl ConfigDoc {
    /// List all `listener` blocks with their parsed port, secure flag, cert/key, and map entries.
    pub fn list_listeners(&self) -> Vec<ListenerEntry> {
        self.top_level_blocks()
            .into_iter()
            .filter(|span| span.keyword.eq_ignore_ascii_case("listener"))
            .map(|span| self.listener_entry(span))
            .collect()
    }

    fn listener_entry(&self, span: BlockSpan) -> ListenerEntry {
        let mut entry = ListenerEntry {
            name: span.name.clone(),
            address: None,
            port: None,
            secure: false,
            key_file: None,
            cert_file: None,
            maps: Vec::new(),
        };
        for (k, v) in self.block_directives(&span) {
            match k.to_ascii_lowercase().as_str() {
                "address" => {
                    entry.port = extract_port(&v);
                    entry.address = Some(v);
                }
                "secure" => entry.secure = v.trim() == "1",
                "keyfile" => entry.key_file = Some(v),
                "certfile" => entry.cert_file = Some(v),
                "map" => entry.maps.extend(parse_map_value(&v)),
                _ => {}
            }
        }
        entry
    }

    /// Detect HTTP (port 80) and HTTPS (port 443) listener names.
    pub fn detect_listeners(&self) -> (Option<String>, Option<String>) {
        let listeners = self.list_listeners();
        let name_on_port = |port: u16| {
            listeners
                .iter()
                .find(|l| l.port == Some(port))
                .map(|l| l.name.clone())
        };
        (name_on_port(80), name_on_port(443))
    }

    /// Check if a listener with the given name exists (case-insensitive).
    pub fn find_listener(&self, name: &str) -> Option<ListenerEntry> {
        self.list_listeners()
            .into_iter()
            .find(|l| l.name.eq_ignore_ascii_case(name))
    }

    /// `preferred` if no listener has that name yet, else the first free `<preferred>_olspN`.
    pub fn unused_listener_name(&self, preferred: &str) -> String {
        let is_free = |candidate: &str| self.find_listener(candidate).is_none();
        if is_free(preferred) {
            return preferred.to_string();
        }
        (1..)
            .map(|n| format!("{}_olsp{}", preferred, n))
            .find(|candidate| is_free(candidate))
            .expect("unbounded search always finds a free name")
    }

    /// Find any domain collisions in `listener_name` for `domains`, ignoring `exclude_vhost` if set.
    pub fn find_domain_collisions(
        &self,
        listener_name: &str,
        domains: &[String],
        exclude_vhost: Option<&str>,
    ) -> Vec<Collision> {
        let wanted: HashSet<String> = domains.iter().map(|d| d.to_ascii_lowercase()).collect();
        let is_excluded =
            |vhost: &str| exclude_vhost.is_some_and(|ex| vhost.eq_ignore_ascii_case(ex));
        let mut collisions = Vec::new();

        for listener in self.list_listeners() {
            if !listener.name.eq_ignore_ascii_case(listener_name) {
                continue;
            }
            for (vhost, mapped) in listener.maps.iter().filter(|(vh, _)| !is_excluded(vh)) {
                for domain in mapped.iter().map(|d| d.to_ascii_lowercase()) {
                    if wanted.contains(&domain) {
                        collisions.push(Collision {
                            listener: listener.name.clone(),
                            domain,
                            existing_vhost: vhost.clone(),
                        });
                    }
                }
            }
        }
        collisions
    }

    /// Get all mapped domains and listener names for a given vhost across all listeners.
    pub fn vhost_listener_info(&self, vhost_name: &str) -> (Vec<String>, Vec<String>) {
        let mut listeners = Vec::new();
        let mut domains = Vec::new();
        let mut seen_domains = HashSet::new();

        for listener in self.list_listeners() {
            let own_maps: Vec<&Vec<String>> = listener
                .maps
                .iter()
                .filter(|(vh, _)| vh.eq_ignore_ascii_case(vhost_name))
                .map(|(_, mapped)| mapped)
                .collect();
            if own_maps.is_empty() {
                continue;
            }
            for domain in own_maps.into_iter().flatten() {
                let lower = domain.to_ascii_lowercase();
                if seen_domains.insert(lower.clone()) {
                    domains.push(lower);
                }
            }
            listeners.push(listener.name);
        }
        (listeners, domains)
    }

    /// Append a new `listener` block (used by `olsp init --create-listeners`).
    pub fn append_listener(&mut self, block_str: &str) {
        self.ensure_trailing_blank_separator();
        self.lines.extend(split_preserving_lines(block_str));
    }

    fn listener_span(&self, listener_name: &str) -> Result<BlockSpan> {
        self.find_block("listener", listener_name).ok_or_else(|| {
            OlspError::General(format!(
                "listener '{}' not found in httpd_config.conf",
                listener_name
            ))
        })
    }

    /// Line indices of `map <vhost> ...` directives inside `span`.
    fn map_lines_for(&self, span: &BlockSpan, vhost: &str) -> Vec<usize> {
        self.code_lines_in(span.line_range())
            .iter()
            .filter(|line| {
                line.directive_at(1)
                    .filter(|(k, _)| k.eq_ignore_ascii_case("map"))
                    .and_then(|(_, v)| parse_map_value(v))
                    .is_some_and(|(mapped_vhost, _)| mapped_vhost.eq_ignore_ascii_case(vhost))
            })
            .map(|line| line.index)
            .collect()
    }

    /// Add or update `map <vhost> <d1>, <d2>` inside the named listener.
    pub fn add_listener_map(
        &mut self,
        listener_name: &str,
        vhost: &str,
        domains: &[String],
    ) -> Result<()> {
        let span = self.listener_span(listener_name)?;
        let map_line = format!(
            "  map                     {} {}\n",
            vhost,
            domains.join(", ")
        );
        match self.map_lines_for(&span, vhost).first() {
            Some(&idx) => self.lines[idx] = map_line,
            None => self.lines.insert(span.end_line, map_line),
        }
        Ok(())
    }

    /// Remove all `map <vhost> ...` lines inside the named listener. Returns true if any removed.
    pub fn remove_listener_map(&mut self, listener_name: &str, vhost: &str) -> bool {
        let Ok(span) = self.listener_span(listener_name) else {
            return false;
        };
        let to_remove = self.map_lines_for(&span, vhost);
        for idx in to_remove.iter().rev() {
            self.lines.remove(*idx);
        }
        !to_remove.is_empty()
    }

    /// Remove `map <vhost> ...` from EVERY listener in `httpd_config.conf`.
    pub fn remove_vhost_from_all_listeners(&mut self, vhost: &str) -> usize {
        let names: Vec<String> = self.list_listeners().into_iter().map(|l| l.name).collect();
        names
            .iter()
            .filter(|name| self.remove_listener_map(name, vhost))
            .count()
    }
}

pub(crate) fn parse_map_value(val: &str) -> Option<(String, Vec<String>)> {
    let mut parts = val.splitn(2, char::is_whitespace);
    let vhost = parts.next()?.trim().to_string();
    let domains: Vec<String> = parts
        .next()?
        .split([',', ' ', '\t'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    if vhost.is_empty() {
        None
    } else {
        Some((vhost, domains))
    }
}

fn extract_port(addr: &str) -> Option<u16> {
    let trimmed = addr.trim();
    let colon = trimmed.rfind(':')?;
    trimmed[colon + 1..].trim().parse::<u16>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unused_listener_name_skips_taken_names_case_insensitively() {
        let doc = ConfigDoc::parse("listener http {\n  address *:8080\n}\n");
        assert_eq!(doc.unused_listener_name("HTTP"), "HTTP_olsp1");
        assert_eq!(doc.unused_listener_name("HTTPS"), "HTTPS");
    }
}
