//! Fake OpenLiteSpeed installation for transactional integration tests.
//!
//! The `openlitespeed`, `lswsctrl` and `certbot` binaries are tiny shell scripts whose
//! behaviour is driven by files in `<tmp>/state`, so tests can inject failures at exact
//! points of a transaction without touching a real server.
#![allow(dead_code)]

use olsp::core::model::RuntimePaths;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

pub const MAIN_CONFIG: &str = "\
serverName                olsp-test

listener HTTP {
  address                 *:80
  secure                  0
}

listener HTTPS {
  address                 *:443
  secure                  1
  keyFile                 /tmp/fallback.key
  certFile                /tmp/fallback.crt
}


";

pub struct FakeOls {
    pub tmp: TempDir,
    pub paths: RuntimePaths,
}

/// Returns false (and prints why) when the test cannot run because olsp requires root.
pub fn running_as_root() -> bool {
    let is_root = nix::unistd::geteuid().is_root();
    if !is_root {
        eprintln!("skipped: transactional tests need root (run `sudo -E cargo test`)");
    }
    is_root
}

fn write_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

impl FakeOls {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("lsws");
        let state = tmp.path().join("state");
        for dir in ["conf/vhosts", "bin"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::create_dir_all(&state).unwrap();
        fs::set_permissions(root.join("conf/vhosts"), fs::Permissions::from_mode(0o750)).unwrap();

        let main_config = root.join("conf/httpd_config.conf");
        fs::write(&main_config, MAIN_CONFIG).unwrap();
        fs::set_permissions(&main_config, fs::Permissions::from_mode(0o640)).unwrap();

        let live_dir = tmp.path().join("letsencrypt/live");
        write_script(
            &root.join("bin/openlitespeed"),
            &format!(
                "#!/bin/sh\n[ -f {s}/t_crash ] && kill -SEGV $$\nexit $(cat {s}/t_exit 2>/dev/null || echo 0)\n",
                s = state.display()
            ),
        );
        write_script(
            &root.join("bin/lswsctrl"),
            &format!(
                "#!/bin/sh\n[ \"$1\" = reload ] && exit $(cat {}/reload_exit 2>/dev/null || echo 0)\necho running\n",
                state.display()
            ),
        );
        write_script(
            &tmp.path().join("certbot"),
            &format!(
                "#!/bin/sh\necho \"$@\" >> {state}/certbot.calls\n\
                 [ -f {state}/certbot_fail ] && exit 1\n\
                 [ \"$1\" = delete ] && exit 0\n\
                 prev=\"\"; for a in \"$@\"; do [ \"$prev\" = --cert-name ] && name=\"$a\"; prev=\"$a\"; done\n\
                 d={live}/$name; mkdir -p \"$d\"\n\
                 openssl req -x509 -newkey rsa:2048 -nodes -keyout \"$d/privkey.pem\" -out \"$d/fullchain.pem\" -days 90 -subj \"/CN=$name\" >/dev/null 2>&1\n",
                state = state.display(),
                live = live_dir.display()
            ),
        );

        let mut paths = RuntimePaths::from_flags(root, true, None, None, false, false, false);
        paths.empty_docroot = tmp.path().join("www/empty");
        paths.acme_webroot = tmp.path().join("www/acme");
        paths.lock_file = tmp.path().join("olsp.lock");
        paths.backup_dir = tmp.path().join("backups");
        paths.cli_config = tmp.path().join("etc/config.toml");
        paths.certbot_bin = tmp.path().join("certbot");
        paths.renewal_hook = tmp.path().join("hooks/olsp-reload.sh");
        paths.letsencrypt_live_dir = live_dir;
        Self { tmp, paths }
    }

    fn state(&self, name: &str) -> PathBuf {
        self.tmp.path().join("state").join(name)
    }

    pub fn fail_config_test(&self) {
        fs::write(self.state("t_exit"), "2").unwrap();
    }

    /// Mimic OLS 1.7.19, whose `openlitespeed -t` segfaults on every run.
    pub fn crash_config_test(&self) {
        fs::write(self.state("t_crash"), "").unwrap();
    }

    pub fn fail_reload(&self) {
        fs::write(self.state("reload_exit"), "1").unwrap();
    }

    pub fn fail_certbot(&self) {
        fs::write(self.state("certbot_fail"), "").unwrap();
    }

    pub fn certbot_calls(&self) -> usize {
        fs::read_to_string(self.state("certbot.calls"))
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }

    pub fn main_config(&self) -> String {
        fs::read_to_string(&self.paths.main_config).unwrap()
    }

    pub fn vhconf_path(&self, domain: &str) -> PathBuf {
        self.paths.vhconf_path(domain)
    }

    pub fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }
}
