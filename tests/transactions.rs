//! Regression tests for transactional behaviour found by the extreme E2E run
//! against OpenLiteSpeed 1.9.5. Each test drives the real command functions against
//! a fake OLS tree (see `common`) and injects failures at precise points.

mod common;

use common::{running_as_root, FakeOls};
use olsp::core::fs_ops::FileAttrs;
use olsp::core::model::OlspError;
use olsp::core::transaction::Transaction;
use olsp::core::{
    run_add, run_init, run_rm, run_ssl, run_update, AddOptions, InitOptions, RmOptions, SslOptions,
    UpdateOptions,
};
use std::fs;
use std::path::Path;

fn add(ols: &FakeOls, domain: &str, target: &str) -> Result<(), OlspError> {
    run_add(
        &ols.paths,
        AddOptions {
            domain: domain.into(),
            target: target.into(),
            ..Default::default()
        },
    )
    .map(|_| ())
}

fn add_ssl(ols: &FakeOls, domain: &str) -> Result<(), OlspError> {
    run_add(
        &ols.paths,
        AddOptions {
            domain: domain.into(),
            target: "127.0.0.1:3000".into(),
            ssl: true,
            email: Some("ops@example.com".into()),
            ..Default::default()
        },
    )
    .map(|_| ())
}

fn has_stash_dirs(dir: &Path) -> bool {
    fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .any(|e| e.file_name().to_string_lossy().contains("stash"))
        })
        .unwrap_or(false)
}

#[test]
fn add_keeps_main_config_mode_and_inherits_vhosts_dir_mode() {
    if !running_as_root() {
        return;
    }
    let ols = FakeOls::new();

    add(&ols, "perm.example.com", "127.0.0.1:3000").unwrap();

    assert_eq!(FakeOls::mode_of(&ols.paths.main_config), 0o640);
    assert_eq!(
        FakeOls::mode_of(&ols.paths.vhost_dir("perm.example.com")),
        0o750
    );
    assert_eq!(
        FakeOls::mode_of(&ols.vhconf_path("perm.example.com")),
        0o640
    );
}

#[test]
fn add_rolls_back_everything_when_reload_fails() {
    if !running_as_root() {
        return;
    }
    let ols = FakeOls::new();
    let before = ols.main_config();
    ols.fail_reload();

    let err = add(&ols, "reload.example.com", "127.0.0.1:3000").unwrap_err();

    assert!(
        err.to_string().contains("reload"),
        "unexpected error: {err}"
    );
    assert_eq!(ols.main_config(), before);
    assert!(!ols.paths.vhost_dir("reload.example.com").exists());
}

#[test]
fn rm_rolls_back_and_leaves_no_stash_when_reload_fails() {
    if !running_as_root() {
        return;
    }
    let ols = FakeOls::new();
    add(&ols, "rm.example.com", "127.0.0.1:3000").unwrap();
    let before = ols.main_config();
    ols.fail_reload();

    let rm = RmOptions {
        domain: "rm.example.com".into(),
        purge_ssl: false,
        force: false,
    };
    assert!(run_rm(&ols.paths, rm).is_err());

    assert_eq!(ols.main_config(), before);
    assert!(ols.vhconf_path("rm.example.com").exists());
    assert!(!has_stash_dirs(&ols.paths.backup_dir));
    assert!(!has_stash_dirs(&ols.paths.vhosts_dir));
}

#[test]
fn rm_restores_vhost_dir_when_backup_dir_is_on_another_filesystem() {
    if !running_as_root() {
        return;
    }
    let mut ols = FakeOls::new();
    let shm = Path::new("/dev/shm");
    if !shm.is_dir() {
        eprintln!("skipped: /dev/shm not available");
        return;
    }
    let other_fs = tempfile::tempdir_in(shm).unwrap();
    ols.paths.backup_dir = other_fs.path().join("backups");
    add(&ols, "xfs.example.com", "127.0.0.1:3000").unwrap();
    ols.fail_config_test();

    let rm = RmOptions {
        domain: "xfs.example.com".into(),
        purge_ssl: false,
        force: false,
    };
    let err = run_rm(&ols.paths, rm).unwrap_err();

    assert!(matches!(err, OlspError::OlsConfigFailed(_)));
    assert!(ols.vhconf_path("xfs.example.com").exists());
    assert!(ols.main_config().contains("virtualhost xfs.example.com"));
}

#[test]
fn transaction_rolls_back_files_written_before_a_mid_transaction_error() {
    if !running_as_root() {
        return;
    }
    let ols = FakeOls::new();
    let before = ols.main_config();
    let attrs = FileAttrs::detect(&ols.paths);
    let vhost_dir = ols.paths.vhost_dir("mid.example.com");

    let result = Transaction::run(&ols.paths, attrs, |tx| {
        tx.create_dir(&vhost_dir)?;
        tx.write_file(&vhost_dir.join("vhconf.conf"), b"docRoot /x\n")?;
        tx.write_file(&ols.paths.main_config, b"broken\n")?;
        tx.write_file(Path::new("/nonexistent-dir/olsp/x.conf"), b"fail")
    });

    assert!(result.is_err());
    assert_eq!(ols.main_config(), before);
    assert!(!vhost_dir.exists());
}

#[test]
fn update_does_not_reapply_loopback_guard_to_unchanged_target() {
    if !running_as_root() {
        return;
    }
    let ols = FakeOls::new();
    run_add(
        &ols.paths,
        AddOptions {
            domain: "lb.example.com".into(),
            target: "127.0.0.1:7080".into(),
            allow_loopback_ols: true,
            ..Default::default()
        },
    )
    .unwrap();

    let update = UpdateOptions {
        domain: "lb.example.com".into(),
        timeout: Some(30),
        ..Default::default()
    };
    run_update(&ols.paths, update).unwrap();

    let new_target = UpdateOptions {
        domain: "lb.example.com".into(),
        target: Some("127.0.0.1:443".into()),
        ..Default::default()
    };
    assert!(matches!(
        run_update(&ols.paths, new_target),
        Err(OlspError::Validation(_))
    ));
}

#[test]
fn ssl_rerun_keeps_redirect_disabled_by_update() {
    if !running_as_root() {
        return;
    }
    let ols = FakeOls::new();
    add_ssl(&ols, "tls.example.com").unwrap();
    let disable_redirect = UpdateOptions {
        domain: "tls.example.com".into(),
        redirect: Some(false),
        ..Default::default()
    };
    run_update(&ols.paths, disable_redirect).unwrap();

    let renew = SslOptions {
        domain: "tls.example.com".into(),
        force_renew: true,
        email: Some("ops@example.com".into()),
        ..Default::default()
    };
    run_ssl(&ols.paths, renew).unwrap();

    let vhconf = fs::read_to_string(ols.vhconf_path("tls.example.com")).unwrap();
    assert!(
        !vhconf.contains("R=301"),
        "redirect was silently re-enabled"
    );
}

#[test]
fn add_with_unknown_https_listener_fails_before_calling_certbot() {
    if !running_as_root() {
        return;
    }
    let mut ols = FakeOls::new();
    ols.paths.https_listener_override = Some("NOPE".into());
    let before = ols.main_config();

    assert!(add_ssl(&ols, "typo.example.com").is_err());

    assert_eq!(ols.certbot_calls(), 0);
    assert_eq!(ols.main_config(), before);
}

#[test]
fn certbot_failure_exits_5_and_keeps_stage1_http_live() {
    if !running_as_root() {
        return;
    }
    let ols = FakeOls::new();
    ols.fail_certbot();

    let err = add_ssl(&ols, "cf.example.com").unwrap_err();

    assert_eq!(err.exit_code(), 5);
    assert!(ols.main_config().contains("virtualhost cf.example.com"));
}

#[test]
fn update_refuses_to_overwrite_hand_edited_vhconf_without_force() {
    if !running_as_root() {
        return;
    }
    let ols = FakeOls::new();
    add(&ols, "edit.example.com", "127.0.0.1:3000").unwrap();
    let vhconf = ols.vhconf_path("edit.example.com");
    let mut content = fs::read_to_string(&vhconf).unwrap();
    content.push_str("\naccesslog /var/log/edit.log {\n  useServer 0\n}\n");
    fs::write(&vhconf, &content).unwrap();

    let update = UpdateOptions {
        domain: "edit.example.com".into(),
        timeout: Some(45),
        ..Default::default()
    };
    assert!(matches!(
        run_update(&ols.paths, update.clone()),
        Err(OlspError::Validation(_))
    ));
    assert_eq!(fs::read_to_string(&vhconf).unwrap(), content);

    run_update(
        &ols.paths,
        UpdateOptions {
            force: true,
            ..update
        },
    )
    .unwrap();
    assert!(fs::read_to_string(&vhconf)
        .unwrap()
        .contains("initTimeout             45"));
}

#[test]
fn update_accepts_vhconf_reformatted_by_webadmin() {
    if !running_as_root() {
        return;
    }
    let ols = FakeOls::new();
    add(&ols, "wa.example.com", "127.0.0.1:3000").unwrap();
    let vhconf = ols.vhconf_path("wa.example.com");
    let reformatted = fs::read_to_string(&vhconf)
        .unwrap()
        .replace("extprocessor", "extProcessor")
        .replace("  ", "    ");
    fs::write(&vhconf, reformatted).unwrap();

    let update = UpdateOptions {
        domain: "wa.example.com".into(),
        max_conns: Some(10),
        ..Default::default()
    };
    run_update(&ols.paths, update).unwrap();
}

#[test]
fn init_create_listeners_does_not_duplicate_an_existing_listener_name() {
    if !running_as_root() {
        return;
    }
    let ols = FakeOls::new();
    let moved = ols.main_config().replace("*:80", "*:8080");
    fs::write(&ols.paths.main_config, moved).unwrap();

    run_init(
        &ols.paths,
        InitOptions {
            email: None,
            create_listeners: true,
        },
    )
    .unwrap();

    let config = ols.main_config();
    assert_eq!(config.matches("listener HTTP {").count(), 1);
    assert!(config.contains("*:80\n"));
}

#[test]
fn add_then_rm_restores_main_config_byte_for_byte() {
    if !running_as_root() {
        return;
    }
    let ols = FakeOls::new();
    let before = ols.main_config();
    add(&ols, "rt.example.com", "127.0.0.1:3000").unwrap();

    let rm = RmOptions {
        domain: "rt.example.com".into(),
        purge_ssl: false,
        force: false,
    };
    run_rm(&ols.paths, rm).unwrap();

    assert_eq!(ols.main_config(), before);
}

#[test]
fn crashing_config_test_is_fatal_with_an_actionable_message() {
    if !running_as_root() {
        return;
    }
    let ols = FakeOls::new();
    let before = ols.main_config();
    ols.crash_config_test();

    let err = add(&ols, "crash.example.com", "127.0.0.1:3000").unwrap_err();

    assert!(matches!(err, OlspError::OlsConfigFailed(_)));
    assert!(
        err.to_string().contains("crashed (signal 11)"),
        "got: {err}"
    );
    assert_eq!(ols.main_config(), before);
}

#[test]
fn update_repairs_websocket_address_written_by_olsp_0_2_0_without_force() {
    if !running_as_root() {
        return;
    }
    let ols = FakeOls::new();
    run_add(
        &ols.paths,
        AddOptions {
            domain: "ws.example.com".into(),
            target: "http://127.0.0.1:3000".into(),
            ws: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    let vhconf = ols.vhconf_path("ws.example.com");
    let fixed_line = "address                 127.0.0.1:3000\n}";
    let legacy = fs::read_to_string(&vhconf).unwrap().replace(
        fixed_line,
        "address                 http://127.0.0.1:3000\n}",
    );
    fs::write(&vhconf, legacy).unwrap();

    let update = UpdateOptions {
        domain: "ws.example.com".into(),
        timeout: Some(30),
        ..Default::default()
    };
    run_update(&ols.paths, update).unwrap();

    assert!(fs::read_to_string(&vhconf).unwrap().contains(fixed_line));
}
