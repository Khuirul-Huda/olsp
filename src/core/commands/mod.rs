//! One module per CLI command; each exposes `run_*` plus its options struct.

mod add;
mod config_cmd;
mod doctor;
mod init;
mod inspect;
mod rm;
mod shared;
mod ssl;
mod update;

use crate::core::model::{DoctorReport, DryRunPlan, OlspConfig, VhostInfo};

pub use add::{run_add, AddOptions};
pub use config_cmd::{run_config_reset, run_config_set, run_config_show, ConfigSetOptions};
pub use doctor::run_doctor;
pub use init::{run_init, InitOptions};
pub use inspect::{collect_vhosts, run_ls, run_reload, run_show};
pub use rm::{run_rm, RmOptions};
pub use shared::resolve_listeners;
pub use ssl::{run_ssl, SslOptions};
pub use update::{run_update, UpdateOptions};

#[derive(Debug, Clone)]
pub enum CommandOutcome {
    DryRun(DryRunPlan),
    Message(String),
    VhostList(Vec<VhostInfo>),
    VhostDetail {
        info: VhostInfo,
        raw: Option<String>,
    },
    Doctor(DoctorReport),
    ConfigShow(OlspConfig),
}
