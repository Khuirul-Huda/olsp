use clap::Parser;
use olsp::cli::commands::dispatch;
use olsp::cli::Cli;
use olsp::core::model::EXIT_OK;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json_mode = cli.json;

    match dispatch(cli) {
        Ok(()) => ExitCode::from(EXIT_OK as u8),
        Err(err) => {
            let code = err.exit_code();
            if json_mode {
                let payload = serde_json::json!({
                    "status": "error",
                    "exit_code": code,
                    "error": err.to_string(),
                });
                eprintln!("{}", payload);
            } else {
                eprintln!("error: {}", err);
            }
            ExitCode::from(code as u8)
        }
    }
}
