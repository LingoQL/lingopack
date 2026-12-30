use clap::Parser;
use lingopack_signing::cli::{run_cli, Cli};

fn main() {
    let cli = Cli::parse();
    match run_cli(cli) {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            {
                use std::io::Write;
                let _ = writeln!(std::io::stderr(), "error: {error}");
            }
            std::process::exit(error.exit_code());
        }
    }
}
