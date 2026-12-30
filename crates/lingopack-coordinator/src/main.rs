use lingopack_coordinator::cli::run_cli;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(error) = run_cli(args) {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
