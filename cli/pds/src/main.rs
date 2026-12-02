use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    match neco_atproto_pds_cli::run(arguments) {
        Ok(output) => {
            if !output.is_empty() {
                let _ = writeln!(io::stdout().lock(), "{output}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "error: {}", error.message());
            match error {
                neco_atproto_pds_cli::CliFailure::Usage(_) => ExitCode::from(2),
                neco_atproto_pds_cli::CliFailure::Runtime(_) => ExitCode::from(1),
            }
        }
    }
}
