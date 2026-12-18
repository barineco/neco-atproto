#![allow(clippy::result_large_err)]

use neco_atproto_cli::{
    failure::{CliFailure, UsageFailure},
    output, run,
};
use std::{
    io::{self, Write},
    process::ExitCode,
};

fn main() -> ExitCode {
    let result = arguments()
        .map_err(CliFailure::Usage)
        .and_then(|arguments| run(&arguments))
        .and_then(|text| output::stdout(&text));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            let code = match &failure {
                CliFailure::Usage(_) => 2,
                _ => 1,
            };
            if writeln!(io::stderr().lock(), "{failure}").is_err() {
                return ExitCode::from(1);
            }
            ExitCode::from(code)
        }
    }
}

fn arguments() -> Result<Vec<String>, UsageFailure> {
    let mut arguments = Vec::new();
    for (position, argument) in std::env::args_os().enumerate().skip(1) {
        let argument = argument.into_string().map_err(|argument| {
            UsageFailure::new(
                arguments.first().cloned().unwrap_or_else(|| "help".into()),
                format!(
                    "argument {position} is not valid UTF-8: {}",
                    argument.to_string_lossy()
                ),
            )
        })?;
        arguments.push(argument);
    }
    Ok(arguments)
}
