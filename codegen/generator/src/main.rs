use neco_atproto_generator::{
    closure,
    failure::{Condition, Failure, Result},
    goal_catalog, input, preset, signature_exchange, solve,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    env,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

fn run() -> Result<Value> {
    let mut args = env::args().skip(1);
    let command = args.next().ok_or_else(|| {
        Failure::new(
            "command",
            Condition::Arguments,
            "verify, closure, translate, solve, render, pds-contracts, goal-catalog, or goal-metadata",
            "absent",
        )
    })?;
    if !matches!(
        command.as_str(),
        "verify"
            | "closure"
            | "translate"
            | "solve"
            | "render"
            | "pds-contracts"
            | "goal-catalog"
            | "goal-metadata"
    ) {
        return Err(Failure::new(
            "command",
            Condition::Arguments,
            "verify, closure, translate, solve, render, pds-contracts, goal-catalog, or goal-metadata",
            command,
        ));
    }
    let mut options = BTreeMap::new();
    while let Some(key) = args.next() {
        if !matches!(
            key.as_str(),
            "--source"
                | "--protocol-source"
                | "--permission-source"
                | "--profile-source"
                | "--declaration"
                | "--problems"
                | "--output"
                | "--product"
                | "--product-revision"
                | "--policy-evidence"
                | "--recipe"
                | "--demand"
        ) {
            return Err(Failure::new(
                "option",
                Condition::Arguments,
                "known input or output option",
                key,
            ));
        }
        let value = args
            .next()
            .ok_or_else(|| Failure::new(&key, Condition::Arguments, "option value", "absent"))?;
        if options.insert(key.clone(), value).is_some() {
            return Err(Failure::new(
                key,
                Condition::Arguments,
                "one option value",
                "duplicate",
            ));
        }
    }
    let root = |key: &str| {
        options.get(key).map(PathBuf::from).ok_or_else(|| {
            Failure::new(
                key,
                Condition::Arguments,
                "input directory argument",
                "absent",
            )
        })
    };
    let profile_root = options
        .get("--profile-source")
        .map(PathBuf::from)
        .unwrap_or_else(preset::default_root);
    if command == "pds-contracts" {
        return neco_atproto_generator::pds_contracts::generate(
            &root("--product")?,
            &profile_root,
            &root("--output")?,
            &root("--policy-evidence")?,
            options.get("--product-revision").map(String::as_str),
        );
    }
    let verified = input::verify(
        &root("--source")?,
        &root("--protocol-source")?,
        &root("--permission-source")?,
    )?;
    if command == "verify" {
        return Ok(verified.report);
    }
    let closure = closure::closure(&verified)?;
    if command == "closure" {
        return Ok(closure.report());
    }
    let declaration = options
        .get("--declaration")
        .map(PathBuf::from)
        .unwrap_or_else(signature_exchange::declaration_path);
    let preset = preset::load(&profile_root).map_err(Failure::preset)?;
    let product = signature_exchange::build_product(&verified, &closure, &declaration, &preset)?;
    if command == "solve" {
        let problems = options
            .get("--problems")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("declarations/solver.json")
            });
        return solve::solve(&product, &problems);
    }
    if command == "goal-catalog" || command == "goal-metadata" {
        let output = root("--output")?;
        return goal_catalog::render_catalog(
            &product.signature_library,
            &output,
            options.get("--recipe").map(String::as_str),
            command == "goal-metadata",
        );
    }
    if let Some(output) = options.get("--output") {
        let demand = match options.get("--demand") {
            Some(path) => {
                let bytes = input::read(&PathBuf::from(path))?;
                let text = std::str::from_utf8(&bytes).map_err(|err| {
                    Failure::new(
                        "--demand",
                        Condition::Schema,
                        "UTF-8 demand JSON",
                        "invalid UTF-8",
                    )
                    .with_source(err)
                })?;
                Some(
                    necoherence_generator::materialization::MaterializationDemand::decode_json(
                        text,
                    )
                    .map_err(|err| {
                        Failure::new(
                            "--demand",
                            Condition::Schema,
                            "materialization demand JSON",
                            err,
                        )
                    })?,
                )
            }
            None => None,
        };
        product.write_with_demand(&PathBuf::from(output), demand.as_ref())?;
    }
    product.json()
}
fn main() -> ExitCode {
    let (result, code) = match run() {
        Ok(value) => (value, ExitCode::SUCCESS),
        Err(failure) => (
            json!({"status":"failure","failure":failure}),
            ExitCode::FAILURE,
        ),
    };
    let mut stdout = io::stdout().lock();
    if serde_json::to_writer(&mut stdout, &result)
        .and_then(|()| stdout.write_all(b"\n").map_err(serde_json::Error::io))
        .is_err()
    {
        return ExitCode::FAILURE;
    }
    code
}
