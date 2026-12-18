use crate::{
    failure::{CliFailure, ConfigFailure},
    invocation::ConfigInvocation,
};
use neco_atproto::{RouteRole, RouteSelection};
use serde_json::{Map, Value};
use std::{
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

#[derive(Clone, Copy)]
enum SettingKind {
    Endpoint(RouteRole),
    Bool,
}

struct Setting {
    key: &'static str,
    default: &'static str,
    kind: SettingKind,
}

const SETTINGS: &[Setting] = &[
    Setting {
        key: "appview-endpoint",
        default: "https://public.api.bsky.app",
        kind: SettingKind::Endpoint(RouteRole::PublicAppView),
    },
    Setting {
        key: "pds-endpoint",
        default: "https://bsky.social",
        kind: SettingKind::Endpoint(RouteRole::PdsPublic),
    },
    Setting {
        key: "plc-directory",
        default: "https://plc.directory",
        kind: SettingKind::Endpoint(RouteRole::PdsPublic),
    },
    Setting {
        key: "confirm-post",
        default: "true",
        kind: SettingKind::Bool,
    },
];

pub fn path() -> Result<PathBuf, CliFailure> {
    let base = match env::var_os("XDG_CONFIG_HOME") {
        Some(base) => PathBuf::from(base),
        None => PathBuf::from(env::var_os("HOME").ok_or_else(|| CliFailure::Io {
            operation: "read environment variable",
            target: PathBuf::from("HOME"),
            kind: io::ErrorKind::NotFound,
        })?)
        .join(".config"),
    };
    Ok(base.join("necosystems/neco-atproto/config.json"))
}

pub fn execute(invocation: ConfigInvocation) -> Result<String, CliFailure> {
    match invocation {
        ConfigInvocation::Path => Ok(format!("{}\n", path()?.display())),
        ConfigInvocation::List => {
            let settings = load(&path()?)?;
            let mut text = String::new();
            for item in SETTINGS {
                let (value, source) = display_value(&settings, item);
                text.push_str(&format!("{}={value} source={source}\n", item.key));
            }
            Ok(text)
        }
        ConfigInvocation::Get { key } => {
            let item = setting(&key).map_err(CliFailure::Config)?;
            let settings = load(&path()?)?;
            let (value, source) = display_value(&settings, item);
            Ok(format!("{key}={value} source={source}\n"))
        }
        ConfigInvocation::Set { key, value } => {
            let item = setting(&key).map_err(CliFailure::Config)?;
            let stored = normalize_value(item, &value).map_err(CliFailure::Config)?;
            let path = path()?;
            let mut settings = load(&path)?;
            let rendered = render_stored(&stored);
            settings.insert(key.clone(), stored);
            save(&path, settings)?;
            Ok(format!("{key}={rendered} source=file\n"))
        }
        ConfigInvocation::Unset { key } => {
            let item = setting(&key).map_err(CliFailure::Config)?;
            let path = path()?;
            let mut settings = load(&path)?;
            if settings.remove(&key).is_some() {
                save(&path, settings)?;
            }
            Ok(format!("{key}={} source=default\n", item.default))
        }
    }
}

pub fn get(key: &str) -> Result<String, CliFailure> {
    let item = setting(key).map_err(CliFailure::Config)?;
    let settings = load(&path()?)?;
    Ok(display_value(&settings, item).0)
}

pub fn confirm_post() -> Result<bool, CliFailure> {
    Ok(get("confirm-post")? == "true")
}

fn setting(key: &str) -> Result<&'static Setting, ConfigFailure> {
    SETTINGS
        .iter()
        .find(|item| item.key == key)
        .ok_or_else(|| ConfigFailure::UnknownKey {
            key: key.to_owned(),
        })
}

fn display_value(settings: &Map<String, Value>, item: &Setting) -> (String, &'static str) {
    match settings.get(item.key) {
        Some(value) => (render_stored(value), "file"),
        None => (item.default.to_owned(), "default"),
    }
}

fn render_stored(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(flag) => flag.to_string(),
        other => other.to_string(),
    }
}

fn normalize_value(item: &Setting, raw: &str) -> Result<Value, ConfigFailure> {
    match item.kind {
        SettingKind::Endpoint(role) => RouteSelection::new(raw, role)
            .map(|route| Value::String(route.origin().as_url().origin().ascii_serialization()))
            .map_err(|source| ConfigFailure::InvalidUrl {
                key: item.key.to_owned(),
                value: raw.to_owned(),
                source: Box::new(source),
            }),
        SettingKind::Bool => match raw {
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            _ => Err(ConfigFailure::InvalidBool {
                key: item.key.to_owned(),
                value: raw.to_owned(),
            }),
        },
    }
}

fn normalize_file_entry(path: &Path, item: &Setting, value: &Value) -> Result<Value, CliFailure> {
    match item.kind {
        SettingKind::Endpoint(_) => {
            let text = value
                .as_str()
                .ok_or_else(|| invalid_file(path, format!("{} must be a string", item.key)))?;
            normalize_value(item, text).map_err(CliFailure::Config)
        }
        SettingKind::Bool => match value {
            Value::Bool(flag) => Ok(Value::Bool(*flag)),
            Value::String(text) => normalize_value(item, text).map_err(CliFailure::Config),
            _ => Err(invalid_file(
                path,
                format!("{} must be a boolean", item.key),
            )),
        },
    }
}

fn load(path: &Path) -> Result<Map<String, Value>, CliFailure> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Map::new()),
        Err(error) => return Err(io_failure("read config file", path, error)),
    };
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|error| invalid_file(path, error.to_string()))?;
    let Value::Object(mut settings) = value else {
        return Err(invalid_file(path, "expected a JSON object".into()));
    };
    for (key, value) in &mut settings {
        let item = setting(key).map_err(|failure| invalid_file(path, failure.to_string()))?;
        *value = normalize_file_entry(path, item, value)?;
    }
    Ok(settings)
}

fn save(path: &Path, settings: Map<String, Value>) -> Result<(), CliFailure> {
    let bytes = serde_json::to_vec_pretty(&Value::Object(settings))
        .map_err(|error| invalid_file(path, error.to_string()))?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid_file(path, "config path must have a parent directory".into()))?;
    fs::create_dir_all(parent)
        .map_err(|error| io_failure("create config directory", parent, error))?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .map_err(|error| io_failure("create temporary config file", parent, error))?;
    let temporary_path = temporary.path().to_owned();
    temporary
        .write_all(&bytes)
        .map_err(|error| io_failure("write temporary config file", &temporary_path, error))?;
    temporary
        .flush()
        .map_err(|error| io_failure("flush temporary config file", &temporary_path, error))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|error| io_failure("sync temporary config file", &temporary_path, error))?;
    temporary
        .persist(path)
        .map_err(|error| io_failure("replace config file", path, error.error))?;
    Ok(())
}

fn invalid_file(path: &Path, detail: String) -> CliFailure {
    CliFailure::Config(ConfigFailure::InvalidFile {
        path: path.to_owned(),
        detail,
    })
}

fn io_failure(operation: &'static str, target: &Path, error: io::Error) -> CliFailure {
    CliFailure::Io {
        operation,
        target: target.to_owned(),
        kind: error.kind(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn endpoint_rejection_preserves_value_and_sdk_failure() {
        let failure = normalize_value(setting("pds-endpoint").unwrap(), "not-a-url").unwrap_err();
        assert!(failure.source().is_some());
        assert!(
            matches!(failure, ConfigFailure::InvalidUrl { key, value, .. }
            if key == "pds-endpoint" && value == "not-a-url")
        );
    }

    #[test]
    fn confirm_post_accepts_booleans_and_rejects_other_values() {
        let item = setting("confirm-post").unwrap();
        assert_eq!(normalize_value(item, "true").unwrap(), Value::Bool(true));
        assert_eq!(normalize_value(item, "false").unwrap(), Value::Bool(false));
        assert!(matches!(
            normalize_value(item, "maybe"),
            Err(ConfigFailure::InvalidBool { key, value })
            if key == "confirm-post" && value == "maybe"
        ));
    }

    #[test]
    fn unknown_file_keys_are_invalid_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.json");
        fs::write(&path, b"{\"unknown\":\"https://example.com\"}").unwrap();
        assert!(matches!(
            load(&path),
            Err(CliFailure::Config(ConfigFailure::InvalidFile { .. }))
        ));
    }
}
