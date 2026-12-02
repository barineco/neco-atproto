use necoherence::{
    semantic_exchange::{self, GenerationFailure},
    semantic_types::{ProfileFailure, ProfileRef, SourceIdentity},
    type_signatures::ValueSemanticProfile,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub const IDENTITY: &str = "atproto-data-model";
#[derive(Debug)]
pub enum PresetFailure {
    Read {
        path: PathBuf,
        cause: std::io::Error,
    },
    Manifest {
        path: PathBuf,
        cause: serde_json::Error,
    },
    Selection {
        path: PathBuf,
        identity: String,
    },
    Digest {
        path: PathBuf,
        expected: String,
        observed: String,
    },
    Bytes {
        path: PathBuf,
        expected: String,
        observed: String,
    },
    Utf8 {
        path: PathBuf,
        cause: std::str::Utf8Error,
    },
    Wire {
        path: PathBuf,
        cause: Box<GenerationFailure>,
    },
    Profile {
        path: PathBuf,
        cause: Box<ProfileFailure>,
    },
    Reference {
        path: PathBuf,
        expected: Box<ProfileRef>,
        observed: Box<ProfileRef>,
    },
    Sources {
        path: PathBuf,
        expected: Vec<SourceIdentity>,
        observed: Vec<SourceIdentity>,
    },
}
impl std::fmt::Display for PresetFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}
impl std::error::Error for PresetFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { cause, .. } => Some(cause),
            Self::Manifest { cause, .. } => Some(cause),
            Self::Utf8 { cause, .. } => Some(cause),
            Self::Wire { cause, .. } => Some(cause.as_ref()),
            _ => None,
        }
    }
}
#[derive(Debug, Clone)]
pub struct PresetSelection {
    pub path: PathBuf,
    pub trusted_bytes: Vec<u8>,
    pub expected_reference: ProfileRef,
    pub expected_sources: Vec<SourceIdentity>,
}
#[derive(Debug, Clone)]
pub struct AdmittedPreset {
    profile: ValueSemanticProfile,
    selection: PresetSelection,
}
impl AdmittedPreset {
    pub fn profile(&self) -> &ValueSemanticProfile {
        &self.profile
    }
    pub fn selection(&self) -> &PresetSelection {
        &self.selection
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    presets: Vec<PresetRow>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PresetRow {
    identity: String,
    revision: String,
    path: String,
    content_digest: String,
    profile_ref_content_digest: String,
    source_refs: Vec<SourceRow>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceRow {
    repository: String,
    revision: String,
    path: String,
    content_digest: String,
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub fn default_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../inputs/profile")
}
pub fn select(profile_root: &Path) -> Result<PresetSelection, PresetFailure> {
    let base = if profile_root.join("manifest.json").is_file() {
        profile_root.to_path_buf()
    } else {
        profile_root.join("presets")
    };
    let path = base.join("manifest.json");
    let bytes = fs::read(&path).map_err(|cause| PresetFailure::Read {
        path: path.clone(),
        cause,
    })?;
    let manifest: Manifest =
        serde_json::from_slice(&bytes).map_err(|cause| PresetFailure::Manifest {
            path: path.clone(),
            cause,
        })?;
    let mut selected = manifest
        .presets
        .into_iter()
        .filter(|row| row.identity == IDENTITY);
    let row = selected.next().ok_or_else(|| PresetFailure::Selection {
        path: path.clone(),
        identity: IDENTITY.into(),
    })?;
    if manifest.schema != "necoherence-presets@1"
        || selected.next().is_some()
        || row.source_refs.len() != 14
        || Path::new(&row.path).is_absolute()
        || Path::new(&row.path)
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err(PresetFailure::Selection {
            path,
            identity: IDENTITY.into(),
        });
    }
    let path = base.join(row.path);
    let trusted_bytes = fs::read(&path).map_err(|cause| PresetFailure::Read {
        path: path.clone(),
        cause,
    })?;
    let observed = digest(&trusted_bytes);
    if observed != row.content_digest {
        return Err(PresetFailure::Digest {
            path,
            expected: row.content_digest,
            observed,
        });
    }
    Ok(PresetSelection {
        path,
        trusted_bytes,
        expected_reference: ProfileRef {
            identity: row.identity,
            revision: row.revision,
            content_digest: row.profile_ref_content_digest,
        },
        expected_sources: row
            .source_refs
            .into_iter()
            .map(|source| SourceIdentity {
                repository: source.repository,
                revision: source.revision,
                path: source.path,
                content_digest: source.content_digest,
            })
            .collect(),
    })
}
pub fn admit(selection: PresetSelection, bytes: &[u8]) -> Result<AdmittedPreset, PresetFailure> {
    let path = &selection.path;
    if bytes != selection.trusted_bytes {
        return Err(PresetFailure::Bytes {
            path: path.clone(),
            expected: digest(&selection.trusted_bytes),
            observed: digest(bytes),
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|cause| PresetFailure::Utf8 {
        path: path.clone(),
        cause,
    })?;
    let profile = semantic_exchange::decode_value_profile(text).map_err(|cause| match cause {
        GenerationFailure::Profile(cause) => PresetFailure::Profile {
            path: path.clone(),
            cause: Box::new(cause),
        },
        cause => PresetFailure::Wire {
            path: path.clone(),
            cause: Box::new(cause),
        },
    })?;
    if profile.reference != selection.expected_reference {
        return Err(PresetFailure::Reference {
            path: path.clone(),
            expected: Box::new(selection.expected_reference),
            observed: Box::new(profile.reference),
        });
    }
    if profile.source_refs != selection.expected_sources {
        return Err(PresetFailure::Sources {
            path: path.clone(),
            expected: selection.expected_sources,
            observed: profile.source_refs,
        });
    }
    Ok(AdmittedPreset { profile, selection })
}
pub fn load(supplier: &Path) -> Result<AdmittedPreset, PresetFailure> {
    let selection = select(supplier)?;
    let bytes = selection.trusted_bytes.clone();
    admit(selection, &bytes)
}
