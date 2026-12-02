use neco_atproto_generator::preset::{self, PresetFailure, PresetSelection};
use std::path::PathBuf;
fn profile_root() -> PathBuf {
    preset::default_root()
}
fn selection() -> PresetSelection {
    preset::select(&profile_root()).unwrap()
}
#[test]
fn admission_preserves_reference_sources_and_trusted_bytes() {
    let selected = selection();
    let bytes = selected.trusted_bytes.clone();
    let admitted = preset::admit(selected.clone(), &bytes).unwrap();
    assert_eq!(admitted.selection().trusted_bytes, bytes);
    assert_eq!(admitted.profile().reference, selected.expected_reference);
    assert_eq!(admitted.profile().source_refs, selected.expected_sources);
    assert_eq!(admitted.profile().source_refs.len(), 14);
    assert_eq!(
        admitted.profile().reference.content_digest,
        "fd9932c6520dec75975131d25ad0d5624c4f8979e035ee15eee9381008c95af2"
    );
}
#[test]
fn admission_rejects_a_single_changed_byte_before_decode() {
    let selected = selection();
    let mut bytes = selected.trusted_bytes.clone();
    bytes.push(b' ');
    assert!(matches!(
        preset::admit(selected, &bytes),
        Err(PresetFailure::Bytes { .. })
    ));
}
#[test]
fn admission_checks_each_reference_component_independently() {
    for component in 0..3 {
        let mut selected = selection();
        let bytes = selected.trusted_bytes.clone();
        match component {
            0 => selected.expected_reference.identity.push('x'),
            1 => selected.expected_reference.revision.push('x'),
            _ => selected.expected_reference.content_digest = "0".repeat(64),
        }
        assert!(matches!(
            preset::admit(selected, &bytes),
            Err(PresetFailure::Reference { .. })
        ));
    }
}
#[test]
fn admission_checks_source_provenance_separately_from_reference() {
    for component in 0..4 {
        let mut selected = selection();
        let bytes = selected.trusted_bytes.clone();
        let source = &mut selected.expected_sources[0];
        match component {
            0 => source.repository.push('x'),
            1 => source.revision.push('x'),
            2 => source.path.push('x'),
            _ => source.content_digest = "0".repeat(64),
        }
        assert!(matches!(
            preset::admit(selected, &bytes),
            Err(PresetFailure::Sources { .. })
        ));
    }
}
#[test]
fn admission_retains_utf8_wire_and_profile_failure_provenance() {
    for bytes in [vec![0xff], b"{".to_vec()] {
        let mut selected = selection();
        selected.trusted_bytes = bytes.clone();
        let failure = preset::admit(selected, &bytes).unwrap_err();
        assert!(matches!(
            failure,
            PresetFailure::Utf8 { .. } | PresetFailure::Wire { .. }
        ));
    }
    let mut selected = selection();
    let mut wire: serde_json::Value = serde_json::from_slice(&selected.trusted_bytes).unwrap();
    wire["integer_domains"] = serde_json::json!([]);
    let bytes = serde_json::to_vec(&wire).unwrap();
    selected.trusted_bytes = bytes.clone();
    let failure = preset::admit(selected, &bytes).unwrap_err();
    let PresetFailure::Profile { path, cause } = failure else {
        panic!("profile predicate failure required")
    };
    assert!(path.ends_with("atproto-data-model/profile.json"));
    assert!(!cause.location.is_empty());
}
