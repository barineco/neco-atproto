use neco_atproto_core::*;
use std::fs;
use std::path::Path;

fn fixture_path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/atproto-interop")
        .join(name)
}

fn read_lines(name: &str) -> Vec<String> {
    let path = fixture_path(name);
    fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect()
}

#[test]
fn interop_handle_syntax() {
    let valid = read_lines("handle_syntax_valid.txt");
    let invalid = read_lines("handle_syntax_invalid.txt");

    for line in &valid {
        assert!(
            Handle::new(line.as_str()).is_ok(),
            "expected valid handle: {line:?}"
        );
    }

    for line in &invalid {
        assert!(
            Handle::new(line.as_str()).is_err(),
            "expected invalid handle: {line:?}"
        );
    }
}

#[test]
fn interop_did_syntax() {
    let valid = read_lines("did_syntax_valid.txt");
    let invalid = read_lines("did_syntax_invalid.txt");

    for line in &valid {
        assert!(
            Did::new(line.as_str()).is_ok(),
            "expected valid DID: {line:?}"
        );
    }

    for line in &invalid {
        assert!(
            Did::new(line.as_str()).is_err(),
            "expected invalid DID: {:?}",
            &line[..line.len().min(80)]
        );
    }
}

#[test]
fn interop_nsid_syntax() {
    let valid = ["com.example.foo", "Com.Example.fooBar", "a.b.c"];
    let invalid = read_lines("nsid_syntax_invalid.txt");
    for line in valid {
        assert!(Nsid::new(line).is_ok(), "expected valid NSID: {line:?}");
    }
    for authority_len in [253, 254, 255] {
        let authority = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(authority_len - 192)
        );
        assert_eq!(authority.len(), authority_len);
        assert_eq!(
            Nsid::new(format!("{authority}.foo")).is_ok(),
            authority_len == 253
        );
    }

    for line in &invalid {
        assert!(
            Nsid::new(line.as_str()).is_err(),
            "expected invalid NSID: {:?}",
            &line[..line.len().min(80)]
        );
    }
}

#[test]
fn interop_aturi_syntax() {
    let valid = read_lines("aturi_syntax_valid.txt");
    let invalid = read_lines("aturi_syntax_invalid.txt");

    for line in &valid {
        assert!(
            AtUri::new(line.as_str()).is_ok(),
            "expected valid AT-URI: {line:?}"
        );
    }

    for line in &invalid {
        assert!(
            AtUri::new(line.as_str()).is_err(),
            "expected invalid AT-URI: {:?}",
            &line[..line.len().min(80)]
        );
    }
}

#[test]
fn interop_tid_syntax() {
    let valid = read_lines("tid_syntax_valid.txt");
    let invalid = read_lines("tid_syntax_invalid.txt");

    for line in &valid {
        assert!(
            Tid::new(line.as_str()).is_ok(),
            "expected valid TID: {line:?}"
        );
    }

    for line in &invalid {
        assert!(
            Tid::new(line.as_str()).is_err(),
            "expected invalid TID: {line:?}"
        );
    }
}

#[test]
fn interop_recordkey_syntax() {
    let valid = read_lines("recordkey_syntax_valid.txt");
    let invalid = read_lines("recordkey_syntax_invalid.txt");

    for line in &valid {
        assert!(
            RecordKey::new(line.as_str()).is_ok(),
            "expected valid RecordKey: {line:?}"
        );
    }

    for line in &invalid {
        assert!(
            RecordKey::new(line.as_str()).is_err(),
            "expected invalid RecordKey: {:?}",
            &line[..line.len().min(80)]
        );
    }
}

#[test]
fn interop_atidentifier_syntax() {
    let valid = read_lines("atidentifier_syntax_valid.txt");
    let invalid = read_lines("atidentifier_syntax_invalid.txt");

    for line in &valid {
        assert!(
            AtIdentifier::new(line.as_str()).is_ok(),
            "expected valid AtIdentifier: {line:?}"
        );
    }

    for line in &invalid {
        assert!(
            AtIdentifier::new(line.as_str()).is_err(),
            "expected invalid AtIdentifier: {line:?}"
        );
    }
}

#[test]
fn interop_datetime_syntax() {
    let valid = read_lines("datetime_syntax_valid.txt");
    let invalid = read_lines("datetime_syntax_invalid.txt");

    for line in &valid {
        assert!(
            Datetime::new(line.as_str()).is_ok(),
            "expected valid Datetime: {line:?}"
        );
    }

    for line in &invalid {
        assert!(
            Datetime::new(line.as_str()).is_err(),
            "expected invalid Datetime: {line:?}"
        );
    }

    let parse_invalid = read_lines("datetime_parse_invalid.txt");
    for line in &parse_invalid {
        assert!(
            Datetime::new(line.as_str()).is_err(),
            "expected semantically invalid Datetime: {line:?}"
        );
    }
}
