use neco_atproto_generator::input;
use serde_json::Value;
use std::{
    env, fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

struct Temporary(PathBuf);
impl Temporary {
    fn new() -> Self {
        static NEXT_ALLOCATION: AtomicU64 = AtomicU64::new(0);
        let allocation = NEXT_ALLOCATION.fetch_add(1, Ordering::Relaxed);
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = env::temp_dir().join(format!(
            "atproto-input-rejections-{}-{unique}-{allocation}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn copy(source: &Path, target: &Path) {
    fs::create_dir_all(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        assert!(!kind.is_symlink());
        if kind.is_dir() {
            copy(&entry.path(), &target.join(entry.file_name()));
        } else {
            fs::copy(entry.path(), target.join(entry.file_name())).unwrap();
        }
    }
}

#[test]
fn temporary_allocations_are_unique_across_parallel_threads() {
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let allocations = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let barrier = barrier.clone();
                scope.spawn(move || {
                    barrier.wait();
                    (0..32).map(|_| Temporary::new()).collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });
    let paths: std::collections::BTreeSet<_> =
        allocations.iter().map(|allocation| &allocation.0).collect();
    assert_eq!(allocations.len(), 256);
    assert_eq!(paths.len(), allocations.len());
    assert!(allocations.iter().all(|allocation| allocation.0.is_dir()));
}
#[test]
#[ignore = "requires versioned source roots"]
fn seven_modified_inputs_are_rejected_before_translation() {
    let source =
        PathBuf::from(env::var("ATPROTO_LEXICON_SOURCE").expect("versioned Lexicon source root"));
    let protocol =
        PathBuf::from(env::var("ATPROTO_PROTOCOL_SOURCE").expect("versioned protocol source root"));
    let permission = PathBuf::from(
        env::var("ATPROTO_PERMISSION_SOURCE").expect("versioned permission source root"),
    );
    let original = input::verify(&source, &protocol, &permission).unwrap();
    assert!(!original.documents.is_empty());
    let temporary = Temporary::new();
    let a = temporary.0.join("lexicons");
    let b = temporary.0.join("protocol");
    copy(&source, &a);
    copy(&protocol, &b);
    let manifest: Value =
        serde_json::from_slice(&fs::read(a.join("source-manifest.json")).unwrap()).unwrap();
    let cache = manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["kind"] == "lexicon")
        .unwrap()["cache"]
        .as_str()
        .unwrap();
    let cache_path = a.join(cache);
    let mut rejected = 0;
    for (path, expected) in [
        (a.join("selection.json"), "SelectionMismatch"),
        (a.join("source-manifest.json"), "ManifestDigestMismatch"),
        (b.join("source-manifest.json"), "ManifestDigestMismatch"),
    ] {
        let bytes = fs::read(&path).unwrap();
        let mut changed = bytes.clone();
        changed.push(b' ');
        fs::write(&path, changed).unwrap();
        let error = input::verify(&a, &b, &permission).err().unwrap();
        assert_eq!(format!("{:?}", error.condition), expected);
        fs::write(path, bytes).unwrap();
        rejected += 1;
    }
    let bytes = fs::read(&cache_path).unwrap();
    fs::remove_file(&cache_path).unwrap();
    assert_eq!(
        format!(
            "{:?}",
            input::verify(&a, &b, &permission).err().unwrap().condition
        ),
        "Read"
    );
    rejected += 1;
    let mut changed = bytes.clone();
    changed[0] = b'[';
    fs::write(&cache_path, changed).unwrap();
    assert_eq!(
        format!(
            "{:?}",
            input::verify(&a, &b, &permission).err().unwrap().condition
        ),
        "Sha256Mismatch"
    );
    rejected += 1;
    fs::write(&cache_path, &bytes[..bytes.len() - 1]).unwrap();
    assert_eq!(
        format!(
            "{:?}",
            input::verify(&a, &b, &permission).err().unwrap().condition
        ),
        "BytesMismatch"
    );
    rejected += 1;
    fs::remove_file(&cache_path).unwrap();
    let outside = temporary.0.join("outside.json");
    fs::write(&outside, &bytes).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &cache_path).unwrap();
    assert_eq!(
        format!(
            "{:?}",
            input::verify(&a, &b, &permission).err().unwrap().condition
        ),
        "PathEscape"
    );
    rejected += 1;
    assert_eq!(rejected, 7);
}

#[test]
#[ignore = "requires versioned permission source root"]
fn product_identity_rules_and_inherited_rows_are_pinned() {
    let permission = PathBuf::from(env::var("ATPROTO_PERMISSION_SOURCE").unwrap());
    let temporary = Temporary::new();
    copy(&permission, &temporary.0.join("input"));
    let root = temporary.0.join("input");
    let path = root.join("source-manifest.json");
    let original = fs::read(&path).unwrap();
    let manifest: Value = serde_json::from_slice(&original).unwrap();
    for field in ["product_library_identity", "product_revision"] {
        let mut changed = manifest.clone();
        changed["identity_rules"][field] = serde_json::json!("forged");
        fs::write(&path, serde_json::to_vec(&changed).unwrap()).unwrap();
        let error = input::verify_product_manifest(&root).unwrap_err();
        assert_eq!(format!("{:?}", error.condition), "ManifestDigestMismatch");
    }
    for policy in ["document_policy", "external_condition_policy"] {
        let mut changed = manifest.clone();
        changed[policy]["sha256"] = serde_json::json!("0".repeat(64));
        fs::write(&path, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert_eq!(
            format!(
                "{:?}",
                input::verify_product_manifest(&root).unwrap_err().condition
            ),
            "ManifestDigestMismatch"
        );
        changed.as_object_mut().unwrap().remove(policy);
        fs::write(&path, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert_eq!(
            format!(
                "{:?}",
                input::verify_product_manifest(&root).unwrap_err().condition
            ),
            "ManifestDigestMismatch"
        );
    }
    let mut changed = manifest;
    changed["inherited_inputs"][0]["revision"] = serde_json::json!("forged");
    fs::write(&path, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert_eq!(
        format!(
            "{:?}",
            input::verify_product_manifest(&root).unwrap_err().condition
        ),
        "ManifestDigestMismatch"
    );
    fs::write(&path, original).unwrap();
    input::verify_product_manifest(&root).unwrap();
}

#[test]
#[ignore = "requires versioned permission source root"]
fn document_and_external_policy_cache_bytes_are_required_and_pinned() {
    let permission = PathBuf::from(env::var("ATPROTO_PERMISSION_SOURCE").unwrap());
    let temporary = Temporary::new();
    let root = temporary.0.join("input");
    copy(&permission, &root);
    let manifest = input::verify_product_manifest(&root).unwrap();
    for policy in ["document_policy", "external_condition_policy"] {
        let cache = root.join(manifest[policy]["cache"].as_str().unwrap());
        let original = fs::read(&cache).unwrap();
        let mut changed = original.clone();
        changed[0] ^= 1;
        fs::write(&cache, changed).unwrap();
        assert_eq!(
            format!(
                "{:?}",
                input::verify_product_manifest(&root).unwrap_err().condition
            ),
            "Sha256Mismatch"
        );
        fs::write(&cache, &original[..original.len() - 1]).unwrap();
        assert_eq!(
            format!(
                "{:?}",
                input::verify_product_manifest(&root).unwrap_err().condition
            ),
            "BytesMismatch"
        );
        fs::remove_file(&cache).unwrap();
        assert_eq!(
            format!(
                "{:?}",
                input::verify_product_manifest(&root).unwrap_err().condition
            ),
            "Read"
        );
        fs::write(cache, original).unwrap();
        input::verify_product_manifest(&root).unwrap();
    }
}
