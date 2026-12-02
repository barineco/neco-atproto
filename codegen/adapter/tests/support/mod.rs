pub fn profile() -> necoherence::type_signatures::ValueSemanticProfile {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../inputs/profile/atproto-data-model/profile.json");
    necoherence::semantic_exchange::decode_value_profile(&std::fs::read_to_string(path).unwrap())
        .unwrap()
}
