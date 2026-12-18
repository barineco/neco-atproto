use k256::ecdsa::signature::hazmat::{PrehashSigner as _, PrehashVerifier as _};
use neco_atproto_core::Cid;
use neco_atproto_identity::{DidKeyVerifyFailure, EcdsaSignature, KeyAlgorithm, ParsedDidKey, SRule};
use neco_atproto_repo::blockstore::MemoryBlockStore;
use neco_atproto_repo::{
    sign_commit, verify_commit_signature, P256CommitSigner, SecpCommitSigner, SigningKey,
    UnsignedCommitData, VerifiedUnsignedCommit,
};
use neco_cid::{Base, Codec};
use neco_sha2::Sha256;
use proptest::prelude::*;
use sha2::Digest as _;

fn secp256k1_scalar_strategy() -> impl Strategy<Value = [u8; 32]> {
    any::<[u8; 32]>().prop_filter_map("valid secp256k1 secret scalar", |mut bytes| {
        if bytes.iter().all(|b| *b == 0) {
            bytes[31] = 1;
        }
        k256::SecretKey::from_slice(&bytes).ok().map(|_| bytes)
    })
}

fn p256_scalar_strategy() -> impl Strategy<Value = [u8; 32]> {
    any::<[u8; 32]>().prop_filter_map("valid P-256 secret scalar", |mut bytes| {
        if bytes.iter().all(|b| *b == 0) {
            bytes[31] = 1;
        }
        p256::SecretKey::from_slice(&bytes).ok().map(|_| bytes)
    })
}

fn secp256k1_malleate_high_s(sig: [u8; 64]) -> Option<[u8; 64]> {
    let k_sig = k256::ecdsa::Signature::from_slice(&sig).ok()?;
    let s = k_sig.s();
    let neg_s = -*s;
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&sig[..32]);
    out[32..].copy_from_slice(&neg_s.to_bytes());
    if out == sig {
        None
    } else {
        Some(out)
    }
}

fn p256_malleate_high_s(sig: [u8; 64]) -> Option<[u8; 64]> {
    let p_sig = p256::ecdsa::Signature::from_slice(&sig).ok()?;
    let s = p_sig.s();
    let neg_s = -*s;
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&sig[..32]);
    out[32..].copy_from_slice(&neg_s.to_bytes());
    if out == sig {
        None
    } else {
        Some(out)
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn secp256k1_keys_signatures_low_s_and_rejections_match_k256(
        secret_bytes in secp256k1_scalar_strategy(),
        message in prop::collection::vec(any::<u8>(), 0..512),
        flip_index in 0usize..64,
        flip_bit in 0u8..8,
    ) {
        let neco_sk = neco_secp::SecretKey::from_bytes(secret_bytes).unwrap();
        let ref_sk = k256::ecdsa::SigningKey::from_slice(&secret_bytes).unwrap();

        let neco_pk = neco_sk.public_key().unwrap();
        let ref_pk = ref_sk.verifying_key();
        let neco_pk_bytes = neco_pk.to_sec1_bytes();
        let parsed_neco_pk = ParsedDidKey::new(KeyAlgorithm::Secp256k1, &neco_pk_bytes).unwrap();
        let ref_pk_point = ref_pk.to_encoded_point(true);
        prop_assert_eq!(neco_pk_bytes.as_slice(), ref_pk_point.as_bytes());

        let neco_digest = Sha256::digest(&message).unwrap();
        let ref_digest: [u8; 32] = sha2::Sha256::digest(&message).into();
        prop_assert_eq!(neco_digest, ref_digest);

        let neco_sig = neco_sk.sign_ecdsa_prehash(neco_digest).unwrap();
        let ref_sig: k256::ecdsa::Signature = ref_sk.sign_prehash(&ref_digest).unwrap();
        let ref_normalized = ref_sig.normalize_s().unwrap_or(ref_sig);
        let ref_sig_bytes: [u8; 64] = ref_normalized.to_bytes().into();
        prop_assert_eq!(neco_sig.to_bytes(), ref_sig_bytes);

        let parsed_for_ref = k256::ecdsa::Signature::from_slice(&neco_sig.to_bytes()).unwrap();
        prop_assert!(ref_pk.verify_prehash(&ref_digest, &parsed_for_ref).is_ok());

        let parsed_for_neco = EcdsaSignature::from_bytes(&ref_sig_bytes).unwrap();
        prop_assert!(parsed_neco_pk
            .verify_prehash(&neco_digest, &parsed_for_neco, SRule::LowSRequired)
            .is_ok());

        if let Some(high_s) = secp256k1_malleate_high_s(neco_sig.to_bytes()) {
            let high_neco = EcdsaSignature::from_bytes(&high_s).unwrap();
            prop_assert_eq!(
                parsed_neco_pk.verify_prehash(&neco_digest, &high_neco, SRule::LowSRequired),
                Err(DidKeyVerifyFailure::HighSRejected {
                    algorithm: KeyAlgorithm::Secp256k1
                })
            );
            let high_ref = k256::ecdsa::Signature::from_slice(&high_s).unwrap();
            prop_assert!(ref_pk.verify_prehash(&ref_digest, &high_ref).is_err());
        }

        let mut tampered = neco_sig.to_bytes();
        tampered[flip_index] ^= 1u8 << flip_bit;
        let tampered_neco = EcdsaSignature::from_bytes(&tampered).unwrap();
        prop_assert!(parsed_neco_pk
            .verify_prehash(&neco_digest, &tampered_neco, SRule::LowSRequired)
            .is_err());
        if let Ok(tampered_ref) = k256::ecdsa::Signature::from_slice(&tampered) {
            prop_assert!(ref_pk.verify_prehash(&ref_digest, &tampered_ref).is_err());
        }

        let mut flipped_digest = neco_digest;
        flipped_digest[flip_index % 32] ^= 1u8 << flip_bit;
        let neco_sig_wrapped = EcdsaSignature::from_bytes(&neco_sig.to_bytes()).unwrap();
        prop_assert_eq!(
            parsed_neco_pk.verify_prehash(&flipped_digest, &neco_sig_wrapped, SRule::LowSRequired),
            Err(DidKeyVerifyFailure::SignatureMismatch {
                algorithm: KeyAlgorithm::Secp256k1
            })
        );
        prop_assert!(ref_pk.verify_prehash(&flipped_digest, &parsed_for_ref).is_err());
    }

    #[test]
    fn p256_keys_signatures_low_s_and_rejections_match_p256_crate(
        secret_bytes in p256_scalar_strategy(),
        message in prop::collection::vec(any::<u8>(), 0..512),
        flip_index in 0usize..64,
        flip_bit in 0u8..8,
    ) {
        let neco_sk = neco_p256::SecretKey::from_bytes(secret_bytes).unwrap();
        let ref_sk = p256::ecdsa::SigningKey::from_slice(&secret_bytes).unwrap();

        let neco_pk = neco_sk.public_key().unwrap();
        let ref_pk = ref_sk.verifying_key();
        let neco_pk_bytes = neco_pk.to_sec1_bytes();
        let parsed_neco_pk = ParsedDidKey::new(KeyAlgorithm::P256, &neco_pk_bytes).unwrap();
        let ref_pk_point = ref_pk.to_encoded_point(true);
        prop_assert_eq!(neco_pk_bytes.as_slice(), ref_pk_point.as_bytes());

        let digest = Sha256::digest(&message).unwrap();
        let neco_sig = neco_sk.sign_ecdsa_prehash(digest).unwrap();
        let ref_sig: p256::ecdsa::Signature = ref_sk.sign_prehash(&digest).unwrap();
        let ref_normalized = ref_sig.normalize_s().unwrap_or(ref_sig);
        let ref_sig_bytes: [u8; 64] = ref_normalized.to_bytes().into();
        prop_assert_eq!(neco_sig.to_bytes(), ref_sig_bytes);

        let parsed_for_ref = p256::ecdsa::Signature::from_slice(&neco_sig.to_bytes()).unwrap();
        prop_assert!(ref_pk.verify_prehash(&digest, &parsed_for_ref).is_ok());

        let parsed_for_neco = EcdsaSignature::from_bytes(&ref_sig_bytes).unwrap();
        prop_assert!(parsed_neco_pk
            .verify_prehash(&digest, &parsed_for_neco, SRule::LowSRequired)
            .is_ok());

        if let Some(high_s) = p256_malleate_high_s(neco_sig.to_bytes()) {
            let high_neco = EcdsaSignature::from_bytes(&high_s).unwrap();
            prop_assert_eq!(
                parsed_neco_pk.verify_prehash(&digest, &high_neco, SRule::LowSRequired),
                Err(DidKeyVerifyFailure::HighSRejected {
                    algorithm: KeyAlgorithm::P256
                })
            );
        }

        let mut tampered = neco_sig.to_bytes();
        tampered[flip_index] ^= 1u8 << flip_bit;
        let tampered_neco = EcdsaSignature::from_bytes(&tampered).unwrap();
        prop_assert!(parsed_neco_pk
            .verify_prehash(&digest, &tampered_neco, SRule::LowSRequired)
            .is_err());
        if let Ok(tampered_ref) = p256::ecdsa::Signature::from_slice(&tampered) {
            prop_assert!(ref_pk.verify_prehash(&digest, &tampered_ref).is_err());
        }
    }

    #[test]
    fn commit_v3_signatures_cross_verify_with_k256_and_p256(
        k256_secret in secp256k1_scalar_strategy(),
        p256_secret in p256_scalar_strategy(),
        data_seed in prop::collection::vec(any::<u8>(), 1..64),
        prev_seed in prop::option::of(prop::collection::vec(any::<u8>(), 1..64)),
    ) {
        let data_cid_text = neco_cid::Cid::compute(Codec::DagCbor, &data_seed)
            .unwrap()
            .to_multibase(Base::Base32Lower);
        let data_cid = Cid::new(data_cid_text).unwrap();
        let prev_cid = prev_seed.map(|seed| {
            let text = neco_cid::Cid::compute(Codec::DagCbor, &seed)
                .unwrap()
                .to_multibase(Base::Base32Lower);
            Cid::new(text).unwrap()
        });
        let unsigned = UnsignedCommitData::new(
            "did:plc:z72i7hdynmk6r22z27h6tvur".to_owned(),
            "3jzfcijpj2z2a".to_owned(),
            data_cid,
            prev_cid,
        )
        .unwrap();
        let verified_unsigned = VerifiedUnsignedCommit::new(&unsigned).unwrap();
        let prehash = verified_unsigned.prehash().unwrap();

        let secp_signer =
            SecpCommitSigner::new(neco_secp::SecretKey::from_bytes(k256_secret).unwrap());
        let mut store = MemoryBlockStore::new();
        let (signed_k, _cid_k) = sign_commit(&secp_signer, &unsigned, &mut store).unwrap();
        let neco_k_pub = secp_signer.public_key().unwrap();
        let key_k = SigningKey::new(KeyAlgorithm::Secp256k1, &neco_k_pub.to_sec1_bytes()).unwrap();
        prop_assert!(verify_commit_signature(&signed_k, &key_k).is_ok());

        let ref_k_sk = k256::ecdsa::SigningKey::from_slice(&k256_secret).unwrap();
        let ref_k_sig = k256::ecdsa::Signature::from_slice(signed_k.sig().as_bytes()).unwrap();
        prop_assert!(ref_k_sk.verifying_key().verify_prehash(&prehash, &ref_k_sig).is_ok());

        let p256_signer =
            P256CommitSigner::new(neco_p256::SecretKey::from_bytes(p256_secret).unwrap());
        let (signed_p, _cid_p) = sign_commit(&p256_signer, &unsigned, &mut store).unwrap();
        let neco_p_pub = p256_signer.public_key().unwrap();
        let key_p = SigningKey::new(KeyAlgorithm::P256, &neco_p_pub.to_sec1_bytes()).unwrap();
        prop_assert!(verify_commit_signature(&signed_p, &key_p).is_ok());

        let ref_p_sk = p256::ecdsa::SigningKey::from_slice(&p256_secret).unwrap();
        let ref_p_sig = p256::ecdsa::Signature::from_slice(signed_p.sig().as_bytes()).unwrap();
        prop_assert!(ref_p_sk.verifying_key().verify_prehash(&prehash, &ref_p_sig).is_ok());

        prop_assert!(verify_commit_signature(&signed_k, &key_p).is_err());
        prop_assert!(verify_commit_signature(&signed_p, &key_k).is_err());
    }
}
