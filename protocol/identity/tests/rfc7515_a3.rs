// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

#[test]
fn rfc7515_a3_curve_primitive_rejects_high_s() {
    let x =
        neco_base64::decode_url_strict("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU").expect("x");
    let y =
        neco_base64::decode_url_strict("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0").expect("y");
    let mut sec1 = [0u8; 33];
    sec1[0] = if (y[31] & 1) == 1 { 0x03 } else { 0x02 };
    sec1[1..33].copy_from_slice(&x);
    let public_key = neco_p256::PublicKey::from_sec1_bytes(&sec1).expect("RFC 7515 A.3 key");

    let signing_input = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
    let digest = neco_sha2::Sha256::digest(signing_input.as_bytes()).expect("sha256");

    let sig_bytes = neco_base64::decode_url_strict(
        "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q",
    )
    .expect("sig");
    let raw_sig: [u8; 64] = sig_bytes.try_into().expect("64 bytes");
    let signature = neco_p256::EcdsaSignature::from_bytes(raw_sig);

    assert_eq!(
        public_key.verify_ecdsa_prehash(digest, &signature),
        Err(neco_p256::P256Error::InvalidSignature)
    );
}
