use neco_cbor::{encode, encode_dag, CborValue};

pub fn encode_frame(kind: &str, body: &CborValue) -> Vec<u8> {
    let header = CborValue::Map(vec![
        (CborValue::Text("op".into()), CborValue::Unsigned(1)),
        (
            CborValue::Text("t".into()),
            CborValue::Text(kind.to_string()),
        ),
    ]);

    let mut frame = encode(&header).unwrap();
    frame.extend_from_slice(&encode_dag(body).unwrap());
    frame
}

#[allow(dead_code)]
pub fn cid_link(bytes: &[u8]) -> CborValue {
    let mut payload = Vec::with_capacity(bytes.len() + 1);
    payload.push(0x00);
    payload.extend_from_slice(bytes);
    CborValue::Tag(42, Box::new(CborValue::Bytes(payload)))
}
