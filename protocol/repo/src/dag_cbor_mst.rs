//! DAG-CBOR MST node codec.

use crate::cid_bridge::{cid_to_cbor_tag, decode_cid_tag, decode_optional_cid_tag};
use crate::mst::{MstError, MstNode, MstNodeDecoder, MstNodeEntry};
use neco_cbor::{decode_dag, encode_dag, CborValue};

#[derive(Debug, Clone, Copy, Default)]
pub struct DagCborMstDecoder;

impl MstNodeDecoder for DagCborMstDecoder {
    fn decode_node(&self, bytes: &[u8]) -> Result<MstNode, MstError> {
        let value = decode_dag(bytes).map_err(MstError::InvalidDagCbor)?;
        let node = decode_mst_node(&value)?;
        if encode_mst_node(&node)? != bytes {
            return Err(MstError::NonCanonicalNode);
        }
        Ok(node)
    }
}

pub fn encode_mst_node(node: &MstNode) -> Result<Vec<u8>, MstError> {
    let mut previous_key = Vec::new();
    let mut entries = Vec::with_capacity(node.entries().len());

    for (index, entry) in node.entries().iter().enumerate() {
        let key_bytes = entry.key().as_bytes();
        let prefix_len = if index == 0 {
            0
        } else {
            shared_prefix_len(&previous_key, key_bytes)
        };
        let suffix = key_bytes
            .get(prefix_len..)
            .ok_or(MstError::InvalidPrefixLength)?
            .to_vec();
        entries.push(CborValue::Map(vec![
            (CborValue::Text("k".into()), CborValue::Bytes(suffix)),
            (
                CborValue::Text("p".into()),
                CborValue::Unsigned(prefix_len as u64),
            ),
            (
                CborValue::Text("t".into()),
                match entry.tree() {
                    Some(cid) => cid_to_cbor_tag(cid).map_err(MstError::InvalidCid)?,
                    None => CborValue::Null,
                },
            ),
            (
                CborValue::Text("v".into()),
                cid_to_cbor_tag(entry.value()).map_err(MstError::InvalidCid)?,
            ),
        ]));
        previous_key = key_bytes.to_vec();
    }

    encode_dag(&CborValue::Map(vec![
        (CborValue::Text("e".into()), CborValue::Array(entries)),
        (
            CborValue::Text("l".into()),
            match node.left() {
                Some(cid) => cid_to_cbor_tag(cid).map_err(MstError::InvalidCid)?,
                None => CborValue::Null,
            },
        ),
    ]))
    .map_err(MstError::EncodeFailed)
}

fn decode_mst_node(value: &CborValue) -> Result<MstNode, MstError> {
    let entries = value
        .get("e")
        .and_then(CborValue::as_array)
        .ok_or(MstError::InvalidStructure)?;
    let left = decode_optional_cid_tag(value.get("l").ok_or(MstError::InvalidStructure)?)
        .map_err(MstError::InvalidCid)?;

    let mut previous_key = Vec::new();
    let mut decoded_entries = Vec::with_capacity(entries.len());

    for (index, entry) in entries.iter().enumerate() {
        let prefix_len = entry
            .get("p")
            .and_then(CborValue::as_unsigned)
            .ok_or(MstError::InvalidStructure)? as usize;
        let suffix = entry
            .get("k")
            .and_then(CborValue::as_bytes)
            .ok_or(MstError::InvalidStructure)?;

        if index == 0 && prefix_len != 0 {
            return Err(MstError::InvalidPrefixLength);
        }
        if prefix_len > previous_key.len() {
            return Err(MstError::InvalidPrefixLength);
        }
        if suffix.is_empty() {
            return Err(MstError::InvalidStructure);
        }

        let mut full_key = previous_key
            .get(..prefix_len)
            .ok_or(MstError::InvalidPrefixLength)?
            .to_vec();
        full_key.extend_from_slice(suffix);
        let full_key_string = std::str::from_utf8(&full_key)
            .map_err(MstError::InvalidUtf8)?
            .to_owned();

        if !previous_key.is_empty() && previous_key.as_slice() >= full_key.as_slice() {
            return Err(MstError::UnsortedKeys);
        }

        let value_cid = decode_cid_tag(entry.get("v").ok_or(MstError::InvalidStructure)?)
            .map_err(MstError::InvalidCid)?;
        let tree = decode_optional_cid_tag(entry.get("t").ok_or(MstError::InvalidStructure)?)
            .map_err(MstError::InvalidCid)?;

        decoded_entries.push(MstNodeEntry::new(full_key_string, value_cid, tree));
        previous_key = full_key;
    }

    Ok(MstNode::new(left, decoded_entries))
}

fn shared_prefix_len(left: &[u8], right: &[u8]) -> usize {
    left.iter()
        .zip(right.iter())
        .take_while(|(left, right)| left == right)
        .count()
}
