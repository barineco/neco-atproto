use crate::error::DatumError;
use neco_atproto_core::Cid;

pub(crate) fn encode_symbol(
    data: &[u8],
    max_symbol_len: Option<usize>,
) -> Result<Vec<u8>, DatumError> {
    let Ok(len) = u16::try_from(data.len()) else {
        return Err(DatumError::InvalidArgument(
            "parity payload exceeds the two-byte length prefix capacity".to_owned(),
        ));
    };

    let capacity = match max_symbol_len {
        Some(len) => len,
        None => data.len() + 2,
    };
    if capacity > u16::MAX as usize + 2 || capacity < data.len() + 2 {
        return Err(DatumError::InvalidArgument(
            "parity symbol byte budget exceeded".into(),
        ));
    }
    let mut symbol = Vec::with_capacity(capacity);
    symbol.extend_from_slice(&len.to_le_bytes());
    symbol.extend_from_slice(data);

    if let Some(max_len) = max_symbol_len {
        if symbol.len() > max_len {
            return Err(DatumError::InvalidArgument(
                "parity payload exceeds group max_symbol_len".to_owned(),
            ));
        }
        symbol.resize(max_len, 0);
    }

    Ok(symbol)
}

pub(crate) fn decode_symbol(symbol: &[u8]) -> Result<Vec<u8>, DatumError> {
    let Some(prefix) = symbol.get(..2) else {
        return Err(DatumError::InvalidArgument(
            "parity symbol must contain the two-byte length prefix".to_owned(),
        ));
    };
    let &[b0, b1] = prefix else {
        return Err(DatumError::InvalidArgument(
            "parity symbol must contain the two-byte length prefix".to_owned(),
        ));
    };

    let len = usize::from(u16::from_le_bytes([b0, b1]));
    let Some(end) = 2usize.checked_add(len) else {
        return Err(DatumError::InvalidArgument(
            "parity symbol length prefix exceeds available bytes".to_owned(),
        ));
    };
    let Some(payload) = symbol.get(2..end) else {
        return Err(DatumError::InvalidArgument(
            "parity symbol length prefix exceeds available bytes".to_owned(),
        ));
    };

    Ok(payload.to_vec())
}

pub(crate) fn cid_matches(cid: &Cid, data: &[u8]) -> Result<bool, DatumError> {
    let expected =
        neco_atproto_repo::cid_bridge::core_cid_to_binary(cid).map_err(DatumError::CidBridge)?;
    let actual = neco_atproto_repo::cid_bridge::compute_cid(expected.codec(), data)
        .map_err(DatumError::CidBridge)?;
    Ok(actual == expected)
}

use crate::parity::ParityGroup;
use neco_ecc::ReedSolomon;
use neco_gf256::Gf256;
use std::collections::HashMap;
pub(crate) fn encode_group(
    group_id: u32,
    blocks: &[(Cid, Vec<u8>)],
    parity_shards: usize,
) -> Result<ParityGroup, DatumError> {
    crate::parity::ParityConfig::new(blocks.len(), parity_shards)?;
    for (cid, bytes) in blocks {
        if !cid_matches(cid, bytes)? {
            return Err(DatumError::ParityRecoveryFailed(format!(
                "parity source CID mismatch {}",
                cid.as_str()
            )));
        }
    }
    let rs = ReedSolomon::new(blocks.len() + parity_shards, blocks.len())
        .map_err(DatumError::reed_solomon)?;
    let mut encoded_symbols = Vec::with_capacity(blocks.len());
    let mut max_symbol_len = 2usize;

    for block in blocks {
        let symbol = encode_symbol(&block.1, None)?;
        max_symbol_len = max_symbol_len.max(symbol.len());
        encoded_symbols.push(symbol);
    }

    for symbol in &mut encoded_symbols {
        symbol.resize(max_symbol_len, 0);
    }

    let mut parity_columns = vec![vec![0u8; max_symbol_len]; parity_shards];
    for column in 0..max_symbol_len {
        let data = encoded_symbols
            .iter()
            .map(|symbol| {
                symbol.get(column).copied().map(Gf256).ok_or_else(|| {
                    DatumError::InvalidArgument("parity symbol column out of bounds".to_owned())
                })
            })
            .collect::<Result<Vec<Gf256>, DatumError>>()?;
        let codeword = rs.encode(&data).map_err(DatumError::reed_solomon)?;
        for (parity_index, parity_column) in parity_columns.iter_mut().enumerate() {
            let target = parity_column.get_mut(column).ok_or_else(|| {
                DatumError::InvalidArgument("parity column out of bounds".to_owned())
            })?;
            let value = codeword.get(data.len() + parity_index).ok_or_else(|| {
                DatumError::InvalidArgument("parity codeword shard out of bounds".to_owned())
            })?;
            *target = value.0;
        }
    }

    ParityGroup::new(
        group_id,
        blocks.iter().map(|block| block.0.clone()).collect(),
        parity_columns,
        max_symbol_len,
    )
}

pub(crate) fn recover_group(
    group: &ParityGroup,
    current_blocks: &HashMap<Cid, Vec<u8>>,
) -> Result<Vec<(Cid, Vec<u8>)>, DatumError> {
    let data_shards = group.block_cids().len();
    let parity_shards = group.parity_shards().len();
    let rs = ReedSolomon::new(data_shards + parity_shards, data_shards)
        .map_err(DatumError::reed_solomon)?;
    let mut encoded_data = Vec::with_capacity(data_shards);
    let mut erasures = Vec::new();

    for (index, cid) in group.block_cids().iter().enumerate() {
        match current_blocks.get(cid) {
            Some(data) if cid_matches(cid, data)? => {
                encoded_data.push(encode_symbol(data, Some(group.max_symbol_len()))?);
            }
            _ => {
                encoded_data.push(vec![0; group.max_symbol_len()]);
                erasures.push(index);
            }
        }
    }

    if erasures.len() > parity_shards {
        return Err(DatumError::ParityRecoveryFailed(format!(
            "{} damaged blocks exceeds correction budget of {} parity shards",
            erasures.len(),
            parity_shards
        )));
    }

    if !erasures.is_empty() {
        for column in 0..group.max_symbol_len() {
            let mut codeword = Vec::with_capacity(data_shards + parity_shards);
            for symbol in &encoded_data {
                let byte = symbol.get(column).copied().ok_or_else(|| {
                    DatumError::InvalidArgument("parity symbol column out of bounds".to_owned())
                })?;
                codeword.push(Gf256(byte));
            }
            for shard in group.parity_shards() {
                if shard.len() != group.max_symbol_len() {
                    return Err(DatumError::InvalidArgument(
                        "parity shard length does not match max_symbol_len".to_owned(),
                    ));
                }
                let byte = shard.get(column).copied().ok_or_else(|| {
                    DatumError::InvalidArgument("parity shard column out of bounds".to_owned())
                })?;
                codeword.push(Gf256(byte));
            }
            rs.correct_erasures(&mut codeword, &erasures)
                .map_err(DatumError::reed_solomon)?;
            for &index in &erasures {
                let recovered_byte = codeword.get(index).ok_or_else(|| {
                    DatumError::InvalidArgument("parity codeword index out of bounds".to_owned())
                })?;
                let target = encoded_data
                    .get_mut(index)
                    .and_then(|symbol| symbol.get_mut(column))
                    .ok_or_else(|| {
                        DatumError::InvalidArgument("parity symbol index out of bounds".to_owned())
                    })?;
                *target = recovered_byte.0;
            }
        }
    }

    let mut resolved = Vec::with_capacity(data_shards);
    for (index, cid) in group.block_cids().iter().enumerate() {
        let data = if erasures.contains(&index) {
            let symbol = encoded_data.get(index).ok_or_else(|| {
                DatumError::InvalidArgument("parity symbol index out of bounds".to_owned())
            })?;
            let recovered = decode_symbol(symbol)?;
            if !cid_matches(cid, &recovered)? {
                return Err(DatumError::ParityRecoveryFailed(format!(
                    "recovered block failed CID verification: {}",
                    cid.as_str()
                )));
            }
            recovered
        } else {
            current_blocks
                .get(cid)
                .cloned()
                .ok_or_else(|| DatumError::BlockStore(format!("missing block: {}", cid.as_str())))?
        };
        resolved.push((cid.clone(), data));
    }

    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::{decode_symbol, encode_group};
    use crate::error::DatumError;
    use neco_atproto_core::Cid;
    use neco_atproto_repo::cid_bridge::{binary_cid_to_core, compute_cid};
    use neco_cid::Codec;
    use std::error::Error;

    #[test]
    fn parity_codec_symbol_failure_names_condition() {
        let error = decode_symbol(&[0x42]).unwrap_err();
        assert!(error.source().is_none());
        assert!(matches!(
            error,
            DatumError::InvalidArgument(ref condition)
                if condition == "parity symbol must contain the two-byte length prefix"
        ));
    }

    #[test]
    fn parity_codec_group_failure_names_condition() {
        let cid: Cid =
            binary_cid_to_core(&compute_cid(Codec::Raw, b"expected-block").unwrap()).unwrap();
        let error = encode_group(0, &[(cid.clone(), b"different-bytes".to_vec())], 1).unwrap_err();
        assert!(error.source().is_none());
        let expected = format!("parity source CID mismatch {}", cid.as_str());
        assert!(matches!(
            error,
            DatumError::ParityRecoveryFailed(ref condition) if condition == &expected
        ));
    }
}
