use crate::error::DatumError;
use neco_atproto_core::Cid;

pub(crate) fn encode_symbol(
    data: &[u8],
    max_symbol_len: Option<usize>,
) -> Result<Vec<u8>, DatumError> {
    let len = u16::try_from(data.len()).map_err(|_| {
        DatumError::InvalidArgument(
            "parity payload exceeds the two-byte length prefix capacity".to_owned(),
        )
    })?;

    let capacity = max_symbol_len.unwrap_or(data.len() + 2);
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
    if symbol.len() < 2 {
        return Err(DatumError::InvalidArgument(
            "parity symbol must contain the two-byte length prefix".to_owned(),
        ));
    }

    let len = usize::from(u16::from_le_bytes([symbol[0], symbol[1]]));
    if len + 2 > symbol.len() {
        return Err(DatumError::InvalidArgument(
            "parity symbol length prefix exceeds available bytes".to_owned(),
        ));
    }

    Ok(symbol[2..2 + len].to_vec())
}

pub(crate) fn cid_matches(cid: &Cid, data: &[u8]) -> Result<bool, DatumError> {
    let expected = neco_cid::Cid::from_multibase(cid.as_str())?;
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
    let rs = ReedSolomon::new(blocks.len() + parity_shards, blocks.len())?;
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
        let data: Vec<Gf256> = encoded_symbols
            .iter()
            .map(|symbol| Gf256(symbol[column]))
            .collect();
        let codeword = rs.encode(&data)?;
        for parity_index in 0..parity_shards {
            parity_columns[parity_index][column] = codeword[data.len() + parity_index].0;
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
    let rs = ReedSolomon::new(data_shards + parity_shards, data_shards)?;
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
                codeword.push(Gf256(symbol[column]));
            }
            for shard in group.parity_shards() {
                if shard.len() != group.max_symbol_len() {
                    return Err(DatumError::InvalidArgument(
                        "parity shard length does not match max_symbol_len".to_owned(),
                    ));
                }
                codeword.push(Gf256(shard[column]));
            }
            rs.correct_erasures(&mut codeword, &erasures)?;
            for &index in &erasures {
                encoded_data[index][column] = codeword[index].0;
            }
        }
    }

    let mut resolved = Vec::with_capacity(data_shards);
    for (index, cid) in group.block_cids().iter().enumerate() {
        let data = if erasures.contains(&index) {
            let recovered = decode_symbol(&encoded_data[index])?;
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
