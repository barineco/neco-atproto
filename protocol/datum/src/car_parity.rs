use crate::error::DatumError;
use crate::parity::{ParityConfig, ParityGroup};
use crate::parity_codec::{encode_group, recover_group};
use neco_atproto_core::Cid;
use std::collections::HashMap;

const SIDECAR_MAGIC: &[u8; 4] = b"RSPC";
const SIDECAR_VERSION: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarParity {
    config: ParityConfig,
    groups: Vec<ParityGroup>,
}

impl CarParity {
    pub fn new(config: ParityConfig, groups: Vec<ParityGroup>) -> Self {
        Self { config, groups }
    }

    pub fn serialize(&self) -> Result<Vec<u8>, DatumError> {
        if self.groups.len() > 65536 {
            return Err(DatumError::InvalidArgument(
                "parity group count budget exceeded".into(),
            ));
        }
        let mut total = 17usize;
        for group in &self.groups {
            if group.block_cids().len() > self.config.group_size()
                || group.parity_shards().len() != self.config.parity_shards()
            {
                return Err(DatumError::InvalidArgument(
                    "parity group/config mismatch".into(),
                ));
            }
            total = total
                .checked_add(16)
                .and_then(|value| {
                    value.checked_add(
                        group
                            .block_cids()
                            .iter()
                            .map(|cid| cid.as_str().len() + 2)
                            .sum::<usize>(),
                    )
                })
                .and_then(|value| {
                    group
                        .max_symbol_len()
                        .checked_mul(group.parity_shards().len())
                        .and_then(|size| value.checked_add(size))
                })
                .ok_or_else(|| {
                    DatumError::InvalidArgument("parity sidecar budget overflow".into())
                })?;
            if total > 64 * 1024 * 1024 {
                return Err(DatumError::InvalidArgument(
                    "parity sidecar byte budget exceeded".into(),
                ));
            }
        }
        let mut bytes = Vec::new();
        bytes.extend_from_slice(SIDECAR_MAGIC);
        bytes.push(SIDECAR_VERSION);
        push_usize_as_u32(&mut bytes, self.config.group_size())?;
        push_usize_as_u32(&mut bytes, self.config.parity_shards())?;
        push_usize_as_u32(&mut bytes, self.groups.len())?;

        for group in &self.groups {
            bytes.extend_from_slice(&group.group_id().to_le_bytes());
            push_usize_as_u32(&mut bytes, group.block_cids().len())?;
            for cid in group.block_cids() {
                push_cid(&mut bytes, cid)?;
            }
            push_usize_as_u32(&mut bytes, group.parity_shards().len())?;
            push_usize_as_u32(&mut bytes, group.max_symbol_len())?;
            for shard in group.parity_shards() {
                bytes.extend_from_slice(shard);
            }
        }

        Ok(bytes)
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self, DatumError> {
        if bytes.len() > 64 * 1024 * 1024 {
            return Err(DatumError::InvalidArgument(
                "parity sidecar byte budget exceeded".into(),
            ));
        }
        let mut cursor = Cursor::new(bytes);
        cursor.expect_bytes(SIDECAR_MAGIC)?;
        let version = cursor.read_u8()?;
        if version != SIDECAR_VERSION {
            return Err(DatumError::Unsupported(format!(
                "unsupported car parity sidecar version: {version}"
            )));
        }

        let group_size = cursor.read_u32()? as usize;
        let parity_shards = cursor.read_u32()? as usize;
        let group_count = cursor.read_u32()? as usize;
        let config = ParityConfig::new(group_size, parity_shards)?;
        if group_count > 65536 || group_count > bytes.len() / 16 {
            return Err(DatumError::InvalidArgument(
                "parity sidecar group count exceeds bytes/budget".into(),
            ));
        }
        let mut groups = Vec::with_capacity(group_count);

        for _ in 0..group_count {
            let group_id = cursor.read_u32()?;
            let cid_count = cursor.read_u32()? as usize;
            if cid_count == 0 || cid_count > config.group_size() {
                return Err(DatumError::InvalidArgument(
                    "parity CID count exceeds config".into(),
                ));
            }
            let mut block_cids = Vec::with_capacity(cid_count);
            for _ in 0..cid_count {
                block_cids.push(cursor.read_cid()?);
            }
            let shard_count = cursor.read_u32()? as usize;
            let max_symbol_len = cursor.read_u32()? as usize;
            if shard_count != config.parity_shards()
                || !(2..=65537).contains(&max_symbol_len)
                || shard_count
                    .checked_mul(max_symbol_len)
                    .is_none_or(|size| size > bytes.len().saturating_sub(cursor.offset))
            {
                return Err(DatumError::InvalidArgument(
                    "parity shard byte/count budget exceeded".into(),
                ));
            }
            let mut parity_columns = Vec::with_capacity(shard_count);
            for _ in 0..shard_count {
                parity_columns.push(cursor.read_vec(max_symbol_len)?.to_vec());
            }
            groups.push(ParityGroup::new(
                group_id,
                block_cids,
                parity_columns,
                max_symbol_len,
            )?);
        }

        cursor.finish()?;
        Ok(Self { config, groups })
    }

    pub fn config(&self) -> &ParityConfig {
        &self.config
    }

    pub fn groups(&self) -> &[ParityGroup] {
        &self.groups
    }
}

pub fn encode_car_parity(car_bytes: &[u8], config: &ParityConfig) -> Result<Vec<u8>, DatumError> {
    if car_bytes.len() > 256 * 1024 * 1024 {
        return Err(DatumError::InvalidArgument(
            "parity CAR byte budget exceeded".into(),
        ));
    }
    let car = neco_car::parse_v1(car_bytes)
        .map_err(|error| DatumError::InvalidArgument(format!("invalid car: {error}")))?;
    let mut blocks = car
        .blocks()
        .iter()
        .map(|entry| {
            Ok(BlockPayload {
                cid: binary_cid_to_core(entry.cid())?,
                data: entry.data().to_vec(),
            })
        })
        .collect::<Result<Vec<_>, DatumError>>()?;
    blocks.sort_by(|left, right| left.cid.as_str().cmp(right.cid.as_str()));
    blocks.dedup_by(|left, right| left.cid == right.cid && left.data == right.data);
    if blocks.len() > 1_000_000 {
        return Err(DatumError::InvalidArgument(
            "parity CAR block budget exceeded".into(),
        ));
    }

    let mut groups = Vec::new();
    for (group_index, chunk) in blocks.chunks(config.group_size()).enumerate() {
        let Ok(group_id) = u32::try_from(group_index) else {
            return Err(DatumError::InvalidArgument(
                "too many parity groups for u32 group ids".to_owned(),
            ));
        };
        groups.push(encode_group(
            group_id,
            &chunk
                .iter()
                .map(|block| (block.cid.clone(), block.data.clone()))
                .collect::<Vec<_>>(),
            config.parity_shards(),
        )?);
    }

    CarParity::new(config.clone(), groups).serialize()
}

pub fn recover_car(car_bytes: &[u8], parity_bytes: &[u8]) -> Result<Vec<u8>, DatumError> {
    if car_bytes.len() > 256 * 1024 * 1024 {
        return Err(DatumError::InvalidArgument(
            "parity CAR byte budget exceeded".into(),
        ));
    }
    let car = neco_car::parse_v1(car_bytes)
        .map_err(|error| DatumError::InvalidArgument(format!("invalid car: {error}")))?;
    let parity = CarParity::deserialize(parity_bytes)?;
    let mut current_blocks = car
        .blocks()
        .iter()
        .map(|entry| Ok((binary_cid_to_core(entry.cid())?, entry.data().to_vec())))
        .collect::<Result<HashMap<_, _>, DatumError>>()?;

    for group in parity.groups() {
        let resolved = recover_group(group, &current_blocks)?;
        for (cid, data) in resolved {
            current_blocks.insert(cid, data);
        }
    }

    let mut encoded_blocks = current_blocks.into_iter().collect::<Vec<_>>();
    encoded_blocks.sort_by(|left, right| left.0.as_str().cmp(right.0.as_str()));
    let block_refs = encoded_blocks
        .iter()
        .map(|(cid, data)| Ok((core_cid_to_binary(cid)?, data.as_slice())))
        .collect::<Result<Vec<_>, DatumError>>()?;

    neco_car::write_v1(car.roots(), &block_refs)
        .map_err(|error| DatumError::InvalidArgument(format!("failed to encode car: {error}")))
}

struct BlockPayload {
    cid: Cid,
    data: Vec<u8>,
}

fn push_cid(bytes: &mut Vec<u8>, cid: &Cid) -> Result<(), DatumError> {
    let encoded = cid.as_str().as_bytes();
    let Ok(len) = u16::try_from(encoded.len()) else {
        return Err(DatumError::InvalidArgument(
            "cid string exceeds u16 length prefix capacity".to_owned(),
        ));
    };
    bytes.extend_from_slice(&len.to_le_bytes());
    bytes.extend_from_slice(encoded);
    Ok(())
}

fn push_usize_as_u32(bytes: &mut Vec<u8>, value: usize) -> Result<(), DatumError> {
    let Ok(value) = u32::try_from(value) else {
        return Err(DatumError::InvalidArgument(
            "value exceeds u32 capacity".to_owned(),
        ));
    };
    bytes.extend_from_slice(&value.to_le_bytes());
    Ok(())
}

fn binary_cid_to_core(cid: &neco_cid::Cid) -> Result<Cid, DatumError> {
    Cid::new(cid.to_multibase(neco_cid::Base::Base32Lower)).map_err(DatumError::CoreCid)
}

fn core_cid_to_binary(cid: &Cid) -> Result<neco_cid::Cid, DatumError> {
    neco_atproto_repo::cid_bridge::core_cid_to_binary(cid).map_err(DatumError::CidBridge)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), DatumError> {
        let actual = self.read_vec(expected.len())?;
        if actual != expected {
            return Err(DatumError::InvalidArgument(
                "invalid car parity sidecar magic".to_owned(),
            ));
        }
        Ok(())
    }

    fn read_u8(&mut self) -> Result<u8, DatumError> {
        let &[b0] = self.read_vec(1)? else {
            return Err(DatumError::InvalidArgument(
                "unexpected end of car parity sidecar".to_owned(),
            ));
        };
        Ok(b0)
    }

    fn read_u16(&mut self) -> Result<u16, DatumError> {
        let &[b0, b1] = self.read_vec(2)? else {
            return Err(DatumError::InvalidArgument(
                "unexpected end of car parity sidecar".to_owned(),
            ));
        };
        Ok(u16::from_le_bytes([b0, b1]))
    }

    fn read_u32(&mut self) -> Result<u32, DatumError> {
        let &[b0, b1, b2, b3] = self.read_vec(4)? else {
            return Err(DatumError::InvalidArgument(
                "unexpected end of car parity sidecar".to_owned(),
            ));
        };
        Ok(u32::from_le_bytes([b0, b1, b2, b3]))
    }

    fn read_cid(&mut self) -> Result<Cid, DatumError> {
        let len = usize::from(self.read_u16()?);
        let raw = self.read_vec(len)?;
        let multibase = std::str::from_utf8(raw).map_err(|error| {
            DatumError::InvalidArgument(format!("invalid utf-8 in cid string: {error}"))
        })?;
        Cid::new(multibase).map_err(DatumError::CoreCid)
    }

    fn read_vec(&mut self, len: usize) -> Result<&'a [u8], DatumError> {
        let end = self.offset.checked_add(len).ok_or_else(|| {
            DatumError::InvalidArgument("car parity sidecar length overflow".to_owned())
        })?;
        let slice = self.bytes.get(self.offset..end).ok_or_else(|| {
            DatumError::InvalidArgument("unexpected end of car parity sidecar".to_owned())
        })?;
        self.offset = end;
        Ok(slice)
    }

    fn finish(&self) -> Result<(), DatumError> {
        if self.offset == self.bytes.len() {
            return Ok(());
        }

        Err(DatumError::InvalidArgument(
            "trailing bytes in car parity sidecar".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{push_usize_as_u32, CarParity};
    use crate::error::DatumError;
    use std::error::Error;

    #[test]
    fn car_parity_encode_failure_names_condition() {
        let mut bytes = Vec::new();
        let error = push_usize_as_u32(&mut bytes, u32::MAX as usize + 1).unwrap_err();
        assert!(error.source().is_none());
        assert!(matches!(
            error,
            DatumError::InvalidArgument(ref condition) if condition == "value exceeds u32 capacity"
        ));
    }

    #[test]
    fn car_parity_read_failure_names_condition() {
        let truncated = [b'R', b'S', b'P', b'C', 1, 0, 1];
        let error = CarParity::deserialize(&truncated).unwrap_err();
        assert!(error.source().is_none());
        assert!(matches!(
            error,
            DatumError::InvalidArgument(ref condition)
                if condition == "unexpected end of car parity sidecar"
        ));
    }
}
