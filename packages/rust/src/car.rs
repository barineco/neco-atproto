use crate::drisl::{
    cid_end, decode_exact, failure, hex, varint, CborProfile, DecodeFailure, DrislValue,
};
use necoherence::semantic_codegen_runtime as rt;

const OPERATION: &str = "com.atproto.sync.getRepo";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarLimits {
    pub max_bytes: usize,
    pub max_blocks: usize,
    pub max_block_bytes: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CarBlock<'a> {
    pub offset: usize,
    pub length: usize,
    pub cid: &'a [u8],
    pub data: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub struct CarEnvelope<'a> {
    pub version: u64,
    pub roots: Vec<&'a [u8]>,
    pub blocks: Vec<CarBlock<'a>>,
}

impl CarEnvelope<'_> {
    pub fn to_normalized_json(&self) -> rt::JsonValue {
        let roots = self
            .roots
            .iter()
            .map(|cid| rt::JsonValue::Str(hex(cid)))
            .collect();
        let blocks = self
            .blocks
            .iter()
            .map(|block| {
                rt::JsonValue::Obj(vec![
                    (
                        "offset".to_owned(),
                        rt::JsonValue::Int(rt::Integer::from(block.offset)),
                    ),
                    (
                        "length".to_owned(),
                        rt::JsonValue::Int(rt::Integer::from(block.length)),
                    ),
                    ("cid".to_owned(), rt::JsonValue::Str(hex(block.cid))),
                    ("data".to_owned(), rt::JsonValue::Str(hex(block.data))),
                ])
            })
            .collect();
        rt::JsonValue::Obj(vec![
            ("kind".to_owned(), rt::JsonValue::Str("car".to_owned())),
            (
                "version".to_owned(),
                rt::JsonValue::Int(rt::Integer::from(self.version)),
            ),
            ("roots".to_owned(), rt::JsonValue::Arr(roots)),
            ("blocks".to_owned(), rt::JsonValue::Arr(blocks)),
        ])
    }
}

pub fn decode_car(bytes: &[u8], limits: CarLimits) -> Result<CarEnvelope<'_>, DecodeFailure> {
    if bytes.len() > limits.max_bytes {
        return Err(failure(OPERATION, "limits", "max_bytes", None));
    }
    let mut position = 0;
    let header_length = read_length(bytes, &mut position, "car_header_varint")?;
    let header_start = position;
    let header_end = position
        .checked_add(header_length)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| {
            failure(
                OPERATION,
                "car_header",
                "truncated_header",
                Some(header_start),
            )
        })?;
    let header_bytes = bytes.get(header_start..header_end).ok_or_else(|| {
        failure(
            OPERATION,
            "car_header",
            "truncated_header",
            Some(header_start),
        )
    })?;
    let header = decode_exact(
        header_bytes,
        OPERATION,
        "car_header",
        header_start,
        CborProfile::DagCbor,
    )?;
    if !matches!(header, DrislValue::Map(_))
        || header.get("version").is_none()
        || header.get("roots").is_none()
    {
        return Err(failure(OPERATION, "car_header", "invalid_header", None));
    }
    if !matches!(header.get("version"), Some(DrislValue::Integer(1))) {
        return Err(failure(OPERATION, "car_header", "invalid_version", None));
    }
    let root_values = match header.get("roots") {
        Some(DrislValue::List(values)) if !values.is_empty() => values,
        _ => return Err(failure(OPERATION, "car_header", "invalid_roots", None)),
    };
    let mut roots = Vec::with_capacity(root_values.len());
    for value in root_values {
        match value {
            DrislValue::Link(cid) => roots.push(*cid),
            _ => return Err(failure(OPERATION, "car_header", "invalid_roots", None)),
        }
    }
    position = header_end;
    let mut blocks = Vec::new();
    while position < bytes.len() {
        let offset = position;
        let section_length = read_length(bytes, &mut position, "car_section_varint")?;
        let end = position
            .checked_add(section_length)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| failure(OPERATION, "car_section", "truncated_section", Some(offset)))?;
        if blocks.len() >= limits.max_blocks {
            return Err(failure(OPERATION, "limits", "max_blocks", None));
        }
        let section = bytes
            .get(position..end)
            .ok_or_else(|| failure(OPERATION, "car_section", "truncated_section", Some(offset)))?;
        let cid_length = cid_end(section, 0)
            .map_err(|condition| failure(OPERATION, "car_cid", condition, Some(position)))?;
        if section_length - cid_length > limits.max_block_bytes {
            return Err(failure(OPERATION, "limits", "max_block_bytes", None));
        }
        let (cid, data) = match (section.get(..cid_length), section.get(cid_length..)) {
            (Some(cid), Some(data)) => (cid, data),
            _ => {
                return Err(failure(
                    OPERATION,
                    "car_cid",
                    "truncated_cid",
                    Some(position),
                ));
            }
        };
        blocks.push(CarBlock {
            offset,
            length: end - offset,
            cid,
            data,
        });
        position = end;
    }
    Ok(CarEnvelope {
        version: 1,
        roots,
        blocks,
    })
}

fn read_length(
    bytes: &[u8],
    position: &mut usize,
    phase: &'static str,
) -> Result<usize, DecodeFailure> {
    let start = *position;
    let value = varint(bytes, position)
        .map_err(|condition| failure(OPERATION, phase, condition, Some(start)))?;
    Ok(usize::try_from(value).unwrap_or(usize::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> CarLimits {
        CarLimits {
            max_bytes: 1024,
            max_blocks: 10,
            max_block_bytes: 1024,
        }
    }

    fn archive(root: &[u8], data: &[u8]) -> Vec<u8> {
        let mut header = vec![
            0xa2, 0x65, b'r', b'o', b'o', b't', b's', 0x81, 0xd8, 0x2a, 0x45, 0,
        ];
        header[10] = 0x40 | (root.len() + 1) as u8;
        header.extend_from_slice(root);
        header.extend_from_slice(&[0x67, b'v', b'e', b'r', b's', b'i', b'o', b'n', 1]);
        let mut bytes = vec![header.len() as u8];
        bytes.extend_from_slice(&header);
        bytes.push((root.len() + data.len()) as u8);
        bytes.extend_from_slice(root);
        bytes.extend_from_slice(data);
        bytes
    }

    #[test]
    fn car_preserves_root_cid_and_opaque_block_boundaries() {
        let cid = [1, 0x55, 0, 0];
        let bytes = archive(&cid, &[0xff, 0, 0x80]);
        let decoded = decode_car(&bytes, limits()).unwrap();
        assert_eq!(decoded.roots, vec![cid.as_slice()]);
        assert_eq!(
            decoded.blocks,
            vec![CarBlock {
                offset: 26,
                length: 8,
                cid: &cid,
                data: &[0xff, 0, 0x80]
            }]
        );
        assert_eq!(
            decoded.to_normalized_json(),
            rt::decode_json(
                r#"{"kind":"car","version":1,"roots":["01550000"],"blocks":[{"offset":26,"length":8,"cid":"01550000","data":"ff0080"}]}"#
            )
            .unwrap()
        );
    }

    #[test]
    fn car_rejects_root_with_trailing_cid_bytes() {
        let bytes = archive(&[1, 0x55, 0, 0, 0], &[]);
        assert_eq!(
            decode_car(&bytes, limits()).unwrap_err().condition,
            "invalid_cid"
        );
    }

    #[test]
    fn car_reports_truncation_and_limits_without_decoding_data() {
        assert_eq!(
            decode_car(&[0x80], limits()).unwrap_err().condition,
            "truncated_varint"
        );
        assert_eq!(
            decode_car(&[3, 0xa2], limits()).unwrap_err().condition,
            "truncated_header"
        );
        let bytes = archive(&[1, 0x55, 0, 0], &[0xff]);
        assert_eq!(
            decode_car(&bytes[..bytes.len() - 1], limits())
                .unwrap_err()
                .condition,
            "truncated_section"
        );
        assert_eq!(
            decode_car(
                &bytes,
                CarLimits {
                    max_bytes: 0,
                    ..limits()
                }
            )
            .unwrap_err()
            .condition,
            "max_bytes"
        );
        assert_eq!(
            decode_car(
                &bytes,
                CarLimits {
                    max_blocks: 0,
                    ..limits()
                }
            )
            .unwrap_err()
            .condition,
            "max_blocks"
        );
        assert_eq!(
            decode_car(
                &bytes,
                CarLimits {
                    max_block_bytes: 0,
                    ..limits()
                }
            )
            .unwrap_err()
            .condition,
            "max_block_bytes"
        );
    }

    #[test]
    fn car_applies_limits_to_data_and_accepts_exact_bounds() {
        let bytes = archive(&[1, 0x55, 0, 0], &[0xff]);
        let envelope = decode_car(
            &bytes,
            CarLimits {
                max_bytes: bytes.len(),
                max_blocks: 1,
                max_block_bytes: 1,
            },
        )
        .unwrap();
        assert_eq!(envelope.blocks[0].data, &[0xff]);
        let empty_bytes = archive(&[1, 0x55, 0, 0], &[]);
        let envelope = decode_car(
            &empty_bytes,
            CarLimits {
                max_bytes: 1024,
                max_blocks: 1,
                max_block_bytes: 0,
            },
        )
        .unwrap();
        assert_eq!(envelope.blocks[0].data, &[] as &[u8]);
        let error = decode_car(
            &bytes[..bytes.len() - 1],
            CarLimits {
                max_blocks: 0,
                ..limits()
            },
        )
        .unwrap_err();
        assert_eq!(
            (error.phase, error.condition, error.offset),
            ("car_section", "truncated_section", Some(26))
        );
    }

    #[test]
    fn car_reports_section_start_for_multibyte_length_and_missing_section_bytes() {
        let mut bytes = archive(&[1, 0x55, 0, 0], &[]);
        bytes.truncate(26);
        bytes.extend_from_slice(&[0x86, 1]);
        let error = decode_car(&bytes, limits()).unwrap_err();
        assert_eq!(
            (error.phase, error.condition, error.offset),
            ("car_section", "truncated_section", Some(26))
        );
        bytes.extend_from_slice(&[1, 0x55, 0, 0]);
        bytes.extend_from_slice(&[0; 129]);
        let error = decode_car(&bytes, limits()).unwrap_err();
        assert_eq!(
            (error.phase, error.condition, error.offset),
            ("car_section", "truncated_section", Some(26))
        );
    }

    #[test]
    fn car_preserves_unresolved_root_presence_and_section_order() {
        let mut bytes = archive(&[1, 0x55, 0, 0], &[0xff]);
        bytes[28] = 0x71;
        let block = bytes[26..].to_vec();
        bytes.extend_from_slice(&block);
        let decoded = decode_car(&bytes, limits()).unwrap();
        assert_eq!(decoded.roots, vec![&[1, 0x55, 0, 0][..]]);
        assert_eq!(decoded.blocks[0].cid, &[1, 0x71, 0, 0]);
        assert_eq!(decoded.blocks[1].cid, decoded.blocks[0].cid);
        assert_eq!(decoded.blocks[1].offset, 32);
    }

    #[test]
    fn car_reports_huge_lengths_as_truncation_and_allows_long_varints() {
        let mut huge = vec![0xff; 12];
        huge.push(1);
        let error = decode_car(&huge, limits()).unwrap_err();
        assert_eq!(
            (error.phase, error.condition, error.offset),
            ("car_header", "truncated_header", Some(13))
        );
        let mut bytes = archive(&[1, 0x55, 0, 0], &[]);
        bytes[0] |= 0x80;
        bytes.insert(1, 0);
        assert_eq!(decode_car(&bytes, limits()).unwrap().blocks[0].offset, 27);
    }
}
