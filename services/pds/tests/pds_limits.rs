//! 宣言済み上限を走査中に適用し、全量をメモリへ置く入力を拒否する検査。
//! 宣言した取り込み上限を境界付き解析が読み取り途中で適用し、上限内の対照は
//! 検出 0 件になることを観測する。

use std::io::Read;

use neco_atproto_pds::inactive_import::{
    MAX_IMPORT_BLOCKS, MAX_IMPORT_BLOCK_BYTES, MAX_IMPORT_BYTES,
};
use neco_atproto_repo::{
    binary_cid_to_core, import_repo_bounded, import_repo_reader_bounded, CarArchive, CarBlock,
    CarDecodeError, ImportRepoLimits,
};

fn declared_limits() -> ImportRepoLimits {
    ImportRepoLimits {
        max_total_bytes: MAX_IMPORT_BYTES,
        max_block_count: MAX_IMPORT_BLOCKS,
        max_block_bytes: MAX_IMPORT_BLOCK_BYTES,
    }
}

fn dag_block(data: &[u8]) -> CarBlock {
    let cid = neco_cid::Cid::compute(neco_cid::Codec::Raw, data).expect("CID");
    CarBlock::new(binary_cid_to_core(&cid).expect("bridge cid"), data.to_vec())
}

/// 先頭要素を根とする v1 の入力を組み立てる。識別子は内容に一致させ、走査が
/// 上限判定へ到達するようにする。
fn car_with_blocks(datas: &[&[u8]]) -> Vec<u8> {
    let blocks: Vec<CarBlock> = datas.iter().map(|data| dag_block(data)).collect();
    let root = blocks[0].cid().clone();
    CarArchive::from_blocks(vec![root], blocks)
        .expect("archive")
        .to_bytes()
        .expect("car bytes")
}

/// 読み取り回数を数える読み手。上限適用の前に全量を読むかどうかを観測する。
struct CountingReader<'a> {
    data: &'a [u8],
    position: usize,
    reads: usize,
}

impl<'a> CountingReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            position: 0,
            reads: 0,
        }
    }
}

impl Read for CountingReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.reads += 1;
        let remaining = &self.data[self.position..];
        let take = remaining.len().min(buffer.len());
        buffer[..take].copy_from_slice(&remaining[..take]);
        self.position += take;
        Ok(take)
    }
}

#[test]
fn import_total_bytes_limit_rejects_before_buffering() {
    let car = car_with_blocks(&[b"root-commit-placeholder"]);

    let mut oversized = CountingReader::new(&car);
    let rejected =
        import_repo_reader_bounded(&mut oversized, MAX_IMPORT_BYTES + 1, declared_limits());
    assert!(matches!(rejected, Err(CarDecodeError::LimitExceeded)));
    assert_eq!(
        oversized.reads, 0,
        "declared payload must not be buffered before the ceiling is applied"
    );

    let mut within = CountingReader::new(&car);
    let outcome = import_repo_reader_bounded(&mut within, car.len(), declared_limits());
    assert!(within.reads > 0, "a bounded payload is scanned");
    assert!(
        !matches!(outcome, Err(CarDecodeError::LimitExceeded)),
        "a payload within the ceiling is not a limit rejection"
    );
}

#[test]
fn import_block_bytes_limit_rejects_during_scan() {
    let block = vec![0x7au8; 4096];
    let car = car_with_blocks(&[&block]);
    let scan_limits = |max_block_bytes: usize| ImportRepoLimits {
        max_total_bytes: MAX_IMPORT_BYTES,
        max_block_count: MAX_IMPORT_BLOCKS,
        max_block_bytes,
    };

    let mut reader = CountingReader::new(&car);
    let rejected = import_repo_reader_bounded(&mut reader, car.len(), scan_limits(block.len() - 1));
    assert!(matches!(rejected, Err(CarDecodeError::LimitExceeded)));

    let mut reader = CountingReader::new(&car);
    let outcome = import_repo_reader_bounded(&mut reader, car.len(), scan_limits(block.len()));
    assert!(!matches!(outcome, Err(CarDecodeError::LimitExceeded)));
}

#[test]
fn import_block_count_limit_rejects_during_scan() {
    let car = car_with_blocks(&[b"block-a", b"block-b"]);
    let scan_limits = |max_block_count: usize| ImportRepoLimits {
        max_total_bytes: MAX_IMPORT_BYTES,
        max_block_count,
        max_block_bytes: MAX_IMPORT_BLOCK_BYTES,
    };

    let mut reader = CountingReader::new(&car);
    let rejected = import_repo_reader_bounded(&mut reader, car.len(), scan_limits(1));
    assert!(matches!(rejected, Err(CarDecodeError::LimitExceeded)));

    let mut reader = CountingReader::new(&car);
    let outcome = import_repo_reader_bounded(&mut reader, car.len(), scan_limits(2));
    assert!(!matches!(outcome, Err(CarDecodeError::LimitExceeded)));
}

#[test]
fn bounded_car_parse_rejects_oversized_whole_input() {
    let car = car_with_blocks(&[b"block-a", b"block-b"]);
    let tight = ImportRepoLimits {
        max_total_bytes: car.len() - 1,
        max_block_count: MAX_IMPORT_BLOCKS,
        max_block_bytes: MAX_IMPORT_BLOCK_BYTES,
    };

    let rejected = import_repo_bounded(&car, tight);
    assert!(matches!(rejected, Err(CarDecodeError::LimitExceeded)));

    let within = ImportRepoLimits {
        max_total_bytes: car.len(),
        max_block_count: MAX_IMPORT_BLOCKS,
        max_block_bytes: MAX_IMPORT_BLOCK_BYTES,
    };
    let outcome = import_repo_bounded(&car, within);
    assert!(!matches!(outcome, Err(CarDecodeError::LimitExceeded)));
}
