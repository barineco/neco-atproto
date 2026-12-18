// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use std::ops::RangeInclusive;

use crate::storage_ports::MetadataBatchOp;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BatchPlan {
    ops: Vec<MetadataBatchOp>,
}

impl BatchPlan {
    pub(crate) fn new(ops: Vec<MetadataBatchOp>) -> Self {
        Self { ops }
    }

    pub(crate) fn empty() -> Self {
        Self { ops: Vec::new() }
    }

    pub(crate) fn ops(&self) -> &[MetadataBatchOp] {
        &self.ops
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    pub(crate) fn event_seq_range(&self) -> Option<RangeInclusive<u64>> {
        let mut min_seq: Option<u64> = None;
        let mut max_seq: Option<u64> = None;
        for op in &self.ops {
            if let MetadataBatchOp::AppendEvent { seq, .. }
            | MetadataBatchOp::ImportEvent { seq, .. } = op
            {
                min_seq = Some(min_seq.map_or(*seq, |current| current.min(*seq)));
                max_seq = Some(max_seq.map_or(*seq, |current| current.max(*seq)));
            }
        }
        match (min_seq, max_seq) {
            (Some(start), Some(end)) => Some(start..=end),
            _ => None,
        }
    }
}
