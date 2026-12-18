// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto_server_core::context::ServerFailure;

use crate::http::query_param;

const DEFAULT_PAGE_LIMIT: usize = 50;
const MAX_PAGE_LIMIT: usize = 100;

pub(crate) fn parse_pagination(
    raw_query: Option<&str>,
) -> Result<(usize, Option<String>), ServerFailure> {
    let limit = match raw_query.and_then(|q| query_param(q, "limit")) {
        None => DEFAULT_PAGE_LIMIT,
        Some(raw) => {
            let parsed = raw.parse::<usize>().map_err(|err| {
                ServerFailure::new(
                    "parse_pagination",
                    "limit must be an integer between 1 and 100",
                )
                .with_source(err)
            })?;
            if parsed == 0 || parsed > MAX_PAGE_LIMIT {
                return Err(ServerFailure::new(
                    "parse_pagination",
                    "limit must be between 1 and 100",
                ));
            }
            parsed
        }
    };
    let cursor = match raw_query.and_then(|q| query_param(q, "cursor")) {
        None => None,
        Some(raw) if raw.is_empty() => {
            return Err(ServerFailure::new(
                "parse_pagination",
                "cursor must not be empty",
            ));
        }
        Some(raw) => Some(raw),
    };
    Ok((limit, cursor))
}

pub(crate) fn page_by_did(
    mut entries: Vec<(String, Vec<u8>)>,
    limit: usize,
    cursor: Option<&str>,
) -> (Vec<(String, Vec<u8>)>, Option<String>) {
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    let mut filtered: Vec<(String, Vec<u8>)> = entries
        .into_iter()
        .filter(|(did, _)| cursor.is_none_or(|c| did.as_str() > c))
        .take(limit + 1)
        .collect();
    let has_more = filtered.len() > limit;
    if has_more {
        filtered.truncate(limit);
    }
    let next_cursor = has_more
        .then(|| filtered.last().map(|(did, _)| did.clone()))
        .flatten();
    (filtered, next_cursor)
}
