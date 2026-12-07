// Copyright 2026 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Gap scenario for `rustfs/rustfs#10053`: ListObjects V1 delimiter pagination
//! over common prefixes containing thousands of delete markers.
//!
//! Models `[rustfs_cache:v2,scan:1,payload:...]` scan-cursor resumption,
//! `[rustfs_cache:v2,return:]` literal key escaping, all-delete-marker prefix
//! omission, `-` delimiter folding, and a negative control demonstrating the
//! legacy `escape_list_marker` exponential nesting / non-termination bug.

use crate::oracle::ConsistencyOracle;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

const CACHE_MARKER_PREFIX: &str = "[rustfs_cache:v2,";
const RETURN_MARKER_PREFIX: &str = "[rustfs_cache:v2,return:]";
const SCAN_MARKER_PREFIX: &str = "[rustfs_cache:v2,scan:1,payload:";
const MAX_FIXED_PAGES: usize = 128;
const MAX_FIXED_MARKER_BYTES: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ScanCursorPayload {
    version: u32,
    bucket: String,
    prefix: String,
    delimiter: String,
    after: String,
    pending_prefix: Option<String>,
    fallback: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum DecodedMarker {
    Literal(String),
    Scan(ScanCursorPayload),
}

#[derive(Clone, Debug)]
struct VersionEntry {
    is_delete_marker: bool,
}

#[derive(Clone, Debug, Default)]
struct KeyHistory {
    versions: Vec<VersionEntry>,
}

#[derive(Clone, Debug, Default)]
struct VersionedBucket {
    name: String,
    keys: BTreeMap<String, KeyHistory>,
}

impl VersionedBucket {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            keys: BTreeMap::new(),
        }
    }

    fn put_object(&mut self, key: impl Into<String>) {
        self.keys
            .entry(key.into())
            .or_default()
            .versions
            .push(VersionEntry {
                is_delete_marker: false,
            });
    }

    fn delete_object(&mut self, key: impl Into<String>) {
        self.keys
            .entry(key.into())
            .or_default()
            .versions
            .push(VersionEntry {
                is_delete_marker: true,
            });
    }
}

#[derive(Clone, Debug)]
struct ListV1Request<'a> {
    prefix: &'a str,
    delimiter: Option<&'a str>,
    marker: Option<&'a str>,
    max_keys: usize,
    scan_budget: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ListV1Response {
    contents: Vec<String>,
    common_prefixes: Vec<String>,
    is_truncated: bool,
    next_marker: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FoldedKey {
    CommonPrefix(String),
    DirectKey(String),
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64_ALPHABET[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_ALPHABET[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn b64_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn b64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (chunks, _) = bytes.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        let v0 = b64_val(chunk[0]).ok_or_else(|| "invalid base64 byte 0".to_string())?;
        let v1 = b64_val(chunk[1]).ok_or_else(|| "invalid base64 byte 1".to_string())?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !is_last {
            return Err("unexpected base64 padding".to_string());
        }
        if pad2 && !pad3 {
            return Err("malformed base64 padding".to_string());
        }
        let v2 = if pad2 {
            0
        } else {
            b64_val(chunk[2]).ok_or_else(|| "invalid base64 byte 2".to_string())?
        };
        let v3 = if pad3 {
            0
        } else {
            b64_val(chunk[3]).ok_or_else(|| "invalid base64 byte 3".to_string())?
        };
        let triple =
            (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);
        out.push(((triple >> 16) & 0xff) as u8);
        if !pad2 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if !pad3 {
            out.push((triple & 0xff) as u8);
        }
    }
    Ok(out)
}

fn encode_scan_cursor(payload: &ScanCursorPayload) -> String {
    let raw = serde_json::to_vec(payload).expect("serialize scan cursor payload");
    format!("{SCAN_MARKER_PREFIX}{}]", b64_encode(&raw))
}

fn decode_scan_cursor_tag(tag: &str) -> Result<ScanCursorPayload, String> {
    let encoded = tag
        .strip_prefix(SCAN_MARKER_PREFIX)
        .and_then(|rest| rest.strip_suffix(']'))
        .ok_or_else(|| "malformed scan cursor wrapper".to_string())?;
    let bytes = b64_decode(encoded)?;
    serde_json::from_slice(&bytes).map_err(|err| format!("invalid scan cursor JSON: {err}"))
}

/// Escapes a literal S3 key/prefix `NextMarker` when it starts with
/// `[rustfs_cache:v2,` so resumption treats it as a literal key rather than an
/// internal scan cursor. Scan cursors are emitted via `encode_scan_cursor` and
/// must never be passed through this literal-marker wrapper.
fn escape_literal_marker(raw: &str) -> String {
    if raw.starts_with(CACHE_MARKER_PREFIX) {
        format!("{RETURN_MARKER_PREFIX}{raw}")
    } else {
        raw.to_string()
    }
}

fn decode_list_marker(raw: &str) -> Result<DecodedMarker, String> {
    if let Some(literal) = raw.strip_prefix(RETURN_MARKER_PREFIX) {
        return Ok(DecodedMarker::Literal(literal.to_string()));
    }
    if raw.starts_with(SCAN_MARKER_PREFIX) {
        return decode_scan_cursor_tag(raw).map(DecodedMarker::Scan);
    }
    Ok(DecodedMarker::Literal(raw.to_string()))
}

fn fold_key(key: &str, prefix: &str, delimiter: Option<&str>) -> FoldedKey {
    let suffix = &key[prefix.len()..];
    if let Some(delim) = delimiter
        && !delim.is_empty()
        && let Some(pos) = suffix.find(delim)
    {
        return FoldedKey::CommonPrefix(key[..prefix.len() + pos + delim.len()].to_string());
    }
    FoldedKey::DirectKey(key.to_string())
}

fn common_prefix_skip_for_literal(
    literal: &str,
    prefix: &str,
    delimiter: Option<&str>,
) -> Option<String> {
    let delim = delimiter.filter(|d| !d.is_empty())?;
    if literal.starts_with(prefix)
        && literal.len() > prefix.len()
        && literal[prefix.len()..].ends_with(delim)
    {
        Some(literal.to_string())
    } else {
        None
    }
}

fn list_objects_v1(
    bucket: &VersionedBucket,
    req: &ListV1Request<'_>,
) -> Result<ListV1Response, String> {
    if req.max_keys == 0 {
        return Ok(ListV1Response {
            contents: Vec::new(),
            common_prefixes: Vec::new(),
            is_truncated: false,
            next_marker: None,
        });
    }

    let delim_str = req.delimiter.unwrap_or("");
    let (after, mut fallback, mut skip_prefix) = match req.marker {
        None => (None, String::new(), None),
        Some(raw) => match decode_list_marker(raw)? {
            DecodedMarker::Scan(cursor) => {
                if cursor.version != 1
                    || cursor.bucket != bucket.name
                    || cursor.prefix != req.prefix
                    || cursor.delimiter != delim_str
                {
                    return Err("scan cursor context mismatch".to_string());
                }
                if let Some(ref pp) = cursor.pending_prefix
                    && !pp.starts_with(req.prefix)
                {
                    return Err("scan cursor pending_prefix outside request prefix".to_string());
                }
                (Some(cursor.after), cursor.fallback, None)
            }
            DecodedMarker::Literal(lit) => {
                let skip = common_prefix_skip_for_literal(&lit, req.prefix, req.delimiter);
                (Some(lit.clone()), lit, skip)
            }
        },
    };

    let mut contents = Vec::new();
    let mut common_prefixes = Vec::new();
    let mut last_emitted: Option<String> = None;
    let mut delete_markers_scanned = 0usize;

    for (key, history) in bucket.keys.range(req.prefix.to_string()..) {
        if !key.starts_with(req.prefix) {
            break;
        }
        if after
            .as_ref()
            .is_some_and(|cursor_after| key <= cursor_after)
        {
            continue;
        }
        if let Some(ref sp) = skip_prefix {
            if key.starts_with(sp) {
                continue;
            }
            skip_prefix = None;
        }

        let Some(latest) = history.versions.last() else {
            continue;
        };

        let folded = fold_key(key, req.prefix, req.delimiter);

        if latest.is_delete_marker {
            delete_markers_scanned += 1;
            if delete_markers_scanned >= req.scan_budget.max(1) {
                let pending_prefix = match folded {
                    FoldedKey::CommonPrefix(cp) => Some(cp),
                    FoldedKey::DirectKey(_) => None,
                };
                let cursor = ScanCursorPayload {
                    version: 1,
                    bucket: bucket.name.clone(),
                    prefix: req.prefix.to_string(),
                    delimiter: delim_str.to_string(),
                    after: key.clone(),
                    pending_prefix,
                    fallback,
                };
                return Ok(ListV1Response {
                    contents,
                    common_prefixes,
                    is_truncated: true,
                    next_marker: Some(encode_scan_cursor(&cursor)),
                });
            }
            continue;
        }

        let item_count = contents.len() + common_prefixes.len();
        if item_count >= req.max_keys {
            let plain = last_emitted.as_deref().unwrap_or(&fallback);
            return Ok(ListV1Response {
                contents,
                common_prefixes,
                is_truncated: true,
                next_marker: Some(escape_literal_marker(plain)),
            });
        }

        match folded {
            FoldedKey::CommonPrefix(cp) => {
                common_prefixes.push(cp.clone());
                skip_prefix = Some(cp.clone());
                fallback = cp.clone();
                last_emitted = Some(cp);
            }
            FoldedKey::DirectKey(full_key) => {
                contents.push(full_key.clone());
                fallback = full_key.clone();
                last_emitted = Some(full_key);
            }
        }
    }

    Ok(ListV1Response {
        contents,
        common_prefixes,
        is_truncated: false,
        next_marker: None,
    })
}

/// Legacy buggy `escape_list_marker` + marker-resumption implementation for
/// negative-control verification of `rustfs/rustfs#10053`.
///
/// Reproduces both halves of the production defect:
/// 1. `NextMarker` prepends `fallback` outside `[rustfs_cache:v2,scan:1,payload:...]`.
/// 2. When the prefixed marker is sent back, the legacy parser only recognizes
///    markers starting directly with `[rustfs_cache:v2,scan:1,payload:`, falls
///    back to prefix-resume from `fallback`, re-scans the same delete-marker
///    prefix from its start, and embeds the entire previous `marker` inside the
///    new cursor's `fallback` — causing exponential marker growth and infinite
///    non-termination.
fn list_objects_v1_legacy_buggy(
    bucket: &VersionedBucket,
    req: &ListV1Request<'_>,
) -> Result<ListV1Response, String> {
    if req.max_keys == 0 {
        return Ok(ListV1Response {
            contents: Vec::new(),
            common_prefixes: Vec::new(),
            is_truncated: false,
            next_marker: None,
        });
    }

    let delim_str = req.delimiter.unwrap_or("");
    let (after, mut fallback, mut skip_prefix) = match req.marker {
        None => (None, String::new(), None),
        Some(raw) if raw.starts_with(SCAN_MARKER_PREFIX) => {
            let cursor = decode_scan_cursor_tag(raw)?;
            (Some(cursor.after), cursor.fallback, None)
        }
        Some(raw) => {
            // Buggy path: a fallback-prefixed cursor (`p/A/[rustfs_cache:v2,...`)
            // is not recognized as a ScanCursor. It extracts the plain prefix
            // before `[rustfs_cache:` to skip `p/A/`, while preserving the full
            // `raw` marker as `fallback`.
            let plain_head = raw.split(CACHE_MARKER_PREFIX).next().unwrap_or(raw);
            let skip = common_prefix_skip_for_literal(plain_head, req.prefix, req.delimiter);
            (Some(plain_head.to_string()), raw.to_string(), skip)
        }
    };

    let mut contents = Vec::new();
    let mut common_prefixes = Vec::new();
    let mut last_emitted: Option<String> = None;
    let mut delete_markers_scanned = 0usize;

    for (key, history) in bucket.keys.range(req.prefix.to_string()..) {
        if !key.starts_with(req.prefix) {
            break;
        }
        if after
            .as_ref()
            .is_some_and(|cursor_after| key <= cursor_after)
        {
            continue;
        }
        if let Some(ref sp) = skip_prefix {
            if key.starts_with(sp) {
                continue;
            }
            skip_prefix = None;
        }

        let Some(latest) = history.versions.last() else {
            continue;
        };

        let folded = fold_key(key, req.prefix, req.delimiter);

        if latest.is_delete_marker {
            delete_markers_scanned += 1;
            if delete_markers_scanned >= req.scan_budget.max(1) {
                let pending_prefix = match folded {
                    FoldedKey::CommonPrefix(cp) => Some(cp),
                    FoldedKey::DirectKey(_) => None,
                };
                let cursor = ScanCursorPayload {
                    version: 1,
                    bucket: bucket.name.clone(),
                    prefix: req.prefix.to_string(),
                    delimiter: delim_str.to_string(),
                    after: key.clone(),
                    pending_prefix,
                    fallback: fallback.clone(),
                };
                // Legacy `escape_list_marker` re-wrap bug: prepends `fallback`
                // outside the cursor tag, stacking another cursor onto `raw`.
                let next_marker = format!("{fallback}{}", encode_scan_cursor(&cursor));
                return Ok(ListV1Response {
                    contents,
                    common_prefixes,
                    is_truncated: true,
                    next_marker: Some(next_marker),
                });
            }
            continue;
        }

        let item_count = contents.len() + common_prefixes.len();
        if item_count >= req.max_keys {
            let plain = last_emitted.as_deref().unwrap_or(&fallback);
            return Ok(ListV1Response {
                contents,
                common_prefixes,
                is_truncated: true,
                next_marker: Some(plain.to_string()),
            });
        }

        match folded {
            FoldedKey::CommonPrefix(cp) => {
                common_prefixes.push(cp.clone());
                skip_prefix = Some(cp.clone());
                fallback = cp.clone();
                last_emitted = Some(cp);
            }
            FoldedKey::DirectKey(full_key) => {
                contents.push(full_key.clone());
                fallback = full_key.clone();
                last_emitted = Some(full_key);
            }
        }
    }

    Ok(ListV1Response {
        contents,
        common_prefixes,
        is_truncated: false,
        next_marker: None,
    })
}

fn count_cursor_tags(marker: &str) -> usize {
    marker.matches(SCAN_MARKER_PREFIX).count()
}

fn extract_nested_layers(marker: &str) -> Vec<ScanCursorPayload> {
    let mut layers = Vec::new();
    let mut rest = marker;
    while let Some(pos) = rest.find(SCAN_MARKER_PREFIX) {
        let from_tag = &rest[pos..];
        if let Some(end_rel) = from_tag.find(']') {
            let tag = &from_tag[..=end_rel];
            if let Ok(payload) = decode_scan_cursor_tag(tag) {
                layers.push(payload);
            }
            rest = &from_tag[end_rel + 1..];
        } else {
            break;
        }
    }
    layers
}

#[derive(Debug)]
struct PaginationSummary {
    contents: Vec<String>,
    common_prefixes: Vec<String>,
    pages: usize,
    scan_cursor_pages: usize,
    return_escaped_pages: usize,
    max_marker_len: usize,
    cursors_strictly_advanced: bool,
    no_rewrap_nesting: bool,
    terminated: bool,
}

fn paginate_fixed(
    bucket: &VersionedBucket,
    prefix: &str,
    delimiter: Option<&str>,
    max_keys: usize,
    scan_budget: usize,
) -> Result<PaginationSummary, String> {
    let mut marker: Option<String> = None;
    let mut contents = Vec::new();
    let mut common_prefixes = Vec::new();
    let mut pages = 0usize;
    let mut scan_cursor_pages = 0usize;
    let mut return_escaped_pages = 0usize;
    let mut max_marker_len = 0usize;
    let mut prev_cursor: Option<ScanCursorPayload> = None;
    let mut cursors_strictly_advanced = true;
    let mut no_rewrap_nesting = true;
    let mut terminated = false;

    for _ in 0..MAX_FIXED_PAGES {
        pages += 1;
        let resp = list_objects_v1(
            bucket,
            &ListV1Request {
                prefix,
                delimiter,
                marker: marker.as_deref(),
                max_keys,
                scan_budget,
            },
        )?;
        contents.extend(resp.contents);
        common_prefixes.extend(resp.common_prefixes);

        if !resp.is_truncated {
            terminated = resp.next_marker.is_none();
            break;
        }
        let Some(next) = resp.next_marker else {
            return Err("truncated response missing NextMarker".to_string());
        };
        max_marker_len = max_marker_len.max(next.len());
        if next.starts_with(RETURN_MARKER_PREFIX) {
            return_escaped_pages += 1;
        } else if next.starts_with(SCAN_MARKER_PREFIX) {
            scan_cursor_pages += 1;
            if count_cursor_tags(&next) != 1 {
                no_rewrap_nesting = false;
            }
            let payload = decode_scan_cursor_tag(&next)?;
            if payload.fallback.contains(CACHE_MARKER_PREFIX) {
                no_rewrap_nesting = false;
            }
            if let Some(ref prev) = prev_cursor {
                let advanced = payload.after > prev.after
                    && payload.fallback >= prev.fallback
                    && match (&prev.pending_prefix, &payload.pending_prefix) {
                        (Some(prev_pp), Some(curr_pp)) => curr_pp >= prev_pp,
                        _ => true,
                    };
                if !advanced {
                    cursors_strictly_advanced = false;
                }
            }
            prev_cursor = Some(payload);
        } else if next.contains(CACHE_MARKER_PREFIX) {
            no_rewrap_nesting = false;
        }
        marker = Some(next);
    }

    Ok(PaginationSummary {
        contents,
        common_prefixes,
        pages,
        scan_cursor_pages,
        return_escaped_pages,
        max_marker_len,
        cursors_strictly_advanced,
        no_rewrap_nesting,
        terminated,
    })
}

fn build_issue_10053_bucket(delete_marker_count: usize) -> VersionedBucket {
    let mut bucket = VersionedBucket::new("synology");
    bucket.put_object("p/A/x");
    for idx in 0..delete_marker_count {
        let key = format!("p/C/@dm/{idx:05}");
        if idx % 3 == 0 {
            bucket.put_object(&key);
        }
        bucket.delete_object(key);
    }
    bucket.put_object("p/C/live1");
    bucket.put_object("p/C/live2");
    bucket.put_object("p/G/y");
    bucket
}

#[derive(Debug)]
struct LegacyControlSummary {
    terminated: bool,
    marker_lengths: Vec<usize>,
    tag_counts: Vec<usize>,
    all_layers_stuck_at_same_after_and_prefix: bool,
    exponential_growth: bool,
}

fn run_legacy_rewrap_negative_control(
    bucket: &VersionedBucket,
    max_keys: usize,
    scan_budget: usize,
    steps: usize,
) -> Result<LegacyControlSummary, String> {
    let mut marker: Option<String> = None;
    let mut marker_lengths = Vec::new();
    let mut tag_counts = Vec::new();
    let mut terminated = false;
    let mut final_marker = String::new();

    for _ in 0..steps {
        let resp = list_objects_v1_legacy_buggy(
            bucket,
            &ListV1Request {
                prefix: "p/",
                delimiter: Some("/"),
                marker: marker.as_deref(),
                max_keys,
                scan_budget,
            },
        )?;
        if !resp.is_truncated {
            terminated = true;
            break;
        }
        let next = resp
            .next_marker
            .ok_or_else(|| "legacy truncated response missing NextMarker".to_string())?;
        marker_lengths.push(next.len());
        tag_counts.push(count_cursor_tags(&next));
        final_marker = next.clone();
        marker = Some(next);
    }

    let layers = extract_nested_layers(&final_marker);
    let stuck = !layers.is_empty()
        && layers.iter().all(|layer| {
            layer.after == layers[0].after && layer.pending_prefix == layers[0].pending_prefix
        });
    let exponential_growth = marker_lengths.len() >= 6
        && marker_lengths
            .windows(2)
            .skip(1)
            .all(|pair| pair[1] > pair[0] * 2);

    Ok(LegacyControlSummary {
        terminated,
        marker_lengths,
        tag_counts,
        all_layers_stuck_at_same_after_and_prefix: stuck,
        exponential_growth,
    })
}

/// Models ListObjects V1 delimiter pagination over delete-marker-heavy prefixes
/// (`rustfs/rustfs#10053`), verifying non-nesting `[rustfs_cache:v2,scan:1,payload:...]`
/// cursor progression, `[rustfs_cache:v2,return:]` literal key preservation, and
/// the legacy `escape_list_marker` exponential nesting negative control.
pub(crate) async fn run_list_objects_v1_marker_scenario(
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("list-objects-v1-marker");
    let max_keys = 1 + (rng.next_u64() % 3) as usize;
    let scan_budget = 250 + (rng.next_u64() % 250) as usize;
    let delete_marker_count = 1900 + (rng.next_u64() % 201) as usize;

    // 1. Primary #10053 repro: p/A/x, ~2,000 delete markers under p/C/, p/C/live1..2, p/G/y.
    let issue_bucket = build_issue_10053_bucket(delete_marker_count);
    let primary = paginate_fixed(&issue_bucket, "p/", Some("/"), max_keys, scan_budget)
        .expect("primary #10053 pagination");
    let primary_ok = primary.terminated
        && primary.common_prefixes == vec!["p/A/", "p/C/", "p/G/"]
        && primary.contents.is_empty()
        && primary.scan_cursor_pages >= 3;
    let cursor_bounded_ok = primary.cursors_strictly_advanced
        && primary.no_rewrap_nesting
        && primary.max_marker_len <= MAX_FIXED_MARKER_BYTES;

    probes.always(
        "list_v1.issue_10053_resumes_and_terminates_with_expected_prefixes",
        primary_ok,
        json!({
            "max_keys": max_keys,
            "scan_budget": scan_budget,
            "delete_markers": delete_marker_count,
            "pages": primary.pages,
            "scan_cursor_pages": primary.scan_cursor_pages,
            "common_prefixes": primary.common_prefixes,
        }),
    );
    probes.always(
        "list_v1.scan_cursor_advances_strictly_without_nesting_and_stays_bounded",
        cursor_bounded_ok,
        json!({
            "max_marker_len": primary.max_marker_len,
            "limit": MAX_FIXED_MARKER_BYTES,
            "strictly_advanced": primary.cursors_strictly_advanced,
            "no_rewrap_nesting": primary.no_rewrap_nesting,
        }),
    );
    if !primary_ok || !cursor_bounded_ok {
        oracle.record_violation(
            "list_v1_issue_10053",
            "p/",
            "ListObjects V1 failed to advance scan cursor cleanly to [p/A/, p/C/, p/G/]",
        );
    }

    // 2. All-delete-marker prefixes (middle + trailing) must never materialize as CommonPrefixes.
    let mut dm_only_bucket = VersionedBucket::new("dm-only");
    dm_only_bucket.put_object("p/A/x");
    for idx in 0..900usize {
        dm_only_bucket.delete_object(format!("p/D/dm-{idx:05}"));
    }
    dm_only_bucket.put_object("p/G/y");
    for idx in 0..600usize {
        dm_only_bucket.delete_object(format!("p/Z/dm-{idx:05}"));
    }
    let dm_only = paginate_fixed(&dm_only_bucket, "p/", Some("/"), max_keys, scan_budget)
        .expect("all-delete-marker prefix pagination");
    let dm_only_ok = dm_only.terminated
        && dm_only.common_prefixes == vec!["p/A/", "p/G/"]
        && dm_only.contents.is_empty()
        && dm_only.scan_cursor_pages >= 2
        && dm_only.cursors_strictly_advanced
        && dm_only.no_rewrap_nesting
        && dm_only.max_marker_len <= MAX_FIXED_MARKER_BYTES;
    probes.always(
        "list_v1.all_delete_marker_prefix_omitted_across_cursor_pages",
        dm_only_ok,
        json!({
            "pages": dm_only.pages,
            "scan_cursor_pages": dm_only.scan_cursor_pages,
            "common_prefixes": dm_only.common_prefixes,
        }),
    );
    if !dm_only_ok {
        oracle.record_violation(
            "list_v1_all_dm_prefix",
            "p/D/",
            "all-delete-marker prefix appeared in CommonPrefixes or cursor failed",
        );
    }

    // 3. '-' delimiter case with direct key + delete-marker-heavy common prefix + all-DM prefix.
    let mut dash_bucket = VersionedBucket::new("dash-delim");
    dash_bucket.put_object("p/A-x");
    for idx in 0..900usize {
        dash_bucket.delete_object(format!("p/C-dm-{idx:05}"));
    }
    dash_bucket.put_object("p/C-live1");
    dash_bucket.put_object("p/C-live2");
    dash_bucket.put_object("p/D");
    for idx in 0..600usize {
        dash_bucket.delete_object(format!("p/E-dm-{idx:05}"));
    }
    dash_bucket.put_object("p/G-y");
    let dash = paginate_fixed(&dash_bucket, "p/", Some("-"), max_keys, scan_budget)
        .expect("dash delimiter pagination");
    let dash_ok = dash.terminated
        && dash.common_prefixes == vec!["p/A-", "p/C-", "p/G-"]
        && dash.contents == vec!["p/D"]
        && dash.scan_cursor_pages >= 2
        && dash.cursors_strictly_advanced
        && dash.no_rewrap_nesting
        && dash.max_marker_len <= MAX_FIXED_MARKER_BYTES;
    probes.always(
        "list_v1.dash_delimiter_resumes_and_preserves_direct_keys",
        dash_ok,
        json!({
            "pages": dash.pages,
            "common_prefixes": dash.common_prefixes,
            "contents": dash.contents,
        }),
    );
    if !dash_ok {
        oracle.record_violation(
            "list_v1_dash_delimiter",
            "p/",
            "dash delimiter pagination dropped keys or leaked all-delete-marker prefix",
        );
    }

    // 4. Literal cache-shaped keys preserved via `[rustfs_cache:v2,return:]`.
    let mut literal_bucket = VersionedBucket::new("literal-cache-keys");
    literal_bucket.put_object("[rustfs_cache:v2,alpha");
    literal_bucket.put_object("[rustfs_cache:v2,dir/leaf");
    literal_bucket.put_object("[rustfs_cache:v2,return:nested");
    literal_bucket.put_object("[rustfs_cache:v2,scan:1,payload:bogus]");
    literal_bucket.put_object("z/tail");
    let literal = paginate_fixed(&literal_bucket, "", Some("/"), 1, scan_budget)
        .expect("literal cache-shaped key pagination");
    let literal_ok = literal.terminated
        && literal.contents
            == vec![
                "[rustfs_cache:v2,alpha",
                "[rustfs_cache:v2,return:nested",
                "[rustfs_cache:v2,scan:1,payload:bogus]",
            ]
        && literal.common_prefixes == vec!["[rustfs_cache:v2,dir/", "z/"]
        && literal.return_escaped_pages == 4;
    probes.always(
        "list_v1.literal_cache_shaped_keys_preserved_via_return_escape",
        literal_ok,
        json!({
            "return_escaped_pages": literal.return_escaped_pages,
            "contents": literal.contents,
            "common_prefixes": literal.common_prefixes,
        }),
    );
    if !literal_ok {
        oracle.record_violation(
            "list_v1_literal_return_escape",
            "[rustfs_cache:v2,",
            "literal cache-shaped keys were corrupted or misinterpreted as scan cursors",
        );
    }

    // 5. Negative control: legacy `escape_list_marker` re-wrap bug causes exponential nesting & non-termination.
    let legacy = run_legacy_rewrap_negative_control(&issue_bucket, max_keys, scan_budget, 7)
        .expect("legacy negative control");
    let legacy_ok = !legacy.terminated
        && legacy.tag_counts == vec![1, 2, 3, 4, 5, 6, 7]
        && legacy.all_layers_stuck_at_same_after_and_prefix
        && legacy.exponential_growth
        && *legacy.marker_lengths.last().unwrap_or(&0) > 25_000;
    probes.always(
        "list_v1.legacy_rewrap_negative_control_proves_exponential_non_termination",
        legacy_ok,
        json!({
            "terminated": legacy.terminated,
            "tag_counts": legacy.tag_counts,
            "marker_lengths": legacy.marker_lengths,
            "stuck": legacy.all_layers_stuck_at_same_after_and_prefix,
            "exponential_growth": legacy.exponential_growth,
        }),
    );
    if !legacy_ok {
        oracle.record_violation(
            "list_v1_legacy_negative_control",
            "p/C/",
            "legacy re-wrap negative control did not reproduce exponential marker nesting",
        );
    }

    trace.push(format!(
        "list_v1:max_keys={max_keys}:scan_budget={scan_budget}:dms={delete_marker_count}:primary_pages={}:max_len={}:legacy_len7={}",
        primary.pages,
        primary.max_marker_len,
        legacy.marker_lengths.last().copied().unwrap_or(0),
    ));

    (primary.pages + dm_only.pages + dash.pages + literal.pages + legacy.marker_lengths.len())
        as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_10053_fixed_resumption_terminates_with_bounded_markers() {
        let bucket = build_issue_10053_bucket(2_000);
        let summary = paginate_fixed(&bucket, "p/", Some("/"), 2, 400).expect("paginate");
        assert!(summary.terminated);
        assert_eq!(summary.common_prefixes, vec!["p/A/", "p/C/", "p/G/"]);
        assert!(summary.contents.is_empty());
        assert!(summary.scan_cursor_pages >= 4);
        assert!(summary.cursors_strictly_advanced);
        assert!(summary.no_rewrap_nesting);
        assert!(summary.max_marker_len <= MAX_FIXED_MARKER_BYTES);
    }

    #[test]
    fn legacy_escape_list_marker_rewrap_causes_exponential_nesting_and_non_termination() {
        let bucket = build_issue_10053_bucket(2_000);
        let legacy = run_legacy_rewrap_negative_control(&bucket, 2, 400, 7).expect("legacy");
        assert!(
            !legacy.terminated,
            "legacy buggy implementation must fail to terminate"
        );
        assert_eq!(legacy.tag_counts, vec![1, 2, 3, 4, 5, 6, 7]);
        assert!(
            legacy.all_layers_stuck_at_same_after_and_prefix,
            "all nested cursor layers stay stuck on the same after and pending_prefix"
        );
        assert!(
            legacy.exponential_growth,
            "marker lengths must grow exponentially: {:?}",
            legacy.marker_lengths
        );
        assert!(*legacy.marker_lengths.last().unwrap() > 25_000);
    }

    #[test]
    fn literal_cache_shaped_keys_round_trip_via_return_escape() {
        let mut bucket = VersionedBucket::new("lit");
        bucket.put_object("[rustfs_cache:v2,alpha");
        bucket.put_object("[rustfs_cache:v2,dir/leaf");
        bucket.put_object("[rustfs_cache:v2,return:nested");
        bucket.put_object("[rustfs_cache:v2,scan:1,payload:bogus]");
        bucket.put_object("z/tail");

        let summary = paginate_fixed(&bucket, "", Some("/"), 1, 100).expect("literal");
        assert!(summary.terminated);
        assert_eq!(
            summary.contents,
            vec![
                "[rustfs_cache:v2,alpha",
                "[rustfs_cache:v2,return:nested",
                "[rustfs_cache:v2,scan:1,payload:bogus]",
            ]
        );
        assert_eq!(summary.common_prefixes, vec!["[rustfs_cache:v2,dir/", "z/"]);
        assert_eq!(summary.return_escaped_pages, 4);
    }

    #[test]
    fn dash_delimiter_and_all_delete_marker_prefix_cases_terminate_cleanly() {
        let mut bucket = VersionedBucket::new("mixed");
        bucket.put_object("p/A-x");
        for idx in 0..700usize {
            bucket.delete_object(format!("p/B-dm-{idx:04}"));
        }
        for idx in 0..700usize {
            bucket.delete_object(format!("p/C-dm-{idx:04}"));
        }
        bucket.put_object("p/C-live1");
        bucket.put_object("p/D");
        bucket.put_object("p/G-y");

        let summary = paginate_fixed(&bucket, "p/", Some("-"), 1, 200).expect("dash");
        assert!(summary.terminated);
        assert_eq!(summary.common_prefixes, vec!["p/A-", "p/C-", "p/G-"]);
        assert_eq!(summary.contents, vec!["p/D"]);
        assert!(summary.cursors_strictly_advanced);
        assert!(summary.no_rewrap_nesting);
    }
}
