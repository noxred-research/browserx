//! The append-only audit log: one JSON object per line for every tool call.
//!
//! Each entry carries the caller, the engagement context (operator, authorization note,
//! engagement id), the arguments (secrets redacted), the outcome and the SHA-256 hash of the
//! previous entry, so a deleted or edited line breaks the chain and [`verify`] finds it. A call
//! that changes something is recorded twice: an `intent` entry before it runs (the call is
//! refused when that write fails) and a `result` entry after. The file is created with mode
//! `0600` and opened in append mode; each record locks the file while it reads the tail and
//! appends, so independent processes share one chain. For stronger guarantees set the
//! append-only attribute (`chattr +a`).

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead as _, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use std::sync::Arc;

use crate::backends::export::Exporter;
use crate::redact::Redactor;

/// The hash of the entry before the first one.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The longest record, newline included, that the log accepts. The writer finds the chain's
/// tail through a window of this size, so a longer line would stop the chain from continuing;
/// [`verify`] and [`summarize`] treat one as a break instead of reading it into memory.
pub const MAX_RECORD_BYTES: usize = 1024 * 1024;

/// The largest log [`summarize`] reads.
pub const MAX_SUMMARY_BYTES: u64 = 1 << 30;

/// Who made a call.
#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct Caller {
    /// `stdio` or `http`.
    pub transport: &'static str,
    /// Client name from `initialize`, when known.
    pub client_name: Option<String>,
    /// The peer address of an HTTP call.
    pub remote: Option<String>,
    /// The authenticated principal (`stdio`, or `http:` and a digest prefix of the token).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
}

/// The accountability fields recorded in every entry.
#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct Context {
    /// Engagement identifier.
    pub engagement: Option<String>,
    /// The accountable operator.
    pub operator: Option<String>,
    /// Why the testing is authorized.
    pub authorization_note: Option<String>,
    /// SHA-256 of the signed engagement manifest in force.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    /// SHA-256 of the scope grant in force.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_digest: Option<String>,
}

/// The kind of audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Written before a call changes anything.
    Intent,
    /// The final outcome of a call.
    Result,
}

impl Phase {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Intent => "intent",
            Self::Result => "result",
        }
    }
}

/// One audit record to write.
pub struct Entry<'a> {
    /// Intent or result.
    pub phase: Phase,
    /// Who called.
    pub caller: &'a Caller,
    /// Tool name.
    pub tool: &'a str,
    /// Arguments as received (redacted before writing).
    pub arguments: &'a Value,
    /// `ok`, `error`, `refused`, `intent`.
    pub outcome: &'a str,
    /// Short note (error message, refusal reason).
    pub detail: Option<&'a str>,
    /// Wall time of the call in milliseconds.
    pub duration_ms: Option<u64>,
    /// Per-call facts recorded with the context: the ledger flags `{A,B,C}`, the action class,
    /// the reason code of a refusal, the trace id. Merged into the entry's `context`, so the
    /// hash chain covers them.
    pub extra: Option<&'a Value>,
}

/// The audit log writer.
pub struct Audit {
    path: PathBuf,
    context: Context,
    redactor: Redactor,
    exporter: Option<Arc<Exporter>>,
}

impl std::fmt::Debug for Audit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Audit").field("path", &self.path).finish()
    }
}

/// `value` as JSON text with object keys sorted at every level.
#[must_use]
pub fn canonical_json(value: &Value) -> String {
    fn render(value: &Value, out: &mut String) {
        match value {
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                out.push('{');
                for (index, key) in keys.into_iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    out.push_str(&Value::String(key.clone()).to_string());
                    out.push(':');
                    render(&map[key], out);
                }
                out.push('}');
            }
            Value::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    render(item, out);
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut out = String::new();
    render(value, &mut out);
    out
}

/// Hex SHA-256 of `text`.
#[must_use]
pub fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// The hash of an entry given its fields. Fixed field order, so it does not depend on how a
/// JSON library orders object keys.
struct HashInput<'a> {
    seq: u64,
    ts: &'a str,
    prev: &'a str,
    phase: &'a str,
    tool: &'a str,
    outcome: &'a str,
    detail: &'a str,
    duration_ms: u64,
    arguments: &'a Value,
    caller: &'a Value,
    context: &'a Value,
}

impl HashInput<'_> {
    fn hash(&self) -> String {
        let material = [
            self.seq.to_string(),
            self.ts.to_owned(),
            self.prev.to_owned(),
            self.phase.to_owned(),
            self.tool.to_owned(),
            self.outcome.to_owned(),
            self.detail.to_owned(),
            self.duration_ms.to_string(),
            sha256_hex(&canonical_json(self.arguments)),
            sha256_hex(&canonical_json(self.caller)),
            sha256_hex(&canonical_json(self.context)),
        ]
        .join("\u{1f}");
        sha256_hex(&material)
    }
}

fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

impl Audit {
    /// Opens (creating it) the log at `path` and continues its hash chain.
    ///
    /// # Errors
    /// When the file or its directory cannot be created, the file cannot be locked or the
    /// existing tail cannot be read.
    pub fn open(path: &Path, context: Context, redactor: Redactor) -> io::Result<Self> {
        if let Some(dir) = path.parent()
            && !dir.as_os_str().is_empty()
        {
            std::fs::create_dir_all(dir)?;
        }
        let mut file = Self::locked_file(path)?;
        Self::tail_state(&mut file)?;
        Ok(Self {
            path: path.to_path_buf(),
            context,
            redactor,
            exporter: None,
        })
    }

    /// Copies every record written from now on to the export sinks. Exporting never fails or
    /// slows a write: the local chain stays authoritative.
    #[must_use]
    pub fn with_exporter(mut self, exporter: Arc<Exporter>) -> Self {
        self.exporter = Some(exporter);
        self
    }

    /// The export fan-out, when sinks are configured.
    #[must_use]
    pub fn exporter(&self) -> Option<&Arc<Exporter>> {
        self.exporter.as_ref()
    }

    /// Opens an independent handle; dropping it releases the exclusive lock.
    fn locked_file(path: &Path) -> io::Result<File> {
        let mut options = OpenOptions::new();
        options.create(true).read(true).append(true);
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options.open(path)?;
        file.lock()?;
        Ok(file)
    }

    /// The sequence number and hash of the last entry, read while holding the file lock.
    fn tail_state(file: &mut File) -> io::Result<(u64, String)> {
        let length = file.metadata()?.len();
        let window = length.min(MAX_RECORD_BYTES as u64);
        file.seek(SeekFrom::Start(length - window))?;
        let mut tail = Vec::new();
        std::io::Read::take(&mut *file, window).read_to_end(&mut tail)?;
        let text = String::from_utf8_lossy(&tail);
        let Some(last) = text.lines().rev().find(|line| !line.trim().is_empty()) else {
            return Ok((0, GENESIS.to_owned()));
        };
        let value: Value = serde_json::from_str(last)
            .map_err(|_| io::Error::other("the audit log's last line is not valid JSON"))?;
        let seq = value["seq"]
            .as_u64()
            .ok_or_else(|| io::Error::other("the audit log's last line has no sequence number"))?;
        let hash = value["hash"]
            .as_str()
            .ok_or_else(|| io::Error::other("the audit log's last line has no hash"))?
            .to_owned();
        Ok((seq, hash))
    }

    /// The log's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends one entry and returns its sequence number.
    ///
    /// # Errors
    /// When opening, locking, reading the tail or writing fails. A broken tail is not reset.
    pub fn record(&self, entry: &Entry<'_>) -> io::Result<u64> {
        let arguments = self.redactor.redacted(entry.arguments);
        let caller = serde_json::to_value(entry.caller).unwrap_or(Value::Null);
        let mut context = serde_json::to_value(&self.context).unwrap_or(Value::Null);
        if let (Some(map), Some(Value::Object(extra))) = (context.as_object_mut(), entry.extra) {
            for (key, value) in extra {
                map.insert(key.clone(), self.redactor.redacted(value));
            }
        }
        let detail = self.redactor.text(entry.detail.unwrap_or(""));
        let mut file = Self::locked_file(&self.path)?;
        let (last_seq, prev) = Self::tail_state(&mut file)?;
        let seq = last_seq
            .checked_add(1)
            .ok_or_else(|| io::Error::other("the audit log's sequence number is exhausted"))?;
        let ts = now_rfc3339();
        let duration_ms = entry.duration_ms.unwrap_or(0);
        let hash = HashInput {
            seq,
            ts: &ts,
            prev: &prev,
            phase: entry.phase.as_str(),
            tool: entry.tool,
            outcome: entry.outcome,
            detail: &detail,
            duration_ms,
            arguments: &arguments,
            caller: &caller,
            context: &context,
        }
        .hash();
        let line = json!({
            "seq": seq,
            "ts": ts,
            "prev": prev,
            "hash": hash,
            "phase": entry.phase.as_str(),
            "caller": caller,
            "context": context,
            "tool": entry.tool,
            "arguments": arguments,
            "outcome": entry.outcome,
            "detail": detail,
            "duration_ms": duration_ms,
        });
        let mut bytes = serde_json::to_vec(&line).map_err(io::Error::other)?;
        bytes.push(b'\n');
        file.write_all(&bytes)?;
        file.flush()?;
        if let Some(exporter) = &self.exporter {
            exporter.offer(&line);
        }
        Ok(seq)
    }

    /// The last `count` entries, oldest first.
    #[must_use]
    pub fn tail(&self, count: usize) -> Vec<Value> {
        let Ok(file) = File::open(&self.path) else {
            return Vec::new();
        };
        let mut lines: std::collections::VecDeque<Value> = std::collections::VecDeque::new();
        for line in io::BufReader::new(file).lines().map_while(Result::ok) {
            if let Ok(value) = serde_json::from_str::<Value>(&line) {
                lines.push_back(value);
                if lines.len() > count {
                    lines.pop_front();
                }
            }
        }
        lines.into()
    }
}

/// The result of checking a log's hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verification {
    /// Entries that verified before the first break (all of them when intact).
    pub entries: u64,
    /// The first line that breaks the chain, with the reason.
    pub broken: Option<(u64, String)>,
    /// Hash of the last verified entry. Store it somewhere the log's writer cannot reach: the
    /// chain alone cannot show that entries were cut off the end.
    pub last_hash: String,
}

/// Recomputes every hash of the log at `path` and checks the links.
///
/// The file is opened once, without following a final symlink or blocking, and must be a
/// regular file.
///
/// # Errors
/// When the file cannot be read or is not a regular file.
pub fn verify(path: &Path) -> io::Result<Verification> {
    walk(path, u64::MAX, |_, _| {}).map(|(chain, _)| chain)
}

/// Checks the chain of the log at `path` one record at a time, calling `each` with every
/// verified record and its length in bytes (newline included). Returns the verification and
/// the number of bytes read, blank lines included. Memory use is bounded by
/// [`MAX_RECORD_BYTES`]; reading more than `max_bytes` is an error.
fn walk(
    path: &Path,
    max_bytes: u64,
    mut each: impl FnMut(&Value, usize),
) -> io::Result<(Verification, u64)> {
    let too_large = || {
        io::Error::new(
            io::ErrorKind::FileTooLarge,
            format!("the log is larger than {max_bytes} bytes"),
        )
    };
    let file = crate::offline_file::open_regular(path)?;
    if file.metadata()?.len() > max_bytes {
        return Err(too_large());
    }
    let mut reader = io::BufReader::new(file);
    let mut prev = GENESIS.to_owned();
    let mut expected_seq = 0_u64;
    let mut entries = 0_u64;
    let mut line_no = 0_u64;
    let mut total = 0_u64;
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = (&mut reader)
            .take(MAX_RECORD_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if read == 0 {
            break;
        }
        line_no += 1;
        total = total.saturating_add(read as u64);
        if total > max_bytes {
            return Err(too_large());
        }
        let broken = |reason: &str| {
            Ok((
                Verification {
                    entries,
                    broken: Some((line_no, reason.to_owned())),
                    last_hash: prev.clone(),
                },
                total,
            ))
        };
        if read > MAX_RECORD_BYTES {
            return broken("the record is longer than 1 MiB");
        }
        if line.trim_ascii().is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_slice::<Value>(&line) else {
            return broken("not valid JSON");
        };
        expected_seq += 1;
        if value["seq"].as_u64() != Some(expected_seq) {
            return broken("sequence number out of order (a line is missing or moved)");
        }
        if value["prev"].as_str() != Some(prev.as_str()) {
            return broken("does not link to the previous entry");
        }
        let text = |key: &str| value[key].as_str().unwrap_or("");
        let recomputed = HashInput {
            seq: expected_seq,
            ts: text("ts"),
            prev: &prev,
            phase: text("phase"),
            tool: text("tool"),
            outcome: text("outcome"),
            detail: text("detail"),
            duration_ms: value["duration_ms"].as_u64().unwrap_or(0),
            arguments: &value["arguments"],
            caller: &value["caller"],
            context: &value["context"],
        }
        .hash();
        if value["hash"].as_str() != Some(recomputed.as_str()) {
            return broken("the entry's hash does not match its content (edited)");
        }
        prev = recomputed;
        entries += 1;
        each(&value, read);
    }
    Ok((
        Verification {
            entries,
            broken: None,
            last_hash: prev,
        },
        total,
    ))
}

/// Counts of the records by phase.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct PhaseCounts {
    /// Records written before a call changed something.
    pub intent: u64,
    /// Records of a call's final outcome.
    pub result: u64,
    /// Records with any other phase text.
    pub other: u64,
}

/// Counts of the `result` records by outcome. Every outcome the server writes has its own
/// counter; any other text is counted as `other` and never reported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct OutcomeCounts {
    /// The call succeeded.
    pub ok: u64,
    /// The call failed in the backend or the browser.
    pub error: u64,
    /// The safety model refused the call.
    pub refused: u64,
    /// The arguments were invalid.
    pub invalid: u64,
    /// A rate limit stopped the call.
    pub rate_limited: u64,
    /// The call needed an approval first.
    pub approval_required: u64,
    /// Any other outcome text.
    pub other: u64,
}

impl OutcomeCounts {
    fn count(&mut self, outcome: Option<&str>) {
        let counter = match outcome {
            Some("ok") => &mut self.ok,
            Some("error") => &mut self.error,
            Some("refused") => &mut self.refused,
            Some("invalid") => &mut self.invalid,
            Some("rate_limited") => &mut self.rate_limited,
            Some("approval_required") => &mut self.approval_required,
            _ => &mut self.other,
        };
        *counter += 1;
    }
}

/// What a verified audit log contains, as counts only: no tool name, argument, caller,
/// engagement field, timestamp, hash or free text appears in it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    /// Verified records.
    pub records: u64,
    /// Bytes read from the file, blank lines included.
    pub bytes: u64,
    /// Length of the longest record, newline included.
    pub largest_record_bytes: u64,
    /// Records by phase.
    pub phases: PhaseCounts,
    /// `result` records by outcome.
    pub outcomes: OutcomeCounts,
}

impl Summary {
    fn add(&mut self, value: &Value, record_bytes: usize) {
        self.largest_record_bytes = self.largest_record_bytes.max(record_bytes as u64);
        match value["phase"].as_str() {
            Some("intent") => self.phases.intent += 1,
            Some("result") => {
                self.phases.result += 1;
                self.outcomes.count(value["outcome"].as_str());
            }
            _ => self.phases.other += 1,
        }
    }
}

/// Why a log could not be summarized.
#[derive(Debug, thiserror::Error)]
pub enum SummaryError {
    /// The path is not a regular file, cannot be read or is larger than [`MAX_SUMMARY_BYTES`].
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The hash chain does not verify; no counts are given for a log that does not.
    #[error("the chain breaks at line {line} after {entries} intact entries: {reason}")]
    Broken {
        /// The first line that breaks the chain.
        line: u64,
        /// Entries that verified before it.
        entries: u64,
        /// Why it breaks.
        reason: String,
    },
}

/// Verifies the log at `path` and counts its records, bytes and result outcomes.
///
/// The log is read once, offline and in a stream. Nothing from a record is kept except the
/// counters of [`Summary`].
///
/// # Errors
/// When the path is a symlink or not a regular file, when it is larger than
/// [`MAX_SUMMARY_BYTES`], when it cannot be read, or when the hash chain breaks (an oversized,
/// malformed, edited, removed or moved record). An empty log is intact and has zero counts.
pub fn summarize(path: &Path) -> Result<Summary, SummaryError> {
    summarize_within(path, MAX_SUMMARY_BYTES)
}

fn summarize_within(path: &Path, max_bytes: u64) -> Result<Summary, SummaryError> {
    let mut summary = Summary::default();
    let (chain, bytes) = walk(path, max_bytes, |value, record_bytes| {
        summary.add(value, record_bytes);
    })?;
    if let Some((line, reason)) = chain.broken {
        return Err(SummaryError::Broken {
            line,
            entries: chain.entries,
            reason,
        });
    }
    summary.records = chain.entries;
    summary.bytes = bytes;
    Ok(summary)
}

#[cfg(test)]
mod pair_tests;
#[cfg(test)]
mod summary_tests;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    pub(super) fn caller() -> Caller {
        Caller {
            transport: "stdio",
            client_name: Some("tester".into()),
            remote: None,
            principal: None,
        }
    }

    pub(super) fn context() -> Context {
        Context {
            engagement: Some("ENG-1".into()),
            operator: Some("alice".into()),
            authorization_note: Some("ticket 7".into()),
            manifest_digest: None,
            grant_digest: None,
        }
    }

    fn record(audit: &Audit, tool: &str, outcome: &str, arguments: &Value) -> u64 {
        audit
            .record(&Entry {
                phase: Phase::Result,
                caller: &caller(),
                tool,
                arguments,
                outcome,
                detail: Some("backend answered 503"),
                duration_ms: Some(3),
                extra: None,
            })
            .unwrap()
    }

    #[test]
    fn chain_verifies_survives_reopen_redacts_and_detects_edits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let redactor = Redactor::new(["synthetic-api-key-value".to_owned()]);
        let args = json!({"url": "https://app.example.test", "password": "hunter2hunter2",
                          "note": "synthetic-api-key-value and bxt_0123456789abcdef0123"});
        {
            let audit = Audit::open(&path, context(), redactor.clone()).unwrap();
            record(&audit, "open_page", "ok", &args);
            record(&audit, "click", "error", &args);
        }
        {
            let audit = Audit::open(&path, context(), redactor).unwrap();
            assert_eq!(record(&audit, "health", "ok", &json!({})), 3);
            assert_eq!(audit.tail(2).len(), 2);
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for leaked in ["hunter2", "synthetic-api-key-value", "bxt_0123"] {
            assert!(!text.contains(leaked), "{leaked} leaked into the log");
        }
        assert!(text.contains("alice") && text.contains("ticket 7") && text.contains("ENG-1"));
        let report = verify(&path).unwrap();
        assert_eq!((report.entries, report.broken.clone()), (3, None));

        let edited = text.replacen("\"outcome\":\"error\"", "\"outcome\":\"ok\"", 1);
        std::fs::write(&path, edited).unwrap();
        assert_eq!(verify(&path).unwrap().broken.map(|(line, _)| line), Some(2));

        let forged = text.replacen("\"operator\":\"alice\"", "\"operator\":\"mallory\"", 1);
        std::fs::write(&path, forged).unwrap();
        assert_eq!(verify(&path).unwrap().broken.map(|(line, _)| line), Some(1));
    }

    #[test]
    fn deleted_and_reordered_lines_break_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = Audit::open(&path, context(), Redactor::default()).unwrap();
        for _ in 0..3 {
            record(&audit, "health", "ok", &json!({}));
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let without_second = format!("{}\n{}\n", lines[0], lines[2]);
        std::fs::write(&path, without_second).unwrap();
        assert_eq!(verify(&path).unwrap().broken.map(|(line, _)| line), Some(2));
        let swapped = format!("{}\n{}\n{}\n", lines[0], lines[2], lines[1]);
        std::fs::write(&path, swapped).unwrap();
        assert!(verify(&path).unwrap().broken.is_some());
        // Cutting entries off the end leaves a valid chain; only an externally stored last
        // hash reveals it.
        let truncated_tail = format!("{}\n{}\n", lines[0], lines[1]);
        std::fs::write(&path, truncated_tail).unwrap();
        let after_cut = verify(&path).unwrap();
        assert_eq!(after_cut.broken, None);
        assert_eq!(after_cut.entries, 2);
    }

    #[test]
    fn independent_writers_share_the_latest_chain_tail() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let first = Audit::open(&path, context(), Redactor::default()).unwrap();
        let second = Audit::open(&path, context(), Redactor::default()).unwrap();
        for (index, audit) in [&first, &second, &first, &second].into_iter().enumerate() {
            assert_eq!(record(audit, "health", "ok", &json!({})), index as u64 + 1);
        }
        let report = verify(&path).unwrap();
        assert_eq!((report.entries, report.broken), (4, None));
    }

    #[test]
    fn broken_tail_refuses_append() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = Audit::open(&path, context(), Redactor::default()).unwrap();
        for broken in ["not-json\n", "{}\n", "{\"seq\":1}\n"] {
            std::fs::write(&path, broken).unwrap();
            let result = audit.record(&Entry {
                phase: Phase::Intent,
                caller: &caller(),
                tool: "click",
                arguments: &json!({}),
                outcome: "intent",
                detail: None,
                duration_ms: None,
                extra: None,
            });
            assert!(result.is_err());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), broken);
        }
    }

    #[test]
    fn canonical_json_ignores_key_order() {
        assert_eq!(
            canonical_json(&json!({"b": 1, "a": {"d": [2, {"y": 1, "x": 2}], "c": null}})),
            canonical_json(&json!({"a": {"c": null, "d": [2, {"x": 2, "y": 1}]}, "b": 1}))
        );
    }

    #[test]
    fn log_is_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        Audit::open(&path, context(), Redactor::default()).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
    }
}
