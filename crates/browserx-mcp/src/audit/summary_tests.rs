#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::tests::{caller, context};
use super::*;

/// A chained line with any phase and outcome text, which the writer never produces.
fn forged_line(seq: u64, prev: &str, phase: &str, outcome: &str) -> (String, String) {
    let (arguments, caller, context) = (json!({}), json!({}), json!({}));
    let hash = HashInput {
        seq,
        ts: "t",
        prev,
        phase,
        tool: "x",
        outcome,
        detail: "",
        duration_ms: 0,
        arguments: &arguments,
        caller: &caller,
        context: &context,
    }
    .hash();
    let line = json!({"seq": seq, "ts": "t", "prev": prev, "hash": hash, "phase": phase,
        "caller": caller, "context": context, "tool": "x", "arguments": arguments,
        "outcome": outcome, "detail": "", "duration_ms": 0});
    (format!("{line}\n"), hash)
}

fn entry(audit: &Audit, phase: Phase, outcome: &str) {
    audit
        .record(&Entry {
            phase,
            caller: &caller(),
            tool: "open_page",
            arguments: &json!({"url": "https://app.example.test/private-path"}),
            outcome,
            detail: Some("detail text"),
            duration_ms: Some(1),
            extra: Some(&json!({"handle": "hnd_synthetic"})),
        })
        .unwrap();
}

#[test]
fn summary_counts_phases_and_outcomes_and_reveals_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let audit = Audit::open(&path, context(), Redactor::default()).unwrap();
    entry(&audit, Phase::Intent, "intent");
    for outcome in ["ok", "ok", "error", "refused", "invalid", "rate_limited"] {
        entry(&audit, Phase::Result, outcome);
    }
    entry(&audit, Phase::Result, "approval_required");
    let summary = summarize(&path).unwrap();
    let file_len = std::fs::metadata(&path).unwrap().len();
    assert_eq!(summary.records, 8);
    assert_eq!(summary.bytes, file_len);
    assert_eq!(
        summary.phases,
        PhaseCounts {
            intent: 1,
            result: 7,
            other: 0
        }
    );
    assert_eq!(
        summary.outcomes,
        OutcomeCounts {
            ok: 2,
            error: 1,
            refused: 1,
            invalid: 1,
            rate_limited: 1,
            approval_required: 1,
            other: 0
        }
    );
    assert!(summary.largest_record_bytes > 0 && summary.largest_record_bytes < file_len);
    let text = serde_json::to_string(&summary).unwrap();
    for leaked in [
        "open_page",
        "alice",
        "ENG-1",
        "ticket",
        "example.test",
        "hnd_",
        "tester",
    ] {
        assert!(!text.contains(leaked), "{leaked} leaked into the summary");
    }
    let value: Value = serde_json::from_str(&text).unwrap();
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "bytes",
            "largest_record_bytes",
            "outcomes",
            "phases",
            "records"
        ]
    );
}

#[test]
fn unknown_outcome_and_phase_text_is_counted_but_never_reported() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let (first, hash) = forged_line(1, GENESIS, "result", "dynamic-label-7f3a");
    let (second, hash) = forged_line(2, &hash, "weird-phase-9c1d", "ok");
    let (third, _) = forged_line(3, &hash, "result", "ok");
    std::fs::write(&path, format!("{first}{second}{third}")).unwrap();
    let summary = summarize(&path).unwrap();
    assert_eq!(
        (summary.records, summary.phases.result, summary.phases.other),
        (3, 2, 1)
    );
    assert_eq!((summary.outcomes.ok, summary.outcomes.other), (1, 1));
    let text = serde_json::to_string(&summary).unwrap();
    assert!(!text.contains("dynamic-label") && !text.contains("weird-phase"));
}

#[test]
fn empty_and_blank_logs_are_intact_with_zero_records() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    std::fs::write(&path, "").unwrap();
    assert_eq!(summarize(&path).unwrap(), Summary::default());
    std::fs::write(&path, "\n  \r\n\n").unwrap();
    let blank = summarize(&path).unwrap();
    assert_eq!(
        (blank.records, blank.bytes, blank.largest_record_bytes),
        (0, 6, 0)
    );
}

#[test]
fn a_log_that_does_not_verify_has_no_summary() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let audit = Audit::open(&path, context(), Redactor::default()).unwrap();
    for _ in 0..3 {
        entry(&audit, Phase::Result, "ok");
    }
    let text = std::fs::read_to_string(&path).unwrap();
    let edited = text.replacen("\"outcome\":\"ok\"", "\"outcome\":\"error\"", 1);
    std::fs::write(&path, edited).unwrap();
    assert!(matches!(
        summarize(&path),
        Err(SummaryError::Broken {
            line: 1,
            entries: 0,
            ..
        })
    ));
    let lines: Vec<&str> = text.lines().collect();
    std::fs::write(&path, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
    assert!(matches!(
        summarize(&path),
        Err(SummaryError::Broken {
            line: 2,
            entries: 1,
            ..
        })
    ));
    for invalid in [
        &b"not json\n"[..],
        &b"\xff\xfe\n"[..],
        &b"[1]\n"[..],
        &b"{}\n"[..],
    ] {
        std::fs::write(&path, invalid).unwrap();
        assert!(matches!(
            summarize(&path),
            Err(SummaryError::Broken { line: 1, .. })
        ));
    }
}

#[test]
fn an_oversized_record_is_a_break_and_is_not_read_whole() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let audit = Audit::open(&path, context(), Redactor::default()).unwrap();
    entry(&audit, Phase::Result, "ok");
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str(&"a".repeat(MAX_RECORD_BYTES + 10));
    text.push('\n');
    std::fs::write(&path, &text).unwrap();
    let broken = summarize(&path).unwrap_err();
    assert!(matches!(
        broken,
        SummaryError::Broken {
            line: 2,
            entries: 1,
            ..
        }
    ));
    assert!(!broken.to_string().contains("aaaa"));
    assert_eq!(verify(&path).unwrap().broken.map(|(line, _)| line), Some(2));

    // An overlong whitespace prefix must not split a physical line into two records.
    std::fs::write(&path, " ".repeat(MAX_RECORD_BYTES + 1)).unwrap();
    assert!(matches!(
        summarize(&path),
        Err(SummaryError::Broken { line: 1, .. })
    ));
}

#[test]
fn a_log_over_the_size_limit_or_not_a_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let audit = Audit::open(&path, context(), Redactor::default()).unwrap();
    entry(&audit, Phase::Result, "ok");
    let size = std::fs::metadata(&path).unwrap().len();
    assert!(summarize_within(&path, size).is_ok());
    match summarize_within(&path, size - 1) {
        Err(SummaryError::Io(error)) => {
            assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(summarize(dir.path()), Err(SummaryError::Io(_))));
    match summarize(&dir.path().join("missing.jsonl")) {
        Err(SummaryError::Io(error)) => assert_eq!(error.kind(), io::ErrorKind::NotFound),
        other => panic!("{other:?}"),
    }
}

#[test]
fn verify_and_summary_refuse_a_final_symlink_directory_and_fifo() {
    use crate::offline_file::testing::{bounded, fifo};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let audit = Audit::open(&path, context(), Redactor::default()).unwrap();
    entry(&audit, Phase::Result, "ok");
    entry(&audit, Phase::Result, "error");
    let link = dir.path().join("latest.jsonl");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    let pipe = dir.path().join("pipe.jsonl");
    fifo(&pipe);

    // The regular file keeps its prior verdict and counts.
    assert_eq!(verify(&path).unwrap().entries, 2);
    assert_eq!(summarize(&path).unwrap().records, 2);

    let refused = [link, dir.path().to_path_buf(), pipe];
    let results =
        bounded(move || refused.map(|input| (verify(&input).is_err(), summarize(&input))));
    for (verify_failed, summary) in results {
        assert!(verify_failed);
        // An I/O failure, not a broken chain, and never a clean empty summary.
        assert!(matches!(summary, Err(SummaryError::Io(_))), "{summary:?}");
    }
}
