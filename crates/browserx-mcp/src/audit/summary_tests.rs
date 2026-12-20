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

/// A chained `result` line of exactly `target` bytes, newline included, padded through its
/// arguments.
fn padded_line(seq: u64, prev: &str, target: usize) -> (String, String) {
    let build = |pad: usize| {
        let (arguments, caller, context) = (json!({"pad": "a".repeat(pad)}), json!({}), json!({}));
        let hash = HashInput {
            seq,
            ts: "t",
            prev,
            phase: "result",
            tool: "x",
            outcome: "ok",
            detail: "",
            duration_ms: 0,
            arguments: &arguments,
            caller: &caller,
            context: &context,
        }
        .hash();
        let line = json!({"seq": seq, "ts": "t", "prev": prev, "hash": hash, "phase": "result",
            "caller": caller, "context": context, "tool": "x", "arguments": arguments,
            "outcome": "ok", "detail": "", "duration_ms": 0});
        (format!("{line}\n"), hash)
    };
    let built = build(target - build(0).0.len());
    assert_eq!(built.0.len(), target);
    built
}

#[test]
fn a_record_of_exactly_the_limit_is_accepted_and_one_byte_more_is_a_break() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");

    let (exact, _) = padded_line(1, GENESIS, MAX_RECORD_BYTES);
    std::fs::write(&path, &exact).unwrap();
    let summary = summarize(&path).unwrap();
    assert_eq!(summary.records, 1);
    assert_eq!(summary.largest_record_bytes, MAX_RECORD_BYTES as u64);
    assert_eq!(summary.bytes, MAX_RECORD_BYTES as u64);
    let verified = verify(&path).unwrap();
    assert_eq!((verified.entries, verified.broken), (1, None));

    let (over, _) = padded_line(1, GENESIS, MAX_RECORD_BYTES + 1);
    std::fs::write(&path, &over).unwrap();
    assert!(matches!(
        summarize(&path),
        Err(SummaryError::Broken {
            line: 1,
            entries: 0,
            ..
        })
    ));
    assert_eq!(verify(&path).unwrap().broken.map(|(line, _)| line), Some(1));

    // The limit applies per record: a limit-sized record after a normal one still verifies.
    let (first, hash) = forged_line(1, GENESIS, "result", "ok");
    let (second, _) = padded_line(2, &hash, MAX_RECORD_BYTES);
    std::fs::write(&path, format!("{first}{second}")).unwrap();
    assert_eq!(summarize(&path).unwrap().records, 2);
}

#[test]
fn cutting_records_off_the_end_verifies_but_changes_the_anchor_and_a_partial_line_breaks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let audit = Audit::open(&path, context(), Redactor::default()).unwrap();
    for _ in 0..4 {
        entry(&audit, Phase::Result, "ok");
    }
    let full = verify(&path).unwrap();
    assert_eq!((full.entries, full.broken.clone()), (4, None));
    let text = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = text.lines().collect();

    std::fs::write(&path, format!("{}\n{}\n", lines[0], lines[1])).unwrap();
    let cut = verify(&path).unwrap();
    assert_eq!((cut.entries, cut.broken.clone()), (2, None));
    // Only an anchor stored outside the file shows that entries are missing.
    assert_ne!(cut.last_hash, full.last_hash);
    assert_eq!(summarize(&path).unwrap().records, 2);

    let half = &lines[1][..lines[1].len() / 2];
    std::fs::write(&path, format!("{}\n{half}", lines[0])).unwrap();
    assert_eq!(verify(&path).unwrap().broken.map(|(line, _)| line), Some(2));
    assert!(matches!(
        summarize(&path),
        Err(SummaryError::Broken {
            line: 2,
            entries: 1,
            ..
        })
    ));
}

#[test]
fn successive_logs_do_not_influence_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let (first, second) = (dir.path().join("a.jsonl"), dir.path().join("b.jsonl"));
    let audit = Audit::open(&first, context(), Redactor::default()).unwrap();
    entry(&audit, Phase::Intent, "intent");
    entry(&audit, Phase::Result, "ok");
    let audit = Audit::open(&second, context(), Redactor::default()).unwrap();
    entry(&audit, Phase::Result, "refused");

    let before = summarize(&first).unwrap();
    let other = summarize(&second).unwrap();
    assert_eq!((other.records, other.outcomes.refused), (1, 1));
    assert_eq!((other.phases.intent, other.outcomes.ok), (0, 0));
    // A refused file in between leaves nothing behind either.
    assert!(summarize(&dir.path().join("missing.jsonl")).is_err());
    assert_eq!(summarize(&first).unwrap(), before);
    assert_eq!(verify(&first).unwrap().entries, 2);
    assert_eq!(verify(&second).unwrap().entries, 1);
}
