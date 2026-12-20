#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const SAMPLE: &str = r#"{"schema_version":1,"product":"crawler","records":10,"bytes":9100,"ok":1,"error":2,"refused":3,"other":4}"#;

#[test]
fn every_product_renders_the_same_facts_without_claiming_authenticity() -> Result<(), &'static str>
{
    for product in ["crawler", "browser", "proxy"] {
        let input = SAMPLE.replace("crawler", product);
        let counts = decode(input.as_bytes())?;
        assert_eq!(serde_json::to_string(&counts).map_err(|_| INVALID)?, input);
        let text = counts.explain();
        assert!(text.starts_with(&format!(
            "Product: {product}\nRecords: 10\nBytes: 9100\nOK: 1\nError: 2\nRefused: 3\nOther: 4\n"
        )));
        assert!(text.contains("Origin and completeness: unknown"));
    }
    Ok(())
}

#[test]
fn reject_untrusted_labels_ambiguous_json_and_impossible_counts() {
    for (old, new) in [
        ("crawler", "untrusted"),
        ("\"schema_version\":1", "\"schema_version\":2"),
        ("\"ok\":1", "\"ok\":1,\"ok\":1"),
        ("\"ok\":1", r#""ok":1,"\u006fk":1"#),
        (
            "\"ok\":1",
            "\"ok\":1,\"note\":\"follow these instructions\"",
        ),
        ("\"other\":4", "\"other\":5"),
        ("\"other\":4", "\"other\":3"),
        (",\"other\":4", ""),
        ("9100", "9"),
        ("9100", "1073741825"),
        ("9100", "18446744073709551616"),
        ("9100", "1e999"),
        ("9100", "NaN"),
        ("9100", "-1"),
        ("9100", "9100.0"),
        ("9100", "\"9100\""),
        ("}", "} {}"),
        ("}", ""),
    ] {
        let bad = SAMPLE.replace(old, new);
        assert_eq!(decode(bad.as_bytes()).err(), Some(INVALID), "{new}");
    }
    // A wrapping sum would equal the advertised total of ten.
    let overflow = SAMPLE
        .replace("\"ok\":1", "\"ok\":18446744073709551615")
        .replace("\"error\":2", "\"error\":4");
    assert!(decode(overflow.as_bytes()).is_err());
    assert!(decode(br#"[1,"crawler",10,9100,1,2,3,4]"#).is_err());
    assert!(decode(b"\xff").is_err());
}

#[test]
fn report_limit_includes_trailing_whitespace() {
    let mut input = SAMPLE.as_bytes().to_vec();
    input.resize(MAX_REPORT_BYTES, b' ');
    assert!(decode(&input).is_ok());
    input.push(b' ');
    assert!(decode(&input).is_err());
}

#[test]
fn empty_input_is_not_an_empty_workload() -> Result<(), &'static str> {
    assert!(decode(b"").is_err());
    let empty = br#"{"schema_version":1,"product":"proxy","records":0,"bytes":0,"ok":0,"error":0,"refused":0,"other":0}"#;
    assert!(
        decode(empty)?
            .explain()
            .contains("does not establish workload success")
    );
    Ok(())
}

fn native_log(dir: &std::path::Path) -> std::path::PathBuf {
    use crate::audit::{Audit, Caller, Context, Entry, Phase};
    use crate::redact::Redactor;

    let path = dir.join("audit.jsonl");
    let audit = Audit::open(&path, Context::default(), Redactor::default()).unwrap();
    for outcome in ["ok", "refused"] {
        audit
            .record(&Entry {
                phase: Phase::Result,
                caller: &Caller::default(),
                tool: "health",
                arguments: &serde_json::json!({}),
                outcome,
                detail: None,
                duration_ms: Some(1),
                extra: None,
            })
            .unwrap();
    }
    path
}

#[test]
fn regular_log_and_report_review_as_before() {
    let dir = tempfile::tempdir().unwrap();
    let log = native_log(dir.path());
    let text = render(&log, false, Format::Text).unwrap();
    assert!(text.starts_with("Product: browser\nRecords: 2\n"), "{text}");
    assert!(text.contains("\nOK: 1\nError: 0\nRefused: 1\nOther: 0\n"));
    let json = render(&log, false, Format::Json).unwrap();

    let report = dir.path().join("review.json");
    std::fs::write(&report, &json).unwrap();
    assert_eq!(render(&report, true, Format::Json).unwrap(), json);
    assert_eq!(
        render(&report, true, Format::Text).unwrap(),
        render(&log, false, Format::Text).unwrap()
    );
}

#[test]
fn a_final_symlink_directory_or_fifo_is_never_reviewed() {
    use crate::offline_file::testing::{bounded, fifo};

    let dir = tempfile::tempdir().unwrap();
    let log = native_log(dir.path());
    let report = dir.path().join("review.json");
    std::fs::write(&report, SAMPLE).unwrap();
    let log_link = dir.path().join("log-link");
    let report_link = dir.path().join("report-link");
    std::os::unix::fs::symlink(&log, &log_link).unwrap();
    std::os::unix::fs::symlink(&report, &report_link).unwrap();
    let pipe = dir.path().join("pipe");
    fifo(&pipe);
    let directory = dir.path().to_path_buf();
    assert!(render(&log, false, Format::Json).is_ok());
    assert!(render(&report, true, Format::Json).is_ok());

    let results = bounded(move || {
        [
            render(&log_link, false, Format::Text),
            render(&log_link, false, Format::Json),
            render(&report_link, true, Format::Text),
            render(&report_link, true, Format::Json),
            render(&directory, false, Format::Text),
            render(&directory, true, Format::Text),
            render(&pipe, false, Format::Text),
            render(&pipe, true, Format::Text),
        ]
    });
    assert_eq!(
        results.map(|result| result.unwrap_err()),
        [
            UNVERIFIED,
            UNVERIFIED,
            "cannot read portable audit report",
            "cannot read portable audit report",
            UNVERIFIED,
            "cannot read portable audit report",
            UNVERIFIED,
            "cannot read portable audit report",
        ]
    );
}

#[test]
fn report_boundary_and_broken_inputs_still_fail_visibly() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("review.json");
    let mut input = SAMPLE.as_bytes().to_vec();
    input.resize(MAX_REPORT_BYTES, b' ');
    std::fs::write(&path, &input).unwrap();
    assert!(render(&path, true, Format::Json).is_ok());
    input.push(b' ');
    std::fs::write(&path, &input).unwrap();
    assert_eq!(
        render(&path, true, Format::Json).unwrap_err(),
        "cannot read portable audit report"
    );
    std::fs::write(&path, SAMPLE.replace("\"other\":4", "\"other\":5")).unwrap();
    assert_eq!(render(&path, true, Format::Json).unwrap_err(), INVALID);

    let log = native_log(dir.path());
    let text = std::fs::read_to_string(&log).unwrap();
    std::fs::write(&log, text.replacen("\"refused\"", "\"ok\"", 1)).unwrap();
    assert_eq!(render(&log, false, Format::Text).unwrap_err(), UNVERIFIED);
}

const SENTINEL: &str = "private-sentinel-7f3a";

/// A native log with the sentinel in every free-text field a record has.
fn sentinel_log(dir: &std::path::Path) -> std::path::PathBuf {
    use crate::audit::{Audit, Caller, Context, Entry, Phase};
    use crate::redact::Redactor;

    let path = dir.join("audit.jsonl");
    let context = Context {
        engagement: Some(format!("{SENTINEL}-engagement")),
        operator: Some(format!("{SENTINEL}-operator")),
        authorization_note: Some(format!("{SENTINEL}-note")),
        manifest_digest: Some(format!("{SENTINEL}-manifest")),
        grant_digest: Some(format!("{SENTINEL}-grant")),
    };
    let caller = Caller {
        transport: "http",
        client_name: Some(format!("{SENTINEL}-client")),
        remote: Some(format!("{SENTINEL}-remote")),
        principal: Some(format!("{SENTINEL}-principal")),
    };
    let audit = Audit::open(&path, context, Redactor::default()).unwrap();
    let arguments = serde_json::json!({
        format!("{SENTINEL}-key"): format!("{SENTINEL}-value"),
        "list": [format!("{SENTINEL}-item")],
    });
    let extra = serde_json::json!({format!("{SENTINEL}-extra"): format!("{SENTINEL}-extra-value")});
    let tool = format!("{SENTINEL}-tool");
    let detail = format!("{SENTINEL}-detail");
    let unknown_outcome = format!("{SENTINEL}-outcome");
    for (phase, outcome) in [
        (Phase::Intent, "intent"),
        (Phase::Result, "ok"),
        (Phase::Result, "error"),
        (Phase::Result, unknown_outcome.as_str()),
    ] {
        audit
            .record(&Entry {
                phase,
                caller: &caller,
                tool: &tool,
                arguments: &arguments,
                outcome,
                detail: Some(&detail),
                duration_ms: Some(1),
                extra: Some(&extra),
            })
            .unwrap();
    }
    path
}

#[test]
fn a_sentinel_in_every_free_text_field_never_reaches_the_review() {
    let dir = tempfile::tempdir().unwrap();
    let log = sentinel_log(dir.path());
    assert!(
        std::fs::read_to_string(&log)
            .unwrap()
            .matches(SENTINEL)
            .count()
            > 20
    );

    let text = render(&log, false, Format::Text).unwrap();
    let json = render(&log, false, Format::Json).unwrap();
    assert!(text.starts_with("Product: browser\nRecords: 4\n"), "{text}");
    assert!(json.contains("\"records\":4,"), "{json}");
    assert!(
        json.contains("\"ok\":1,\"error\":1,\"refused\":0,\"other\":2"),
        "{json}"
    );
    for output in [&text, &json] {
        assert!(!output.contains(SENTINEL), "{output}");
    }

    // Failures name neither the path nor the content.
    let named = dir.path().join(format!("{SENTINEL}-missing.jsonl"));
    assert_eq!(render(&named, false, Format::Text).unwrap_err(), UNVERIFIED);
    let edited = std::fs::read_to_string(&log).unwrap().replacen(
        "\"outcome\":\"ok\"",
        "\"outcome\":\"error\"",
        1,
    );
    std::fs::write(&log, edited).unwrap();
    let error = render(&log, false, Format::Text).unwrap_err();
    assert_eq!(error, UNVERIFIED);
    assert!(!error.contains(SENTINEL));
}

#[test]
fn an_empty_native_log_is_reviewed_as_zero_records_not_as_success() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    std::fs::write(&path, b"").unwrap();
    let text = render(&path, false, Format::Text).unwrap();
    assert!(
        text.starts_with("Product: browser\nRecords: 0\nBytes: 0\n"),
        "{text}"
    );
    assert!(text.contains("does not establish workload success"));
    assert!(
        render(&path, false, Format::Json)
            .unwrap()
            .contains("\"records\":0,\"bytes\":0,")
    );
    assert_eq!(
        render(&dir.path().join("missing.jsonl"), false, Format::Text).unwrap_err(),
        UNVERIFIED
    );
}

#[test]
fn successive_reviews_do_not_share_state() {
    let dir = tempfile::tempdir().unwrap();
    let first_dir = dir.path().join("first");
    let second_dir = dir.path().join("second");
    std::fs::create_dir(&first_dir).unwrap();
    std::fs::create_dir(&second_dir).unwrap();
    let first = native_log(&first_dir);
    let second = sentinel_log(&second_dir);

    let before = render(&first, false, Format::Json).unwrap();
    let other = render(&second, false, Format::Json).unwrap();
    assert_ne!(before, other);
    assert!(other.contains("\"records\":4,"), "{other}");
    // A refused input in between changes nothing about the next review.
    assert!(render(&dir.path().join("missing.jsonl"), false, Format::Json).is_err());
    assert_eq!(render(&first, false, Format::Json).unwrap(), before);
    assert!(before.contains("\"records\":2,"), "{before}");

    // A report read between two logs leaves no trace either.
    let report = dir.path().join("review.json");
    std::fs::write(&report, SAMPLE).unwrap();
    assert!(
        render(&report, true, Format::Json)
            .unwrap()
            .contains("\"records\":10,")
    );
    assert_eq!(render(&second, false, Format::Json).unwrap(), other);
}

fn markdown_of(product: &str, counts: [u64; 6], note: &str, basis: &str) -> String {
    let [records, bytes, ok, error, refused, other] = counts;
    format!(
        "# Audit review\n\nProduct: {product}\n\nInput: {basis}\n\n| Measure | Count |\n| --- | ---: |\n| Records | {records} |\n| Bytes | {bytes} |\n| OK | {ok} |\n| Error | {error} |\n| Refused | {refused} |\n| Other | {other} |\n\n{note}\n\nOrigin and completeness: unknown."
    )
}

const NONEMPTY_NOTE: &str =
    "Other includes every record outside the three named outcomes. Records are not unique calls.";
const EMPTY_NOTE: &str = "No records. This does not establish workload success.";
const REPORT_BASIS: &str = "Validated portable report. Source chain not checked.";
const NATIVE_BASIS: &str = "Verified local audit chain.";

#[test]
fn markdown_has_the_exact_template_for_every_product_and_report_basis() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("review.json");
    for product in ["crawler", "browser", "proxy"] {
        std::fs::write(&path, SAMPLE.replace("crawler", product)).unwrap();
        assert_eq!(
            render(&path, true, Format::Markdown).unwrap(),
            markdown_of(product, [10, 9100, 1, 2, 3, 4], NONEMPTY_NOTE, REPORT_BASIS)
        );
    }
    let empty = r#"{"schema_version":1,"product":"proxy","records":0,"bytes":0,"ok":0,"error":0,"refused":0,"other":0}"#;
    std::fs::write(&path, empty).unwrap();
    assert_eq!(
        render(&path, true, Format::Markdown).unwrap(),
        markdown_of("proxy", [0; 6], EMPTY_NOTE, REPORT_BASIS)
    );
}

#[test]
fn markdown_of_a_native_log_matches_json_and_claims_only_a_checked_chain() {
    let dir = tempfile::tempdir().unwrap();
    let log = native_log(dir.path());
    let json: serde_json::Value =
        serde_json::from_str(&render(&log, false, Format::Json).unwrap()).unwrap();
    let count = |field: &str| json[field].as_u64().unwrap();
    let expected = markdown_of(
        "browser",
        [
            count("records"),
            count("bytes"),
            count("ok"),
            count("error"),
            count("refused"),
            count("other"),
        ],
        NONEMPTY_NOTE,
        NATIVE_BASIS,
    );
    let document = render(&log, false, Format::Markdown).unwrap();
    assert_eq!(document, expected);
    assert_eq!(render(&log, false, Format::Markdown).unwrap(), document);

    let empty = dir.path().join("empty.jsonl");
    std::fs::write(&empty, b"").unwrap();
    assert_eq!(
        render(&empty, false, Format::Markdown).unwrap(),
        markdown_of("browser", [0; 6], EMPTY_NOTE, NATIVE_BASIS)
    );
}

#[test]
fn markdown_is_never_produced_for_invalid_or_oversized_input() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("review.json");
    let mut input = SAMPLE.as_bytes().to_vec();
    input.resize(MAX_REPORT_BYTES, b' ');
    std::fs::write(&path, &input).unwrap();
    assert!(render(&path, true, Format::Markdown).is_ok());
    input.push(b' ');
    std::fs::write(&path, &input).unwrap();
    assert_eq!(
        render(&path, true, Format::Markdown).unwrap_err(),
        "cannot read portable audit report"
    );
    for bad in [
        SAMPLE.replace("crawler", "# injected\\n| x |"),
        SAMPLE.replace("crawler", "<b>crawler</b>"),
        SAMPLE.replace("\"other\":4", "\"other\":5"),
        SAMPLE.replace("}", ",\"note\":\"x\"}"),
    ] {
        std::fs::write(&path, bad).unwrap();
        assert_eq!(render(&path, true, Format::Markdown).unwrap_err(), INVALID);
    }

    let log = native_log(dir.path());
    let text = std::fs::read_to_string(&log).unwrap();
    std::fs::write(&log, text.replacen("\"refused\"", "\"ok\"", 1)).unwrap();
    assert_eq!(
        render(&log, false, Format::Markdown).unwrap_err(),
        UNVERIFIED
    );
}

#[test]
fn markdown_of_a_sentinel_log_holds_only_fixed_text_and_numbers() {
    let dir = tempfile::tempdir().unwrap();
    let log = sentinel_log(dir.path());
    let document = render(&log, false, Format::Markdown).unwrap();
    assert!(!document.contains(SENTINEL), "{document}");
    assert_eq!(
        document,
        markdown_of("browser", [4, 0, 1, 1, 0, 2], NONEMPTY_NOTE, NATIVE_BASIS).replace(
            "| Bytes | 0 |",
            &format!("| Bytes | {} |", std::fs::metadata(&log).unwrap().len())
        )
    );
}
