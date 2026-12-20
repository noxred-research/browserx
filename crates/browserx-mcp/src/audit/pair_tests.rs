#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::tests::{caller, context};
use super::*;

const PAYLOAD: &str = "synthetic-pair-payload";

#[test]
fn a_sensitive_name_value_record_is_logged_with_its_label_and_without_its_payload() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let audit = Audit::open(&path, context(), Redactor::default()).unwrap();
    let arguments = json!({"url": "https://app.example.test", "headers": [
        {"name": "Authorization", "value": PAYLOAD},
        {"name": " set-cookie ", "value": {"session": [PAYLOAD]}},
        {"name": "Content-Type", "value": "text/html"},
        {"name": "token_digest", "value": "public-digest"},
        {"name": "password", "value": true}
    ]});
    let extra = json!({"request": {"name": "api_key", "value": PAYLOAD}, "trace": "t-1"});
    audit
        .record(&Entry {
            phase: Phase::Result,
            caller: &caller(),
            tool: "open_page",
            arguments: &arguments,
            outcome: "ok",
            detail: None,
            duration_ms: Some(1),
            extra: Some(&extra),
        })
        .unwrap();

    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains(PAYLOAD), "{text}");
    let record: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    let headers = &record["arguments"]["headers"];
    assert_eq!(
        headers[0],
        json!({"name": "Authorization", "value": "[redacted]"})
    );
    assert_eq!(
        headers[1],
        json!({"name": " set-cookie ", "value": "[redacted]"})
    );
    assert_eq!(headers[2], arguments["headers"][2]);
    assert_eq!(headers[3], arguments["headers"][3]);
    assert_eq!(headers[4], arguments["headers"][4]);
    assert_eq!(
        record["context"]["request"],
        json!({"name": "api_key", "value": "[redacted]"})
    );
    assert_eq!(record["context"]["trace"], "t-1");

    // The hash covers the redacted form, so the file verifies and summarizes as usual.
    assert_eq!(verify(&path).unwrap().broken, None);
    assert_eq!(summarize(&path).unwrap().records, 1);
}
