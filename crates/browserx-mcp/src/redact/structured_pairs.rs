use super::*;
use serde_json::json;

#[test]
fn labeled_values_preserve_flags_and_references() {
    let input = json!({"items": [
        {"name":" SeT-Cookie ", "value":"sample"},
        {"name":"api_key", "value":{"data":7}},
        {"name":"token_digest", "value":"public"},
        {"name":"password", "value":true},
        {"name":false, "value":2}, {"value":3}
    ]});
    let r = Redactor::new([]);
    let out = r.redacted(&input);
    assert_eq!(input["items"][0]["value"], "sample");
    assert_eq!(out["items"][0]["value"], REDACTED);
    assert_eq!(out["items"][1]["value"], REDACTED);
    for index in 2..6 {
        assert_eq!(out["items"][index], input["items"][index]);
    }
    assert_eq!(r.redacted(&out), out);
}
