//! Evaluate declarative pass/fail conditions against asset facts.
//! Supported keys match the earlier check language: all, any, not, fact, equals,
//! contains, contains_any, contains_none, lt, lte, gt, gte, in, exists, truthy.

use serde_json::{Map, Value};

/// Return true when the condition holds. A missing condition is true.
pub fn evaluate(condition: Option<&Value>, facts: &Map<String, Value>) -> bool {
    let Some(condition) = condition else {
        return true;
    };
    let Some(object) = condition.as_object() else {
        return false;
    };
    if let Some(items) = object.get("all").and_then(Value::as_array) {
        return items.iter().all(|item| evaluate(Some(item), facts));
    }
    if let Some(items) = object.get("any").and_then(Value::as_array) {
        return items.iter().any(|item| evaluate(Some(item), facts));
    }
    if let Some(inner) = object.get("not") {
        return !evaluate(Some(inner), facts);
    }
    let Some(fact_name) = object.get("fact").and_then(Value::as_str) else {
        return false;
    };
    let value = facts.get(fact_name);
    let present = value.is_some_and(|item| !item.is_null());
    if let Some(expected) = object.get("exists") {
        return present == expected.as_bool().unwrap_or(false);
    }
    if !present && !object.contains_key("equals") {
        // Missing evidence cannot satisfy a positive test.
        return false;
    }
    let value = value.unwrap_or(&Value::Null);
    if let Some(expected) = object.get("truthy") {
        return is_truthy(value) == expected.as_bool().unwrap_or(false);
    }
    if let Some(expected) = object.get("equals") {
        return values_equal(value, expected);
    }
    if let Some(expected) = object.get("contains") {
        return contains(value, expected);
    }
    if let Some(items) = object.get("contains_any").and_then(Value::as_array) {
        return items.iter().any(|item| contains(value, item));
    }
    if let Some(items) = object.get("contains_none").and_then(Value::as_array) {
        return !items.iter().any(|item| contains(value, item));
    }
    if let Some(items) = object.get("in").and_then(Value::as_array) {
        return items.iter().any(|item| values_equal(value, item));
    }
    if let Some(limit) = object.get("lt") {
        return compare(value, limit).is_some_and(|order| order < 0);
    }
    if let Some(limit) = object.get("lte") {
        return compare(value, limit).is_some_and(|order| order <= 0);
    }
    if let Some(limit) = object.get("gt") {
        return compare(value, limit).is_some_and(|order| order > 0);
    }
    if let Some(limit) = object.get("gte") {
        return compare(value, limit).is_some_and(|order| order >= 0);
    }
    false
}

/// Short reason string that keeps the observed facts visible.
///
/// A condition on one fact reads `tls.reachable=true`. A compound condition keeps its shape,
/// as in `any(file.unencrypted_private_key=true, file.world_readable=true)`, and lists the
/// sub-conditions that decided the outcome: the false ones under `all`, the true ones under
/// `any`. A `not` that does not hold is decided by the condition inside it, so that condition
/// is shown as it was observed. A `not` that holds shows what it ruled out, as it is written.
pub fn explain(condition: Option<&Value>, facts: &Map<String, Value>) -> String {
    let Some(condition) = condition else {
        return "No condition was defined.".into();
    };
    let Some(object) = condition.as_object() else {
        return "See the check condition and the asset facts.".into();
    };
    if let Some(items) = object.get("all").and_then(Value::as_array) {
        // When all hold, or none does, every sub-condition is part of the reason.
        let shown: Vec<&Value> = items.iter().filter(|item| !evaluate(Some(item), facts)).collect();
        let shown = if shown.is_empty() { items.iter().collect() } else { shown };
        return format!("all({})", joined(&shown, facts));
    }
    if let Some(items) = object.get("any").and_then(Value::as_array) {
        let shown: Vec<&Value> = items.iter().filter(|item| evaluate(Some(item), facts)).collect();
        let shown = if shown.is_empty() { items.iter().collect() } else { shown };
        return format!("any({})", joined(&shown, facts));
    }
    if let Some(inner) = object.get("not") {
        if evaluate(Some(inner), facts) {
            return explain(Some(inner), facts);
        }
        return format!("not({})", written(inner));
    }
    if let Some(name) = object.get("fact").and_then(Value::as_str) {
        return format!("{name}={}", facts.get(name).cloned().unwrap_or(Value::Null));
    }
    "See the check condition and the asset facts.".into()
}

/// The condition as it is written, with every operator and the value it asked for. It is
/// shown for a condition that was ruled out, where the observed values would repeat.
fn written(condition: &Value) -> String {
    let Some(object) = condition.as_object() else {
        return "?".into();
    };
    for (key, word) in [("all", "all"), ("any", "any")] {
        if let Some(items) = object.get(key).and_then(Value::as_array) {
            let parts: Vec<String> = items.iter().map(written).collect();
            return format!("{word}({})", parts.join(", "));
        }
    }
    if let Some(inner) = object.get("not") {
        return format!("not({})", written(inner));
    }
    let name = object.get("fact").and_then(Value::as_str).unwrap_or("?");
    for (key, operator) in [
        ("equals", "="), ("in", " in "), ("contains", " contains "), ("contains_any", " contains_any "), ("contains_none", " contains_none "),
        ("lt", "<"), ("lte", "<="), ("gt", ">"), ("gte", ">="),
    ] {
        if let Some(expected) = object.get(key) {
            return format!("{name}{operator}{expected}");
        }
    }
    match (object.get("exists").and_then(Value::as_bool), object.get("truthy").and_then(Value::as_bool)) {
        (Some(false), _) => format!("{name} is absent"),
        (Some(true), _) => format!("{name} exists"),
        (_, Some(false)) => format!("{name} is empty"),
        (_, Some(true)) => format!("{name} is set"),
        _ => name.to_string(),
    }
}

fn joined(items: &[&Value], facts: &Map<String, Value>) -> String {
    items.iter().map(|item| explain(Some(item), facts)).collect::<Vec<_>>().join(", ")
}

fn values_equal(left: &Value, right: &Value) -> bool {
    if left == right {
        return true;
    }
    // YAML may load a number that JSON stored as the same integer.
    match (left.as_f64(), right.as_f64()) {
        (Some(a), Some(b)) => a == b,
        _ => left.as_str().is_some() && left.as_str() == right.as_str(),
    }
}

fn contains(value: &Value, item: &Value) -> bool {
    match value {
        Value::String(text) => {
            let needle = item.as_str().map(str::to_string).unwrap_or_else(|| item.to_string());
            text == &needle || text.to_lowercase().contains(&needle.to_lowercase())
        }
        Value::Array(items) => items.iter().any(|entry| values_equal(entry, item)),
        _ => false,
    }
}

fn compare(left: &Value, right: &Value) -> Option<i8> {
    let a = left.as_f64()?;
    let b = right.as_f64()?;
    Some(if a < b { -1 } else if a > b { 1 } else { 0 })
}

fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().unwrap_or(0.0) != 0.0,
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn contains_none_rejects_legacy_tls() {
        let mut facts = Map::new();
        facts.insert("tls.versions".into(), json!(["TLSv1", "TLSv1.2"]));
        let condition = json!({"fact": "tls.versions", "contains_none": ["TLSv1"]});
        assert!(!evaluate(Some(&condition), &facts));
    }

    #[test]
    fn empty_list_equals_empty_list() {
        let mut facts = Map::new();
        facts.insert("tls.weak_ciphers".into(), json!([]));
        let condition = json!({"fact": "tls.weak_ciphers", "equals": []});
        assert!(evaluate(Some(&condition), &facts));
    }

    fn facts(pairs: &[(&str, Value)]) -> Map<String, Value> {
        pairs.iter().map(|(name, value)| (name.to_string(), value.clone())).collect()
    }

    #[test]
    fn a_single_fact_is_shown_with_its_value() {
        let facts = facts(&[("tls.reachable", json!(true)), ("cert.curve", Value::Null)]);
        let condition = json!({"fact": "tls.reachable", "equals": true});
        assert_eq!(explain(Some(&condition), &facts), "tls.reachable=true");
        let condition = json!({"fact": "cert.curve", "exists": true});
        assert_eq!(explain(Some(&condition), &facts), "cert.curve=null");
        assert_eq!(explain(None, &facts), "No condition was defined.");
    }

    #[test]
    fn any_lists_the_branch_that_holds_and_all_of_them_when_none_does() {
        // KQ-FILE-001: an unencrypted, world-readable key fails both branches.
        let world = facts(&[("file.unencrypted_private_key", json!(true)), ("file.world_readable", json!(true))]);
        let condition = json!({"any": [
            {"fact": "file.unencrypted_private_key", "equals": false},
            {"fact": "file.world_readable", "equals": false},
        ]});
        assert!(!evaluate(Some(&condition), &world));
        // Both facts are shown as they are. Neither branch of the test could pass.
        assert_eq!(explain(Some(&condition), &world), "any(file.unencrypted_private_key=true, file.world_readable=true)");

        // The same key with owner-only permissions passes on the second branch only.
        let owner = facts(&[("file.unencrypted_private_key", json!(true)), ("file.world_readable", json!(false))]);
        assert!(evaluate(Some(&condition), &owner));
        assert_eq!(explain(Some(&condition), &owner), "any(file.world_readable=false)");
    }

    #[test]
    fn all_lists_the_branch_that_fails_and_all_of_them_when_none_does() {
        let condition = json!({"all": [
            {"fact": "cert.key_type", "equals": "RSA"},
            {"fact": "cert.key_bits", "gte": 2048},
        ]});
        let short = facts(&[("cert.key_type", json!("RSA")), ("cert.key_bits", json!(1024))]);
        assert!(!evaluate(Some(&condition), &short));
        assert_eq!(explain(Some(&condition), &short), "all(cert.key_bits=1024)");
        let good = facts(&[("cert.key_type", json!("RSA")), ("cert.key_bits", json!(2048))]);
        assert_eq!(explain(Some(&condition), &good), "all(cert.key_type=\"RSA\", cert.key_bits=2048)");
    }

    #[test]
    fn not_shows_the_condition_that_held_and_otherwise_the_one_it_ruled_out() {
        // A deadline check passes when its match is false, so a failure shows the match that holds.
        let p256 = facts(&[("cert.key_type", json!("EC")), ("cert.p256", json!(true))]);
        let condition = json!({"not": {"any": [
            {"all": [{"fact": "cert.key_type", "equals": "RSA"}, {"fact": "cert.key_bits", "equals": 2048}]},
            {"fact": "cert.p256", "equals": true},
        ]}});
        assert!(!evaluate(Some(&condition), &p256));
        assert_eq!(explain(Some(&condition), &p256), "any(cert.p256=true)");

        // Verified: the match that did not hold is spelled out as it is written.
        let other = facts(&[("cert.key_type", json!("ML-DSA")), ("cert.key_bits", Value::Null), ("cert.p256", json!(false))]);
        assert!(evaluate(Some(&condition), &other));
        assert_eq!(explain(Some(&condition), &other), "not(any(all(cert.key_type=\"RSA\", cert.key_bits=2048), cert.p256=true))");

        // The NIST deadlines match any of several key types, or a missing fact that is not false.
        let nist = json!({"not": {"any": [
            {"fact": "cert.key_type", "in": ["RSA", "EC", "DSA", "Ed25519", "Ed448"]},
            {"fact": "tls.pq_hybrid", "equals": false},
        ]}});
        assert!(evaluate(Some(&nist), &other));
        assert_eq!(explain(Some(&nist), &other), "not(any(cert.key_type in [\"RSA\",\"EC\",\"DSA\",\"Ed25519\",\"Ed448\"], tls.pq_hybrid=false))");
        // A certificate file has no TLS facts at all, so a missing fact does not match.
        assert!(evaluate(Some(&nist), &facts(&[("cert.key_type", json!("ML-DSA"))])));
    }

    #[test]
    fn every_operator_is_spelled_as_written() {
        for (condition, text) in [
            (json!({"fact": "cert.key_bits", "gte": 2048}), "cert.key_bits>=2048"),
            (json!({"fact": "tls.versions", "contains": "TLSv1.3"}), "tls.versions contains \"TLSv1.3\""),
            (json!({"fact": "tls.versions", "contains_none": ["TLSv1"]}), "tls.versions contains_none [\"TLSv1\"]"),
            (json!({"fact": "cert.curve", "exists": true}), "cert.curve exists"),
            (json!({"fact": "cert.curve", "exists": false}), "cert.curve is absent"),
            (json!({"fact": "cert.sans", "truthy": true}), "cert.sans is set"),
            (json!({"not": {"fact": "cert.expired", "truthy": true}}), "not(cert.expired is set)"),
        ] {
            assert_eq!(written(&condition), text);
        }
    }
}
