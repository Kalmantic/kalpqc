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

/// Short reason string that keeps the observed fact visible.
pub fn explain(condition: Option<&Value>, facts: &Map<String, Value>) -> String {
    let Some(condition) = condition else {
        return "No condition was defined.".into();
    };
    if let Some(name) = condition.get("fact").and_then(Value::as_str) {
        return format!("{name}={}", facts.get(name).cloned().unwrap_or(Value::Null));
    }
    "See the check condition and the asset facts.".into()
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
}
