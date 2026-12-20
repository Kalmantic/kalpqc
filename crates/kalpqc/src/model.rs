//! Shared shapes for targets, assets, checks, and results.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// One host, address, or path the operator asked us to inspect.
#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub ports: Vec<u16>,
    pub kind: String,
}

/// Something observed during a scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Asset {
    pub asset_id: String,
    pub kind: String,
    pub name: String,
    pub facts: Map<String, Value>,
    #[serde(default)]
    pub evidence: Map<String, Value>,
    pub error: Option<String>,
}

impl Asset {
    pub fn new(asset_id: impl Into<String>, kind: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            asset_id: asset_id.into(),
            kind: kind.into(),
            name: name.into(),
            facts: Map::new(),
            evidence: Map::new(),
            error: None,
        }
    }

    pub fn set(&mut self, key: &str, value: impl Into<Value>) {
        self.facts.insert(key.to_string(), value.into());
    }
}

/// A declarative control loaded from YAML.
#[derive(Debug, Clone)]
pub struct Check {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub category: String,
    pub applies_to: Vec<String>,
    pub remediation: String,
    pub standards: Vec<String>,
    pub plain: String,
    pub requires: Option<Value>,
    pub pass_if: Option<Value>,
    pub deadline_id: Option<String>,
    pub deadline_date: Option<String>,
}

/// Outcome of one check against one asset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlResult {
    pub check_id: String,
    pub title: String,
    pub asset_id: String,
    pub asset_name: String,
    pub status: String,
    pub severity: String,
    pub category: String,
    pub reason: String,
    pub remediation: String,
    pub standards: Vec<String>,
    pub plain: String,
    pub deadline_date: Option<String>,
    pub references: Vec<Value>,
    pub mapping_note: String,
    pub fingerprint: String,
}

pub fn fact_str(facts: &Map<String, Value>, key: &str) -> Option<String> {
    facts.get(key).and_then(|value| match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    })
}

pub fn fact_i64(facts: &Map<String, Value>, key: &str) -> Option<i64> {
    facts.get(key).and_then(Value::as_i64)
}

pub fn fact_bool(facts: &Map<String, Value>, key: &str) -> Option<bool> {
    facts.get(key).and_then(Value::as_bool)
}
