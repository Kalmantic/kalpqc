//! Canonical file identity for inventory, diffs, and deduplication.
//! The operator's original spelling is kept for display and catalogue matching.

use std::path::{Component, Path, PathBuf};

/// Absolute path used to open a file. Relative spellings are joined to the current directory.
pub fn absolutize(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(path)
    }
}

/// Normalised absolute path. Existing files follow symlinks. Missing files still drop `.` and `..`.
pub fn canonical(path: &Path) -> String {
    let absolute = absolutize(path);
    if let Ok(real) = std::fs::canonicalize(&absolute) {
        return real.to_string_lossy().into_owned();
    }
    normalize(&absolute).to_string_lossy().into_owned()
}

/// Drop `.` and resolve `..` without requiring the path to exist.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Inventory id for one certificate or key file.
pub fn file_id(path: &Path) -> String {
    format!("file:{}", canonical(path))
}

/// Inventory id for one source-code hit.
pub fn code_id(path: &Path, line_no: usize, label: &str, pinned: bool) -> String {
    let id = canonical(path);
    if pinned {
        format!("code:{id}:{line_no}:pin")
    } else {
        format!("code:{id}:{line_no}:{label}")
    }
}

/// Display path that keeps the operator spelling when the scan walked a directory.
pub fn display_path(walked: &Path, open_root: &Path, spelling: &str) -> String {
    if let Ok(relative) = walked.strip_prefix(open_root) {
        if relative.as_os_str().is_empty() {
            return spelling.to_string();
        }
        return Path::new(spelling).join(relative).to_string_lossy().into_owned();
    }
    // Walkdir may return a path that is already relative to the process.
    walked.display().to_string()
}

/// Rewrite file and code identities in a stored report to the current canonical form.
/// Older releases stored the operator spelling. Diffs compare these ids, so a read
/// of a 0.4.0 or 0.4.1 history must use the same ids a new scan writes.
pub fn normalize_report(report: &mut serde_json::Value) {
    let mut remap = std::collections::BTreeMap::new();
    if let Some(assets) = report.get_mut("assets").and_then(serde_json::Value::as_array_mut) {
        for asset in assets {
            let Some(old) = asset.get("asset_id").and_then(serde_json::Value::as_str).map(str::to_string) else { continue };
            let Some(new) = canonical_asset_id(asset, &old) else { continue };
            if new != old {
                remap.insert(old, new.clone());
                asset["asset_id"] = serde_json::json!(new);
            }
        }
    }
    if remap.is_empty() {
        return;
    }
    if let Some(results) = report.get_mut("results").and_then(serde_json::Value::as_array_mut) {
        for row in results {
            let Some(old) = row.get("asset_id").and_then(serde_json::Value::as_str).map(str::to_string) else { continue };
            let Some(new) = remap.get(&old) else { continue };
            row["asset_id"] = serde_json::json!(new);
            if let Some(check) = row.get("check_id").and_then(serde_json::Value::as_str) {
                row["fingerprint"] = serde_json::json!(format!("{check}|{new}"));
            }
        }
    }
}

/// Current id for one stored asset, or None when the kind does not use a path identity.
fn canonical_asset_id(asset: &serde_json::Value, old: &str) -> Option<String> {
    match asset.get("kind").and_then(serde_json::Value::as_str) {
        Some("file") => {
            let path = asset.pointer("/facts/file.canonical").and_then(serde_json::Value::as_str)
                .or_else(|| asset.pointer("/facts/file.path").and_then(serde_json::Value::as_str))
                .or_else(|| asset.get("name").and_then(serde_json::Value::as_str))
                .or_else(|| old.strip_prefix("file:"))?;
            Some(file_id(Path::new(path)))
        }
        Some("code") => rewrite_code_id(old),
        _ => None,
    }
}

/// Turn `code:{path}:{line}:{label}` into the canonical code id.
fn rewrite_code_id(old: &str) -> Option<String> {
    let rest = old.strip_prefix("code:")?;
    let (head, label) = rest.rsplit_once(':')?;
    let (path, line) = head.rsplit_once(':')?;
    let line_no: usize = line.parse().ok()?;
    Some(code_id(Path::new(path), line_no, label, label == "pin"))
}

/// True when two catalogue keys name the same existing file.
pub fn same_file(left: &str, right: &str) -> bool {
    let left_path = Path::new(left);
    let right_path = Path::new(right);
    left_path.exists() && right_path.exists() && canonical(left_path) == canonical(right_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equivalent_spellings_share_one_canonical_path() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("item.crt");
        std::fs::write(&file, "x").unwrap();
        let dotted = dir.path().join("./item.crt");
        assert_eq!(canonical(&file), canonical(&dotted));
        assert_eq!(file_id(&file), file_id(&dotted));
    }
}
