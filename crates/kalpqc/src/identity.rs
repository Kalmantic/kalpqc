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

/// Map a container path back to the host path recorded in a sandbox path map.
/// The longest matching container prefix wins.
pub fn apply_map(path: &Path, map: &[(String, String)]) -> PathBuf {
    let text = path.to_string_lossy();
    let mut best: Option<&(String, String)> = None;
    for pair in map {
        let prefix = pair.0.trim_end_matches('/');
        let matched = text == prefix || text.starts_with(&format!("{prefix}/"));
        if matched && best.map(|item| item.0.len()).unwrap_or(0) < pair.0.len() {
            best = Some(pair);
        }
    }
    let Some((container, host)) = best else { return path.to_path_buf() };
    let prefix = container.trim_end_matches('/');
    let rest = text.strip_prefix(prefix).unwrap_or("");
    PathBuf::from(format!("{}{rest}", host.trim_end_matches('/')))
}

/// Rewrite absolute legacy ids. Relative ids stay until they can be matched to a current scan.
/// Resolving a relative spelling against the current directory is wrong after a directory change.
pub fn normalize_report(report: &mut serde_json::Value) {
    let cwd = original_dir(report);
    let mut remap = std::collections::BTreeMap::new();
    if let Some(assets) = report.get_mut("assets").and_then(serde_json::Value::as_array_mut) {
        for asset in assets {
            let Some(old) = asset.get("asset_id").and_then(serde_json::Value::as_str).map(str::to_string) else { continue };
            let Some(new) = canonical_asset_id(asset, &old, cwd.as_deref()) else { continue };
            if new != old {
                remap.insert(old, new.clone());
                asset["asset_id"] = serde_json::json!(new);
            }
        }
    }
    apply_remap(report, &remap);
}

/// Match a previous report to the current scan before a diff.
/// Relative 0.4.0 and 0.4.1 ids are resolved against the original scan directory when that is stored.
/// Otherwise they are matched to current assets by path suffix, and an ambiguous match is an error.
pub fn align_to_current(previous: &mut serde_json::Value, current: &serde_json::Value) -> Result<(), String> {
    normalize_report(previous);
    let current_assets = current.get("assets").and_then(serde_json::Value::as_array).cloned().unwrap_or_default();
    let mut remap = std::collections::BTreeMap::new();
    if let Some(assets) = previous.get_mut("assets").and_then(serde_json::Value::as_array_mut) {
        for asset in assets {
            let Some(old) = asset.get("asset_id").and_then(serde_json::Value::as_str).map(str::to_string) else { continue };
            if !legacy_relative(&old) {
                continue;
            }
            let matched = match_current(&old, asset, &current_assets)?;
            if matched != old {
                remap.insert(old, matched.clone());
                asset["asset_id"] = serde_json::json!(matched);
            }
        }
    }
    apply_remap(previous, &remap);
    Ok(())
}

fn apply_remap(report: &mut serde_json::Value, remap: &std::collections::BTreeMap<String, String>) {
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

/// Directory the original run used, when the old report stored it.
fn original_dir(report: &serde_json::Value) -> Option<PathBuf> {
    for key in ["scan_cwd", "cwd", "scan_root"] {
        if let Some(text) = report.get(key).and_then(serde_json::Value::as_str) {
            if !text.is_empty() {
                return Some(PathBuf::from(text));
            }
        }
    }
    None
}

/// True when a file or code id still uses a relative path spelling.
fn legacy_relative(id: &str) -> bool {
    if let Some(path) = id.strip_prefix("file:") {
        return !Path::new(path).is_absolute();
    }
    if let Some(rest) = id.strip_prefix("code:") {
        let Some((head, _)) = rest.rsplit_once(':') else { return false };
        let Some((path, _)) = head.rsplit_once(':') else { return false };
        return !Path::new(path).is_absolute();
    }
    false
}

/// Current id for one stored asset. Relative paths are rewritten only when the original directory is known.
fn canonical_asset_id(asset: &serde_json::Value, old: &str, cwd: Option<&Path>) -> Option<String> {
    match asset.get("kind").and_then(serde_json::Value::as_str) {
        Some("file") => {
            let path = asset.pointer("/facts/file.canonical").and_then(serde_json::Value::as_str)
                .or_else(|| asset.pointer("/facts/file.path").and_then(serde_json::Value::as_str))
                .or_else(|| asset.get("name").and_then(serde_json::Value::as_str))
                .or_else(|| old.strip_prefix("file:"))?;
            let path = Path::new(path);
            if path.is_absolute() {
                return Some(file_id(path));
            }
            let cwd = cwd?;
            Some(file_id(&cwd.join(path)))
        }
        Some("code") => rewrite_code_id(old, cwd),
        _ => None,
    }
}

/// Turn `code:{path}:{line}:{label}` into the canonical code id when the path can be resolved.
fn rewrite_code_id(old: &str, cwd: Option<&Path>) -> Option<String> {
    let rest = old.strip_prefix("code:")?;
    let (head, label) = rest.rsplit_once(':')?;
    let (path, line) = head.rsplit_once(':')?;
    let line_no: usize = line.parse().ok()?;
    let path = Path::new(path);
    if path.is_absolute() {
        return Some(code_id(path, line_no, label, label == "pin"));
    }
    let cwd = cwd?;
    Some(code_id(&cwd.join(path), line_no, label, label == "pin"))
}

/// Find the one current asset that continues a legacy relative id.
fn match_current(old: &str, asset: &serde_json::Value, current: &[serde_json::Value]) -> Result<String, String> {
    let spelling = legacy_spelling(old, asset).ok_or_else(|| format!("legacy asset id {old} has no path spelling"))?;
    let kind = asset.get("kind").and_then(serde_json::Value::as_str).unwrap_or("");
    let mut hits = Vec::new();
    for candidate in current {
        if candidate.get("kind").and_then(serde_json::Value::as_str) != Some(kind) {
            continue;
        }
        let Some(id) = candidate.get("asset_id").and_then(serde_json::Value::as_str) else { continue };
        if suffix_match(candidate, id, &spelling, old) {
            hits.push(id.to_string());
        }
    }
    hits.sort();
    hits.dedup();
    match hits.len() {
        1 => Ok(hits.remove(0)),
        0 => Ok(old.to_string()),
        _ => Err(format!("legacy asset id {old} matches more than one current asset: {}", hits.join(", "))),
    }
}

fn legacy_spelling(old: &str, asset: &serde_json::Value) -> Option<String> {
    if let Some(path) = old.strip_prefix("file:") {
        return Some(path.to_string());
    }
    if old.starts_with("code:") {
        let rest = old.strip_prefix("code:")?;
        let (head, _) = rest.rsplit_once(':')?;
        let (path, _) = head.rsplit_once(':')?;
        return Some(path.to_string());
    }
    asset.get("name").and_then(serde_json::Value::as_str).map(str::to_string)
}

/// A current asset matches when its path ends with the legacy relative spelling on a path boundary.
fn suffix_match(candidate: &serde_json::Value, id: &str, spelling: &str, old: &str) -> bool {
    let spelling = spelling.trim_start_matches("./");
    let paths = [
        candidate.pointer("/facts/file.canonical").and_then(serde_json::Value::as_str),
        candidate.pointer("/facts/file.path").and_then(serde_json::Value::as_str),
        candidate.get("name").and_then(serde_json::Value::as_str),
        id.strip_prefix("file:"),
        id.strip_prefix("code:").and_then(|rest| rest.rsplit_once(':').and_then(|(head, _)| head.rsplit_once(':').map(|(path, _)| path))),
    ];
    let path_hit = paths.into_iter().flatten().any(|path| path_suffix(path, spelling));
    if !path_hit {
        return false;
    }
    if let (Some(old_tail), Some(new_tail)) = (code_tail(old), code_tail(id)) {
        return old_tail == new_tail;
    }
    true
}

fn code_tail(id: &str) -> Option<String> {
    let rest = id.strip_prefix("code:")?;
    let (head, label) = rest.rsplit_once(':')?;
    let (_, line) = head.rsplit_once(':')?;
    Some(format!("{line}:{label}"))
}

fn path_suffix(path: &str, spelling: &str) -> bool {
    let path = path.trim_end_matches('/');
    path == spelling || path.ends_with(&format!("/{spelling}"))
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
