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
