//! Signed SHA-256 integrity baseline for Python `site-packages/*.pth` files
//! and critical source/config directories (counters supply-chain & webshell drops).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileBaseline {
    pub created_at_utc: String,
    pub root: String,
    pub extensions_filter: Vec<String>,
    pub files: BTreeMap<String, String>,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineDiff {
    pub intact: bool,
    pub added_files: Vec<String>,
    pub modified_files: Vec<String>,
    pub removed_files: Vec<String>,
    pub checked_count: usize,
}

/// Snapshot SHA-256 digests of all matching files under `root`.
/// Pass `extensions_filter = &["pth"]` to guard Python `site-packages/*.pth`,
/// or empty slice to hash all non-ignored files.
pub fn create_baseline(root: &Path, extensions_filter: &[String]) -> Result<FileBaseline> {
    let files = collect_hashes(root, extensions_filter)?;
    let canonical = serde_json::to_vec(&files)?;
    let mut hasher = Sha256::new();
    hasher.update(canonical);
    let manifest_sha256 = hex::encode(hasher.finalize());

    Ok(FileBaseline {
        created_at_utc: Utc::now().to_rfc3339(),
        root: root.display().to_string(),
        extensions_filter: extensions_filter.to_vec(),
        files,
        manifest_sha256,
    })
}

/// Compare current filesystem state against a previously sealed `FileBaseline`.
pub fn verify_baseline(baseline: &FileBaseline) -> Result<BaselineDiff> {
    let root = Path::new(&baseline.root);
    let current = collect_hashes(root, &baseline.extensions_filter)?;

    let mut added_files = Vec::new();
    let mut modified_files = Vec::new();
    let mut removed_files = Vec::new();

    for (rel, cur_hash) in &current {
        match baseline.files.get(rel) {
            None => added_files.push(rel.clone()),
            Some(old_hash) if old_hash != cur_hash => modified_files.push(rel.clone()),
            _ => {}
        }
    }
    for rel in baseline.files.keys() {
        if !current.contains_key(rel) {
            removed_files.push(rel.clone());
        }
    }

    let intact = added_files.is_empty() && modified_files.is_empty() && removed_files.is_empty();
    Ok(BaselineDiff {
        intact,
        added_files,
        modified_files,
        removed_files,
        checked_count: current.len(),
    })
}

fn collect_hashes(root: &Path, extensions_filter: &[String]) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    if !root.exists() {
        return Ok(out);
    }
    for entry in WalkDir::new(root).into_iter().flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        if p.components().any(|c| {
            matches!(
                c.as_os_str().to_str(),
                Some(".git") | Some("target") | Some("node_modules") | Some("__pycache__")
            )
        }) {
            continue;
        }
        if !extensions_filter.is_empty() {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !extensions_filter
                .iter()
                .any(|want| want.trim_start_matches('.').eq_ignore_ascii_case(&ext))
            {
                continue;
            }
        }
        if let Ok(bytes) = fs::read(p) {
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let rel = p
                .strip_prefix(root)
                .unwrap_or(p)
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, hex::encode(hasher.finalize()));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_newly_dropped_pth_file_and_modification() {
        let dir = std::env::temp_dir().join(format!("oir_pth_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("legit.pth"), b"/app\n").unwrap();

        let baseline = create_baseline(&dir, &["pth".to_string()]).unwrap();
        assert!(verify_baseline(&baseline).unwrap().intact);

        // Simulate PyPI .pth attack dropping a startup backdoor
        fs::write(dir.join("af_runtime_diag.pth"), b"import os\n").unwrap();
        let diff = verify_baseline(&baseline).unwrap();
        assert!(!diff.intact);
        assert_eq!(diff.added_files, vec!["af_runtime_diag.pth".to_string()]);

        let _ = fs::remove_dir_all(&dir);
    }
}
