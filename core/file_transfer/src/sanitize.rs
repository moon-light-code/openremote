use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::manager::FileTransferError;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FolderEntry {
    pub absolute_path: PathBuf,
    pub relative_posix_path: String,
    pub size_bytes: u64,
}

/// Resolves a relative POSIX path inside `download_dir`, strictly rejecting any
/// directory traversal (`..`), drive prefixes, root slashes, or unsafe filenames.
pub fn resolve_confined_path(
    download_dir: &Path,
    relative_path: &str,
) -> Result<PathBuf, FileTransferError> {
    if relative_path.is_empty() || relative_path.contains('\0') {
        return Err(FileTransferError::UnsafePath(relative_path.into()));
    }

    let normalized = relative_path.replace('\\', "/");
    let rel = Path::new(&normalized);
    if rel.is_absolute() {
        return Err(FileTransferError::UnsafePath(relative_path.into()));
    }

    let mut clean_parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty() || s == "." || s == ".." || s.contains(':') {
                    return Err(FileTransferError::UnsafePath(relative_path.into()));
                }
                clean_parts.push(s.into_owned());
            }
            Component::CurDir => continue,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(FileTransferError::UnsafePath(relative_path.into()));
            }
        }
    }

    if clean_parts.is_empty() {
        return Err(FileTransferError::UnsafePath(relative_path.into()));
    }

    let mut target = download_dir.to_path_buf();
    for part in clean_parts {
        target.push(part);
    }
    Ok(target)
}

/// Collects regular files recursively under `root_dir`, returning clean
/// forward-slash relative paths preserving folder structure (symlinks skipped).
pub fn collect_folder_entries(root_dir: &Path) -> Result<Vec<FolderEntry>, FileTransferError> {
    if !root_dir.is_dir() {
        return Err(FileTransferError::Io(format!(
            "{} is not a directory",
            root_dir.display()
        )));
    }
    let root_name = root_dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "folder".into());
    let mut entries = Vec::new();
    walk_recursive(root_dir, &root_name, &mut entries)?;
    entries.sort_by(|a, b| a.relative_posix_path.cmp(&b.relative_posix_path));
    Ok(entries)
}

fn walk_recursive(
    dir: &Path,
    prefix: &str,
    out: &mut Vec<FolderEntry>,
) -> Result<(), FileTransferError> {
    let rd = fs::read_dir(dir).map_err(|e| FileTransferError::Io(e.to_string()))?;
    for item in rd {
        let entry = item.map_err(|e| FileTransferError::Io(e.to_string()))?;
        let ftype = entry
            .file_type()
            .map_err(|e| FileTransferError::Io(e.to_string()))?;
        if ftype.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let next_rel = format!("{prefix}/{name}");
        if ftype.is_dir() {
            walk_recursive(&entry.path(), &next_rel, out)?;
        } else if ftype.is_file() {
            let meta = entry
                .metadata()
                .map_err(|e| FileTransferError::Io(e.to_string()))?;
            out.push(FolderEntry {
                absolute_path: entry.path(),
                relative_posix_path: next_rel,
                size_bytes: meta.len(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_directory_traversal_and_absolute_paths() {
        let base = PathBuf::from("/tmp/openremote-downloads");
        assert!(resolve_confined_path(&base, "../etc/passwd").is_err());
        assert!(resolve_confined_path(&base, "sub/../../secret.txt").is_err());
        assert!(resolve_confined_path(&base, "/etc/shadow").is_err());
        assert!(resolve_confined_path(&base, "C:\\Windows\\system32\\cmd.exe").is_err());
        assert!(resolve_confined_path(&base, "safe/folder/report.pdf").is_ok());
    }
}
