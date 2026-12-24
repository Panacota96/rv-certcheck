//! Turns user input (files, folders, list files) into a sorted, de-duplicated list of evidence items.
//!
//! Item order (shared with the Python profile, so both number the same input identically): every path is
//! made absolute and lexically normalised (`case::normalize_path`), duplicates are dropped, and the items
//! are sorted by that string, bytewise (UTF-8). Item 1 is the smallest path.

use crate::case::normalize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub index: u64,
    pub path: PathBuf,
    pub size: u64,
}

/// Paths listed in an `--input-list` file: one per line, `#` comments and blank lines ignored, a UTF-8 byte
/// order mark (Notepad) stripped, relative paths resolved from the list file's folder.
pub fn read_list(list: &Path) -> Result<Vec<PathBuf>, String> {
    let text = std::fs::read_to_string(list)
        .map_err(|e| format!("cannot read list file {}: {}", list.display(), e))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let base = list.parent().unwrap_or(Path::new("."));
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|line| {
            let p = PathBuf::from(line);
            if p.is_absolute() { p } else { base.join(p) }
        })
        .collect())
}

/// The real path of `p`, followed one part at a time as the system would: links are resolved, and a part that
/// does not exist yet counts as an ordinary folder (`missing/../link` still leads through the link).
fn real_path(p: &Path) -> PathBuf {
    use std::path::Component;
    // Windows removes `..` from the text of a path; elsewhere it is followed after the links.
    let p = if cfg!(windows) {
        normalize(p)
    } else {
        std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf())
    };
    let mut real = PathBuf::new();
    for part in p.components() {
        match part {
            Component::Prefix(_) => real.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                real.pop();
            }
            Component::RootDir | Component::Normal(_) => {
                real.push(part);
                if let Ok(r) = std::fs::canonicalize(&real) {
                    real = r;
                }
            }
        }
    }
    real
}

/// The folders a run writes to: a case folder gets its own files, the run and the evidence registry; an output
/// folder gets the logs and the reports. Any of them may already exist as a link to somewhere else.
pub fn output_folders(case_dir: Option<&Path>, out_dir: &Path) -> Vec<PathBuf> {
    match case_dir {
        Some(dir) => vec![
            dir.to_path_buf(),
            dir.join("runs"),
            dir.join("runs").join(crate::TOOL_NAME),
            dir.join("evidence"),
        ],
        None => vec![
            out_dir.to_path_buf(),
            out_dir.join("logs"),
            out_dir.join("reports"),
        ],
    }
}

/// The first of `inputs` that is a folder and holds `out` (or is `out`), whether or not `out` exists yet.
/// Windows compares names without case, as its file system does. Existing folders are also compared by identity,
/// so a network share or drive reached by another name is recognised.
pub fn folder_containing(inputs: &[PathBuf], out: &Path) -> Option<PathBuf> {
    let key = |p: &Path| {
        let p = real_path(p);
        if cfg!(windows) {
            PathBuf::from(p.to_string_lossy().to_lowercase())
        } else {
            p
        }
    };
    let real = real_path(out);
    let out = key(out);
    let same_folder = |i: &Path| {
        real.ancestors()
            .any(|a| same_file::is_same_file(a, i).unwrap_or(false))
    };
    inputs
        .iter()
        .find(|i| i.is_dir() && (out.starts_with(key(i)) || same_folder(i)))
        .cloned()
}

/// `inputs`: files or folders. `list_file`: a text file with one path per line (# comments allowed).
/// Folders are read one level deep unless `recursive`. Symbolic links are not followed.
pub fn collect(
    inputs: &[PathBuf],
    list_file: Option<&Path>,
    recursive: bool,
) -> Result<Vec<Item>, String> {
    collect_with_skips(inputs, list_file, recursive, |_, _| Ok(()))
}

// Windows reports both junctions and ordinary symlinks as symlinks.
// Only the mount-point reparse tag identifies a junction.
fn skipped_kind(link: bool, tag: u32) -> &'static str {
    match (link, tag) {
        (_, 0xa0000003) => "junction",
        (true, _) => "symlink",
        _ => "other",
    }
}

#[cfg(windows)]
fn link_tag(path: &Path) -> std::io::Result<u32> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FileAttributeTagInfo, GetFileInformationByHandleEx,
    };
    let file = std::fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: the live handle and writable buffer match FileAttributeTagInfo and its size.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            (&raw mut info).cast(),
            std::mem::size_of_val(&info) as u32,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(info.ReparseTag)
}

pub(crate) fn collect_with_skips(
    inputs: &[PathBuf],
    list_file: Option<&Path>,
    recursive: bool,
    mut skipped: impl FnMut(&Path, &'static str) -> Result<(), String>,
) -> Result<Vec<Item>, String> {
    let mut paths: Vec<PathBuf> = inputs.to_vec();
    if let Some(list) = list_file {
        paths.extend(read_list(list)?);
    }
    if paths.is_empty() {
        return Err("no input given: use --input FILE|FOLDER or --input-list FILE".into());
    }
    // Key: the normalised path string (sort order and de-duplication); value: the path to open.
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut add = |p: PathBuf| {
        let n = normalize(&p);
        files.entry(n.display().to_string()).or_insert(n);
    };
    for p in &paths {
        let meta = std::fs::symlink_metadata(p)
            .map_err(|e| format!("cannot access {}: {}", p.display(), e))?;
        if meta.is_file() {
            add(p.clone());
        } else if meta.is_dir() {
            let walker = walkdir::WalkDir::new(p)
                .follow_links(false)
                .max_depth(if recursive { usize::MAX } else { 1 });
            for entry in walker {
                let entry =
                    entry.map_err(|e| format!("cannot read folder {}: {}", p.display(), e))?;
                if entry.file_type().is_file() {
                    add(entry.into_path());
                } else if !entry.file_type().is_dir() {
                    // An entry that cannot be inspected is still recorded; it never stops the scan.
                    let link = entry.file_type().is_symlink();
                    #[cfg(windows)]
                    let kind = if link {
                        link_tag(entry.path()).map_or("other", |tag| skipped_kind(link, tag))
                    } else {
                        skipped_kind(link, 0)
                    };
                    #[cfg(not(windows))]
                    let kind = skipped_kind(link, 0);
                    skipped(&normalize(entry.path()), kind)?;
                }
            }
        } else {
            return Err(format!(
                "{} is neither a file nor a folder (symbolic links are not followed)",
                p.display()
            ));
        }
    }
    // BTreeMap<String, _> iterates in bytewise (UTF-8) order of the keys.
    Ok(files
        .into_values()
        .enumerate()
        .map(|(i, path)| {
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            Item {
                index: i as u64 + 1,
                path,
                size,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_missing_part_before_a_link_does_not_hide_it() {
        let d = tempfile::tempdir().unwrap();
        let ev = d.path().join("evidence");
        std::fs::create_dir_all(ev.join("sub")).unwrap();
        std::os::unix::fs::symlink(ev.join("sub"), d.path().join("alias")).unwrap();
        for out in [
            "alias/out",
            "missing/../alias/out",
            "a/b/../../alias/out",
            "missing/../alias/../out",
        ] {
            assert!(
                folder_containing(std::slice::from_ref(&ev), &d.path().join(out)).is_some(),
                "{out}"
            );
        }
        for out in ["out", "missing/../out", "alias/../../out"] {
            assert!(
                folder_containing(std::slice::from_ref(&ev), &d.path().join(out)).is_none(),
                "{out}"
            );
        }
    }

    #[test]
    fn an_output_folder_inside_an_input_folder_is_found() {
        let d = tempfile::tempdir().unwrap();
        let ev = d.path().join("Evidence");
        std::fs::create_dir(&ev).unwrap();
        std::fs::write(ev.join("a.txt"), "x").unwrap();
        let inside = |out: PathBuf| folder_containing(std::slice::from_ref(&ev), &out);
        assert_eq!(inside(ev.clone()), Some(ev.clone()));
        assert_eq!(inside(ev.join("not/yet/there")), Some(ev.clone()));
        assert_eq!(inside(ev.join("x/../out")), Some(ev.clone()));
        assert_eq!(inside(d.path().join("out")), None);
        assert_eq!(inside(d.path().join("Evidence-out")), None);
        assert_eq!(inside(ev.join("../out")), None);
        // A file given as evidence has no inside: its neighbours are not evidence.
        assert_eq!(
            folder_containing(&[ev.join("a.txt")], &ev.join("out")),
            None
        );
        #[cfg(windows)]
        assert_eq!(inside(d.path().join("EVIDENCE/out")), Some(ev.clone()));
        // The same disk through its administrative share, where this account may open it.
        #[cfg(windows)]
        {
            let text = ev.display().to_string();
            let share = PathBuf::from(format!(r"\\localhost\{}$\{}", &text[..1], &text[3..]));
            if text[1..].starts_with(r":\") && share.is_dir() {
                assert_eq!(inside(share.join("new/out")), Some(ev.clone()));
                assert_eq!(
                    folder_containing(std::slice::from_ref(&share), &ev.join("out")),
                    Some(share)
                );
            }
        }
        #[cfg(unix)]
        {
            std::fs::create_dir(ev.join("sub")).unwrap();
            let link = d.path().join("link");
            std::os::unix::fs::symlink(ev.join("sub"), &link).unwrap();
            assert_eq!(inside(link.join("out")), Some(ev.clone()));
            assert_eq!(inside(link.join("../out")), Some(ev.clone()));
        }
    }

    #[test]
    fn sf_classification() {
        assert_eq!(skipped_kind(true, 0xa0000003), "junction");
        assert_eq!(skipped_kind(true, 0xa000000c), "symlink");
        assert_eq!(skipped_kind(true, 0), "symlink");
        assert_eq!(skipped_kind(false, 0), "other");
    }
    #[test]
    fn a_selected_folder_that_is_a_link_is_refused_not_skipped() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        let link = d.path().join("link");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("a.txt"), "x").unwrap();
        #[cfg(windows)]
        assert!(
            std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(&link)
                .arg(&real)
                .status()
                .unwrap()
                .success()
        );
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let error = collect(&[link], None, true).unwrap_err();
        assert!(error.contains("neither a file nor a folder"), "{error}");
    }

    #[test]
    fn files_folders_lists_and_recursion() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("b.txt"), "b").unwrap();
        std::fs::write(d.path().join("a.txt"), "a").unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        std::fs::write(d.path().join("sub/c.txt"), "c").unwrap();
        std::fs::write(
            d.path().join("list.txt"),
            "# evidence\na.txt\n\nsub/c.txt\n",
        )
        .unwrap();

        let flat = collect(&[d.path().to_path_buf()], None, false).unwrap();
        assert_eq!(flat.len(), 3); // a, b, list.txt
        assert_eq!(flat[0].path.file_name().unwrap(), "a.txt");
        assert_eq!(flat[0].index, 1);

        let deep = collect(&[d.path().to_path_buf()], None, true).unwrap();
        assert_eq!(deep.len(), 4);

        let listed = collect(&[], Some(&d.path().join("list.txt")), false).unwrap();
        assert_eq!(listed.len(), 2);

        assert!(collect(&[], None, false).is_err());
        assert!(collect(&[d.path().join("missing")], None, false).is_err());
    }

    /// Bytewise order of the whole normalised path, not component order: "a-b/x" sorts before "a/x"
    /// ('-' 0x2D < '/' 0x2F), and "B" before "a" (no case folding). The same folder is numbered
    /// identically by the Python profile (tests/test_core.py::test_item_order_is_bytewise_path_order).
    #[test]
    fn items_are_sorted_by_normalised_path_bytes() {
        let d = tempfile::tempdir().unwrap();
        for f in [
            "a/x.txt",
            "a-b/x.txt",
            "B.txt",
            "a.txt",
            "é.txt",
            "z/y/../w.txt",
        ] {
            let p = d.path().join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, f).unwrap();
        }
        let dot = d.path().join("a").join("..").join("a.txt"); // same file as a.txt, not a duplicate item
        let items = collect(&[d.path().to_path_buf(), dot], None, true).unwrap();
        let names: Vec<String> = items
            .iter()
            .map(|i| {
                i.path
                    .strip_prefix(d.path())
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        let mut keys: Vec<String> = items.iter().map(|i| i.path.display().to_string()).collect();
        let sorted = {
            let mut k = keys.clone();
            k.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            k
        };
        assert_eq!(keys, sorted);
        keys.dedup();
        assert_eq!(keys.len(), items.len());
        if cfg!(not(windows)) {
            assert_eq!(
                names,
                ["B.txt", "a-b/x.txt", "a.txt", "a/x.txt", "z/w.txt", "é.txt"]
            );
        }
    }

    #[test]
    fn list_file_with_utf8_bom_is_read() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a.txt"), "a").unwrap();
        std::fs::write(d.path().join("list.txt"), "\u{feff}a.txt\r\n# comment\r\n").unwrap();
        let items = collect(&[], Some(&d.path().join("list.txt")), false).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].path.file_name().unwrap(), "a.txt");
    }
}
