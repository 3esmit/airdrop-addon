//! Bounded regular-file and folder groups in a single AirDrop archive.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::windows::{ffi::OsStrExt, fs::{MetadataExt, OpenOptionsExt}};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use tempfile::TempDir;
use windows::Win32::Storage::FileSystem::{MOVE_FILE_FLAGS, MoveFileExW};
use windows::core::PCWSTR;

use super::cpio::{self, MAX_FILE, MAX_SIDECAR, TRAILER};

pub(super) const MAX_ROOTS: usize = 64;
const MAX_ENTRIES: usize = 2048;
const MAX_DEPTH: usize = 8;
const MAX_NAME: usize = MAX_DEPTH * (255 * 3 + 1) + 3;
pub(super) const ARCHIVE_LIMIT: u64 = MAX_FILE + 32 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Item {
    pub name: String,
    pub directory: bool,
    pub size: Option<u64>,
}

struct Entry { path: String, file: Option<File>, size: u64 }

pub(super) struct Selection {
    pub items: Vec<Item>,
    pub size: u64,
    entries: Vec<Entry>,
}

pub(super) fn folded(name: &str) -> String { name.to_uppercase() }

fn allowed(path: &str) -> Result<Vec<&str>> {
    let parts: Vec<_> = path.strip_prefix("./").unwrap_or(path).split('/').collect();
    ensure!(parts.len() <= MAX_DEPTH && parts.iter().all(|name| cpio::valid_name(name)), "Invalid AirDrop archive path");
    Ok(parts)
}

impl Selection {
    pub fn open(paths: &[PathBuf]) -> Result<Self> {
        ensure!(!paths.is_empty() && paths.len() <= MAX_ROOTS, "Select between 1 and 64 files or folders");
        let mut selection = Self { items: Vec::new(), size: 0, entries: Vec::new() };
        let mut names = HashSet::new();
        for path in paths {
            let name = path.file_name().and_then(|s| s.to_str()).filter(|s| cpio::valid_name(s)).context("Invalid AirDrop file name")?;
            ensure!(names.insert(folded(name)), "Two selected items have the same name");
            let meta = path.symlink_metadata()?;
            ensure!(meta.file_attributes() & 0x400 == 0, "Select regular files and folders");
            let root = path.canonicalize()?;
            let prior = selection.size;
            selection.add(&root, &root, name.to_owned())?;
            selection.items.push(Item { name: name.to_owned(), directory: meta.is_dir(), size: Some(selection.size - prior) });
        }
        Ok(selection)
    }

    fn add(&mut self, root: &Path, path: &Path, relative: String) -> Result<()> {
        ensure!(self.entries.len() < MAX_ENTRIES, "Too many entries in this AirDrop transfer");
        allowed(&relative)?;
        let meta = path.symlink_metadata()?;
        ensure!(meta.file_attributes() & 0x400 == 0, "AirDrop folders cannot include links or placeholders");
        ensure!(path.canonicalize()?.starts_with(root), "The AirDrop source folder changed");
        if meta.is_dir() {
            self.entries.push(Entry { path: relative.clone(), file: None, size: 0 });
            let mut names = HashSet::new();
            for child in fs::read_dir(path)? {
                let child = child?;
                let name: String = child.file_name().into_string().map_err(|_| anyhow::anyhow!("Invalid AirDrop file name"))?;
                ensure!(names.insert(folded(&name)), "Two folder entries have the same name");
                self.add(root, &child.path(), format!("{relative}/{name}"))?;
            }
        } else {
            let file = File::options().read(true).share_mode(1).custom_flags(0x0020_0000).open(path)?;
            let meta = file.metadata()?;
            ensure!(meta.is_file() && meta.file_attributes() & 0x400 == 0, "AirDrop expects a regular file");
            self.size = self.size.checked_add(meta.len()).context("AirDrop transfer too large")?;
            ensure!(self.size <= MAX_FILE, "AirDrop transfer exceeds 512 MiB");
            self.entries.push(Entry { path: relative, file: Some(file), size: meta.len() });
        }
        Ok(())
    }

    pub fn write(mut self, out: &mut impl Write) -> Result<()> {
        if self.items.len() == 1 && let Some(file) = self.entries[0].file.as_mut() {
            return cpio::pack(out, &self.items[0].name, file);
        }
        cpio::write_entry(out, ".", 1, 0o040755, 0, 0)?;
        for (i, entry) in self.entries.iter_mut().enumerate() {
            let mode = if entry.file.is_some() { 0o100644 } else { 0o040755 };
            cpio::write_entry(out, &format!("./{}", entry.path), (i + 2) as u32, mode, 0, entry.size)?;
            if let Some(file) = &mut entry.file {
                ensure!(io::copy(&mut file.take(entry.size), out)? == entry.size
                    && file.read(&mut [0])? == 0, "An AirDrop source file changed length");
            }
        }
        cpio::write_entry(out, TRAILER, 0, 0, 0, 0)?;
        Ok(())
    }
}

pub(super) fn extract(
    mut input: impl Read, offered: &[Item], stage: &TempDir, mark: &impl Fn(&Path) -> Result<()>,
) -> Result<()> {
    let mut roots: HashMap<&str, (&Item, bool)> = offered.iter().map(|item| (item.name.as_str(), (item, false))).collect();
    ensure!(roots.len() == offered.len(), "AirDrop has duplicate root entries");
    let mut paths = HashSet::new();
    let mut total = 0u64;
    let mut files = 0u64;
    let mut did_root = false;
    let mut reader = cpio::HeaderReader::default();
    loop {
        let (name, size, mode, links) = reader.read(&mut input, MAX_NAME)?;
        if name == TRAILER {
            ensure!(size == 0 && mode == 0, "Invalid AirDrop archive trailer");
            break;
        }
        if name == "." {
            ensure!(!did_root && paths.is_empty() && mode & 0o170000 == 0o040000 && size == 0, "Invalid AirDrop archive root");
            did_root = true;
            continue;
        }
        ensure!(paths.len() < MAX_ENTRIES, "Too many AirDrop archive entries");
        let parts = allowed(&name)?;
        ensure!(paths.insert(folded(&parts.join("/"))), "Duplicate AirDrop archive entry");
        let is_dir = mode & 0o170000 == 0o040000;
        let is_file = mode & 0o170000 == 0o100000 && links == 1;
        ensure!(is_dir || is_file, "Unexpected AirDrop archive entry type");
        total = total.checked_add(size).context("AirDrop archive too large")?;
        ensure!(total <= ARCHIVE_LIMIT, "AirDrop archive too large");

        // AppleDouble metadata is never written to disk.
        let root_name = parts[0];
        if !roots.contains_key(root_name) && root_name.strip_prefix("._").is_some_and(|base| roots.contains_key(base)) && parts.len() == 1 {
            ensure!(is_file && size <= MAX_SIDECAR && io::copy(&mut input.by_ref().take(size), &mut io::sink())? == size, "Invalid AirDrop metadata");
            continue;
        }
        let (item, present) = roots.get_mut(root_name).with_context(|| "AirDrop archive contains an unoffered item")?;
        if parts.len() == 1 {
            ensure!(is_dir == item.directory && (is_dir || item.size.is_none_or(|expected| expected == size)),
                "AirDrop archive differs from the offer");
            *present = true;
        } else {
            ensure!(item.directory, "AirDrop archive contains a child of a regular file");
            if parts.last().is_some_and(|name| name.starts_with("._")) {
                ensure!(is_file && size <= MAX_SIDECAR && io::copy(&mut input.by_ref().take(size), &mut io::sink())? == size, "Invalid AirDrop metadata");
                continue;
            }
        }
        let output = parts.iter().fold(stage.path().to_path_buf(), |p, part| p.join(part));
        if is_dir {
            ensure!(size == 0, "Invalid AirDrop folder entry");
            fs::create_dir_all(output).context(super::DestinationError)?;
        } else {
            files = files.checked_add(size).context("AirDrop archive too large")?;
            ensure!(files <= MAX_FILE, "AirDrop transfer exceeds 512 MiB");
            fs::create_dir_all(output.parent().context("No AirDrop destination parent")?)
                .context(super::DestinationError)?;
            let mut file = File::options().create_new(true).write(true).open(&output).context(super::DestinationError)?;
            ensure!(super::copy_payload(&mut input, &mut file, size)? == size, "Incomplete AirDrop file");
            file.flush().context(super::DestinationError)?;
            drop(file);
            mark(&output).context(super::DestinationError)?;
        }
    }
    ensure!(roots.values().all(|(_, present)| *present), "AirDrop archive is missing an offered item");
    Ok(())
}

pub(super) fn publish(stage: &TempDir, folder: &Path) -> Result<PathBuf> {
    let source: Vec<_> = stage.path().as_os_str().encode_wide().chain([0]).collect();
    for n in 1..=1000 {
        let name = if n == 1 { "AirDrop files".to_owned() } else { format!("AirDrop files ({n})") };
        let dest = folder.join(name);
        let target: Vec<_> = dest.as_os_str().encode_wide().chain([0]).collect();
        // Move the complete directory with replacement disabled.
        let result = unsafe { MoveFileExW(PCWSTR(source.as_ptr()), PCWSTR(target.as_ptr()), MOVE_FILE_FLAGS(0)) };
        match result {
            Ok(()) => return Ok(dest),
            Err(_) if dest.exists() => continue,
            Err(err) => return Err(err.into()),
        }
    }
    anyhow::bail!("No available AirDrop batch destination")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_newc_files_and_nested_folders_from_libarchive() -> Result<()> {
        let target = tempfile::tempdir()?;
        let stage = tempfile::tempdir_in(target.path())?;
        let offered = [
            Item { name: "notes.txt".into(), directory: false, size: Some(5) },
            Item { name: "photos".into(), directory: true, size: Some(10) },
        ];
        let archive: &[u8] = include_bytes!("fixtures/libarchive-newc-batch.cpio");
        let marked = std::cell::Cell::new(0);
        extract(archive, &offered, &stage, &|_| {
            marked.set(marked.get() + 1);
            Ok(())
        })?;
        let saved = publish(&stage, target.path())?;
        assert_eq!(fs::read(saved.join("notes.txt"))?, b"notes");
        assert_eq!(fs::read(saved.join("photos/photo.txt"))?, b"photo data");
        assert_eq!(marked.get(), 2);
        Ok(())
    }

    #[test]
    fn a_group_preserves_folder_contents_and_never_merges_into_an_existing_folder() -> Result<()> {
        let source = tempfile::tempdir()?;
        let target = tempfile::tempdir()?;
        let stage = tempfile::tempdir_in(target.path())?;
        let folder = source.path().join("férias");
        fs::create_dir_all(folder.join("nested"))?;
        fs::write(folder.join("nested/image.txt"), b"picture")?;
        let file = source.path().join("notes.txt");
        fs::write(&file, b"note")?;
        let selection = Selection::open(&[folder, file])?;
        let items = selection.items.clone();
        let mut cpio = Vec::new();
        selection.write(&mut cpio)?;
        extract(&cpio[..], &items, &stage, &|_| Ok(()))?;
        fs::create_dir(target.path().join("AirDrop files"))?;
        let saved = publish(&stage, target.path())?;
        assert_eq!(saved.file_name().unwrap(), "AirDrop files (2)");
        assert_eq!(fs::read(saved.join("férias/nested/image.txt"))?, b"picture");
        assert_eq!(fs::read(saved.join("notes.txt"))?, b"note");
        Ok(())
    }

    #[test]
    fn a_group_cannot_write_outside_the_declared_root() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let items = [Item { name: "shared".into(), directory: true, size: None }];
        for path in ["other.txt", "./shared/../outside.txt", "./shared/aux.txt"] {
            let mut data = Vec::new();
            cpio::write_entry(&mut data, path, 1, 0o100644, 0, 0)?;
            assert!(extract(&data[..], &items, &dir, &|_| Ok(())).is_err());
        }
        Ok(())
    }
}
