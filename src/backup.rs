//! Backup and restore of the whole data folder.
//!
//! A backup is a zip file holding `manifest.json` (application name, version,
//! creation time and the list of files with their sizes) and every file of the
//! data folder under `data/`, with forward-slash paths.
//!
//! Restoring happens in two steps so that it never touches files that are in
//! use: [`stage_restore`] unpacks the backup into `<data>/restore-pending/`
//! and, when everything is out, writes the marker `restore-pending/.complete`.
//! At the next start, before the database is opened, [`apply_pending_restore`]
//! moves the current data aside into `<data>/before-restore-<timestamp>/` and
//! moves the staged files into place.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::util;

/// The application name written to, and required in, every backup manifest.
pub const APP_NAME: &str = "MailForge";
/// Folder (inside the data folder) where a restore is staged.
pub const PENDING_DIR: &str = "restore-pending";
/// Marker written last by [`stage_restore`]; without it the staging is incomplete.
pub const COMPLETE_MARKER: &str = ".complete";
/// Prefix of the folders that keep the data replaced by a restore.
pub const BEFORE_RESTORE_PREFIX: &str = "before-restore-";

const MANIFEST: &str = "manifest.json";
const DATA_PREFIX: &str = "data/";
const MAX_MANIFEST: u64 = 64 * 1024 * 1024;

/// What a backup contains, from its manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupInfo {
    /// Always [`APP_NAME`].
    pub app: String,
    /// Version of the program that made the backup.
    pub version: String,
    /// Creation time, Unix seconds.
    pub created: i64,
    /// Number of data files.
    pub files: usize,
    /// Total size of the data files, uncompressed.
    pub bytes: u64,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    app: String,
    version: String,
    created: i64,
    files: Vec<ManifestFile>,
}

#[derive(Serialize, Deserialize)]
struct ManifestFile {
    path: String,
    size: u64,
}

impl Manifest {
    fn info(&self) -> BackupInfo {
        BackupInfo {
            app: self.app.clone(),
            version: self.version.clone(),
            created: self.created,
            files: self.files.len(),
            bytes: self.files.iter().map(|f| f.size).sum(),
        }
    }
}

/// Writes a backup of `data_dir` to `dest_zip`.
///
/// `skip` lists entries to leave out: a relative path with forward slashes
/// (`"logs/today.log"`, `"webview"`) leaves out that file or folder, and a
/// bare name (`"logs"`) leaves out every file or folder of that name at any
/// depth. `restore-pending`, `before-restore-*` folders at the top level and
/// the destination file itself are always left out. `progress(done, total)`
/// is called with byte counts as files are written.
///
/// The zip is written to `<dest>.partial` and renamed when complete. The
/// caller must make sure the database files are a consistent snapshot.
pub fn create_backup(
    data_dir: &Path,
    dest_zip: &Path,
    version: &str,
    skip: &[&str],
    progress: &mut dyn FnMut(u64, u64),
) -> Result<BackupInfo, String> {
    if !data_dir.is_dir() {
        return Err(format!("The data folder {} does not exist.", data_dir.display()));
    }
    let partial = with_suffix(dest_zip, ".partial");
    let exclude: Vec<PathBuf> = [dest_zip, partial.as_path()]
        .iter()
        .filter_map(|p| canonical(p))
        .collect();
    let mut files = Vec::new();
    collect_files(data_dir, "", skip, &exclude, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let total: u64 = files.iter().map(|f| f.2).sum();

    let manifest = Manifest {
        app: APP_NAME.into(),
        version: version.into(),
        created: util::now(),
        files: files
            .iter()
            .map(|(rel, _, size)| ManifestFile {
                path: rel.clone(),
                size: *size,
            })
            .collect(),
    };
    let result = write_zip(&partial, &manifest, &files, total, progress);
    if let Err(e) = result {
        let _ = std::fs::remove_file(&partial);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&partial, dest_zip) {
        let _ = std::fs::remove_file(&partial);
        return Err(format!("Could not save the backup as {}: {e}", dest_zip.display()));
    }
    Ok(manifest.info())
}

fn write_zip(
    partial: &Path,
    manifest: &Manifest,
    files: &[(String, PathBuf, u64)],
    total: u64,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<(), String> {
    if let Some(parent) = partial.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Could not create the folder {}: {e}", parent.display()))?;
    }
    let out = File::create(partial)
        .map_err(|e| format!("Could not create the backup file {}: {e}", partial.display()))?;
    let mut zip = zip::ZipWriter::new(BufWriter::new(out));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    let werr = |e: &dyn std::fmt::Display| format!("Could not write the backup: {e}");

    let json = serde_json::to_vec_pretty(manifest).map_err(|e| werr(&e))?;
    zip.start_file(MANIFEST, opts).map_err(|e| werr(&e))?;
    zip.write_all(&json).map_err(|e| werr(&e))?;

    let mut done = 0u64;
    progress(0, total);
    let mut buf = vec![0u8; 256 * 1024];
    for (rel, path, size) in files {
        let opts = opts.large_file(*size >= 0xFFFF_0000);
        let mut f = match File::open(path) {
            Ok(f) => f,
            // Mail deleted while the backup runs.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && rel.starts_with("mail/") => continue,
            Err(e) => return Err(format!("Could not read {}: {e}", path.display())),
        };
        zip.start_file(format!("{DATA_PREFIX}{rel}"), opts)
            .map_err(|e| werr(&e))?;
        loop {
            let n = f
                .read(&mut buf)
                .map_err(|e| format!("Could not read {}: {e}", path.display()))?;
            if n == 0 {
                break;
            }
            zip.write_all(&buf[..n]).map_err(|e| werr(&e))?;
            done += n as u64;
            progress(done.min(total), total);
        }
    }
    let mut w = zip.finish().map_err(|e| werr(&e))?;
    w.flush().map_err(|e| werr(&e))?;
    let file = w.into_inner().map_err(|e| werr(&e.error()))?;
    file.sync_all().map_err(|e| werr(&e))?;
    progress(total, total);
    Ok(())
}

fn collect_files(
    dir: &Path,
    rel: &str,
    skip: &[&str],
    exclude: &[PathBuf],
    out: &mut Vec<(String, PathBuf, u64)>,
) -> Result<(), String> {
    let rd = std::fs::read_dir(dir)
        .map_err(|e| format!("Could not list the folder {}: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("Could not list the folder {}: {e}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let child_rel = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if rel.is_empty() && (name == PENDING_DIR || name.starts_with(BEFORE_RESTORE_PREFIX)) {
            continue;
        }
        let skipped = skip.iter().any(|s| {
            let s = s.trim_matches('/');
            if s.contains('/') {
                child_rel == s
            } else {
                name == s
            }
        });
        if skipped {
            continue;
        }
        let path = entry.path();
        let ft = entry
            .file_type()
            .map_err(|e| format!("Could not read {}: {e}", path.display()))?;
        if ft.is_dir() {
            collect_files(&path, &child_rel, skip, exclude, out)?;
        } else if ft.is_file() {
            if canonical(&path).is_some_and(|c| exclude.contains(&c)) {
                continue;
            }
            let size = entry
                .metadata()
                .map_err(|e| format!("Could not read {}: {e}", path.display()))?
                .len();
            out.push((child_rel, path, size));
        }
        // Symbolic links and other special files are left out.
    }
    Ok(())
}

/// Reads and checks the manifest of a backup file.
pub fn read_backup_info(zip: &Path) -> Result<BackupInfo, String> {
    let mut archive = open_archive(zip)?;
    read_manifest(&mut archive).map(|m| m.info())
}

fn open_archive(zip: &Path) -> Result<zip::ZipArchive<BufReader<File>>, String> {
    let f = File::open(zip)
        .map_err(|e| format!("Could not open the backup {}: {e}", zip.display()))?;
    zip::ZipArchive::new(BufReader::new(f))
        .map_err(|e| format!("{} is not a readable zip file: {e}", zip.display()))
}

fn read_manifest(archive: &mut zip::ZipArchive<BufReader<File>>) -> Result<Manifest, String> {
    let not_ours = || format!("This file is not a {APP_NAME} backup.");
    let entry = archive.by_name(MANIFEST).map_err(|_| not_ours())?;
    let mut text = Vec::new();
    entry
        .take(MAX_MANIFEST)
        .read_to_end(&mut text)
        .map_err(|e| format!("Could not read the backup's manifest: {e}"))?;
    let manifest: Manifest = serde_json::from_slice(&text).map_err(|_| not_ours())?;
    if manifest.app != APP_NAME {
        return Err(not_ours());
    }
    Ok(manifest)
}

/// Checks a path stored in a backup and turns it into safe path components.
/// Rejects `..`, `.`, empty parts, absolute paths, backslashes, drive letters
/// and anything else containing `:`.
fn safe_components(rel: &str) -> Result<Vec<&str>, String> {
    let bad = || format!("The backup contains an unsafe file path ({rel:?}) and was not restored.");
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') || rel.contains('\0') {
        return Err(bad());
    }
    let parts: Vec<&str> = rel.trim_end_matches('/').split('/').collect();
    for p in &parts {
        if p.is_empty() || *p == "." || *p == ".." || p.contains(':') || p.trim_end_matches([' ', '.']).is_empty() {
            return Err(bad());
        }
    }
    Ok(parts)
}

/// Unpacks a backup into `<data_dir>/restore-pending/`, ready for
/// [`apply_pending_restore`] at the next start.
///
/// Any earlier staging is removed first. The whole zip is checked before
/// anything is written: entries with unsafe paths (`../`, absolute, drive
/// letters) make it fail. The marker file is written only once every file is
/// out; on failure the staging folder is removed again.
pub fn stage_restore(zip: &Path, data_dir: &Path) -> Result<BackupInfo, String> {
    let mut archive = open_archive(zip)?;
    let manifest = read_manifest(&mut archive)?;

    // Check every path before writing anything.
    let mut plan: Vec<(usize, Vec<String>, bool)> = Vec::new();
    for i in 0..archive.len() {
        let entry = archive
            .by_index_raw(i)
            .map_err(|e| format!("Could not read the backup: {e}"))?;
        let name = entry
            .name()
            .map_err(|e| format!("Could not read the backup: {e}"))?
            .into_owned();
        if name == MANIFEST {
            continue;
        }
        let parts = safe_components(&name)?;
        let Some(rel) = name.strip_prefix(DATA_PREFIX) else {
            continue; // Not part of the data; ignore.
        };
        if rel.is_empty() {
            continue;
        }
        let parts: Vec<String> = parts[1..].iter().map(|s| s.to_string()).collect();
        if parts.len() == 1 && parts[0] == COMPLETE_MARKER {
            return Err("The backup contains a file that would clash with the restore marker.".into());
        }
        plan.push((i, parts, entry.is_dir()));
    }
    let file_count = plan.iter().filter(|p| !p.2).count();
    if file_count != manifest.files.len() {
        return Err(format!(
            "The backup is damaged: its manifest lists {} files but it holds {file_count}.",
            manifest.files.len()
        ));
    }

    let pending = data_dir.join(PENDING_DIR);
    if pending.exists() {
        std::fs::remove_dir_all(&pending).map_err(|e| {
            format!("Could not clear the earlier restore folder {}: {e}", pending.display())
        })?;
    }
    let result = (|| -> Result<(), String> {
        std::fs::create_dir_all(&pending)
            .map_err(|e| format!("Could not create {}: {e}", pending.display()))?;
        for (i, parts, is_dir) in &plan {
            let target = parts.iter().fold(pending.clone(), |acc, p| acc.join(p));
            if *is_dir {
                std::fs::create_dir_all(&target)
                    .map_err(|e| format!("Could not create {}: {e}", target.display()))?;
                continue;
            }
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Could not create {}: {e}", parent.display()))?;
            }
            let mut entry = archive
                .by_index(*i)
                .map_err(|e| format!("Could not read the backup: {e}"))?;
            let mut out = BufWriter::new(
                File::create(&target)
                    .map_err(|e| format!("Could not create {}: {e}", target.display()))?,
            );
            std::io::copy(&mut entry, &mut out)
                .map_err(|e| format!("Could not unpack {}: {e}", entry.name().unwrap_or_default()))?;
            let f = out
                .into_inner()
                .map_err(|e| format!("Could not write {}: {}", target.display(), e.error()))?;
            f.sync_all()
                .map_err(|e| format!("Could not write {}: {e}", target.display()))?;
        }
        crate::sys::write_atomic(&pending.join(COMPLETE_MARKER), b"ok")
            .map_err(|e| format!("Could not finish staging the restore: {e}"))
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_dir_all(&pending);
        return Err(e);
    }
    Ok(manifest.info())
}

/// Applies a staged restore. Call at program start, before the database opens.
///
/// - Nothing staged: returns `Ok(false)`.
/// - Staging without the `.complete` marker (interrupted): it is deleted and
///   `Ok(false)` is returned.
/// - Otherwise everything in `data_dir` except `restore-pending` and earlier
///   `before-restore-*` folders is moved into `before-restore-<timestamp>/`,
///   the staged files are moved into place and `Ok(true)` is returned. If a
///   move fails, the moves already made are undone as far as possible.
pub fn apply_pending_restore(data_dir: &Path) -> Result<bool, String> {
    let pending = data_dir.join(PENDING_DIR);
    if !pending.is_dir() {
        return Ok(false);
    }
    let marker = pending.join(COMPLETE_MARKER);
    if !marker.is_file() {
        std::fs::remove_dir_all(&pending).map_err(|e| {
            format!("Could not remove the incomplete restore folder {}: {e}", pending.display())
        })?;
        return Ok(false);
    }

    let stamp = util::now();
    let mut keep = data_dir.join(format!("{BEFORE_RESTORE_PREFIX}{stamp}"));
    let mut n = 2;
    while keep.exists() {
        keep = data_dir.join(format!("{BEFORE_RESTORE_PREFIX}{stamp}-{n}"));
        n += 1;
    }
    std::fs::create_dir_all(&keep)
        .map_err(|e| format!("Could not create {}: {e}", keep.display()))?;

    // (from, to) for every move made, to undo on failure.
    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();
    let undo = |moved: &mut Vec<(PathBuf, PathBuf)>| {
        while let Some((from, to)) = moved.pop() {
            let _ = std::fs::rename(&to, &from);
        }
    };
    let keep_name = keep.file_name().map(|n| n.to_os_string()).unwrap_or_default();

    let current = list_dir(data_dir)?;
    for name in current {
        let s = name.to_string_lossy();
        if s == PENDING_DIR || s.starts_with(BEFORE_RESTORE_PREFIX) || name == keep_name {
            continue;
        }
        let (from, to) = (data_dir.join(&name), keep.join(&name));
        if let Err(e) = std::fs::rename(&from, &to) {
            undo(&mut moved);
            let _ = std::fs::remove_dir(&keep);
            return Err(format!(
                "Could not move {} aside for the restore (is it open in another program?): {e}",
                from.display()
            ));
        }
        moved.push((from, to));
    }

    let staged = match list_dir(&pending) {
        Ok(v) => v,
        Err(e) => {
            undo(&mut moved);
            let _ = std::fs::remove_dir(&keep);
            return Err(e);
        }
    };
    for name in staged {
        if name == COMPLETE_MARKER {
            continue;
        }
        let (from, to) = (pending.join(&name), data_dir.join(&name));
        if let Err(e) = std::fs::rename(&from, &to) {
            undo(&mut moved);
            let _ = std::fs::remove_dir(&keep);
            return Err(format!("Could not move the restored {} into place: {e}", to.display()));
        }
        moved.push((from, to));
    }
    std::fs::remove_dir_all(&pending)
        .map_err(|e| format!("The restore was applied, but {} could not be removed: {e}", pending.display()))?;
    Ok(true)
}

fn list_dir(dir: &Path) -> Result<Vec<std::ffi::OsString>, String> {
    let rd = std::fs::read_dir(dir)
        .map_err(|e| format!("Could not list the folder {}: {e}", dir.display()))?;
    let mut v: Vec<_> = rd.flatten().map(|e| e.file_name()).collect();
    v.sort();
    Ok(v)
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

fn canonical(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "lf-backup-test-{tag}-{}-{}",
                std::process::id(),
                util::now_ms()
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write(p: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    fn sample_data(dir: &Path) {
        write(&dir.join("mail.db"), b"SQLite format 3\0 fake database for alice@example.test");
        write(&dir.join("settings.json"), br#"{"theme":"dark"}"#);
        write(
            &dir.join("store").join("ab").join("1.eml"),
            "From: alice@example.test\nSubject: سڵاو\n\nhi\n".as_bytes(),
        );
        let big: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
        write(&dir.join("store").join("cd").join("2.eml"), &big);
        write(&dir.join("logs").join("today.log"), b"log line");
        write(&dir.join("webview").join("cache.bin"), b"cache");
    }

    fn make_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let mut z = zip::ZipWriter::new(File::create(path).unwrap());
        let o = zip::write::SimpleFileOptions::default();
        for (name, data) in entries {
            z.start_file(*name, o).unwrap();
            z.write_all(data).unwrap();
        }
        z.finish().unwrap();
    }

    #[test]
    fn backup_and_restore_round_trip() {
        let t = TempDir::new("roundtrip");
        let data = t.0.join("data");
        sample_data(&data);
        let zip_path = t.0.join("out").join("backup.zip");
        let mut calls = Vec::new();
        let info = create_backup(&data, &zip_path, "1.0.0", &["webview", "logs"], &mut |d, total| {
            calls.push((d, total))
        })
        .unwrap();
        assert_eq!(info.app, APP_NAME);
        assert_eq!(info.files, 4);
        assert!(zip_path.is_file());
        assert!(!with_suffix(&zip_path, ".partial").exists());
        let (last_done, total) = *calls.last().unwrap();
        assert_eq!(last_done, total);
        assert_eq!(total, info.bytes);

        let read = read_backup_info(&zip_path).unwrap();
        assert_eq!(read, info);
        assert_eq!(read.version, "1.0.0");

        // Change the live data, then restore.
        write(&data.join("settings.json"), br#"{"theme":"light"}"#);
        write(&data.join("new-after-backup.txt"), b"newer");
        let staged = stage_restore(&zip_path, &data).unwrap();
        assert_eq!(staged, info);
        assert!(data.join(PENDING_DIR).join(COMPLETE_MARKER).is_file());

        assert!(apply_pending_restore(&data).unwrap());
        assert!(!data.join(PENDING_DIR).exists());
        let orig = t.0.join("orig");
        sample_data(&orig);
        for rel in ["mail.db", "settings.json", "store/ab/1.eml", "store/cd/2.eml"] {
            assert_eq!(std::fs::read(data.join(rel)).unwrap(), std::fs::read(orig.join(rel)).unwrap(), "{rel}");
        }
        assert!(!data.join("new-after-backup.txt").exists());
        assert!(!data.join("logs").exists());
        // The old data is kept.
        let kept: Vec<_> = std::fs::read_dir(&data)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(BEFORE_RESTORE_PREFIX))
            .collect();
        assert_eq!(kept.len(), 1);
        let kept = kept[0].path();
        assert_eq!(std::fs::read(kept.join("settings.json")).unwrap(), br#"{"theme":"light"}"#);
        assert_eq!(std::fs::read(kept.join("new-after-backup.txt")).unwrap(), b"newer");
        assert!(kept.join("logs").join("today.log").is_file());

        // A second backup leaves out the before-restore folder.
        let info2 = create_backup(&data, &t.0.join("b2.zip"), "1.0.0", &[], &mut |_, _| {}).unwrap();
        assert_eq!(info2.files, 4);
        // Nothing pending any more.
        assert!(!apply_pending_restore(&data).unwrap());
    }

    #[test]
    fn backup_inside_data_dir_skips_itself() {
        let t = TempDir::new("self");
        write(&t.0.join("a.txt"), b"a");
        let dest = t.0.join("backups").join("b.zip");
        create_backup(&t.0, &dest, "1", &[], &mut |_, _| {}).unwrap();
        let info = create_backup(&t.0, &dest, "1", &[], &mut |_, _| {}).unwrap();
        assert_eq!(info.files, 1);
        assert!(create_backup(&t.0.join("missing"), &t.0.join("x.zip"), "1", &[], &mut |_, _| {}).is_err());
    }

    #[test]
    fn zip_slip_is_rejected() {
        let t = TempDir::new("slip");
        let data = t.0.join("data");
        std::fs::create_dir_all(&data).unwrap();
        let manifest = format!(r#"{{"app":"{APP_NAME}","version":"1","created":0,"files":[{{"path":"../evil.txt","size":4}}]}}"#);
        for bad in ["data/../evil.txt", "../evil.txt", "/abs.txt", "data/C:/evil.txt", "C:\\evil.txt", "data/x\\..\\..\\evil.txt"] {
            let z = t.0.join("bad.zip");
            make_zip(&z, &[("manifest.json", manifest.as_bytes()), (bad, b"evil")]);
            let err = stage_restore(&z, &data).unwrap_err();
            assert!(err.contains("unsafe"), "{bad}: {err}");
            assert!(!t.0.join("evil.txt").exists());
            assert!(!data.join(PENDING_DIR).exists());
        }
    }

    #[test]
    fn foreign_zips_are_rejected() {
        let t = TempDir::new("foreign");
        let z = t.0.join("other.zip");
        make_zip(&z, &[("manifest.json", br#"{"app":"OtherApp","version":"1","created":0,"files":[]}"#)]);
        assert!(read_backup_info(&z).unwrap_err().contains("not a MailForge backup"));
        make_zip(&z, &[("readme.txt", b"hello")]);
        assert!(read_backup_info(&z).is_err());
        assert!(stage_restore(&z, &t.0).is_err());
        std::fs::write(&z, b"not a zip at all").unwrap();
        assert!(read_backup_info(&z).unwrap_err().contains("not a readable zip"));
        assert!(read_backup_info(&t.0.join("missing.zip")).is_err());
        // Manifest says more files than the zip holds.
        make_zip(&z, &[(
            "manifest.json",
            format!(r#"{{"app":"{APP_NAME}","version":"1","created":0,"files":[{{"path":"a","size":1}},{{"path":"b","size":1}}]}}"#).as_bytes(),
        ), ("data/a", b"a")]);
        assert!(stage_restore(&z, &t.0).unwrap_err().contains("damaged"));
    }

    #[test]
    fn nothing_pending_and_incomplete_staging() {
        let t = TempDir::new("pending");
        write(&t.0.join("mail.db"), b"db");
        assert!(!apply_pending_restore(&t.0).unwrap());
        write(&t.0.join(PENDING_DIR).join("mail.db"), b"half");
        assert!(!apply_pending_restore(&t.0).unwrap());
        assert!(!t.0.join(PENDING_DIR).exists());
        assert_eq!(std::fs::read(t.0.join("mail.db")).unwrap(), b"db");
    }

    #[test]
    fn path_checks() {
        assert!(safe_components("data/store/a.eml").is_ok());
        assert!(safe_components("data/سڵاو/پەیام.eml").is_ok());
        for bad in ["", "/x", "data//x", "data/./x", "data/..", "data/a:b", "D:/x", "data/..."] {
            assert!(safe_components(bad).is_err(), "{bad}");
        }
    }
}
