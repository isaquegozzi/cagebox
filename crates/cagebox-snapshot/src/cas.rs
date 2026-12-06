use crate::error::SnapshotError;
use crate::paths::{ensure_dir_private, set_fd_mode_if_unix};
use rusqlite::{Connection, OpenFlags};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// SQLite 3 database header magic (`"SQLite format 3\0"`).
pub const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Result of storing a file into [`CasStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredObject {
    pub blake3: String,
    pub size: u64,
    pub used_sqlite_backup: bool,
}

/// Content-Addressed Object Store (`cas/ab/cd/<blake3>`) with atomic writes, anti-DoS caps,
/// `O_NOFOLLOW`/`lstat` guards, and SQLite Online Backup API support.
#[derive(Debug, Clone)]
pub struct CasStore {
    root: PathBuf,
}

impl CasStore {
    /// Opens or initializes a [`CasStore`] at `root` (`0700` on Unix).
    pub fn open(root: &Path) -> Result<Self, SnapshotError> {
        ensure_dir_private(root)?;
        ensure_dir_private(&root.join(".tmp"))?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Validates a 64-character lowercase hex BLAKE3 digest and returns `cas/ab/cd/<hash>`.
    pub fn object_path(&self, hash: &str) -> Result<PathBuf, SnapshotError> {
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(SnapshotError::InvalidState(format!(
                "invalid BLAKE3 hex digest: '{hash}'"
            )));
        }
        Ok(self.root.join(&hash[0..2]).join(&hash[2..4]).join(hash))
    }

    /// Returns `true` if an object with `hash` exists in the CAS.
    pub fn contains(&self, hash: &str) -> Result<bool, SnapshotError> {
        let p = self.object_path(hash)?;
        Ok(fs::symlink_metadata(p)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false))
    }

    /// Stores raw bytes atomically into the CAS and returns their BLAKE3 hex digest.
    pub fn put_bytes(
        &self,
        data: &[u8],
        max_file_size_bytes: u64,
    ) -> Result<String, SnapshotError> {
        if (data.len() as u64) > max_file_size_bytes {
            return Err(SnapshotError::LimitExceeded(format!(
                "blob size {} exceeds max_file_size_bytes {}",
                data.len(),
                max_file_size_bytes
            )));
        }
        let hash = blake3::hash(data).to_hex().to_string();
        let dest = self.object_path(&hash)?;
        if fs::symlink_metadata(&dest)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
        {
            return Ok(hash);
        }

        let tmp_path = self.unique_tmp_path("blob")?;
        let mut f = create_exclusive_0600(&tmp_path)?;
        if let Err(e) = f.write_all(data).and_then(|()| f.flush()) {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(SnapshotError::Io(e));
        }
        set_fd_mode_if_unix(&f, 0o600)?;
        drop(f);

        self.commit_tmp_to_object(&tmp_path, &dest)?;
        Ok(hash)
    }

    /// Stores a regular file into the CAS using `lstat` + `O_NOFOLLOW | O_NONBLOCK`,
    /// rejecting FIFOs/sockets/devices and enforcing `max_file_size_bytes`.
    pub fn put_file(
        &self,
        src_path: &Path,
        max_file_size_bytes: u64,
    ) -> Result<StoredObject, SnapshotError> {
        let meta = fs::symlink_metadata(src_path)?;
        if meta.file_type().is_symlink() {
            return Err(SnapshotError::SymlinkEscape(src_path.to_path_buf()));
        }
        if !meta.file_type().is_file() {
            return Err(SnapshotError::SpecialFile(src_path.to_path_buf()));
        }
        if meta.len() > max_file_size_bytes {
            return Err(SnapshotError::LimitExceeded(format!(
                "file '{}' size {} bytes exceeds max_file_size_bytes {}",
                src_path.display(),
                meta.len(),
                max_file_size_bytes
            )));
        }

        let mut src = open_regular_nofollow_nonblock(src_path)?;
        // Re-check fstat after open to eliminate TOCTOU swap to FIFO/device.
        let fd_meta = src.metadata()?;
        if !fd_meta.file_type().is_file() {
            return Err(SnapshotError::SpecialFile(src_path.to_path_buf()));
        }
        if fd_meta.len() > max_file_size_bytes {
            return Err(SnapshotError::LimitExceeded(format!(
                "file '{}' size {} bytes exceeds max_file_size_bytes {}",
                src_path.display(),
                fd_meta.len(),
                max_file_size_bytes
            )));
        }

        let tmp_path = self.unique_tmp_path("file")?;
        let mut dst = create_exclusive_0600(&tmp_path)?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total_bytes: u64 = 0;

        loop {
            let n = match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    drop(dst);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(SnapshotError::Io(e));
                }
            };
            total_bytes = total_bytes.saturating_add(n as u64);
            if total_bytes > max_file_size_bytes {
                drop(dst);
                let _ = fs::remove_file(&tmp_path);
                return Err(SnapshotError::LimitExceeded(format!(
                    "file '{}' exceeded max_file_size_bytes {} while streaming",
                    src_path.display(),
                    max_file_size_bytes
                )));
            }
            hasher.update(&buf[..n]);
            if let Err(e) = dst.write_all(&buf[..n]) {
                drop(dst);
                let _ = fs::remove_file(&tmp_path);
                return Err(SnapshotError::Io(e));
            }
        }

        if let Err(e) = dst.flush() {
            drop(dst);
            let _ = fs::remove_file(&tmp_path);
            return Err(SnapshotError::Io(e));
        }
        set_fd_mode_if_unix(&dst, 0o600)?;
        drop(dst);

        let hash = hasher.finalize().to_hex().to_string();
        let dest = self.object_path(&hash)?;
        self.commit_tmp_to_object(&tmp_path, &dest)?;

        Ok(StoredObject {
            blake3: hash,
            size: total_bytes,
            used_sqlite_backup: false,
        })
    }

    /// Captures a consistent, WAL-free snapshot of a SQLite database into the CAS using the
    /// SQLite Online Backup API (`rusqlite::backup::Backup`), falling back safely to [`Self::put_file`]
    /// if the file is encrypted, malformed, or not a readable SQLite database.
    ///
    /// Security invariants (`HIGH-M2-01`):
    /// - Rejects symlinks and non-regular files (FIFOs/sockets/devices) on both `src_path` AND
    ///   companion sidecars (`-wal`, `-shm`, `-journal`) BEFORE opening SQLite (prevents FIFO deadlock).
    /// - Checks combined `db + -wal + -journal` size against `max_file_size_bytes` BEFORE backup.
    /// - Opens SQLite with `OpenFlags::SQLITE_OPEN_NOFOLLOW` to block symlink TOCTOU swaps.
    pub fn put_sqlite_file(
        &self,
        src_path: &Path,
        max_file_size_bytes: u64,
    ) -> Result<StoredObject, SnapshotError> {
        let meta = fs::symlink_metadata(src_path)?;
        if meta.file_type().is_symlink() {
            return Err(SnapshotError::SymlinkEscape(src_path.to_path_buf()));
        }
        if !meta.file_type().is_file() {
            return Err(SnapshotError::SpecialFile(src_path.to_path_buf()));
        }
        validate_sqlite_companions(src_path, meta.len(), max_file_size_bytes)?;

        match self.try_sqlite_online_backup(src_path, max_file_size_bytes) {
            Ok(stored) => Ok(stored),
            Err(
                e @ (SnapshotError::LimitExceeded(_)
                | SnapshotError::SymlinkEscape(_)
                | SnapshotError::SpecialFile(_)),
            ) => Err(e),
            Err(_) => {
                // Re-verify `src_path` and companions before falling back so a TOCTOU symlink/FIFO
                // swap never falls through silently.
                let post_meta = fs::symlink_metadata(src_path)?;
                if post_meta.file_type().is_symlink() {
                    return Err(SnapshotError::SymlinkEscape(src_path.to_path_buf()));
                }
                if !post_meta.file_type().is_file() {
                    return Err(SnapshotError::SpecialFile(src_path.to_path_buf()));
                }
                validate_sqlite_companions(src_path, post_meta.len(), max_file_size_bytes)?;
                // Safe fallback for encrypted (SQLCipher), empty, or locked SQLite files.
                self.put_file(src_path, max_file_size_bytes)
            }
        }
    }

    fn try_sqlite_online_backup(
        &self,
        src_path: &Path,
        max_file_size_bytes: u64,
    ) -> Result<StoredObject, SnapshotError> {
        let tmp_backup = self.unique_tmp_path("sqlite")?;
        // Pre-create temp file with 0600 permissions before SQLite opens it.
        {
            let f = create_exclusive_0600(&tmp_backup)?;
            set_fd_mode_if_unix(&f, 0o600)?;
        }

        let backup_result = (|| -> Result<(), SnapshotError> {
            // Canonicalize only the parent directory (resolving OS aliases such as macOS
            // `/var -> /private/var`) while preserving the leaf filename so `SQLITE_OPEN_NOFOLLOW`
            // strictly rejects any symlink at the DB target itself.
            let src_open = canonicalize_parent_keep_leaf(src_path)?;
            let tmp_open = canonicalize_parent_keep_leaf(&tmp_backup)?;

            let src_conn = Connection::open_with_flags(
                &src_open,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            src_conn.busy_timeout(Duration::from_millis(2000))?;

            let page_size: u64 = src_conn
                .query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0))
                .ok()
                .and_then(|v| u64::try_from(v).ok())
                .filter(|&v| v > 0)
                .unwrap_or(4096);
            if let Ok(page_count) = src_conn
                .query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0))
                .map(|v| u64::try_from(v).unwrap_or(0))
            {
                let est = page_size.saturating_mul(page_count);
                if est > max_file_size_bytes {
                    return Err(SnapshotError::LimitExceeded(format!(
                        "SQLite database '{}' page size*count ({} bytes) exceeds max_file_size_bytes {}",
                        src_path.display(),
                        est,
                        max_file_size_bytes
                    )));
                }
            }

            let mut dst_conn = Connection::open_with_flags(
                &tmp_open,
                OpenFlags::SQLITE_OPEN_READ_WRITE
                    | OpenFlags::SQLITE_OPEN_CREATE
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            let backup = rusqlite::backup::Backup::new(&src_conn, &mut dst_conn)?;

            use rusqlite::backup::StepResult;
            let mut busy_retries: u32 = 0;
            loop {
                match backup.step(100)? {
                    StepResult::Done => break,
                    StepResult::More => {
                        busy_retries = 0;
                        let progress = backup.progress();
                        if progress.pagecount > 0 {
                            let est = (progress.pagecount as u64).saturating_mul(page_size);
                            if est > max_file_size_bytes {
                                return Err(SnapshotError::LimitExceeded(format!(
                                    "SQLite backup of '{}' estimated size {} bytes exceeds max_file_size_bytes {}",
                                    src_path.display(),
                                    est,
                                    max_file_size_bytes
                                )));
                            }
                        }
                        if let Ok(m) = fs::symlink_metadata(&tmp_backup)
                            && m.len() > max_file_size_bytes
                        {
                            return Err(SnapshotError::LimitExceeded(format!(
                                "SQLite backup of '{}' ({} bytes) exceeds max_file_size_bytes {}",
                                src_path.display(),
                                m.len(),
                                max_file_size_bytes
                            )));
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    StepResult::Busy | StepResult::Locked => {
                        busy_retries += 1;
                        if busy_retries > 400 {
                            return Err(SnapshotError::InvalidState(format!(
                                "SQLite backup timed out waiting for lock on '{}'",
                                src_path.display()
                            )));
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    other => {
                        return Err(SnapshotError::InvalidState(format!(
                            "unexpected SQLite backup step status on '{}': {other:?}",
                            src_path.display()
                        )));
                    }
                }
            }
            Ok(())
        })();

        // Clean up any temporary companion files SQLite may have created next to `tmp_backup`.
        cleanup_sqlite_temp_companions(&tmp_backup);

        if let Err(e) = backup_result {
            let _ = fs::remove_file(&tmp_backup);
            return Err(e);
        }

        let backup_meta = fs::symlink_metadata(&tmp_backup)?;
        if backup_meta.len() > max_file_size_bytes {
            let _ = fs::remove_file(&tmp_backup);
            return Err(SnapshotError::LimitExceeded(format!(
                "SQLite backup of '{}' ({} bytes) exceeds max_file_size_bytes {}",
                src_path.display(),
                backup_meta.len(),
                max_file_size_bytes
            )));
        }

        let (hash, size) = hash_file_streaming(&tmp_backup)?;
        let dest = self.object_path(&hash)?;
        self.commit_tmp_to_object(&tmp_backup, &dest)?;

        Ok(StoredObject {
            blake3: hash,
            size,
            used_sqlite_backup: true,
        })
    }

    /// Reads the full contents of a CAS object by BLAKE3 hash (`O_NOFOLLOW | O_NONBLOCK` on Unix)
    /// and verifies its integrity.
    pub fn get_bytes(&self, hash: &str) -> Result<Vec<u8>, SnapshotError> {
        let path = self.object_path(hash)?;
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(SnapshotError::SymlinkEscape(path));
        }
        if !meta.file_type().is_file() {
            return Err(SnapshotError::SpecialFile(path));
        }
        let mut f = open_regular_nofollow_nonblock(&path)?;
        let fd_meta = f.metadata()?;
        if !fd_meta.file_type().is_file() {
            return Err(SnapshotError::SpecialFile(path));
        }
        let mut data = Vec::with_capacity(fd_meta.len().min(64 * 1024 * 1024) as usize);
        f.read_to_end(&mut data)?;
        let actual = blake3::hash(&data).to_hex().to_string();
        if actual != hash {
            return Err(SnapshotError::InvalidState(format!(
                "CAS object corruption detected for {hash}: actual digest {actual}"
            )));
        }
        Ok(data)
    }

    /// Opens a CAS object read-only (`O_NOFOLLOW` on Unix).
    pub fn open_object(&self, hash: &str) -> Result<File, SnapshotError> {
        let path = self.object_path(hash)?;
        open_regular_nofollow_nonblock(&path)
    }

    /// Verifies that the CAS object at `hash` exists and matches its BLAKE3 digest.
    pub fn verify_object(&self, hash: &str) -> Result<bool, SnapshotError> {
        let path = self.object_path(hash)?;
        if !fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
        {
            return Ok(false);
        }
        let (actual, _) = hash_file_streaming(&path)?;
        Ok(actual == hash)
    }

    fn unique_tmp_path(&self, prefix: &str) -> Result<PathBuf, SnapshotError> {
        let tmp_dir = self.root.join(".tmp");
        ensure_dir_private(&tmp_dir)?;
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).map_err(|e| {
            SnapshotError::InvalidState(format!("CSPRNG failure generating temp name: {e}"))
        })?;
        let rand_hex = blake3::hash(&rand_bytes).to_hex()[..12].to_string();
        Ok(tmp_dir.join(format!(".{prefix}.{}.{seq}.{rand_hex}", std::process::id())))
    }

    fn commit_tmp_to_object(&self, tmp_path: &Path, dest: &Path) -> Result<(), SnapshotError> {
        if let Some(parent) = dest.parent() {
            ensure_dir_private(parent)?;
        }
        {
            let f = open_regular_nofollow_nonblock(tmp_path)?;
            set_fd_mode_if_unix(&f, 0o600)?;
        }
        if fs::symlink_metadata(dest)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
        {
            let _ = fs::remove_file(tmp_path);
            return Ok(());
        }
        if let Err(e) = fs::rename(tmp_path, dest) {
            let _ = fs::remove_file(tmp_path);
            // Concurrent writer may have won the race on Windows; re-check existence.
            if fs::symlink_metadata(dest)
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
            {
                return Ok(());
            }
            return Err(SnapshotError::Io(e));
        }
        Ok(())
    }
}

/// Checks whether a regular file begins with the 16-byte SQLite 3 magic header (`"SQLite format 3\0"`).
pub(crate) fn has_sqlite_magic(path: &Path) -> Result<bool, SnapshotError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(SnapshotError::SymlinkEscape(path.to_path_buf()));
    }
    if !meta.file_type().is_file() {
        return Err(SnapshotError::SpecialFile(path.to_path_buf()));
    }
    if meta.len() < SQLITE_MAGIC.len() as u64 {
        return Ok(false);
    }
    let mut f = open_regular_nofollow_nonblock(path)?;
    let fd_meta = f.metadata()?;
    if !fd_meta.file_type().is_file() {
        return Err(SnapshotError::SpecialFile(path.to_path_buf()));
    }
    let mut header = [0u8; 16];
    let n = read_up_to(&mut f, &mut header)?;
    Ok(n == 16 && &header == SQLITE_MAGIC)
}

fn canonicalize_parent_keep_leaf(path: &Path) -> Result<PathBuf, SnapshotError> {
    let Some(file_name) = path.file_name() else {
        return Ok(path.to_path_buf());
    };
    let Some(parent) = path.parent() else {
        return Ok(path.to_path_buf());
    };
    if parent.as_os_str().is_empty() {
        return Ok(path.to_path_buf());
    }
    let canon_parent = fs::canonicalize(parent)?;
    Ok(canon_parent.join(file_name))
}

/// Validates SQLite companion sidecars (`-wal`, `-shm`, `-journal`) before invoking SQLite:
/// - Rejects symlinks (`SymlinkEscape`) and non-regular files such as FIFOs/sockets (`SpecialFile`).
/// - Rejects combined `db + -wal + -journal` size exceeding `max_file_size_bytes` (`LimitExceeded`).
pub(crate) fn validate_sqlite_companions(
    src_path: &Path,
    db_size: u64,
    max_file_size_bytes: u64,
) -> Result<(), SnapshotError> {
    if db_size > max_file_size_bytes {
        return Err(SnapshotError::LimitExceeded(format!(
            "SQLite file '{}' size {} bytes exceeds max_file_size_bytes {}",
            src_path.display(),
            db_size,
            max_file_size_bytes
        )));
    }
    let mut combined_size = db_size;
    let base_os = src_path.as_os_str();
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut p = base_os.to_os_string();
        p.push(suffix);
        let companion = PathBuf::from(p);
        let meta = match fs::symlink_metadata(&companion) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(SnapshotError::Io(e)),
        };
        if meta.file_type().is_symlink() {
            return Err(SnapshotError::SymlinkEscape(companion));
        }
        if !meta.file_type().is_file() {
            return Err(SnapshotError::SpecialFile(companion));
        }
        if suffix == "-wal" || suffix == "-journal" {
            combined_size = combined_size.saturating_add(meta.len());
            if combined_size > max_file_size_bytes {
                return Err(SnapshotError::LimitExceeded(format!(
                    "SQLite database '{}' combined size with '{}' ({} bytes) exceeds max_file_size_bytes {}",
                    src_path.display(),
                    suffix,
                    combined_size,
                    max_file_size_bytes
                )));
            }
        }
    }
    Ok(())
}

/// Checks whether a regular file looks like a SQLite database by extension (`.db`, `.sqlite`,
/// `.sqlite3`) or by its 16-byte header magic (`"SQLite format 3\0"`).
pub fn is_sqlite_file(path: &Path) -> Result<bool, SnapshotError> {
    if has_sqlite_extension(path) {
        return Ok(true);
    }
    has_sqlite_magic(path)
}

/// Returns `true` if `path` ends with `.db`, `.sqlite`, or `.sqlite3` (case-insensitive).
pub fn has_sqlite_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| {
            ext.eq_ignore_ascii_case("db")
                || ext.eq_ignore_ascii_case("sqlite")
                || ext.eq_ignore_ascii_case("sqlite3")
        })
        .unwrap_or(false)
}

/// Returns `true` if `path` has a SQLite companion suffix (`-wal`, `-shm`, `-journal`).
pub fn is_sqlite_companion_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with("-wal") || lower.ends_with("-shm") || lower.ends_with("-journal")
}

pub(crate) fn open_regular_nofollow_nonblock(path: &Path) -> Result<File, SnapshotError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    Ok(opts.open(path)?)
}

fn create_exclusive_0600(path: &Path) -> Result<File, SnapshotError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    Ok(opts.open(path)?)
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut offset = 0;
    while offset < buf.len() {
        match file.read(&mut buf[offset..]) {
            Ok(0) => break,
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(offset)
}

pub(crate) fn hash_file_streaming(path: &Path) -> Result<(String, u64), SnapshotError> {
    let mut f = open_regular_nofollow_nonblock(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                hasher.update(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(SnapshotError::Io(e)),
        }
    }
    Ok((hasher.finalize().to_hex().to_string(), total))
}

fn cleanup_sqlite_temp_companions(base: &Path) {
    let base_os = base.as_os_str();
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut p = base_os.to_os_string();
        p.push(suffix);
        let _ = fs::remove_file(PathBuf::from(p));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn cas_put_get_verify_and_reject_invalid_hash() {
        let tmp = tempdir().unwrap();
        let cas = CasStore::open(&tmp.path().join("cas")).unwrap();

        let h = cas.put_bytes(b"hello cagebox cas", 1024).unwrap();
        assert_eq!(h.len(), 64);
        assert!(cas.contains(&h).unwrap());
        assert!(cas.verify_object(&h).unwrap());
        assert_eq!(cas.get_bytes(&h).unwrap(), b"hello cagebox cas");

        // Deduplicated re-insert returns identical hash
        let h2 = cas.put_bytes(b"hello cagebox cas", 1024).unwrap();
        assert_eq!(h, h2);

        // Path traversal / malformed hashes rejected
        assert!(cas.object_path("../etc/passwd").is_err());
        assert!(cas.object_path("ZZZZ").is_err());

        // Size cap enforced
        assert!(matches!(
            cas.put_bytes(b"too big", 3),
            Err(SnapshotError::LimitExceeded(_))
        ));
    }
}
