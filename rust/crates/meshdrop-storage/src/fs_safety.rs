//! Handle-relative, symlink/reparse-point-resistant filesystem primitives and
//! cross-platform atomic finalization helpers.
//!
//! Uses `cap_std::fs::Dir` so directory lookups operate relative to pinned OS
//! directory handles (`openat`/`O_NOFOLLOW`/`openat2` on POSIX, handle-relative
//! no-escape traversal on Windows) rather than re-resolving string paths after
//! a separate `canonicalize()` call.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};
use fs4::FileExt;
use meshdrop_core::{validate_flat_filename, TransferId, MAX_FILENAME_SEGMENT_BYTES};

use crate::StorageError;

/// Hidden per-destination staging folder placed on the same filesystem/volume
/// as finalized files so final commits require zero cross-volume byte copies.
pub const STAGING_DIR_NAME: &str = ".meshdrop-staging";

/// Maximum non-colliding filename suffix attempts (`name (1).ext` .. `name (10000).ext`).
const MAX_COLLISION_ATTEMPTS: usize = 10_000;

/// Bounded exponential retry delays for Windows transient `ERROR_SHARING_VIOLATION` (32)
/// and `ERROR_ACCESS_DENIED` (5) caused by antivirus scanners / Search Indexer.
const WINDOWS_SHARING_RETRY_DELAYS_MS: [u64; 5] = [25, 50, 100, 150, 175];

/// Pinned capability directory handles for a receiver's destination folder and its
/// co-located `.meshdrop-staging` folder.
pub struct VerifiedDestination {
    root_path: PathBuf,
    dest_dir: Dir,
    staging_root: Dir,
}

impl VerifiedDestination {
    /// Validates/opens `root_path` without following symlinks or NTFS reparse points
    /// and ensures `.meshdrop-staging/` exists safely inside it.
    ///
    /// # Errors
    /// Returns [`StorageError::UnsafePath`] if `root_path` or `.meshdrop-staging` is
    /// a symlink, NTFS junction, or reparse point, or [`StorageError::Io`] on OS errors.
    pub fn open_or_create(root_path: &Path) -> Result<Self, StorageError> {
        let dest_dir = open_or_create_verified_root_dir(root_path)?;
        ensure_child_dir_safe(&dest_dir, STAGING_DIR_NAME)?;
        let staging_root = open_verified_child_dir(&dest_dir, STAGING_DIR_NAME)?;

        Ok(Self {
            root_path: root_path.to_path_buf(),
            dest_dir,
            staging_root,
        })
    }

    /// Returns the user-chosen destination root path (used only for display and `statvfs`).
    #[must_use]
    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    /// Returns a reference to the pinned capability directory handle for the destination root.
    #[must_use]
    pub const fn dest_dir(&self) -> &Dir {
        &self.dest_dir
    }

    /// Returns a reference to the pinned capability directory handle for `.meshdrop-staging`.
    #[must_use]
    pub const fn staging_root(&self) -> &Dir {
        &self.staging_root
    }

    /// Queries estimated available space in bytes on the destination volume (`statvfs` /
    /// `GetDiskFreeSpaceExW` via `fs4`).
    ///
    /// Note: This value is a point-in-time estimate; actual chunk writes must still
    /// handle OS out-of-space errors safely.
    ///
    /// # Errors
    /// Returns [`StorageError::Io`] if querying volume space fails.
    pub fn available_space_bytes(&self) -> Result<u64, StorageError> {
        Ok(fs4::available_space(&self.root_path)?)
    }

    /// Safely creates or opens `.meshdrop-staging/<transfer_id>/` without following symlinks/junctions.
    ///
    /// # Errors
    /// Returns [`StorageError::UnsafePath`] or [`StorageError::Io`].
    pub fn open_or_create_transfer_dir(
        &self,
        transfer_id: TransferId,
    ) -> Result<Dir, StorageError> {
        let name = transfer_id.to_hex();
        ensure_child_dir_safe(&self.staging_root, &name)?;
        open_verified_child_dir(&self.staging_root, &name)
    }

    /// Safely opens an existing `.meshdrop-staging/<transfer_id>/` if present.
    ///
    /// # Errors
    /// Returns [`StorageError::UnsafePath`] if `<transfer_id>` is a symlink/junction, or `Ok(None)`
    /// when it does not exist.
    pub fn open_existing_transfer_dir(
        &self,
        transfer_id: TransferId,
    ) -> Result<Option<Dir>, StorageError> {
        let name = transfer_id.to_hex();
        if !self.staging_root.exists(&name) {
            return Ok(None);
        }
        verify_child_not_reparse_or_symlink(&self.staging_root, &name)?;
        let dir = open_verified_child_dir(&self.staging_root, &name)?;
        Ok(Some(dir))
    }

    /// Removes `.meshdrop-staging/<transfer_id>/` safely if unlocked/removable.
    ///
    /// # Errors
    /// Returns [`StorageError::Io`] on removal failure.
    pub fn remove_transfer_dir(&self, transfer_id: TransferId) -> Result<(), StorageError> {
        let name = transfer_id.to_hex();
        if !self.staging_root.exists(&name) {
            return Ok(());
        }
        verify_child_not_reparse_or_symlink(&self.staging_root, &name)?;
        retry_on_sharing_violation(|| self.staging_root.remove_dir_all(&name))?;
        Ok(())
    }
}

/// Acquires a non-blocking exclusive advisory lock on `lock_name` inside `dir`.
///
/// # Errors
/// Returns [`StorageError::TransferLocked`] if already held or [`StorageError::Io`] on failure.
pub fn try_acquire_dir_lock(
    dir: &Dir,
    lock_name: &str,
    transfer_id: TransferId,
) -> Result<File, StorageError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    let cap_file = dir.open_with(lock_name, &opts)?;
    let std_file = cap_file.into_std();
    verify_file_handle_not_reparse(&std_file, lock_name)?;
    match <File as FileExt>::try_lock(&std_file) {
        Ok(()) => Ok(std_file),
        Err(fs4::TryLockError::WouldBlock) => Err(StorageError::TransferLocked(transfer_id)),
        Err(fs4::TryLockError::Error(io_err)) => Err(StorageError::Io(io_err)),
    }
}

/// Opens or creates a staging/temp regular file inside `dir` with `O_NOFOLLOW` /
/// reparse-point checks and returns a `std::fs::File` ready for positional I/O + `sync_all()`.
///
/// # Errors
/// Returns [`StorageError::UnsafePath`] or [`StorageError::Io`].
pub fn open_staging_data_file(
    dir: &Dir,
    filename: &str,
    create: bool,
) -> Result<File, StorageError> {
    if dir.exists(filename) {
        verify_child_not_reparse_or_symlink(dir, filename)?;
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    if create {
        opts.create(true);
    }
    let cap_file = dir.open_with(filename, &opts)?;
    let std_file = cap_file.into_std();
    verify_file_handle_not_reparse(&std_file, filename)?;
    Ok(std_file)
}

/// Writes `bytes` completely to `tmp_name`, calls `sync_all()`, and atomically replaces
/// `target_name` inside `dir` (with bounded Windows sharing-violation retries and Unix dir sync).
///
/// # Errors
/// Returns [`StorageError`] on write, sync, or replacement failure.
pub fn atomic_write_and_replace(
    dir: &Dir,
    tmp_name: &str,
    target_name: &str,
    bytes: &[u8],
) -> Result<(), StorageError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    let cap_file = dir.open_with(tmp_name, &opts)?;
    let mut std_file = cap_file.into_std();
    verify_file_handle_not_reparse(&std_file, tmp_name)?;
    std_file.write_all(bytes)?;
    std_file.sync_all()?;
    drop(std_file);

    if dir.exists(target_name) {
        verify_child_not_reparse_or_symlink(dir, target_name)?;
    }

    retry_on_sharing_violation(|| dir.rename(tmp_name, dir, target_name))?;
    sync_dir_best_effort(dir)?;
    Ok(())
}

/// Atomically publishes a verified staging file (`staging_dir/tmp_name`) into `dest_dir` under
/// `desired_filename`, automatically picking `"stem (1).ext"` style names on collision so
/// existing user files are **never** overwritten.
///
/// Strategy:
/// 1. Validate `desired_filename` with [`validate_flat_filename`].
/// 2. Attempt `staging_dir.hard_link(tmp_name, dest_dir, &candidate)` (with Windows sharing-violation retries):
///    - Both `hard_link` (POSIX `linkat` / Windows `CreateHardLinkW`) fail atomically with
///      `AlreadyExists` when `candidate` already exists, closing TOCTOU overwrite races.
/// 3. On filesystems that disallow hard links (e.g., FAT32/exFAT returning `Unsupported`),
///    atomically reserve the candidate slot via `OpenOptions::create_new(true)` before renaming.
/// 4. Remove `staging_dir/tmp_name` once destination link succeeds and sync `dest_dir` on Unix.
///
/// # Errors
/// Returns [`StorageError`] if `desired_filename` is unsafe, collisions exceed 10,000, or OS commits fail.
pub fn finalize_non_colliding(
    staging_dir: &Dir,
    tmp_name: &str,
    dest_dir: &Dir,
    desired_filename: &str,
) -> Result<String, StorageError> {
    validate_flat_filename(desired_filename)?;
    verify_child_not_reparse_or_symlink(staging_dir, tmp_name)?;

    for attempt in 0..MAX_COLLISION_ATTEMPTS {
        let candidate = collision_candidate_name(desired_filename, attempt);
        if dest_dir.exists(&candidate) {
            verify_child_not_reparse_or_symlink(dest_dir, &candidate)?;
            continue;
        }

        match retry_on_sharing_violation(|| staging_dir.hard_link(tmp_name, dest_dir, &candidate)) {
            Ok(()) => {
                retry_on_sharing_violation(|| staging_dir.remove_file(tmp_name))?;
                sync_dir_best_effort(dest_dir)?;
                return Ok(candidate);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                continue;
            }
            Err(err) if is_hardlink_unsupported(&err) => {
                // Fallback for FAT32/exFAT/scoped storage lacking hard links: reserve slot via create_new(true).
                let mut reserve = OpenOptions::new();
                reserve.write(true).create_new(true);
                match dest_dir.open_with(&candidate, &reserve) {
                    Ok(reserved) => {
                        drop(reserved);
                        match retry_on_sharing_violation(|| {
                            staging_dir.rename(tmp_name, dest_dir, &candidate)
                        }) {
                            Ok(()) => {
                                sync_dir_best_effort(dest_dir)?;
                                return Ok(candidate);
                            }
                            Err(rename_err) => {
                                let _ = dest_dir.remove_file(&candidate);
                                return Err(StorageError::CommitFailed(format!(
                                    "failed moving staged file into reserved slot '{candidate}': {rename_err}"
                                )));
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(StorageError::Io(e)),
                }
            }
            Err(err) => {
                return Err(StorageError::CommitFailed(format!(
                    "failed linking staged file '{tmp_name}' -> '{candidate}': {err}"
                )));
            }
        }
    }

    Err(StorageError::CommitFailed(format!(
        "exceeded {MAX_COLLISION_ATTEMPTS} collision resolution attempts for '{desired_filename}'"
    )))
}

/// Computes `"file.txt"` -> `"file (1).txt"`, `".gitignore"` -> `".gitignore (1)"`, etc.,
/// clamping output length to [`MAX_FILENAME_SEGMENT_BYTES`] (`255` UTF-8 bytes) so collision
/// names never overflow filesystem filename limits.
#[must_use]
pub fn collision_candidate_name(desired: &str, attempt: usize) -> String {
    if attempt == 0 {
        return truncate_utf8_segment(desired, MAX_FILENAME_SEGMENT_BYTES).to_string();
    }
    let suffix = format!(" ({attempt})");
    if let Some((stem, ext)) = desired.rsplit_once('.') {
        if !stem.is_empty() {
            let dot_ext_len = 1 + ext.len();
            let reserved = suffix.len().saturating_add(dot_ext_len);
            if reserved < MAX_FILENAME_SEGMENT_BYTES {
                let max_stem = MAX_FILENAME_SEGMENT_BYTES - reserved;
                let truncated_stem = trim_truncated_segment(stem, max_stem);
                if !truncated_stem.is_empty() {
                    return format!("{truncated_stem}{suffix}.{ext}");
                }
            }
        }
    }
    let max_base = MAX_FILENAME_SEGMENT_BYTES.saturating_sub(suffix.len());
    let truncated_base = trim_truncated_segment(desired, max_base);
    format!("{truncated_base}{suffix}")
}

fn truncate_utf8_segment(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn trim_truncated_segment(s: &str, max_bytes: usize) -> &str {
    truncate_utf8_segment(s, max_bytes).trim_end_matches([' ', '.'])
}

/// Picks the first non-colliding candidate filename currently absent from `dest_dir`.
pub(crate) fn find_first_available_candidate(
    dest_dir: &Dir,
    desired_filename: &str,
) -> Result<String, StorageError> {
    validate_flat_filename(desired_filename)?;
    for attempt in 0..MAX_COLLISION_ATTEMPTS {
        let candidate = collision_candidate_name(desired_filename, attempt);
        if dest_dir.exists(&candidate) {
            verify_child_not_reparse_or_symlink(dest_dir, &candidate)?;
            continue;
        }
        return Ok(candidate);
    }
    Err(StorageError::CommitFailed(format!(
        "exceeded {MAX_COLLISION_ATTEMPTS} collision resolution attempts for '{desired_filename}'"
    )))
}

/// Rejects dangling/existing symlinks or reparse points on ancestors before creating `root_path`,
/// then opens an un-followed capability handle [`Dir`].
pub(crate) fn open_or_create_verified_root_dir(root_path: &Path) -> Result<Dir, StorageError> {
    match fs::symlink_metadata(root_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StorageError::UnsafePath(format!(
                    "destination root '{}' must not be a symbolic link",
                    root_path.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            verify_existing_ancestors_not_reparse(root_path)?;
            fs::create_dir_all(root_path)?;
        }
        Err(err) => return Err(StorageError::Io(err)),
    }
    open_verified_root_dir(root_path)
}

fn verify_existing_ancestors_not_reparse(path: &Path) -> Result<(), StorageError> {
    let mut cur = path.parent();
    while let Some(ancestor) = cur {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StorageError::UnsafePath(format!(
                        "parent directory '{}' must not be a symbolic link",
                        ancestor.display()
                    )));
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
                    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                        return Err(StorageError::UnsafePath(format!(
                            "parent directory '{}' is a Windows reparse point or junction",
                            ancestor.display()
                        )));
                    }
                }
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                cur = ancestor.parent();
            }
            Err(err) => return Err(StorageError::Io(err)),
        }
    }
    Ok(())
}

/// Opens `root_path` and verifies it is a real directory, not a symlink or NTFS junction/reparse point.
pub(crate) fn open_verified_root_dir(root_path: &Path) -> Result<Dir, StorageError> {
    let meta = fs::symlink_metadata(root_path)?;
    if meta.file_type().is_symlink() {
        return Err(StorageError::UnsafePath(format!(
            "destination root '{}' must not be a symbolic link",
            root_path.display()
        )));
    }
    if !meta.is_dir() {
        return Err(StorageError::UnsafePath(format!(
            "destination root '{}' is not a directory",
            root_path.display()
        )));
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_WRITE: u32 = 0x0000_0002;

        // Open without FILE_SHARE_DELETE (matching cap-std Dir handle safety) and
        // WITH FILE_FLAG_OPEN_REPARSE_POINT so NTFS junctions/symlinks are revealed directly on the handle.
        let handle_file = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(root_path)?;
        let handle_meta = handle_file.metadata()?;
        let attrs = handle_meta.file_attributes();
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(StorageError::UnsafePath(format!(
                "destination root '{}' is a Windows reparse point or junction",
                root_path.display()
            )));
        }
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(StorageError::UnsafePath(format!(
                "destination root '{}' is not a directory",
                root_path.display()
            )));
        }
        Ok(Dir::from_std_file(handle_file))
    }

    #[cfg(not(windows))]
    {
        let dir = Dir::open_ambient_dir(root_path, ambient_authority())?;
        let dir_meta = dir.dir_metadata()?;
        if dir_meta.is_symlink() || !dir_meta.is_dir() {
            return Err(StorageError::UnsafePath(format!(
                "destination root '{}' is not a safe physical directory",
                root_path.display()
            )));
        }
        Ok(dir)
    }
}

fn ensure_child_dir_safe(parent: &Dir, name: &str) -> Result<(), StorageError> {
    if parent.exists(name) {
        verify_child_not_reparse_or_symlink(parent, name)?;
        let meta = parent.symlink_metadata(name)?;
        if !meta.is_dir() {
            return Err(StorageError::UnsafePath(format!(
                "expected directory for '{name}', found non-directory entry"
            )));
        }
        return Ok(());
    }
    match parent.create_dir(name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            verify_child_not_reparse_or_symlink(parent, name)
        }
        Err(e) => Err(StorageError::Io(e)),
    }
}

fn open_verified_child_dir(parent: &Dir, name: &str) -> Result<Dir, StorageError> {
    verify_child_not_reparse_or_symlink(parent, name)?;
    let dir = parent.open_dir(name).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied || e.kind() == io::ErrorKind::InvalidInput {
            StorageError::UnsafePath(format!("unsafe directory access for '{name}': {e}"))
        } else {
            StorageError::Io(e)
        }
    })?;
    Ok(dir)
}

/// Checks via capability-relative `symlink_metadata` that `name` is neither a symlink
/// nor a Windows reparse point/junction.
pub fn verify_child_not_reparse_or_symlink(parent: &Dir, name: &str) -> Result<(), StorageError> {
    let meta = match parent.symlink_metadata(name) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return Err(StorageError::UnsafePath(format!(
                "capability traversal denied symlink/junction lookup for '{name}': {e}"
            )));
        }
        Err(e) => return Err(StorageError::Io(e)),
    };
    if meta.is_symlink() {
        return Err(StorageError::UnsafePath(format!(
            "refusing symbolic link '{name}'"
        )));
    }
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(StorageError::UnsafePath(format!(
                "refusing Windows NTFS reparse point or junction '{name}'"
            )));
        }
    }
    Ok(())
}

fn verify_file_handle_not_reparse(file: &File, label: &str) -> Result<(), StorageError> {
    let meta = file.metadata()?;
    if meta.file_type().is_symlink() {
        return Err(StorageError::UnsafePath(format!(
            "opened handle '{label}' resolved to a symlink"
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(StorageError::UnsafePath(format!(
                "opened handle '{label}' has Windows reparse-point attribute"
            )));
        }
    }
    Ok(())
}

fn sync_dir_best_effort(dir: &Dir) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        use std::os::unix::io::{AsFd, BorrowedFd};
        // Re-borrow directory FD via cap_std try_clone -> OwnedFd -> File::sync_all() is valid
        // on Unix/Android/macOS to ensure directory entries survive power loss.
        let cloned = dir.try_clone()?;
        let std_dir = cloned.into_std_file();
        let _fd: BorrowedFd<'_> = std_dir.as_fd();
        let _ = std_dir.sync_all();
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn retry_on_sharing_violation<T, F>(mut op: F) -> io::Result<T>
where
    F: FnMut() -> io::Result<T>,
{
    for delay_ms in WINDOWS_SHARING_RETRY_DELAYS_MS {
        match op() {
            Ok(val) => return Ok(val),
            Err(err) if is_windows_transient_lock(&err) => {
                thread::sleep(Duration::from_millis(delay_ms));
            }
            Err(err) => return Err(err),
        }
    }
    op()
}

fn is_windows_transient_lock(err: &io::Error) -> bool {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    matches!(
        err.raw_os_error(),
        Some(ERROR_SHARING_VIOLATION | ERROR_ACCESS_DENIED)
    )
}

fn is_hardlink_unsupported(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::Unsupported || matches!(err.raw_os_error(), Some(1 | 50 | 95 | 45))
    // ERROR_INVALID_FUNCTION / ERROR_NOT_SUPPORTED / EOPNOTSUPP
}

#[allow(dead_code)]
fn _ambient_marker() {
    let _ = ambient_authority();
}
