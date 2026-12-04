use crate::crypto::block::BlockLayout;
use crate::crypto::cipher::Cipher;
use crate::crypto::file::{FileDecoder, FileEncoder, is_corrupted_data};
use crate::crypto::file_iv::FileIv;
use crate::diriv::{self, CachedDir, DirIvCache, DirIvs};
use crate::idle_lock::{Access, IdleLock};
use crate::recrypt::{self, Recrypt};
use crate::rpc;
use crate::symlink_target;
use crate::xattr_name;
use anyhow::Context as _;
use libc;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{self, File};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};
use std::time::SystemTime;
use tracing::field::Empty;
use tracing::{Span, debug, error, instrument, warn};
use typed_fuse::passthrough::{
    self, access_check, c_path, file_attr_from_metadata, is_apple_xattr, set_ownership_fd,
    statfs_path, utimens_permission_check,
};
use typed_fuse::{
    Admission, Caller as Request, DirBuffer, Errno, NodeAttr as FileAttr, Opened, PathEntry,
    PathFilesystem, PathNodeRef, SetAttr, StatFs as ReplyStatFs, TimeOrNow,
    XattrReply as ReplyXAttr,
};

/// Errors from internal helpers are raw errno values; trait methods convert
/// them to typed FUSE errors via `?`.
type OpResult = Result<(), libc::c_int>;

/// Key identifying a backing file.
///
/// Two `FileHandle`s referring to the same on-disk file (same device + inode)
/// share one [`FileState`], even when opened through different plaintext paths.
type FileKey = (u64, u64); // (st_dev, st_ino)

/// Mutable per-file state, guarded by [`FileState::meta`].
#[derive(Debug, Default, Clone, Copy)]
struct FileMeta {
    /// IV read from (or written to) the file header, shared by every handle on
    /// the inode. `None` for headerless configurations (`header_size == 0`),
    /// where the IV is derived from the path instead and lives on the handle;
    /// see [`FileHandle::headerless_iv`].
    header_iv: Option<FileIv>,
}

/// State shared by every handle on one backing inode.
///
/// The lock serializes two things that are not atomic at the syscall level:
///
/// * A partial-block write in [`crate::crypto::file::FileEncoder`] is a
///   read-decrypt-modify-encrypt-write sequence spanning two syscalls, and a
///   truncate is a read/set_len/re-encrypt sequence. Without serialization two
///   writers to the same block lose each other's updates, and a truncate
///   racing a write resurrects stale data or breaks a block's MAC.
/// * The per-file IV. Opening with `O_TRUNC` (and `create`) resets the file and
///   installs a header carrying a *newly generated* IV. Since the IV lives here
///   rather than on each handle, handles opened earlier pick up the new one at
///   the same instant the contents are reset; otherwise they would keep
///   encrypting blocks under an IV the header no longer names, and nothing
///   could ever decrypt them again.
///
/// This also serves as the runtime's per-node state, so a node discovered by
/// name and a handle opened on it converge on the same `Arc` via [`FileStates`].
#[derive(Debug)]
pub struct FileState {
    meta: RwLock<FileMeta>,
    /// IV for the inode's encrypted xattrs, once derived from its seed, so
    /// each attribute operation doesn't reread the seed. A seed never changes
    /// in place; this is cleared wherever the inode behind a key may be a new
    /// one (creation) or have been given another seed (a rename's copy). See
    /// [`EncFs::xattr_iv`].
    xattr_iv: Mutex<Option<u64>>,
}

impl FileState {
    fn new() -> Self {
        Self {
            meta: RwLock::new(FileMeta::default()),
            xattr_iv: Mutex::new(None),
        }
    }

    fn cached_xattr_iv(&self) -> Option<u64> {
        *self.xattr_iv.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn set_cached_xattr_iv(&self, iv: Option<u64>) {
        *self.xattr_iv.lock().unwrap_or_else(|p| p.into_inner()) = iv;
    }

    /// Shared access, for operations that only read the file.
    ///
    /// Lock poisoning is recovered from rather than propagated: a writer that
    /// panicked mid-RMW may have left the *file* inconsistent, but that is not
    /// improved by failing every later operation on the mount, and [`FileMeta`]
    /// itself is plain `Copy` data that cannot be torn.
    fn read(&self) -> RwLockReadGuard<'_, FileMeta> {
        self.meta.read().unwrap_or_else(|p| p.into_inner())
    }

    /// Exclusive access, required for any read-modify-write, truncate, or
    /// header rewrite. See [`FileState::read`] on poisoning.
    fn write(&self) -> RwLockWriteGuard<'_, FileMeta> {
        self.meta.write().unwrap_or_else(|p| p.into_inner())
    }
}

/// Smallest table size worth sweeping for dead entries.
const FILE_STATE_SWEEP_FLOOR: usize = 64;

/// Table of live [`FileState`]s, keyed by backing device + inode.
///
/// Entries are weak, so the state disappears once the last handle (or transient
/// operation) drops its `Arc`; dead entries are swept out on insert. A
/// long-lived mount therefore does not accumulate one entry per file it has
/// ever touched.
#[derive(Default)]
struct FileStates {
    table: Mutex<FileStateTable>,
}

#[derive(Default)]
struct FileStateTable {
    entries: HashMap<FileKey, Weak<FileState>>,
    /// Sweep once `entries` grows past this, then reset it to twice the
    /// surviving size. Sweeping is thus amortized O(1) per insert and the table
    /// stays within twice the live set (plus [`FILE_STATE_SWEEP_FLOOR`]).
    sweep_at: usize,
}

impl FileStates {
    /// Returns the shared state for `file`, creating it if this is the first
    /// live reference to that inode.
    ///
    /// Failing to stat an already-open fd is reported rather than papered over:
    /// a fallback key would silently stop two handles on the same inode from
    /// serializing, which is exactly the bug this table exists to prevent.
    #[instrument(level = "trace", skip_all)]
    fn get(&self, file: &File) -> Result<Arc<FileState>, libc::c_int> {
        let metadata = file.metadata().map_err(|e| {
            error!("stat of open backing file failed: {}", e);
            e.raw_os_error().unwrap_or(libc::EIO)
        })?;
        Ok(self.get_by_key((metadata.dev(), metadata.ino())))
    }

    /// Forgets the state for `key`, whose inode is gone, so a new inode that
    /// is given the same number gets a state of its own. Nodes holding the
    /// old state keep it.
    #[instrument(level = "trace", skip_all)]
    fn detach(&self, key: FileKey) {
        let mut table = self.table.lock().unwrap_or_else(|p| p.into_inner());
        table.entries.remove(&key);
    }

    /// Drops the cached xattr IV of the live state for `key`, if any.
    #[instrument(level = "trace", skip_all)]
    fn forget_xattr_iv(&self, key: FileKey) {
        let table = self.table.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(state) = table.entries.get(&key).and_then(Weak::upgrade) {
            state.set_cached_xattr_iv(None);
        }
    }

    #[instrument(level = "trace", skip_all)]
    fn get_by_key(&self, key: FileKey) -> Arc<FileState> {
        let mut table = self.table.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(existing) = table.entries.get(&key).and_then(Weak::upgrade) {
            return existing;
        }

        if table.entries.len() >= table.sweep_at.max(FILE_STATE_SWEEP_FLOOR) {
            table.entries.retain(|_, state| state.strong_count() > 0);
            table.sweep_at = table.entries.len().saturating_mul(2);
        }

        let state = Arc::new(FileState::new());
        table.entries.insert(key, Arc::downgrade(&state));
        state
    }
}

pub struct FileHandle {
    file: File,
    /// IV for headerless configurations, derived from the path at open time.
    /// Truncation cannot change it, so unlike the header IV it is safe to cache
    /// per handle. Zero (and unused) when the config stores a per-file header.
    headerless_iv: FileIv,
    /// Shared state for the backing inode; guards every RMW on this file.
    state: Arc<FileState>,
    /// The backing path the file was opened at, for logs.
    backing_path: PathBuf,
    /// Whether `file` was opened for writing.
    writable: bool,
}

impl FileHandle {
    /// The IV this file's blocks are encrypted under, as of `meta`.
    fn file_iv(&self, meta: &FileMeta) -> FileIv {
        meta.header_iv.unwrap_or(self.headerless_iv)
    }
}

/// Prefix of sibling staging files used when a rename copies a file before
/// renaming it into place. Starts with `.` so `readdir`, `fsck`, and
/// `encfsctl` skip it, and distinct from [`diriv::STAGING_PREFIX`] so
/// `rmdir` never mistakes one for a mkdir staging directory.
const RENAME_STAGING_PREFIX: &str = ".encfs.rename-";

/// Where an entry is about to be created (or renamed into place): its backing
/// path and path IV, plus the directory and name to hand to `*at` calls.
///
/// In directory IV mode the parent directory is held open, and the name was
/// encrypted under that very directory's IVs (see [`EncFs::new_entry`]).
/// Creating through the descriptor puts the entry in that directory or
/// nowhere, even if another directory has since replaced it at its path,
/// where the name would be unreadable. In other modes names depend only on
/// the path, and the entry is addressed by its full path.
struct NewEntry {
    real_path: PathBuf,
    iv: u64,
    /// The pinned parent directory, in directory IV mode.
    dir: Option<File>,
    /// The encrypted name within `dir`, or the full backing path without one.
    name: CString,
}

impl NewEntry {
    /// An entry addressed by its full backing path.
    #[instrument(level = "trace", skip_all)]
    fn from_path(real_path: PathBuf, iv: u64) -> Result<Self, libc::c_int> {
        let name = c_path(&real_path).map_err(|e| e.raw())?;
        Ok(Self {
            real_path,
            iv,
            dir: None,
            name,
        })
    }

    fn dirfd(&self) -> RawFd {
        self.dir
            .as_ref()
            .map_or(libc::AT_FDCWD, |dir| dir.as_raw_fd())
    }

    /// openat(2), always refusing a trailing symlink and setting close-on-exec.
    #[instrument(level = "trace", skip_all)]
    fn open(&self, flags: libc::c_int, mode: u32) -> Result<File, libc::c_int> {
        let fd = unsafe {
            libc::openat(
                self.dirfd(),
                self.name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(last_errno());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Stats the entry without following a trailing symlink.
    #[instrument(level = "trace", skip_all)]
    fn lstat(&self) -> Result<libc::stat, libc::c_int> {
        lstat_at(self.dirfd(), &self.name)
    }

    /// Creates a fresh sibling staging file in the same directory as this entry,
    /// using `O_CREAT | O_EXCL | O_NOFOLLOW` so an existing file or symlink is
    /// never followed or overwritten before [`StagedFile::place`] swaps it in.
    #[instrument(level = "trace", skip_all)]
    fn stage_file(&self) -> Result<StagedFile<'_>, libc::c_int> {
        let os_name = diriv::random_name(RENAME_STAGING_PREFIX).map_err(io_errno)?;
        let real_path = self.real_path.with_file_name(&os_name);
        let name = if self.dir.is_some() {
            c_path(Path::new(&os_name))
        } else {
            c_path(&real_path)
        }
        .map_err(|e| e.raw())?;
        let fd = unsafe {
            libc::openat(
                self.dirfd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(last_errno());
        }
        Ok(StagedFile {
            dest: self,
            name,
            real_path,
            file: unsafe { File::from_raw_fd(fd) },
            placed: false,
        })
    }

    /// Creates a FIFO, device, or socket node.
    #[instrument(level = "trace", skip_all)]
    fn mknod(&self, mode: u32, rdev: u32) -> OpResult {
        let mode_t = mode as libc::mode_t;
        let kind = mode_t & libc::S_IFMT;
        if kind == libc::S_IFIFO {
            check(unsafe { libc::mkfifoat(self.dirfd(), self.name.as_ptr(), mode_t) })
        } else if kind == libc::S_IFCHR || kind == libc::S_IFBLK || kind == libc::S_IFSOCK {
            check(unsafe {
                libc::mknodat(
                    self.dirfd(),
                    self.name.as_ptr(),
                    mode_t,
                    rdev as libc::dev_t,
                )
            })
        } else {
            Err(libc::EINVAL)
        }
    }

    /// Creates the entry as a symlink to `target`, an arbitrary byte string.
    #[instrument(level = "trace", skip_all)]
    fn symlink(&self, target: &OsStr) -> OpResult {
        let target = CString::new(target.as_bytes()).map_err(|_| libc::EINVAL)?;
        check(unsafe { libc::symlinkat(target.as_ptr(), self.dirfd(), self.name.as_ptr()) })
    }

    /// Creates the entry as a hard link to `real_source`.
    #[instrument(level = "trace", skip_all)]
    fn link_from(&self, real_source: &Path) -> OpResult {
        let source = c_path(real_source).map_err(|e| e.raw())?;
        check(unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                source.as_ptr(),
                self.dirfd(),
                self.name.as_ptr(),
                0,
            )
        })
    }

    /// Moves `real_source` to the entry, replacing it as rename(2) does.
    #[instrument(level = "trace", skip_all)]
    fn rename_from(&self, real_source: &Path) -> OpResult {
        let source = c_path(real_source).map_err(|e| e.raw())?;
        check(unsafe {
            libc::renameat(
                libc::AT_FDCWD,
                source.as_ptr(),
                self.dirfd(),
                self.name.as_ptr(),
            )
        })
    }

    /// Removes the entry, if it is not a directory.
    #[instrument(level = "trace", skip_all)]
    fn unlink(&self) -> OpResult {
        check(unsafe { libc::unlinkat(self.dirfd(), self.name.as_ptr(), 0) })
    }

    /// Gives the entry the owner [`owner_for`] says it needs, ignoring
    /// `EPERM`.
    #[instrument(level = "trace", skip_all)]
    fn set_ownership(&self, caller: &Request) -> OpResult {
        let Some((uid, gid)) = owner_for(caller) else {
            return Ok(());
        };
        match check(unsafe {
            libc::fchownat(
                self.dirfd(),
                self.name.as_ptr(),
                uid as libc::uid_t,
                gid as libc::gid_t,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        }) {
            Err(libc::EPERM) => Ok(()),
            other => other,
        }
    }
}

/// A newly created sibling staging file waiting to be renamed over `dest`.
/// Dropping an unplaced `StagedFile` removes the staging file without
/// touching `dest`.
struct StagedFile<'a> {
    dest: &'a NewEntry,
    name: CString,
    real_path: PathBuf,
    file: File,
    placed: bool,
}

impl StagedFile<'_> {
    #[instrument(level = "trace", skip_all)]
    fn place(mut self) -> OpResult {
        check(unsafe {
            libc::renameat(
                self.dest.dirfd(),
                self.name.as_ptr(),
                self.dest.dirfd(),
                self.dest.name.as_ptr(),
            )
        })?;
        self.placed = true;
        Ok(())
    }
}

impl Drop for StagedFile<'_> {
    fn drop(&mut self) {
        if !self.placed {
            unsafe {
                libc::unlinkat(self.dest.dirfd(), self.name.as_ptr(), 0);
            }
        }
    }
}

/// Opens `path` for reading without following a trailing symlink, failing if
/// it is not a regular file (including directories, FIFOs, and symlinks).
#[instrument(level = "trace", skip_all)]
pub(crate) fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let ft = file.metadata()?.file_type();
    if !ft.is_file() {
        let code = if ft.is_dir() {
            libc::EISDIR
        } else {
            libc::EINVAL
        };
        return Err(io::Error::from_raw_os_error(code));
    }
    Ok(file)
}

/// The owner a new entry made for `caller` is given, when it differs from
/// this process's effective uid and gid (those the kernel gives an entry
/// this process creates), as typed-fuse's `set_ownership_fd` decides too.
/// The change is best effort: root can set any owner, anyone else at most
/// a group it belongs to, and `EPERM` is ignored.
fn owner_for(caller: &Request) -> Option<(u32, u32)> {
    let own = unsafe { (libc::geteuid(), libc::getegid()) };
    ((caller.uid, caller.gid) != own).then_some((caller.uid, caller.gid))
}

/// Whether `owner` differs from this process's effective ids, so a file
/// this process creates needs a change to get it.
fn needs_chown(owner: (u32, u32)) -> bool {
    owner != unsafe { (libc::geteuid(), libc::getegid()) }
}

/// The errno of an I/O error, or `EIO` when it has none.
fn io_errno(e: std::io::Error) -> libc::c_int {
    e.raw_os_error().unwrap_or(libc::EIO)
}

/// Stats `name` relative to `dirfd`, without following a trailing symlink.
#[instrument(level = "trace", skip_all)]
fn lstat_at(dirfd: RawFd, name: &CStr) -> Result<libc::stat, libc::c_int> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `name` is a valid C string and `st` is written before use.
    check(unsafe {
        libc::fstatat(
            dirfd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    Ok(unsafe { st.assume_init() })
}

/// The identity of what `name` relative to `dirfd` is, not following a
/// symlink, and its permission bits.
#[instrument(level = "trace", skip_all)]
fn stat_at(dirfd: RawFd, name: &CStr) -> Result<(diriv::DirId, u32), libc::c_int> {
    let st = lstat_at(dirfd, name)?;
    // As `MetadataExt::dev` and `ino` convert them; `st_mode` is a u16 on
    // macOS and FreeBSD, and `st_dev` an i32 on macOS.
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let id_and_mode = (
        (st.st_dev as u64, st.st_ino as u64),
        u32::from(st.st_mode) & 0o7777,
    );
    Ok(id_and_mode)
}

fn last_errno() -> libc::c_int {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

/// The result of a libc call returning 0 on success and -1 with `errno`.
fn check(ret: libc::c_int) -> OpResult {
    if ret == 0 { Ok(()) } else { Err(last_errno()) }
}

/// Sets the mode of `path` itself, never of a symlink's target: an `lchmod`
/// (bsdtar sends one for every symlink it extracts) must not follow a backing
/// link, whose target is ciphertext or, in reverse mode, a plaintext file.
/// Linux can't give a symlink a mode, so it gets `EOPNOTSUPP` there, as
/// `fchmodat(AT_SYMLINK_NOFOLLOW)` returns.
#[instrument(level = "trace", skip_all)]
pub(crate) fn chmod_nofollow(path: &Path, mode: u32) -> OpResult {
    let c_path = c_path(path).map_err(|e| e.raw())?;
    #[cfg(target_os = "linux")]
    {
        let meta = fs::symlink_metadata(path).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        if meta.file_type().is_symlink() {
            return Err(libc::EOPNOTSUPP);
        }
        check(unsafe { libc::chmod(c_path.as_ptr(), mode as libc::mode_t) })
    }
    #[cfg(not(target_os = "linux"))]
    check(unsafe {
        libc::fchmodat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            mode as libc::mode_t,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })
}

/// Opens a backing directory to pin it for `*at` calls. Asks only for search
/// access where the platform allows, so a directory without read permission
/// can still be written into.
#[instrument(level = "trace", skip_all)]
fn open_dir(dir: &Path) -> Result<File, libc::c_int> {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    const PIN: libc::c_int = libc::O_PATH;
    #[cfg(target_os = "macos")]
    const PIN: libc::c_int = libc::O_SEARCH;
    #[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")))]
    const PIN: libc::c_int = libc::O_RDONLY;

    let c_dir = c_path(dir).map_err(|e| e.raw())?;
    let flags = libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mut fd = unsafe { libc::open(c_dir.as_ptr(), flags | PIN) };
    // Kernels older than the search-only flag reject it.
    if fd < 0 && PIN != libc::O_RDONLY && last_errno() == libc::EINVAL {
        fd = unsafe { libc::open(c_dir.as_ptr(), flags | libc::O_RDONLY) };
    }
    if fd < 0 {
        return Err(last_errno());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// The main FUSE filesystem implementation.
///
/// Handles mapping of FUSE operations to the underlying encrypted directory.
/// Stores file handles and the cipher instance.
pub struct EncFs {
    pub root: PathBuf,
    pub cipher: Box<dyn Cipher>,
    pub config: crate::config::EncfsConfig,
    /// Reject all mutating operations with EROFS. Enforced at the filesystem
    /// layer as well as at mount level as defense in depth.
    read_only: bool,
    /// Per-backing-inode state serializing read-modify-write I/O.
    file_states: FileStates,
    /// Optional inactivity lock gating data access (on-demand mode).
    idle_lock: Option<IdleLock>,
    /// Where the filesystem is mounted, when known, for `info` requests.
    mount_point: Option<PathBuf>,
    /// Derived directory IVs (directory IV mode only). Trusted without
    /// rereading: while mounted, every change to the backing directory comes
    /// through this filesystem, which updates the cache as it makes them.
    diriv_cache: DirIvCache,
    /// Orders directory lifecycle against sidecar reads (directory IV mode).
    /// Held for write by rmdir and directory rename, which remove or move
    /// sidecars and update the cache to match, and by mkdir only where the
    /// platform can't rename without replacing (see
    /// [`EncFs::place_staged_locked`]); and for read while reading a sidecar
    /// into the cache on a miss, so a miss can't cache a path a rename just
    /// vacated. A new directory gets its name only once its sidecar is
    /// complete, so lookups never observe it without one.
    /// Never held while resolving a path: the lock is not reentrant.
    ///
    /// The lock does not keep a directory in place while an operation uses
    /// its IVs. Operations that write IV-dependent names or attributes bind
    /// those IVs to the directory itself instead: entry creation through a
    /// pinned parent ([`EncFs::new_entry`]), mkdir included; and directory
    /// rename by encrypting the new name under the write lock it takes.
    sidecar_lock: RwLock<()>,
    /// Serializes creating xattr IV seeds on FreeBSD, which only emulates
    /// `XATTR_CREATE` with a check before the write: two first writers could
    /// each store a seed, and one would key its attribute under a lost one.
    /// Elsewhere `XATTR_CREATE` is atomic and creation needs no lock.
    #[cfg(target_os = "freebsd")]
    xattr_seed_lock: Mutex<()>,
    /// Staging names (see [`diriv::staging_name`]) of the directories mkdir
    /// is building, which rmdir must not take for a crash's leftovers.
    staging: Mutex<HashSet<OsString>>,
    /// Runs once at the point where an entry's name has been derived but not
    /// yet created, so tests can replace the parent directory there.
    #[cfg(test)]
    race_hook: Mutex<Option<RaceHook>>,
    /// Runs once in rename, after the source's type has been read but before
    /// the rename acts on it, so tests can replace the source there.
    #[cfg(test)]
    rename_race_hook: Mutex<Option<RaceHook>>,
}

#[cfg(test)]
type RaceHook = Box<dyn FnOnce(&EncFs) + Send>;

impl EncFs {
    pub fn new(root: PathBuf, cipher: Box<dyn Cipher>, config: crate::config::EncfsConfig) -> Self {
        Self {
            root,
            cipher,
            config,
            read_only: false,
            file_states: FileStates::default(),
            idle_lock: None,
            mount_point: None,
            diriv_cache: DirIvCache::default(),
            sidecar_lock: RwLock::new(()),
            #[cfg(target_os = "freebsd")]
            xattr_seed_lock: Mutex::new(()),
            staging: Mutex::new(HashSet::new()),
            #[cfg(test)]
            race_hook: Mutex::new(None),
            #[cfg(test)]
            rename_race_hook: Mutex::new(None),
        }
    }

    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Require re-authentication for data access after a period of
    /// inactivity. See [`IdleLock`] for which operations it gates.
    pub fn with_idle_lock(mut self, idle_lock: IdleLock) -> Self {
        self.idle_lock = Some(idle_lock);
        self
    }

    /// Record where the filesystem is mounted, which `info` requests report.
    pub fn with_mount_point(mut self, mount_point: PathBuf) -> Self {
        self.mount_point = Some(mount_point);
        self
    }

    #[instrument(level = "trace", skip_all)]
    fn ensure_writable(&self) -> OpResult {
        if self.read_only {
            Err(libc::EROFS)
        } else {
            Ok(())
        }
    }

    /// Encrypts a plaintext path (from FUSE request) to an encrypted path (on disk).
    ///
    /// This walks the path component by component, encrypting each filename
    /// under the IV for names in its parent directory (see [`EncFs::names_iv`]):
    /// the parent's path IV with IV chaining (standard), 0 without, or the
    /// parent's sidecar IV in directory IV mode.
    /// Returns the full encrypted path and the path IV of the final component
    /// (its entry IV in directory IV mode; 0 for the root).
    #[instrument(level = "trace", skip_all)]
    pub fn encrypt_path(&self, path: &Path) -> Result<(PathBuf, u64), libc::c_int> {
        let mut encrypted_path = PathBuf::new();
        let mut iv = 0u64;
        for component in path.components() {
            match component {
                std::path::Component::RootDir => {}
                std::path::Component::CurDir => {}
                std::path::Component::Normal(name) => {
                    let name_bytes = name.as_bytes();
                    let names_iv = if self.config.directory_iv {
                        self.dir_ivs(&self.root.join(&encrypted_path))?.name_iv
                    } else {
                        iv
                    };
                    let (encrypted_name, new_iv) = self
                        .cipher
                        .encrypt_filename(name_bytes, names_iv)
                        .map_err(|e| {
                            error!("Encrypt filename failed: {}", e);
                            libc::EIO
                        })?;
                    encrypted_path.push(encrypted_name);
                    iv = diriv::child_path_iv(&self.config, new_iv);
                }
                _ => return Err(libc::EINVAL),
            }
        }
        Ok((self.root.join(encrypted_path), iv))
    }

    /// Decrypts a full path from the encrypted root.
    /// Used primarily for testing/verification and potential future features
    /// (e.g. reverse mode or tools), as the FUSE filesystem mostly maps
    /// plaintext requests to encrypted paths via `encrypt_path`.
    #[instrument(level = "trace", skip_all)]
    pub fn decrypt_path(&self, encrypted_path: &Path) -> Result<(PathBuf, u64), libc::c_int> {
        let mut decrypted_path = PathBuf::new();
        let mut backing_dir = self.root.clone();
        let mut iv = 0u64;
        for component in encrypted_path.components() {
            match component {
                std::path::Component::RootDir => {}
                std::path::Component::Normal(name) => {
                    let name_str = name.to_str().ok_or(libc::EILSEQ)?;
                    let names_iv = self.names_iv(&backing_dir, iv)?;
                    let (decrypted_name_bytes, new_iv) = self
                        .cipher
                        .decrypt_entry_name(name_str, names_iv)
                        .map_err(|e| {
                            error!("Failed to decrypt filename {}: {}", name_str, e);
                            libc::EIO
                        })?;
                    decrypted_path.push(OsStr::from_bytes(&decrypted_name_bytes));
                    backing_dir.push(name);
                    iv = diriv::child_path_iv(&self.config, new_iv);
                }
                _ => return Err(libc::EINVAL),
            }
        }
        Ok((decrypted_path, iv))
    }

    /// The IVs of a backing directory's sidecar (directory IV mode), from the
    /// cache when its sidecar is unchanged.
    #[instrument(level = "trace", skip_all)]
    fn dir_ivs(&self, backing_dir: &Path) -> Result<DirIvs, libc::c_int> {
        if let Some(cached) = self.diriv_cache.get(backing_dir) {
            return Ok(cached.ivs);
        }
        let _guard = self.sidecar_read_lock();
        Ok(self.dir_ivs_locked(backing_dir)?.ivs)
    }

    /// As [`EncFs::dir_ivs`], with the directory's identity, for callers
    /// already holding the sidecar lock (for read or write).
    #[instrument(level = "trace", skip_all)]
    fn dir_ivs_locked(&self, backing_dir: &Path) -> Result<CachedDir, libc::c_int> {
        if let Some(cached) = self.diriv_cache.get(backing_dir) {
            return Ok(cached);
        }
        self.diriv_cache
            .load(self.cipher.as_ref(), backing_dir)
            .map_err(|e| {
                if e.is_damaged() {
                    error!(
                        "Directory {:?} is unreadable: {}",
                        self.backing_name(backing_dir),
                        e
                    );
                } else {
                    debug!(
                        "No directory IVs for {:?}: {}",
                        self.backing_name(backing_dir),
                        e
                    );
                }
                e.errno()
            })
    }

    /// The IVs of `dir`, a directory opened at `backing_dir`.
    ///
    /// Fails with `ENOENT` if they are cached for a different directory than
    /// `dir`: another directory has replaced it at that path since it was
    /// opened (or the replacement is mid-way), so names encrypted for one
    /// would be unreadable in the other. The entry is dropped so that a retry
    /// reloads it.
    #[instrument(level = "trace", skip_all)]
    fn pinned_dir_ivs(&self, backing_dir: &Path, dir: &File) -> Result<DirIvs, libc::c_int> {
        let meta = dir
            .metadata()
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        let id = (meta.dev(), meta.ino());
        let cached = match self.diriv_cache.get(backing_dir) {
            Some(cached) => cached,
            None => {
                let _guard = self.sidecar_read_lock();
                self.dir_ivs_locked(backing_dir)?
            }
        };
        if cached.id != id {
            debug!(
                "Directory {:?} was replaced while in use",
                self.backing_name(backing_dir)
            );
            self.diriv_cache.forget_if(backing_dir, cached.id);
            return Err(libc::ENOENT);
        }
        Ok(cached.ivs)
    }

    /// Resolves the plaintext path of an entry about to be created, or
    /// renamed into place. In directory IV mode the parent is opened first
    /// and its name IV bound to it, so the entry can only be created in the
    /// directory its name was encrypted for. See [`NewEntry`].
    #[instrument(level = "trace", skip_all)]
    fn new_entry(&self, path: &Path) -> Result<NewEntry, libc::c_int> {
        if !self.config.directory_iv {
            let (real_path, iv) = self.encrypt_path(path)?;
            return NewEntry::from_path(real_path, iv);
        }
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(libc::EINVAL);
        };
        let (real_parent, _) = self.encrypt_path(parent)?;
        let dir = open_dir(&real_parent)?;
        let ivs = self.pinned_dir_ivs(&real_parent, &dir)?;
        let (encrypted_name, next_iv) = self
            .cipher
            .encrypt_filename(name.as_bytes(), ivs.name_iv)
            .map_err(|e| {
                error!("Encrypt filename failed: {}", e);
                libc::EIO
            })?;

        #[cfg(test)]
        {
            let hook = self
                .race_hook
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take();
            if let Some(hook) = hook {
                hook(self);
            }
        }

        let real_path = real_parent.join(&encrypted_name);
        let name = c_path(Path::new(&encrypted_name)).map_err(|e| e.raw())?;
        Ok(NewEntry {
            real_path,
            iv: diriv::child_path_iv(&self.config, next_iv),
            dir: Some(dir),
            name,
        })
    }

    /// The backing path of `name` inside the backing directory `real_parent`
    /// (directory IV mode). The caller holds the sidecar write lock, which
    /// keeps `real_parent` that directory until the lock is released.
    #[instrument(level = "trace", skip_all)]
    fn encrypt_name_in(&self, real_parent: &Path, name: &OsStr) -> Result<PathBuf, libc::c_int> {
        let cached = self.dir_ivs_locked(real_parent)?;
        let (encrypted_name, _) = self
            .cipher
            .encrypt_filename(name.as_bytes(), cached.ivs.name_iv)
            .map_err(|e| {
                error!("Encrypt filename failed: {}", e);
                libc::EIO
            })?;
        Ok(real_parent.join(encrypted_name))
    }

    /// The IV for the names inside `backing_dir`, whose own path IV is
    /// `path_iv`. See [`diriv::names_iv`]; this is the cached form.
    #[instrument(level = "trace", skip_all)]
    fn names_iv(&self, backing_dir: &Path, path_iv: u64) -> Result<u64, libc::c_int> {
        if self.config.directory_iv {
            Ok(self.dir_ivs(backing_dir)?.name_iv)
        } else {
            Ok(path_iv)
        }
    }

    fn sidecar_read_lock(&self) -> RwLockReadGuard<'_, ()> {
        self.sidecar_lock.read().unwrap_or_else(|p| p.into_inner())
    }

    fn sidecar_write_lock(&self) -> RwLockWriteGuard<'_, ()> {
        self.sidecar_lock.write().unwrap_or_else(|p| p.into_inner())
    }

    fn rename_internal(
        &self,
        parent: &Path,
        name: &OsStr,
        newparent: &Path,
        newname: &OsStr,
    ) -> OpResult {
        self.ensure_writable()?;
        let source = parent.join(name);
        let dest = newparent.join(newname);

        let (real_source, source_iv) = self.encrypt_path(&source)?;
        self.record_backing("path", &real_source);

        if self.config.directory_iv {
            let meta = fs::symlink_metadata(&real_source)
                .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;

            #[cfg(test)]
            {
                let hook = self
                    .rename_race_hook
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take();
                if let Some(hook) = hook {
                    hook(self);
                }
            }

            return self.rename_with_directory_ivs(
                &real_source,
                source_iv,
                newparent,
                newname,
                &meta,
            );
        }

        let (real_dest, dest_iv) = self.encrypt_path(&dest)?;
        self.record_backing("new_path", &real_dest);

        let meta = fs::symlink_metadata(&real_source)
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;

        let recrypt = self.recrypt();
        if meta.is_file() && recrypt.depends_on_path(&meta) {
            let dest_entry = NewEntry::from_path(real_dest, dest_iv)?;
            return self.rename_file_by_copy(&real_source, source_iv, &dest_entry, &meta);
        }
        if meta.is_dir() && recrypt.depends_on_path(&meta) {
            if real_source == real_dest {
                return Ok(());
            }
            // What rename(2) would refuse, refused before copying: the
            // cleanup after a failed copy removes the destination.
            if let Ok(dest_meta) = fs::symlink_metadata(&real_dest) {
                if !dest_meta.is_dir() {
                    return Err(libc::ENOTDIR);
                }
                let mut entries = fs::read_dir(&real_dest).map_err(io_errno)?;
                if entries.next().is_some() {
                    return Err(libc::ENOTEMPTY);
                }
            }
            let mut hooks = RenameHooks {
                fs: self,
                copied: Vec::new(),
            };
            let copied = recrypt.copy_tree(
                &real_source,
                source_iv,
                &real_dest,
                dest_iv,
                &meta,
                &mut hooks,
            );
            if let Err(e) = copied {
                error!(
                    "rename: copying {:?} failed: {:#}",
                    self.backing_name(&real_source),
                    e
                );
                // Best-effort cleanup on failure
                let _ = recrypt::remove_entry(&real_dest);
                return Err(recrypt::errno(&e));
            }

            recrypt::remove_entry(&real_source).map_err(io_errno)?;
            self.forget_removed_inodes(&hooks.copied);
            return Ok(());
        }

        // V7 symlink targets are encrypted using a path-derived IV (see `symlink`/`readlink`).
        // If the symlink name changes while `chained_name_iv` is enabled, the IV used to
        // decrypt/encrypt the symlink target changes. A plain `rename` would therefore
        // break `readlink`. Rewrite the symlink target under the destination IV.
        // Legacy targets don't depend on the link's path, so a plain rename works.
        // External IV chaining only affects file headers, which symlinks lack.
        if meta.is_symlink() && self.config.symlink_target_depends_on_path() {
            if real_source == real_dest {
                return Ok(());
            }
            let dest_entry = NewEntry::from_path(real_dest, dest_iv)?;
            self.recreate_symlink(&real_source, &dest_entry, source_iv, &meta)?;

            // Remove source symlink.
            fs::remove_file(&real_source).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
            self.forget_removed_inodes(&[removed_inode(&meta)]);

            return Ok(());
        }

        fs::rename(real_source, real_dest).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))
    }

    /// Re-creates the symlink at `real_source` as `dest`, with its target
    /// re-encrypted from the source path IV to the destination's and its
    /// encrypted xattrs carried over. Replaces any existing destination, as
    /// rename(2) would. The source is left in place.
    #[instrument(level = "trace", skip_all)]
    fn recreate_symlink(
        &self,
        real_source: &Path,
        dest: &NewEntry,
        source_iv: u64,
        meta: &fs::Metadata,
    ) -> OpResult {
        let target =
            fs::read_link(real_source).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        let enc_target = self
            .recrypt()
            .symlink_target(target.as_os_str().as_bytes(), source_iv, dest.iv)
            .map_err(|e| {
                error!("Failed to re-encrypt symlink target during rename: {:#}", e);
                libc::EIO
            })?;

        // Best-effort remove existing destination (rename(2) would replace).
        match dest.unlink() {
            Ok(()) | Err(libc::ENOENT) => {}
            Err(e) => return Err(e),
        }

        dest.symlink(OsStr::from_bytes(&enc_target))?;
        if let Err(e) = self.copy_entry_metadata(real_source, &dest.real_path, meta) {
            let _ = dest.unlink();
            return Err(e);
        }
        Ok(())
    }

    /// Fails with `ENOENT` unless `path` still names the inode `expected` was
    /// read from, i.e. nothing has replaced it since.
    #[instrument(level = "trace", skip_all)]
    fn check_unchanged(&self, path: &Path, expected: &fs::Metadata) -> OpResult {
        let meta = fs::symlink_metadata(path).map_err(io_errno)?;
        if (meta.dev(), meta.ino()) != (expected.dev(), expected.ino()) {
            debug!("{:?} was replaced during rename", self.backing_name(path));
            return Err(libc::ENOENT);
        }
        Ok(())
    }

    /// Rename in directory IV mode. Nothing below a directory depends on its
    /// name or location, so a directory moves with one rename(2). Entries
    /// whose own IVs derive from their entry IV are moved as in chained mode.
    /// Encrypted xattrs are keyed by a seed on the inode, so a rename(2)
    /// leaves them valid and the copying paths carry them over.
    fn rename_with_directory_ivs(
        &self,
        real_source: &Path,
        source_iv: u64,
        newparent: &Path,
        newname: &OsStr,
        meta: &fs::Metadata,
    ) -> OpResult {
        if meta.is_dir() {
            let (real_parent, _) = self.encrypt_path(newparent)?;
            return self.rename_directory_with_sidecar(real_source, &real_parent, newname, meta);
        }

        let dest = self.new_entry(&newparent.join(newname))?;
        self.record_backing("new_path", &dest.real_path);

        if meta.is_file() && self.config.file_contents_depend_on_path() {
            return self.rename_file_by_copy(real_source, source_iv, &dest, meta);
        }

        if meta.is_symlink() && self.config.symlink_target_depends_on_path() {
            if let Ok(st) = dest.lstat() {
                #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
                let dest_key = (st.st_dev as u64, st.st_ino as u64);
                if dest_key == (meta.dev(), meta.ino()) {
                    return Ok(());
                }
            }
            self.recreate_symlink(real_source, &dest, source_iv, meta)?;
            fs::remove_file(real_source).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
            self.forget_removed_inodes(&[removed_inode(meta)]);
            return Ok(());
        }

        // `meta` was read without a lock, and a directory may have taken the
        // source's place since. Moving one here would leave its IVs cached
        // under the old path, so the rename happens under the write lock,
        // and only if the source is still the entry that was checked.
        let _guard = self.sidecar_write_lock();
        self.check_unchanged(real_source, meta)?;
        dest.rename_from(real_source)
    }

    /// Directory rename in directory IV mode: a single rename(2). Replacing
    /// an existing directory requires it to be empty but for its sidecar,
    /// which is removed first (so rename(2) sees an empty directory) and put
    /// back if the rename fails.
    fn rename_directory_with_sidecar(
        &self,
        real_source: &Path,
        real_dest_parent: &Path,
        newname: &OsStr,
        source_meta: &fs::Metadata,
    ) -> OpResult {
        // Held across the rename and the cache update, so a concurrent cache
        // miss can't re-insert the old path in between. The new name is
        // encrypted under it too, so the destination's parent can't be
        // replaced between choosing the name and moving into it.
        let _guard = self.sidecar_write_lock();
        // The caller chose this path from a type read without the lock, and
        // the source may have been replaced since (rmdir, then create). A
        // file or symlink moved by a bare rename(2) would keep a header or
        // target encrypted for its old entry IV, so only the directory that
        // was checked is moved.
        self.check_unchanged(real_source, source_meta)?;
        let real_dest = &self.encrypt_name_in(real_dest_parent, newname)?;
        self.record_backing("new_path", real_dest);
        let removed = match fs::symlink_metadata(real_dest) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(io_errno(e)),
            Ok(dest_meta) if !dest_meta.is_dir() => return Err(libc::ENOTDIR),
            Ok(dest_meta)
                if (dest_meta.dev(), dest_meta.ino()) == (source_meta.dev(), source_meta.ino()) =>
            {
                // Renaming a directory onto itself does nothing.
                return Ok(());
            }
            Ok(_) => Some(self.remove_sidecar_of_empty_dir(real_dest)?),
        };
        match fs::rename(real_source, real_dest) {
            Ok(()) => {
                self.diriv_cache.rename_tree(real_source, real_dest);
                Ok(())
            }
            Err(e) => {
                if let Some(removed) = removed {
                    self.restore_sidecar(removed, real_dest);
                }
                Err(io_errno(e))
            }
        }
    }

    /// [`RemovedSidecar::restore`] for `dir`, logging a failure.
    #[instrument(level = "trace", skip_all)]
    fn restore_sidecar(&self, removed: RemovedSidecar, dir: &Path) {
        if let Err(e) = removed.restore(dir) {
            error!(
                "Failed to restore {} in {:?}: {}",
                diriv::SIDECAR_NAME,
                self.backing_name(dir),
                e
            );
        }
    }

    /// Removes the sidecar of `dir`, which must hold nothing else, so the
    /// directory can be removed or replaced. Caller holds the sidecar write
    /// lock. Returns what is needed to put it back if that then fails.
    ///
    /// Directories a crashed mkdir left under a staging name (see
    /// [`diriv::staging_name`]) don't count, and are removed with it.
    #[instrument(level = "trace", skip_all)]
    fn remove_sidecar_of_empty_dir(&self, dir: &Path) -> Result<RemovedSidecar, libc::c_int> {
        let mut staged = Vec::new();
        {
            let building = self.staging.lock().unwrap_or_else(|p| p.into_inner());
            for entry in entries_besides_sidecar(dir).map_err(io_errno)? {
                let entry = entry.map_err(io_errno)?;
                let name = entry.file_name();
                let left_over = diriv::is_staging_name(&name)
                    && entry.file_type().map_err(io_errno)?.is_dir()
                    && !building.contains(&name);
                if !left_over {
                    return Err(libc::ENOTEMPTY);
                }
                staged.push(entry.path());
            }
        }

        let sidecar = diriv::sidecar_path(dir);
        let (bytes, owner) = match diriv::read_sidecar(dir) {
            Ok(bytes) => {
                let owner = fs::symlink_metadata(&sidecar)
                    .ok()
                    .map(|m| (m.uid(), m.gid()));
                (Some(bytes), owner)
            }
            // An empty directory without a sidecar is what a crash
            // between the two steps of rmdir leaves behind.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None),
            Err(e) => {
                error!(
                    "Cannot remove {:?}: damaged {}: {}",
                    self.backing_name(dir),
                    diriv::SIDECAR_NAME,
                    e
                );
                return Err(libc::EIO);
            }
        };

        // Unlinking needs write and search access to the directory itself,
        // which a read-only directory denies even though removing it doesn't.
        let original_mode = grant_dir_access(dir, libc::W_OK | libc::X_OK)?;
        for path in &staged {
            match remove_staged(path) {
                Ok(true) => warn!(
                    "Removed {:?}, left by an interrupted mkdir",
                    self.backing_name(path)
                ),
                Ok(false) => {
                    warn!(
                        "Keeping {:?}: left by an interrupted mkdir, but not empty",
                        self.backing_name(path)
                    );
                    restore_dir_mode(dir, original_mode);
                    return Err(libc::ENOTEMPTY);
                }
                Err(e) => {
                    restore_dir_mode(dir, original_mode);
                    return Err(e);
                }
            }
        }
        let removed = RemovedSidecar {
            bytes,
            owner,
            original_mode,
        };
        if removed.bytes.is_some()
            && let Err(e) = fs::remove_file(&sidecar)
        {
            restore_dir_mode(dir, original_mode);
            return Err(io_errno(e));
        }
        Ok(removed)
    }

    /// Detaches the states of inodes a rename copied and then removed. The
    /// renamed entry's node keeps the source's state (its cached xattr IV is
    /// still right: the copy carried the seed), but the source inode is gone
    /// and the backing filesystem may give its number to a new inode, which
    /// must not share that state. A file with other hard links still exists
    /// under them and keeps its entry.
    #[instrument(level = "trace", skip_all)]
    fn forget_removed_inodes(&self, inodes: &[RemovedInode]) {
        for inode in inodes {
            if inode.is_dir || inode.nlink <= 1 {
                self.file_states.detach(inode.key);
            }
        }
    }

    fn recrypt(&self) -> Recrypt<'_> {
        Recrypt::new(&self.root, &self.config, self.cipher.as_ref())
    }

    /// Moves the file `real_source` (path IV `source_iv`, metadata `meta`) to
    /// `dest` by copying and re-encrypting it into a freshly created file,
    /// leaving `dest` untouched on any failure and never following a symlink
    /// at either end.
    #[instrument(level = "trace", skip_all)]
    fn rename_file_by_copy(
        &self,
        real_source: &Path,
        source_iv: u64,
        dest: &NewEntry,
        meta: &fs::Metadata,
    ) -> OpResult {
        let replaced = match dest.lstat() {
            Ok(st) => {
                #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
                let dest_key = (st.st_dev as u64, st.st_ino as u64);
                if dest_key == (meta.dev(), meta.ino()) {
                    // POSIX rename of hard links to the same inode is a no-op.
                    return Ok(());
                }
                #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
                if (st.st_mode as libc::mode_t & libc::S_IFMT) == libc::S_IFDIR {
                    return Err(libc::EISDIR);
                }
                #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
                Some(RemovedInode {
                    key: dest_key,
                    is_dir: false,
                    nlink: st.st_nlink as u64,
                })
            }
            Err(libc::ENOENT) => None,
            Err(e) => return Err(e),
        };

        // On a writable reverse mount (`encfsr --write`, which rejects both
        // `unique_iv` and `directory_iv`), ciphertext is validated on fsync
        // against the destination filename's IV and non-ciphertext staging names
        // are rejected with ENOENT.
        let may_be_reverse_backing = !self.config.unique_iv && !self.config.directory_iv;
        match dest.stage_file() {
            Ok(staged) => {
                self.populate_copied_file(
                    real_source,
                    source_iv,
                    &staged.file,
                    &staged.real_path,
                    dest.iv,
                    meta,
                )?;
                self.detach_file_state(&staged.file);
                staged.place()?;
            }
            Err(libc::ENOENT) if may_be_reverse_backing => {
                match dest.unlink() {
                    Ok(()) | Err(libc::ENOENT) => {}
                    Err(e) => return Err(e),
                }
                let dst_f = dest.open(libc::O_RDWR | libc::O_CREAT | libc::O_EXCL, 0o600)?;
                if let Err(e) = self.populate_copied_file(
                    real_source,
                    source_iv,
                    &dst_f,
                    &dest.real_path,
                    dest.iv,
                    meta,
                ) {
                    drop(dst_f);
                    let _ = dest.unlink();
                    return Err(e);
                }
                self.detach_file_state(&dst_f);
            }
            Err(e) => return Err(e),
        }

        fs::remove_file(real_source).map_err(io_errno)?;
        if let Some(replaced) = replaced {
            self.forget_removed_inodes(&[removed_inode(meta), replaced]);
        } else {
            self.forget_removed_inodes(&[removed_inode(meta)]);
        }
        Ok(())
    }

    /// Writes the re-encrypted contents, extended attributes, ownership, mode,
    /// and timestamps of `real_src` onto the freshly created exclusive file
    /// `dst_f` at `dst_path`.
    #[instrument(level = "trace", skip_all)]
    fn populate_copied_file(
        &self,
        real_src: &Path,
        src_iv: u64,
        dst_f: &File,
        dst_path: &Path,
        dst_iv: u64,
        meta: &fs::Metadata,
    ) -> OpResult {
        self.copy_file_contents_locked(real_src, src_iv, dst_f, dst_iv)
            .map_err(|e| {
                error!(
                    "rename: copying {:?} failed: {:#}",
                    self.backing_name(real_src),
                    e
                );
                recrypt::errno(&e)
            })?;
        copy_backing_xattrs(&self.config, real_src, dst_path)?;
        if needs_chown((meta.uid(), meta.gid())) {
            let _ = std::os::unix::fs::fchown(dst_f, Some(meta.uid()), Some(meta.gid()));
        }
        passthrough::chmod_fd(dst_f.as_raw_fd(), meta.mode() & 0o7777).map_err(|e| e.raw())?;
        let _ = passthrough::utimens_fd(
            dst_f.as_raw_fd(),
            meta.accessed().ok(),
            meta.modified().ok(),
        );
        Ok(())
    }

    /// Detaches any cached state for `file`'s `(dev, ino)` so an inode number
    /// reused from a recently unlinked file starts fresh.
    #[instrument(level = "trace", skip_all)]
    fn detach_file_state(&self, file: &File) {
        if let Ok(meta) = file.metadata() {
            self.file_states.detach((meta.dev(), meta.ino()));
        }
    }

    /// Gives `real_dst`, a copy of `real_src` that a rename just made, the
    /// source's attributes, mode and times ([`recrypt::copy_metadata`]),
    /// and drops any xattr IV cached for its inode (see
    /// [`EncFs::forget_xattr_iv_of`]).
    #[instrument(level = "trace", skip_all)]
    fn copy_entry_metadata(
        &self,
        real_src: &Path,
        real_dst: &Path,
        meta: &fs::Metadata,
    ) -> OpResult {
        recrypt::copy_metadata(&self.config, real_src, real_dst, meta)
            .map_err(|e| recrypt::errno(&e))?;
        self.forget_xattr_iv_of(real_dst);
        Ok(())
    }

    /// Writes the contents of `real_src` (path IV `src_iv`) into the freshly
    /// created exclusive file `dst_f`, re-encrypted for `dst_iv`, and writes
    /// them back ([`diriv::write_back`]), so a failure here — including one
    /// a writable reverse view reports when it validates the data — leaves
    /// the source the only good copy.
    #[instrument(level = "trace", skip_all)]
    fn copy_file_contents_locked(
        &self,
        real_src: &Path,
        src_iv: u64,
        dst_f: &File,
        dst_iv: u64,
    ) -> anyhow::Result<()> {
        let src_f = open_regular_nofollow(real_src)?;

        // Hold the source's read lock across the copy so a concurrent write or
        // truncate on the source doesn't leave a torn destination block. The
        // destination is a newly created exclusive inode with no other handles.
        let src_state = self.file_states.get(&src_f).map_err(recrypt::from_errno)?;
        let _src_guard = src_state.read();

        self.recrypt()
            .copy_file_contents(&src_f, src_iv, dst_f, dst_iv)?;
        diriv::write_back(dst_f).context("writing back the copy")?;
        Ok(())
    }
}

/// What forward-mode rename adds around a [`Recrypt::copy_tree`]: file
/// copies under the per-inode locks, syncs that write back without
/// flushing the drive, the source inodes to forget once removed, and IVs
/// cached for new inodes dropped.
struct RenameHooks<'a> {
    fs: &'a EncFs,
    copied: Vec<RemovedInode>,
}

impl recrypt::Hooks for RenameHooks<'_> {
    #[instrument(level = "trace", skip_all)]
    fn copy_file(
        &mut self,
        _r: &Recrypt<'_>,
        src: &Path,
        src_iv: u64,
        dst: &Path,
        dst_iv: u64,
    ) -> anyhow::Result<()> {
        let dst_f = recrypt::create_file(dst)?;
        self.fs
            .copy_file_contents_locked(src, src_iv, &dst_f, dst_iv)?;
        self.fs.detach_file_state(&dst_f);
        Ok(())
    }

    #[instrument(level = "trace", skip_all)]
    fn sync(&mut self, file: &File) -> anyhow::Result<()> {
        diriv::write_back(file).context("writing back the copy")?;
        Ok(())
    }

    #[instrument(level = "trace", skip_all)]
    fn finished(&mut self, meta: &fs::Metadata, dst: &Path) {
        self.copied.push(removed_inode(meta));
        self.fs.forget_xattr_iv_of(dst);
    }

    fn warning(&mut self, path: &Path, error: &anyhow::Error) {
        warn!("rename: {:?}: {:#}", self.fs.backing_name(path), error);
    }
}

/// Makes the stored `user.encfs.*` attributes of `real_dst`, and those under
/// the volume's plaintext prefixes, match `real_src`'s, IV seed first: the
/// [`copy_backing_xattrs`] case where the volume encrypts attributes.
#[instrument(level = "trace", skip_all)]
fn copy_stored_xattrs(
    config: &crate::config::EncfsConfig,
    real_src: &Path,
    real_dst: &Path,
) -> Result<(), libc::c_int> {
    sync_xattrs(
        real_src,
        real_dst,
        |n| n.starts_with(xattr_name::PREFIX.as_bytes()) || config.is_plaintext_xattr(n),
        |_| false,
    )
}

/// Makes the extended attributes of the backing entry `real_dst` that a
/// mount shows match `real_src`'s, for a rename that copies: the stored
/// encrypted ones, seed first, where the volume encrypts them, otherwise
/// every attribute, since they pass through as they are. The bytes carry
/// over unchanged, so they still decrypt under the copied seed. Names
/// `real_dst` has that the source lacks are removed, and values it already
/// holds, as after a copy that cloned attributes (`fs::copy` on macOS),
/// aren't rewritten. Everything is read from the source before the
/// destination changes, which must be writable by its owner if anything
/// needs writing. System names (outside the `user.` namespace where the
/// platform has one, `com.apple.*` on macOS) are copied when the backing
/// filesystem allows it and passed over otherwise. Works on backing paths
/// alone; a mount must also drop any IV it cached for `real_dst`'s inode
/// (`EncFs::forget_xattr_iv_of`).
#[instrument(level = "trace", skip_all)]
pub fn copy_backing_xattrs(
    config: &crate::config::EncfsConfig,
    real_src: &Path,
    real_dst: &Path,
) -> Result<(), libc::c_int> {
    if config.encrypts_xattrs() {
        return copy_stored_xattrs(config, real_src, real_dst);
    }
    sync_xattrs(
        real_src,
        real_dst,
        |_| true,
        |n| {
            if cfg!(target_os = "macos") {
                n.starts_with(b"com.apple.")
            } else {
                !n.starts_with(b"user.")
            }
        },
    )
}

/// Makes the attributes of `real_dst` named by `keep` match `real_src`'s,
/// IV seed first. A name `optional` accepts that can't be written or
/// removed is passed over.
#[instrument(level = "trace", skip_all)]
fn sync_xattrs(
    real_src: &Path,
    real_dst: &Path,
    keep: impl Fn(&[u8]) -> bool,
    optional: impl Fn(&[u8]) -> bool,
) -> Result<(), libc::c_int> {
    let c_src = c_path(real_src).map_err(|e| e.raw())?;
    let c_dst = c_path(real_dst).map_err(|e| e.raw())?;
    let kept = |path: &CStr| -> Result<Vec<CString>, libc::c_int> {
        match passthrough::listxattr_names_nofollow(path) {
            Ok(names) => Ok(names
                .into_iter()
                .filter(|n| keep(n))
                .filter_map(|n| CString::new(n).ok())
                .collect()),
            // No xattr support on the backing filesystem: nothing to carry.
            Err(e) if e.raw() == libc::ENOTSUP => Ok(Vec::new()),
            Err(e) => Err(e.raw()),
        }
    };
    // Leaf names only: nothing here knows the volume root.
    let (src_name, dst_name) = (
        real_src.file_name().unwrap_or_default(),
        real_dst.file_name().unwrap_or_default(),
    );
    let skip = |name: &CStr, e: Errno| -> Result<(), libc::c_int> {
        if optional(name.to_bytes()) {
            debug!(
                "Not carrying xattr {:?} from {:?} to {:?}: {}",
                name, src_name, dst_name, e
            );
            Ok(())
        } else {
            warn!(
                "Failed to carry xattr {:?} from {:?} to {:?}: {}",
                name, src_name, dst_name, e
            );
            Err(e.raw())
        }
    };

    let mut source = Vec::new();
    for name in kept(&c_src)? {
        match read_stored_xattr(&c_src, &name) {
            Ok(value) => source.push((name, value)),
            Err(e) => skip(&name, e)?,
        }
    }
    // The seed first, so the destination's attributes are never left
    // without the seed that keys them by a failure in between.
    source.sort_by_key(|(name, _)| name.as_c_str() != xattr_name::IV_SEED_CNAME);
    let existing = kept(&c_dst)?;

    for (name, value) in &source {
        if existing.contains(name)
            && read_stored_xattr(&c_dst, name).is_ok_and(|current| current == *value)
        {
            continue;
        }
        if let Err(e) = passthrough::setxattr_nofollow(&c_dst, name, value, 0) {
            skip(name, e)?;
        }
    }
    for name in existing {
        if source.iter().any(|(kept, _)| *kept == name) {
            continue;
        }
        match passthrough::removexattr_nofollow(&c_dst, &name) {
            Ok(()) => {}
            Err(e) if e == Errno::ENOATTR => {}
            Err(e) => skip(&name, e)?,
        }
    }
    Ok(())
}

/// An inode a rename copied and then removed, as recorded before removal.
struct RemovedInode {
    key: FileKey,
    is_dir: bool,
    nlink: u64,
}

fn removed_inode(meta: &fs::Metadata) -> RemovedInode {
    RemovedInode {
        key: (meta.dev(), meta.ino()),
        is_dir: meta.is_dir(),
        nlink: meta.nlink(),
    }
}

/// `XATTR_CREATE` for [`passthrough::setxattr_nofollow`]. FreeBSD has no such
/// flag; the passthrough layer emulates the Linux value there.
#[cfg(target_os = "freebsd")]
const XATTR_CREATE: libc::c_int = 0x1;
#[cfg(not(target_os = "freebsd"))]
const XATTR_CREATE: libc::c_int = libc::XATTR_CREATE;

/// `XATTR_REPLACE`, as it arrives in a FUSE `setxattr` and as
/// [`passthrough::setxattr_nofollow`] takes it; see [`XATTR_CREATE`].
#[cfg(target_os = "freebsd")]
const XATTR_REPLACE: libc::c_int = 0x2;
#[cfg(not(target_os = "freebsd"))]
const XATTR_REPLACE: libc::c_int = libc::XATTR_REPLACE;

/// Buffer for a first attempt at reading an attribute value. Encrypted values
/// of the attributes systems set routinely (macOS provenance and Finder info)
/// fit, so they take one syscall rather than a size probe and a read.
const XATTR_READ_GUESS: usize = 256;

/// Reads a stored attribute value, in one syscall when it fits in
/// [`XATTR_READ_GUESS`] bytes. A read that fills the buffer may be truncated
/// (FreeBSD truncates rather than failing with `ERANGE`), so it is redone at
/// the probed size.
#[instrument(level = "trace", skip_all)]
fn read_stored_xattr(c_path: &CStr, c_name: &CStr) -> Result<Vec<u8>, Errno> {
    let mut value = vec![0u8; XATTR_READ_GUESS];
    match passthrough::getxattr_nofollow(c_path, c_name, &mut value) {
        Ok(len) if len < value.len() => {
            value.truncate(len);
            Ok(value)
        }
        Ok(_) => passthrough::getxattr_value_nofollow(c_path, c_name),
        Err(e) if e.raw() == libc::ERANGE => passthrough::getxattr_value_nofollow(c_path, c_name),
        Err(e) => Err(e),
    }
}

/// Reads the xattr IV seed of the inode at `c_path` in one syscall. `None`
/// when it has none; `EIO` when the stored seed is not exactly
/// [`xattr_name::IV_SEED_LEN`] bytes. The buffer has a spare byte, so a read
/// that fills it shows an oversized seed even where reads truncate.
/// A damaged seed is logged by path relative to the volume `root`.
#[instrument(level = "trace", skip_all)]
fn read_iv_seed(
    c_path: &CStr,
    root: &Path,
) -> Result<Option<[u8; xattr_name::IV_SEED_LEN]>, libc::c_int> {
    let mut buf = [0u8; xattr_name::IV_SEED_LEN + 1];
    let len = match passthrough::getxattr_nofollow(c_path, xattr_name::IV_SEED_CNAME, &mut buf) {
        Ok(len) => len,
        Err(e) if e == Errno::ENOATTR => return Ok(None),
        Err(e) if e.raw() == libc::ERANGE => buf.len(),
        Err(e) => return Err(e.raw()),
    };
    if len != xattr_name::IV_SEED_LEN {
        error!(
            "Damaged {} on {:?}: {} bytes",
            xattr_name::IV_SEED_NAME,
            backing_name(root, Path::new(OsStr::from_bytes(c_path.to_bytes()))),
            len
        );
        return Err(libc::EIO);
    }
    let mut seed = [0u8; xattr_name::IV_SEED_LEN];
    seed.copy_from_slice(&buf[..xattr_name::IV_SEED_LEN]);
    Ok(Some(seed))
}

/// Whether `path` leads to the inode `file` is open on.
#[instrument(level = "trace", skip_all)]
fn is_same_file(path: &Path, file: &File) -> bool {
    match (fs::symlink_metadata(path), file.metadata()) {
        (Ok(at_path), Ok(open)) => at_path.dev() == open.dev() && at_path.ino() == open.ino(),
        _ => false,
    }
}

/// `entry`, for an inode this operation just created, with nothing cached
/// for it: its number may be one a deleted inode had, whose state is still
/// alive.
fn fresh_entry(entry: PathEntry<FileState>) -> PathEntry<FileState> {
    entry.state.set_cached_xattr_iv(None);
    entry
}

/// A directory mkdir built under a staging name (see [`EncFs::stage_dir`]),
/// waiting to be renamed into place. Dropping it leaves the directory, as a
/// crash would; [`StagedDir::discard`] removes it.
struct StagedDir<'a> {
    /// The parent the directory's name was encrypted for (see
    /// [`NewEntry`]), so the directory is placed or removed there even if
    /// the parent has moved.
    parent: &'a File,
    /// The staging name within `parent`.
    name: CString,
    /// The directory itself.
    dir: File,
    id: diriv::DirId,
    _registration: StagingRegistration<'a>,
}

impl StagedDir<'_> {
    /// Removes the directory, if it is still under its staging name. Nothing
    /// else knows that name, so it holds at most the sidecar mkdir wrote.
    ///
    /// A rename into place that reported failure may still have happened (a
    /// network filesystem can retry one that succeeded), and then the
    /// directory, its sidecar and its mode are left alone.
    #[instrument(level = "trace", skip_all)]
    fn discard(self) {
        use std::os::unix::fs::PermissionsExt;
        if stat_at(self.parent.as_raw_fd(), &self.name).map(|(id, _)| id) != Ok(self.id) {
            return;
        }
        let _ = self.dir.set_permissions(fs::Permissions::from_mode(0o700));
        let sidecar = CString::new(diriv::SIDECAR_NAME).expect("no NUL in sidecar name");
        // SAFETY: both descriptors are open and both names valid C strings.
        let removed = check(unsafe { libc::unlinkat(self.dir.as_raw_fd(), sidecar.as_ptr(), 0) })
            .or_else(|e| if e == libc::ENOENT { Ok(()) } else { Err(e) })
            .and_then(|()| {
                check(unsafe {
                    libc::unlinkat(
                        self.parent.as_raw_fd(),
                        self.name.as_ptr(),
                        libc::AT_REMOVEDIR,
                    )
                })
            });
        if let Err(e) = removed {
            warn!(
                "Failed to remove {:?}, left by a failed mkdir: errno {}",
                self.name, e
            );
        }
    }
}

/// Keeps a staging name in [`EncFs`]'s set of directories being built
/// while it lives.
struct StagingRegistration<'a> {
    set: &'a Mutex<HashSet<OsString>>,
    name: OsString,
}

impl<'a> StagingRegistration<'a> {
    fn new(set: &'a Mutex<HashSet<OsString>>, name: OsString) -> Self {
        set.lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(name.clone());
        Self { set, name }
    }
}

impl Drop for StagingRegistration<'_> {
    fn drop(&mut self) {
        self.set
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.name);
    }
}

/// A sidecar removed so its directory could be removed or replaced, with what
/// is needed to put it back.
struct RemovedSidecar {
    /// `None` when the directory had no sidecar to begin with.
    bytes: Option<diriv::Sidecar>,
    owner: Option<(u32, u32)>,
    /// Mode to restore if write access was granted temporarily.
    original_mode: Option<u32>,
}

impl RemovedSidecar {
    /// Re-creates the sidecar with the same bytes, so the names already in
    /// the directory stay valid, and restores the directory's mode, even
    /// if re-creating the sidecar fails.
    #[instrument(level = "trace", skip_all)]
    fn restore(self, dir: &Path) -> std::io::Result<()> {
        // Syncing the sidecar opens the directory, which also needs read
        // access. Access granted for the removal includes it.
        let original_mode = match self.original_mode {
            Some(mode) => Some(mode),
            None if self.bytes.is_some() => {
                grant_dir_access(dir, libc::R_OK | libc::W_OK | libc::X_OK).unwrap_or(None)
            }
            None => None,
        };
        let restored = match self.bytes {
            Some(bytes) => {
                // Best effort, as for a new entry (see `owner_for`).
                let owner = self.owner.filter(|&owner| needs_chown(owner));
                diriv::create_sidecar_owned(dir, &bytes, owner)
            }
            None => Ok(()),
        };
        restore_dir_mode(dir, original_mode);
        restored
    }
}

/// The errno for a failed rename of a staged directory into place, where
/// both names are in the same pinned parent: anything already at the name
/// means it exists.
fn placement_errno(e: libc::c_int) -> libc::c_int {
    match e {
        libc::ENOTEMPTY | libc::EEXIST | libc::ENOTDIR => libc::EEXIST,
        e => e,
    }
}

/// Fails with `EEXIST` if anything, even a dangling symlink, is at `name`
/// relative to `dirfd`.
#[instrument(level = "trace", skip_all)]
fn check_absent_at(dirfd: RawFd, name: &CStr) -> OpResult {
    match stat_at(dirfd, name) {
        Ok(_) => Err(libc::EEXIST),
        Err(libc::ENOENT) => Ok(()),
        Err(e) => Err(e),
    }
}

/// The entries of `dir` other than its sidecar.
#[instrument(level = "trace", skip_all)]
fn entries_besides_sidecar(
    dir: &Path,
) -> std::io::Result<impl Iterator<Item = std::io::Result<fs::DirEntry>>> {
    Ok(fs::read_dir(dir)?
        .filter(|entry| !matches!(entry, Ok(e) if e.file_name() == diriv::SIDECAR_NAME)))
}

/// Removes `dir`, a directory a crashed mkdir left under a staging name (see
/// [`diriv::staging_name`]), if it holds nothing but its sidecar, returning
/// whether it is gone. One that holds more is a directory whose rename into
/// place a crash lost after names were created in it, and is kept.
#[instrument(level = "trace", skip_all)]
fn remove_staged(dir: &Path) -> Result<bool, libc::c_int> {
    if let Err(e) = fs::symlink_metadata(dir) {
        return match e.kind() {
            std::io::ErrorKind::NotFound => Ok(true),
            _ => Err(io_errno(e)),
        };
    }
    // A staged directory may already have given up access for its final mode.
    let original_mode = grant_dir_access(dir, libc::R_OK | libc::W_OK | libc::X_OK)?;
    let removed = (|| {
        if entries_besides_sidecar(dir)?.next().is_some() {
            return Ok(false);
        }
        match fs::remove_file(diriv::sidecar_path(dir)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        fs::remove_dir(dir).map(|()| true)
    })();
    if !matches!(removed, Ok(true)) {
        restore_dir_mode(dir, original_mode);
    }
    removed.map_err(io_errno)
}

/// Adds owner read, write and search permission to `dir` when this process
/// lacks any of the `access` (`R_OK`, `W_OK`, `X_OK`) it needs, returning
/// the original mode to restore afterwards.
#[instrument(level = "trace", skip_all)]
fn grant_dir_access(dir: &Path, access: libc::c_int) -> Result<Option<u32>, libc::c_int> {
    use std::os::unix::fs::PermissionsExt;
    let c_dir = c_path(dir).map_err(|e| e.raw())?;
    if unsafe { libc::access(c_dir.as_ptr(), access) } == 0 {
        return Ok(None);
    }
    let mode = fs::symlink_metadata(dir).map_err(io_errno)?.mode() & 0o7777;
    fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o700)).map_err(io_errno)?;
    Ok(Some(mode))
}

#[instrument(level = "trace", skip_all)]
fn restore_dir_mode(dir: &Path, original_mode: Option<u32>) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(mode) = original_mode {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode));
    }
}

impl EncFs {
    /// Generates a fresh per-file IV and writes its header at offset 0.
    ///
    /// Callers must hold the file's write lock: this replaces the IV every
    /// existing handle on the inode encrypts under.
    #[instrument(level = "trace", skip_all)]
    fn write_file_header(&self, file: &File, external_iv: u64) -> Result<FileIv, libc::c_int> {
        let (header, file_iv) = self.cipher.encrypt_header(external_iv).map_err(|e| {
            error!("Failed to generate header: {}", e);
            libc::EIO
        })?;
        file.write_all_at(&header, 0)
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        Ok(file_iv)
    }

    /// Reads and decrypts the per-file header of a file at path IV
    /// `path_iv` ([`crate::config::EncfsConfig::read_file_iv`]), returning `None` when the
    /// file is too short to hold one (e.g. freshly created via `mknod`).
    /// `backing_path` names the file in logs.
    #[instrument(level = "trace", skip_all)]
    fn read_file_header(
        &self,
        file: &File,
        backing_path: &Path,
        path_iv: u64,
    ) -> Result<Option<FileIv>, libc::c_int> {
        match self
            .config
            .read_file_iv(self.cipher.as_ref(), file, path_iv)
        {
            Ok(file_iv) => Ok(Some(file_iv)),
            Err(crate::config::FileIvError::ShortHeader) => Ok(None),
            Err(crate::config::FileIvError::Io(e)) => Err(e.raw_os_error().unwrap_or(libc::EIO)),
            Err(e @ crate::config::FileIvError::Header(_)) => {
                error!(
                    "Decrypting file header failed: corrupted data in {:?}: {:#}",
                    self.backing_name(backing_path),
                    anyhow::Error::new(e)
                );
                Err(libc::EIO)
            }
        }
    }

    /// Names `file`, now at plaintext `path` and opened at `opened_at`, for a
    /// log message.
    ///
    /// Logs use the backing path, never the plaintext one, so they don't
    /// reveal plaintext names; `encfsctl decode` recovers them. The current
    /// path is used only while it still leads to `file`; after an unlink, or
    /// a replaced parent directory, the path the file was opened at is used.
    fn log_name(&self, path: Option<&Path>, file: &File, opened_at: &Path) -> String {
        let current = path
            .and_then(|p| self.encrypt_path(p).ok())
            .map(|(real_path, _)| real_path)
            .filter(|real_path| is_same_file(real_path, file));
        match current {
            Some(real_path) => format!("{:?}", self.backing_name(&real_path)),
            None => format!("{:?} (when opened)", self.backing_name(opened_at)),
        }
    }

    /// Logs a failure to read or write the contents of `file`. Corrupted data
    /// names the file as `log_name` does; resolving its current path costs a
    /// path encryption and two stats, so ordinary failures, such as ENOSPC,
    /// name it by the path it was opened at.
    fn log_file_data_error(
        &self,
        op: &str,
        path: Option<&Path>,
        file: &File,
        opened_at: &Path,
        err: &io::Error,
    ) {
        if is_corrupted_data(err) {
            let backing = self.log_name(path, file, opened_at);
            error!("{} failed: corrupted data in {}: {}", op, backing, err);
        } else {
            error!(
                "{} failed for {:?}: {}",
                op,
                self.backing_name(opened_at),
                err
            );
        }
    }

    fn physical_size_for_logical(&self, logical_size: u64, header_size: u64) -> u64 {
        FileEncoder::<File>::calculate_physical_size_with_mode(
            logical_size,
            header_size,
            self.config.block_size as u64,
            self.config.block_mac_bytes as u64,
            self.config.block_mode(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[instrument(level = "trace", skip_all)]
    fn truncate_expand(
        &self,
        file_ref: &File,
        _guard: &RwLockWriteGuard<'_, FileMeta>,
        file_iv: FileIv,
        header_size: u64,
        current_logical_size: u64,
        new_logical_size: u64,
        block_layout: BlockLayout,
    ) -> io::Result<()> {
        if new_logical_size <= current_logical_size {
            return Ok(());
        }

        let encoder = FileEncoder::new_from_config(
            self.cipher.as_ref(),
            file_ref,
            file_iv,
            &self.config.file_codec_params(),
        );

        let data_block_size = block_layout.data_size_per_block();
        let mut filled_until = current_logical_size;
        let tail_in_block = current_logical_size % data_block_size;
        if tail_in_block > 0 {
            let to_block_end = data_block_size - tail_in_block;
            let top_up = std::cmp::min(to_block_end, new_logical_size - current_logical_size);
            if top_up > 0 {
                let zeros = vec![0u8; top_up as usize];
                encoder.write_at(&zeros, current_logical_size)?;
                filled_until += top_up;
            }
        }

        if filled_until >= new_logical_size {
            return Ok(());
        }

        if self.config.allow_holes {
            let physical_size = self.physical_size_for_logical(new_logical_size, header_size);
            file_ref.set_len(physical_size)?;
            return Ok(());
        }

        // Holes are not allowed, so write a bunch of zeros.
        const CHUNK_SIZE: usize = 128 * 1024;
        let mut remaining = new_logical_size - filled_until;
        let mut offset = filled_until;
        let zeros = vec![0u8; CHUNK_SIZE];

        while remaining > 0 {
            let write_len = std::cmp::min(remaining, CHUNK_SIZE as u64);
            encoder.write_at(&zeros[..write_len as usize], offset)?;
            remaining -= write_len;
            offset += write_len;
        }

        Ok(())
    }

    #[instrument(level = "trace", skip_all)]
    fn truncate_shrink(
        &self,
        file_ref: &File,
        _guard: &RwLockWriteGuard<'_, FileMeta>,
        file_iv: FileIv,
        header_size: u64,
        new_logical_size: u64,
        block_layout: BlockLayout,
    ) -> io::Result<()> {
        let physical_size = self.physical_size_for_logical(new_logical_size, header_size);
        let data_block_size = block_layout.data_size_per_block();
        let offset_in_block = new_logical_size % data_block_size;

        if offset_in_block == 0 {
            file_ref.set_len(physical_size)?;
            return Ok(());
        }

        let block_start = new_logical_size - offset_in_block;
        let decoder = FileDecoder::new_from_config(
            self.cipher.as_ref(),
            file_ref,
            file_iv,
            &self.config.file_codec_params(),
            false,
        );

        let mut buf = vec![0u8; data_block_size as usize];
        let bytes_read = decoder.read_at(&mut buf, block_start)?;
        if (bytes_read as u64) < offset_in_block {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "short read of {} bytes from the block at offset {}",
                    bytes_read, block_start
                ),
            ));
        }
        buf.truncate(offset_in_block as usize);

        // Shrink first so re-encryption writes exactly the target last block.
        file_ref.set_len(physical_size)?;

        let encoder = FileEncoder::new_from_config(
            self.cipher.as_ref(),
            file_ref,
            file_iv,
            &self.config.file_codec_params(),
        );
        encoder.write_at(&buf, block_start)?;

        Ok(())
    }
}

/// Errno-based operation bodies shared by the `PathFilesystem` impl below.
impl EncFs {
    #[instrument(level = "trace", skip_all)]
    fn statfs_impl(&self) -> Result<ReplyStatFs, libc::c_int> {
        // Check underlying filesystem of the root
        let mut stat = statfs_path(&self.root).map_err(|e| e.raw())?;
        stat.namelen = self.cipher.max_plaintext_name_len(stat.namelen);
        Ok(stat)
    }

    #[instrument(level = "trace", skip_all)]
    fn do_chmod(&self, path: Option<&Path>, handle: Option<&FileHandle>, mode: u32) -> OpResult {
        self.ensure_writable()?;

        if let Some(path) = path {
            let (real_path, _) = self.encrypt_path(path)?;
            return chmod_nofollow(&real_path, mode);
        }

        // Path unknown (possibly deleted): fall back to the open handle.
        let handle = handle.ok_or(libc::ESTALE)?;
        passthrough::chmod_fd(handle.file.as_raw_fd(), mode).map_err(|e| e.raw())
    }

    #[instrument(level = "trace", skip_all)]
    fn do_chown(
        &self,
        path: Option<&Path>,
        handle: Option<&FileHandle>,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> OpResult {
        self.ensure_writable()?;

        let path = match path {
            Some(path) => path,
            None => {
                let handle = handle.ok_or(libc::ESTALE)?;
                return passthrough::chown_fd(handle.file.as_raw_fd(), uid, gid)
                    .map_err(|e| e.raw());
            }
        };

        let (real_path, _) = self.encrypt_path(path)?;
        passthrough::chown_path(&real_path, uid, gid).map_err(|e| e.raw())
    }

    /// Check if the requesting process has the requested access to the path.
    ///
    /// Only the primary gid is considered (no supplementary groups).
    fn access_impl(&self, req: Request, path: &Path, mask: u32) -> OpResult {
        let (real_path, _) = self.encrypt_path(path)?;
        self.record_backing("path", &real_path);
        let metadata =
            fs::symlink_metadata(&real_path).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;

        access_check(&req, metadata.uid(), metadata.gid(), metadata.mode(), mask)
            .map_err(|e| e.raw())
    }

    #[instrument(level = "trace", skip_all)]
    fn do_truncate(&self, path: Option<&Path>, handle: Option<&FileHandle>, size: u64) -> OpResult {
        self.ensure_writable()?;

        // A read-only handle can't truncate. One can arrive when the runtime
        // lends an unlinked file's handle, which may be another opener's; go
        // by name instead, which an unlinked file no longer has.
        let handle = match handle {
            Some(h) if !h.writable => {
                path.ok_or(libc::ESTALE)?;
                None
            }
            handle => handle,
        };

        let owned_file: Option<(File, PathBuf, u64)> = if handle.is_none() {
            let path = path.ok_or(libc::ESTALE)?;
            let (real_path, path_iv) = self.encrypt_path(path)?;
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&real_path)
                .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
            Some((file, real_path, path_iv))
        } else {
            None
        };

        let (file_ref, opened_at, opened_path_iv): (&File, &Path, Option<u64>) =
            match (handle, &owned_file) {
                (Some(h), _) => (&h.file, &h.backing_path, None),
                (None, Some((f, real_path, path_iv))) => (f, real_path, Some(*path_iv)),
                (None, None) => return Err(libc::EIO),
            };

        // Hold the per-file write lock across the whole read-length / RMW /
        // set_len sequence so a concurrent write can't interleave and lose
        // data or resurrect truncated blocks.
        let state = match handle {
            Some(h) => h.state.clone(),
            None => self.file_states.get(file_ref)?,
        };
        let mut guard = state.write();

        let header_size = self.config.header_size();
        let metadata = file_ref
            .metadata()
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        let block_layout = BlockLayout::new(
            self.config.block_mode(),
            self.config.block_size as u64,
            self.config.block_mac_bytes as u64,
        )
        .map_err(|_| libc::EINVAL)?;
        let current_logical_size = FileDecoder::<File>::calculate_logical_size_with_mode(
            metadata.len(),
            header_size,
            self.config.block_size as u64,
            self.config.block_mac_bytes as u64,
            self.config.block_mode(),
        );
        if size == current_logical_size {
            return Ok(());
        }

        // Truncation keeps an existing header. An empty backing file (as C++
        // EncFS leaves after touch) needs one before its first extension.
        // With a writable handle it is already in the shared state. The
        // remaining branches only run after opening the file by path above.
        let file_iv = if let Some(h) = handle {
            h.file_iv(&guard)
        } else if let Some(file_iv) = guard.header_iv {
            file_iv
        } else if header_size > 0 {
            let path_iv = opened_path_iv.ok_or(libc::ESTALE)?;
            // Cache it for handles opened later, as `open_impl` would have.
            let file_iv = if metadata.len() == 0 {
                self.write_file_header(file_ref, self.config.external_iv(path_iv))?
            } else {
                self.read_file_header(file_ref, opened_at, path_iv)?
                    .ok_or(libc::EIO)?
            };
            guard.header_iv = Some(file_iv);
            file_iv
        } else {
            self.config
                .headerless_file_iv(opened_path_iv.ok_or(libc::ESTALE)?)
        };

        let result = if size > current_logical_size {
            self.truncate_expand(
                file_ref,
                &guard,
                file_iv,
                header_size,
                current_logical_size,
                size,
                block_layout,
            )
        } else {
            self.truncate_shrink(file_ref, &guard, file_iv, header_size, size, block_layout)
        };
        result.map_err(|e| {
            if is_corrupted_data(&e) {
                // Naming the file resolves its path; don't hold up other handles.
                drop(guard);
                self.log_file_data_error("Truncate", path, file_ref, opened_at, &e);
            } else {
                // Ordinary failures, such as ENOSPC, are the caller's to report.
                debug!(
                    "Truncate failed for {:?}: {}",
                    self.backing_name(opened_at),
                    e
                );
            }
            e.raw_os_error().unwrap_or(libc::EIO)
        })
    }

    #[instrument(level = "trace", skip_all)]
    fn do_utimens(
        &self,
        req: Request,
        path: Option<&Path>,
        handle: Option<&FileHandle>,
        atime: Option<std::time::SystemTime>,
        mtime: Option<std::time::SystemTime>,
    ) -> OpResult {
        self.ensure_writable()?;

        // Get file metadata for permission check (owner/group/mode).
        let metadata = if let Some(handle) = handle {
            handle.file.metadata().ok()
        } else {
            let path = path.ok_or(libc::ESTALE)?;
            let (real_path, _) = self.encrypt_path(path)?;
            fs::symlink_metadata(real_path).ok()
        };

        let setting_times = atime.is_some() || mtime.is_some();
        if setting_times && req.uid != 0 {
            let meta = metadata.as_ref().ok_or(libc::EACCES)?;
            utimens_permission_check(&req, meta.uid(), meta.gid(), meta.mode(), atime, mtime)
                .map_err(|e| e.raw())?
        } else if let Some(ref meta) = metadata {
            utimens_permission_check(&req, meta.uid(), meta.gid(), meta.mode(), atime, mtime)
                .map_err(|e| e.raw())?;
        }
        // If metadata failed and we're root or not setting times, proceed and let utimensat/futimens return the error.

        if let Some(handle) = handle {
            use std::os::fd::AsRawFd;
            return passthrough::utimens_fd(handle.file.as_raw_fd(), atime, mtime)
                .map_err(|e| e.raw());
        }

        let (real_path, _) = self.encrypt_path(path.ok_or(libc::ESTALE)?)?;
        passthrough::utimens_path(&real_path, atime, mtime).map_err(|e| e.raw())
    }

    fn readlink_impl(&self, path: &Path) -> Result<Vec<u8>, libc::c_int> {
        let (real_path, path_iv) = self.encrypt_path(path)?;
        self.record_backing("path", &real_path);

        let target = fs::read_link(real_path).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;

        let plain_target_bytes = symlink_target::decrypt(
            self.cipher.as_ref(),
            &self.config,
            target.as_os_str().as_bytes(),
            path_iv,
        )
        .map_err(|e| {
            error!("Failed to decrypt symlink target: {}", e);
            libc::EIO
        })?;

        Ok(plain_target_bytes)
    }

    fn link_impl(
        &self,
        path: &Path,
        newparent: &Path,
        newname: &OsStr,
    ) -> Result<FileAttr, libc::c_int> {
        self.ensure_writable()?;

        if self.config.external_iv_chaining {
            return Err(libc::EPERM);
        }

        let new_path = newparent.join(newname);
        let (real_path, _) = self.encrypt_path(path)?;
        self.record_backing("path", &real_path);
        let new_entry = self.new_entry(&new_path)?;
        self.record_backing("new_path", &new_entry.real_path);
        new_entry.link_from(&real_path)?;

        self.attr_for_path(Some(&new_path), None)
    }

    fn symlink_impl(
        &self,
        parent: &Path,
        name: &std::ffi::OsStr,
        target: &std::path::Path,
    ) -> Result<PathEntry<FileState>, libc::c_int> {
        self.ensure_writable()?;

        let path = parent.join(name);
        let entry = self.new_entry(&path)?;
        self.record_backing("path", &entry.real_path);

        let enc_target = symlink_target::encrypt(
            self.cipher.as_ref(),
            &self.config,
            target.as_os_str().as_bytes(),
            entry.iv,
        )
        .map_err(|e| {
            error!("Failed to encrypt symlink target: {}", e);
            libc::EIO
        })?;

        entry.symlink(OsStr::from_bytes(&enc_target))?;

        // Return the attributes of the entry we just created.
        self.entry_for_new_inode(&path)
    }

    #[instrument(level = "trace", skip_all)]
    fn attr_for_path(
        &self,
        path: Option<&Path>,
        handle: Option<&FileHandle>,
    ) -> Result<FileAttr, libc::c_int> {
        Ok(self.attr_and_key_for_path(path, handle, false)?.0)
    }

    /// As [`EncFs::attr_for_path`], but also reports the backing file's
    /// identity, which the discovery operations need in order to attach the
    /// matching [`FileState`] to the entry they return. With `record`, the
    /// backing path is recorded as the current operation's `path`.
    fn attr_and_key_for_path(
        &self,
        path: Option<&Path>,
        handle: Option<&FileHandle>,
        record: bool,
    ) -> Result<(FileAttr, FileKey), libc::c_int> {
        let metadata = if let Some(handle) = handle {
            handle.file.metadata().ok()
        } else {
            None
        };

        let metadata = if let Some(m) = metadata {
            if let (true, Some(handle)) = (record, handle) {
                self.record_backing("path", &handle.backing_path);
            }
            m
        } else {
            let path = path.ok_or(libc::ESTALE)?;
            let (real_path, _) = self.encrypt_path(path)?;
            if record {
                self.record_backing("path", &real_path);
            }
            fs::symlink_metadata(&real_path).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?
        };

        Ok((
            self.attr_from_metadata(&metadata),
            (metadata.dev(), metadata.ino()),
        ))
    }

    /// Attributes plus node state for a path, as returned by the operations
    /// that hand a node back to the runtime.
    #[instrument(level = "trace", skip_all)]
    fn entry_for_path(&self, path: &Path) -> Result<PathEntry<FileState>, libc::c_int> {
        let (attr, key) = self.attr_and_key_for_path(Some(path), None, false)?;
        Ok(PathEntry::new(attr, self.file_states.get_by_key(key)))
    }

    /// As [`EncFs::entry_for_path`], for an inode this operation just
    /// created. Its number may be one a deleted inode had, whose state is
    /// still alive; nothing cached for that one applies.
    #[instrument(level = "trace", skip_all)]
    fn entry_for_new_inode(&self, path: &Path) -> Result<PathEntry<FileState>, libc::c_int> {
        Ok(fresh_entry(self.entry_for_path(path)?))
    }

    /// As [`EncFs::entry_for_new_inode`], from the new inode's metadata.
    #[instrument(level = "trace", skip_all)]
    fn entry_for_new_metadata(&self, metadata: &fs::Metadata) -> PathEntry<FileState> {
        let state = self
            .file_states
            .get_by_key((metadata.dev(), metadata.ino()));
        fresh_entry(PathEntry::new(self.attr_from_metadata(metadata), state))
    }

    #[instrument(level = "trace", skip_all)]
    fn attr_from_metadata(&self, metadata: &fs::Metadata) -> FileAttr {
        let mut size = metadata.len();
        // Adjust size for header and MAC
        let header_size = self.config.header_size();
        if metadata.is_file() {
            size = FileDecoder::<std::fs::File>::calculate_logical_size_with_mode(
                metadata.len(),
                header_size,
                self.config.block_size as u64,
                self.config.block_mac_bytes as u64,
                self.config.block_mode(),
            );
        }

        file_attr_from_metadata(metadata, size)
    }

    fn directory_snapshot(&self, path: &Path) -> Result<DirBuffer<FileState>, libc::c_int> {
        let (real_path, path_iv) = self.encrypt_path(path)?;
        self.record_backing("path", &real_path);
        let dir_iv = self.names_iv(&real_path, path_iv)?;

        let entries =
            fs::read_dir(&real_path).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;

        let directory_metadata =
            fs::symlink_metadata(&real_path).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        let parent = path.parent().unwrap_or(path);
        let parent_attr = self.attr_for_path(Some(parent), None)?;

        let mut result = DirBuffer::new();
        result.push_dots(self.attr_from_metadata(&directory_metadata), parent_attr);

        for entry in entries {
            let entry = entry.map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                warn!(
                    "Skipping non-UTF-8 backing filename {:?} in {:?}",
                    file_name,
                    self.backing_name(&real_path)
                );
                continue;
            };

            // Skip filenames starting with ".", since it isn't a valid encrypted filename.
            // Allows skipping over config files.
            if name_str.starts_with('.') {
                continue;
            }

            match self.cipher.decrypt_entry_name(name_str, dir_iv) {
                Ok((decrypted_name, _)) => {
                    let metadata = fs::symlink_metadata(entry.path())
                        .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
                    result.push_plus(
                        OsStr::from_bytes(&decrypted_name),
                        self.attr_from_metadata(&metadata),
                        self.file_states
                            .get_by_key((metadata.dev(), metadata.ino())),
                    );
                }
                Err(e) => {
                    warn!("Failed to decrypt filename {}: {}", name_str, e);
                }
            }
        }

        Ok(result)
    }

    /// Checks that the directory at `path` can be listed, so `opendir` fails
    /// where reading it would. The listing itself is taken by `list_dir`.
    fn check_listable(&self, path: &Path) -> Result<(), libc::c_int> {
        let (real_path, path_iv) = self.encrypt_path(path)?;
        self.record_backing("path", &real_path);
        self.names_iv(&real_path, path_iv)?;
        fs::read_dir(&real_path).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        Ok(())
    }

    fn open_impl(&self, path: &Path, flags: u32) -> Result<FileHandle, libc::c_int> {
        let (real_path, path_iv) = self.encrypt_path(path)?;
        self.record_backing("path", &real_path);

        // Respect requested open flags. In particular, writes must open the backing file with
        // write permissions; otherwise later `write`/`truncate` operations will fail with EBADF.
        let want_write = (flags as i32 & libc::O_WRONLY) != 0 || (flags as i32 & libc::O_RDWR) != 0;
        let want_trunc = (flags as i32 & libc::O_TRUNC) != 0;

        if want_write || want_trunc {
            self.ensure_writable()?;
        }

        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        if want_write {
            opts.write(true);
        }
        // O_TRUNC is deliberately *not* passed to open(2). Truncating as a side
        // effect of open would reset the file and its IV before we hold the
        // per-file lock, on top of another handle's in-flight
        // read-modify-write. The reset happens below instead, under the lock.
        let file = opts
            .open(&real_path)
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;

        let header_size = self.config.header_size();
        let external_iv = self.config.external_iv(path_iv);
        let headerless_iv = self.config.headerless_file_iv(path_iv);

        let state = self.file_states.get(&file)?;
        // Exclusive for the whole open: this path may reset the file and install
        // a new header, and even a read-only open must not observe a header
        // that a concurrent truncate is midway through replacing.
        let mut meta = state.write();

        if want_trunc && want_write {
            file.set_len(0)
                .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
            meta.header_iv = if header_size > 0 {
                Some(self.write_file_header(&file, external_iv)?)
            } else {
                None
            };
        } else if header_size > 0 {
            let physical_size = file
                .metadata()
                .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?
                .len();

            meta.header_iv = if physical_size < header_size {
                // Empty or undersized backing file (e.g. from mknod). Write a
                // header so subsequent writes use the correct physical offset
                // and file format.
                if !want_write {
                    if physical_size > 0 {
                        // Cut off inside its header.
                        return Err(libc::EIO);
                    }
                    // An empty file, never written to: C++ EncFS writes the
                    // header with the first data, so `touch` leaves none.
                    // It reads as empty; a writable open adds the header.
                    None
                } else {
                    Some(self.write_file_header(&file, external_iv)?)
                }
            } else {
                // A short read here leaves the IV at zero, matching the
                // pre-header-cache behaviour for partially written files.
                Some(
                    self.read_file_header(&file, &real_path, path_iv)?
                        .unwrap_or(FileIv::from_u64(0)),
                )
            };
        } else {
            meta.header_iv = None;
        }
        drop(meta);

        Ok(FileHandle {
            file,
            headerless_iv,
            state,
            backing_path: real_path,
            writable: want_write,
        })
    }

    #[instrument(level = "trace", skip_all)]
    fn read_impl(
        &self,
        path: Option<&Path>,
        handle: &FileHandle,
        offset: u64,
        size: u32,
    ) -> Result<Vec<u8>, libc::c_int> {
        // Shared: concurrent reads are fine, but a read must not observe a
        // block halfway through someone else's read-modify-write.
        let meta = handle.state.read();

        let decoder = FileDecoder::new_from_config(
            self.cipher.as_ref(),
            &handle.file,
            handle.file_iv(&meta),
            &self.config.file_codec_params(),
            false,
        );

        const MAX_READ_SIZE: u32 = 1024 * 1024;
        let size = std::cmp::min(size, MAX_READ_SIZE);
        let mut result_data = vec![0u8; size as usize];

        match decoder.read_at(&mut result_data, offset) {
            Ok(bytes_read) => {
                result_data.truncate(bytes_read);
                Ok(result_data)
            }
            Err(e) => {
                // Naming the file resolves its path; don't hold up writers.
                drop(meta);
                self.log_file_data_error("Read", path, &handle.file, &handle.backing_path, &e);
                Err(e.raw_os_error().unwrap_or(libc::EIO))
            }
        }
    }

    #[instrument(level = "trace", skip_all)]
    fn write_impl(
        &self,
        path: Option<&Path>,
        handle: &FileHandle,
        offset: u64,
        data: &[u8],
    ) -> Result<u32, libc::c_int> {
        self.ensure_writable()?;
        // Exclusive across the whole read-decrypt-modify-encrypt-write cycle.
        let meta = handle.state.write();

        let encoder = FileEncoder::new_from_config(
            self.cipher.as_ref(),
            &handle.file,
            handle.file_iv(&meta),
            &self.config.file_codec_params(),
        );

        match encoder.write_at(data, offset) {
            Ok(written) => Ok(written as u32),
            Err(e) => {
                drop(meta);
                self.log_file_data_error("Write", path, &handle.file, &handle.backing_path, &e);
                Err(e.raw_os_error().unwrap_or(libc::EIO))
            }
        }
    }

    fn create_impl(
        &self,
        req: Request,
        parent: &Path,
        name: &OsStr,
        mode: u32,
        flags: u32,
    ) -> Result<(PathEntry<FileState>, FileHandle), libc::c_int> {
        self.ensure_writable()?;
        let path = parent.join(name);
        let entry = self.new_entry(&path)?;
        self.record_backing("path", &entry.real_path);
        let path_iv = entry.iv;

        // O_EXCL: fail if file already exists (POSIX open(2)).
        let mut open_flags = libc::O_RDWR | libc::O_CREAT;
        if (flags as i32 & libc::O_EXCL) != 0 {
            open_flags |= libc::O_EXCL;
        }
        // Not O_TRUNC: as in `open_impl`, resetting an existing file has to
        // happen under the per-file lock rather than inside open(2).
        let file = entry.open(open_flags, mode)?;

        let header_size = self.config.header_size();
        let external_iv = self.config.external_iv(path_iv);
        let headerless_iv = self.config.headerless_file_iv(path_iv);

        let state = self.file_states.get(&file)?;
        // Possibly a new inode under the number of a deleted one.
        state.set_cached_xattr_iv(None);
        let mut meta = state.write();

        file.set_len(0)
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        meta.header_iv = if header_size > 0 {
            Some(self.write_file_header(&file, external_iv)?)
        } else {
            None
        };
        drop(meta);

        set_ownership_fd(file.as_raw_fd(), &req).map_err(|e| e.raw())?;

        // Build the reply attributes from the freshly created backing file
        // (ownership was just set above); logical size of a new file is 0.
        let metadata = file
            .metadata()
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        let attr = file_attr_from_metadata(&metadata, 0);

        Ok((
            PathEntry::new(attr, Arc::clone(&state)),
            FileHandle {
                file,
                headerless_iv,
                state,
                backing_path: entry.real_path,
                writable: true,
            },
        ))
    }

    fn unlink_impl(&self, parent: &Path, name: &OsStr) -> OpResult {
        let path = parent.join(name);
        self.ensure_writable()?;
        let (real_path, _) = self.encrypt_path(&path)?;
        self.record_backing("path", &real_path);
        fs::remove_file(real_path).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))
    }

    fn mkdir_impl(
        &self,
        req: Request,
        parent: &Path,
        name: &OsStr,
        mode: u32,
    ) -> Result<PathEntry<FileState>, libc::c_int> {
        let path = parent.join(name);
        self.ensure_writable()?;

        if self.config.directory_iv {
            return self.mkdir_with_sidecar(&req, &path, mode);
        }
        use std::os::unix::fs::DirBuilderExt;
        let (real_path, iv) = self.encrypt_path(&path)?;
        self.record_backing("path", &real_path);
        std::fs::DirBuilder::new()
            .mode(mode)
            .create(&real_path)
            .map_err(io_errno)?;
        NewEntry::from_path(real_path, iv)?.set_ownership(&req)?;
        self.entry_for_new_inode(&path)
    }

    /// Creates directory `path` with its sidecar.
    ///
    /// The directory is built and synced under a staging name in the pinned
    /// parent its name was encrypted for (see [`EncFs::new_entry`] and
    /// [`EncFs::stage_dir`]), and then renamed to that name (see
    /// [`EncFs::place_staged`]). So the name never exists without a complete,
    /// durable sidecar, and ends up in that parent or nowhere.
    ///
    /// There is no early check for an existing name: the kernel looks the
    /// name up before sending mkdir, and answers `EEXIST` itself.
    fn mkdir_with_sidecar(
        &self,
        req: &Request,
        path: &Path,
        mode: u32,
    ) -> Result<PathEntry<FileState>, libc::c_int> {
        let bytes = diriv::new_sidecar().map_err(|e| {
            error!("Failed to generate directory IV: {}", e);
            libc::EIO
        })?;
        let entry = self.new_entry(path)?;
        self.record_backing("path", &entry.real_path);
        let staged = self.stage_dir(req, &entry, mode, &bytes)?;
        if let Err(e) = self.place_staged(&staged, &entry) {
            staged.discard();
            return Err(e);
        }
        // The open directory is the inode just placed; no need to find it
        // again by path.
        let metadata = staged.dir.metadata().map_err(io_errno)?;
        Ok(self.entry_for_new_metadata(&metadata))
    }

    /// Renames the directory mkdir staged to `entry`, its encrypted name in
    /// the same pinned parent. Fails with `EEXIST` if anything is at the
    /// name, since `rename(2)` would replace an empty directory.
    ///
    /// Where the platform can refuse to replace an entry (see
    /// [`passthrough::rename_noreplace_at`]), the rename alone does it and no lock
    /// is taken. Elsewhere see [`EncFs::place_staged_locked`].
    ///
    /// The directory's IVs aren't cached: its path may be out of date if the
    /// parent has moved, and caching by path takes the sidecar write lock.
    /// The first lookup reads the sidecar.
    #[instrument(level = "trace", skip_all)]
    fn place_staged(&self, staged: &StagedDir<'_>, entry: &NewEntry) -> OpResult {
        let parent_fd = staged.parent.as_raw_fd();
        match passthrough::rename_noreplace_at(parent_fd, &staged.name, parent_fd, &entry.name) {
            Ok(true) => Ok(()),
            Ok(false) => self.place_staged_locked(staged, entry),
            Err(e) => Err(placement_errno(e.raw())),
        }
    }

    /// As [`EncFs::place_staged`], where a rename can't be told not to
    /// replace: the name is checked and the directory renamed under the
    /// sidecar write lock, which keeps directory renames and rmdir (which
    /// empties a directory by removing its sidecar) out until the rename.
    ///
    /// A placement without the lock can still land in between, where the
    /// filesystem refuses the flag only some of the time. It can't be
    /// replaced: a placed directory always holds its sidecar, so the rename
    /// fails (`EEXIST`) rather than replace it. Racing operations on one
    /// name may fail; they can't lose a directory.
    #[instrument(level = "trace", skip_all)]
    fn place_staged_locked(&self, staged: &StagedDir<'_>, entry: &NewEntry) -> OpResult {
        let parent_fd = staged.parent.as_raw_fd();
        let _guard = self.sidecar_write_lock();
        check_absent_at(parent_fd, &entry.name)?;
        // SAFETY: `parent_fd` is open and both names are valid C strings.
        check(unsafe {
            libc::renameat(
                parent_fd,
                staged.name.as_ptr(),
                parent_fd,
                entry.name.as_ptr(),
            )
        })
        .map_err(placement_errno)
    }

    /// Builds a directory for mkdir under a fresh staging name in the pinned
    /// parent of `entry`, where it is to be placed: the requested `mode`, the
    /// caller's ownership, and a sidecar holding `bytes`, all synced.
    ///
    /// The directory is created with owner access added to `mode`, so the
    /// sidecar can be written and the directory opened to sync it, then given
    /// `mode` through the open directory before the sync. So it is never seen
    /// under its encrypted name with more access than requested, and needs no
    /// chmod at all when `mode` already allows the owner in.
    #[instrument(level = "trace", skip_all)]
    fn stage_dir<'a>(
        &'a self,
        req: &Request,
        entry: &'a NewEntry,
        mode: u32,
        bytes: &diriv::Sidecar,
    ) -> Result<StagedDir<'a>, libc::c_int> {
        use std::os::unix::fs::PermissionsExt;
        let parent = entry.dir.as_ref().ok_or(libc::EIO)?;
        let os_name = diriv::staging_name().map_err(io_errno)?;
        let name = c_path(Path::new(&os_name)).map_err(|e| e.raw())?;
        // Registered before it exists, so rmdir never sees it unregistered.
        let registration = StagingRegistration::new(&self.staging, os_name);
        // SAFETY: `parent` is open and `name` a valid C string, here and in
        // the `*at` calls below.
        check(unsafe {
            libc::mkdirat(
                parent.as_raw_fd(),
                name.as_ptr(),
                (mode | 0o700) as libc::mode_t,
            )
        })?;
        let opened = (|| {
            // The umask applies as it would to `mode`, and could also have
            // withheld owner access, which the directory needs for now.
            let (id, created) = stat_at(parent.as_raw_fd(), &name)?;
            if created & 0o700 != 0o700 {
                check(unsafe {
                    libc::fchmodat(
                        parent.as_raw_fd(),
                        name.as_ptr(),
                        (created | 0o700) as libc::mode_t,
                        0,
                    )
                })?;
            }
            let fd = unsafe {
                libc::openat(
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(last_errno());
            }
            // SAFETY: `fd` was just opened and nothing else owns it.
            Ok((id, created, unsafe { File::from_raw_fd(fd) }))
        })();
        let (id, created, dir) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) };
                return Err(e);
            }
        };
        let staged = StagedDir {
            parent,
            name,
            dir,
            id,
            _registration: registration,
        };

        let owner = owner_for(req);
        let result = (|| {
            let sidecar = diriv::create_sidecar_in(&staged.dir, bytes)?;
            if owner.is_some() {
                // Best effort, like the directory's own ownership.
                let _ = set_ownership_fd(sidecar.as_raw_fd(), req);
                set_ownership_fd(staged.dir.as_raw_fd(), req)
                    .map_err(|e| std::io::Error::from_raw_os_error(e.raw()))?;
            }
            // Drop only the owner bits added above; the open directory can
            // still be synced without them.
            let wanted = created & !(0o700 & !mode);
            if wanted != created | 0o700 {
                staged
                    .dir
                    .set_permissions(fs::Permissions::from_mode(wanted))?;
            }
            // A chowned sidecar needs a full sync: fdatasync persists its
            // data and size, not a change of owner.
            diriv::sync_sidecar(&sidecar, &staged.dir, owner.is_some())
        })();
        if let Err(e) = result {
            error!(
                "Failed to build new directory {:?}: {}",
                self.backing_name(&entry.real_path),
                e
            );
            staged.discard();
            return Err(io_errno(e));
        }
        Ok(staged)
    }

    fn mknod_impl(
        &self,
        req: Request,
        parent: &Path,
        name: &OsStr,
        mode: u32,
        rdev: u32,
    ) -> Result<PathEntry<FileState>, libc::c_int> {
        let path = parent.join(name);
        self.ensure_writable()?;
        let entry = self.new_entry(&path)?;
        self.record_backing("path", &entry.real_path);

        let mode_t = mode as libc::mode_t;
        let mode_bits = mode_t & libc::S_IFMT;
        if mode_bits != libc::S_IFREG {
            entry.mknod(mode, rdev)?;
        } else {
            use std::io::Write;
            let header_size = self.config.header_size();
            let external_iv = self.config.external_iv(entry.iv);
            let mut f = entry.open(libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, mode & 0o7777)?;
            if header_size > 0 {
                let (header, _iv) = self.cipher.encrypt_header(external_iv).map_err(|e| {
                    error!("Failed to generate header for mknod: {}", e);
                    libc::EIO
                })?;
                f.write_all(&header)
                    .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
            }
        }

        entry.set_ownership(&req)?;

        self.entry_for_new_inode(&path)
    }

    fn rmdir_impl(&self, parent: &Path, name: &OsStr) -> OpResult {
        let path = parent.join(name);
        self.ensure_writable()?;
        let (real_path, _) = self.encrypt_path(&path)?;
        self.record_backing("path", &real_path);
        if self.config.directory_iv {
            return self.rmdir_with_sidecar(&real_path);
        }
        fs::remove_dir(real_path).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))
    }

    /// Removes a directory whose only entry is its sidecar. If the removal
    /// still fails (say, an entry appeared behind the mount), the sidecar is
    /// put back with the same bytes so existing names stay valid.
    #[instrument(level = "trace", skip_all)]
    fn rmdir_with_sidecar(&self, real_path: &Path) -> OpResult {
        let _guard = self.sidecar_write_lock();
        let meta = fs::symlink_metadata(real_path).map_err(io_errno)?;
        if !meta.is_dir() {
            return Err(libc::ENOTDIR);
        }
        let removed = self.remove_sidecar_of_empty_dir(real_path)?;
        match fs::remove_dir(real_path) {
            Ok(()) => {
                self.diriv_cache.forget_tree(real_path);
                Ok(())
            }
            Err(e) => {
                self.restore_sidecar(removed, real_path);
                Err(io_errno(e))
            }
        }
    }

    fn setxattr_impl(
        &self,
        state: &FileState,
        path: &Path,
        name: &OsStr,
        value: &[u8],
        flags: u32,
        _position: u32,
    ) -> OpResult {
        self.ensure_writable()?;
        if !self.config.xattrs_available() {
            return Err(libc::ENOTSUP);
        }

        let (real_path, _) = self.encrypt_path(path)?;
        self.record_backing("path", &real_path);
        let c_path = c_path(&real_path).map_err(|e| e.raw())?;
        let name_bytes = name.as_bytes();

        if !self.config.encrypts_xattrs() || self.config.is_plaintext_xattr(name_bytes) {
            // Legacy volumes store attributes as-is, like C++ EncFS, as do
            // V7 volumes for names under a configured plaintext prefix.
            let c_name = std::ffi::CString::new(name_bytes).map_err(|_| libc::EINVAL)?;
            return passthrough::setxattr_nofollow(&c_path, &c_name, value, flags as i32)
                .map_err(|e| e.raw());
        }

        // Without a seed nothing is stored yet, so a replace must fail as it
        // would on any file without the attribute, leaving no seed behind.
        let xattr_iv = if flags as libc::c_int & XATTR_REPLACE != 0 {
            self.xattr_iv(state, &c_path)?.ok_or(Errno::ENOATTR.raw())?
        } else {
            self.xattr_iv_or_create(state, &c_path)?
        };
        let encrypted_name = self
            .cipher
            .encrypt_xattr_name(name_bytes, xattr_iv)
            .map_err(|e| {
                error!("Failed to encrypt xattr name: {}", e);
                libc::EIO
            })?;
        let encrypted_value = self
            .cipher
            .encrypt_xattr_value(value, xattr_iv)
            .map_err(|e| {
                error!("Failed to encrypt xattr value: {}", e);
                libc::EIO
            })?;

        // Store under the "user.encfs." prefix, with the encrypted name
        // base64-encoded so it is a legal attribute name everywhere.
        let c_name = std::ffi::CString::new(xattr_name::encode(&encrypted_name))
            .map_err(|_| libc::EINVAL)?;
        passthrough::setxattr_nofollow(&c_path, &c_name, &encrypted_value, flags as i32)
            .map_err(|e| e.raw())
    }

    fn getxattr_impl(
        &self,
        state: &FileState,
        path: &Path,
        name: &OsStr,
    ) -> Result<Vec<u8>, libc::c_int> {
        if !self.config.xattrs_available() {
            return Err(libc::ENOTSUP);
        }

        let (real_path, _) = self.encrypt_path(path)?;
        self.record_backing("path", &real_path);
        let c_path = c_path(&real_path).map_err(|e| e.raw())?;
        let name_bytes = name.as_bytes();

        if !self.config.encrypts_xattrs() || self.config.is_plaintext_xattr(name_bytes) {
            // Legacy volumes store attributes as-is, like C++ EncFS, as do
            // V7 volumes for names under a configured plaintext prefix.
            let c_name = std::ffi::CString::new(name_bytes).map_err(|_| libc::EINVAL)?;
            return passthrough::getxattr_value_nofollow(&c_path, &c_name).map_err(|e| e.raw());
        }

        // No seed means no attribute was ever stored in this format.
        let xattr_iv = self.xattr_iv(state, &c_path)?.ok_or(Errno::ENOATTR.raw())?;
        let encrypted_name = self
            .cipher
            .encrypt_xattr_name(name_bytes, xattr_iv)
            .map_err(|e| {
                error!("Failed to encrypt xattr name: {}", e);
                libc::EIO
            })?;
        let c_name = std::ffi::CString::new(xattr_name::encode(&encrypted_name))
            .map_err(|_| libc::EINVAL)?;

        // The caller's size limit is applied by the trait wrapper against the
        // decrypted length.
        let encrypted_value = read_stored_xattr(&c_path, &c_name).map_err(|e| e.raw())?;
        self.cipher
            .decrypt_xattr_value(&encrypted_value, xattr_iv)
            .map_err(|e| {
                error!("Failed to decrypt xattr value: {}", e);
                libc::EIO
            })
    }

    fn listxattr_impl(&self, state: &FileState, path: &Path) -> Result<Vec<u8>, libc::c_int> {
        if !self.config.xattrs_available() {
            // As on a filesystem without extended attributes.
            return Ok(Vec::new());
        }

        let (real_path, _) = self.encrypt_path(path)?;
        self.record_backing("path", &real_path);
        let c_path = c_path(&real_path).map_err(|e| e.raw())?;

        // The caller's size limit is applied by the trait wrapper against the
        // decrypted list length.
        let names = passthrough::listxattr_names_nofollow(&c_path).map_err(|e| e.raw())?;
        let mut decrypted_list = Vec::new();

        if !self.config.encrypts_xattrs() {
            // Legacy volumes store attributes as-is, like C++ EncFS. Names
            // under the encfs prefix are encrypted copies an earlier build
            // stored, which nothing reads any more.
            for name in names {
                if !name.starts_with(xattr_name::PREFIX.as_bytes()) {
                    decrypted_list.extend_from_slice(&name);
                    decrypted_list.push(0);
                }
            }
            return Ok(decrypted_list);
        }

        // Only read the seed when there is something to decrypt with it.
        // Reading it needs read access to the entry, which listing names
        // doesn't; without that access the encrypted names are left out
        // (reading their values would be refused anyway) rather than failing
        // the whole list.
        let xattr_iv = if names.iter().any(|n| xattr_name::is_encrypted_name(n)) {
            match self.xattr_iv(state, &c_path) {
                Err(libc::EACCES) => {
                    debug!(
                        "Seed of {:?} unreadable; listing plain names only",
                        self.backing_name(&real_path)
                    );
                    None
                }
                other => other?,
            }
        } else {
            None
        };

        for name_bytes in names {
            if name_bytes == xattr_name::IV_SEED_NAME.as_bytes() {
                continue;
            }
            if self.config.is_plaintext_xattr(&name_bytes) {
                decrypted_list.extend_from_slice(&name_bytes);
                decrypted_list.push(0);
                continue;
            }
            let Ok(name_str) = std::str::from_utf8(&name_bytes) else {
                continue;
            };
            let Some(encoded) = name_str.strip_prefix(xattr_name::PREFIX) else {
                // Not stored by encfs (the system adds some on macOS).
                if !is_apple_xattr(name_str) {
                    warn!("Found non-encfs xattr on disk: {}, skipping", name_str);
                }
                continue;
            };
            let Some(xattr_iv) = xattr_iv else {
                // Stored in the retired path-IV format; unreadable.
                debug!(
                    "Skipping xattr without a seed on {:?}: {}",
                    self.backing_name(&real_path),
                    name_str
                );
                continue;
            };
            let decrypted = xattr_name::decode(encoded)
                .and_then(|encrypted| self.cipher.decrypt_xattr_name(&encrypted, xattr_iv).ok());
            match decrypted {
                Some(name) => {
                    decrypted_list.extend_from_slice(&name);
                    decrypted_list.push(0);
                }
                None => warn!("Failed to decrypt xattr name: {}", name_str),
            }
        }

        Ok(decrypted_list)
    }

    fn removexattr_impl(&self, state: &FileState, path: &Path, name: &OsStr) -> OpResult {
        self.ensure_writable()?;
        if !self.config.xattrs_available() {
            return Err(libc::ENOTSUP);
        }

        let (real_path, _) = self.encrypt_path(path)?;
        self.record_backing("path", &real_path);
        let c_path = c_path(&real_path).map_err(|e| e.raw())?;
        let name_bytes = name.as_bytes();

        if !self.config.encrypts_xattrs() || self.config.is_plaintext_xattr(name_bytes) {
            // Legacy volumes store attributes as-is, like C++ EncFS, as do
            // V7 volumes for names under a configured plaintext prefix.
            let c_name = std::ffi::CString::new(name_bytes).map_err(|_| libc::EINVAL)?;
            return passthrough::removexattr_nofollow(&c_path, &c_name).map_err(|e| e.raw());
        }

        // The seed stays after the last attribute goes: it is harmless, and
        // removing it would race a concurrent setxattr that just read it.
        let xattr_iv = self.xattr_iv(state, &c_path)?.ok_or(Errno::ENOATTR.raw())?;
        let encrypted_name = self
            .cipher
            .encrypt_xattr_name(name_bytes, xattr_iv)
            .map_err(|e| {
                error!("Failed to encrypt xattr name: {}", e);
                libc::EIO
            })?;
        let c_name = std::ffi::CString::new(xattr_name::encode(&encrypted_name))
            .map_err(|_| libc::EINVAL)?;
        passthrough::removexattr_nofollow(&c_path, &c_name).map_err(|e| e.raw())
    }

    /// The IV for the encrypted extended attributes of the inode at
    /// `c_path`, whose node state is `state`, derived from the seed stored on
    /// it (see [`xattr_name::IV_SEED_NAME`]) and cached in `state`. `None`
    /// when it has no seed, and so no attributes this build can read.
    ///
    /// The node state stands for the inode at `c_path` even after a rename
    /// that copied the entry to a new inode: the copy carries the seed, so
    /// the IV is the same.
    #[instrument(level = "trace", skip_all)]
    fn xattr_iv(&self, state: &FileState, c_path: &CStr) -> Result<Option<u64>, libc::c_int> {
        if let Some(iv) = state.cached_xattr_iv() {
            return Ok(Some(iv));
        }
        let Some(seed) = read_iv_seed(c_path, &self.root)? else {
            return Ok(None);
        };
        let iv = self.xattr_iv_from_seed(&seed)?;
        state.set_cached_xattr_iv(Some(iv));
        Ok(Some(iv))
    }

    /// As [`EncFs::xattr_iv`], first storing a fresh random seed on an inode
    /// that has none. Concurrent callers agree on one seed: it is created
    /// exclusively, and a caller that loses reads the winner's.
    #[instrument(level = "trace", skip_all)]
    fn xattr_iv_or_create(&self, state: &FileState, c_path: &CStr) -> Result<u64, libc::c_int> {
        if let Some(iv) = self.xattr_iv(state, c_path)? {
            return Ok(iv);
        }
        #[cfg(target_os = "freebsd")]
        let _guard = self
            .xattr_seed_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mut seed = [0u8; xattr_name::IV_SEED_LEN];
        getrandom::fill(&mut seed).map_err(|e| {
            error!("Failed to generate xattr IV seed: {}", e);
            libc::EIO
        })?;
        match passthrough::setxattr_nofollow(c_path, xattr_name::IV_SEED_CNAME, &seed, XATTR_CREATE)
        {
            Ok(()) => {
                let iv = self.xattr_iv_from_seed(&seed)?;
                state.set_cached_xattr_iv(Some(iv));
                Ok(iv)
            }
            Err(e) if e == Errno::EEXIST => self.xattr_iv(state, c_path)?.ok_or(libc::EIO),
            Err(e) => Err(e.raw()),
        }
    }

    #[instrument(level = "trace", skip_all)]
    fn xattr_iv_from_seed(&self, seed: &[u8; xattr_name::IV_SEED_LEN]) -> Result<u64, libc::c_int> {
        self.cipher.xattr_iv(seed).map_err(|e| {
            error!("Failed to derive xattr IV: {}", e);
            libc::EIO
        })
    }

    /// Drops the xattr IV cached for the inode at `real_path`. It may be an
    /// existing inode whose seed was just replaced, or a new one under a
    /// deleted inode's number: a live state for it must not keep an IV
    /// cached before.
    #[instrument(level = "trace", skip_all)]
    fn forget_xattr_iv_of(&self, real_path: &Path) {
        if self.config.encrypts_xattrs()
            && let Ok(meta) = fs::symlink_metadata(real_path)
        {
            self.file_states.forget_xattr_iv((meta.dev(), meta.ino()));
        }
    }
}

/// Records a file mode, in octal, in a filesystem operation's tracing span.
fn trace_mode(mode: u32) -> tracing::field::DisplayValue<String> {
    tracing::field::display(format!("{mode:o}"))
}

/// OTLP integer attributes are signed 64-bit. Keep larger unsigned values
/// as decimal text and leave absent values unrecorded.
enum TraceUnsigned<T: std::fmt::Display> {
    Signed(i64),
    Decimal(tracing::field::DisplayValue<T>),
    Absent,
}

impl<T: Copy + TryInto<i64> + std::fmt::Display> TraceUnsigned<T> {
    fn new(value: T) -> Self {
        match value.try_into() {
            Ok(value) => Self::Signed(value),
            Err(_) => Self::Decimal(tracing::field::display(value)),
        }
    }

    fn optional(value: Option<T>) -> Self {
        value.map_or(Self::Absent, Self::new)
    }

    fn as_value(&self) -> &dyn tracing::Value {
        match self {
            Self::Signed(value) => value,
            Self::Decimal(value) => value,
            Self::Absent => &Empty,
        }
    }
}

fn trace_request_id(caller: &Request) -> TraceUnsigned<u64> {
    TraceUnsigned::optional(caller.correlation_id.map(|id| id.get()))
}

/// Tracing of filesystem operations. Spans name entries only by backing
/// path, never by plaintext name: each operation declares its `path` (and
/// `new_path`, for rename and link) empty, and records it once, where it
/// resolves the entry to its backing path.
impl EncFs {
    /// How the backing path `real_path` is named in logs and spans: relative
    /// to the volume root, so only encrypted names show, and nothing of
    /// where the volume is.
    fn backing_name(&self, real_path: &Path) -> PathBuf {
        backing_name(&self.root, real_path)
    }

    /// How the backing path `real_path` appears in a span: as
    /// [`Self::backing_name`] names it, formatted once, since it is recorded
    /// for every operation.
    fn trace_backing(&self, real_path: &Path) -> tracing::field::DisplayValue<String> {
        tracing::field::display(match real_path.strip_prefix(&self.root) {
            Ok(relative) => format!("/{}", relative.display()),
            Err(_) => real_path.display().to_string(),
        })
    }

    /// Records `real_path` as the current operation's `field`.
    fn record_backing(&self, field: &'static str, real_path: &Path) {
        let span = Span::current();
        if !span.is_disabled() {
            span.record(field, self.trace_backing(real_path));
        }
    }
}

/// The backing path `real_path` as logs, errors and `encfsctl` name it:
/// relative to the volume `root`, as `/` followed by the encrypted names
/// under it, so nothing of where the volume is shows. A path outside the
/// root is left as it is.
pub fn backing_name(root: &Path, real_path: &Path) -> PathBuf {
    match real_path.strip_prefix(root) {
        Ok(relative) => Path::new("/").join(relative),
        Err(_) => real_path.to_path_buf(),
    }
}

impl rpc::Mount for EncFs {
    #[instrument(level = "trace", skip_all)]
    fn info(&self) -> rpc::Info {
        rpc::Info::new(
            &self.root,
            self.mount_point.as_deref(),
            self.read_only,
            &self.config,
            self.idle_lock.as_ref(),
        )
    }

    #[instrument(level = "trace", skip_all)]
    fn lock(&self) -> Option<rpc::IdleLockInfo> {
        let lock = self.idle_lock.as_ref()?;
        lock.lock();
        Some(rpc::IdleLockInfo::from(lock))
    }
}

impl PathFilesystem for EncFs {
    type NodeState = FileState;
    type Handle = FileHandle;
    type DirHandle = ();

    // POSIX record locks are deliberately left to the kernel. Forwarding them
    // would mean taking every client's lock with `fcntl` in this one daemon
    // process, and POSIX locks are keyed by (process, inode): two clients could
    // never conflict, and either one closing a handle would drop the other's
    // locks. Leaving `getlk`/`setlk` unimplemented keeps `FUSE_POSIX_LOCKS` out
    // of the INIT reply, so the kernel enforces locks locally with the right
    // per-process semantics.
    const SUPPORTS_POSIX_LOCKS: bool = false;
    const SUPPORTS_FLOCK: bool = true;
    const SUPPORTS_READDIRPLUS: bool = true;

    /// A root whose backing directory cannot be stat'd is a broken mount, so
    /// rather than fail here (which the runtime cannot report) fall back to a
    /// sentinel key; every operation through it will fail on its own.
    #[instrument(level = "trace", skip_all)]
    fn root_state(&mut self) -> Arc<FileState> {
        let key = fs::symlink_metadata(&self.root)
            .map(|metadata| (metadata.dev(), metadata.ino()))
            .unwrap_or_default();
        self.file_states.get_by_key(key)
    }

    /// Applies the idle lock. This runs before typed-fuse takes its locks:
    /// namespace changes hold its exclusive one, so a request waiting there
    /// for Touch ID would stall every other request.
    ///
    /// Control requests to the mount ([`rpc::is_request_admission`]) skip the
    /// lock: getxattr of one is answered while locked, and setxattr or
    /// removexattr of one fails with `EPERM` either way, so prompting for it
    /// could only unlock the mount for a call that can't succeed.
    #[instrument(level = "trace", skip_all)]
    fn admit(&self, request: &Admission<'_>) -> Result<(), Errno> {
        let Some(lock) = &self.idle_lock else {
            return Ok(());
        };
        if rpc::is_request_admission(request) {
            return Ok(());
        }
        Ok(lock.check(Access::for_op(request.op()), request.caller().pid)?)
    }

    fn init(&self, _conn: &mut typed_fuse::ConnInfo) {
        debug!("init");
    }

    fn destroy(&self) {
        debug!("destroy");
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn lookup(
        &self,
        parent: PathNodeRef<'_, FileState>,
        name: &OsStr,
        caller: &Request,
    ) -> Result<Option<PathEntry<FileState>>, Errno> {
        let path = parent.path().ok_or(Errno::ENOENT)?.join(name);
        match self.attr_and_key_for_path(Some(&path), None, true) {
            Ok((attr, key)) => Ok(Some(PathEntry::new(attr, self.file_states.get_by_key(key)))),
            Err(libc::ENOENT) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            fh = handle.is_some(),
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn getattr(
        &self,
        node: PathNodeRef<'_, FileState>,
        handle: Option<&FileHandle>,
        caller: &Request,
    ) -> Result<FileAttr, Errno> {
        Ok(self.attr_and_key_for_path(node.path(), handle, true)?.0)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            size = TraceUnsigned::optional(set_attr.size).as_value(),
            mode = set_attr.mode.map(trace_mode),
            uid = set_attr.uid.map(i64::from),
            gid = set_attr.gid.map(i64::from),
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn setattr(
        &self,
        node: PathNodeRef<'_, FileState>,
        handle: Option<&FileHandle>,
        set_attr: &SetAttr,
        caller: &Request,
    ) -> Result<FileAttr, Errno> {
        let path = node.path();
        if let Some(size) = set_attr.size {
            self.do_truncate(path, handle, size)?;
        }
        if let Some(mode) = set_attr.mode {
            self.do_chmod(path, handle, mode)?;
        }
        if set_attr.uid.is_some() || set_attr.gid.is_some() {
            self.do_chown(path, handle, set_attr.uid, set_attr.gid)?;
        }
        if set_attr.atime.is_some() || set_attr.mtime.is_some() {
            let resolve_time = |time: Option<TimeOrNow>| {
                time.map(|time| match time {
                    TimeOrNow::SpecificTime(time) => time,
                    TimeOrNow::Now => SystemTime::now(),
                })
            };
            self.do_utimens(
                *caller,
                path,
                handle,
                resolve_time(set_attr.atime),
                resolve_time(set_attr.mtime),
            )?;
        }
        Ok(self.attr_and_key_for_path(path, handle, true)?.0)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            mask = mask,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn access(
        &self,
        node: PathNodeRef<'_, FileState>,
        mask: i32,
        caller: &Request,
    ) -> Result<(), Errno> {
        let path = node.path().ok_or(Errno::ENOENT)?;
        Ok(self.access_impl(*caller, path, mask as u32)?)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(req = trace_request_id(caller).as_value(), pid = i64::from(caller.pid)),
        err(level = "debug")
    )]
    fn statfs(&self, _path: &Path, caller: &Request) -> Result<ReplyStatFs, Errno> {
        Ok(self.statfs_impl()?)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn readlink(
        &self,
        node: PathNodeRef<'_, FileState>,
        caller: &Request,
    ) -> Result<PathBuf, Errno> {
        use std::os::unix::ffi::OsStringExt;
        let path = node.path().ok_or(Errno::ENOENT)?;
        Ok(PathBuf::from(OsString::from_vec(self.readlink_impl(path)?)))
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn symlink(
        &self,
        parent: PathNodeRef<'_, FileState>,
        name: &OsStr,
        target: &Path,
        caller: &Request,
    ) -> Result<PathEntry<FileState>, Errno> {
        let parent = parent.path().ok_or(Errno::ENOENT)?;
        Ok(self.symlink_impl(parent, name, target)?)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            new_path = Empty,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn link(
        &self,
        node: PathNodeRef<'_, FileState>,
        new_parent: PathNodeRef<'_, FileState>,
        new_name: &OsStr,
        caller: &Request,
    ) -> Result<FileAttr, Errno> {
        let path = node.path().ok_or(Errno::ENOENT)?;
        let new_parent = new_parent.path().ok_or(Errno::ENOENT)?;
        Ok(self.link_impl(path, new_parent, new_name)?)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            mode = trace_mode(mode),
            rdev = i64::from(rdev),
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn mknod(
        &self,
        parent: PathNodeRef<'_, FileState>,
        name: &OsStr,
        mode: u32,
        rdev: u32,
        _umask: u32,
        caller: &Request,
    ) -> Result<PathEntry<FileState>, Errno> {
        let parent = parent.path().ok_or(Errno::ENOENT)?;
        Ok(self.mknod_impl(*caller, parent, name, mode, rdev)?)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            mode = trace_mode(mode),
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn mkdir(
        &self,
        parent: PathNodeRef<'_, FileState>,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        caller: &Request,
    ) -> Result<PathEntry<FileState>, Errno> {
        let parent = parent.path().ok_or(Errno::ENOENT)?;
        Ok(self.mkdir_impl(*caller, parent, name, mode)?)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn unlink(
        &self,
        parent: PathNodeRef<'_, FileState>,
        name: &OsStr,
        caller: &Request,
    ) -> Result<(), Errno> {
        let parent = parent.path().ok_or(Errno::ENOENT)?;
        Ok(self.unlink_impl(parent, name)?)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn rmdir(
        &self,
        parent: PathNodeRef<'_, FileState>,
        name: &OsStr,
        caller: &Request,
    ) -> Result<(), Errno> {
        let parent = parent.path().ok_or(Errno::ENOENT)?;
        Ok(self.rmdir_impl(parent, name)?)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            new_path = Empty,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn rename(
        &self,
        parent: PathNodeRef<'_, FileState>,
        name: &OsStr,
        new_parent: PathNodeRef<'_, FileState>,
        new_name: &OsStr,
        caller: &Request,
    ) -> Result<(), Errno> {
        let parent = parent.path().ok_or(Errno::ENOENT)?;
        let new_parent = new_parent.path().ok_or(Errno::ENOENT)?;
        Ok(self.rename_internal(parent, name, new_parent, new_name)?)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn opendir(
        &self,
        node: PathNodeRef<'_, FileState>,
        _flags: i32,
        caller: &Request,
    ) -> Result<Opened<()>, Errno> {
        let path = node.path().ok_or(Errno::ENOENT)?;
        self.check_listable(path)?;
        Ok(Opened::new(()))
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn list_dir(
        &self,
        node: PathNodeRef<'_, FileState>,
        _handle: &(),
        caller: &Request,
    ) -> Result<DirBuffer<FileState>, Errno> {
        let path = node.path().ok_or(Errno::ENOENT)?;
        Ok(self.directory_snapshot(path)?)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            flags = flags,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn open(
        &self,
        node: PathNodeRef<'_, FileState>,
        flags: i32,
        caller: &Request,
    ) -> Result<Opened<FileHandle>, Errno> {
        let path = node.path().ok_or(Errno::ENOENT)?;
        Ok(Opened::new(self.open_impl(path, flags as u32)?))
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = self.trace_backing(&handle.backing_path),
            offset = TraceUnsigned::new(offset).as_value(),
            size = TraceUnsigned::new(size).as_value(),
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn read<'a>(
        &'a self,
        node: PathNodeRef<'_, FileState>,
        handle: &'a FileHandle,
        offset: u64,
        size: usize,
        caller: &Request,
    ) -> Result<Cow<'a, [u8]>, Errno> {
        let size = u32::try_from(size).unwrap_or(u32::MAX);
        Ok(Cow::Owned(self.read_impl(
            node.path(),
            handle,
            offset,
            size,
        )?))
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = self.trace_backing(&handle.backing_path),
            offset = TraceUnsigned::new(offset).as_value(),
            len = TraceUnsigned::new(data.len()).as_value(),
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn write(
        &self,
        node: PathNodeRef<'_, FileState>,
        handle: &FileHandle,
        data: &[u8],
        offset: u64,
        caller: &Request,
    ) -> Result<usize, Errno> {
        Ok(self.write_impl(node.path(), handle, offset, data)? as usize)
    }

    /// The same no-op as the default, given a span so traces pair every
    /// open with its close.
    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = self.trace_backing(&handle.backing_path),
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn flush(
        &self,
        _node: PathNodeRef<'_, FileState>,
        handle: &FileHandle,
        caller: &Request,
    ) -> Result<(), Errno> {
        Ok(())
    }

    /// Drops the handle, as the default does, inside a span.
    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = self.trace_backing(&handle.backing_path),
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn release(
        &self,
        _node: PathNodeRef<'_, FileState>,
        handle: FileHandle,
        caller: &Request,
    ) -> Result<(), Errno> {
        drop(handle);
        Ok(())
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = self.trace_backing(&handle.backing_path),
            datasync = datasync,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn fsync(
        &self,
        _node: PathNodeRef<'_, FileState>,
        handle: &FileHandle,
        datasync: bool,
        caller: &Request,
    ) -> Result<(), Errno> {
        let sync_result = if datasync {
            handle.file.sync_data()
        } else {
            handle.file.sync_all()
        };
        sync_result.map_err(|e| e.raw_os_error().unwrap_or(libc::EIO).into())
    }

    /// Syncs the backing directory, opened here rather than held open by
    /// every directory handle for the sake of this rare call.
    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            datasync = datasync,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn fsyncdir(
        &self,
        node: PathNodeRef<'_, FileState>,
        _handle: &(),
        datasync: bool,
        caller: &Request,
    ) -> Result<(), Errno> {
        let path = node.path().ok_or(Errno::ENOENT)?;
        let (real_path, _) = self.encrypt_path(path)?;
        self.record_backing("path", &real_path);
        // Without read access the open fails and the caller is told, rather
        // than led to believe the directory was synced when it wasn't.
        diriv::open_dir_to_sync(&real_path)
            .and_then(|dir| diriv::sync_file(&dir, datasync))
            .map_err(|e| {
                warn!("fsyncdir {:?} failed: {}", self.backing_name(&real_path), e);
                Errno::from(io_errno(e))
            })
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = self.trace_backing(&handle.backing_path),
            operation = operation,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn flock(
        &self,
        _node: PathNodeRef<'_, FileState>,
        handle: &FileHandle,
        operation: i32,
        caller: &Request,
    ) -> Result<(), Errno> {
        let result = unsafe { libc::flock(handle.file.as_raw_fd(), operation) };
        if result == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error().into())
        }
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            mode = trace_mode(mode),
            flags = flags,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn create(
        &self,
        parent: PathNodeRef<'_, FileState>,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        flags: i32,
        caller: &Request,
    ) -> Result<(PathEntry<FileState>, Opened<FileHandle>), Errno> {
        let parent = parent.path().ok_or(Errno::ENOENT)?;
        let (entry, handle) = self.create_impl(*caller, parent, name, mode, flags as u32)?;
        Ok((entry, Opened::new(handle)))
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            len = TraceUnsigned::new(value.len()).as_value(),
            flags = flags,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn setxattr(
        &self,
        node: PathNodeRef<'_, FileState>,
        name: &OsStr,
        value: &[u8],
        flags: i32,
        caller: &Request,
    ) -> Result<(), Errno> {
        let path = node.path().ok_or(Errno::ENOENT)?;
        rpc::refuse_write(path, name)?;
        Ok(self.setxattr_impl(node.state(), path, name, value, flags as u32, 0)?)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            size = TraceUnsigned::new(size).as_value(),
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn getxattr(
        &self,
        node: PathNodeRef<'_, FileState>,
        name: &OsStr,
        size: usize,
        caller: &Request,
    ) -> Result<ReplyXAttr, Errno> {
        let path = node.path().ok_or(Errno::ENOENT)?;
        if rpc::is_request(path, name) {
            debug!("rpc: {:?} from pid {}", name, caller.pid);
            return ReplyXAttr::sized(rpc::respond(name, caller.uid, self)?, size);
        }
        ReplyXAttr::sized(self.getxattr_impl(node.state(), path, name)?, size)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            size = TraceUnsigned::new(size).as_value(),
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn listxattr(
        &self,
        node: PathNodeRef<'_, FileState>,
        size: usize,
        caller: &Request,
    ) -> Result<ReplyXAttr, Errno> {
        let path = node.path().ok_or(Errno::ENOENT)?;
        let list = self.listxattr_impl(node.state(), path)?;
        ReplyXAttr::sized(rpc::without_requests(path, list), size)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            req = trace_request_id(caller).as_value(),
            path = Empty,
            pid = i64::from(caller.pid),
        ),
        err(level = "debug")
    )]
    fn removexattr(
        &self,
        node: PathNodeRef<'_, FileState>,
        name: &OsStr,
        caller: &Request,
    ) -> Result<(), Errno> {
        let path = node.path().ok_or(Errno::ENOENT)?;
        rpc::refuse_write(path, name)?;
        Ok(self.removexattr_impl(node.state(), path, name)?)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EncFs, FILE_STATE_SWEEP_FLOOR, FileHandle, FileState, FileStates, XATTR_READ_GUESS,
        is_apple_xattr, open_regular_nofollow, read_iv_seed, read_stored_xattr,
    };
    use crate::config::{EncfsConfig, Interface};
    use crate::crypto::file_iv::FileIv;
    use crate::crypto::ssl::SslCipher;
    use crate::idle_lock::{Authenticator, IdleLock};
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use typed_fuse::{Caller, Errno, PathFilesystem, PathNodeRef};

    fn table_len(states: &FileStates) -> usize {
        states.table.lock().unwrap().entries.len()
    }

    #[test]
    fn same_inode_shares_one_state() {
        let states = FileStates::default();
        let a = states.get_by_key((1, 42));
        let b = states.get_by_key((1, 42));
        assert!(std::sync::Arc::ptr_eq(&a, &b));

        // Same inode number on a different device is a different file.
        let c = states.get_by_key((2, 42));
        assert!(!std::sync::Arc::ptr_eq(&a, &c));
    }

    #[test]
    fn state_is_recreated_after_last_reference_drops() {
        let states = FileStates::default();
        let first = states.get_by_key((1, 7));
        let weak = Arc::downgrade(&first);
        drop(first);
        assert!(weak.upgrade().is_none());
        let second = states.get_by_key((1, 7));
        assert!(Arc::ptr_eq(&second, &states.get_by_key((1, 7))));
    }

    #[test]
    fn dead_entries_are_swept() {
        let states = FileStates::default();

        // Churn well past the sweep floor with no live references.
        for ino in 0..(FILE_STATE_SWEEP_FLOOR as u64 * 8) {
            drop(states.get_by_key((1, ino)));
        }
        assert!(
            table_len(&states) <= FILE_STATE_SWEEP_FLOOR + 1,
            "dead entries accumulated: {}",
            table_len(&states)
        );

        // Live references must survive a sweep.
        let live: Vec<_> = (0..10).map(|ino| states.get_by_key((2, ino))).collect();
        for ino in 0..(FILE_STATE_SWEEP_FLOOR as u64 * 8) {
            drop(states.get_by_key((3, ino)));
        }
        for (ino, state) in live.iter().enumerate() {
            assert!(std::sync::Arc::ptr_eq(
                state,
                &states.get_by_key((2, ino as u64))
            ));
        }
    }

    #[test]
    fn recognizes_apple_xattrs() {
        assert!(is_apple_xattr("com.apple.provenance"));
        assert!(!is_apple_xattr("user.encfs.attribute"));
        assert!(!is_apple_xattr("com.example.attribute"));
    }

    fn test_fs() -> EncFs {
        let interface = Interface {
            name: "ssl/aes".to_string(),
            major: 3,
            minor: 0,
            age: 0,
        };
        let mut cipher = SslCipher::new(&interface, 192).unwrap();
        cipher.set_key(&[1u8; 24], &[2u8; 16]);
        EncFs::new(
            PathBuf::new(),
            Box::new(cipher),
            EncfsConfig::test_default(),
        )
    }

    fn test_caller() -> Caller {
        Caller {
            pid: 1,
            gid: 0,
            uid: 0,
            umask: 0,
            correlation_id: None,
        }
    }

    /// While a mkdir waits on the idle lock's prompt, metadata requests are
    /// still answered: the wait happens in `admit`, outside the adapter's
    /// exclusive lock that mkdir takes.
    #[test]
    fn metadata_is_answered_while_a_namespace_change_waits_to_unlock() {
        use std::sync::{Condvar, Mutex, mpsc};

        /// Signals when a prompt starts, then fails it once released.
        struct Blocked {
            entered: Mutex<mpsc::Sender<()>>,
            released: Arc<(Mutex<bool>, Condvar)>,
        }

        impl Authenticator for Blocked {
            fn authenticate(&self) -> Result<(), String> {
                self.entered.lock().unwrap().send(()).unwrap();
                let (released, cvar) = &*self.released;
                drop(cvar.wait_while(released.lock().unwrap(), |r| !*r).unwrap());
                Err("cancelled".into())
            }
        }

        let root = tempfile::tempdir().unwrap();
        let (entered, prompted) = mpsc::channel();
        let released = Arc::new((Mutex::new(false), Condvar::new()));
        let auth = Blocked {
            entered: Mutex::new(entered),
            released: Arc::clone(&released),
        };
        // Locked from the start.
        let runtime = Arc::new(idle_locked_runtime(root.path(), Duration::ZERO, auth));
        let caller = test_caller();

        let request = Arc::clone(&runtime);
        let creator = std::thread::spawn(move || {
            request
                .mkdir(1, OsStr::new("new"), 0o700, 0, &caller)
                .map(|_| ())
        });
        prompted.recv_timeout(Duration::from_secs(5)).unwrap();

        let (done, answered) = mpsc::channel();
        let request = Arc::clone(&runtime);
        let metadata = std::thread::spawn(move || {
            let result = request
                .getattr(1, None, &caller)
                .and_then(|_| request.access(1, libc::R_OK, &caller))
                .and_then(|()| request.statfs(1, &caller));
            done.send(result.map(|_| ())).unwrap();
        });
        let answered = answered.recv_timeout(Duration::from_secs(5));
        // Release before asserting, so a failure can't leave threads blocked.
        *released.0.lock().unwrap() = true;
        released.1.notify_all();
        let answered = answered.expect("metadata waited behind the prompt");
        assert_eq!(answered, Ok(()), "metadata request failed");
        metadata.join().unwrap();
        assert_eq!(creator.join().unwrap(), Err(Errno::EACCES));
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }

    /// An authenticator that counts its prompts and fails them.
    struct Counting(Arc<AtomicUsize>);

    impl Authenticator for Counting {
        fn authenticate(&self) -> Result<(), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err("cancelled".into())
        }
    }

    type TestRuntime = typed_fuse_core::Runtime<typed_fuse::PathNodeFs<EncFs>>;

    /// A runtime (so `admit` runs) over `root` with an idle lock of
    /// `timeout` that authenticates with `auth`.
    fn idle_locked_runtime(
        root: &Path,
        timeout: Duration,
        auth: impl Authenticator + 'static,
    ) -> TestRuntime {
        let mut fs = test_fs();
        fs.root = root.to_path_buf();
        let fs = fs.with_idle_lock(IdleLock::new(timeout, Box::new(auth), Vec::new()));
        typed_fuse_core::Runtime::new(typed_fuse::PathNodeFs::new(fs))
    }

    /// The reply to a control request on the root, through the runtime.
    fn rpc_via(runtime: &TestRuntime, name: &str) -> serde_json::Value {
        match runtime
            .getxattr(1, OsStr::new(name), 4096, &test_caller())
            .unwrap()
        {
            typed_fuse::XattrReply::Data(data) => serde_json::from_slice(&data).unwrap(),
            typed_fuse::XattrReply::Size(_) => panic!("size reply to a sized read"),
        }
    }

    /// A locked mount refuses attribute reads but answers control requests,
    /// without prompting.
    #[test]
    fn control_requests_are_answered_while_locked() {
        let root = tempfile::tempdir().unwrap();
        // The test config stores attributes as-is, so set one directly.
        set_raw_xattr(root.path(), c"user.color", b"red");
        let prompts = Arc::default();
        // Locked from the start.
        let runtime =
            idle_locked_runtime(root.path(), Duration::ZERO, Counting(Arc::clone(&prompts)));
        let caller = test_caller();

        assert_eq!(
            runtime
                .getxattr(1, OsStr::new("user.color"), 4096, &caller)
                .map(|_| ()),
            Err(Errno::EACCES)
        );
        assert_eq!(
            runtime.listxattr(1, 4096, &caller).map(|_| ()),
            Err(Errno::EACCES)
        );
        let reply = rpc_via(&runtime, "user.encfs.rpc.info");
        assert_eq!(reply["ok"], true, "{reply}");
        assert_eq!(reply["result"]["idle_lock"]["locked"], true);
        assert_eq!(reply["result"]["idle_lock"]["timeout_secs"], 0);
        // Writes to request names fail as they do unlocked, without a prompt
        // that could unlock the mount for a call that can't succeed.
        let info = OsStr::new("user.encfs.rpc.info");
        assert_eq!(
            runtime.setxattr(1, info, b"x", 0, &caller),
            Err(Errno::EPERM)
        );
        assert_eq!(runtime.removexattr(1, info, &caller), Err(Errno::EPERM));
        assert_eq!(prompts.load(Ordering::SeqCst), 0);
    }

    /// A `lock` request makes the next data operation prompt, long before the
    /// idle timeout, and `info` reports the lock.
    #[test]
    fn a_lock_request_makes_data_access_prompt() {
        let root = tempfile::tempdir().unwrap();
        let prompts = Arc::default();
        let runtime = idle_locked_runtime(
            root.path(),
            Duration::from_secs(3600),
            Counting(Arc::clone(&prompts)),
        );
        let caller = test_caller();
        let prompted = || prompts.load(Ordering::SeqCst);

        runtime
            .mkdir(1, OsStr::new("before"), 0o700, 0, &caller)
            .unwrap();
        let locked = |reply: &serde_json::Value| reply["result"]["idle_lock"]["locked"].clone();
        assert_eq!(locked(&rpc_via(&runtime, "user.encfs.rpc.info")), false);
        let reply = rpc_via(&runtime, "user.encfs.rpc.lock");
        assert_eq!(reply["ok"], true, "{reply}");
        assert_eq!(reply["result"]["locked"], true);
        assert_eq!(reply["result"]["timeout_secs"], 3600);
        assert_eq!(locked(&rpc_via(&runtime, "user.encfs.rpc.info")), true);
        assert_eq!(prompted(), 0);

        assert_eq!(
            runtime
                .mkdir(1, OsStr::new("after"), 0o700, 0, &caller)
                .map(|_| ()),
            Err(Errno::EACCES)
        );
        assert_eq!(prompted(), 1);
        assert!(!root.path().join("after").exists());
    }

    #[test]
    fn flush_is_a_noop_and_fsync_forwards_backing_file_errors() {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::close(fds[0]) }, 0);

        // A pipe does not support synchronization. Using it as the backing
        // file proves fsync issues real sync syscalls rather than inheriting
        // PathFilesystem's successful no-op default. The errno differs across
        // platforms, so the regression condition is simply that it
        // propagates. (fsyncdir treats an unsupported sync as needing none, so
        // `diriv::sync_file` is tested on its own.)
        let handle = FileHandle {
            file: unsafe { File::from_raw_fd(fds[1]) },
            headerless_iv: FileIv::from_u64(0),
            state: Arc::new(FileState::new()),
            backing_path: PathBuf::new(),
            writable: true,
        };
        let fs = test_fs();
        let caller = test_caller();

        let node = || PathNodeRef::new(None, &handle.state);

        assert!(fs.flush(node(), &handle, &caller).is_ok());
        assert!(fs.fsync(node(), &handle, false, &caller).is_err());
        assert!(fs.fsync(node(), &handle, true, &caller).is_err());
    }

    /// fsyncdir opens the node's backing directory to sync it, so it fails
    /// once that is gone, unlike PathFilesystem's successful no-op default.
    #[test]
    fn fsyncdir_syncs_the_backing_directory() {
        let vol = DirIvVolume::new("fsyncdir");
        let dir = Path::new("/dir");
        vol.fs
            .mkdir_impl(caller(), Path::new("/"), OsStr::new("dir"), 0o755)
            .unwrap();
        let state = Arc::new(FileState::new());
        let node = || PathNodeRef::new(Some(dir), &state);
        let caller = test_caller();
        assert!(vol.fs.fsyncdir(node(), &(), false, &caller).is_ok());
        assert!(vol.fs.fsyncdir(node(), &(), true, &caller).is_ok());

        // One it can't open for reading is an error, not a silent skip.
        use std::os::unix::fs::PermissionsExt;
        let (real, _) = vol.fs.encrypt_path(dir).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o300)).unwrap();
        // Root reads it regardless of its mode.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(
                vol.fs.fsyncdir(node(), &(), false, &caller),
                Err(Errno::EACCES)
            );
        }
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::fs::remove_dir_all(&real).unwrap();
        assert_eq!(
            vol.fs.fsyncdir(node(), &(), false, &caller),
            Err(Errno::ENOENT)
        );
    }

    /// A directory IV volume in a fresh temporary directory.
    struct DirIvVolume {
        root: PathBuf,
        config: EncfsConfig,
        fs: EncFs,
    }

    impl DirIvVolume {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "encfs_fs_diriv_{}_{}",
                name,
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir(&root).unwrap();
            crate::diriv::ensure_root(&root, true).unwrap();
            let mut config = EncfsConfig::standard_v7();
            config.chained_name_iv = false;
            config.directory_iv = true;
            config.external_iv_chaining = false;
            config.minimum_reader_version = config.required_v7_reader_version();
            let fs = Self::mount(&root, &config);
            Self { root, config, fs }
        }

        /// A volume with `config`, in either name IV mode.
        fn with_config(name: &str, config: EncfsConfig) -> Self {
            let root = std::env::temp_dir().join(format!(
                "encfs_fs_volume_{}_{}",
                name,
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir(&root).unwrap();
            if config.directory_iv {
                crate::diriv::ensure_root(&root, true).unwrap();
            }
            let fs = Self::mount(&root, &config);
            Self { root, config, fs }
        }

        fn mount(root: &Path, config: &EncfsConfig) -> EncFs {
            let cipher = config.cipher_with_volume_key(&[3u8; 48]).unwrap();
            EncFs::new(root.to_path_buf(), cipher, config.clone())
        }

        /// Asserts that every entry in plaintext directory `dir` decodes on a
        /// fresh mount, and returns their names.
        fn names_after_remount(&self, dir: &str) -> Vec<OsString> {
            let fs = Self::mount(&self.root, &self.config);
            let (real_dir, _) = fs.encrypt_path(Path::new(dir)).unwrap();
            let mut names = Vec::new();
            for entry in std::fs::read_dir(&real_dir).unwrap() {
                let name = entry.unwrap().file_name();
                if name.as_bytes().starts_with(b".") {
                    continue;
                }
                let relative = real_dir.strip_prefix(&self.root).unwrap().join(&name);
                let (plain, _) = fs
                    .decrypt_path(&relative)
                    .unwrap_or_else(|e| panic!("{:?} in {} is unreadable: errno {}", name, dir, e));
                names.push(plain.file_name().unwrap().to_os_string());
            }
            names.sort();
            names
        }
    }

    impl Drop for DirIvVolume {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn caller() -> Caller {
        Caller {
            pid: 1,
            gid: unsafe { libc::getgid() },
            uid: unsafe { libc::getuid() },
            umask: 0,
            correlation_id: std::num::NonZeroU64::new(7),
        }
    }

    #[test]
    // `mode_t` is `u32` on Linux but `u16` on macOS.
    #[allow(clippy::useless_conversion)]
    fn same_user_entries_keep_the_callers_supplementary_group() {
        use std::os::unix::fs::MetadataExt;

        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        assert!(count >= 0);
        let mut groups = vec![0; count as usize];
        let count = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
        assert!(count >= 0);
        let Some(group) = groups[..count as usize].iter().copied().find(|g| *g != gid) else {
            eprintln!("no supplementary group distinct from the daemon's effective GID");
            return;
        };
        let req = Caller {
            uid,
            gid: group,
            ..caller()
        };

        for directory_iv in [false, true] {
            let mut config = EncfsConfig::standard_v7();
            if !directory_iv {
                config.use_chained_name_iv();
            }
            let vol = DirIvVolume::with_config(&format!("caller_group_{directory_iv}"), config);
            let root = Path::new("/");
            vol.fs
                .create_impl(req, root, OsStr::new("file"), 0o640, 0)
                .unwrap();
            vol.fs
                .mkdir_impl(req, root, OsStr::new("dir"), 0o750)
                .unwrap();
            vol.fs
                .mknod_impl(
                    req,
                    root,
                    OsStr::new("node"),
                    u32::from(libc::S_IFREG) | 0o640,
                    0,
                )
                .unwrap();
            vol.fs
                .mknod_impl(
                    req,
                    root,
                    OsStr::new("fifo"),
                    u32::from(libc::S_IFIFO) | 0o640,
                    0,
                )
                .unwrap();

            let assert_owner = |path: &Path| {
                let meta = std::fs::symlink_metadata(path).unwrap();
                assert_eq!((meta.uid(), meta.gid()), (uid, group), "{path:?}");
            };
            for name in ["file", "dir", "node", "fifo"] {
                let (real, _) = vol.fs.encrypt_path(&root.join(name)).unwrap();
                assert_owner(&real);
            }
            if directory_iv {
                let (real, _) = vol.fs.encrypt_path(Path::new("/dir")).unwrap();
                assert_owner(&crate::diriv::sidecar_path(&real));
                // Exercise rollback after removing the sidecar, as a failed
                // rmdir or replacement would do.
                let removed = vol.fs.remove_sidecar_of_empty_dir(&real).unwrap();
                removed.restore(&real).unwrap();
                assert_owner(&crate::diriv::sidecar_path(&real));
            }
        }
    }

    /// Ways of putting a different directory at `/dst`.
    #[derive(Clone, Copy, Debug)]
    enum Replace {
        /// `rename /src /dst`, onto the empty `/dst`.
        RenameOver,
        /// `rmdir /dst; mkdir /dst`.
        Recreate,
    }

    impl Replace {
        fn run(self, fs: &EncFs) {
            match self {
                Replace::RenameOver => fs
                    .rename_internal(
                        Path::new("/"),
                        OsStr::new("src"),
                        Path::new("/"),
                        OsStr::new("dst"),
                    )
                    .unwrap(),
                Replace::Recreate => {
                    fs.rmdir_impl(Path::new("/"), OsStr::new("dst")).unwrap();
                    fs.mkdir_impl(caller(), Path::new("/"), OsStr::new("dst"), 0o755)
                        .unwrap();
                }
            }
        }
    }

    type CreateOp = fn(&EncFs) -> Result<(), libc::c_int>;

    /// Ways of creating `/dst/new`.
    // `mode_t` is `u32` on Linux but `u16` on macOS.
    #[allow(clippy::useless_conversion)]
    const CREATE_OPS: &[(&str, CreateOp)] = &[
        ("create", |fs| {
            fs.create_impl(caller(), Path::new("/dst"), OsStr::new("new"), 0o644, 0)
                .map(drop)
        }),
        ("mknod", |fs| {
            fs.mknod_impl(
                caller(),
                Path::new("/dst"),
                OsStr::new("new"),
                u32::from(libc::S_IFREG) | 0o644,
                0,
            )
            .map(drop)
        }),
        ("mkfifo", |fs| {
            fs.mknod_impl(
                caller(),
                Path::new("/dst"),
                OsStr::new("new"),
                u32::from(libc::S_IFIFO) | 0o644,
                0,
            )
            .map(drop)
        }),
        ("symlink", |fs| {
            fs.symlink_impl(Path::new("/dst"), OsStr::new("new"), Path::new("target"))
                .map(drop)
        }),
        ("link", |fs| {
            fs.link_impl(Path::new("/file"), Path::new("/dst"), OsStr::new("new"))
                .map(drop)
        }),
        ("rename", |fs| {
            fs.rename_internal(
                Path::new("/"),
                OsStr::new("file"),
                Path::new("/dst"),
                OsStr::new("new"),
            )
        }),
        ("mkdir", |fs| {
            fs.mkdir_impl(caller(), Path::new("/dst"), OsStr::new("new"), 0o755)
                .map(drop)
        }),
    ];

    /// The review scenario: `/dst` is replaced after an operation has
    /// encrypted a name for it but before the backing entry is created. The
    /// operation must fail rather than leave a name encrypted for the old
    /// directory inside the new one.
    #[test]
    fn creation_fails_when_its_directory_is_replaced_midway() {
        for replace in [Replace::RenameOver, Replace::Recreate] {
            for (op_name, op) in CREATE_OPS {
                let vol = DirIvVolume::new(&format!("race_{:?}_{}", replace, op_name));
                let fs = &vol.fs;
                let root = Path::new("/");
                fs.mkdir_impl(caller(), root, OsStr::new("dst"), 0o755)
                    .unwrap();
                fs.mkdir_impl(caller(), root, OsStr::new("src"), 0o755)
                    .unwrap();
                fs.create_impl(caller(), Path::new("/src"), OsStr::new("kept"), 0o644, 0)
                    .unwrap();
                fs.create_impl(caller(), root, OsStr::new("file"), 0o644, 0)
                    .unwrap();

                *fs.race_hook.lock().unwrap() = Some(Box::new(move |fs: &EncFs| replace.run(fs)));
                let result = op(fs);
                assert!(
                    fs.race_hook.lock().unwrap().is_none(),
                    "{op_name}: the hook never ran"
                );
                assert_eq!(result, Err(libc::ENOENT), "{replace:?} during {op_name}");

                let expected: Vec<OsString> = match replace {
                    Replace::RenameOver => vec!["kept".into()],
                    Replace::Recreate => vec![],
                };
                assert_eq!(
                    vol.names_after_remount("/dst"),
                    expected,
                    "{replace:?} during {op_name}"
                );
            }
        }
    }

    /// Without the race, the same operations go through.
    #[test]
    fn creation_succeeds_in_an_unreplaced_directory() {
        for (op_name, op) in CREATE_OPS {
            let vol = DirIvVolume::new(&format!("norace_{}", op_name));
            let fs = &vol.fs;
            fs.mkdir_impl(caller(), Path::new("/"), OsStr::new("dst"), 0o755)
                .unwrap();
            fs.create_impl(caller(), Path::new("/"), OsStr::new("file"), 0o644, 0)
                .unwrap();
            assert_eq!(op(fs), Ok(()), "{op_name}");
            assert_eq!(vol.names_after_remount("/dst"), vec![OsString::from("new")]);
        }
    }

    /// A cached IV for a path now holding another directory (here, swapped
    /// behind the mount) fails the operation once, then is reloaded.
    #[test]
    fn stale_cache_entry_fails_once_and_is_reloaded() {
        let vol = DirIvVolume::new("stale_cache");
        let fs = &vol.fs;
        let root = Path::new("/");
        fs.mkdir_impl(caller(), root, OsStr::new("dst"), 0o755)
            .unwrap();
        fs.mkdir_impl(caller(), root, OsStr::new("other"), 0o755)
            .unwrap();
        fs.create_impl(caller(), Path::new("/dst"), OsStr::new("a"), 0o644, 0)
            .unwrap();

        let (real_dst, _) = fs.encrypt_path(Path::new("/dst")).unwrap();
        let (real_other, _) = fs.encrypt_path(Path::new("/other")).unwrap();
        std::fs::rename(&real_dst, vol.root.join("moved-away")).unwrap();
        std::fs::rename(&real_other, &real_dst).unwrap();

        let create = || {
            fs.create_impl(caller(), Path::new("/dst"), OsStr::new("b"), 0o644, 0)
                .map(drop)
        };
        assert_eq!(create(), Err(libc::ENOENT));
        assert_eq!(create(), Ok(()));
        assert_eq!(vol.names_after_remount("/dst"), vec![OsString::from("b")]);
    }

    /// rename reads the source's type before taking the sidecar lock. A
    /// file put in place of a directory in between must not be moved as the
    /// directory was going to be.
    #[test]
    fn rename_refuses_a_file_that_replaced_the_directory() {
        let vol = DirIvVolume::new("rename_dir_replaced");
        let fs = &vol.fs;
        let root = Path::new("/");
        fs.mkdir_impl(caller(), root, OsStr::new("a"), 0o755)
            .unwrap();
        fs.mkdir_impl(caller(), root, OsStr::new("b"), 0o755)
            .unwrap();

        // Held open across the hook, so the replacement can't get the old
        // inode number back and the check sees a different inode.
        let (real_a, _) = fs.encrypt_path(Path::new("/a")).unwrap();
        let old = std::fs::File::open(&real_a).unwrap();
        *fs.rename_race_hook.lock().unwrap() = Some(Box::new(|fs: &EncFs| {
            let root = Path::new("/");
            fs.rmdir_impl(root, OsStr::new("a")).unwrap();
            fs.create_impl(caller(), root, OsStr::new("a"), 0o644, 0)
                .unwrap();
        }));
        let result = fs.rename_internal(root, OsStr::new("a"), Path::new("/b"), OsStr::new("x"));
        assert!(fs.rename_race_hook.lock().unwrap().is_none());
        assert_eq!(result, Err(libc::ENOENT));
        drop(old);

        assert!(std::fs::symlink_metadata(&real_a).unwrap().is_file());
        assert!(vol.names_after_remount("/b").is_empty());
    }

    /// The same for a non-directory moved with rename(2): a directory put in
    /// its place must not be moved without updating the cached IVs.
    #[test]
    fn rename_refuses_a_directory_that_replaced_the_file() {
        let vol = DirIvVolume::new("rename_file_replaced");
        let fs = &vol.fs;
        let root = Path::new("/");
        fs.create_impl(caller(), root, OsStr::new("f"), 0o644, 0)
            .unwrap();

        let (real_f, _) = fs.encrypt_path(Path::new("/f")).unwrap();
        let old = std::fs::File::open(&real_f).unwrap();
        *fs.rename_race_hook.lock().unwrap() = Some(Box::new(|fs: &EncFs| {
            let root = Path::new("/");
            fs.unlink_impl(root, OsStr::new("f")).unwrap();
            fs.mkdir_impl(caller(), root, OsStr::new("f"), 0o755)
                .unwrap();
        }));
        let result = fs.rename_internal(root, OsStr::new("f"), root, OsStr::new("g"));
        assert!(fs.rename_race_hook.lock().unwrap().is_none());
        assert_eq!(result, Err(libc::ENOENT));
        drop(old);

        assert!(std::fs::symlink_metadata(&real_f).unwrap().is_dir());
        assert_eq!(vol.names_after_remount("/"), vec![OsString::from("f")]);
    }

    fn c_path(path: &Path) -> std::ffi::CString {
        std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap()
    }

    fn set_raw_xattr(path: &Path, name: &std::ffi::CStr, value: &[u8]) {
        typed_fuse::passthrough::setxattr_nofollow(&c_path(path), name, value, 0).unwrap();
    }

    /// Values below, at and above the first-read buffer all come back whole,
    /// including one that exactly fills it (which FreeBSD would truncate).
    #[test]
    fn stored_xattr_reads_handle_every_size() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"").unwrap();
        for len in [
            0,
            1,
            XATTR_READ_GUESS - 1,
            XATTR_READ_GUESS,
            XATTR_READ_GUESS + 1,
            3000,
        ] {
            let value: Vec<u8> = (0..len).map(|i| i as u8).collect();
            set_raw_xattr(&file, c"user.size", &value);
            assert_eq!(
                read_stored_xattr(&c_path(&file), c"user.size").unwrap(),
                value,
                "{len} bytes"
            );
        }
    }

    #[test]
    fn iv_seed_reads_reject_damaged_seeds() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"").unwrap();
        let seed_name = crate::xattr_name::IV_SEED_CNAME;
        assert_eq!(read_iv_seed(&c_path(&file), dir.path()), Ok(None));
        set_raw_xattr(&file, seed_name, &[5u8; 16]);
        assert_eq!(
            read_iv_seed(&c_path(&file), dir.path()),
            Ok(Some([5u8; 16]))
        );
        for len in [15, 17, 64] {
            set_raw_xattr(&file, seed_name, &vec![5u8; len]);
            assert_eq!(
                read_iv_seed(&c_path(&file), dir.path()),
                Err(libc::EIO),
                "{len} bytes"
            );
        }
    }

    fn caller_of(fs: &EncFs, path: &str) -> Arc<FileState> {
        let (real, _) = fs.encrypt_path(Path::new(path)).unwrap();
        let meta = std::fs::symlink_metadata(real).unwrap();
        use std::os::unix::fs::MetadataExt;
        fs.file_states.get_by_key((meta.dev(), meta.ino()))
    }

    /// A corrupted block fails every operation that has to decrypt it, and
    /// logs name the file by its backing path rather than its plaintext one.
    #[test]
    fn corrupted_block_fails_with_eio() {
        let vol = DirIvVolume::new("corrupted_block");
        let fs = &vol.fs;
        let path = Path::new("/secret-name");
        let (_, handle) = fs
            .create_impl(
                caller(),
                Path::new("/"),
                OsStr::new("secret-name"),
                0o644,
                0,
            )
            .unwrap();
        fs.write_impl(Some(path), &handle, 0, &[7u8; 100]).unwrap();

        let (real, _) = fs.encrypt_path(path).unwrap();
        let mut data = std::fs::read(&real).unwrap();
        data[vol.config.header_size() as usize + 20] ^= 0x01;
        std::fs::write(&real, data).unwrap();

        assert_eq!(fs.read_impl(Some(path), &handle, 0, 10), Err(libc::EIO));
        // A partial-block write has to decrypt the block it modifies.
        assert_eq!(fs.write_impl(Some(path), &handle, 1, b"x"), Err(libc::EIO));
        // As does a truncate to the middle of a block.
        assert_eq!(fs.do_truncate(Some(path), None, 10), Err(libc::EIO));
        // And growing it, which tops up the partial last block.
        assert_eq!(fs.do_truncate(Some(path), None, 200), Err(libc::EIO));

        let name = fs.log_name(Some(path), &handle.file, &handle.backing_path);
        // Relative to the volume root, as spans name it.
        let relative = super::backing_name(&vol.root, &real);
        assert_eq!(name, format!("{:?}", relative));
        assert!(!name.contains("secret-name"));
        assert!(!name.contains(&*vol.root.to_string_lossy()));

        // Once the path leads elsewhere, the path the file was opened at
        // names it.
        let root = Path::new("/");
        fs.rename_internal(root, OsStr::new("secret-name"), root, OsStr::new("moved"))
            .unwrap();
        fs.create_impl(
            caller(),
            Path::new("/"),
            OsStr::new("secret-name"),
            0o644,
            0,
        )
        .unwrap();
        let opened_at = format!("{:?} (when opened)", relative);
        assert_eq!(
            fs.log_name(Some(path), &handle.file, &handle.backing_path),
            opened_at
        );
        assert_eq!(
            fs.log_name(None, &handle.file, &handle.backing_path),
            opened_at
        );
    }

    /// The node state caches the derived IV, so later operations on the inode
    /// don't reread the seed.
    #[test]
    fn xattr_iv_is_cached_in_the_node_state() {
        let vol = DirIvVolume::new("xattr_iv_cache");
        let fs = &vol.fs;
        fs.create_impl(caller(), Path::new("/"), OsStr::new("f"), 0o644, 0)
            .unwrap();
        let state = caller_of(fs, "/f");
        assert_eq!(state.cached_xattr_iv(), None);
        fs.setxattr_impl(&state, Path::new("/f"), OsStr::new("user.a"), b"1", 0, 0)
            .unwrap();
        let iv = state.cached_xattr_iv().expect("cached by the first write");

        // Reads go through the cache: a seed changed behind the mount isn't
        // seen while the state lives.
        let (real, _) = fs.encrypt_path(Path::new("/f")).unwrap();
        set_raw_xattr(&real, crate::xattr_name::IV_SEED_CNAME, &[9u8; 16]);
        assert_eq!(
            fs.getxattr_impl(&state, Path::new("/f"), OsStr::new("user.a"))
                .unwrap(),
            b"1"
        );
        assert_eq!(state.cached_xattr_iv(), Some(iv));

        // A fresh state rereads it.
        drop(state);
        let fresh = caller_of(fs, "/f");
        assert_eq!(fresh.cached_xattr_iv(), None);
        assert!(
            fs.getxattr_impl(&fresh, Path::new("/f"), OsStr::new("user.a"))
                .is_err()
        );
        assert_ne!(fresh.cached_xattr_iv(), Some(iv));
    }

    /// Log messages name backing paths relative to the volume root, as spans
    /// do, so where the volume lives doesn't leave the host with them.
    #[test]
    fn logs_name_backing_paths_relative_to_the_root() {
        let vol = DirIvVolume::new("relative_log_paths");
        let fs = &vol.fs;
        fs.create_impl(caller(), Path::new("/"), OsStr::new("f"), 0o644, 0)
            .unwrap();
        let (real, _) = fs.encrypt_path(Path::new("/f")).unwrap();
        set_raw_xattr(&real, crate::xattr_name::IV_SEED_CNAME, &[9u8; 5]);

        let logged = crate::test_support::Captured::default();
        let writer = logged.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let state = caller_of(fs, "/f");
            let read = fs.getxattr_impl(&state, Path::new("/f"), OsStr::new("user.a"));
            assert_eq!(read.err(), Some(libc::EIO));
        });
        let logged = logged.text();
        let relative = super::backing_name(&vol.root, &real);
        assert!(relative.starts_with("/"), "{relative:?}");
        assert!(
            logged.contains(&format!("{relative:?}")),
            "{relative:?} not in {logged}"
        );
        assert!(
            !logged.contains(&*vol.root.to_string_lossy()),
            "root in {logged}"
        );
    }

    /// An inode number can come back for a new inode while a deleted one's
    /// state is alive; every creation drops what that state cached.
    #[test]
    fn creation_drops_a_cached_xattr_iv() {
        let vol = DirIvVolume::new("xattr_iv_creation");
        let fs = &vol.fs;
        let root = Path::new("/");

        fs.create_impl(caller(), root, OsStr::new("f"), 0o644, 0)
            .unwrap();
        let state = caller_of(fs, "/f");
        state.set_cached_xattr_iv(Some(1));
        // create on an existing name opens the same inode
        let (entry, _) = fs
            .create_impl(caller(), root, OsStr::new("f"), 0o644, 0)
            .unwrap();
        assert!(Arc::ptr_eq(&entry.state, &state));
        assert_eq!(state.cached_xattr_iv(), None);

        // mkdir, symlink and mknod hand back their new inode's state
        // through `entry_for_new_inode`.
        let state = caller_of(fs, "/f");
        state.set_cached_xattr_iv(Some(1));
        let entry = fs.entry_for_new_inode(Path::new("/f")).unwrap();
        assert!(Arc::ptr_eq(&entry.state, &state));
        assert_eq!(state.cached_xattr_iv(), None);
        // A lookup keeps what is cached.
        state.set_cached_xattr_iv(Some(1));
        fs.entry_for_path(Path::new("/f")).unwrap();
        assert_eq!(state.cached_xattr_iv(), Some(1));
    }

    fn key_of(fs: &EncFs, path: &str) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt;
        let (real, _) = fs.encrypt_path(Path::new(path)).unwrap();
        let meta = std::fs::symlink_metadata(real).unwrap();
        (meta.dev(), meta.ino())
    }

    /// A rename that copies leaves the renamed entry's node on the source
    /// inode's state. Once the source is removed its number is free for the
    /// backing filesystem to reuse; a new inode given it must get a state of
    /// its own, not share the renamed entry's (and its cached xattr IV).
    #[test]
    fn copy_renames_detach_the_removed_source_states() {
        let root = Path::new("/");
        for (label, external, directory_iv) in [
            ("diriv_external", true, true),
            ("chained_external", true, false),
            ("chained", false, false),
        ] {
            let mut config = EncfsConfig::standard_v7();
            if !directory_iv {
                config.use_chained_name_iv();
            }
            config.external_iv_chaining = external;
            config.minimum_reader_version = config.required_v7_reader_version();
            let vol = DirIvVolume::with_config(&format!("detach_{label}"), config);
            let fs = &vol.fs;

            fs.mkdir_impl(caller(), root, OsStr::new("dir"), 0o755)
                .unwrap();
            fs.create_impl(caller(), Path::new("/dir"), OsStr::new("f"), 0o644, 0)
                .unwrap();
            fs.create_impl(caller(), root, OsStr::new("file"), 0o644, 0)
                .unwrap();
            let held_file = caller_of(fs, "/file");
            let held_child = caller_of(fs, "/dir/f");
            let file_key = key_of(fs, "/file");
            let child_key = key_of(fs, "/dir/f");
            fs.setxattr_impl(
                &held_file,
                Path::new("/file"),
                OsStr::new("user.a"),
                b"1",
                0,
                0,
            )
            .unwrap();

            fs.rename_internal(root, OsStr::new("file"), root, OsStr::new("moved"))
                .unwrap();
            fs.rename_internal(root, OsStr::new("dir"), root, OsStr::new("dir2"))
                .unwrap();

            let copied_file = key_of(fs, "/moved") != file_key;
            let copied_child = key_of(fs, "/dir2/f") != child_key;
            assert_eq!(copied_file, external, "{label}: file copied");
            // A child whose contents don't depend on its path is linked
            // into the copied directory, keeping its inode.
            assert_eq!(
                copied_child,
                !directory_iv && external,
                "{label}: subtree copied"
            );
            // What a new inode reusing each number would be handed.
            let reused = |key| fs.file_states.get_by_key(key);
            assert_eq!(
                Arc::ptr_eq(&reused(file_key), &held_file),
                !copied_file,
                "{label}: file state"
            );
            assert_eq!(
                Arc::ptr_eq(&reused(child_key), &held_child),
                !copied_child,
                "{label}: child state"
            );
            // The renamed entry's node still reads its attributes.
            assert_eq!(
                fs.getxattr_impl(&held_file, Path::new("/moved"), OsStr::new("user.a"))
                    .unwrap(),
                b"1",
                "{label}"
            );
        }
    }

    /// A file that still has another hard link isn't gone after the copy, so
    /// its state stays shared with that link.
    #[test]
    fn copy_renames_keep_states_of_hard_linked_files() {
        let root = Path::new("/");
        let mut config = EncfsConfig::standard_v7();
        config.use_chained_name_iv();
        config.external_iv_chaining = false;
        config.minimum_reader_version = config.required_v7_reader_version();
        let vol = DirIvVolume::with_config("detach_linked", config);
        let fs = &vol.fs;
        fs.mkdir_impl(caller(), root, OsStr::new("dir"), 0o755)
            .unwrap();
        fs.create_impl(caller(), Path::new("/dir"), OsStr::new("f"), 0o644, 0)
            .unwrap();
        fs.link_impl(Path::new("/dir/f"), root, OsStr::new("other"))
            .unwrap();
        let held = caller_of(fs, "/other");
        let key = key_of(fs, "/other");

        fs.rename_internal(root, OsStr::new("dir"), root, OsStr::new("dir2"))
            .unwrap();
        assert_eq!(key_of(fs, "/other"), key);
        assert!(Arc::ptr_eq(&fs.file_states.get_by_key(key), &held));
    }

    /// The names in a backing directory that mkdir may have staged under.
    fn staged_names(dir: &Path) -> Vec<OsString> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|name| crate::diriv::is_staging_name(name))
            .collect()
    }

    /// mkdir builds the directory under a staging name and renames it into
    /// place, leaving nothing staged behind, whether it succeeds or not.
    #[test]
    fn mkdir_leaves_no_staged_directory() {
        let vol = DirIvVolume::new("mkdir_staged");
        let root = Path::new("/");
        vol.fs
            .mkdir_impl(caller(), root, OsStr::new("dir"), 0o755)
            .unwrap();
        assert_eq!(
            vol.fs
                .mkdir_impl(caller(), root, OsStr::new("dir"), 0o755)
                .err(),
            Some(libc::EEXIST)
        );
        assert!(staged_names(&vol.root).is_empty());
        let (real, _) = vol.fs.encrypt_path(Path::new("/dir")).unwrap();
        crate::diriv::read_sidecar(&real).unwrap();
        assert_eq!(vol.names_after_remount("/"), vec![OsString::from("dir")]);
    }

    type Placement = fn(&EncFs, &super::StagedDir<'_>, &super::NewEntry) -> super::OpResult;

    /// Both ways of renaming a staged directory into place: without a lock
    /// where the platform can refuse to replace, and the locked fallback.
    const PLACEMENTS: &[(&str, Placement)] = &[
        ("noreplace", |fs, staged, entry| {
            fs.place_staged(staged, entry)
        }),
        ("locked", |fs, staged, entry| {
            fs.place_staged_locked(staged, entry)
        }),
    ];

    /// With `--trace --otel-endpoint`, the TRACE spans of the helpers an
    /// operation calls are exported as children of its DEBUG span, so a
    /// trace shows where the operation spent its time.
    #[cfg(feature = "telemetry")]
    #[test]
    fn trace_exports_helper_spans_under_operation_spans() {
        use crate::test_support::{Captured, CollectedSpans};
        use opentelemetry_sdk::logs::SdkLoggerProvider;
        use opentelemetry_sdk::trace::SdkTracerProvider;

        let mut level = crate::LogLevel::without_env(true);
        level.trace = true;
        let endpoint = crate::telemetry::parse_endpoint("http://unused").unwrap();
        let (layer, pending) = crate::telemetry::deferred_layer(endpoint, &level);
        let stderr = Captured::default();
        let writer = stderr.clone();
        let subscriber = crate::logging_subscriber_with_telemetry_to(
            &level,
            layer,
            pending.exporting.clone(),
            move || writer.clone(),
            false,
        );
        let spans = CollectedSpans::default();
        let data = vec![7u8; 10_000];

        let mut vol = DirIvVolume::new("trace-export");
        let root = vol.fs.root_state();
        let at_root = || PathNodeRef::new(Some(Path::new("/")), &root);
        tracing::subscriber::with_default(subscriber, || {
            let tracer_provider = SdkTracerProvider::builder()
                .with_simple_exporter(spans.clone())
                .build();
            let telemetry = pending
                .install(tracer_provider, SdkLoggerProvider::builder().build())
                .unwrap();
            let fs = &vol.fs;
            let flags = libc::O_CREAT | libc::O_RDWR;
            let (entry, opened) = fs
                .create(at_root(), OsStr::new("file"), 0o644, 0, flags, &caller())
                .unwrap();
            let at_file = || PathNodeRef::new(Some(Path::new("/file")), &entry.state);
            fs.write(at_file(), &opened.handle, &data, 0, &caller())
                .unwrap();
            let read = fs
                .read(at_file(), &opened.handle, 0, data.len(), &caller())
                .unwrap();
            assert_eq!(&*read, &data[..]);
            drop(read);
            fs.release(at_file(), opened.handle, &caller()).unwrap();
            drop(telemetry);
        });

        let spans = spans.spans();
        let op = |name: &str| {
            spans
                .iter()
                .find(|span| span.name == name)
                .unwrap_or_else(|| panic!("no {name} span in {spans:#?}"))
        };
        // Every span below `op`, by name.
        let descendants = |op: &opentelemetry_sdk::trace::SpanData| {
            let mut ids = vec![op.span_context.span_id()];
            let mut names = Vec::new();
            while let Some(parent) = ids.pop() {
                for child in spans.iter().filter(|s| s.parent_span_id == parent) {
                    assert_eq!(child.span_context.trace_id(), op.span_context.trace_id());
                    ids.push(child.span_context.span_id());
                    names.push(child.name.to_string());
                }
            }
            names
        };
        let created = descendants(op("create"));
        assert!(
            created.iter().any(|n| n == "encrypt_filename"),
            "{created:?}"
        );
        let written = descendants(op("write"));
        for name in ["write_at", "encrypt_block", "encrypt_aes_gcm_siv_block"] {
            assert!(written.iter().any(|n| n == name), "{name}: {written:?}");
        }
        let read = descendants(op("read"));
        for name in ["read_at", "decrypt_block", "decrypt_aes_gcm_siv_block"] {
            assert!(read.iter().any(|n| n == name), "{name}: {read:?}");
        }
    }

    /// Each operation runs in a DEBUG span that names what it acts on by
    /// backing path alone, recorded once it is resolved: no plaintext name,
    /// symlink target, or file data reaches a span or event. An error is
    /// recorded at DEBUG rather than as an ERROR, so the default (INFO)
    /// output and the macOS unified log are unchanged.
    #[test]
    fn operations_are_traced_by_backing_path_in_debug_spans() {
        use std::collections::HashMap;
        use std::fmt::Write as _;
        use std::sync::Mutex;
        use tracing::field::{Field, Visit};
        use tracing::span::{Attributes, Id, Record};
        use tracing::{Event, Subscriber};
        use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
        use tracing_subscriber::registry::LookupSpan;

        /// Each span as one line, with the fields recorded after it opened,
        /// written when it closes; each event as a line of its own.
        #[derive(Clone, Default)]
        struct Seen {
            open: Arc<Mutex<HashMap<Id, String>>>,
            lines: Arc<Mutex<Vec<String>>>,
        }
        struct Line<'a>(&'a mut String);
        impl Visit for Line<'_> {
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                let _ = write!(self.0, " {}={:?}", field.name(), value);
            }
        }
        impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for Seen {
            fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, _: Context<'_, S>) {
                let meta = attrs.metadata();
                let mut line = format!("span {} {}", meta.level(), meta.name());
                attrs.record(&mut Line(&mut line));
                self.open.lock().unwrap().insert(id.clone(), line);
            }
            fn on_record(&self, id: &Id, values: &Record<'_>, _: Context<'_, S>) {
                if let Some(line) = self.open.lock().unwrap().get_mut(id) {
                    values.record(&mut Line(line));
                }
            }
            fn on_close(&self, id: Id, _: Context<'_, S>) {
                if let Some(line) = self.open.lock().unwrap().remove(&id) {
                    self.lines.lock().unwrap().push(line);
                }
            }
            fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
                let span = ctx.event_span(event).map(|s| s.name()).unwrap_or("-");
                let mut line = format!("event {} {}", event.metadata().level(), span);
                event.record(&mut Line(&mut line));
                self.lines.lock().unwrap().push(line);
            }
        }

        // No name encoding produces a space, so this appears in a line only
        // if plaintext leaked into it.
        const MARKER: &str = "plain text";
        let dir = Path::new("/plain text dir");
        let file = Path::new("/plain text dir/plain text file");
        let data = b"plain text data";

        let mut vol = DirIvVolume::new("traced");
        let root = vol.fs.root_state();
        let at_root = || PathNodeRef::new(Some(Path::new("/")), &root);
        let seen = Seen::default();
        let subscriber = tracing_subscriber::registry().with(seen.clone());
        tracing::subscriber::with_default(subscriber, || {
            let fs = &vol.fs;
            let dir_entry = fs
                .mkdir(at_root(), OsStr::new("plain text dir"), 0o755, 0, &caller())
                .unwrap();
            let again = fs.mkdir(at_root(), OsStr::new("plain text dir"), 0o755, 0, &caller());
            assert_eq!(again.err(), Some(Errno::EEXIST));
            fs.access(at_root(), libc::R_OK, &caller()).unwrap();

            let at_dir = || PathNodeRef::new(Some(dir), &dir_entry.state);
            let flags = libc::O_CREAT | libc::O_RDWR;
            let (file_entry, opened) = fs
                .create(
                    at_dir(),
                    OsStr::new("plain text file"),
                    0o644,
                    0,
                    flags,
                    &caller(),
                )
                .unwrap();
            let at_file = || PathNodeRef::new(Some(file), &file_entry.state);
            fs.write(at_file(), &opened.handle, data, 0, &caller())
                .unwrap();
            let read = fs
                .read(at_file(), &opened.handle, 0, 4096, &caller())
                .unwrap();
            assert_eq!(&*read, data);
            drop(read);
            fs.release(at_file(), opened.handle, &caller()).unwrap();

            let target = Path::new("plain text target");
            let link = fs
                .symlink(at_dir(), OsStr::new("plain text link"), target, &caller())
                .unwrap();
            let at_link = PathNodeRef::new(
                Some(Path::new("/plain text dir/plain text link")),
                &link.state,
            );
            assert_eq!(fs.readlink(at_link, &caller()).unwrap(), target);

            fs.lookup(at_dir(), OsStr::new("plain text file"), &caller())
                .unwrap()
                .unwrap();
            let listing = fs.opendir(at_dir(), 0, &caller()).unwrap();
            fs.list_dir(at_dir(), &listing.handle, &caller()).unwrap();
            fs.rename(
                at_dir(),
                OsStr::new("plain text file"),
                at_dir(),
                OsStr::new("plain text moved"),
                &caller(),
            )
            .unwrap();
            fs.unlink(at_dir(), OsStr::new("plain text moved"), &caller())
                .unwrap();
        });

        let backing = |path: &str| {
            let (real_path, _) = vol.fs.encrypt_path(Path::new(path)).unwrap();
            format!("/{}", real_path.strip_prefix(&vol.root).unwrap().display())
        };
        let lines = seen.lines.lock().unwrap();
        let has = |expected: &str| lines.iter().any(|line| line == expected);

        assert!(
            !lines.iter().any(|line| line.contains(MARKER)),
            "plaintext in {lines:#?}"
        );
        let real_dir = backing("/plain text dir");
        let mkdir = format!("span DEBUG mkdir req=7 mode=755 pid=1 path={real_dir}");
        assert_eq!(
            lines.iter().filter(|line| **line == mkdir).count(),
            2,
            "{lines:#?}"
        );
        // A field named without a value would be recorded empty, not taken
        // from the argument of that name.
        assert!(
            has(&format!(
                "span DEBUG access req=7 mask={} pid=1 path=/",
                libc::R_OK
            )),
            "{lines:#?}"
        );
        let real_file = backing("/plain text dir/plain text file");
        assert!(
            has(&format!(
                "span DEBUG write req=7 path={real_file} offset=0 len={} pid=1",
                data.len()
            )),
            "{lines:#?}"
        );
        assert!(
            has(&format!(
                "span DEBUG rename req=7 pid=1 path={real_file} new_path={}",
                backing("/plain text dir/plain text moved")
            )),
            "{lines:#?}"
        );
        let error = format!("error={}", Errno::EEXIST);
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with("event DEBUG mkdir") && line.contains(&error)),
            "{lines:#?}"
        );
        assert!(
            !lines.iter().any(|line| line.starts_with("event ERROR")),
            "{lines:#?}"
        );
    }

    /// With `--otel-endpoint`, logging is installed with an empty slot for
    /// the exporting layer, which is filled only once export starts (after
    /// `encfs` daemonizes). From then on the operation spans are exported
    /// even though stderr logs at INFO, by backing path alone.
    #[cfg(feature = "telemetry")]
    #[test]
    fn operation_spans_are_exported_once_telemetry_starts() {
        use opentelemetry::Value;
        use opentelemetry_sdk::trace::{SdkTracerProvider, SpanData};

        const MARKER: &str = "plain text";
        let dir = Path::new("/plain text dir");
        let file = Path::new("/plain text dir/plain text file");
        let data = b"plain text data";

        let mut vol = DirIvVolume::new("exported");
        let root = vol.fs.root_state();
        let at_root = || PathNodeRef::new(Some(Path::new("/")), &root);
        let exported = crate::test_support::CollectedSpans::default();
        let endpoint = crate::telemetry::parse_endpoint("http://unused").unwrap();
        let level = crate::LogLevel::without_env(false);
        let (layer, pending) = crate::telemetry::deferred_layer(endpoint, &level);
        let exporting = pending.exporting.clone();
        let subscriber = crate::logging_subscriber_with_telemetry(&level, layer, exporting);
        tracing::subscriber::with_default(subscriber, || {
            let fs = &vol.fs;
            fs.mkdir(
                at_root(),
                OsStr::new("plain text early"),
                0o755,
                0,
                &caller(),
            )
            .unwrap();

            let provider = SdkTracerProvider::builder()
                .with_simple_exporter(exported.clone())
                .build();
            let logs = opentelemetry_sdk::logs::SdkLoggerProvider::builder().build();
            let telemetry = pending.install(provider, logs).unwrap();
            let dir_entry = fs
                .mkdir(at_root(), OsStr::new("plain text dir"), 0o755, 0, &caller())
                .unwrap();
            let at_dir = || PathNodeRef::new(Some(dir), &dir_entry.state);
            let flags = libc::O_CREAT | libc::O_RDWR;
            let (file_entry, opened) = fs
                .create(
                    at_dir(),
                    OsStr::new("plain text file"),
                    0o644,
                    0,
                    flags,
                    &caller(),
                )
                .unwrap();
            let at_file = || PathNodeRef::new(Some(file), &file_entry.state);
            fs.write(at_file(), &opened.handle, data, 0, &caller())
                .unwrap();
            let read = fs
                .read(at_file(), &opened.handle, 0, 4096, &caller())
                .unwrap();
            assert_eq!(&*read, data);
            drop(read);
            fs.release(at_file(), opened.handle, &caller()).unwrap();
            fs.rename(
                at_dir(),
                OsStr::new("plain text file"),
                at_dir(),
                OsStr::new("plain text moved"),
                &caller(),
            )
            .unwrap();
            for correlation_id in [std::num::NonZeroU64::new(u64::MAX), None] {
                fs.statfs(
                    Path::new("/"),
                    &Caller {
                        correlation_id,
                        ..caller()
                    },
                )
                .unwrap();
            }
            // Stops exporting and sends what is left.
            drop(telemetry);
            fs.unlink(at_dir(), OsStr::new("plain text moved"), &caller())
                .unwrap();
        });

        let backing = |path: &str| {
            let (real_path, _) = vol.fs.encrypt_path(Path::new(path)).unwrap();
            format!("/{}", real_path.strip_prefix(&vol.root).unwrap().display())
        };
        let spans = exported.spans();
        fn attribute<'a>(span: &'a SpanData, key: &str) -> Option<&'a Value> {
            span.attributes
                .iter()
                .find(|kv| kv.key.as_str() == key)
                .map(|kv| &kv.value)
        }
        let summary: Vec<_> = spans
            .iter()
            .map(|span| {
                let path = attribute(span, "path").map(|value| value.as_str().into_owned());
                (span.name.clone(), path)
            })
            .collect();

        let values = spans.iter().flat_map(|span| {
            let events = span.events.iter().flat_map(|event| {
                std::iter::once(Value::from(event.name.clone()))
                    .chain(event.attributes.iter().map(|kv| kv.value.clone()))
            });
            std::iter::once(Value::from(span.name.clone()))
                .chain(span.attributes.iter().map(|kv| kv.value.clone()))
                .chain(events)
                .collect::<Vec<_>>()
        });
        for value in values {
            assert!(!value.as_str().contains(MARKER), "plaintext in {value:?}");
        }

        let real_dir = backing("/plain text dir");
        let real_file = backing("/plain text dir/plain text file");
        for (name, path) in [
            ("mkdir", &real_dir),
            ("create", &real_file),
            ("write", &real_file),
            ("read", &real_file),
            ("rename", &real_file),
        ] {
            let path = Value::from(path.clone());
            let span = spans
                .iter()
                .find(|span| span.name == name && attribute(span, "path") == Some(&path))
                .unwrap_or_else(|| panic!("no {name} span for {path:?} in {summary:#?}"));
            assert_eq!(attribute(span, "req"), Some(&Value::I64(7)), "{name}");
            assert_eq!(attribute(span, "pid"), Some(&Value::I64(1)), "{name}");
            if name == "read" {
                assert_eq!(attribute(span, "size"), Some(&Value::I64(4096)));
                assert_eq!(attribute(span, "offset"), Some(&Value::I64(0)));
            }
        }
        let mut statfs = spans.iter().filter(|span| span.name == "statfs");
        assert_eq!(
            attribute(statfs.next().unwrap(), "req"),
            Some(&Value::from(u64::MAX.to_string()))
        );
        assert_eq!(attribute(statfs.next().unwrap(), "req"), None);
        // Before export started, and after it stopped.
        assert!(
            !summary.iter().any(|(_, path)| {
                path.as_ref() == Some(&backing("/plain text early"))
                    || path.as_ref() == Some(&backing("/plain text dir/plain text moved"))
            }),
            "{summary:#?}"
        );
    }

    /// rename(2) would replace an empty directory, or a file, but mkdir must
    /// not.
    #[test]
    fn mkdir_does_not_replace_an_existing_entry() {
        for (how, place) in PLACEMENTS {
            let vol = DirIvVolume::new(&format!("mkdir_over_existing_{how}"));
            let entry = vol.fs.new_entry(Path::new("/dir")).unwrap();
            // As if each appeared after the kernel's lookup.
            for existing in ["empty dir", "file"] {
                match existing {
                    "file" => drop(File::create(&entry.real_path).unwrap()),
                    _ => std::fs::create_dir(&entry.real_path).unwrap(),
                }
                let staged = vol
                    .fs
                    .stage_dir(&caller(), &entry, 0o755, &[5u8; 16])
                    .unwrap();
                assert_eq!(
                    place(&vol.fs, &staged, &entry).err(),
                    Some(libc::EEXIST),
                    "{how}: {existing}"
                );
                staged.discard();
                assert!(staged_names(&vol.root).is_empty());
                match existing {
                    "file" => std::fs::remove_file(&entry.real_path).unwrap(),
                    _ => std::fs::remove_dir(&entry.real_path).unwrap(),
                }
            }
        }
    }

    /// Either placement puts the staged directory, sidecar and mode in place
    /// under its encrypted name.
    #[test]
    fn staged_directory_is_placed_under_its_name() {
        use std::os::unix::fs::PermissionsExt;
        for (how, place) in PLACEMENTS {
            let vol = DirIvVolume::new(&format!("mkdir_placed_{how}"));
            let entry = vol.fs.new_entry(Path::new("/dir")).unwrap();
            let staged = vol
                .fs
                .stage_dir(&caller(), &entry, 0o750, &[5u8; 16])
                .unwrap();
            place(&vol.fs, &staged, &entry).unwrap();
            drop(staged);
            assert!(staged_names(&vol.root).is_empty(), "{how}");
            assert_eq!(
                crate::diriv::read_sidecar(&entry.real_path).unwrap(),
                [5u8; 16]
            );
            assert_eq!(
                std::fs::metadata(&entry.real_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o750
            );
            vol.fs
                .create_impl(caller(), Path::new("/dir"), OsStr::new("f"), 0o644, 0)
                .unwrap();
            assert_eq!(vol.names_after_remount("/dir"), vec![OsString::from("f")]);
        }
    }

    /// The backing path of a staged directory.
    fn staged_path(real_parent: &Path, staged: &super::StagedDir<'_>) -> PathBuf {
        real_parent.join(OsStr::from_bytes(staged.name.as_bytes()))
    }

    /// A directory mkdir is still building counts as an entry for rmdir of
    /// its parent. One a crash left behind holds only its sidecar, and rmdir
    /// removes it; one that holds more is kept, as is a stray file under a
    /// staging name.
    #[test]
    fn rmdir_removes_directories_left_staged() {
        use std::os::unix::fs::PermissionsExt;
        let vol = DirIvVolume::new("rmdir_staged");
        let root = Path::new("/");
        let rmdir = || vol.fs.rmdir_impl(root, OsStr::new("dir"));
        vol.fs
            .mkdir_impl(caller(), root, OsStr::new("dir"), 0o755)
            .unwrap();
        let (real, _) = vol.fs.encrypt_path(Path::new("/dir")).unwrap();
        let entry = vol.fs.new_entry(Path::new("/dir/x")).unwrap();
        // One that had already given up owner access for a mode of 0o500.
        let staged = vol
            .fs
            .stage_dir(&caller(), &entry, 0o500, &[5u8; 16])
            .unwrap();
        let path = staged_path(&real, &staged);
        assert_eq!(rmdir().err(), Some(libc::ENOTEMPTY));
        drop(staged);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o500
        );
        rmdir().unwrap();
        assert!(!real.exists());

        vol.fs
            .mkdir_impl(caller(), root, OsStr::new("dir"), 0o755)
            .unwrap();
        let (real, _) = vol.fs.encrypt_path(Path::new("/dir")).unwrap();
        let entry = vol.fs.new_entry(Path::new("/dir/x")).unwrap();
        let staged = vol
            .fs
            .stage_dir(&caller(), &entry, 0o755, &[5u8; 16])
            .unwrap();
        let path = staged_path(&real, &staged);
        drop(staged);
        File::create(path.join("kept")).unwrap();
        assert_eq!(rmdir().err(), Some(libc::ENOTEMPTY));
        assert!(path.join("kept").exists());
        crate::diriv::read_sidecar(&real).unwrap();

        std::fs::remove_dir_all(&path).unwrap();
        File::create(&path).unwrap();
        assert_eq!(rmdir().err(), Some(libc::ENOTEMPTY));
        std::fs::remove_file(&path).unwrap();
        rmdir().unwrap();
    }

    /// discard leaves a staged directory that is no longer under its staging
    /// name, as when a rename into place reported failure but happened.
    #[test]
    fn discard_leaves_a_directory_already_placed() {
        use std::os::unix::fs::PermissionsExt;
        let vol = DirIvVolume::new("discard_placed");
        let entry = vol.fs.new_entry(Path::new("/x")).unwrap();
        let staged = vol
            .fs
            .stage_dir(&caller(), &entry, 0o500, &[5u8; 16])
            .unwrap();
        let placed = vol.root.join("placed");
        std::fs::rename(staged_path(&vol.root, &staged), &placed).unwrap();
        staged.discard();
        assert_eq!(
            std::fs::metadata(&placed).unwrap().permissions().mode() & 0o777,
            0o500
        );
        assert_eq!(crate::diriv::read_sidecar(&placed).unwrap(), [5u8; 16]);
        std::fs::set_permissions(&placed, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// If the parent moves once mkdir has encrypted the name for it, the new
    /// directory goes into the parent at its new place, whose IV the name
    /// was encrypted under, and not into a new directory at the old path.
    #[test]
    fn mkdir_follows_a_parent_moved_midway() {
        let vol = DirIvVolume::new("mkdir_moved_parent");
        let fs = &vol.fs;
        let root = Path::new("/");
        fs.mkdir_impl(caller(), root, OsStr::new("a"), 0o755)
            .unwrap();
        *fs.race_hook.lock().unwrap() = Some(Box::new(|fs: &EncFs| {
            let root = Path::new("/");
            fs.rename_internal(root, OsStr::new("a"), root, OsStr::new("b"))
                .unwrap();
            fs.mkdir_impl(caller(), root, OsStr::new("a"), 0o755)
                .unwrap();
        }));
        fs.mkdir_impl(caller(), Path::new("/a"), OsStr::new("x"), 0o755)
            .unwrap();
        assert!(fs.race_hook.lock().unwrap().is_none());
        assert_eq!(vol.names_after_remount("/b"), vec![OsString::from("x")]);
        assert!(vol.names_after_remount("/a").is_empty());
        let (real_b, _) = fs.encrypt_path(Path::new("/b")).unwrap();
        assert!(staged_names(&real_b).is_empty());
    }

    /// mkdir opens the new directory to sync its sidecar, even when the
    /// requested mode doesn't allow reading it.
    #[test]
    fn mkdir_syncs_a_directory_it_cannot_read() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let vol = DirIvVolume::new("mkdir_unreadable");
        vol.fs
            .mkdir_impl(caller(), Path::new("/"), OsStr::new("dir"), 0o300)
            .unwrap();
        let (real, _) = vol.fs.encrypt_path(Path::new("/dir")).unwrap();
        let mode = std::fs::metadata(&real).unwrap().mode() & 0o7777;
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(mode, 0o300);
        crate::diriv::read_sidecar(&real).unwrap();
    }

    /// A replace on an inode with no seed fails without creating one.
    #[test]
    fn xattr_replace_without_a_seed_creates_none() {
        let vol = DirIvVolume::new("xattr_replace");
        let fs = &vol.fs;
        fs.create_impl(caller(), Path::new("/"), OsStr::new("f"), 0o644, 0)
            .unwrap();
        let state = caller_of(fs, "/f");
        let (real, _) = fs.encrypt_path(Path::new("/f")).unwrap();
        let flags = super::XATTR_REPLACE as u32;
        assert_eq!(
            fs.setxattr_impl(
                &state,
                Path::new("/f"),
                OsStr::new("user.a"),
                b"1",
                flags,
                0
            ),
            Err(Errno::ENOATTR.raw())
        );
        assert_eq!(read_iv_seed(&c_path(&real), &vol.root), Ok(None));

        // With a seed and the attribute present, a replace works as usual.
        fs.setxattr_impl(&state, Path::new("/f"), OsStr::new("user.a"), b"1", 0, 0)
            .unwrap();
        fs.setxattr_impl(
            &state,
            Path::new("/f"),
            OsStr::new("user.a"),
            b"2",
            flags,
            0,
        )
        .unwrap();
        assert_eq!(
            fs.getxattr_impl(&state, Path::new("/f"), OsStr::new("user.a"))
                .unwrap(),
            b"2"
        );
    }

    /// Listing names needs no read access on Linux, but reading the seed
    /// does: the plain names are listed and the encrypted ones left out.
    #[cfg(target_os = "linux")]
    #[test]
    fn listxattr_without_read_access_lists_plain_names() {
        use std::os::unix::fs::PermissionsExt;
        let vol = DirIvVolume::new("xattr_list_unreadable");
        let fs = &vol.fs;
        fs.create_impl(caller(), Path::new("/"), OsStr::new("f"), 0o644, 0)
            .unwrap();
        let state = caller_of(fs, "/f");
        fs.setxattr_impl(&state, Path::new("/f"), OsStr::new("user.a"), b"1", 0, 0)
            .unwrap();
        drop(state);
        let (real, _) = fs.encrypt_path(Path::new("/f")).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o200)).unwrap();
        if std::fs::File::open(&real).is_ok() {
            return; // running with CAP_DAC_OVERRIDE (root): nothing is denied
        }
        let fresh = caller_of(fs, "/f");
        assert_eq!(fs.listxattr_impl(&fresh, Path::new("/f")), Ok(Vec::new()));
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    /// chmod on a symlink (bsdtar's `lchmod`) changes the link itself, never
    /// the backing link's target, and doesn't need that target to exist.
    #[test]
    fn chmod_symlink_does_not_follow() {
        use std::os::unix::fs::PermissionsExt;
        let vol = DirIvVolume::new("chmod_symlink");
        let fs = &vol.fs;
        fs.create_impl(caller(), Path::new("/"), OsStr::new("t"), 0o644, 0)
            .unwrap();
        fs.symlink_impl(Path::new("/"), OsStr::new("l"), Path::new("t"))
            .unwrap();
        fs.symlink_impl(Path::new("/"), OsStr::new("d"), Path::new("missing"))
            .unwrap();
        let (real_target, _) = fs.encrypt_path(Path::new("/t")).unwrap();
        let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777;

        for link in ["/l", "/d"] {
            let result = fs.do_chmod(Some(Path::new(link)), None, 0o600);
            if cfg!(target_os = "linux") {
                assert_eq!(result, Err(libc::EOPNOTSUPP), "{link}");
            } else {
                assert_eq!(result, Ok(()), "{link}");
                let (real_link, _) = fs.encrypt_path(Path::new(link)).unwrap();
                assert_eq!(mode(&real_link), 0o600, "{link}");
            }
        }
        assert_eq!(mode(&real_target), 0o644);
    }

    /// A link to an existing file (always the case in reverse mode, where the
    /// backing links are plaintext) leaves the file's mode alone.
    #[test]
    fn chmod_nofollow_leaves_target_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("t");
        let link = dir.path().join("l");
        std::fs::write(&target, b"x").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink("t", &link).unwrap();
        let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777;

        let result = super::chmod_nofollow(&link, 0o600);
        if cfg!(target_os = "linux") {
            assert_eq!(result, Err(libc::EOPNOTSUPP));
        } else {
            assert_eq!(result, Ok(()));
            assert_eq!(mode(&link), 0o600);
        }
        assert_eq!(mode(&target), 0o644);
        assert_eq!(super::chmod_nofollow(&target, 0o640), Ok(()));
        assert_eq!(mode(&target), 0o640);
    }

    fn raw_xattrs(path: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
        let c = c_path(path);
        let mut out: Vec<_> = typed_fuse::passthrough::listxattr_names_nofollow(&c)
            .unwrap()
            .into_iter()
            .filter(|n| n.starts_with(crate::xattr_name::PREFIX.as_bytes()))
            .map(|n| {
                let name = std::ffi::CString::new(n.clone()).unwrap();
                (n, read_stored_xattr(&c, &name).unwrap())
            })
            .collect();
        out.sort();
        out
    }

    /// The copy a rename makes ends with exactly the source's encrypted
    /// attributes, and writes nothing when the destination already has them
    /// (as after `fs::copy` on macOS, which clones attributes).
    #[test]
    fn copied_xattrs_are_reconciled_not_rewritten() {
        use std::os::unix::fs::MetadataExt;
        let vol = DirIvVolume::new("xattr_reconcile");
        let src = vol.root.join("src");
        let dst = vol.root.join("dst");
        std::fs::write(&src, b"").unwrap();
        std::fs::write(&dst, b"").unwrap();
        let seed = crate::xattr_name::IV_SEED_CNAME;
        for path in [&src, &dst] {
            set_raw_xattr(path, seed, &[1u8; 16]);
            set_raw_xattr(path, c"user.encfs.AAAA", b"same");
        }
        set_raw_xattr(&src, c"user.encfs.BBBB", b"source");
        set_raw_xattr(&dst, c"user.encfs.BBBB", b"stale value");
        set_raw_xattr(&dst, c"user.encfs.CCCC", b"only on dst");
        set_raw_xattr(&dst, c"user.unrelated", b"left alone");

        super::copy_backing_xattrs(&vol.fs.config, &src, &dst).unwrap();
        assert_eq!(raw_xattrs(&dst), raw_xattrs(&src));
        let c_dst = c_path(&dst);
        assert_eq!(
            read_stored_xattr(&c_dst, c"user.unrelated").unwrap(),
            b"left alone"
        );

        // Already identical: nothing is written.
        let before = std::fs::metadata(&dst).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        super::copy_backing_xattrs(&vol.fs.config, &src, &dst).unwrap();
        let after = std::fs::metadata(&dst).unwrap();
        assert_eq!(
            (after.ctime(), after.ctime_nsec()),
            (before.ctime(), before.ctime_nsec()),
            "an identical copy rewrote attributes"
        );
    }

    #[test]
    fn create_refuses_planted_backing_symlink() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let vol = DirIvVolume::new("create_symlink_nofollow");
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("victim");
        std::fs::write(&victim, b"untouched").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();

        let (real_link, _) = vol.fs.encrypt_path(Path::new("/link")).unwrap();
        std::os::unix::fs::symlink(&victim, &real_link).unwrap();

        let result = vol
            .fs
            .create_impl(caller(), Path::new("/"), OsStr::new("link"), 0o644, 0);
        assert!(result.is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(
            std::fs::symlink_metadata(&victim).unwrap().mode() & 0o7777,
            0o600
        );
        assert!(
            std::fs::symlink_metadata(&real_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn open_regular_nofollow_rejects_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        let subdir = dir.path().join("subdir");
        std::fs::write(&target, b"secret").unwrap();
        std::fs::create_dir(&subdir).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(open_regular_nofollow(&link).is_err());
        assert!(open_regular_nofollow(&subdir).is_err());
        assert!(open_regular_nofollow(&target).is_ok());
    }
}
