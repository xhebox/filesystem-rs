//! One JuiceFS volume, served from the VMM's own process.
//!
//! `crates/juicefs-sys/binding` is a Go program built as a c-archive and
//! linked in here, so a `juicefs://` volume needs no helper process. Its C
//! surface is one function per VFS operation: the VMM parses the guest's FUSE
//! messages with the same front-end the passthrough back-end uses, and each
//! parsed operation becomes a call here. No FUSE bytes cross this boundary in
//! either direction.
//!
//! Two things about calling into Go from this process are not obvious, and
//! they are why this crate owns a thread pool rather than exposing the C calls
//! directly:
//!
//! * A call into Go is blocking, and reaches object storage and the metadata
//!   engine. On a device thread it would stall that thread's reactor.
//! * A seccomp filter is per-thread and is inherited by every thread a
//!   filtered thread starts. The VMM filters a device thread with
//!   `KillProcess` as the default action, and the Go runtime starts OS threads
//!   lazily — so one call into Go from a filtered thread would make every Go
//!   thread after it inherit that filter, to be killed by the first syscall
//!   the filter does not list.
//!
//! Both are answered the same way: a session owns a pool of plain threads, and
//! every call into Go happens on one of them. The pool is started by whoever
//! calls [`Volume::mount`], which must be a thread no device filter has
//! reached — in the VMM, the monitor thread, before the run seals.
//!
//! A call is a closure: it runs on a pool thread with the session's handle,
//! and its answer comes back through a oneshot channel. That is what lets the
//! methods below be ordinary futures, and what keeps a buffer alive for the
//! whole of a blocking read or write even when the future that started it is
//! dropped: the buffer moves into the closure with the call.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use api::{
	BoxFuture, Context, CreateArgs, DirentInfo, FUSE_HANDLE_KILLPRIV_V2, FUSE_OPEN_KILL_SUIDGID,
	FUSE_PARALLEL_DIROPS, FUSE_WRITE_KILL_SUIDGID, Fuse, GetxattrReply, Kstatfs, ListxattrReply,
	Volume as VolumeApi, VolumeWriter, WalkEntry, ZeroCopyReader, ZeroCopyWriter, name_to_path,
};
use api::{IndexOptions, SearchIndex};
use asyncband::oneshot;

mod block_cache;
mod cache_ffi;
pub use block_cache::{BlockCache, DiskBlockCache};
use juicefs_sys as binding;
pub use juicefs_sys::start_runtime;

// The C structures are `binding`'s, generated from the Go archive's header. The
// names here are the ones the rest of the crate has always used.
pub use binding::{
	juicefs_attr as Attr, juicefs_ctx as Ctx, juicefs_dirent as Dirent, juicefs_entry as Entry,
	juicefs_statvfs as Statfs,
};

/// bindgen types every pointer argument `*mut`, because cgo's header has no `const`.
/// Go only reads through the ones passed as `&T`, so the cast is all there is to it.
fn mut_ptr<T>(value: &T) -> *mut T {
	std::ptr::from_ref(value).cast_mut()
}

/// Configuration passed to [`Volume::format`] to initialize a JuiceFS volume.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Format {
	pub name: String,
	pub storage: String,
	pub bucket: String,
	pub access_key: String,
	pub secret_key: String,
	pub session_token: String,
	pub force: bool,
}

/// A mounted volume backed by the Go session's bounded goroutine dispatcher.
///
/// Dropping it drains all in-flight Go tasks via `WaitGroup` and releases the
/// Go-side session.
pub struct Volume {
	index: Option<Arc<SearchIndex>>,
	handle: usize,
	attr_ttl: Duration,
	entry_ttl: Duration,
	writeback: bool,
	sqlite_meta: bool,
	cache_scope: String,
}

fn normalize_meta_url(meta_url: &str) -> std::borrow::Cow<'_, str> {
	if !meta_url.starts_with("sqlite3://") || meta_url.contains("_pragma=") {
		return std::borrow::Cow::Borrowed(meta_url);
	}
	let sep = if meta_url.contains('?') { '&' } else { '?' };
	std::borrow::Cow::Owned(format!(
		"{meta_url}{sep}_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)"
	))
}

struct DispatchedTask {
	handle: usize,
	run: Box<dyn FnOnce(usize) + Send>,
}

unsafe extern "C" fn dispatch_trampoline(arg: *mut c_void) {
	// SAFETY: `arg` was created by `Box::into_raw` for `DispatchedTask` and
	// Go invokes this callback at most once when `juicefs_dispatch` returns 0.
	let task = unsafe { Box::from_raw(arg.cast::<DispatchedTask>()) };
	(task.run)(task.handle);
}

/// Eviction policy for the local chunk cache.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CacheEviction {
	None = 0,
	#[default]
	TwoRandom = 1,
	Lru = 2,
}

/// Checksum verification level for cached chunks.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CacheChecksum {
	None = 0,
	#[default]
	Full = 1,
	Shrink = 2,
	Extend = 3,
}

/// Options applied when mounting a JuiceFS volume.
#[derive(Clone)]
pub struct MountOptions<'a> {
	/// Optional object cache. Overrides cache_dir and keeps JuiceFS's own cache in memory.
	pub block_cache: Option<Arc<dyn BlockCache>>,
	// --- View & mode ---
	/// Directory within the volume to use as root. `None` mounts the whole
	/// volume. A missing directory is created only on a writable mount.
	pub subdir: Option<&'a str>,
	/// Set `meta.Config.ReadOnly` before the metadata client is created.
	pub read_only: bool,
	/// Omit internal nodes (`.stats`, `.config`, `.accesslog`, `.trash`) from
	/// root directory listings and bypass their virtual interception.
	pub hide_internal: bool,

	// --- Metadata client (meta.Config) ---
	/// Disable background cleanup jobs and metadata backups. Keep `true` when
	/// many volumes share one process.
	pub no_bgjob: bool,
	pub io_retries: u32,
	pub max_deletes: u32,
	pub open_cache: Duration,
	pub open_cache_limit: u64,
	pub heartbeat: Duration,
	pub skip_dir_nlink: u32,
	pub skip_dir_mtime: Duration,
	pub fast_statfs: bool,
	pub sort_dir: bool,

	// --- Memory & read path (chunk.Config) ---
	/// Total read/write memory buffer in bytes (clamped to at least 32 MiB by JuiceFS).
	pub buffer_size: u64,
	/// Maximum readahead per stream in bytes; `0` selects `8 * block_size`.
	pub max_readahead: u64,
	pub prefetch: u32,

	// --- Local disk cache (chunk.Config) ---
	/// Local chunk cache directory. `None` uses the default temporary path.
	pub cache_dir: Option<&'a Path>,
	pub cache_size: u64,
	pub cache_items: u64,
	/// Minimum free disk ratio in permille (e.g. `100` = 10%).
	pub free_space_permille: u16,
	pub cache_full_block: bool,
	pub cache_checksum: CacheChecksum,
	pub cache_eviction: CacheEviction,
	pub cache_scan_interval: Duration,
	pub cache_expire: Duration,
	pub writeback: bool,

	// --- Object storage concurrency & timeouts (chunk.Config) ---
	pub max_uploads: u32,
	pub max_downloads: u32,
	pub upload_limit_bps: u64,
	pub download_limit_bps: u64,
	pub get_timeout: Duration,
	pub put_timeout: Duration,

	// --- Metadata backup (vfs.Config) ---
	/// Periodic metadata backup interval; `Duration::ZERO` disables backups.
	/// Ignored when `read_only` or `no_bgjob` is `true`.
	pub backup_meta: Duration,
	pub backup_skip_trash: bool,

	// --- FUSE reply caching ---
	/// Attribute cache timeout reported in [`Fuse`] replies.
	pub attr_ttl: Duration,
	/// Entry (dentry) cache timeout reported in [`Fuse`] replies.
	pub entry_ttl: Duration,

	// --- Snapshot restore ---
	/// Opaque bytes returned by [`Volume::save_state`] to adopt an existing
	/// metadata session and restore its open FUSE handles across hosts.
	pub restore_state: Option<&'a [u8]>,
}

impl MountOptions<'_> {
	pub fn block_cache(mut self, cache: Arc<dyn BlockCache>) -> Self {
		self.block_cache = Some(cache);
		self
	}
}

impl Default for MountOptions<'_> {
	fn default() -> Self {
		Self {
			block_cache: None,
			subdir: None,
			read_only: false,
			hide_internal: false,
			no_bgjob: true,
			io_retries: 10,
			max_deletes: 2,
			open_cache: Duration::from_secs(5),
			open_cache_limit: 0,
			heartbeat: Duration::from_secs(12),
			skip_dir_nlink: 0,
			skip_dir_mtime: Duration::ZERO,
			fast_statfs: false,
			sort_dir: false,
			buffer_size: 300 << 20,
			max_readahead: 0,
			prefetch: 1,
			cache_dir: None,
			cache_size: 100 << 20,
			cache_items: 0,
			free_space_permille: 100,
			cache_full_block: true,
			cache_checksum: CacheChecksum::Full,
			cache_eviction: CacheEviction::TwoRandom,
			cache_scan_interval: Duration::ZERO,
			cache_expire: Duration::ZERO,
			writeback: false,
			max_uploads: 20,
			max_downloads: 200,
			upload_limit_bps: 0,
			download_limit_bps: 0,
			get_timeout: Duration::from_secs(60),
			put_timeout: Duration::from_secs(60),
			backup_meta: Duration::ZERO,
			backup_skip_trash: false,
			attr_ttl: Duration::from_secs(1),
			entry_ttl: Duration::from_secs(1),
			restore_state: None,
		}
	}
}

impl Volume {
	pub fn with_index(mut self, options: IndexOptions) -> Self {
		self.enable_index(options);
		self
	}
	pub fn enable_index(&mut self, options: IndexOptions) {
		self.index = Some(Arc::new(SearchIndex::new(options)));
	}
	pub fn search_index(&self) -> Option<&SearchIndex> {
		self.index.as_deref()
	}

	/// Formats (or idempotently initializes when `format.force == false`) the
	/// JuiceFS volume at `meta_url`.
	pub fn format(meta_url: &str, format: &Format) -> io::Result<()> {
		start_runtime();
		let normalized = normalize_meta_url(meta_url);
		let c_str = |s: &str, label: &str| {
			CString::new(s).map_err(|_| {
				io::Error::new(io::ErrorKind::InvalidInput, format!("{label} has a NUL"))
			})
		};
		let payload = c_str(&normalized, "metadata URL")?;
		let name = c_str(&format.name, "volume name")?;
		let storage = c_str(&format.storage, "storage")?;
		let bucket = c_str(&format.bucket, "bucket")?;
		let access_key = c_str(&format.access_key, "access_key")?;
		let secret_key = c_str(&format.secret_key, "secret_key")?;
		let session_token = c_str(&format.session_token, "session_token")?;
		let mut error = 0usize;
		// SAFETY: all CStrings outlive the call, and `error` is a valid out-pointer.
		let code = unsafe {
			binding::juicefs_format(
				payload.as_ptr().cast_mut(),
				name.as_ptr().cast_mut(),
				storage.as_ptr().cast_mut(),
				bucket.as_ptr().cast_mut(),
				access_key.as_ptr().cast_mut(),
				secret_key.as_ptr().cast_mut(),
				session_token.as_ptr().cast_mut(),
				c_int::from(format.force),
				&mut error,
			)
		};
		if code != 0 {
			return Err(mount_error(error));
		}
		Ok(())
	}

	/// Mounts the volume `meta_url` names with the given options.
	/// The default options mount the whole volume read-write.
	///
	/// Starts the Go runtime if this is the process's first volume, and the
	/// pool with it, so it must run on a thread no device filter has reached
	/// and at a point [`start_runtime`] describes — see this module's
	/// documentation.
	pub fn mount(meta_url: &str, options: MountOptions<'_>) -> io::Result<Volume> {
		start_runtime();
		let sqlite_meta = meta_url.starts_with("sqlite3://");
		let normalized = normalize_meta_url(meta_url);
		let payload = CString::new(normalized.as_ref()).map_err(|_| {
			io::Error::new(io::ErrorKind::InvalidInput, "the metadata URL has a NUL")
		})?;
		let cache = options
			.cache_dir
			.map(|dir| CString::new(dir.as_os_str().as_encoded_bytes()))
			.transpose()
			.map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "the cache path has a NUL"))?;

		let subdir = options.subdir.map(CString::new).transpose().map_err(|_| {
			io::Error::new(io::ErrorKind::InvalidInput, "the subdirectory has a NUL")
		})?;
		let attr_ttl = options.attr_ttl;
		let entry_ttl = options.entry_ttl;
		let writeback = options.writeback;
		let (restore_ptr, restore_len) = match options.restore_state {
			Some(bytes) if !bytes.is_empty() => (bytes.as_ptr().cast::<c_char>(), bytes.len()),
			_ => (std::ptr::null(), 0),
		};
		let duration_ns = |d: Duration| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
		let ops = options.block_cache.map(cache_ffi::ops);
		let mut options = binding::juicefs_mount_options {
			block_cache: ops.as_ref().map_or(std::ptr::null(), std::ptr::from_ref),
			cache_dir: cache.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
			subdir: subdir.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
			restore_state: restore_ptr,
			restore_state_len: restore_len,
			open_cache_ns: duration_ns(options.open_cache),
			open_cache_limit: options.open_cache_limit,
			heartbeat_ns: duration_ns(options.heartbeat),
			skip_dir_mtime_ns: duration_ns(options.skip_dir_mtime),
			buffer_size: options.buffer_size,
			max_readahead: options.max_readahead,
			cache_size: options.cache_size,
			cache_items: options.cache_items,
			cache_scan_interval_ns: duration_ns(options.cache_scan_interval),
			cache_expire_ns: duration_ns(options.cache_expire),
			upload_limit_bps: options.upload_limit_bps,
			download_limit_bps: options.download_limit_bps,
			get_timeout_ns: duration_ns(options.get_timeout),
			put_timeout_ns: duration_ns(options.put_timeout),
			backup_meta_ns: duration_ns(options.backup_meta),
			io_retries: options.io_retries,
			max_deletes: options.max_deletes,
			skip_dir_nlink: options.skip_dir_nlink,
			prefetch: options.prefetch,
			max_uploads: options.max_uploads,
			max_downloads: options.max_downloads,
			free_space_permille: options.free_space_permille,
			read_only: u8::from(options.read_only),
			hide_internal: u8::from(options.hide_internal),
			no_bgjob: u8::from(options.no_bgjob),
			fast_statfs: u8::from(options.fast_statfs),
			sort_dir: u8::from(options.sort_dir),
			cache_full_block: u8::from(options.cache_full_block),
			cache_checksum: options.cache_checksum as u8,
			cache_eviction: options.cache_eviction as u8,
			writeback: u8::from(options.writeback),
			backup_skip_trash: u8::from(options.backup_skip_trash),
		};
		let mut error = 0usize;
		// SAFETY: options and its NUL-terminated strings outlive the call,
		// and `error` is a valid out-pointer.
		let handle = unsafe {
			binding::juicefs_mount(payload.as_ptr().cast_mut(), &mut options, &mut error)
		};
		if handle == 0 {
			return Err(mount_error(error));
		}

		// SAFETY: the newly mounted session returns an owned ASCII bytes handle.
		let scope = take_bytes(unsafe { binding::juicefs_cache_scope(handle) });
		Ok(Volume {
			cache_scope: String::from_utf8_lossy(&scope).into_owned(),
			handle,
			index: None,
			attr_ttl,
			entry_ttl,
			writeback,
			sqlite_meta,
		})
	}

	/// Stable namespace for this volume and object storage location.
	pub fn cache_scope(&self) -> &str {
		&self.cache_scope
	}

	/// Whether this volume uses client-side asynchronous writeback staging on
	/// local disk, which cannot be migrated offline across hosts.
	pub fn is_writeback(&self) -> bool {
		self.writeback
	}

	/// Returns the Prometheus metrics text equivalent to JuiceFS `.stats`.
	pub async fn stats(&self) -> io::Result<String> {
		self.call(|handle| {
			let mut out = 0usize;
			// SAFETY: `out` is a valid out-pointer for the bytes handle.
			let code = unsafe { binding::juicefs_stats(handle, &mut out) };
			let bytes = take(code, out)?;
			String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
		})
		.await
	}

	/// Returns the sanitized VFS configuration JSON equivalent to JuiceFS `.config`.
	pub async fn config_json(&self) -> io::Result<String> {
		self.call(|handle| {
			let mut out = 0usize;
			// SAFETY: `out` is a valid out-pointer for the bytes handle.
			let code = unsafe { binding::juicefs_config(handle, &mut out) };
			let bytes = take(code, out)?;
			String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
		})
		.await
	}

	/// Runs `f` against the session's handle on Go's bounded goroutine pool.
	///
	/// The closure is what keeps a call's ownership alive: whatever it
	/// captures lives until the Go task returns, even when the future waiting
	/// on it is dropped.
	async fn call<R: Send + 'static>(
		&self,
		f: impl FnOnce(usize) -> io::Result<R> + Send + 'static,
	) -> io::Result<R> {
		self.dispatch(false, f).await
	}

	async fn dispatch<R: Send + 'static>(
		&self,
		blocking_lock: bool,
		f: impl FnOnce(usize) -> io::Result<R> + Send + 'static,
	) -> io::Result<R> {
		let (done, answer) = oneshot::channel();
		let raw = Box::into_raw(Box::new(DispatchedTask {
			handle: self.handle,
			run: Box::new(move |handle| drop(done.send(f(handle)))),
		}));
		// SAFETY: `raw` is a valid heap pointer; on `0` Go takes ownership and
		// executes `dispatch_trampoline` before `juicefs_unmount` returns.
		let code = unsafe {
			binding::juicefs_dispatch(
				self.handle,
				Some(dispatch_trampoline),
				raw.cast::<c_void>(),
				c_int::from(blocking_lock),
			)
		};
		if code != 0 {
			// SAFETY: Go rejected the task, so Rust retains ownership of `raw`.
			drop(unsafe { Box::from_raw(raw) });
			return Err(io::Error::from_raw_os_error(code));
		}
		answer.await.map_err(|_| {
			io::Error::new(
				io::ErrorKind::BrokenPipe,
				"the JuiceFS Go task ended without replying",
			)
		})?
	}

	pub async fn lookup(&self, ctx: Ctx, parent: u64, name: &CStr) -> io::Result<Entry> {
		let name = name.to_owned();
		self.call(move |handle| {
			let mut out = Entry::default();
			// SAFETY: `name` outlives the call, and `out` is a valid place for
			// the Go side to write the entry.
			let code = unsafe {
				binding::juicefs_lookup(
					handle,
					mut_ptr(&ctx),
					parent,
					name.as_ptr().cast_mut(),
					&mut out,
				)
			};
			check(code).map(|()| out)
		})
		.await
	}

	pub async fn getattr(&self, ctx: Ctx, ino: u64, opened: bool) -> io::Result<Attr> {
		self.call(move |handle| {
			let mut out = Attr::default();
			// SAFETY: `out` is a valid place for the Go side to write the attr.
			let code = unsafe {
				binding::juicefs_getattr(handle, mut_ptr(&ctx), ino, c_int::from(opened), &mut out)
			};
			check(code).map(|()| out)
		})
		.await
	}

	/// Reports the fields a SETATTR marked valid; the Go side applies the
	/// `ATIME_NOW`/`MTIME_NOW` substitutions itself, as the FUSE server does.
	pub async fn setattr(
		&self,
		ctx: Ctx,
		ino: u64,
		valid: u32,
		fh: u64,
		mode: u32,
		uid: u32,
		gid: u32,
		atime: i64,
		mtime: i64,
		atimensec: u32,
		mtimensec: u32,
		size: u64,
	) -> io::Result<Attr> {
		self.call(move |handle| {
			let mut out = Attr::default();
			// SAFETY: `out` is a valid place for the Go side to write the attr.
			let code = unsafe {
				binding::juicefs_setattr(
					handle,
					mut_ptr(&ctx),
					ino,
					valid,
					fh,
					mode,
					uid,
					gid,
					atime,
					mtime,
					atimensec,
					mtimensec,
					size,
					&mut out,
				)
			};
			check(code).map(|()| out)
		})
		.await
	}

	/// Reads a symbolic link's target.
	pub async fn readlink(&self, ctx: Ctx, ino: u64) -> io::Result<Vec<u8>> {
		self.call(move |handle| {
			let mut out = 0usize;
			// SAFETY: `out` is a valid place for the Go side to write.
			let code = unsafe { binding::juicefs_readlink(handle, mut_ptr(&ctx), ino, &mut out) };
			take(code, out)
		})
		.await
	}

	pub async fn symlink(
		&self,
		ctx: Ctx,
		target: &CStr,
		parent: u64,
		name: &CStr,
	) -> io::Result<Entry> {
		let target = target.to_owned();
		let name = name.to_owned();
		self.call(move |handle| {
			let mut out = Entry::default();
			// SAFETY: both strings outlive the call, and `out` is a valid place
			// for the Go side to write the entry.
			let code = unsafe {
				binding::juicefs_symlink(
					handle,
					mut_ptr(&ctx),
					target.as_ptr().cast_mut(),
					parent,
					name.as_ptr().cast_mut(),
					&mut out,
				)
			};
			check(code).map(|()| out)
		})
		.await
	}

	pub async fn mknod(
		&self,
		ctx: Ctx,
		parent: u64,
		name: &CStr,
		mode: u32,
		rdev: u32,
		umask: u32,
	) -> io::Result<Entry> {
		let name = name.to_owned();
		self.call(move |handle| {
			let mut out = Entry::default();
			// SAFETY: `name` outlives the call, and `out` is a valid place for
			// the Go side to write the entry.
			let code = unsafe {
				binding::juicefs_mknod(
					handle,
					mut_ptr(&ctx),
					parent,
					name.as_ptr().cast_mut(),
					mode,
					rdev,
					umask,
					&mut out,
				)
			};
			check(code).map(|()| out)
		})
		.await
	}

	pub async fn mkdir(
		&self,
		ctx: Ctx,
		parent: u64,
		name: &CStr,
		mode: u32,
		umask: u32,
	) -> io::Result<Entry> {
		let name = name.to_owned();
		self.call(move |handle| {
			let mut out = Entry::default();
			// SAFETY: `name` outlives the call, and `out` is a valid place for
			// the Go side to write the entry.
			let code = unsafe {
				binding::juicefs_mkdir(
					handle,
					mut_ptr(&ctx),
					parent,
					name.as_ptr().cast_mut(),
					mode,
					umask,
					&mut out,
				)
			};
			check(code).map(|()| out)
		})
		.await
	}

	pub async fn unlink(&self, ctx: Ctx, parent: u64, name: &CStr) -> io::Result<()> {
		let name = name.to_owned();
		self.call(move |handle| {
			// SAFETY: `name` outlives the call.
			check(unsafe {
				binding::juicefs_unlink(handle, mut_ptr(&ctx), parent, name.as_ptr().cast_mut())
			})
		})
		.await
	}

	pub async fn rmdir(&self, ctx: Ctx, parent: u64, name: &CStr) -> io::Result<()> {
		let name = name.to_owned();
		self.call(move |handle| {
			// SAFETY: `name` outlives the call.
			check(unsafe {
				binding::juicefs_rmdir(handle, mut_ptr(&ctx), parent, name.as_ptr().cast_mut())
			})
		})
		.await
	}

	pub async fn rename(
		&self,
		ctx: Ctx,
		parent: u64,
		name: &CStr,
		newparent: u64,
		newname: &CStr,
		flags: u32,
	) -> io::Result<()> {
		let name = name.to_owned();
		let newname = newname.to_owned();
		self.call(move |handle| {
			// SAFETY: both strings outlive the call.
			check(unsafe {
				binding::juicefs_rename(
					handle,
					mut_ptr(&ctx),
					parent,
					name.as_ptr().cast_mut(),
					newparent,
					newname.as_ptr().cast_mut(),
					flags,
				)
			})
		})
		.await
	}

	pub async fn link(
		&self,
		ctx: Ctx,
		ino: u64,
		newparent: u64,
		newname: &CStr,
	) -> io::Result<Entry> {
		let newname = newname.to_owned();
		self.call(move |handle| {
			let mut out = Entry::default();
			// SAFETY: `newname` outlives the call, and `out` is a valid place
			// for the Go side to write the entry.
			let code = unsafe {
				binding::juicefs_link(
					handle,
					mut_ptr(&ctx),
					ino,
					newparent,
					newname.as_ptr().cast_mut(),
					&mut out,
				)
			};
			check(code).map(|()| out)
		})
		.await
	}

	/// Opens a file, returning the entry the VFS gives it and the handle.
	pub async fn open(&self, ctx: Ctx, ino: u64, flags: u32) -> io::Result<(Entry, u64)> {
		self.open_inner(ctx, ino, flags, false).await
	}

	async fn open_inner(
		&self,
		ctx: Ctx,
		ino: u64,
		flags: u32,
		kill_suidgid: bool,
	) -> io::Result<(Entry, u64)> {
		self.call(move |handle| {
			let mut out = Entry::default();
			let mut fh = 0u64;
			// SAFETY: both out-parameters are valid for the Go side to write.
			let code = unsafe {
				binding::juicefs_open(
					handle,
					mut_ptr(&ctx),
					ino,
					flags,
					c_int::from(kill_suidgid),
					&mut out,
					&mut fh,
				)
			};
			check(code).map(|()| (out, fh))
		})
		.await
	}

	pub async fn create(
		&self,
		ctx: Ctx,
		parent: u64,
		name: &CStr,
		mode: u32,
		umask: u32,
		flags: u32,
	) -> io::Result<(Entry, u64)> {
		self.create_inner(ctx, parent, name, mode, umask, flags, false)
			.await
	}

	async fn create_inner(
		&self,
		ctx: Ctx,
		parent: u64,
		name: &CStr,
		mode: u32,
		umask: u32,
		flags: u32,
		kill_suidgid: bool,
	) -> io::Result<(Entry, u64)> {
		let name = name.to_owned();
		self.call(move |handle| {
			let mut out = Entry::default();
			let mut fh = 0u64;
			// SAFETY: `name` outlives the call, and every out-parameter is a
			// valid place for the Go side to write.
			let code = unsafe {
				binding::juicefs_create(
					handle,
					mut_ptr(&ctx),
					parent,
					name.as_ptr().cast_mut(),
					mode,
					umask,
					flags,
					c_int::from(kill_suidgid),
					&mut out,
					&mut fh,
				)
			};
			check(code).map(|()| (out, fh))
		})
		.await
	}

	/// Reads up to `size` bytes at `offset`, as the VFS reads: the result holds the
	/// bytes it filled, and no more.
	pub async fn read(
		&self,
		ctx: Ctx,
		ino: u64,
		fh: u64,
		offset: u64,
		size: usize,
	) -> io::Result<Vec<u8>> {
		self.call(move |handle| {
			let mut buf = vec![0u8; size];
			let mut n = 0usize;
			// SAFETY: `buf` is `size` writable bytes that live in this closure for the
			// whole call, and `n` is a valid place for the Go side to write.
			let code = unsafe {
				binding::juicefs_read(
					handle,
					mut_ptr(&ctx),
					ino,
					fh,
					offset,
					buf.as_mut_ptr().cast(),
					buf.len(),
					&mut n,
				)
			};
			check(code).map(|()| {
				buf.truncate(n.min(size));
				buf
			})
		})
		.await
	}

	/// Writes `buf` at `offset`, as the VFS writes it. The buffer moves into the
	/// call, so the bytes stay valid until the Go side has copied them, even if
	/// this future is dropped first.
	pub async fn write(
		&self,
		ctx: Ctx,
		ino: u64,
		fh: u64,
		offset: u64,
		buf: Vec<u8>,
	) -> io::Result<()> {
		self.write_inner(ctx, ino, fh, offset, buf, false).await
	}

	async fn write_inner(
		&self,
		ctx: Ctx,
		ino: u64,
		fh: u64,
		offset: u64,
		buf: Vec<u8>,
		kill_suidgid: bool,
	) -> io::Result<()> {
		self.call(move |handle| {
			// SAFETY: `buf` lives in this closure for the whole call, and Go only reads it.
			check(unsafe {
				binding::juicefs_write(
					handle,
					mut_ptr(&ctx),
					ino,
					fh,
					offset,
					buf.as_ptr().cast::<c_char>().cast_mut(),
					buf.len(),
					c_int::from(kill_suidgid),
				)
			})
		})
		.await
	}

	/// `lock_owner` is the lock owner the VFS releases on flush; zero means none.
	pub async fn flush(&self, ctx: Ctx, ino: u64, fh: u64, lock_owner: u64) -> io::Result<()> {
		self.call(move |handle| {
			// SAFETY: every argument is a plain value.
			check(unsafe { binding::juicefs_flush(handle, mut_ptr(&ctx), ino, fh, lock_owner) })
		})
		.await
	}

	pub async fn fsync(&self, ctx: Ctx, ino: u64, fh: u64, datasync: bool) -> io::Result<()> {
		self.call(move |handle| {
			// SAFETY: every argument is a plain value.
			check(unsafe {
				binding::juicefs_fsync(handle, mut_ptr(&ctx), ino, fh, c_int::from(datasync))
			})
		})
		.await
	}

	pub async fn release(&self, ctx: Ctx, ino: u64, fh: u64) -> io::Result<()> {
		self.call(move |handle| {
			// SAFETY: every argument is a plain value.
			check(unsafe { binding::juicefs_release(handle, mut_ptr(&ctx), ino, fh) })
		})
		.await
	}

	pub async fn fallocate(
		&self,
		ctx: Ctx,
		ino: u64,
		fh: u64,
		mode: u8,
		offset: i64,
		length: i64,
	) -> io::Result<()> {
		self.call(move |handle| {
			// SAFETY: every argument is a plain value.
			check(unsafe {
				binding::juicefs_fallocate(handle, mut_ptr(&ctx), ino, fh, mode, offset, length)
			})
		})
		.await
	}

	pub async fn statfs(&self, ctx: Ctx, ino: u64) -> io::Result<Statfs> {
		self.call(move |handle| {
			let mut out = Statfs::default();
			// SAFETY: `out` is a valid place for the Go side to write.
			let code = unsafe { binding::juicefs_statfs(handle, mut_ptr(&ctx), ino, &mut out) };
			check(code).map(|()| out)
		})
		.await
	}

	pub async fn access(&self, ctx: Ctx, ino: u64, mask: u32) -> io::Result<()> {
		self.call(move |handle| {
			// SAFETY: every argument is a plain value.
			check(unsafe { binding::juicefs_access(handle, mut_ptr(&ctx), ino, mask) })
		})
		.await
	}

	pub async fn opendir(&self, ctx: Ctx, ino: u64, flags: u32) -> io::Result<u64> {
		self.call(move |handle| {
			let mut fh = 0u64;
			// SAFETY: `fh` is a valid place for the Go side to write.
			let code =
				unsafe { binding::juicefs_opendir(handle, mut_ptr(&ctx), ino, flags, &mut fh) };
			check(code).map(|()| fh)
		})
		.await
	}

	/// Lists a directory from `offset`, as the VFS does: `size` is the VFS's size
	/// argument and `plus` asks for current attributes. The second value is the
	/// time the VFS read the directory, in Unix nanoseconds.
	pub async fn readdir(
		&self,
		ctx: Ctx,
		ino: u64,
		fh: u64,
		offset: u64,
		size: u32,
		plus: bool,
	) -> io::Result<(Vec<DirEntry>, i64)> {
		self.call(move |handle| {
			let mut list = 0usize;
			let mut count = 0usize;
			let mut read_at = 0i64;
			// SAFETY: `list`, `count` and `read_at` are valid places for the Go side to write.
			let code = unsafe {
				binding::juicefs_readdir(
					handle,
					mut_ptr(&ctx),
					ino,
					fh,
					offset,
					size,
					c_int::from(plus),
					&mut list,
					&mut count,
					&mut read_at,
				)
			};
			check(code)?;
			// Every record is copied out before the list is released, on every path.
			let entries = (0..count)
				.map(|index| {
					let mut record = Dirent::default();
					// SAFETY: `list` holds `count` records, and `record` is a valid place for one.
					check(unsafe { binding::juicefs_dirent_at(list, index, &mut record) })
						.map(|()| dir_entry(&record))
				})
				.collect::<io::Result<Vec<_>>>();
			// SAFETY: `list` is the handle the call returned, released once.
			unsafe { binding::juicefs_dirents_free(list) };
			Ok((entries?, read_at))
		})
		.await
	}

	/// Records where a directory handle's reader stopped, so that the next read
	/// from `offset` resumes there.
	pub async fn update_readdir_offset(
		&self,
		ctx: Ctx,
		ino: u64,
		fh: u64,
		offset: u64,
	) -> io::Result<()> {
		self.call(move |handle| {
			// SAFETY: every argument is a plain value.
			check(unsafe {
				binding::juicefs_update_readdir_offset(handle, mut_ptr(&ctx), ino, fh, offset)
			})
		})
		.await
	}

	pub async fn releasedir(&self, ctx: Ctx, ino: u64, fh: u64) -> io::Result<()> {
		self.call(move |handle| {
			// SAFETY: every argument is a plain value.
			check(unsafe { binding::juicefs_releasedir(handle, mut_ptr(&ctx), ino, fh) })
		})
		.await
	}

	/// Reads one extended attribute's value.
	pub async fn getxattr(
		&self,
		ctx: Ctx,
		ino: u64,
		name: &CStr,
		size: u32,
	) -> io::Result<Vec<u8>> {
		let name = name.to_owned();
		self.call(move |handle| {
			let mut out = 0usize;
			// SAFETY: `name` outlives the call, and `out` is a valid place for the
			// Go side to write.
			let code = unsafe {
				binding::juicefs_getxattr(
					handle,
					mut_ptr(&ctx),
					ino,
					name.as_ptr().cast_mut(),
					size,
					&mut out,
				)
			};
			take(code, out)
		})
		.await
	}

	/// Lists the names of a file's extended attributes.
	pub async fn listxattr(&self, ctx: Ctx, ino: u64, size: u32) -> io::Result<Vec<u8>> {
		self.call(move |handle| {
			let mut out = 0usize;
			// SAFETY: `out` is a valid place for the Go side to write.
			let code =
				unsafe { binding::juicefs_listxattr(handle, mut_ptr(&ctx), ino, size, &mut out) };
			take(code, out)
		})
		.await
	}

	pub async fn setxattr(
		&self,
		ctx: Ctx,
		ino: u64,
		name: &CStr,
		value: &[u8],
		flags: u32,
	) -> io::Result<()> {
		let name = name.to_owned();
		// The bytes are copied into the job: the Go side is called on another
		// thread, and `value` may not outlive this future.
		let value = value.to_vec();
		self.call(move |handle| {
			// SAFETY: `name` and `value` live in this closure for the call.
			check(unsafe {
				binding::juicefs_setxattr(
					handle,
					mut_ptr(&ctx),
					ino,
					name.as_ptr().cast_mut(),
					value.as_ptr().cast_mut().cast(),
					value.len(),
					flags,
				)
			})
		})
		.await
	}

	pub async fn removexattr(&self, ctx: Ctx, ino: u64, name: &CStr) -> io::Result<()> {
		let name = name.to_owned();
		self.call(move |handle| {
			// SAFETY: `name` outlives the call.
			check(unsafe {
				binding::juicefs_removexattr(handle, mut_ptr(&ctx), ino, name.as_ptr().cast_mut())
			})
		})
		.await
	}

	/// Sets a file's length, and returns the attributes the VFS reports after it.
	pub async fn truncate(&self, ctx: Ctx, ino: u64, size: i64, fh: u64) -> io::Result<Attr> {
		self.call(move |handle| {
			let mut out = Attr::default();
			// SAFETY: `out` is a valid place for the Go side to write.
			let code = unsafe {
				binding::juicefs_truncate(handle, mut_ptr(&ctx), ino, size, fh, &mut out)
			};
			check(code).map(|()| out)
		})
		.await
	}

	/// Copies `size` bytes from one open file to another, and reports how many
	/// were copied.
	pub async fn copy_file_range(
		&self,
		ctx: Ctx,
		ino_in: u64,
		fh_in: u64,
		off_in: u64,
		ino_out: u64,
		fh_out: u64,
		off_out: u64,
		size: u64,
		flags: u32,
	) -> io::Result<u64> {
		self.call(move |handle| {
			let mut copied = 0u64;
			// SAFETY: `copied` is a valid place for the Go side to write.
			let code = unsafe {
				binding::juicefs_copy_file_range(
					handle,
					mut_ptr(&ctx),
					ino_in,
					fh_in,
					off_in,
					ino_out,
					fh_out,
					off_out,
					size,
					flags,
					&mut copied,
				)
			};
			check(code).map(|()| copied)
		})
		.await
	}

	/// Writes out the buffered data under `path`.
	pub async fn flush_all(&self, path: &CStr) -> io::Result<()> {
		let path = path.to_owned();
		self.call(move |handle| {
			let mut message = 0usize;
			// SAFETY: `path` outlives the call, and `message` is a valid place for
			// the Go side to write a failure's message.
			let code = unsafe {
				binding::juicefs_flush_all(handle, path.as_ptr().cast_mut(), &mut message)
			};
			if code == 0 {
				return Ok(());
			}
			Err(io::Error::other(
				String::from_utf8_lossy(&take_bytes(message)).into_owned(),
			))
		})
		.await
	}

	/// Flushes all buffered data and metadata counters, exports the open-handle
	/// table together with the metadata session ID, and marks the volume as
	/// snapshotted so dropping it leaves the remote metadata session alive for
	/// a restored [`Volume::mount`] (`MountOptions::restore_state`) to adopt.
	pub async fn save_state(&self) -> io::Result<Vec<u8>> {
		if self.writeback {
			return Err(io::Error::new(
				io::ErrorKind::Unsupported,
				"cannot snapshot a juicefs volume with client writeback cache enabled",
			));
		}
		self.call(move |handle| {
			let mut out = 0usize;
			let mut message = 0usize;
			// SAFETY: `out` and `message` are valid out-pointers for Go bytes handles.
			let code = unsafe { binding::juicefs_save_state(handle, &mut out, &mut message) };
			if code == 0 {
				return Ok(take_bytes(out));
			}
			Err(io::Error::other(
				String::from_utf8_lossy(&take_bytes(message)).into_owned(),
			))
		})
		.await
	}

	/// Whether `ino` has changed since `start`, given in Unix nanoseconds.
	pub async fn modified_since(&self, ino: u64, start: i64) -> io::Result<bool> {
		self.call(move |handle| {
			// SAFETY: every argument is a plain value.
			Ok(unsafe { binding::juicefs_modified_since(handle, ino, start) } != 0)
		})
		.await
	}

	/// Drops one open handle's state in the VFS.
	pub async fn release_handler(&self, ino: u64, fh: u64) -> io::Result<()> {
		self.call(move |handle| {
			// SAFETY: every argument is a plain value.
			unsafe { binding::juicefs_release_handler(handle, ino, fh) };
			Ok(())
		})
		.await
	}

	/// Refreshes a file's length from the chunk store, as the VFS does before it
	/// caches an attribute, and returns the length it settles on.
	pub async fn update_length(
		&self,
		ino: u64,
		full: bool,
		typ: u8,
		length: u64,
	) -> io::Result<u64> {
		self.call(move |handle| {
			let mut length = length;
			// SAFETY: `length` is a valid place for the Go side to read and write.
			unsafe {
				binding::juicefs_update_length(handle, ino, c_int::from(full), typ, &mut length)
			};
			Ok(length)
		})
		.await
	}

	/// Tests for a POSIX lock that conflicts with the described range. Returns the
	/// conflicting lock's `(start, len, typ, pid)`, or the query unchanged if none
	/// conflicts.
	pub async fn getlk(
		&self,
		ctx: Ctx,
		ino: u64,
		fh: u64,
		owner: u64,
		start: u64,
		len: u64,
		typ: u32,
		pid: u32,
	) -> io::Result<(u64, u64, u32, u32)> {
		self.call(move |handle| {
			let (mut start, mut len, mut typ, mut pid) = (start, len, typ, pid);
			// SAFETY: every out-parameter is a valid place for the Go side to read and write.
			let code = unsafe {
				binding::juicefs_getlk(
					handle,
					mut_ptr(&ctx),
					ino,
					fh,
					owner,
					&mut start,
					&mut len,
					&mut typ,
					&mut pid,
				)
			};
			check(code).map(|()| (start, len, typ, pid))
		})
		.await
	}

	/// Takes or releases a POSIX lock over `start..end`; `block` waits for a
	/// conflict to clear.
	pub async fn setlk(
		&self,
		ctx: Ctx,
		ino: u64,
		fh: u64,
		owner: u64,
		start: u64,
		end: u64,
		typ: u32,
		pid: u32,
		block: bool,
	) -> io::Result<()> {
		self.dispatch(block, move |handle| {
			// SAFETY: every argument is a plain value.
			check(unsafe {
				binding::juicefs_setlk(
					handle,
					mut_ptr(&ctx),
					ino,
					fh,
					owner,
					start,
					end,
					typ,
					pid,
					c_int::from(block),
				)
			})
		})
		.await
	}

	/// Takes or releases a BSD lock on the whole file; `block` waits for a conflict.
	pub async fn flock(
		&self,
		ctx: Ctx,
		ino: u64,
		fh: u64,
		owner: u64,
		typ: u32,
		block: bool,
	) -> io::Result<()> {
		self.dispatch(block, move |handle| {
			// SAFETY: every argument is a plain value.
			check(unsafe {
				binding::juicefs_flock(
					handle,
					mut_ptr(&ctx),
					ino,
					fh,
					owner,
					typ,
					c_int::from(block),
				)
			})
		})
		.await
	}

	/// Runs one ioctl. `input` goes to the VFS as it is, and the reply is the
	/// `output_len` bytes the VFS fills in.
	pub async fn ioctl(
		&self,
		ctx: Ctx,
		ino: u64,
		cmd: u32,
		arg: u64,
		input: Vec<u8>,
		output_len: usize,
	) -> io::Result<Vec<u8>> {
		self.call(move |handle| {
			let mut output = vec![0u8; output_len];
			// SAFETY: `input` and `output` live in this closure for the whole call,
			// and the lengths passed are their own.
			let code = unsafe {
				binding::juicefs_ioctl(
					handle,
					mut_ptr(&ctx),
					ino,
					cmd,
					arg,
					input.as_ptr().cast_mut().cast(),
					input.len(),
					output.as_mut_ptr().cast(),
					output.len(),
				)
			};
			check(code).map(|()| output)
		})
		.await
	}
}

impl Drop for Volume {
	fn drop(&mut self) {
		// SAFETY: `juicefs_unmount` closes the dispatch channel, waits on the
		// `WaitGroup` for all in-flight Go tasks to finish, and releases the session.
		unsafe { binding::juicefs_unmount(self.handle) };
	}
}

/// Turns the message `juicefs_mount` returned into an error. A failed mount
/// always returns one, so the fallback is only for a Go side that did not.
fn mount_error(message: usize) -> io::Error {
	if message == 0 {
		return io::Error::other("mounting the JuiceFS volume failed");
	}
	io::Error::other(String::from_utf8_lossy(&take_bytes(message)).into_owned())
}

/// Takes the bytes of a successful reply and releases the handle. A failed call
/// returned no handle, so only the status is looked at first.
fn take(code: c_int, bytes: usize) -> io::Result<Vec<u8>> {
	check(code)?;
	Ok(take_bytes(bytes))
}

/// Copies the bytes a bytes handle holds out into a `Vec`, and releases the
/// handle. The length is read first, so the copy is exactly what the Go side has.
fn take_bytes(handle: usize) -> Vec<u8> {
	// SAFETY: `handle` is a live bytes handle from the Go side, and it is released
	// below, once.
	let len = unsafe { binding::juicefs_bytes_len(handle) };
	let mut out = vec![0u8; len];
	// SAFETY: `out` holds `len` writable bytes, which is what the Go side copies into.
	unsafe { binding::juicefs_bytes_copy(handle, out.as_mut_ptr().cast(), len) };
	// SAFETY: `handle` is the one released here, and it is not used after this.
	unsafe { binding::juicefs_bytes_free(handle) };
	out
}

/// One directory entry as the VFS holds it: the name is the bytes the VFS has,
/// and the attributes travel with it.
#[derive(Clone, Debug)]
pub struct DirEntry {
	pub ino: u64,
	pub attr: Attr,
	pub name: Vec<u8>,
}

fn dir_entry(record: &Dirent) -> DirEntry {
	DirEntry {
		ino: record.ino,
		attr: record.attr,
		name: name_bytes(record),
	}
}

/// The record's name bytes, cut at the array's bound.
fn name_bytes(record: &Dirent) -> Vec<u8> {
	let len = (record.namelen as usize).min(record.name.len());
	record.name[..len]
		.iter()
		.map(|byte| byte.to_ne_bytes()[0])
		.collect()
}

/// A host errno as an/// A host errno as an `io::Error`; the FUSE server translates it for the guest.
fn check(code: c_int) -> io::Result<()> {
	if code == 0 {
		Ok(())
	} else {
		Err(io::Error::from_raw_os_error(code))
	}
}

/// One worker's whole life: take a closure, run it with the session's handle,
/// answer on its channel.
const ROOT_INO: u64 = 1;
const ATTR_BLKSIZE: u32 = 0x10000;
const STATFS_BSIZE: u32 = 4096;
const STATFS_NAMELEN: u32 = 255;

const DIRENT_HEADER_LEN: usize = 24;
const DIRENTPLUS_HEADER_LEN: usize = 152;
const DIRENT_ALIGN: usize = 8;

const FOPEN_DIRECT_IO: u32 = 1 << 0;
const FOPEN_KEEP_CACHE: u32 = 1 << 1;
const FUSE_ASYNC_READ: u32 = 1 << 0;
const FUSE_BIG_WRITES: u32 = 1 << 5;
const FUSE_DO_READDIRPLUS: u32 = 1 << 13;
const FUSE_READDIRPLUS_AUTO: u32 = 1 << 14;
#[cfg(target_os = "linux")]
const FUSE_WANT: u32 = FUSE_ASYNC_READ
	| FUSE_BIG_WRITES
	| FUSE_PARALLEL_DIROPS
	| (1 << 22) // FUSE_MAX_PAGES
	| FUSE_DO_READDIRPLUS
	| FUSE_READDIRPLUS_AUTO
	| FUSE_HANDLE_KILLPRIV_V2;
#[cfg(not(target_os = "linux"))]
const FUSE_WANT: u32 = FUSE_ASYNC_READ
	| FUSE_BIG_WRITES
	| FUSE_PARALLEL_DIROPS
	| FUSE_DO_READDIRPLUS
	| FUSE_READDIRPLUS_AUTO
	| FUSE_HANDLE_KILLPRIV_V2;

const TYPE_REGULAR: u8 = 1;
const TYPE_DIRECTORY: u8 = 2;
const TYPE_SYMLINK: u8 = 3;
const TYPE_FIFO: u8 = 4;
const TYPE_BLOCK_DEV: u8 = 5;
const TYPE_CHAR_DEV: u8 = 6;
const TYPE_SOCKET: u8 = 7;

fn to_ctx(ctx: &Context) -> Ctx {
	Ctx {
		uid: ctx.uid,
		gid: ctx.gid,
		pid: ctx.pid,
	}
}

fn typ_to_mode(typ: u8) -> u32 {
	match typ & 0x7F {
		TYPE_REGULAR => 0o100000,
		TYPE_DIRECTORY => 0o040000,
		TYPE_SYMLINK => 0o120000,
		TYPE_FIFO => 0o010000,
		TYPE_BLOCK_DEV => 0o060000,
		TYPE_CHAR_DEV => 0o020000,
		TYPE_SOCKET => 0o140000,
		_ => 0,
	}
}

fn typ_to_dt(typ: u8) -> u32 {
	match typ & 0x7F {
		TYPE_REGULAR => 8,
		TYPE_DIRECTORY => 4,
		TYPE_SYMLINK => 10,
		TYPE_FIFO => 1,
		TYPE_BLOCK_DEV => 6,
		TYPE_CHAR_DEV => 2,
		TYPE_SOCKET => 12,
		_ => 0,
	}
}

fn timeout(duration: Duration) -> (u64, u32) {
	(duration.as_secs(), duration.subsec_nanos())
}

fn open_flags(entry: &Entry) -> u32 {
	if entry.direct_io != 0 {
		FOPEN_DIRECT_IO
	} else if entry.attr.keep_cache != 0 {
		FOPEN_KEEP_CACHE
	} else {
		0
	}
}

fn dirent_len(name_len: usize) -> usize {
	(DIRENT_HEADER_LEN + name_len + DIRENT_ALIGN - 1) & !(DIRENT_ALIGN - 1)
}

fn direntplus_len(name_len: usize) -> usize {
	(DIRENTPLUS_HEADER_LEN + name_len + DIRENT_ALIGN - 1) & !(DIRENT_ALIGN - 1)
}

fn pack_dirents(records: &[DirEntry], size: u32, plus: bool) -> Vec<usize> {
	let limit = size as usize;
	let mut fitted = Vec::with_capacity(records.len());
	let mut used = 0usize;
	for (index, record) in records.iter().enumerate() {
		let len = if plus {
			direntplus_len(record.name.len())
		} else {
			dirent_len(record.name.len())
		};
		if used + len > limit {
			break;
		}
		used += len;
		fitted.push(index);
	}
	fitted
}

fn fill_extents(
	memory: &dyn api::Memory,
	extents: &[api::Extent],
	data: &[u8],
) -> io::Result<usize> {
	let mut copied = 0usize;
	for extent in extents {
		if copied == data.len() {
			break;
		}
		let take = extent.len.min(data.len() - copied);
		if take == 0 {
			continue;
		}
		let range = memory.resolve(extent.offset as usize, take)?;
		let step = take.min(range.len);
		// SAFETY: `range` is backed by live guest memory and bounded by `step`.
		unsafe {
			std::ptr::copy_nonoverlapping(data[copied..].as_ptr(), range.ptr, step);
		}
		copied += step;
	}
	if copied < data.len() {
		return Err(io::Error::new(
			io::ErrorKind::InvalidInput,
			"the reply has no room for the bytes the read returned",
		));
	}
	Ok(copied)
}

fn gather_extents(
	memory: &dyn api::Memory,
	extents: &[api::Extent],
	size: usize,
) -> io::Result<Vec<u8>> {
	let mut out = Vec::with_capacity(size);
	for extent in extents {
		if out.len() == size {
			break;
		}
		let take = extent.len.min(size - out.len());
		if take == 0 {
			continue;
		}
		let range = memory.resolve(extent.offset as usize, take)?;
		// SAFETY: `range` is backed by live guest memory and bounded by `take.min(range.len)`.
		let bytes = unsafe { std::slice::from_raw_parts(range.ptr, take.min(range.len)) };
		out.extend_from_slice(bytes);
	}
	if out.len() < size {
		return Err(io::Error::new(
			io::ErrorKind::InvalidInput,
			"the request holds fewer bytes than it claims",
		));
	}
	Ok(out)
}

fn wire_attr(ino: u64, attr: &Attr) -> api::Attr {
	let length = match attr.typ & 0x7F {
		TYPE_REGULAR | TYPE_DIRECTORY | TYPE_SYMLINK => attr.length,
		_ => 0,
	};
	api::Attr {
		ino,
		size: length,
		blocks: length.div_ceil(512),
		atime: attr.atime.max(0) as u64,
		mtime: attr.mtime.max(0) as u64,
		ctime: attr.ctime.max(0) as u64,
		atimensec: attr.atimensec,
		mtimensec: attr.mtimensec,
		ctimensec: attr.ctimensec,
		mode: typ_to_mode(attr.typ) | u32::from(attr.mode),
		nlink: attr.nlink,
		uid: attr.uid,
		gid: attr.gid,
		rdev: attr.rdev,
		blksize: ATTR_BLKSIZE,
		flags: u32::from(attr.flags),
	}
}

fn validate_component(name: &[u8]) -> io::Result<()> {
	if name.is_empty() || name == b"." || name == b".." || name.contains(&0) || name.contains(&b'/')
	{
		Err(io::Error::from_raw_os_error(libc::EINVAL))
	} else {
		Ok(())
	}
}

fn split_path(path: &Path) -> io::Result<Vec<CString>> {
	let mut parts = Vec::new();
	for component in path.components() {
		match component {
			Component::RootDir | Component::CurDir => {}
			Component::Normal(name) => {
				let bytes = name.as_encoded_bytes();
				validate_component(bytes)?;
				parts.push(
					CString::new(bytes).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?,
				);
			}
			Component::ParentDir | Component::Prefix(_) => {
				return Err(io::Error::from_raw_os_error(libc::EINVAL));
			}
		}
	}
	Ok(parts)
}

fn sync_lookup(handle: usize, ctx: &Ctx, parent: u64, name: &CStr) -> io::Result<Entry> {
	let mut out = Entry::default();
	let code = unsafe {
		binding::juicefs_lookup(
			handle,
			mut_ptr(ctx),
			parent,
			name.as_ptr().cast_mut(),
			&mut out,
		)
	};
	check(code).map(|()| out)
}

fn sync_getattr(handle: usize, ctx: &Ctx, ino: u64, opened: bool) -> io::Result<Attr> {
	let mut out = Attr::default();
	let code = unsafe {
		binding::juicefs_getattr(handle, mut_ptr(ctx), ino, c_int::from(opened), &mut out)
	};
	check(code).map(|()| out)
}

fn sync_mkdir(handle: usize, ctx: &Ctx, parent: u64, name: &CStr, mode: u32) -> io::Result<Entry> {
	let mut out = Entry::default();
	let code = unsafe {
		binding::juicefs_mkdir(
			handle,
			mut_ptr(ctx),
			parent,
			name.as_ptr().cast_mut(),
			mode,
			0,
			&mut out,
		)
	};
	check(code).map(|()| out)
}

fn sync_unlink(handle: usize, ctx: &Ctx, parent: u64, name: &CStr) -> io::Result<()> {
	check(unsafe {
		binding::juicefs_unlink(handle, mut_ptr(ctx), parent, name.as_ptr().cast_mut())
	})
}

fn sync_rmdir(handle: usize, ctx: &Ctx, parent: u64, name: &CStr) -> io::Result<()> {
	check(unsafe { binding::juicefs_rmdir(handle, mut_ptr(ctx), parent, name.as_ptr().cast_mut()) })
}

fn sync_symlink(
	handle: usize,
	ctx: &Ctx,
	target: &CStr,
	parent: u64,
	name: &CStr,
) -> io::Result<Entry> {
	let mut out = Entry::default();
	let code = unsafe {
		binding::juicefs_symlink(
			handle,
			mut_ptr(ctx),
			target.as_ptr().cast_mut(),
			parent,
			name.as_ptr().cast_mut(),
			&mut out,
		)
	};
	check(code).map(|()| out)
}

fn sync_readlink(handle: usize, ctx: &Ctx, ino: u64) -> io::Result<Vec<u8>> {
	let mut out = 0usize;
	let code = unsafe { binding::juicefs_readlink(handle, mut_ptr(ctx), ino, &mut out) };
	take(code, out)
}

fn sync_readdir_all(handle: usize, ctx: &Ctx, ino: u64) -> io::Result<Vec<DirEntry>> {
	let mut fh = 0u64;
	check(unsafe { binding::juicefs_opendir(handle, mut_ptr(ctx), ino, 0, &mut fh) })?;
	let mut list = 0usize;
	let mut count = 0usize;
	let mut read_at = 0i64;
	let code = unsafe {
		binding::juicefs_readdir(
			handle,
			mut_ptr(ctx),
			ino,
			fh,
			0,
			u32::MAX,
			1,
			&mut list,
			&mut count,
			&mut read_at,
		)
	};
	let entries = if code == 0 {
		let res = (0..count)
			.map(|index| {
				let mut record = Dirent::default();
				check(unsafe { binding::juicefs_dirent_at(list, index, &mut record) })
					.map(|()| dir_entry(&record))
			})
			.collect::<io::Result<Vec<_>>>();
		unsafe { binding::juicefs_dirents_free(list) };
		res
	} else {
		Err(io::Error::from_raw_os_error(code))
	};
	drop(check(unsafe {
		binding::juicefs_releasedir(handle, mut_ptr(ctx), ino, fh)
	}));
	Ok(entries?
		.into_iter()
		.filter(|e| e.name != b"." && e.name != b"..")
		.collect())
}

fn sync_resolve_dir(handle: usize, ctx: &Ctx, parts: &[CString]) -> io::Result<u64> {
	if parts.is_empty() {
		return Ok(ROOT_INO);
	}
	let mut joined = Vec::new();
	for (i, part) in parts.iter().enumerate() {
		if i > 0 {
			joined.push(b'/');
		}
		joined.extend_from_slice(part.as_bytes());
	}
	let c_path = CString::new(joined).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
	let mut entry = Entry::default();
	check(unsafe {
		binding::juicefs_resolve(handle, mut_ptr(ctx), c_path.as_ptr().cast_mut(), &mut entry)
	})?;
	if entry.attr.typ != TYPE_DIRECTORY {
		return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
	}
	Ok(entry.ino)
}

fn sync_resolve_parent(handle: usize, ctx: &Ctx, path: &Path) -> io::Result<(u64, CString)> {
	let mut parts = split_path(path)?;
	let name = parts
		.pop()
		.ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
	let parent = sync_resolve_dir(handle, ctx, &parts)?;
	Ok((parent, name))
}

fn sync_list(handle: usize, ctx: &Ctx, path: &Path) -> io::Result<Vec<WalkEntry>> {
	let parts = split_path(path)?;
	let dir = sync_resolve_dir(handle, ctx, &parts)?;
	let mut out = Vec::new();
	for entry in sync_readdir_all(handle, ctx, dir)? {
		out.push(WalkEntry {
			path: name_to_path(&entry.name)?,
			attr: wire_attr(entry.ino, &entry.attr),
		});
	}
	out.sort_by(|a, b| a.path.cmp(&b.path));
	Ok(out)
}

fn sync_read_range(
	handle: usize,
	ctx: &Ctx,
	path: &Path,
	offset: u64,
	len: usize,
) -> io::Result<Vec<u8>> {
	let (parent, name) = sync_resolve_parent(handle, ctx, path)?;
	let entry = sync_lookup(handle, ctx, parent, &name)?;
	if entry.attr.typ == TYPE_DIRECTORY {
		return Err(io::Error::from_raw_os_error(libc::EISDIR));
	}
	if entry.attr.typ != TYPE_REGULAR {
		return Err(io::Error::from_raw_os_error(libc::EPERM));
	}
	let size = entry.attr.length;
	if len == 0 || offset >= size {
		return Ok(Vec::new());
	}
	let want = (size - offset).min(len as u64) as usize;
	let mut opened = Entry::default();
	let mut fh = 0u64;
	check(unsafe {
		binding::juicefs_open(
			handle,
			mut_ptr(ctx),
			entry.ino,
			libc::O_RDONLY as u32,
			0,
			&mut opened,
			&mut fh,
		)
	})?;
	let mut buf = vec![0u8; want];
	let mut read = 0usize;
	let mut result = Ok(());
	while read < want {
		let mut got = 0usize;
		let code = unsafe {
			binding::juicefs_read(
				handle,
				mut_ptr(ctx),
				entry.ino,
				fh,
				offset + read as u64,
				buf[read..].as_mut_ptr().cast(),
				want - read,
				&mut got,
			)
		};
		if let Err(error) = check(code) {
			result = Err(error);
			break;
		}
		let got = got.min(want - read);
		if got == 0 {
			break;
		}
		read += got;
	}
	unsafe { binding::juicefs_release(handle, mut_ptr(ctx), entry.ino, fh) };
	result?;
	buf.truncate(read);
	Ok(buf)
}

fn sync_copy_file(
	handle: usize,
	ctx: &Ctx,
	src_ino: u64,
	src_len: u64,
	dst_parent: u64,
	dst_name: &CStr,
	mode: u32,
) -> io::Result<u64> {
	let mut src_entry = Entry::default();
	let mut src_fh = 0u64;
	check(unsafe {
		binding::juicefs_open(
			handle,
			mut_ptr(ctx),
			src_ino,
			0,
			0,
			&mut src_entry,
			&mut src_fh,
		)
	})?;

	let dst_res = (|| -> io::Result<(u64, u64)> {
		if let Ok(existing) = sync_lookup(handle, ctx, dst_parent, dst_name) {
			if existing.attr.typ == TYPE_DIRECTORY {
				return Err(io::Error::from_raw_os_error(libc::EISDIR));
			}
			sync_unlink(handle, ctx, dst_parent, dst_name)?;
		}
		let mut dst_entry = Entry::default();
		let mut dst_fh = 0u64;
		check(unsafe {
			binding::juicefs_create(
				handle,
				mut_ptr(ctx),
				dst_parent,
				dst_name.as_ptr().cast_mut(),
				mode & 0o7777,
				0,
				libc::O_WRONLY as u32,
				0,
				&mut dst_entry,
				&mut dst_fh,
			)
		})?;
		Ok((dst_entry.ino, dst_fh))
	})();

	let (dst_ino, dst_fh) = match dst_res {
		Ok(pair) => pair,
		Err(err) => {
			unsafe { binding::juicefs_release(handle, mut_ptr(ctx), src_ino, src_fh) };
			return Err(err);
		}
	};

	let mut offset = 0u64;
	let mut copy_err = None;
	while offset < src_len {
		let mut copied = 0u64;
		let chunk = (src_len - offset).min(64 << 20);
		let code = unsafe {
			binding::juicefs_copy_file_range(
				handle,
				mut_ptr(ctx),
				src_ino,
				src_fh,
				offset,
				dst_ino,
				dst_fh,
				offset,
				chunk,
				0,
				&mut copied,
			)
		};
		if let Err(err) = check(code) {
			copy_err = Some(err);
			break;
		}
		if copied == 0 {
			break;
		}
		offset += copied;
	}

	drop(check(unsafe {
		binding::juicefs_flush(handle, mut_ptr(ctx), dst_ino, dst_fh, 0)
	}));
	unsafe {
		binding::juicefs_release(handle, mut_ptr(ctx), dst_ino, dst_fh);
		binding::juicefs_release(handle, mut_ptr(ctx), src_ino, src_fh);
	}
	if let Some(err) = copy_err {
		return Err(err);
	}
	Ok(offset)
}

fn sync_remove_tree(
	handle: usize,
	ctx: &Ctx,
	parent: u64,
	name: &CStr,
	skip_trash: bool,
	threads: c_int,
) -> io::Result<()> {
	check(unsafe {
		binding::juicefs_remove_tree(
			handle,
			mut_ptr(ctx),
			parent,
			name.as_ptr().cast_mut(),
			u8::from(skip_trash),
			threads,
		)
	})
}

impl Volume {
	fn fuse_attr(ino: u64, raw: Attr) -> api::Attr {
		wire_attr(ino, &raw)
	}

	fn fuse_entry(&self, raw: Entry) -> api::Entry {
		api::Entry {
			inode: raw.ino,
			generation: 1,
			attr: wire_attr(raw.ino, &raw.attr),
			attr_timeout: timeout(self.attr_ttl),
			entry_timeout: timeout(self.entry_ttl),
		}
	}

	async fn resume_readdir(
		&self,
		ctx: &Context,
		inode: u64,
		handle: u64,
		offset: u64,
		fitted: usize,
		records: usize,
	) -> io::Result<()> {
		if fitted == records {
			return Ok(());
		}
		self.update_readdir_offset(to_ctx(ctx), inode, handle, offset + fitted as u64)
			.await
	}
}

impl Fuse for Volume {
	type Inode = u64;
	type Handle = u64;

	async fn init(&self, capable: u32) -> io::Result<u32> {
		Ok(capable & FUSE_WANT)
	}

	async fn lookup(&self, ctx: &Context, parent: u64, name: &CStr) -> io::Result<api::Entry> {
		let entry = Volume::lookup(self, to_ctx(ctx), parent, name).await?;
		Ok(self.fuse_entry(entry))
	}

	async fn forget(&self, _ctx: &Context, _inode: u64, _count: u64) {}

	async fn batch_forget(&self, _ctx: &Context, _requests: Vec<(u64, u64)>) {}

	async fn getattr(
		&self,
		ctx: &Context,
		inode: u64,
		handle: Option<u64>,
	) -> io::Result<(api::Attr, (u64, u32))> {
		let attr = Volume::getattr(self, to_ctx(ctx), inode, handle.is_some()).await?;
		Ok((Self::fuse_attr(inode, attr), timeout(self.attr_ttl)))
	}

	async fn setattr(
		&self,
		ctx: &Context,
		inode: u64,
		attr: api::Attr,
		handle: Option<u64>,
		valid: u32,
	) -> io::Result<(api::Attr, (u64, u32))> {
		let updated = Volume::setattr(
			self,
			to_ctx(ctx),
			inode,
			valid,
			handle.unwrap_or(0),
			attr.mode,
			attr.uid,
			attr.gid,
			attr.atime as i64,
			attr.mtime as i64,
			attr.atimensec,
			attr.mtimensec,
			attr.size,
		)
		.await?;
		Ok((Self::fuse_attr(inode, updated), timeout(self.attr_ttl)))
	}

	async fn readlink(&self, ctx: &Context, inode: u64) -> io::Result<Vec<u8>> {
		Volume::readlink(self, to_ctx(ctx), inode).await
	}

	async fn symlink(
		&self,
		ctx: &Context,
		linkname: &CStr,
		parent: u64,
		name: &CStr,
	) -> io::Result<api::Entry> {
		validate_component(name.to_bytes())?;
		let entry = Volume::symlink(self, to_ctx(ctx), linkname, parent, name).await?;
		Ok(self.fuse_entry(entry))
	}

	async fn mknod(
		&self,
		ctx: &Context,
		parent: u64,
		name: &CStr,
		mode: u32,
		rdev: u32,
		umask: u32,
	) -> io::Result<api::Entry> {
		validate_component(name.to_bytes())?;
		let entry = Volume::mknod(self, to_ctx(ctx), parent, name, mode, rdev, umask).await?;
		Ok(self.fuse_entry(entry))
	}

	async fn mkdir(
		&self,
		ctx: &Context,
		parent: u64,
		name: &CStr,
		mode: u32,
		umask: u32,
	) -> io::Result<api::Entry> {
		validate_component(name.to_bytes())?;
		let entry = Volume::mkdir(self, to_ctx(ctx), parent, name, mode, umask).await?;
		Ok(self.fuse_entry(entry))
	}

	async fn unlink(&self, ctx: &Context, parent: u64, name: &CStr) -> io::Result<()> {
		validate_component(name.to_bytes())?;
		Volume::unlink(self, to_ctx(ctx), parent, name).await
	}

	async fn rmdir(&self, ctx: &Context, parent: u64, name: &CStr) -> io::Result<()> {
		validate_component(name.to_bytes())?;
		Volume::rmdir(self, to_ctx(ctx), parent, name).await
	}

	async fn rename(
		&self,
		ctx: &Context,
		olddir: u64,
		oldname: &CStr,
		newdir: u64,
		newname: &CStr,
		flags: u32,
	) -> io::Result<()> {
		validate_component(oldname.to_bytes())?;
		validate_component(newname.to_bytes())?;
		Volume::rename(self, to_ctx(ctx), olddir, oldname, newdir, newname, flags).await
	}

	async fn link(
		&self,
		ctx: &Context,
		inode: u64,
		newparent: u64,
		newname: &CStr,
	) -> io::Result<api::Entry> {
		validate_component(newname.to_bytes())?;
		let entry = Volume::link(self, to_ctx(ctx), inode, newparent, newname).await?;
		Ok(self.fuse_entry(entry))
	}

	async fn open(
		&self,
		ctx: &Context,
		inode: u64,
		flags: u32,
		fuse_flags: u32,
	) -> io::Result<(u64, u32)> {
		let kill =
			(flags & (libc::O_TRUNC as u32) != 0) && (fuse_flags & FUSE_OPEN_KILL_SUIDGID != 0);
		let (entry, fh) = Volume::open_inner(self, to_ctx(ctx), inode, flags, kill).await?;
		Ok((fh, open_flags(&entry)))
	}

	async fn create(
		&self,
		ctx: &Context,
		parent: u64,
		name: &CStr,
		args: CreateArgs,
	) -> io::Result<(api::Entry, u64, u32)> {
		validate_component(name.to_bytes())?;
		let kill = (args.flags & (libc::O_TRUNC as u32) != 0)
			&& (args.fuse_flags & FUSE_OPEN_KILL_SUIDGID != 0);
		let (entry, fh) = Volume::create_inner(
			self,
			to_ctx(ctx),
			parent,
			name,
			args.mode,
			args.umask,
			args.flags,
			kill,
		)
		.await?;
		let flags = open_flags(&entry);
		Ok((self.fuse_entry(entry), fh, flags))
	}

	async fn read(
		&self,
		ctx: &Context,
		inode: u64,
		handle: u64,
		out: &mut dyn ZeroCopyWriter,
		size: u32,
		offset: u64,
	) -> io::Result<usize> {
		let data = Volume::read(self, to_ctx(ctx), inode, handle, offset, size as usize).await?;
		let memory = out.memory();
		let extents = out.extents();
		let copied = fill_extents(&*memory, &extents, &data)?;
		out.written(copied)?;
		Ok(copied)
	}

	async fn write(
		&self,
		ctx: &Context,
		inode: u64,
		handle: u64,
		input: &mut dyn ZeroCopyReader,
		size: u32,
		offset: u64,
		write_flags: u32,
	) -> io::Result<usize> {
		let kill = write_flags & FUSE_WRITE_KILL_SUIDGID != 0;
		let memory = input.memory();
		let buf = gather_extents(&*memory, &input.extents(size as usize), size as usize)?;
		Volume::write_inner(self, to_ctx(ctx), inode, handle, offset, buf, kill).await?;
		Ok(size as usize)
	}

	async fn fallocate(
		&self,
		ctx: &Context,
		inode: u64,
		handle: u64,
		offset: u64,
		length: u64,
		mode: u32,
	) -> io::Result<()> {
		let mode = u8::try_from(mode).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
		let offset =
			i64::try_from(offset).map_err(|_| io::Error::from_raw_os_error(libc::EOVERFLOW))?;
		let length =
			i64::try_from(length).map_err(|_| io::Error::from_raw_os_error(libc::EOVERFLOW))?;
		Volume::fallocate(self, to_ctx(ctx), inode, handle, mode, offset, length).await
	}

	async fn flush(&self, ctx: &Context, inode: u64, handle: u64) -> io::Result<()> {
		Volume::flush(self, to_ctx(ctx), inode, handle, 0).await
	}

	async fn fsync(
		&self,
		ctx: &Context,
		inode: u64,
		datasync: bool,
		handle: u64,
	) -> io::Result<()> {
		Volume::fsync(self, to_ctx(ctx), inode, handle, datasync).await
	}

	async fn release(&self, ctx: &Context, inode: u64, _flags: u32, handle: u64) -> io::Result<()> {
		Volume::release(self, to_ctx(ctx), inode, handle).await
	}

	async fn statfs(&self, ctx: &Context, inode: u64) -> io::Result<Kstatfs> {
		let st = Volume::statfs(self, to_ctx(ctx), inode).await?;
		let bsize = u64::from(STATFS_BSIZE);
		let blocks = st.total.div_ceil(bsize).max(1);
		let avail = (st.avail / bsize).min(blocks);
		Ok(Kstatfs {
			blocks,
			bfree: avail,
			bavail: avail,
			files: st.files,
			ffree: st.favail,
			bsize: STATFS_BSIZE,
			namelen: STATFS_NAMELEN,
			frsize: STATFS_BSIZE,
			..Kstatfs::default()
		})
	}

	async fn setxattr(
		&self,
		ctx: &Context,
		inode: u64,
		name: &CStr,
		value: &[u8],
		flags: u32,
	) -> io::Result<()> {
		Volume::setxattr(self, to_ctx(ctx), inode, name, value, flags).await
	}

	async fn getxattr(
		&self,
		ctx: &Context,
		inode: u64,
		name: &CStr,
		size: u32,
	) -> io::Result<GetxattrReply> {
		let val = Volume::getxattr(self, to_ctx(ctx), inode, name, size).await?;
		if size == 0 {
			Ok(GetxattrReply::Size(val.len() as u32))
		} else {
			Ok(GetxattrReply::Value(val))
		}
	}

	async fn listxattr(&self, ctx: &Context, inode: u64, size: u32) -> io::Result<ListxattrReply> {
		let val = Volume::listxattr(self, to_ctx(ctx), inode, size).await?;
		if size == 0 {
			Ok(ListxattrReply::Size(val.len() as u32))
		} else {
			Ok(ListxattrReply::Names(val))
		}
	}

	async fn removexattr(&self, ctx: &Context, inode: u64, name: &CStr) -> io::Result<()> {
		Volume::removexattr(self, to_ctx(ctx), inode, name).await
	}

	async fn opendir(&self, ctx: &Context, inode: u64) -> io::Result<u64> {
		Volume::opendir(self, to_ctx(ctx), inode, 0).await
	}

	async fn readdir(
		&self,
		ctx: &Context,
		inode: u64,
		handle: u64,
		size: u32,
		offset: u64,
	) -> io::Result<Vec<api::DirEntry>> {
		let (records, _) =
			Volume::readdir(self, to_ctx(ctx), inode, handle, offset, size, false).await?;
		let fitted = pack_dirents(&records, size, false);
		self.resume_readdir(ctx, inode, handle, offset, fitted.len(), records.len())
			.await?;
		Ok(fitted
			.into_iter()
			.map(|index| {
				let record = &records[index];
				api::DirEntry {
					ino: record.ino,
					offset: offset + (index as u64) + 1,
					type_: typ_to_dt(record.attr.typ),
					name: record.name.clone(),
				}
			})
			.collect())
	}

	async fn readdirplus(
		&self,
		ctx: &Context,
		inode: u64,
		handle: u64,
		size: u32,
		offset: u64,
	) -> io::Result<Vec<(api::Entry, DirentInfo)>> {
		let (records, _) =
			Volume::readdir(self, to_ctx(ctx), inode, handle, offset, size, true).await?;
		let fitted = pack_dirents(&records, size, true);
		self.resume_readdir(ctx, inode, handle, offset, fitted.len(), records.len())
			.await?;
		let attr_timeout = timeout(self.attr_ttl);
		let entry_timeout = timeout(self.entry_ttl);
		Ok(fitted
			.into_iter()
			.map(|index| {
				let record = &records[index];
				let entry = api::Entry {
					inode: record.ino,
					generation: 1,
					attr: wire_attr(record.ino, &record.attr),
					attr_timeout,
					entry_timeout,
				};
				let info = DirentInfo {
					ino: record.ino,
					offset: offset + (index as u64) + 1,
					type_: typ_to_dt(record.attr.typ),
					name: record.name.clone(),
				};
				(entry, info)
			})
			.collect())
	}

	async fn fsyncdir(
		&self,
		ctx: &Context,
		inode: u64,
		datasync: bool,
		handle: u64,
	) -> io::Result<()> {
		Volume::fsync(self, to_ctx(ctx), inode, handle, datasync).await
	}

	async fn releasedir(&self, ctx: &Context, inode: u64, handle: u64) -> io::Result<()> {
		Volume::releasedir(self, to_ctx(ctx), inode, handle).await
	}

	async fn access(&self, ctx: &Context, inode: u64, mask: u32) -> io::Result<()> {
		Volume::access(self, to_ctx(ctx), inode, mask).await
	}
}

impl VolumeApi for Volume {
	async fn getxattr(&self, path: &Path, name: &CStr) -> io::Result<Vec<u8>> {
		let path = path.to_path_buf();
		let name = name.to_owned();
		self.call(move |handle| {
			let ctx = Ctx::default();
			let ino = if split_path(&path)?.is_empty() {
				ROOT_INO
			} else {
				let (parent, name) = sync_resolve_parent(handle, &ctx, &path)?;
				sync_lookup(handle, &ctx, parent, &name)?.ino
			};
			let mut out = 0;
			let code = unsafe {
				binding::juicefs_getxattr(
					handle,
					mut_ptr(&ctx),
					ino,
					name.as_ptr().cast_mut(),
					u32::MAX,
					&mut out,
				)
			};
			take(code, out)
		})
		.await
	}
	async fn setxattr(&self, path: &Path, name: &CStr, value: &[u8], flags: u32) -> io::Result<()> {
		let path = path.to_path_buf();
		let name = name.to_owned();
		let value = value.to_vec();
		self.call(move |handle| {
			let ctx = Ctx::default();
			let ino = if split_path(&path)?.is_empty() {
				ROOT_INO
			} else {
				let (parent, name) = sync_resolve_parent(handle, &ctx, &path)?;
				sync_lookup(handle, &ctx, parent, &name)?.ino
			};
			check(unsafe {
				binding::juicefs_setxattr(
					handle,
					mut_ptr(&ctx),
					ino,
					name.as_ptr().cast_mut(),
					value.as_ptr().cast_mut().cast(),
					value.len(),
					flags,
				)
			})
		})
		.await
	}
	async fn removexattr(&self, path: &Path, name: &CStr) -> io::Result<()> {
		let path = path.to_path_buf();
		let name = name.to_owned();
		self.call(move |handle| {
			let ctx = Ctx::default();
			let ino = if split_path(&path)?.is_empty() {
				ROOT_INO
			} else {
				let (parent, name) = sync_resolve_parent(handle, &ctx, &path)?;
				sync_lookup(handle, &ctx, parent, &name)?.ino
			};
			check(unsafe {
				binding::juicefs_removexattr(handle, mut_ptr(&ctx), ino, name.as_ptr().cast_mut())
			})
		})
		.await
	}

	async fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
		let path = path.to_path_buf();
		self.call(move |handle| {
			let ctx = Ctx::default();
			let (parent, name) = sync_resolve_parent(handle, &ctx, &path)?;
			let entry = sync_lookup(handle, &ctx, parent, &name)?;
			if entry.attr.typ == TYPE_DIRECTORY {
				return Err(io::Error::from_raw_os_error(libc::EISDIR));
			}
			if entry.attr.typ != TYPE_REGULAR {
				return Err(io::Error::from_raw_os_error(libc::EPERM));
			}
			let len = usize::try_from(entry.attr.length)
				.map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))?;
			if len == 0 {
				return Ok(Vec::new());
			}
			let mut opened = Entry::default();
			let mut fh = 0u64;
			check(unsafe {
				binding::juicefs_open(handle, mut_ptr(&ctx), entry.ino, 0, 0, &mut opened, &mut fh)
			})?;
			let mut buf = vec![0u8; len];
			let mut n = 0usize;
			let code = unsafe {
				binding::juicefs_read(
					handle,
					mut_ptr(&ctx),
					entry.ino,
					fh,
					0,
					buf.as_mut_ptr().cast(),
					buf.len(),
					&mut n,
				)
			};
			unsafe { binding::juicefs_release(handle, mut_ptr(&ctx), entry.ino, fh) };
			check(code)?;
			buf.truncate(n.min(len));
			Ok(buf)
		})
		.await
	}

	async fn read_range(&self, path: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
		let path = path.to_path_buf();
		self.call(move |handle| {
			let ctx = Ctx::default();
			sync_read_range(handle, &ctx, &path, offset, len)
		})
		.await
	}

	async fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
		async {
			let path = path.to_path_buf();
			let data = data.to_vec();
			self.call(move |handle| {
				let ctx = Ctx::default();
				let (parent, name) = sync_resolve_parent(handle, &ctx, &path)?;
				let (ino, fh) = match sync_lookup(handle, &ctx, parent, &name) {
					Ok(existing) => {
						if existing.attr.typ == TYPE_DIRECTORY {
							return Err(io::Error::from_raw_os_error(libc::EISDIR));
						}
						if existing.attr.typ != TYPE_REGULAR {
							return Err(io::Error::from_raw_os_error(libc::EPERM));
						}
						let mut opened = Entry::default();
						let mut fh = 0u64;
						check(unsafe {
							binding::juicefs_open(
								handle,
								mut_ptr(&ctx),
								existing.ino,
								(libc::O_WRONLY | libc::O_TRUNC) as u32,
								0,
								&mut opened,
								&mut fh,
							)
						})?;
						(existing.ino, fh)
					}
					Err(_) => {
						let mut created = Entry::default();
						let mut fh = 0u64;
						check(unsafe {
							binding::juicefs_create(
								handle,
								mut_ptr(&ctx),
								parent,
								name.as_ptr().cast_mut(),
								0o644,
								0,
								libc::O_WRONLY as u32,
								0,
								&mut created,
								&mut fh,
							)
						})?;
						(created.ino, fh)
					}
				};
				let write_res = if data.is_empty() {
					Ok(())
				} else {
					check(unsafe {
						binding::juicefs_write(
							handle,
							mut_ptr(&ctx),
							ino,
							fh,
							0,
							data.as_ptr().cast::<c_char>().cast_mut(),
							data.len(),
							0,
						)
					})
				};
				let flush_res =
					check(unsafe { binding::juicefs_flush(handle, mut_ptr(&ctx), ino, fh, 0) });
				unsafe { binding::juicefs_release(handle, mut_ptr(&ctx), ino, fh) };
				write_res.and(flush_res)?;

				Ok(())
			})
			.await
		}
		.await?;
		if let Some(idx) = &self.index {
			let attr = VolumeApi::stat(self, path).await?;
			if let Some((name, raw)) = idx.notify_write(path, &attr, data) {
				let _result = VolumeApi::setxattr(self, path, name, &raw, 0).await;
			}
			idx.persist_roots(self).await;
		}
		Ok(())
	}

	async fn open_write<'v>(&'v self, path: &Path) -> io::Result<Box<dyn VolumeWriter<'v> + 'v>> {
		let path_buf = path.to_path_buf();
		let (ino, fh) = self
			.call(move |handle| {
				let ctx = Ctx::default();
				let (parent, name) = sync_resolve_parent(handle, &ctx, &path_buf)?;
				match sync_lookup(handle, &ctx, parent, &name) {
					Ok(existing) => {
						if existing.attr.typ == TYPE_DIRECTORY {
							return Err(io::Error::from_raw_os_error(libc::EISDIR));
						}
						if existing.attr.typ != TYPE_REGULAR {
							return Err(io::Error::from_raw_os_error(libc::EPERM));
						}
						let mut opened = Entry::default();
						let mut fh = 0u64;
						check(unsafe {
							binding::juicefs_open(
								handle,
								mut_ptr(&ctx),
								existing.ino,
								(libc::O_WRONLY | libc::O_TRUNC) as u32,
								0,
								&mut opened,
								&mut fh,
							)
						})?;
						if existing.attr.length > 0 {
							// The metadata engine ignores `O_TRUNC` on open, and
							// `truncate` is the one call every platform has.
							let mut out = Attr::default();
							let trunc_res = check(unsafe {
								binding::juicefs_truncate(
									handle,
									mut_ptr(&ctx),
									existing.ino,
									0,
									fh,
									&mut out,
								)
							});
							if let Err(err) = trunc_res {
								unsafe {
									binding::juicefs_release(
										handle,
										mut_ptr(&ctx),
										existing.ino,
										fh,
									)
								};
								return Err(err);
							}
						}
						Ok((existing.ino, fh))
					}
					Err(_) => {
						let mut created = Entry::default();
						let mut fh = 0u64;
						check(unsafe {
							binding::juicefs_create(
								handle,
								mut_ptr(&ctx),
								parent,
								name.as_ptr().cast_mut(),
								0o644,
								0,
								libc::O_WRONLY as u32,
								0,
								&mut created,
								&mut fh,
							)
						})?;
						Ok((created.ino, fh))
					}
				}
			})
			.await?;
		let index_limit = self
			.index
			.as_ref()
			.filter(|idx| idx.options().enabled)
			.map(|idx| usize::try_from(idx.options().max_file_size).unwrap_or(usize::MAX));
		Ok(Box::new(JuicefsWriter {
			vol: self,
			path: path.to_path_buf(),
			ino,
			fh,
			offset: 0,
			finished: false,
			index_limit: index_limit.unwrap_or(0),
			index_buf: index_limit.filter(|&limit| limit > 0).map(|_| Vec::new()),
		}))
	}

	async fn stat(&self, path: &Path) -> io::Result<api::Attr> {
		let path = path.to_path_buf();
		self.call(move |handle| {
			let ctx = Ctx::default();
			let parts = split_path(&path)?;
			if parts.is_empty() {
				let attr = sync_getattr(handle, &ctx, ROOT_INO, false)?;
				return Ok(wire_attr(ROOT_INO, &attr));
			}
			let (parent, name) = sync_resolve_parent(handle, &ctx, &path)?;
			let entry = sync_lookup(handle, &ctx, parent, &name)?;
			Ok(wire_attr(entry.ino, &entry.attr))
		})
		.await
	}

	async fn readlink(&self, path: &Path) -> io::Result<Vec<u8>> {
		let path = path.to_path_buf();
		self.call(move |handle| {
			let ctx = Ctx::default();
			let (parent, name) = sync_resolve_parent(handle, &ctx, &path)?;
			let entry = sync_lookup(handle, &ctx, parent, &name)?;
			sync_readlink(handle, &ctx, entry.ino)
		})
		.await
	}

	async fn symlink(&self, target: &Path, link: &Path) -> io::Result<()> {
		let target_cstr = CString::new(target.as_os_str().as_encoded_bytes())
			.map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
		let link = link.to_path_buf();
		self.call(move |handle| {
			let ctx = Ctx::default();
			let (parent, name) = sync_resolve_parent(handle, &ctx, &link)?;
			sync_symlink(handle, &ctx, &target_cstr, parent, &name)?;
			Ok(())
		})
		.await
	}

	async fn list(&self, path: &Path) -> io::Result<Vec<WalkEntry>> {
		let path = path.to_path_buf();
		self.call(move |handle| {
			let ctx = Ctx::default();
			sync_list(handle, &ctx, &path)
		})
		.await
	}

	async fn create_dir(&self, path: &Path) -> io::Result<()> {
		async {
			let path = path.to_path_buf();
			self.call(move |handle| {
				let ctx = Ctx::default();
				let (parent, name) = sync_resolve_parent(handle, &ctx, &path)?;
				sync_mkdir(handle, &ctx, parent, &name, 0o755)?;
				Ok(())
			})
			.await
		}
		.await?;
		if let Some(idx) = &self.index {
			for dir in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
				if let Ok(attr) = VolumeApi::stat(self, dir).await {
					idx.notify_mkdir(dir, &attr);
				}
			}
			idx.persist_roots(self).await;
		}
		Ok(())
	}

	async fn create_dir_all(&self, path: &Path) -> io::Result<()> {
		async {
			let path = path.to_path_buf();
			self.call(move |handle| {
				let ctx = Ctx::default();
				let parts = split_path(&path)?;
				let mut current = ROOT_INO;
				for part in &parts {
					match sync_lookup(handle, &ctx, current, part) {
						Ok(entry) => {
							if entry.attr.typ != TYPE_DIRECTORY {
								return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
							}
							current = entry.ino;
						}
						Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
							current = match sync_mkdir(handle, &ctx, current, part, 0o755) {
								Ok(entry) => entry.ino,
								Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
									let entry = sync_lookup(handle, &ctx, current, part)?;
									if entry.attr.typ != TYPE_DIRECTORY {
										return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
									}
									entry.ino
								}
								Err(error) => return Err(error),
							};
						}
						Err(error) => return Err(error),
					}
				}
				Ok(())
			})
			.await
		}
		.await?;
		if let Some(idx) = &self.index {
			for dir in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
				if let Ok(attr) = VolumeApi::stat(self, dir).await {
					idx.notify_mkdir(dir, &attr);
				}
			}
			idx.persist_roots(self).await;
		}
		Ok(())
	}

	async fn remove_file(&self, path: &Path) -> io::Result<()> {
		async {
			let path = path.to_path_buf();
			self.call(move |handle| {
				let ctx = Ctx::default();
				let (parent, name) = sync_resolve_parent(handle, &ctx, &path)?;
				sync_unlink(handle, &ctx, parent, &name)
			})
			.await
		}
		.await?;
		if let Some(idx) = &self.index {
			idx.notify_remove(path);
			idx.persist_roots(self).await;
		}
		Ok(())
	}

	async fn remove_dir(&self, path: &Path) -> io::Result<()> {
		async {
			let path = path.to_path_buf();
			self.call(move |handle| {
				let ctx = Ctx::default();
				let (parent, name) = sync_resolve_parent(handle, &ctx, &path)?;
				sync_rmdir(handle, &ctx, parent, &name)
			})
			.await
		}
		.await?;
		if let Some(idx) = &self.index {
			idx.notify_remove(path);
			idx.persist_roots(self).await;
		}
		Ok(())
	}

	async fn remove_all(&self, path: &Path) -> io::Result<()> {
		let threads = if self.sqlite_meta { 1 } else { 8 };
		async {
			let path = path.to_path_buf();
			self.call(move |handle| {
				let ctx = Ctx::default();
				let parts = split_path(&path)?;
				if parts.is_empty() {
					for entry in sync_readdir_all(handle, &ctx, ROOT_INO)? {
						if let Ok(c_name) = CString::new(entry.name) {
							sync_remove_tree(handle, &ctx, ROOT_INO, &c_name, true, threads)?;
						}
					}
					return Ok(());
				}
				let (parent, name) = sync_resolve_parent(handle, &ctx, &path)?;
				sync_remove_tree(handle, &ctx, parent, &name, true, threads)
			})
			.await
		}
		.await?;
		if let Some(idx) = &self.index {
			idx.notify_remove(path);
			idx.persist_roots(self).await;
		}
		Ok(())
	}

	async fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
		async {
			let from = from.to_path_buf();
			let to = to.to_path_buf();
			self.call(move |handle| {
				let ctx = Ctx::default();
				let (old_parent, old_name) = sync_resolve_parent(handle, &ctx, &from)?;
				let (new_parent, new_name) = sync_resolve_parent(handle, &ctx, &to)?;
				check(unsafe {
					binding::juicefs_rename(
						handle,
						mut_ptr(&ctx),
						old_parent,
						old_name.as_ptr().cast_mut(),
						new_parent,
						new_name.as_ptr().cast_mut(),
						0,
					)
				})
			})
			.await
		}
		.await?;
		if let Some(idx) = &self.index {
			idx.notify_rename(from, to);
			idx.persist_roots(self).await;
		}
		Ok(())
	}

	async fn copy(&self, from: &Path, to: &Path) -> io::Result<u64> {
		let result = async {
			let from = from.to_path_buf();
			let to = to.to_path_buf();
			self.call(move |handle| {
				let ctx = Ctx::default();
				let (src_parent, src_name) = sync_resolve_parent(handle, &ctx, &from)?;
				let src_entry = sync_lookup(handle, &ctx, src_parent, &src_name)?;
				if src_entry.attr.typ == TYPE_DIRECTORY {
					return Err(io::Error::from_raw_os_error(libc::EISDIR));
				}
				if src_entry.attr.typ != TYPE_REGULAR {
					return Err(io::Error::from_raw_os_error(libc::EPERM));
				}
				let (dst_parent, dst_name) = sync_resolve_parent(handle, &ctx, &to)?;
				sync_copy_file(
					handle,
					&ctx,
					src_entry.ino,
					src_entry.attr.length,
					dst_parent,
					&dst_name,
					u32::from(src_entry.attr.mode),
				)
			})
			.await
		}
		.await?;
		if let Some(idx) = &self.index {
			idx.index_file(self, to).await?;
		}
		Ok(result)
	}

	async fn clone_tree(&self, src: &Path, dst: &Path) -> io::Result<()> {
		let src_parts = split_path(src)?;
		let dst_parts = split_path(dst)?;
		if src_parts.is_empty() || dst_parts.is_empty() || dst_parts.starts_with(&src_parts) {
			return Err(io::Error::from_raw_os_error(libc::EINVAL));
		}
		let concurrency = if self.sqlite_meta { 1 } else { 8 };
		async {
			self.call(move |handle| {
				let ctx = Ctx::default();
				let (src_parent_parts, src_name) = src_parts.split_at(src_parts.len() - 1);
				let (dst_parent_parts, dst_name) = dst_parts.split_at(dst_parts.len() - 1);
				let src_parent = sync_resolve_dir(handle, &ctx, src_parent_parts)?;
				let dst_parent = sync_resolve_dir(handle, &ctx, dst_parent_parts)?;
				if sync_lookup(handle, &ctx, dst_parent, &dst_name[0]).is_ok() {
					return Err(io::Error::from_raw_os_error(libc::EEXIST));
				}
				let src_entry = sync_lookup(handle, &ctx, src_parent, &src_name[0])?;
				check(unsafe {
					binding::juicefs_clone(
						handle,
						mut_ptr(&ctx),
						src_parent,
						src_entry.ino,
						dst_parent,
						dst_name[0].as_ptr().cast_mut(),
						concurrency,
					)
				})
			})
			.await
		}
		.await?;
		if let Some(idx) = &self.index {
			idx.notify_reset();
		}
		Ok(())
	}
}

struct JuicefsWriter<'v> {
	vol: &'v Volume,
	path: PathBuf,
	ino: u64,
	fh: u64,
	offset: u64,
	finished: bool,
	index_limit: usize,
	index_buf: Option<Vec<u8>>,
}

impl<'v> VolumeWriter<'v> for JuicefsWriter<'v> {
	fn write_all<'a>(&'a mut self, data: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
		Box::pin(async move {
			if data.is_empty() {
				return Ok(());
			}
			if let Some(buf) = &mut self.index_buf {
				if buf.len().saturating_add(data.len()) <= self.index_limit {
					buf.extend_from_slice(data);
				} else {
					self.index_buf = None;
				}
			}
			let offset = self.offset;
			let len = data.len();
			let chunk = data.to_vec();
			let ino = self.ino;
			let fh = self.fh;
			self.vol
				.call(move |handle| {
					let ctx = Ctx::default();
					check(unsafe {
						binding::juicefs_write(
							handle,
							mut_ptr(&ctx),
							ino,
							fh,
							offset,
							chunk.as_ptr().cast::<c_char>().cast_mut(),
							chunk.len(),
							0,
						)
					})
				})
				.await?;
			self.offset += len as u64;
			Ok(())
		})
	}

	fn finish(mut self: Box<Self>) -> BoxFuture<'v, io::Result<()>> {
		Box::pin(async move {
			self.finished = true;
			let ino = self.ino;
			let fh = self.fh;
			let vol = self.vol;
			let path = std::mem::take(&mut self.path);
			let index_buf = self.index_buf.take();
			vol.call(move |handle| {
				let ctx = Ctx::default();
				let flush_res =
					check(unsafe { binding::juicefs_flush(handle, mut_ptr(&ctx), ino, fh, 0) });
				unsafe { binding::juicefs_release(handle, mut_ptr(&ctx), ino, fh) };
				flush_res
			})
			.await?;
			if let Some(idx) = &vol.index {
				let attr = VolumeApi::stat(vol, &path).await?;
				let buf = index_buf.as_deref().unwrap_or(&[]);
				if let Some((name, raw)) = idx.notify_write(&path, &attr, buf) {
					let _result = VolumeApi::setxattr(vol, &path, name, &raw, 0).await;
				}
				idx.persist_roots(vol).await;
			}
			Ok(())
		})
	}
}

impl Drop for JuicefsWriter<'_> {
	fn drop(&mut self) {
		if self.finished {
			return;
		}
		let ino = self.ino;
		let fh = self.fh;
		let raw = Box::into_raw(Box::new(DispatchedTask {
			handle: self.vol.handle,
			run: Box::new(move |handle| {
				let ctx = Ctx::default();
				unsafe { binding::juicefs_release(handle, mut_ptr(&ctx), ino, fh) };
			}),
		}));
		let code = unsafe {
			binding::juicefs_dispatch(
				self.vol.handle,
				Some(dispatch_trampoline),
				raw.cast::<c_void>(),
				0,
			)
		};
		if code != 0 {
			drop(unsafe { Box::from_raw(raw) });
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Names are copied out byte for byte, and a name that would overrun the
	/// record is cut at the array's bound.
	#[test]
	fn names_are_bytes_not_text() {
		let mut record = Dirent {
			namelen: 3,
			..Dirent::default()
		};
		for (slot, byte) in record.name.iter_mut().zip(b"a\xffz") {
			*slot = *byte as c_char;
		}
		assert_eq!(name_bytes(&record), b"a\xffz");
		record.namelen = u32::MAX;
		assert_eq!(name_bytes(&record).len(), record.name.len());
	}

	#[test]
	fn maps_meta_types_and_splits_paths() {
		assert_eq!(typ_to_mode(TYPE_REGULAR), 0o100000);
		assert_eq!(typ_to_mode(TYPE_DIRECTORY), 0o040000);
		assert_eq!(typ_to_dt(TYPE_SYMLINK), 10);

		let parts = split_path(Path::new("/a/b/c.txt")).unwrap();
		assert_eq!(parts.len(), 3);
		assert!(split_path(Path::new("../escape")).is_err());
	}

	#[test]
	fn pack_dirents_honors_wire_alignment_and_budget() {
		let records: Vec<_> = (0..10)
			.map(|_| DirEntry {
				ino: 0,
				attr: Attr::default(),
				name: b"abcd".to_vec(),
			})
			.collect();
		// 24-byte dirent + 4-byte name, padded to 32.
		assert_eq!(pack_dirents(&records, 64, false), [0, 1]);
		assert_eq!(pack_dirents(&records, 96, false), [0, 1, 2]);
		assert_eq!(pack_dirents(&records, 95, false), [0, 1]);

		let record_len = direntplus_len(4);
		assert!(record_len > dirent_len(4));
		assert_eq!(
			pack_dirents(&records, (record_len * 2) as u32, true),
			[0, 1]
		);
		assert_eq!(
			pack_dirents(&records, (record_len * 2 - 1) as u32, true),
			[0]
		);
	}
}
