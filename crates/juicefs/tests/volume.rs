//! Ignored live-volume test. Set `BOXFS_JUICEFS_META` to a formatted metadata
//! URL and run with `--ignored`; `BOXFS_JUICEFS_CACHE` overrides the cache.
//!
//! ```text
//! juicefs format --storage file --bucket "$PWD/target/test-tmp/objects" \
//!   sqlite3://$PWD/target/test-tmp/meta.db testvol
//! BOXFS_JUICEFS_META=sqlite3://$PWD/target/test-tmp/meta.db \
//!   cargo test -p boxfs-juicefs --test volume -- --ignored
//! ```

use std::fmt::Debug;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::task::{Context, Poll, Waker};

use api::{
	Context as FuseContext, CreateArgs, DiffKind, Extent, FUSE_HANDLE_KILLPRIV_V2,
	FUSE_OPEN_KILL_SUIDGID, FUSE_PARALLEL_DIROPS, FUSE_WRITE_KILL_SUIDGID, Fuse, Memory,
	MemoryRange, Volume, ZeroCopyReader, diff_trees,
};
use boxfs_juicefs::MountOptions;

/// Polls a future while the volume's worker threads perform I/O.
fn block_on<F: Future>(future: F) -> F::Output {
	let mut future = std::pin::pin!(future);
	let mut context = Context::from_waker(Waker::noop());
	loop {
		if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
			return output;
		}
		std::thread::yield_now();
	}
}

fn run<T, E: Debug, F: Future<Output = Result<T, E>>>(future: F) -> T {
	block_on(future).unwrap()
}

fn try_run<T, E, F: Future<Output = Result<T, E>>>(future: F) -> Result<T, E> {
	block_on(future)
}

#[test]
#[ignore = "needs BOXFS_JUICEFS_META, a formatted JuiceFS metadata URL"]
fn walk_read_range_and_diff() {
	let Ok(meta) = std::env::var("BOXFS_JUICEFS_META") else {
		return;
	};
	let cache = std::env::var_os("BOXFS_JUICEFS_CACHE")
		.map(PathBuf::from)
		.unwrap_or_else(|| {
			Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-tmp/juicefs-cache")
		});
	fs::create_dir_all(&cache).unwrap();
	let volume = boxfs_juicefs::Volume::mount(
		&meta,
		MountOptions {
			cache_dir: Some(&cache),
			..Default::default()
		},
	)
	.unwrap();
	let root = format!("/juicefs-contract-{}", std::process::id());
	let root = Path::new(&root);

	drop(try_run(Volume::remove_all(&volume, root)));
	run(Volume::create_dir_all(&volume, &root.join("sub")));
	for (path, data) in [
		("keep", b"keep".as_slice()),
		("edit", b"AAAA".as_slice()),
		("remove", b"gone".as_slice()),
		("kind", b"file".as_slice()),
		("sub/nested", b"one!".as_slice()),
		("sub/removed", b"old!".as_slice()),
	] {
		run(Volume::write(&volume, &root.join(path), data));
	}
	run(Volume::symlink(
		&volume,
		Path::new("keep"),
		&root.join("link"),
	));

	let entries = run(api::walk(&volume, root));
	let paths: Vec<PathBuf> = entries.iter().map(|entry| entry.path.clone()).collect();
	assert_eq!(
		paths,
		vec![
			PathBuf::from("edit"),
			PathBuf::from("keep"),
			PathBuf::from("kind"),
			PathBuf::from("link"),
			PathBuf::from("remove"),
			PathBuf::from("sub"),
			PathBuf::from("sub/nested"),
			PathBuf::from("sub/removed"),
		]
	);
	assert!(!paths.contains(&PathBuf::from("link/nested")));
	assert_eq!(
		run(Volume::read_range(&volume, &root.join("keep"), 0, 2)),
		b"ke"
	);
	assert!(run(Volume::read_range(&volume, &root.join("keep"), 4, 2)).is_empty());
	assert!(run(Volume::read_range(&volume, &root.join("keep"), 1, 0)).is_empty());

	let work_root = Path::new("/boxfs-test-work");
	drop(try_run(Volume::remove_all(&volume, work_root)));
	run(Volume::clone_tree(&volume, root, work_root));
	assert_eq!(
		try_run(Volume::clone_tree(&volume, root, work_root))
			.unwrap_err()
			.kind(),
		std::io::ErrorKind::AlreadyExists
	);
	run(Volume::write(&volume, &work_root.join("edit"), b"BBBB"));
	run(Volume::write(
		&volume,
		&work_root.join("sub/nested"),
		b"two!",
	));
	run(Volume::write(&volume, &work_root.join("add"), b"new"));
	run(Volume::write(&volume, &work_root.join("sub/added"), b"new"));
	run(Volume::remove_file(&volume, &work_root.join("remove")));
	run(Volume::remove_file(&volume, &work_root.join("sub/removed")));
	run(Volume::remove_file(&volume, &work_root.join("kind")));
	run(Volume::create_dir(&volume, &work_root.join("kind")));
	run(Volume::write(&volume, &work_root.join("kind/child"), b"x"));
	run(Volume::remove_file(&volume, &work_root.join("link")));
	run(Volume::symlink(
		&volume,
		Path::new("add"),
		&work_root.join("link"),
	));

	let changed: Vec<(PathBuf, DiffKind)> =
		run(diff_trees(&volume, root, work_root, Path::new("/")))
			.into_iter()
			.map(|entry| (entry.path, entry.kind))
			.collect();
	assert_eq!(
		changed,
		vec![
			(PathBuf::from("add"), DiffKind::Added),
			(PathBuf::from("edit"), DiffKind::Modified),
			(PathBuf::from("kind"), DiffKind::Modified),
			(PathBuf::from("kind/child"), DiffKind::Added),
			(PathBuf::from("link"), DiffKind::Modified),
			(PathBuf::from("remove"), DiffKind::Removed),
			(PathBuf::from("sub/added"), DiffKind::Added),
			(PathBuf::from("sub/nested"), DiffKind::Modified),
			(PathBuf::from("sub/removed"), DiffKind::Removed),
		]
	);
	let scoped: Vec<(PathBuf, DiffKind)> =
		run(diff_trees(&volume, root, work_root, Path::new("sub")))
			.into_iter()
			.map(|entry| (entry.path, entry.kind))
			.collect();
	assert_eq!(
		scoped,
		vec![
			(PathBuf::from("added"), DiffKind::Added),
			(PathBuf::from("nested"), DiffKind::Modified),
			(PathBuf::from("removed"), DiffKind::Removed),
		]
	);
	assert!(try_run(diff_trees(&volume, root, work_root, Path::new("missing"))).is_err());

	run(Volume::remove_all(&volume, work_root));
	run(Volume::remove_all(&volume, root));
}

#[test]
fn format_and_mount_isolated_sqlite_volumes() {
	let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
		.join("../../target/test-tmp")
		.join(format!("boxfs-juicefs-format-test-{}", std::process::id()));
	drop(fs::remove_dir_all(&dir));
	let owner_a = dir.join("owner-a");
	let owner_b = dir.join("owner-b");
	fs::create_dir_all(owner_a.join("chunks")).unwrap();
	fs::create_dir_all(owner_b.join("chunks")).unwrap();

	let meta_a = format!("sqlite3://{}", owner_a.join("meta.db").display());
	let meta_b = format!("sqlite3://{}", owner_b.join("meta.db").display());

	boxfs_juicefs::Volume::format(
		&meta_a,
		&boxfs_juicefs::Format {
			name: "owner-a".into(),
			storage: "file".into(),
			bucket: owner_a.join("chunks").display().to_string(),
			..Default::default()
		},
	)
	.unwrap();
	// Idempotent second call when force == false.
	boxfs_juicefs::Volume::format(
		&meta_a,
		&boxfs_juicefs::Format {
			name: "owner-a".into(),
			storage: "file".into(),
			bucket: owner_a.join("chunks").display().to_string(),
			..Default::default()
		},
	)
	.unwrap();

	boxfs_juicefs::Volume::format(
		&meta_b,
		&boxfs_juicefs::Format {
			name: "owner-b".into(),
			storage: "file".into(),
			bucket: owner_b.join("chunks").display().to_string(),
			..Default::default()
		},
	)
	.unwrap();

	let cache_a = owner_a.join("cache");
	let cache_b = owner_b.join("cache");
	let options_a = MountOptions {
		cache_dir: Some(&cache_a),
		..Default::default()
	};
	let options_b = MountOptions {
		cache_dir: Some(&cache_b),
		..Default::default()
	};
	{
		let vol_a = boxfs_juicefs::Volume::mount(&meta_a, options_a.clone()).unwrap();
		let vol_b = boxfs_juicefs::Volume::mount(&meta_b, options_b).unwrap();
		run(Volume::write(
			&vol_a,
			Path::new("/secret.txt"),
			b"alice-only",
		));
		assert!(try_run(Volume::read(&vol_b, Path::new("/secret.txt"))).is_err());
		run(Volume::write(&vol_b, Path::new("/secret.txt"), b"bob-only"));
		assert_eq!(
			run(Volume::read(&vol_a, Path::new("/secret.txt"))),
			b"alice-only"
		);
		assert_eq!(
			run(Volume::read(&vol_b, Path::new("/secret.txt"))),
			b"bob-only"
		);
	}

	// Re-mount vol_a after drop to verify native persistence.
	{
		let vol_a = boxfs_juicefs::Volume::mount(&meta_a, options_a.clone()).unwrap();
		assert_eq!(
			run(Volume::read(&vol_a, Path::new("/secret.txt"))),
			b"alice-only"
		);
	}

	{
		let read_only = boxfs_juicefs::Volume::mount(
			&meta_a,
			MountOptions {
				cache_dir: Some(&owner_a.join("read-only-cache")),
				read_only: true,
				..Default::default()
			},
		)
		.unwrap();
		assert_eq!(
			run(Volume::read(&read_only, Path::new("/secret.txt"))),
			b"alice-only"
		);
		assert!(
			try_run(Volume::write(
				&read_only,
				Path::new("/forbidden.txt"),
				b"must not be written",
			))
			.is_err()
		);
	}

	// Keep both subdirectory mounts alive while opening a whole-volume mount.
	let mount_subdir = |subdir, read_only| {
		boxfs_juicefs::Volume::mount(
			&meta_a,
			MountOptions {
				read_only,
				subdir: Some(subdir),
				..options_a.clone()
			},
		)
	};
	assert!(mount_subdir("/missing", true).is_err());
	let a = mount_subdir("/a", false).unwrap();
	let b = mount_subdir("/b", false).unwrap();
	let root = boxfs_juicefs::Volume::mount(&meta_a, options_a.clone()).unwrap();
	run(Volume::write(&a, Path::new("/marker"), b"a"));
	run(Volume::write(&b, Path::new("/marker"), b"b"));
	assert_eq!(run(Volume::read(&root, Path::new("/a/marker"))), b"a");
	assert_eq!(run(Volume::read(&root, Path::new("/b/marker"))), b"b");
	assert!(try_run(Volume::read(&a, Path::new("/secret.txt"))).is_err());
	let read_only = mount_subdir("/a", true).unwrap();
	assert_eq!(run(Volume::read(&read_only, Path::new("/marker"))), b"a");
	let ctx = boxfs_juicefs::Ctx::default();
	assert!(try_run(a.lookup(ctx, 1, c".trash")).is_err());
	assert!(try_run(root.lookup(ctx, 1, c".trash")).is_ok());
	for (volume, expect_trash) in [(&a, false), (&b, false), (&root, true)] {
		let fh = run(volume.opendir(ctx, 1, 0));
		let (entries, _) = run(volume.readdir(ctx, 1, fh, 0, 4096, true));
		assert!(entries.iter().any(|entry| entry.name == b".config"));
		assert_eq!(
			entries.iter().any(|entry| entry.name == b".trash"),
			expect_trash
		);
		run(volume.releasedir(ctx, 1, fh));
	}
	drop((read_only, a, b, root));
	drop(fs::remove_dir_all(&dir));
}

/// Root listing names, as raw bytes, for one directory handle's whole read.
fn root_names(volume: &boxfs_juicefs::Volume) -> Vec<Vec<u8>> {
	let ctx = boxfs_juicefs::Ctx::default();
	let fh = run(volume.opendir(ctx, 1, 0));
	let mut names = Vec::new();
	loop {
		let offset = names.len();
		let (entries, _) = run(volume.readdir(ctx, 1, fh, offset as u64, 4096, true));
		if entries.is_empty() {
			break;
		}
		names.extend(entries.into_iter().map(|entry| entry.name));
	}
	run(volume.releasedir(ctx, 1, fh));
	names
}

#[test]
fn hide_internal_and_cache_options() {
	let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
		.join("../../target/test-tmp")
		.join(format!("boxfs-juicefs-options-test-{}", std::process::id()));
	drop(fs::remove_dir_all(&dir));
	let chunks = dir.join("chunks");
	fs::create_dir_all(&chunks).unwrap();
	let meta = format!("sqlite3://{}", dir.join("meta.db").display());
	boxfs_juicefs::Volume::format(
		&meta,
		&boxfs_juicefs::Format {
			name: "options".into(),
			storage: "file".into(),
			bucket: chunks.display().to_string(),
			..Default::default()
		},
	)
	.unwrap();

	let cache = dir.join("cache");
	let hidden = boxfs_juicefs::Volume::mount(
		&meta,
		MountOptions {
			cache_dir: Some(&cache),
			hide_internal: true,
			..Default::default()
		},
	)
	.unwrap();
	let names = root_names(&hidden);
	assert!(names.iter().any(|name| name == b"."), "{names:?}");
	for internal in [b".config".as_slice(), b".stats", b".accesslog", b".trash"] {
		assert!(
			!names.iter().any(|name| name == internal),
			"{internal:?} must not be listed: {names:?}"
		);
	}
	let ctx = boxfs_juicefs::Ctx::default();
	assert_eq!(
		try_run(hidden.lookup(ctx, 1, c".config"))
			.unwrap_err()
			.raw_os_error(),
		Some(libc::ENOENT)
	);
	assert!(try_run(hidden.mkdir(ctx, 1, c".config", 0o755, 0)).is_ok());

	let stats = run(hidden.stats());
	assert!(stats.contains("fuse_open_handlers"), "{stats}");
	let config = run(hidden.config_json());
	assert!(config.contains("\"Name\": \"options\""), "{config}");
	drop(hidden);

	// The same volume mounted without the flag still shows them.
	let shown = boxfs_juicefs::Volume::mount(
		&meta,
		MountOptions {
			cache_dir: Some(&cache),
			..Default::default()
		},
	)
	.unwrap();
	let names = root_names(&shown);
	for internal in [b".config".as_slice(), b".stats", b".accesslog", b".trash"] {
		assert!(
			names.iter().any(|name| name == internal),
			"{internal:?} must be listed: {names:?}"
		);
	}
	drop(shown);

	// Memory-only cache with non-default eviction and checksum, plus a custom
	// readahead and writeback, exercises the remaining option plumbing.
	let tuned = boxfs_juicefs::Volume::mount(
		&meta,
		MountOptions {
			cache_dir: Some(Path::new("memory")),
			cache_size: 64 << 20,
			cache_items: 1024,
			cache_eviction: boxfs_juicefs::CacheEviction::Lru,
			cache_checksum: boxfs_juicefs::CacheChecksum::Extend,
			max_readahead: 16 << 20,
			prefetch: 2,
			writeback: true,
			buffer_size: 64 << 20,
			max_uploads: 8,
			max_downloads: 16,
			io_retries: 3,
			get_timeout: std::time::Duration::from_secs(30),
			put_timeout: std::time::Duration::from_secs(30),
			free_space_permille: 0,
			..Default::default()
		},
	)
	.unwrap();
	let payload = vec![7u8; 3 << 20];
	run(Volume::write(&tuned, Path::new("/payload"), &payload));
	assert_eq!(run(Volume::read(&tuned, Path::new("/payload"))), payload);
	// Client-side writeback staging is rejected for offline snapshot migration.
	assert!(tuned.is_writeback());
	assert!(try_run(tuned.save_state()).is_err());

	drop(tuned);
	drop(fs::remove_dir_all(&dir));
}

#[test]
fn save_and_restore_preserves_open_handles_and_sustained_unlinked_files() {
	let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
		.join("../../target/test-tmp")
		.join(format!(
			"boxfs-juicefs-snapshot-test-{}",
			std::process::id()
		));
	drop(fs::remove_dir_all(&dir));
	let chunks = dir.join("chunks");
	let cache_a = dir.join("cache-host-a");
	let cache_b = dir.join("cache-host-b");
	fs::create_dir_all(&chunks).unwrap();
	fs::create_dir_all(&cache_a).unwrap();
	fs::create_dir_all(&cache_b).unwrap();

	let meta = format!("sqlite3://{}", dir.join("meta.db").display());
	boxfs_juicefs::Volume::format(
		&meta,
		&boxfs_juicefs::Format {
			name: "snapvol".into(),
			storage: "file".into(),
			bucket: chunks.display().to_string(),
			..Default::default()
		},
	)
	.unwrap();

	let ctx = boxfs_juicefs::Ctx::default();
	let vol_a = boxfs_juicefs::Volume::mount(
		&meta,
		MountOptions {
			cache_dir: Some(&cache_a),
			hide_internal: true,
			..Default::default()
		},
	)
	.unwrap();
	assert!(!vol_a.is_writeback());

	// 1. Open a regular file on Host A, write buffered data without releasing.
	let (live_entry, live_fh) = run(vol_a.create(
		ctx,
		1,
		c"live.txt",
		0o644,
		0,
		(libc::O_CREAT | libc::O_RDWR) as u32,
	));
	run(vol_a.write(
		ctx,
		live_entry.ino,
		live_fh,
		0,
		b"written-on-host-a".to_vec(),
	));

	// 2. Create a temporary file, write to it, and unlink its directory entry
	//    while keeping `unlinked_fh` open (classic Unix open-unlinked pattern).
	let (unlinked_entry, unlinked_fh) = run(vol_a.create(
		ctx,
		1,
		c"ephemeral.tmp",
		0o600,
		0,
		(libc::O_CREAT | libc::O_RDWR) as u32,
	));
	run(vol_a.write(
		ctx,
		unlinked_entry.ino,
		unlinked_fh,
		0,
		b"sustained-across-hosts".to_vec(),
	));
	run(vol_a.unlink(ctx, 1, c"ephemeral.tmp"));

	// 3. Open root directory handle without releasing.
	let dir_fh = run(vol_a.opendir(ctx, 1, libc::O_RDONLY as u32));

	// Snapshot Host A and drop its session (simulating Host A VMM exit).
	let saved = run(vol_a.save_state());
	assert!(!saved.is_empty());
	drop(vol_a);

	// Restore on Host B with a completely fresh cache_dir (`cache_b`).
	let vol_b = boxfs_juicefs::Volume::mount(
		&meta,
		MountOptions {
			cache_dir: Some(&cache_b),
			hide_internal: true,
			restore_state: Some(&saved),
			..Default::default()
		},
	)
	.unwrap();

	// 1. Continue reading AND appending through `live_fh` without re-opening!
	let buf = run(vol_b.read(ctx, live_entry.ino, live_fh, 0, 64));
	assert_eq!(buf, b"written-on-host-a");
	run(vol_b.write(
		ctx,
		live_entry.ino,
		live_fh,
		buf.len() as u64,
		b"+appended-on-host-b".to_vec(),
	));
	let full = run(vol_b.read(ctx, live_entry.ino, live_fh, 0, 64));
	assert_eq!(full, b"written-on-host-a+appended-on-host-b");

	// 2. Read and write through `unlinked_fh` even though its name was unlinked on Host A!
	let ubuf = run(vol_b.read(ctx, unlinked_entry.ino, unlinked_fh, 0, 64));
	assert_eq!(ubuf, b"sustained-across-hosts");
	assert!(try_run(vol_b.lookup(ctx, 1, c"ephemeral.tmp")).is_err());

	// 3. Readdir through `dir_fh` opened on Host A!
	let (entries, _) = run(vol_b.readdir(ctx, 1, dir_fh, 0, 4096, true));
	assert!(entries.iter().any(|e| e.name == b"live.txt"));

	run(vol_b.release(ctx, live_entry.ino, live_fh));
	run(vol_b.release(ctx, unlinked_entry.ino, unlinked_fh));
	run(vol_b.releasedir(ctx, 1, dir_fh));
	drop(vol_b);
	drop(fs::remove_dir_all(&dir));
}

#[test]
fn block_cache_survives_remount() {
	use boxfs_juicefs::{BlockCache, DiskBlockCache, Format, Volume as Jfs};
	use std::io;
	use std::sync::{
		Arc,
		atomic::{AtomicUsize, Ordering::Relaxed},
	};
	struct Counting {
		disk: DiskBlockCache,
		puts: AtomicUsize,
		hits: AtomicUsize,
	}
	impl BlockCache for Counting {
		fn get(&self, s: &str, k: &str, o: u64, l: i64) -> io::Result<Option<Vec<u8>>> {
			let data = self.disk.get(s, k, o, l)?;
			if data.is_some() {
				self.hits.fetch_add(1, Relaxed);
			}
			Ok(data)
		}
		fn put(&self, s: &str, k: &str, data: &[u8]) -> io::Result<()> {
			self.disk.put(s, k, data)?;
			self.puts.fetch_add(1, Relaxed);
			Ok(())
		}
		fn delete(&self, s: &str, k: &str) -> io::Result<()> {
			self.disk.delete(s, k)
		}
	}
	let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-tmp");
	fs::create_dir_all(&base).unwrap();
	let dir = tempfile::tempdir_in(base).unwrap();
	let bucket = dir.path().join("objects");
	fs::create_dir(&bucket).unwrap();
	let meta = format!("sqlite3://{}", dir.path().join("meta.db").display());
	Jfs::format(
		&meta,
		&Format {
			name: "blockcache".into(),
			storage: "file".into(),
			bucket: bucket.display().to_string(),
			..Default::default()
		},
	)
	.unwrap();
	let root = dir.path().join("cache");
	let cache = Arc::new(Counting {
		disk: DiskBlockCache::new(&root, 32 << 20),
		puts: AtomicUsize::default(),
		hits: AtomicUsize::default(),
	});
	let options = || MountOptions::default().block_cache(cache.clone());
	assert!(
		Jfs::mount(
			&meta,
			MountOptions {
				restore_state: Some(b"invalid"),
				..options()
			}
		)
		.is_err()
	);
	assert_eq!(Arc::strong_count(&cache), 1);
	let v = Jfs::mount(&meta, options()).unwrap();
	let scope = v.cache_scope().to_owned();
	assert!(!scope.is_empty());
	let path = Path::new("/file");
	run(Volume::write(&v, path, b"persistent data"));
	let state = run(v.save_state());
	assert!(!state.is_empty());
	drop(v);
	assert_eq!(Arc::strong_count(&cache), 1);
	assert!(cache.puts.load(Relaxed) > 0);
	assert_eq!(cache.disk.scope_dir(&scope), root.join(&scope));
	assert!(root.join(&scope).join("blocks").is_dir());
	let v = Jfs::mount(
		&meta,
		MountOptions {
			restore_state: Some(&state),
			..options()
		},
	)
	.unwrap();
	assert_eq!(v.cache_scope(), scope);
	assert_eq!(run(Volume::read(&v, path)), b"persistent data");
	assert!(cache.hits.load(Relaxed) > 0);
	drop(v);
	fs::remove_dir_all(root.join(&scope)).unwrap();
	let puts = cache.puts.load(Relaxed);
	let v = Jfs::mount(&meta, options()).unwrap();
	assert_eq!(run(Volume::read_range(&v, path, 1, 3)), b"ers");
	assert!(cache.puts.load(Relaxed) > puts);
	drop(v);
	// A regular file in place of the scope breaks both get and put.
	fs::remove_dir_all(root.join(&scope)).unwrap();
	fs::write(root.join(&scope), b"blocked").unwrap();
	let v = Jfs::mount(&meta, options()).unwrap();
	assert_eq!(run(Volume::read(&v, path)), b"persistent data");
	run(Volume::write(&v, Path::new("/another"), b"upstream"));
}

#[test]
fn open_write_streams_chunks_and_truncates() {
	let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
		.join("../../target/test-tmp")
		.join(format!("boxfs-juicefs-stream-test-{}", std::process::id()));
	drop(fs::remove_dir_all(&dir));
	fs::create_dir_all(dir.join("chunks")).unwrap();
	let meta = format!("sqlite3://{}", dir.join("meta.db").display());
	boxfs_juicefs::Volume::format(
		&meta,
		&boxfs_juicefs::Format {
			name: "stream".into(),
			storage: "file".into(),
			bucket: dir.join("chunks").display().to_string(),
			..Default::default()
		},
	)
	.unwrap();
	let cache = dir.join("cache");
	let vol = boxfs_juicefs::Volume::mount(
		&meta,
		MountOptions {
			cache_dir: Some(&cache),
			..Default::default()
		},
	)
	.unwrap();

	run(async {
		// Create new file via multiple chunks.
		let mut w = Volume::open_write(&vol, Path::new("/stream.bin")).await?;
		w.write_all(b"hello-").await?;
		w.write_all(b"").await?;
		w.write_all(b"streaming-world").await?;
		w.finish().await?;

		let got = Volume::read(&vol, Path::new("/stream.bin")).await?;
		assert_eq!(got, b"hello-streaming-world");

		// Re-open existing file truncates old contents.
		let mut w2 = Volume::open_write(&vol, Path::new("/stream.bin")).await?;
		w2.write_all(b"short").await?;
		w2.finish().await?;

		let got2 = Volume::read(&vol, Path::new("/stream.bin")).await?;
		assert_eq!(got2, b"short");

		// Drop without finish releases handle cleanly.
		let mut w3 = Volume::open_write(&vol, Path::new("/aborted.bin")).await?;
		w3.write_all(b"partial").await?;
		drop(w3);
		Ok::<_, std::io::Error>(())
	});

	drop(vol);
	drop(fs::remove_dir_all(&dir));
}

#[test]
fn fuse_open_flags_and_unflushed_size() {
	use std::time::Duration;

	let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
		.join("../../target/test-tmp")
		.join(format!(
			"boxfs-juicefs-fuse-flags-test-{}",
			std::process::id()
		));
	drop(fs::remove_dir_all(&dir));
	let chunks = dir.join("chunks");
	fs::create_dir_all(&chunks).unwrap();
	let meta = format!("sqlite3://{}", dir.join("meta.db").display());
	boxfs_juicefs::Volume::format(
		&meta,
		&boxfs_juicefs::Format {
			name: "fuse-flags".into(),
			storage: "file".into(),
			bucket: chunks.display().to_string(),
			..Default::default()
		},
	)
	.unwrap();

	let cache = dir.join("cache");
	let mount = |open_cache| {
		boxfs_juicefs::Volume::mount(
			&meta,
			MountOptions {
				cache_dir: Some(&cache),
				hide_internal: false,
				open_cache,
				..Default::default()
			},
		)
		.unwrap()
	};
	let fuse_ctx = FuseContext::default();

	// A freshly created regular file asks for neither direct I/O nor keep-cache.
	let first = mount(Duration::from_secs(60));
	let (created, created_fh, created_flags) = run(Fuse::create(
		&first,
		&fuse_ctx,
		1,
		c"flags.txt",
		CreateArgs {
			flags: (libc::O_CREAT | libc::O_RDWR) as u32,
			mode: 0o644,
			umask: 0,
			fuse_flags: 0,
		},
	));
	assert_eq!(created_flags, 0);
	assert_eq!(created.attr.size, 0);
	drop((created_fh, first));

	// A fresh session has no open-cache record for the file, so the first open
	// still reports neither direct I/O nor keep-cache.
	let vol = mount(Duration::from_secs(60));
	let entry = run(Fuse::lookup(&vol, &fuse_ctx, 1, c"flags.txt"));
	let (fh, flags) = run(Fuse::open(
		&vol,
		&fuse_ctx,
		entry.inode,
		libc::O_RDONLY as u32,
		0,
	));
	assert_eq!(flags, 0);
	run(Fuse::release(&vol, &fuse_ctx, entry.inode, 0, fh));

	// Closing and reopening within the open cache window asks to keep the
	// kernel's cached pages.
	let (fh, flags) = run(Fuse::open(
		&vol,
		&fuse_ctx,
		entry.inode,
		libc::O_RDONLY as u32,
		0,
	));
	assert_eq!(flags, 1 << 1);
	run(Fuse::release(&vol, &fuse_ctx, entry.inode, 0, fh));

	// Internal control files always bypass the guest page cache.
	let stats = run(Fuse::lookup(&vol, &fuse_ctx, 1, c".stats"));
	let (fh, flags) = run(Fuse::open(
		&vol,
		&fuse_ctx,
		stats.inode,
		libc::O_RDONLY as u32,
		0,
	));
	assert_eq!(flags, 1 << 0);
	run(Fuse::release(&vol, &fuse_ctx, stats.inode, 0, fh));

	// Unflushed writes are already visible as the file's length.
	let payload = b"unflushed-data";
	let (dirty, dirty_fh, dirty_flags) = run(Fuse::create(
		&vol,
		&fuse_ctx,
		1,
		c"dirty.txt",
		CreateArgs {
			flags: (libc::O_CREAT | libc::O_RDWR) as u32,
			mode: 0o644,
			umask: 0,
			fuse_flags: 0,
		},
	));
	assert_eq!(dirty_flags, 0);
	let ctx = boxfs_juicefs::Ctx::default();
	run(vol.write(ctx, dirty.inode, dirty_fh, 0, payload.to_vec()));
	let (attr, _) = run(Fuse::getattr(&vol, &fuse_ctx, dirty.inode, Some(dirty_fh)));
	assert_eq!(attr.size, payload.len() as u64);
	let dirty_entry = run(Fuse::lookup(&vol, &fuse_ctx, 1, c"dirty.txt"));
	assert_eq!(dirty_entry.attr.size, payload.len() as u64);
	run(Fuse::release(&vol, &fuse_ctx, dirty.inode, 0, dirty_fh));

	drop(vol);
	drop(fs::remove_dir_all(&dir));
}

#[test]
fn fuse_handle_killpriv_v2() {
	use std::io;
	use std::sync::{Arc, Mutex};
	use std::time::Duration;

	struct TestMem(Mutex<Vec<u8>>);

	unsafe impl Memory for TestMem {
		fn resolve(&self, offset: usize, len: usize) -> io::Result<MemoryRange> {
			let mut guard = self.0.lock().unwrap();
			if offset.checked_add(len).is_none_or(|end| end > guard.len()) {
				return Err(io::Error::new(io::ErrorKind::InvalidInput, "out of bounds"));
			}
			Ok(MemoryRange {
				ptr: unsafe { guard.as_mut_ptr().add(offset) },
				len,
			})
		}
	}

	struct TestBuf {
		mem: Arc<TestMem>,
	}

	impl TestBuf {
		fn new(data: Vec<u8>) -> Self {
			Self {
				mem: Arc::new(TestMem(Mutex::new(data))),
			}
		}
	}

	impl ZeroCopyReader for TestBuf {
		fn memory(&self) -> Arc<dyn Memory> {
			self.mem.clone()
		}

		fn extents(&self, count: usize) -> Vec<Extent> {
			let len = self.mem.0.lock().unwrap().len().min(count);
			vec![Extent { offset: 0, len }]
		}
	}

	let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
		.join("../../target/test-tmp")
		.join(format!(
			"boxfs-juicefs-fuse-killpriv-test-{}",
			std::process::id()
		));
	drop(fs::remove_dir_all(&dir));
	let chunks = dir.join("chunks");
	fs::create_dir_all(&chunks).unwrap();
	let meta = format!("sqlite3://{}", dir.join("meta.db").display());
	boxfs_juicefs::Volume::format(
		&meta,
		&boxfs_juicefs::Format {
			name: "fuse-killpriv".into(),
			storage: "file".into(),
			bucket: chunks.display().to_string(),
			..Default::default()
		},
	)
	.unwrap();

	let cache = dir.join("cache");
	let vol = boxfs_juicefs::Volume::mount(
		&meta,
		MountOptions {
			cache_dir: Some(&cache),
			hide_internal: false,
			open_cache: Duration::ZERO,
			..Default::default()
		},
	)
	.unwrap();
	let fuse_ctx = FuseContext::default();

	let caps = run(Fuse::init(&vol, u32::MAX));
	assert_ne!(caps & FUSE_HANDLE_KILLPRIV_V2, 0);
	assert_ne!(caps & FUSE_PARALLEL_DIROPS, 0);

	let create = |name: &std::ffi::CStr, mode: u32| -> (u64, u64) {
		let (entry, fh, _) = run(Fuse::create(
			&vol,
			&fuse_ctx,
			1,
			name,
			CreateArgs {
				flags: (libc::O_CREAT | libc::O_RDWR) as u32,
				mode,
				umask: 0,
				fuse_flags: 0,
			},
		));
		(entry.inode, fh)
	};
	let mode = |ino: u64| -> u32 {
		let (attr, _) = run(Fuse::getattr(&vol, &fuse_ctx, ino, None));
		attr.mode & 0o7777
	};
	let write = |ino: u64, fh: u64, write_flags: u32, data: &[u8]| -> usize {
		let mut input = TestBuf::new(data.to_vec());
		run(Fuse::write(
			&vol,
			&fuse_ctx,
			ino,
			fh,
			&mut input,
			data.len() as u32,
			0,
			write_flags,
		))
	};

	// Writing with FUSE_WRITE_KILL_SUIDGID clears suid/sgid when group execute
	// is set.
	let (ino, fh) = create(c"write-kill", 0o6755);
	assert_eq!(mode(ino), 0o6755);
	assert_eq!(write(ino, fh, FUSE_WRITE_KILL_SUIDGID, b"x"), 1);
	assert_eq!(mode(ino), 0o0755);
	run(Fuse::release(&vol, &fuse_ctx, ino, 0, fh));

	// Without group execute the kill leaves setgid intact.
	let (ino, fh) = create(c"write-kill-nonexec", 0o2644);
	assert_eq!(write(ino, fh, FUSE_WRITE_KILL_SUIDGID, b"x"), 1);
	assert_eq!(mode(ino), 0o2644);
	run(Fuse::release(&vol, &fuse_ctx, ino, 0, fh));

	// A write without the kill flag keeps suid/sgid.
	let (ino, fh) = create(c"write-no-kill", 0o6755);
	assert_eq!(write(ino, fh, 0, b"x"), 1);
	assert_eq!(mode(ino), 0o6755);
	run(Fuse::release(&vol, &fuse_ctx, ino, 0, fh));

	// Truncating with FATTR_KILL_SUIDGID clears suid/sgid (Unix only; Windows
	// `opSetAttr` returns ENOSYS).
	#[cfg(unix)]
	{
		const FATTR_SIZE: u32 = 1 << 3;
		let (ino, fh) = create(c"trunc-kill", 0o6755);
		assert_eq!(write(ino, fh, 0, b"abcd"), 4);
		assert_eq!(mode(ino), 0o6755);
		run(Fuse::release(&vol, &fuse_ctx, ino, 0, fh));
		let (updated, _) = run(Fuse::setattr(
			&vol,
			&fuse_ctx,
			ino,
			api::Attr {
				size: 0,
				..Default::default()
			},
			None,
			FATTR_SIZE | api::FATTR_KILL_SUIDGID,
		));
		assert_eq!(updated.mode & 0o7777, 0o0755);
		assert_eq!(updated.size, 0);
		assert_eq!(mode(ino), 0o0755);
	}

	// open(O_TRUNC) with FUSE_OPEN_KILL_SUIDGID clears suid/sgid.
	let (ino, fh) = create(c"open-trunc-kill", 0o6755);
	run(Fuse::release(&vol, &fuse_ctx, ino, 0, fh));
	let (open_fh, _) = run(Fuse::open(
		&vol,
		&fuse_ctx,
		ino,
		(libc::O_RDWR | libc::O_TRUNC) as u32,
		FUSE_OPEN_KILL_SUIDGID,
	));
	assert_eq!(mode(ino), 0o0755);
	run(Fuse::release(&vol, &fuse_ctx, ino, 0, open_fh));

	// open(O_TRUNC) without the kill flag keeps suid/sgid.
	let (ino, fh) = create(c"open-trunc-no-kill", 0o6755);
	run(Fuse::release(&vol, &fuse_ctx, ino, 0, fh));
	let (open_fh, _) = run(Fuse::open(
		&vol,
		&fuse_ctx,
		ino,
		(libc::O_RDWR | libc::O_TRUNC) as u32,
		0,
	));
	assert_eq!(mode(ino), 0o6755);
	run(Fuse::release(&vol, &fuse_ctx, ino, 0, open_fh));

	// create with O_TRUNC and FUSE_OPEN_KILL_SUIDGID clears suid/sgid in the
	// returned entry too.
	let (entry, create_fh, _) = run(Fuse::create(
		&vol,
		&fuse_ctx,
		1,
		c"create-trunc-kill",
		CreateArgs {
			flags: (libc::O_CREAT | libc::O_RDWR | libc::O_TRUNC) as u32,
			mode: 0o6755,
			umask: 0,
			fuse_flags: FUSE_OPEN_KILL_SUIDGID,
		},
	));
	assert_eq!(entry.attr.mode & 0o7777, 0o0755);
	assert_eq!(mode(entry.inode), 0o0755);
	run(Fuse::release(&vol, &fuse_ctx, entry.inode, 0, create_fh));

	drop(vol);
	drop(fs::remove_dir_all(&dir));
}
