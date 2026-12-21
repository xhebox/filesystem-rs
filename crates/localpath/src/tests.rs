#![allow(
	clippy::await_holding_refcell_ref,
	reason = "the tests drive one request at a time on this thread, and nothing else borrows the state meanwhile"
)]

use crate::guest::Guest;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::future::Future;
use std::io;
use std::os::unix::fs::symlink;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use api::{Attr, Context, DiffKind, Extent, Fuse, SubVolume, Volume, diff_trees};

use crate::PassthroughFs;
use crate::abi::{FATTR_ATIME, FATTR_MODE, FATTR_MTIME, FATTR_SIZE, ROOT_ID};
use crate::imp::validate_component;

/// A scratch directory under the workspace's `target/`, removed when it is
/// dropped. Tests keep their trees there: the system temp directory is off
/// limits in this workspace.
struct Scratch(PathBuf);

impl Scratch {
	fn new() -> Scratch {
		static NEXT: AtomicUsize = AtomicUsize::new(0);
		let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-tmp");
		let path = base.join(format!(
			"localpath-{}-{}",
			std::process::id(),
			NEXT.fetch_add(1, Ordering::Relaxed)
		));
		fs::create_dir_all(&path).unwrap();
		Scratch(path)
	}

	fn path(&self) -> &Path {
		&self.0
	}
}

impl Drop for Scratch {
	fn drop(&mut self) {
		drop(fs::remove_dir_all(&self.0));
	}
}

/// A filesystem on this thread's global executor. The tests that move file
/// bytes drive it with [`completion::block_on`], which turns the reactor
/// while it waits.
fn filesystem(root: File, read_only: bool) -> PassthroughFs {
	PassthroughFs::new(root, read_only).unwrap()
}

/// The returned `Scratch` owns the tree; the caller keeps it alive for the
/// whole test, and it is removed when the test ends.
fn root() -> (Scratch, PathBuf, File) {
	let dir = Scratch::new();
	let path = dir.path().join("root");
	fs::create_dir(&path).unwrap();
	let file = OpenOptions::new().read(true).open(&path).unwrap();
	(dir, path, file)
}

/// Runs a future, unwrapping the executor result.
fn run<F: Future>(future: F) -> F::Output {
	completion::block_on(future).unwrap()
}

#[test]
fn rejects_non_component_names() {
	for name in [b"".as_slice(), b".", b"..", b"x/y", b"x\0"] {
		assert!(validate_component(name).is_err());
	}
}

#[test]
fn constrained_lookup_cannot_escape_the_root() {
	let (_dir, path, root) = root();
	fs::write(path.join("inside"), b"ok").unwrap();
	symlink("/etc", path.join("escape")).unwrap();
	let fs = filesystem(root, false);
	let context = Context::default();
	let inside = fs.with(|state| state.lookup(&context, ROOT_ID, c"inside"));
	assert!(inside.is_ok(), "{inside:?}");
	assert!(
		fs.with(|state| { state.lookup(&context, ROOT_ID, c"../etc",) })
			.is_err()
	);
	// Kernels/filesystems may reject this escaping symlink during lookup or
	// return the link itself. In the latter case, opening it must still be
	// rejected by the same openat2 policy.
	let escape = fs.with(|state| state.lookup(&context, ROOT_ID, c"escape"));
	if let Ok(escape) = escape {
		assert!(
			fs.with(|state| state.open_dir(&context, escape.inode, libc::O_RDONLY as u32))
				.is_err()
		);
	}
}

#[test]
fn file_handles_read_write_and_enforce_read_only() {
	let (_dir, path, root) = root();
	fs::write(path.join("file"), b"old").unwrap();
	let context = Context::default();
	let fs = filesystem(root, false);
	let entry = fs
		.with(|state| state.lookup(&context, ROOT_ID, c"file"))
		.unwrap();
	let handle = fs
		.with(|state| state.open(&context, entry.inode, libc::O_RDWR as u32, 0))
		.unwrap();
	let written = completion::block_on(async {
		let state = fs.state.borrow();
		state.write(handle, 0, b"new").await
	})
	.unwrap()
	.unwrap();
	assert_eq!(written, 3);
	let mut data = [0; 3];
	let read = completion::block_on(async {
		let state = fs.state.borrow();
		state.read(handle, 0, &mut data).await
	})
	.unwrap()
	.unwrap();
	assert_eq!(read, 3);
	assert_eq!(&data, b"new");
	fs.with(|state| state.release(handle)).unwrap();

	let root = OpenOptions::new().read(true).open(&path).unwrap();
	let read_only = filesystem(root, true);
	let entry = read_only
		.with(|state| state.lookup(&context, ROOT_ID, c"file"))
		.unwrap();
	assert_eq!(
		read_only
			.with(|state| state.open(&context, entry.inode, libc::O_RDWR as u32, 0))
			.unwrap_err()
			.raw_os_error(),
		Some(libc::EROFS)
	);
}

#[test]
fn flush_on_a_closed_handle_is_an_error() {
	let (_dir, path, root) = root();
	fs::write(path.join("file"), b"old").unwrap();
	let context = Context::default();
	let fs = filesystem(root, false);
	let entry = fs
		.with(|state| state.lookup(&context, ROOT_ID, c"file"))
		.unwrap();
	let handle = fs
		.with(|state| state.open(&context, entry.inode, libc::O_RDWR as u32, 0))
		.unwrap();
	// The handle is gone and its descriptor with it: a FLUSH that still
	// reports success is the no-op this replaces.
	fs.with(|state| state.release(handle)).unwrap();
	assert_eq!(
		completion::block_on(fs.flush(&context, entry.inode, handle))
			.unwrap()
			.unwrap_err()
			.raw_os_error(),
		Some(libc::EBADF)
	);
}

#[test]
fn flush_leaves_the_handle_usable() {
	let (_dir, path, root) = root();
	fs::write(path.join("file"), b"old").unwrap();
	let context = Context::default();
	let fs = filesystem(root, false);
	let entry = fs
		.with(|state| state.lookup(&context, ROOT_ID, c"file"))
		.unwrap();
	let handle = fs
		.with(|state| state.open(&context, entry.inode, libc::O_RDWR as u32, 0))
		.unwrap();
	completion::block_on(async {
		let state = fs.state.borrow();
		state.write(handle, 0, b"data").await
	})
	.unwrap()
	.unwrap();
	// FLUSH closes a duplicate of the handle's descriptor: the handle's own
	// descriptor must survive, or closing it would take the handle with it.
	completion::block_on(fs.flush(&context, entry.inode, handle))
		.unwrap()
		.unwrap();
	completion::block_on(async {
		let state = fs.state.borrow();
		state.write(handle, 4, b"more").await
	})
	.unwrap()
	.unwrap();
	let mut data = [0u8; 8];
	let read = completion::block_on(async {
		let state = fs.state.borrow();
		state.read(handle, 0, &mut data).await
	})
	.unwrap()
	.unwrap();
	assert_eq!(&data[..read], b"datamore");
	fs.with(|state| state.release(handle)).unwrap();
}

#[test]
fn reads_a_symlink_through_its_confined_descriptor() {
	let (_dir, path, root) = root();
	symlink("/bin/busybox", path.join("sh")).unwrap();
	let context = Context::default();
	let fs = filesystem(root, false);
	let entry = fs
		.with(|state| state.lookup(&context, ROOT_ID, c"sh"))
		.unwrap();
	assert_eq!(
		fs.with(|state| state.read_link(entry.inode)).unwrap(),
		b"/bin/busybox"
	);
}

#[test]
fn a_symlinks_own_xattrs_read_as_empty_not_eloop() {
	let (_dir, path, root) = root();
	symlink("/bin/busybox", path.join("sh")).unwrap();
	let context = Context::default();
	let fs = filesystem(root, false);
	let entry = fs
		.with(|state| state.lookup(&context, ROOT_ID, c"sh"))
		.unwrap();
	// `llistxattr` asks about the link itself: answering `ELOOP` (what
	// reaching its own attributes through an open would give) fails the
	// caller, which is how `mke2fs -d` stopped on a source with links.
	assert_eq!(
		fs.with(|state| state.get_xattr(&context, entry.inode, None, 0))
			.unwrap(),
		Vec::<u8>::new()
	);
	assert_eq!(
		fs.with(|state| { state.get_xattr(&context, entry.inode, Some(c"user.demo"), 0,) })
			.unwrap_err()
			.raw_os_error(),
		Some(libc::ENODATA)
	);
}

#[test]
fn creates_files_with_the_guest_umask() {
	let (_dir, path, root) = root();
	let context = Context::default();
	let fs = filesystem(root, false);
	let (entry, handle) = fs
		.with(|state| {
			state.create(
				&context,
				ROOT_ID,
				c"created",
				libc::O_WRONLY as u32 | libc::O_CREAT as u32,
				0o666,
				0o022,
				0,
			)
		})
		.unwrap();
	let written = completion::block_on(async {
		let state = fs.state.borrow();
		state.write(handle, 0, b"ok").await
	})
	.unwrap()
	.unwrap();
	assert_eq!(written, 2);
	fs.with(|state| state.release(handle)).unwrap();
	assert_eq!(fs::read(path.join("created")).unwrap(), b"ok");
	assert_eq!(
		fs.with(|state| state.getattr(&context, entry.inode))
			.unwrap()
			.mode
			& 0o777,
		0o644
	);
}

#[test]
fn mutates_the_namespace_without_reconstructing_paths() {
	let (_dir, path, root) = root();
	let context = Context::default();
	let fs = filesystem(root, false);
	let name = c"dir";
	let directory = fs
		.with(|state| state.mkdir(&context, ROOT_ID, name, 0o777))
		.unwrap();
	let file_name = c"file";
	let (file, handle) = fs
		.with(|state| {
			state.create(
				&context,
				directory.inode,
				file_name,
				libc::O_WRONLY as u32,
				0o666,
				0o022,
				0,
			)
		})
		.unwrap();
	completion::block_on(async {
		let state = fs.state.borrow();
		state.write(handle, 0, b"data").await
	})
	.unwrap()
	.unwrap();
	fs.with(|state| {
		state.rename(
			&context,
			directory.inode,
			file_name,
			directory.inode,
			c"renamed",
			0,
		)
	})
	.unwrap();
	fs.with(|state| state.release(handle)).unwrap();
	fs.with(|state| state.link(&context, file.inode, directory.inode, c"hard"))
		.unwrap();
	fs.with(|state| state.symlink(&context, directory.inode, c"sym", c"renamed"))
		.unwrap();
	fs.with(|state| state.unlink(&context, directory.inode, c"hard", false))
		.unwrap();
	fs.with(|state| state.unlink(&context, directory.inode, c"sym", false))
		.unwrap();
	fs.with(|state| state.unlink(&context, directory.inode, c"renamed", false))
		.unwrap();
	fs.with(|state| state.unlink(&context, ROOT_ID, name, true))
		.unwrap();
	assert!(!path.join("dir").exists());
}

#[test]
fn setattr_updates_size_mode_and_timestamps() {
	let (_dir, path, root) = root();
	fs::write(path.join("file"), b"hello").unwrap();
	let context = Context::default();
	let fs = filesystem(root, false);
	let entry = fs
		.with(|state| state.lookup(&context, ROOT_ID, c"file"))
		.unwrap();
	let attr = Attr {
		size: 1,
		atime: 123,
		mtime: 456,
		mtimensec: 7,
		mode: 0o600,
		..Attr::default()
	};
	let attr = fs
		.with(|state| {
			state.setattr(
				&context,
				entry.inode,
				attr,
				FATTR_SIZE | FATTR_MODE | FATTR_ATIME | FATTR_MTIME,
			)
		})
		.unwrap();
	assert_eq!(fs::read(path.join("file")).unwrap(), b"h");
	assert_eq!(attr.mode & 0o7777, 0o600);
	assert_eq!(attr.atime, 123);
	assert_eq!(attr.mtime, 456);
	assert_eq!(attr.mtimensec, 7);
}

#[test]
fn access_checks_mode_bits_and_read_only_writes() {
	let (_dir, path, root) = root();
	fs::write(path.join("file"), b"ok").unwrap();
	fs::set_permissions(path.join("file"), fs::Permissions::from_mode(0o640)).unwrap();
	let context = Context::default();
	let fs = filesystem(root, false);
	let entry = fs
		.with(|state| state.lookup(&context, ROOT_ID, c"file"))
		.unwrap();
	let metadata = fs::metadata(path.join("file")).unwrap();
	let owner = Context {
		uid: metadata.uid(),
		gid: metadata.gid(),
		..Context::default()
	};
	fs.with(|state| state.access(&owner, entry.inode, libc::R_OK as u32))
		.unwrap();
	assert_eq!(
		fs.with(|state| state.access(&owner, entry.inode, libc::X_OK as u32))
			.unwrap_err()
			.raw_os_error(),
		Some(libc::EACCES)
	);

	let root = OpenOptions::new().read(true).open(&path).unwrap();
	let read_only = filesystem(root, true);
	let entry = read_only
		.with(|state| state.lookup(&owner, ROOT_ID, c"file"))
		.unwrap();
	assert_eq!(
		read_only
			.with(|state| state.access(&owner, entry.inode, libc::W_OK as u32))
			.unwrap_err()
			.raw_os_error(),
		Some(libc::EROFS)
	);
}

#[test]
fn user_xattrs_are_supported_and_filtered() {
	let (_dir, path, root) = root();
	fs::write(path.join("file"), b"ok").unwrap();
	let context = Context::default();
	let fs = filesystem(root, false);
	let entry = fs
		.with(|state| state.lookup(&context, ROOT_ID, c"file"))
		.unwrap();
	let user_name = c"user.demo";
	fs.with(|state| state.set_xattr(&context, entry.inode, user_name, b"value", 0))
		.unwrap();
	assert_eq!(
		fs.with(|state| state.get_xattr(&context, entry.inode, Some(user_name), 0))
			.unwrap(),
		b"value"
	);
	assert_eq!(
		fs.with(|state| state.get_xattr(&context, entry.inode, Some(user_name), 3))
			.unwrap_err()
			.raw_os_error(),
		Some(libc::ERANGE)
	);
	assert_eq!(
		fs.with(|state| { state.set_xattr(&context, entry.inode, c"security.demo", b"x", 0,) })
			.unwrap_err()
			.raw_os_error(),
		Some(libc::EPERM)
	);
	// Hidden namespaces read as absent: execve probes security.capability
	// and must not be told EPERM, or executables fail to start.
	assert_eq!(
		fs.with(|state| {
			state.get_xattr(&context, entry.inode, Some(c"security.capability"), 0)
		})
		.unwrap_err()
		.raw_os_error(),
		Some(libc::ENODATA)
	);
	assert_eq!(
		fs.with(|state| state.get_xattr(&context, entry.inode, None, 0))
			.unwrap(),
		b"user.demo\0"
	);
	fs.with(|state| state.remove_xattr(&context, entry.inode, user_name))
		.unwrap();
	assert_eq!(
		fs.with(|state| state.get_xattr(&context, entry.inode, None, 0))
			.unwrap(),
		b""
	);
}

/// A listing reaches the guest in batches: it takes the offset of the last
/// entry it was handed and asks again from there. Every entry must come
/// back, however the batch boundary falls.
#[test]
fn a_directory_lists_every_entry_across_batches() {
	let (_dir, path, file) = root();
	let names: Vec<String> = (0..300).map(|index| format!("entry-{index:03}")).collect();
	for name in &names {
		fs::write(path.join(name), b"x").unwrap();
	}
	let fs = filesystem(file, false);
	let mut state = fs.state.borrow_mut();
	let ctx = Context::new(0, 0, 0);
	let handle = state
		.open_dir(&ctx, ROOT_ID, libc::O_RDONLY as u32)
		.expect("open the root");

	let mut seen = Vec::new();
	let mut offset = 0u64;
	loop {
		let batch = state.read_dir(handle, offset, 4096).unwrap();
		let Some(last) = batch.last() else { break };
		assert!(
			last.offset > offset,
			"an entry's offset must move the stream forward: {offset} -> {}",
			last.offset
		);
		offset = last.offset;
		for entry in batch {
			seen.push(String::from_utf8_lossy(&entry.name).into_owned());
			// The guest kernel forgets an inode once it drops its last
			// reference, which is what closes the server's per-inode
			// descriptor; a test that lists without forgetting would hold
			// one descriptor per entry and run out.
			state.forget(entry.inode, 1);
		}
	}
	seen.sort();
	assert_eq!(seen, names, "the listing dropped entries");
}

#[test]
fn vectored_io_crosses_iov_limit_and_stops_at_eof() {
	let (_dir, path, root) = root();
	fs::write(path.join("file"), b"!").unwrap();
	let fs = filesystem(root, false);
	let ctx = Context::default();
	let ino = run(fs.lookup(&ctx, ROOT_ID, c"file")).unwrap().inode;
	let (fh, _) = run(fs.open(&ctx, ino, libc::O_RDWR as u32, 0)).unwrap();
	let mut guest = Guest::new(
		2052,
		(0..1026)
			.map(|i| Extent {
				offset: i * 2,
				len: 1,
			})
			.collect(),
	);
	let data: Vec<_> = (0..1025).map(|i| i as u8).collect();
	for (i, b) in data.iter().enumerate() {
		guest.bytes()[2 * i] = *b;
	}
	assert_eq!(
		run(Fuse::write(&fs, &ctx, ino, fh, &mut guest, 1025, 1, 0)).unwrap(),
		1025
	);
	assert_eq!(&fs::read(path.join("file")).unwrap()[1..], data);
	guest.bytes().fill(0xaa);
	assert_eq!(
		run(Fuse::read(&fs, &ctx, ino, fh, &mut guest, 1026, 1)).unwrap(),
		1025
	);
	assert_eq!(guest.written, 1025);
	for (i, b) in data.iter().enumerate() {
		assert_eq!(&guest.bytes()[2 * i..2 * i + 2], &[*b, 0xaa]);
	}
	assert_eq!(guest.bytes()[2050], 0xaa);
}

#[test]
fn invalid_adjacent_extent_preserves_valid_prefix() {
	let (_dir, path, root) = root();
	fs::write(path.join("file"), b"abcd").unwrap();
	let fs = filesystem(root, false);
	let ctx = Context::default();
	let ino = run(fs.lookup(&ctx, ROOT_ID, c"file")).unwrap().inode;
	let (fh, _) = run(fs.open(&ctx, ino, libc::O_RDWR as u32, 0)).unwrap();
	let mut guest = Guest::new(
		2,
		vec![
			Extent { offset: 0, len: 2 },
			Extent { offset: 2, len: 2 },
			Extent { offset: 0, len: 1 },
		],
	);
	assert_eq!(
		run(Fuse::read(&fs, &ctx, ino, fh, &mut guest, 5, 0)).unwrap(),
		2
	);
	guest.extents.insert(0, Extent::default());
	assert_eq!(
		run(Fuse::write(&fs, &ctx, ino, fh, &mut guest, 5, 2, 0)).unwrap(),
		2
	);
	assert_eq!(fs::read(path.join("file")).unwrap(), b"abab");
}

/// A read that runs past the end of the file is a short READ, not an error:
/// the guest takes the count and the bytes the file had.
#[test]
fn a_read_past_the_end_of_a_file_is_a_short_count() {
	let (_dir, path, root) = root();
	fs::write(path.join("file"), b"four").unwrap();
	let fs = filesystem(root, false);
	let context = Context::default();
	let entry = completion::block_on(fs.lookup(&context, ROOT_ID, c"file"))
		.unwrap()
		.unwrap();
	let handle = completion::block_on(fs.open(&context, entry.inode, libc::O_RDONLY as u32, 0))
		.unwrap()
		.unwrap()
		.0;
	let mut out = Guest::new(
		16,
		vec![Extent { offset: 0, len: 2 }, Extent { offset: 5, len: 11 }],
	);
	let count = completion::block_on(Fuse::read(
		&fs,
		&context,
		entry.inode,
		handle,
		&mut out,
		16,
		0,
	))
	.unwrap()
	.unwrap();
	assert_eq!(count, 4);
	assert_eq!(&out.bytes()[..2], b"fo");
	assert_eq!(&out.bytes()[5..8], b"urZ");
}

#[test]
fn clone_tree_preserves_files_hardlinks_xattrs_and_deletes() {
	let (_dir, path, root) = root();
	let fs = filesystem(root, false);
	let context = Context::default();

	fs::create_dir(path.join("main")).unwrap();
	fs::write(path.join("main/file"), b"v1").unwrap();
	fs::hard_link(path.join("main/file"), path.join("main/hard")).unwrap();
	fs::create_dir(path.join("main/sub")).unwrap();
	fs::write(path.join("main/sub/nested"), b"nested-v1").unwrap();
	symlink("file", path.join("main/sym")).unwrap();
	let main_entry = fs
		.with(|state| state.lookup(&context, ROOT_ID, c"main"))
		.unwrap();
	let file_entry = fs
		.with(|state| state.lookup(&context, main_entry.inode, c"file"))
		.unwrap();
	fs.with(|state| state.set_xattr(&context, file_entry.inode, c"user.ver", b"1", 0))
		.unwrap();

	run(Volume::clone_tree(
		&fs,
		Path::new("/main"),
		Path::new("/feat"),
	))
	.unwrap();
	assert_eq!(
		run(Volume::clone_tree(
			&fs,
			Path::new("/main"),
			Path::new("/feat"),
		))
		.unwrap_err()
		.raw_os_error(),
		Some(libc::EEXIST)
	);

	// Mutate `/main` after cloning to `/feat`.
	fs::write(path.join("main/file"), b"v2").unwrap();
	fs::write(path.join("main/extra"), b"added").unwrap();
	fs::remove_file(path.join("main/sym")).unwrap();

	// `/feat` stays isolated at the cloned state, preserving hardlinks, xattrs, and symlinks.
	let feat_entry = fs
		.with(|state| state.lookup(&context, ROOT_ID, c"feat"))
		.unwrap();
	let feat_file = fs
		.with(|state| state.lookup(&context, feat_entry.inode, c"file"))
		.unwrap();
	let feat_hard = fs
		.with(|state| state.lookup(&context, feat_entry.inode, c"hard"))
		.unwrap();
	assert_eq!(feat_file.inode, feat_hard.inode);
	assert_eq!(
		fs.with(|state| state.get_xattr(&context, feat_file.inode, Some(c"user.ver"), 0))
			.unwrap(),
		b"1"
	);
	let feat_view = SubVolume::new(&fs, "/feat").unwrap();
	assert_eq!(
		run(Volume::read(&feat_view, Path::new("/file"))).unwrap(),
		b"v1"
	);
	assert_eq!(
		run(Volume::read(&feat_view, Path::new("/sub/nested"))).unwrap(),
		b"nested-v1"
	);
	assert!(run(Volume::stat(&feat_view, Path::new("/extra"))).is_err());
	assert_eq!(
		run(Volume::readlink(&feat_view, Path::new("/sym"))).unwrap(),
		b"file"
	);

	run(Volume::remove_all(&fs, Path::new("/feat"))).unwrap();
	assert!(!path.join("feat").exists());
}

#[test]
fn volume_walk_is_sorted_relative_and_does_not_follow_symlinks() {
	let (_dir, path, root) = root();
	fs::create_dir(path.join("sub")).unwrap();
	fs::write(path.join("readme"), b"read").unwrap();
	fs::write(path.join("sub/nested"), b"nested").unwrap();
	symlink("sub", path.join("link")).unwrap();
	let fs = filesystem(root, false);

	let entries = run(api::walk(&fs, Path::new("/"))).unwrap();
	let paths: Vec<PathBuf> = entries.iter().map(|entry| entry.path.clone()).collect();
	assert_eq!(
		paths,
		vec![
			PathBuf::from("link"),
			PathBuf::from("readme"),
			PathBuf::from("sub"),
			PathBuf::from("sub/nested"),
		]
	);
	assert!(!paths.contains(&PathBuf::from("link/nested")));
	let link = entries
		.iter()
		.find(|entry| entry.path == Path::new("link"))
		.unwrap();
	assert_eq!(link.attr.mode & 0o170000, 0o120000);
	let nested = entries
		.iter()
		.find(|entry| entry.path == Path::new("sub/nested"))
		.unwrap();
	assert_eq!(nested.attr.size, 6);

	let scoped = run(api::walk(&fs, Path::new("sub"))).unwrap();
	assert_eq!(scoped.len(), 1);
	assert_eq!(scoped[0].path, PathBuf::from("nested"));

	assert_eq!(
		run(api::walk(&fs, Path::new("/missing")))
			.unwrap_err()
			.raw_os_error(),
		Some(libc::ENOENT)
	);
	assert_eq!(
		run(api::walk(&fs, Path::new("/readme")))
			.unwrap_err()
			.raw_os_error(),
		Some(libc::ENOTDIR)
	);
	assert_eq!(
		run(api::walk(&fs, Path::new("/link")))
			.unwrap_err()
			.raw_os_error(),
		Some(libc::ENOTDIR)
	);
	let again = run(api::walk(&fs, Path::new("/"))).unwrap();
	assert_eq!(
		again
			.iter()
			.map(|entry| entry.path.clone())
			.collect::<Vec<_>>(),
		paths
	);
}

#[test]
fn volume_read_range_is_bounded_at_eof_and_never_overflows() {
	let (_dir, path, root) = root();
	fs::create_dir(path.join("dir")).unwrap();
	fs::write(path.join("text"), b"0123456789").unwrap();
	symlink("text", path.join("link")).unwrap();
	let fs = filesystem(root, false);

	assert_eq!(
		run(Volume::read_range(&fs, Path::new("/text"), 0, 4)).unwrap(),
		b"0123"
	);
	assert_eq!(
		run(Volume::read_range(&fs, Path::new("/text"), 6, 100)).unwrap(),
		b"6789"
	);
	assert!(
		run(Volume::read_range(&fs, Path::new("/text"), 10, 4))
			.unwrap()
			.is_empty()
	);
	assert!(
		run(Volume::read_range(&fs, Path::new("/text"), u64::MAX, 4))
			.unwrap()
			.is_empty()
	);
	assert!(
		run(Volume::read_range(&fs, Path::new("/text"), 3, 0))
			.unwrap()
			.is_empty()
	);
	assert_eq!(
		run(Volume::read_range(&fs, Path::new("/text"), 2, usize::MAX)).unwrap(),
		b"23456789"
	);
	assert_eq!(
		run(Volume::read_range(&fs, Path::new("/missing"), 0, 1))
			.unwrap_err()
			.raw_os_error(),
		Some(libc::ENOENT)
	);
	assert_eq!(
		run(Volume::read_range(&fs, Path::new("/dir"), 0, 1))
			.unwrap_err()
			.raw_os_error(),
		Some(libc::EISDIR)
	);
	assert_eq!(
		run(Volume::read_range(&fs, Path::new("/link"), 0, 1))
			.unwrap_err()
			.raw_os_error(),
		Some(libc::ELOOP)
	);
}

#[test]
fn diff_trees_compares_content_and_copied_trees() {
	let (_dir, path, root) = root();
	let fs = filesystem(root, false);

	fs::create_dir_all(path.join("base/sub")).unwrap();
	fs::write(path.join("base/keep"), b"keep").unwrap();
	fs::write(path.join("base/edit"), b"AAAA").unwrap();
	fs::write(path.join("base/remove"), b"gone").unwrap();
	fs::write(path.join("base/kind"), b"file").unwrap();
	fs::write(path.join("base/sub/nested"), b"one!").unwrap();
	fs::write(path.join("base/sub/removed"), b"old!").unwrap();
	symlink("keep", path.join("base/link")).unwrap();
	run(Volume::clone_tree(
		&fs,
		Path::new("/base"),
		Path::new("/work"),
	))
	.unwrap();

	// Detect same-size edits with unchanged mtime; ignore copied inode/ctime.
	let original_mtime = fs::metadata(path.join("work/edit"))
		.unwrap()
		.modified()
		.unwrap();
	fs::write(path.join("work/edit"), b"BBBB").unwrap();
	OpenOptions::new()
		.write(true)
		.open(path.join("work/edit"))
		.unwrap()
		.set_times(FileTimes::new().set_modified(original_mtime))
		.unwrap();
	fs::write(path.join("work/sub/nested"), b"two!").unwrap();
	fs::write(path.join("work/add"), b"new").unwrap();
	fs::write(path.join("work/sub/added"), b"new").unwrap();
	fs::remove_file(path.join("work/remove")).unwrap();
	fs::remove_file(path.join("work/sub/removed")).unwrap();
	fs::remove_file(path.join("work/kind")).unwrap();
	fs::create_dir(path.join("work/kind")).unwrap();
	fs::write(path.join("work/kind/child"), b"x").unwrap();
	fs::remove_file(path.join("work/link")).unwrap();
	symlink("add", path.join("work/link")).unwrap();

	let diff = run(diff_trees(
		&fs,
		Path::new("/base"),
		Path::new("/work"),
		Path::new("/"),
	))
	.unwrap();
	let changed: Vec<(PathBuf, DiffKind)> = diff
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

	let scoped = run(diff_trees(
		&fs,
		Path::new("/base"),
		Path::new("/work"),
		Path::new("sub"),
	))
	.unwrap();
	assert_eq!(
		scoped
			.into_iter()
			.map(|entry| (entry.path, entry.kind))
			.collect::<Vec<_>>(),
		vec![
			(PathBuf::from("added"), DiffKind::Added),
			(PathBuf::from("nested"), DiffKind::Modified),
			(PathBuf::from("removed"), DiffKind::Removed),
		]
	);

	assert!(
		run(diff_trees(
			&fs,
			Path::new("/base"),
			Path::new("/work"),
			Path::new("/missing"),
		))
		.is_err()
	);
	assert!(
		run(diff_trees(
			&fs,
			Path::new("/missing_a"),
			Path::new("/missing_b"),
			Path::new("/"),
		))
		.is_err()
	);
}

#[test]
fn volume_path_operations_and_confinement() {
	let (_dir, _path, root) = root();
	let fs = filesystem(root, false);

	assert!(
		completion::block_on(Volume::read(&fs, Path::new("../outside")))
			.unwrap()
			.is_err()
	);

	completion::block_on(fs.create_dir_all(Path::new("/a/b/c")))
		.unwrap()
		.unwrap();
	completion::block_on(Volume::write(&fs, Path::new("a/b/c/hello.txt"), b"world"))
		.unwrap()
		.unwrap();
	assert_eq!(
		completion::block_on(Volume::read(&fs, Path::new("/a/b/c/hello.txt")))
			.unwrap()
			.unwrap(),
		b"world"
	);
	assert_eq!(
		completion::block_on(fs.stat(Path::new("a/b/c/hello.txt")))
			.unwrap()
			.unwrap()
			.size,
		5
	);

	let copied =
		completion::block_on(fs.copy(Path::new("a/b/c/hello.txt"), Path::new("a/b/c/copied.txt")))
			.unwrap()
			.unwrap();
	assert_eq!(copied, 5);
	assert_eq!(
		completion::block_on(Volume::read(&fs, Path::new("a/b/c/copied.txt")))
			.unwrap()
			.unwrap(),
		b"world"
	);

	completion::block_on(Volume::rename(
		&fs,
		Path::new("a/b/c/copied.txt"),
		Path::new("a/b/moved.txt"),
	))
	.unwrap()
	.unwrap();
	completion::block_on(Volume::symlink(
		&fs,
		Path::new("moved.txt"),
		Path::new("a/b/link.txt"),
	))
	.unwrap()
	.unwrap();
	assert_eq!(
		completion::block_on(Volume::readlink(&fs, Path::new("a/b/link.txt")))
			.unwrap()
			.unwrap(),
		b"moved.txt"
	);

	let names: Vec<PathBuf> = completion::block_on(fs.list(Path::new("a/b")))
		.unwrap()
		.unwrap()
		.into_iter()
		.map(|entry| entry.path)
		.collect();
	assert_eq!(
		names,
		vec![
			PathBuf::from("c"),
			PathBuf::from("link.txt"),
			PathBuf::from("moved.txt"),
		]
	);

	completion::block_on(fs.remove_file(Path::new("a/b/link.txt")))
		.unwrap()
		.unwrap();
	completion::block_on(fs.remove_all(Path::new("a")))
		.unwrap()
		.unwrap();
	assert!(
		completion::block_on(fs.list(Path::new("/")))
			.unwrap()
			.unwrap()
			.is_empty()
	);
}

#[test]
fn path_xattrs_search_and_external_changes() {
	use api::sig::{XATTR_SIG_NAME, decode_sig_xattr};
	use api::{IndexOptions, SearchQuery, search_volume};
	let (_scratch, host, root) = root();
	let fs = filesystem(root, false).with_index(IndexOptions::default());
	run(async {
		let path = Path::new("/text");
		let mut data = b"padding\n".repeat(3000);
		data.extend_from_slice(b"a Needle end\n");
		Volume::write(&fs, path, &data).await.unwrap();
		Volume::setxattr(&fs, path, c"user.test", b"value", 0)
			.await
			.unwrap();
		assert_eq!(
			Volume::getxattr(&fs, path, c"user.test").await.unwrap(),
			b"value"
		);
		Volume::removexattr(&fs, path, c"user.test").await.unwrap();
		assert!(Volume::getxattr(&fs, path, c"user.test").await.is_err());
		let attr = Volume::stat(&fs, path).await.unwrap();
		let raw = Volume::getxattr(&fs, path, XATTR_SIG_NAME).await.unwrap();
		assert!(decode_sig_xattr(&attr, &raw).is_some());
		fs.search_index().unwrap().clear();
		let matches = search_volume(
			&fs,
			fs.search_index(),
			Path::new("/"),
			&SearchQuery::new("Needle"),
		)
		.await
		.unwrap();
		assert_eq!(matches.len(), 1);
		assert_eq!((matches[0].line, matches[0].column), (3001, 3));
		assert_eq!(matches[0].line_text, "a Needle end");
		fs::write(host.join("text"), b"new external text\n").unwrap();
		assert!(decode_sig_xattr(&Volume::stat(&fs, path).await.unwrap(), &raw).is_none());
		fs.search_index().unwrap().notify_reset();
		let found = search_volume(
			&fs,
			fs.search_index(),
			Path::new("/"),
			&SearchQuery::new("external"),
		)
		.await
		.unwrap();
		assert_eq!(found.len(), 1);
		assert_eq!((found[0].line, found[0].column), (1, 5));
	});
}

#[test]
fn indexed_search_clone_tree_preserves_xattrs() {
	use api::sig::XATTR_SIG_NAME;
	use api::{IndexOptions, SearchQuery, search_volume};
	let scratch = Scratch::new();
	let host = scratch.path().join("root");
	fs::create_dir(&host).unwrap();
	let fs = PassthroughFs::new(File::open(&host).unwrap(), false)
		.unwrap()
		.with_index(IndexOptions::default());
	run(async {
		Volume::create_dir_all(&fs, Path::new("/main"))
			.await
			.unwrap();
		let path = Path::new("/main/text");
		Volume::write(&fs, path, b"old snapshot text\n")
			.await
			.unwrap();
		let raw = Volume::getxattr(&fs, path, XATTR_SIG_NAME).await.unwrap();
		assert!(!raw.is_empty());
		Volume::clone_tree(&fs, Path::new("/main"), Path::new("/snap"))
			.await
			.unwrap();
		Volume::write(&fs, path, b"new text\n").await.unwrap();
		let snap_raw = Volume::getxattr(&fs, Path::new("/snap/text"), XATTR_SIG_NAME)
			.await
			.unwrap();
		assert_eq!(snap_raw, raw);
		let found = search_volume(
			&fs,
			fs.search_index(),
			Path::new("/snap"),
			&SearchQuery::new("snapshot"),
		)
		.await
		.unwrap();
		assert_eq!(found.len(), 1);
		assert_eq!((found[0].line, found[0].column), (1, 5));
	});
}

struct SearchReads<'a> {
	fs: &'a PassthroughFs,
	ranges: std::cell::RefCell<Vec<u64>>,
}

impl Volume for SearchReads<'_> {
	async fn list(&self, path: &Path) -> io::Result<Vec<api::WalkEntry>> {
		Volume::list(self.fs, path).await
	}
	async fn getxattr(&self, path: &Path, name: &std::ffi::CStr) -> io::Result<Vec<u8>> {
		Volume::getxattr(self.fs, path, name).await
	}
	async fn read(&self, _path: &Path) -> io::Result<Vec<u8>> {
		panic!("indexed search must not read the whole file")
	}
	async fn read_range(&self, path: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
		self.ranges.borrow_mut().push(offset);
		self.fs.read_range(path, offset, len.min(97)).await
	}
}

#[test]
fn list_is_sorted_single_component_and_does_not_follow_symlinks() {
	let (_scratch, host, root) = root();
	fs::create_dir(host.join("sub")).unwrap();
	fs::write(host.join("sub/inside.txt"), b"x").unwrap();
	fs::write(host.join("alpha.txt"), b"a").unwrap();
	symlink("sub", host.join("link")).unwrap();
	let fs = filesystem(root, false);
	run(async {
		let entries = Volume::list(&fs, Path::new("/")).await.unwrap();
		let paths: Vec<_> = entries.iter().map(|e| e.path.as_path()).collect();
		assert_eq!(
			paths,
			vec![Path::new("alpha.txt"), Path::new("link"), Path::new("sub")]
		);
		assert_eq!(entries[1].attr.mode & 0o170000, 0o120000);
		assert_eq!(
			Volume::list(&fs, Path::new("/missing"))
				.await
				.unwrap_err()
				.raw_os_error(),
			Some(libc::ENOENT)
		);
		assert_eq!(
			Volume::list(&fs, Path::new("/alpha.txt"))
				.await
				.unwrap_err()
				.raw_os_error(),
			Some(libc::ENOTDIR)
		);
		assert_eq!(
			Volume::list(&fs, Path::new("/link"))
				.await
				.unwrap_err()
				.raw_os_error(),
			Some(libc::ENOTDIR)
		);
	});
}

#[test]
fn indexed_read_ranges_skip_nonmatching_pages() {
	use api::{IndexOptions, SearchQuery, search_volume};
	let (_scratch, _host, root) = root();
	let fs = filesystem(root, false).with_index(IndexOptions::default());
	run(async {
		let mut data = b"padding\n".repeat(4096);
		data.extend_from_slice(b"unique Needle end\n");
		Volume::write(&fs, Path::new("/text"), &data).await.unwrap();
		fs.search_index().unwrap().clear();
		let counted = SearchReads {
			fs: &fs,
			ranges: std::cell::RefCell::new(Vec::new()),
		};
		let found = search_volume(
			&counted,
			fs.search_index(),
			Path::new("/"),
			&SearchQuery::new("Needle"),
		)
		.await
		.unwrap();
		assert_eq!(found.len(), 1);
		assert_eq!((found[0].line, found[0].column), (4097, 8));
		assert!(
			counted
				.ranges
				.borrow()
				.iter()
				.all(|&offset| offset >= 6 * 4096)
		);
		counted.ranges.borrow_mut().clear();
		assert!(
			search_volume(
				&counted,
				fs.search_index(),
				Path::new("/"),
				&SearchQuery::new("ZZnotpresentZZ"),
			)
			.await
			.unwrap()
			.is_empty()
		);
		assert!(counted.ranges.borrow().is_empty());
	});
}

#[test]
fn path_xattrs_respect_namespace_root_and_symlinks() {
	let (_scratch, host, root) = root();
	let fs = filesystem(root, false);
	fs::write(host.join("target"), b"data").unwrap();
	symlink("target", host.join("link")).unwrap();
	run(async {
		Volume::setxattr(&fs, Path::new("/"), c"user.root", b"value", 0)
			.await
			.unwrap();
		assert_eq!(
			Volume::getxattr(&fs, Path::new("/"), c"user.root")
				.await
				.unwrap(),
			b"value"
		);
		assert_eq!(
			Volume::getxattr(&fs, Path::new("/link"), c"user.root")
				.await
				.unwrap_err()
				.raw_os_error(),
			Some(libc::ENODATA)
		);
		assert_eq!(
			Volume::setxattr(&fs, Path::new("/link"), c"user.root", b"value", 0)
				.await
				.unwrap_err()
				.raw_os_error(),
			Some(libc::EPERM)
		);
		assert_eq!(
			Volume::getxattr(&fs, Path::new("/target"), c"security.hidden")
				.await
				.unwrap_err()
				.raw_os_error(),
			Some(libc::ENODATA)
		);
	});
}

struct RestartReads<'a> {
	fs: &'a PassthroughFs,
	lists: std::cell::Cell<usize>,
	reads: std::cell::RefCell<Vec<PathBuf>>,
	xattrs: std::cell::RefCell<Vec<PathBuf>>,
}
impl Volume for RestartReads<'_> {
	async fn list(&self, path: &Path) -> io::Result<Vec<api::WalkEntry>> {
		self.lists.set(self.lists.get() + 1);
		Volume::list(self.fs, path).await
	}
	async fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
		self.reads.borrow_mut().push(path.to_owned());
		Volume::read(self.fs, path).await
	}
	async fn getxattr(&self, path: &Path, name: &std::ffi::CStr) -> io::Result<Vec<u8>> {
		self.xattrs.borrow_mut().push(path.to_owned());
		Volume::getxattr(self.fs, path, name).await
	}
	async fn setxattr(
		&self,
		path: &Path,
		name: &std::ffi::CStr,
		value: &[u8],
		flags: u32,
	) -> io::Result<()> {
		Volume::setxattr(self.fs, path, name, value, flags).await
	}
}

#[test]
fn search_root_snapshots_survive_restart_and_reconcile_only_offline_changes() {
	use api::IndexOptions;
	let (_scratch, host, root) = root();
	let fs = filesystem(root, false).with_index(IndexOptions::default());
	run(async {
		Volume::write(&fs, Path::new("/same"), b"same\n")
			.await
			.unwrap();
		Volume::write(&fs, Path::new("/changed"), b"old\n")
			.await
			.unwrap();
		fs.search_index()
			.unwrap()
			.indexed_walk(&fs, Path::new("/"))
			.await
			.unwrap();
	});
	drop(fs);
	let fs = filesystem(File::open(&host).unwrap(), false).with_index(IndexOptions::default());
	let counted = RestartReads {
		fs: &fs,
		lists: std::cell::Cell::new(0),
		reads: Default::default(),
		xattrs: Default::default(),
	};
	run(async {
		assert_eq!(
			fs.search_index()
				.unwrap()
				.indexed_walk(&counted, Path::new("/"))
				.await
				.unwrap()
				.len(),
			2
		);
		assert!(counted.reads.borrow().is_empty());
		assert!(counted.xattrs.borrow().iter().all(|p| p == Path::new("/")));
		fs.search_index()
			.unwrap()
			.indexed_walk(&counted, Path::new("/"))
			.await
			.unwrap();
		assert_eq!(counted.lists.get(), 1);
	});
	drop(fs);
	fs::write(host.join("changed"), b"new\n").unwrap();
	let fs = filesystem(File::open(&host).unwrap(), false).with_index(IndexOptions::default());
	let counted = RestartReads {
		fs: &fs,
		lists: std::cell::Cell::new(0),
		reads: Default::default(),
		xattrs: Default::default(),
	};
	run(async {
		fs.search_index()
			.unwrap()
			.indexed_walk(&counted, Path::new("/"))
			.await
			.unwrap();
		assert_eq!(*counted.reads.borrow(), [PathBuf::from("/changed")]);
	});
}

#[test]
fn save_and_restore_across_relocated_roots_preserves_inodes_renames_and_handles() {
	let scratch = Scratch::new();
	let host_a = scratch.path().join("nfs-a");
	let host_b = scratch.path().join("nfs-b");
	fs::create_dir(&host_a).unwrap();
	fs::create_dir(&host_b).unwrap();

	let fs_a = filesystem(File::open(&host_a).unwrap(), false);
	let ctx = Context::default();

	let (saved, sub2_ino, file_ino, file_fh, dir_fh) = run(async {
		let sub = fs_a.mkdir(&ctx, ROOT_ID, c"sub", 0o755, 0).await.unwrap();
		let inner = fs_a
			.mkdir(&ctx, sub.inode, c"inner", 0o755, 0)
			.await
			.unwrap();
		let (created, fh, _) = fs_a
			.create(
				&ctx,
				inner.inode,
				c"draft.txt",
				api::CreateArgs {
					mode: 0o644,
					umask: 0,
					flags: (libc::O_CREAT | libc::O_RDWR) as u32,
					fuse_flags: 0,
				},
			)
			.await
			.unwrap();
		fs_a.state
			.borrow()
			.write(fh, 0, b"host-a-data")
			.await
			.unwrap();

		// Rename top-level dir `sub` -> `renamed` (which must update `inner` and
		// `draft.txt` paths!), then forget intermediate `inner` (`lookups` -> 0)
		// while keeping `renamed` (`lookups` == 1) and `draft.txt` open!
		Fuse::rename(&fs_a, &ctx, ROOT_ID, c"sub", ROOT_ID, c"renamed", 0)
			.await
			.unwrap();
		let sub2 = fs_a.lookup(&ctx, ROOT_ID, c"renamed").await.unwrap();
		fs_a.forget(&ctx, sub.inode, 1).await;
		fs_a.forget(&ctx, inner.inode, 1).await;

		let dir_fh = fs_a.opendir(&ctx, ROOT_ID).await.unwrap();
		let state = fs_a.save_state().await.unwrap();
		(state, sub2.inode, created.inode, fh, dir_fh)
	});
	drop(fs_a);

	// Copy directory tree to `host_b` (completely fresh host `st_ino`s!).
	fs::create_dir_all(host_b.join("renamed/inner")).unwrap();
	fs::copy(
		host_a.join("renamed/inner/draft.txt"),
		host_b.join("renamed/inner/draft.txt"),
	)
	.unwrap();

	let fs_b = filesystem(File::open(&host_b).unwrap(), false);
	fs_b.restore_state(&saved).unwrap();

	run(async {
		// Old inode IDs and open handles continue working seamlessly on Host B.
		let (attr, _) = fs_b.getattr(&ctx, file_ino, Some(file_fh)).await.unwrap();
		assert_eq!(attr.ino, file_ino);
		assert_eq!(attr.size, 11);

		let mut buf = [0u8; 32];
		let n = fs_b
			.state
			.borrow()
			.read(file_fh, 0, &mut buf)
			.await
			.unwrap();
		assert_eq!(&buf[..n], b"host-a-data");
		fs_b.state
			.borrow()
			.write(file_fh, n as u64, b"+host-b")
			.await
			.unwrap();

		let entries = fs_b.readdir(&ctx, ROOT_ID, dir_fh, 4096, 0).await.unwrap();
		assert!(
			entries
				.iter()
				.any(|e| e.name == b"renamed" && e.ino == sub2_ino)
		);

		fs_b.release(&ctx, file_ino, 0, file_fh).await.unwrap();
		fs_b.releasedir(&ctx, ROOT_ID, dir_fh).await.unwrap();
	});
	assert_eq!(
		fs::read(host_b.join("renamed/inner/draft.txt")).unwrap(),
		b"host-a-data+host-b"
	);
}

#[test]
fn save_refuses_open_unlinked_file() {
	let (_scratch, _host, root) = root();
	let fs = filesystem(root, false);
	let ctx = Context::default();

	run(async {
		let (_entry, _fh, _) = fs
			.create(
				&ctx,
				ROOT_ID,
				c"temp.txt",
				api::CreateArgs {
					mode: 0o600,
					umask: 0,
					flags: (libc::O_CREAT | libc::O_RDWR) as u32,
					fuse_flags: 0,
				},
			)
			.await
			.unwrap();
		fs.unlink(&ctx, ROOT_ID, c"temp.txt").await.unwrap();
		let err = fs.save_state().await.unwrap_err();
		assert_eq!(err.kind(), io::ErrorKind::Unsupported);
	});
}

#[cfg(target_os = "linux")]
#[test]
fn fuse_handle_killpriv_v2() {
	use crate::abi::{
		FATTR_KILL_SUIDGID, FUSE_HANDLE_KILLPRIV_V2, FUSE_OPEN_KILL_SUIDGID, FUSE_PARALLEL_DIROPS,
		FUSE_WRITE_KILL_SUIDGID,
	};

	let (_dir, path, root) = root();
	let ctx = Context::default();
	let fs = filesystem(root, false);

	let caps = run(Fuse::init(&fs, u32::MAX)).unwrap();
	assert_eq!(
		caps & (FUSE_HANDLE_KILLPRIV_V2 | FUSE_PARALLEL_DIROPS),
		FUSE_HANDLE_KILLPRIV_V2 | FUSE_PARALLEL_DIROPS
	);

	// A write carrying FUSE_WRITE_KILL_SUIDGID clears both setuid and setgid.
	fs::write(path.join("written"), b"data").unwrap();
	fs::set_permissions(path.join("written"), fs::Permissions::from_mode(0o6755)).unwrap();
	let entry = run(fs.lookup(&ctx, ROOT_ID, c"written")).unwrap();
	let (fh, _) = run(fs.open(&ctx, entry.inode, libc::O_RDWR as u32, 0)).unwrap();
	let mut guest = Guest::new(4, vec![Extent { offset: 0, len: 4 }]);
	guest.bytes().copy_from_slice(b"next");
	assert_eq!(
		run(Fuse::write(
			&fs,
			&ctx,
			entry.inode,
			fh,
			&mut guest,
			4,
			0,
			FUSE_WRITE_KILL_SUIDGID,
		))
		.unwrap(),
		4
	);
	run(fs.release(&ctx, entry.inode, 0, fh)).unwrap();
	assert_eq!(
		fs::metadata(path.join("written")).unwrap().mode() & 0o6000,
		0
	);

	// A truncating setattr carrying FATTR_KILL_SUIDGID clears both bits.
	fs::write(path.join("truncated"), b"data").unwrap();
	fs::set_permissions(path.join("truncated"), fs::Permissions::from_mode(0o6755)).unwrap();
	let entry = run(fs.lookup(&ctx, ROOT_ID, c"truncated")).unwrap();
	let (attr, _) = run(Fuse::setattr(
		&fs,
		&ctx,
		entry.inode,
		Attr {
			size: 2,
			..Attr::default()
		},
		None,
		FATTR_SIZE | FATTR_KILL_SUIDGID,
	))
	.unwrap();
	assert_eq!(attr.size, 2);
	assert_eq!(attr.mode & 0o6000, 0);

	// setgid without group-execute is preserved, as clear_suid_sgid specifies.
	fs::write(path.join("sgid"), b"data").unwrap();
	fs::set_permissions(path.join("sgid"), fs::Permissions::from_mode(0o2644)).unwrap();
	let entry = run(fs.lookup(&ctx, ROOT_ID, c"sgid")).unwrap();
	let (attr, _) = run(Fuse::setattr(
		&fs,
		&ctx,
		entry.inode,
		Attr {
			size: 2,
			..Attr::default()
		},
		None,
		FATTR_SIZE | FATTR_KILL_SUIDGID,
	))
	.unwrap();
	assert_eq!(attr.mode & 0o7777, 0o2644);

	// An O_TRUNC open carrying FUSE_OPEN_KILL_SUIDGID clears both bits.
	fs::write(path.join("opened"), b"data").unwrap();
	fs::set_permissions(path.join("opened"), fs::Permissions::from_mode(0o6755)).unwrap();
	let entry = run(fs.lookup(&ctx, ROOT_ID, c"opened")).unwrap();
	let (fh, _) = run(fs.open(
		&ctx,
		entry.inode,
		libc::O_RDWR as u32 | libc::O_TRUNC as u32,
		FUSE_OPEN_KILL_SUIDGID,
	))
	.unwrap();
	run(fs.release(&ctx, entry.inode, 0, fh)).unwrap();
	assert_eq!(
		fs::metadata(path.join("opened")).unwrap().mode() & 0o6000,
		0
	);
}
