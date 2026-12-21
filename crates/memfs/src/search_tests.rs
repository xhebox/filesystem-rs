use crate::tests::block_on;
use api::sig::XATTR_SIG_NAME;
use api::{IndexOptions, SearchIndex, SearchQuery, Volume, WalkEntry, search_volume};
use std::cell::RefCell;
use std::ffi::CStr;
use std::io;
use std::path::{Path, PathBuf};

use std::sync::atomic::{AtomicUsize, Ordering};

use crate::MemFs;

struct Counted<'a> {
	fs: &'a MemFs,
	index: SearchIndex,
	lists: AtomicUsize,
	reads: RefCell<Vec<PathBuf>>,
	xattrs: RefCell<Vec<PathBuf>>,
	ranges: RefCell<Vec<PathBuf>>,
}
impl<'a> Counted<'a> {
	fn new(fs: &'a MemFs) -> Self {
		Self::with_options(fs, IndexOptions::default())
	}

	fn with_options(fs: &'a MemFs, options: IndexOptions) -> Self {
		Self {
			fs,
			index: SearchIndex::new(options),
			lists: AtomicUsize::new(0),
			reads: RefCell::default(),
			xattrs: RefCell::default(),
			ranges: RefCell::default(),
		}
	}
}
impl Volume for Counted<'_> {
	async fn list(&self, path: &Path) -> io::Result<Vec<WalkEntry>> {
		self.lists.fetch_add(1, Ordering::Relaxed);
		let mut yielded = false;
		std::future::poll_fn(|cx| {
			if yielded {
				std::task::Poll::Ready(())
			} else {
				yielded = true;
				cx.waker().wake_by_ref();
				std::task::Poll::Pending
			}
		})
		.await;
		Volume::list(self.fs, path).await
	}
	async fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
		self.reads.borrow_mut().push(path.to_owned());
		Volume::read(self.fs, path).await
	}
	async fn read_range(&self, path: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
		self.ranges.borrow_mut().push(path.to_owned());
		self.fs.read_range(path, offset, len).await
	}
	async fn getxattr(&self, path: &Path, name: &CStr) -> io::Result<Vec<u8>> {
		self.xattrs.borrow_mut().push(path.to_owned());
		Volume::getxattr(self.fs, path, name).await
	}
	async fn setxattr(&self, path: &Path, name: &CStr, raw: &[u8], flags: u32) -> io::Result<()> {
		Volume::setxattr(self.fs, path, name, raw, flags).await
	}
}

#[test]
fn search_reconciles_once_and_restores_unchanged_files_without_reads() {
	block_on(async {
		let fs = MemFs::new(false);
		let root = Path::new("/");
		Volume::write(&fs, Path::new("/matching"), b"Needle\n")
			.await
			.unwrap();
		Volume::write(&fs, Path::new("/other"), b"unrelated\n")
			.await
			.unwrap();
		let first = Counted::new(&fs);
		assert_eq!(
			search_volume(
				&first,
				Some(&first.index),
				root,
				&SearchQuery::new("Needle")
			)
			.await
			.unwrap()
			.len(),
			1
		);
		let xattrs = first.xattrs.borrow().len();
		let reads = first.reads.borrow().len();
		assert_eq!(
			first.index.indexed_walk(&first, root).await.unwrap().len(),
			2
		);
		assert_eq!(
			search_volume(
				&first,
				Some(&first.index),
				root,
				&SearchQuery::new("Needle")
			)
			.await
			.unwrap()
			.len(),
			1
		);
		assert_eq!(first.lists.load(Ordering::Relaxed), 1);
		assert_eq!(first.xattrs.borrow().len(), xattrs);
		assert_eq!(first.reads.borrow().len(), reads);
		assert!(
			first
				.ranges
				.borrow()
				.iter()
				.all(|p| p == Path::new("/matching"))
		);
		let restart = Counted::new(&fs);
		restart.index.indexed_walk(&restart, root).await.unwrap();
		assert!(restart.reads.borrow().is_empty());
		assert!(restart.xattrs.borrow().iter().all(|p| p == root));
		Volume::write(&fs, Path::new("/other"), b"different\n")
			.await
			.unwrap();
		let changed = Counted::new(&fs);
		changed.index.indexed_walk(&changed, root).await.unwrap();
		assert_eq!(*changed.reads.borrow(), [PathBuf::from("/other")]);
	});
}

#[test]
fn index_persists_loads_and_receives_live_mutations() {
	block_on(async {
		let fs = MemFs::new(false).with_index(IndexOptions::default());
		let root = Path::new("/");
		Volume::create_dir_all(&fs, Path::new("/src/sub"))
			.await
			.unwrap();
		Volume::write(&fs, Path::new("/src/sub/file"), b"Needle\n")
			.await
			.unwrap();
		assert!(
			!Volume::getxattr(&fs, Path::new("/src/sub/file"), XATTR_SIG_NAME)
				.await
				.unwrap()
				.is_empty()
		);
		let idx = fs.search_index().unwrap();
		idx.notify_reset();
		idx.indexed_walk(&fs, root).await.unwrap();
		Volume::clone_tree(&fs, Path::new("/src"), Path::new("/snap"))
			.await
			.unwrap();
		Volume::rename(&fs, Path::new("/src"), Path::new("/moved"))
			.await
			.unwrap();
		assert_eq!(
			search_volume(
				&fs,
				Some(idx),
				Path::new("/moved"),
				&SearchQuery::new("Needle")
			)
			.await
			.unwrap()[0]
				.path,
			Path::new("/moved/sub/file")
		);
		Volume::remove_all(&fs, Path::new("/moved")).await.unwrap();
		assert!(
			idx.indexed_walk(&fs, Path::new("/moved"))
				.await
				.unwrap()
				.is_empty()
		);
		Volume::rename(&fs, Path::new("/snap"), Path::new("/src"))
			.await
			.unwrap();
		assert_eq!(
			search_volume(&fs, Some(idx), root, &SearchQuery::new("Needle"))
				.await
				.unwrap()
				.len(),
			1
		);
		Volume::remove_file(&fs, Path::new("/src/sub/file"))
			.await
			.unwrap();
		assert!(
			search_volume(&fs, Some(idx), root, &SearchQuery::new("Needle"))
				.await
				.unwrap()
				.is_empty()
		);
		Volume::write(&fs, Path::new("/src/sub/new"), b"Needle again\n")
			.await
			.unwrap();
		assert_eq!(
			search_volume(&fs, Some(idx), root, &SearchQuery::new("Needle"))
				.await
				.unwrap()
				.len(),
			1
		);
	});
}

#[test]
fn concurrent_first_access_reconciles_only_once() {
	use std::future::Future;
	use std::task::Poll;
	let fs = MemFs::new(false);
	let counted = Counted::new(&fs);
	block_on(async {
		let mut left = std::pin::pin!(counted.index.indexed_walk(&counted, Path::new("/")));
		let mut right = std::pin::pin!(counted.index.indexed_walk(&counted, Path::new("/")));
		let mut left_done = false;
		let mut right_done = false;
		std::future::poll_fn(|cx| {
			if !left_done && let Poll::Ready(result) = left.as_mut().poll(cx) {
				result.unwrap();
				left_done = true;
			}
			if !right_done && let Poll::Ready(result) = right.as_mut().poll(cx) {
				result.unwrap();
				right_done = true;
			}
			if left_done && right_done {
				Poll::Ready(())
			} else {
				Poll::Pending
			}
		})
		.await;
	});
	assert_eq!(counted.lists.load(Ordering::Relaxed), 1);
}

#[test]
fn reconciliation_skips_oversized_files_and_excluded_subtrees_without_reading() {
	block_on(async {
		let fs = MemFs::new(false);
		let root = Path::new("/");
		Volume::create_dir_all(&fs, Path::new("/.git/objects/pack"))
			.await
			.unwrap();
		Volume::write(&fs, Path::new("/.git/config"), b"Needle in config\n")
			.await
			.unwrap();
		Volume::write(
			&fs,
			Path::new("/.git/objects/pack/pack-1.pack"),
			b"Needle in git pack\n",
		)
		.await
		.unwrap();
		Volume::write(&fs, Path::new("/small.txt"), b"Needle in small\n")
			.await
			.unwrap();
		Volume::write(&fs, Path::new("/huge.bin"), &[b'X'; 128])
			.await
			.unwrap();

		let counted = Counted::with_options(
			&fs,
			IndexOptions {
				max_file_size: 64,
				skip_trees: &[".git/objects"],
				..IndexOptions::default()
			},
		);

		let hits = search_volume(
			&counted,
			Some(&counted.index),
			root,
			&SearchQuery::new("Needle"),
		)
		.await
		.unwrap();
		let hit_paths: Vec<_> = hits.iter().map(|m| m.path.as_path()).collect();
		assert_eq!(
			hit_paths,
			vec![Path::new("/.git/config"), Path::new("/small.txt")]
		);

		let read_paths = counted.reads.borrow().clone();
		assert!(
			!read_paths.iter().any(|p| p == Path::new("/huge.bin")),
			"oversized file must never be read into memory during reconciliation: {read_paths:?}"
		);
		assert!(
			!read_paths.iter().any(|p| p.starts_with("/.git/objects")),
			"excluded subtree must never be read during reconciliation: {read_paths:?}"
		);

		let walked: Vec<_> = counted
			.index
			.indexed_walk(&counted, root)
			.await
			.unwrap()
			.into_iter()
			.map(|e| e.path)
			.collect();
		assert!(walked.contains(&PathBuf::from("huge.bin")));
		assert!(walked.contains(&PathBuf::from(".git/config")));
		assert!(!walked.iter().any(|p| p.starts_with(".git/objects")));
	});
}

#[test]
fn list_is_sorted_single_component_and_does_not_follow_symlinks() {
	block_on(async {
		let fs = MemFs::new(false);
		Volume::create_dir(&fs, Path::new("/sub")).await.unwrap();
		Volume::write(&fs, Path::new("/sub/inside.txt"), b"x")
			.await
			.unwrap();
		Volume::write(&fs, Path::new("/alpha.txt"), b"a")
			.await
			.unwrap();
		Volume::symlink(&fs, Path::new("/sub"), Path::new("/link"))
			.await
			.unwrap();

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
