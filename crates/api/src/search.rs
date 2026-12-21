//! Literal search with stamped page signatures and range verification.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CStr;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::Attr;
use crate::volume::{Volume, WalkEntry, Walker};

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;

/// Stamped page-signature format and hashing primitives.
pub mod sig {
	use crate::Attr;
	use std::ffi::CStr;

	pub const SEARCH_PAGE_SIZE: usize = 4096;
	pub const SEARCH_OVERLAP: usize = 64;
	pub const SIG_BYTES: usize = 64;
	pub const XATTR_SIG_NAME: &CStr = c"user.boxfs.sig";
	pub type PageSig = [u8; SIG_BYTES];

	fn gram_buckets(gram: &[u8], folded: bool, out: &mut Vec<usize>) {
		let mut a = 2166136261u32;
		let mut b = 5381u32;
		for &byte in gram {
			let byte = if folded {
				byte.to_ascii_lowercase()
			} else {
				byte
			};
			a = (a ^ u32::from(byte)).wrapping_mul(16777619);
			b = b.wrapping_mul(33) ^ u32::from(byte);
		}
		let (base, width) = if folded { (0, 384) } else { (384, 128) };
		out.push(base + a as usize % width);
		if gram.len() == 3 {
			out.push(base + b as usize % width);
		}
	}

	pub fn compute_page_sig(window: &[u8]) -> PageSig {
		let mut out = [0; SIG_BYTES];
		let mut buckets = Vec::new();
		for gram in window.windows(2) {
			gram_buckets(gram, true, &mut buckets);
		}
		for gram in window.windows(3) {
			gram_buckets(gram, true, &mut buckets);
			gram_buckets(gram, false, &mut buckets);
		}
		for b in buckets {
			out[b / 8] |= 1 << (b % 8);
		}
		out
	}

	pub fn compute_file_sigs(data: &[u8]) -> Vec<PageSig> {
		(0..data.len().div_ceil(SEARCH_PAGE_SIZE))
			.map(|p| {
				let start = p * SEARCH_PAGE_SIZE;
				compute_page_sig(
					&data[start..(start + SEARCH_PAGE_SIZE + SEARCH_OVERLAP).min(data.len())],
				)
			})
			.collect()
	}

	pub fn query_buckets(pattern: &[u8], case_sensitive: bool) -> Vec<usize> {
		// A match's prefix always fits in the owning page and its overlap.
		let prefix = &pattern[..pattern.len().min(SEARCH_OVERLAP)];
		let mut out = Vec::new();
		for gram in prefix.windows(2) {
			gram_buckets(gram, true, &mut out);
		}
		for gram in prefix.windows(3) {
			gram_buckets(gram, true, &mut out);
			if case_sensitive {
				gram_buckets(gram, false, &mut out);
			}
		}
		out.sort_unstable();
		out.dedup();
		out
	}

	/// Newline counts exclude the overlap and retain all 512 signature bits.
	#[derive(Clone, Debug, PartialEq, Eq)]
	pub struct FileSignatures {
		pub pages: Vec<PageSig>,
		pub newlines: Vec<u16>,
	}

	impl FileSignatures {
		pub fn compute(data: &[u8]) -> Self {
			Self {
				pages: compute_file_sigs(data),
				newlines: data
					.chunks(SEARCH_PAGE_SIZE)
					.map(|page| page.iter().filter(|&&b| b == b'\n').count() as u16)
					.collect(),
			}
		}
	}

	pub fn encode_sig_xattr(attr: &Attr, sigs: &FileSignatures) -> Vec<u8> {
		let mut out = Vec::with_capacity(40 + sigs.pages.len() * (SIG_BYTES + 2));
		out.extend_from_slice(b"BXS1");
		out.extend_from_slice(&attr.ino.to_le_bytes());
		out.extend_from_slice(&(sigs.pages.len() as u64).to_le_bytes());
		out.extend_from_slice(&attr.mtimensec.to_le_bytes());
		out.extend_from_slice(&attr.mtime.to_le_bytes());
		out.extend_from_slice(&attr.size.to_le_bytes());
		for page in &sigs.pages {
			out.extend_from_slice(page);
		}
		for count in &sigs.newlines {
			out.extend_from_slice(&count.to_le_bytes());
		}
		out
	}

	pub fn decode_sig_xattr(attr: &Attr, raw: &[u8]) -> Option<FileSignatures> {
		if raw.len() < 40 {
			return None;
		}
		let n = usize::try_from(u64::from_le_bytes(raw[12..20].try_into().ok()?)).ok()?;
		if n != 0 && n as u64 != attr.size.div_ceil(SEARCH_PAGE_SIZE as u64) {
			return None;
		}
		let expected = n.checked_mul(SIG_BYTES + 2)?.checked_add(40)?;
		if raw.len() != expected
			|| &raw[..4] != b"BXS1"
			|| raw[4..12] != attr.ino.to_le_bytes()
			|| raw[20..24] != attr.mtimensec.to_le_bytes()
			|| raw[24..32] != attr.mtime.to_le_bytes()
			|| raw[32..40] != attr.size.to_le_bytes()
		{
			return None;
		}
		let pages = raw[40..40 + n * SIG_BYTES]
			.as_chunks::<SIG_BYTES>()
			.0
			.to_vec();
		let newlines: Vec<u16> = raw[40 + n * SIG_BYTES..]
			.as_chunks::<2>()
			.0
			.iter()
			.map(|s| u16::from_le_bytes(*s))
			.collect();
		for (p, &count) in newlines.iter().enumerate() {
			if u64::from(count)
				> (attr.size - p as u64 * SEARCH_PAGE_SIZE as u64).min(SEARCH_PAGE_SIZE as u64)
			{
				return None;
			}
		}
		Some(FileSignatures { pages, newlines })
	}

	#[derive(Clone, Copy, Debug, PartialEq, Eq)]
	pub struct FileStamp {
		pub ino: u64,
		pub mtime: u64,
		pub mtimensec: u32,
		pub size: u64,
	}

	impl From<&Attr> for FileStamp {
		fn from(a: &Attr) -> Self {
			Self {
				ino: a.ino,
				mtime: a.mtime,
				mtimensec: a.mtimensec,
				size: a.size,
			}
		}
	}
}

use sig::{
	FileSignatures, FileStamp, SEARCH_OVERLAP, SEARCH_PAGE_SIZE, XATTR_SIG_NAME, decode_sig_xattr,
	encode_sig_xattr, query_buckets,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexOptions {
	pub enabled: bool,
	pub persist_xattr: bool,
	pub max_file_size: u64,
	pub skip_trees: &'static [&'static str],
}

impl Default for IndexOptions {
	fn default() -> Self {
		Self {
			enabled: true,
			persist_xattr: true,
			max_file_size: 16 * 1024 * 1024,
			skip_trees: &[],
		}
	}
}

impl IndexOptions {
	pub fn disabled() -> Self {
		Self {
			enabled: false,
			..Self::default()
		}
	}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchQuery {
	pub pattern: String,
	pub case_sensitive: bool,
}

impl SearchQuery {
	pub fn new(pattern: impl Into<String>) -> Self {
		Self {
			pattern: pattern.into(),
			case_sensitive: true,
		}
	}

	pub fn case_insensitive(pattern: impl Into<String>) -> Self {
		Self {
			pattern: pattern.into(),
			case_sensitive: false,
		}
	}
}

/// Controls how multiple matches on the same line or in the same file are emitted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MatchGrouping {
	/// Emit every match ordered by `(line, column)`.
	#[default]
	All,
	/// Emit only the first match (smallest column) on each line.
	FirstPerLine,
	/// Emit only the first match (smallest line and column) in each file.
	FirstPerFile,
}

/// Decision returned by the async filter callback passed to [`search`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterDecision {
	/// Select this entry (and descend if it is a directory).
	Include,
	/// Skip this entry (if it is a directory, still descend for negation rules).
	Skip,
	/// Skip this directory and its entire subtree without enumerating children.
	///
	/// Asserts that neither this directory nor any descendant can possibly be
	/// selected. If a rule set contains a negation exception inside the
	/// directory (for example `!dir/keep`), return [`FilterDecision::Skip`] or
	/// [`FilterDecision::Include`] instead.
	SkipSubtree,
	/// Stop searching immediately.
	Stop,
}

/// Options for [`search`] and [`SearchIndex::search`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SearchOptions {
	pub grouping: MatchGrouping,
	pub max_matches: Option<usize>,
	pub max_files: Option<usize>,
	pub max_file_size: Option<u64>,
	pub max_scanned_bytes: Option<u64>,
}

/// Limit that terminated a [`SearchReport`] early.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TruncatedBy {
	MaxMatches,
	MaxFiles,
	MaxScannedBytes,
}

/// Result returned by [`search`] and [`SearchIndex::search`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchReport {
	pub matches: Vec<SearchMatch>,
	pub truncated: Option<TruncatedBy>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchMatch {
	pub path: PathBuf,
	pub line: usize,
	/// One-based byte column.
	pub column: usize,
	pub line_text: String,
}

struct ChunkGroup {
	rows: [u64; 512],
	valid: u64,
}

struct CachedFile {
	stamp: FileStamp,
	sigs: FileSignatures,
	groups: Vec<ChunkGroup>,
}

const XATTR_IDX_PATHS: &CStr = c"user.boxfs.idx.paths";
const XATTR_IDX_CONTENT: &CStr = c"user.boxfs.idx.content";

#[derive(Default)]
struct PathIndex {
	entries: Mutex<BTreeMap<PathBuf, Attr>>,
}

fn rename_entries<T>(entries: &mut BTreeMap<PathBuf, T>, from: &Path, to: &Path) {
	if from == to {
		return;
	}
	let paths: Vec<_> = entries
		.keys()
		.filter(|p| p.starts_with(from))
		.cloned()
		.collect();
	let moved: Vec<_> = paths
		.into_iter()
		.map(|p| {
			let target = to.join(p.strip_prefix(from).unwrap());
			(target, entries.remove(&p).unwrap())
		})
		.collect();
	entries.retain(|p, _| !p.starts_with(to));
	entries.extend(moved);
}

// Snapshots use length-prefixed relative paths and payloads; reject partial imports.
fn snapshot(magic: &[u8; 4], records: impl Iterator<Item = (PathBuf, Attr, Vec<u8>)>) -> Vec<u8> {
	let mut out = magic.to_vec();
	for (path, attr, payload) in records {
		let path = path.as_os_str().as_encoded_bytes();
		out.extend_from_slice(&(path.len() as u64).to_le_bytes());
		out.extend_from_slice(path);
		for n in [
			attr.ino,
			attr.size,
			attr.blocks,
			attr.atime,
			attr.mtime,
			attr.ctime,
		] {
			out.extend_from_slice(&n.to_le_bytes());
		}
		for n in [
			attr.atimensec,
			attr.mtimensec,
			attr.ctimensec,
			attr.mode,
			attr.nlink,
			attr.uid,
			attr.gid,
			attr.rdev,
			attr.blksize,
			attr.flags,
		] {
			out.extend_from_slice(&n.to_le_bytes());
		}
		out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
		out.extend_from_slice(&payload);
	}
	out
}

fn take<'a>(raw: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
	let (head, tail) = raw.split_at_checked(n)?;
	*raw = tail;
	Some(head)
}

fn u64_from(raw: &mut &[u8]) -> Option<u64> {
	Some(u64::from_le_bytes(take(raw, 8)?.try_into().ok()?))
}

fn u32_from(raw: &mut &[u8]) -> Option<u32> {
	Some(u32::from_le_bytes(take(raw, 4)?.try_into().ok()?))
}

fn restore(magic: &[u8; 4], mut raw: &[u8]) -> Option<Vec<(PathBuf, Attr, Vec<u8>)>> {
	if take(&mut raw, 4)? != magic {
		return None;
	}
	let mut entries = Vec::new();
	let mut paths = BTreeSet::new();
	while !raw.is_empty() {
		let len = usize::try_from(u64_from(&mut raw)?).ok()?;
		let path = crate::name_to_path(take(&mut raw, len)?).ok()?;
		if path.as_os_str().is_empty()
			|| path
				.components()
				.any(|c| !matches!(c, std::path::Component::Normal(_)))
			|| !paths.insert(path.clone())
		{
			return None;
		}
		let attr = Attr {
			ino: u64_from(&mut raw)?,
			size: u64_from(&mut raw)?,
			blocks: u64_from(&mut raw)?,
			atime: u64_from(&mut raw)?,
			mtime: u64_from(&mut raw)?,
			ctime: u64_from(&mut raw)?,
			atimensec: u32_from(&mut raw)?,
			mtimensec: u32_from(&mut raw)?,
			ctimensec: u32_from(&mut raw)?,
			mode: u32_from(&mut raw)?,
			nlink: u32_from(&mut raw)?,
			uid: u32_from(&mut raw)?,
			gid: u32_from(&mut raw)?,
			rdev: u32_from(&mut raw)?,
			blksize: u32_from(&mut raw)?,
			flags: u32_from(&mut raw)?,
		};
		let len = usize::try_from(u64_from(&mut raw)?).ok()?;
		entries.push((path, attr, take(&mut raw, len)?.to_vec()));
	}
	Some(entries)
}

impl PathIndex {
	fn paths_under(&self, root: &Path) -> Vec<WalkEntry> {
		self.entries
			.lock()
			.unwrap()
			.iter()
			.filter_map(|(path, attr)| {
				let relative = path.strip_prefix(root).ok()?;
				(!relative.as_os_str().is_empty()).then(|| WalkEntry {
					path: relative.to_owned(),
					attr: *attr,
				})
			})
			.collect()
	}

	fn contains(&self, path: &Path, attr: &Attr) -> bool {
		self.entries
			.lock()
			.unwrap()
			.get(path)
			.is_some_and(|a| FileStamp::from(a) == attr.into() && a.mode == attr.mode)
	}

	fn insert(&self, path: &Path, attr: &Attr) {
		self.entries.lock().unwrap().insert(path.to_owned(), *attr);
	}

	fn remove(&self, path: &Path) {
		self.entries
			.lock()
			.unwrap()
			.retain(|p, _| !p.starts_with(path));
	}

	fn rename(&self, from: &Path, to: &Path) {
		rename_entries(&mut self.entries.lock().unwrap(), from, to);
	}

	fn clear(&self) {
		self.entries.lock().unwrap().clear();
	}

	fn export_root(&self, root: &Path) -> Vec<u8> {
		snapshot(
			b"BXP1",
			self.paths_under(root)
				.into_iter()
				.map(|e| (e.path, e.attr, Vec::new())),
		)
	}

	fn import_root(&self, root: &Path, raw: &[u8]) -> bool {
		let Some(entries) = restore(b"BXP1", raw) else {
			return false;
		};
		let mut map = self.entries.lock().unwrap();
		map.retain(|p, _| !p.starts_with(root));
		map.extend(entries.into_iter().map(|(p, a, _)| (root.join(p), a)));
		true
	}
}

#[derive(Default)]
struct ContentIndex {
	cache: Mutex<BTreeMap<PathBuf, Arc<CachedFile>>>,
}

impl ContentIndex {
	fn cache_file(&self, path: &Path, attr: &Attr, sigs: FileSignatures) -> Arc<CachedFile> {
		let groups = sigs
			.pages
			.chunks(64)
			.map(|pages| {
				let mut group = ChunkGroup {
					rows: [0; 512],
					valid: u64::MAX >> (64 - pages.len()),
				};
				for (p, page) in pages.iter().enumerate() {
					for b in 0..512 {
						if page[b / 8] & (1 << (b % 8)) != 0 {
							group.rows[b] |= 1 << p;
						}
					}
				}
				group
			})
			.collect();
		let cached = Arc::new(CachedFile {
			stamp: attr.into(),
			sigs,
			groups,
		});
		self.cache
			.lock()
			.unwrap_or_else(|e| e.into_inner())
			.insert(path.to_path_buf(), Arc::clone(&cached));
		cached
	}

	fn get(&self, path: &Path, attr: &Attr) -> Option<Arc<CachedFile>> {
		self.cache
			.lock()
			.unwrap_or_else(|e| e.into_inner())
			.get(path)
			.filter(|e| e.stamp == attr.into())
			.cloned()
	}

	fn contains(&self, path: &Path, attr: &Attr) -> bool {
		self.get(path, attr).is_some()
	}

	fn write(&self, path: &Path, attr: &Attr, data: &[u8]) -> Vec<u8> {
		let sigs = if data.contains(&0) {
			FileSignatures {
				pages: Vec::new(),
				newlines: Vec::new(),
			}
		} else {
			FileSignatures::compute(data)
		};
		let raw = encode_sig_xattr(attr, &sigs);
		self.cache_file(path, attr, sigs);
		raw
	}

	fn load(&self, path: &Path, attr: &Attr, raw: &[u8]) -> bool {
		let Some(sigs) = decode_sig_xattr(attr, raw) else {
			return false;
		};
		self.cache_file(path, attr, sigs);
		true
	}

	fn remove(&self, path: &Path) {
		self.cache
			.lock()
			.unwrap()
			.retain(|p, _| !p.starts_with(path));
	}

	fn rename(&self, from: &Path, to: &Path) {
		rename_entries(&mut self.cache.lock().unwrap(), from, to);
	}

	fn clear(&self) {
		self.cache.lock().unwrap().clear();
	}

	fn export_root(&self, root: &Path) -> Vec<u8> {
		snapshot(
			b"BXC1",
			self.cache.lock().unwrap().iter().filter_map(|(p, f)| {
				let relative = p.strip_prefix(root).ok()?;
				let attr = Attr {
					ino: f.stamp.ino,
					mtime: f.stamp.mtime,
					mtimensec: f.stamp.mtimensec,
					size: f.stamp.size,
					..Attr::default()
				};
				Some((relative.to_owned(), attr, encode_sig_xattr(&attr, &f.sigs)))
			}),
		)
	}

	fn import_root(&self, root: &Path, raw: &[u8]) -> bool {
		let Some(entries) = restore(b"BXC1", raw) else {
			return false;
		};
		let Some(entries) = entries
			.into_iter()
			.map(|(p, a, raw)| Some((p, a, decode_sig_xattr(&a, &raw)?)))
			.collect::<Option<Vec<_>>>()
		else {
			return false;
		};
		self.remove(root);
		for (p, a, sigs) in entries {
			self.cache_file(&root.join(p), &a, sigs);
		}
		true
	}
}

pub struct SearchIndex {
	options: IndexOptions,
	paths: PathIndex,
	content: ContentIndex,
	reconciled_roots: Mutex<BTreeSet<PathBuf>>,
	reconciliation: asyncband::mutex::Mutex<()>,
}

impl SearchIndex {
	pub fn new(options: IndexOptions) -> Self {
		Self {
			options,
			paths: PathIndex::default(),
			content: ContentIndex::default(),
			reconciled_roots: Mutex::default(),
			reconciliation: asyncband::mutex::Mutex::new(()),
		}
	}

	pub fn options(&self) -> &IndexOptions {
		&self.options
	}

	/// Returns `true` when `root` has already been completely reconciled.
	pub fn is_reconciled(&self, root: &Path) -> bool {
		self.reconciled_roots.lock().unwrap().contains(root)
	}

	/// Returns sorted entries cached beneath `root`, relative to `root`.
	pub fn paths_under(&self, root: &Path) -> Vec<WalkEntry> {
		self.paths.paths_under(root)
	}

	fn path_is_skipped(&self, path: &Path) -> bool {
		if self.options.skip_trees.is_empty() {
			return false;
		}
		let rel = path.strip_prefix("/").unwrap_or(path);
		rel.ancestors()
			.any(|ancestor| crate::should_skip_subtree(ancestor, self.options.skip_trees))
	}

	pub fn notify_write(
		&self,
		path: &Path,
		attr: &Attr,
		data: &[u8],
	) -> Option<(&'static CStr, Vec<u8>)> {
		if !self.options.enabled || self.path_is_skipped(path) {
			return None;
		}
		if attr.mode & S_IFMT != S_IFREG || attr.size == 0 || attr.size > self.options.max_file_size
		{
			self.paths.insert(path, attr);
			self.content.remove(path);
			return None;
		}
		self.paths.insert(path, attr);
		let raw = self.content.write(path, attr, data);
		self.options.persist_xattr.then_some((XATTR_SIG_NAME, raw))
	}

	/// Update `path` in the index after an out-of-band mutation (such as
	/// [`Volume::copy`]), reading file contents only when `attr.size` is non-zero
	/// and within `options.max_file_size`.
	pub async fn index_file<V: Volume + ?Sized>(&self, v: &V, path: &Path) -> io::Result<()> {
		if !self.options.enabled || self.path_is_skipped(path) {
			return Ok(());
		}
		let attr = v.stat(path).await?;
		if attr.mode & S_IFMT != S_IFREG || attr.size == 0 || attr.size > self.options.max_file_size
		{
			let _unused = self.notify_write(path, &attr, &[]);
			self.persist_roots(v).await;
			return Ok(());
		}
		let data = v.read(path).await?;
		if let Some((name, raw)) = self.notify_write(path, &attr, &data) {
			let _result = v.setxattr(path, name, &raw, 0).await;
		}
		self.persist_roots(v).await;
		Ok(())
	}

	pub fn notify_mkdir(&self, path: &Path, attr: &Attr) {
		if !self.options.enabled || self.path_is_skipped(path) {
			return;
		}
		self.paths.insert(path, attr);
	}

	pub fn notify_remove(&self, path: &Path) {
		self.paths.remove(path);
		self.content.remove(path);
	}

	pub fn notify_rename(&self, from: &Path, to: &Path) {
		self.paths.rename(from, to);
		self.content.rename(from, to);
	}

	pub fn notify_reset(&self) {
		self.reconciled_roots.lock().unwrap().clear();
		self.paths.clear();
		self.content.clear();
	}

	pub fn clear(&self) {
		self.notify_reset();
	}

	pub fn invalidate(&self, path: &Path) {
		self.reconciled_roots
			.lock()
			.unwrap()
			.retain(|r| !path.starts_with(r) && !r.starts_with(path));
		self.notify_remove(path);
	}

	pub fn insert(&self, path: &Path, attr: &Attr, sigs: FileSignatures) {
		self.paths.insert(path, attr);
		self.content.cache_file(path, attr, sigs);
	}

	/// Persist current reconciled roots after a successful mutation, without walking.
	pub async fn persist_roots<V: Volume + ?Sized>(&self, v: &V) {
		if !self.options.persist_xattr {
			return;
		}
		let roots: Vec<_> = self
			.reconciled_roots
			.lock()
			.unwrap()
			.iter()
			.cloned()
			.collect();
		for root in roots {
			self.persist_root(v, &root).await;
		}
	}

	async fn persist_root<V: Volume + ?Sized>(&self, v: &V, root: &Path) {
		let paths_raw = self.paths.export_root(root);
		let _result = v.setxattr(root, XATTR_IDX_PATHS, &paths_raw, 0).await;
		let content_raw = self.content.export_root(root);
		let _result = v.setxattr(root, XATTR_IDX_CONTENT, &content_raw, 0).await;
	}

	pub async fn ensure_reconciled<V: Volume + ?Sized>(
		&self,
		v: &V,
		root: &Path,
	) -> io::Result<()> {
		if self.reconciled_roots.lock().unwrap().contains(root) {
			return Ok(());
		}
		let _guard = self.reconciliation.lock().await;
		if self.reconciled_roots.lock().unwrap().contains(root) {
			return Ok(());
		}
		let mut changed = false;
		if self.options.persist_xattr {
			if let Ok(raw) = v.getxattr(root, XATTR_IDX_PATHS).await {
				changed |= !self.paths.import_root(root, &raw);
			} else {
				changed = true;
			}
			if let Ok(raw) = v.getxattr(root, XATTR_IDX_CONTENT).await {
				changed |= !self.content.import_root(root, &raw);
			} else {
				changed = true;
			}
		}
		let entries = crate::walk_excluding(v, root, self.options.skip_trees).await?;
		let present: BTreeSet<_> = entries.iter().map(|e| e.path.clone()).collect();
		for previous in self.paths.paths_under(root) {
			if !present.contains(&previous.path) {
				self.notify_remove(&root.join(previous.path));
				changed = true;
			}
		}
		for entry in entries {
			let path = root.join(entry.path);
			let attr = entry.attr;
			let same = self.paths.contains(&path, &attr);
			let type_changed = self
				.paths
				.entries
				.lock()
				.unwrap()
				.get(&path)
				.is_some_and(|old| old.mode & S_IFMT != attr.mode & S_IFMT);
			if type_changed {
				self.notify_remove(&path);
			}
			if attr.mode & S_IFMT != S_IFREG {
				changed |= !same;
				self.paths.insert(&path, &attr);
				continue;
			}
			if attr.size == 0 || attr.size > self.options.max_file_size {
				changed |= !same;
				if !same {
					self.content.remove(&path);
				}
				self.paths.insert(&path, &attr);
				continue;
			}
			if same && self.content.contains(&path, &attr) {
				continue;
			}
			changed = true;
			self.paths.insert(&path, &attr);
			let loaded = self.content.contains(&path, &attr)
				|| (self.options.persist_xattr
					&& v.getxattr(&path, XATTR_SIG_NAME)
						.await
						.is_ok_and(|raw| self.content.load(&path, &attr, &raw)));
			if !loaded {
				let data = v.read(&path).await?;
				let raw = self.content.write(&path, &attr, &data);
				if self.options.persist_xattr {
					let _result = v.setxattr(&path, XATTR_SIG_NAME, &raw, 0).await;
				}
			}
		}
		if changed && self.options.persist_xattr {
			self.persist_root(v, root).await;
		}
		self.reconciled_roots
			.lock()
			.unwrap()
			.insert(root.to_owned());
		Ok(())
	}

	/// Ensures `root` is reconciled and returns all cached entries beneath it.
	pub async fn indexed_walk<V: Volume + ?Sized>(
		&self,
		v: &V,
		root: &Path,
	) -> io::Result<Vec<WalkEntry>> {
		self.ensure_reconciled(v, root).await?;
		Ok(self.paths.paths_under(root))
	}

	/// Searches under `root` using this index if `root` is already reconciled.
	pub async fn search<V, F>(
		&self,
		v: &V,
		root: &Path,
		query: &SearchQuery,
		opts: &SearchOptions,
		allow_entry: F,
	) -> io::Result<SearchReport>
	where
		V: Volume + ?Sized,
		F: AsyncFnMut(&WalkEntry) -> io::Result<FilterDecision>,
	{
		search(v, Some(self), root, query, opts, allow_entry).await
	}
}

async fn read_range_limited<V: Volume + ?Sized>(
	v: &V,
	path: &Path,
	start: usize,
	end: usize,
	max_scanned_bytes: Option<u64>,
	scanned_bytes: &mut u64,
) -> io::Result<Option<Vec<u8>>> {
	let want = (end - start) as u64;
	if max_scanned_bytes.is_some_and(|max| scanned_bytes.saturating_add(want) > max) {
		return Ok(None);
	}
	let mut bytes = Vec::new();
	while bytes.len() < end - start {
		let part = v
			.read_range(
				path,
				(start + bytes.len()) as u64,
				end - start - bytes.len(),
			)
			.await?;
		if part.is_empty() {
			break;
		}
		bytes.extend_from_slice(&part);
	}
	*scanned_bytes = scanned_bytes.saturating_add(bytes.len() as u64);
	Ok(Some(bytes))
}

fn candidate_pages(cached: &CachedFile, buckets: &[usize]) -> Vec<usize> {
	let mut candidates = Vec::new();
	for (g, group) in cached.groups.iter().enumerate() {
		let mut mask = group.valid;
		for &b in buckets {
			mask &= group.rows[b];
			if mask == 0 {
				break;
			}
		}
		while mask != 0 {
			let bit = mask.trailing_zeros() as usize;
			candidates.push(g * 64 + bit);
			mask &= mask - 1;
		}
	}
	candidates
}

/// Simple literal search returning all matches under `root`.
///
/// When `index` is `Some` and enabled, reconciles `root` before searching.
pub async fn search_volume<V: Volume + ?Sized>(
	vol: &V,
	index: Option<&SearchIndex>,
	root: &Path,
	query: &SearchQuery,
) -> io::Result<Vec<SearchMatch>> {
	if query.pattern.is_empty() {
		return Ok(Vec::new());
	}
	if let Some(idx) = index.filter(|i| i.options().enabled) {
		idx.ensure_reconciled(vol, root).await?;
	}
	let mut matches = search(
		vol,
		index,
		root,
		query,
		&SearchOptions::default(),
		async |_| Ok(FilterDecision::Include),
	)
	.await?
	.matches;
	matches.sort_by(|a, b| (&a.path, a.line, a.column).cmp(&(&b.path, b.line, b.column)));
	Ok(matches)
}

/// Executes literal search under `root` with async directory pruning, grouping,
/// and scan limits.
///
/// If `index` is `Some` and `root` is already reconciled, pruning runs directly
/// over the sorted in-memory path index with zero directory-enumeration I/O and
/// verifies only candidate page ranges. Otherwise, drives [`Walker`] with
/// `allow_entry` pruning without modifying `index`'s reconciled roots.
pub async fn search<V, F>(
	vol: &V,
	index: Option<&SearchIndex>,
	root: &Path,
	query: &SearchQuery,
	opts: &SearchOptions,
	mut allow_entry: F,
) -> io::Result<SearchReport>
where
	V: Volume + ?Sized,
	F: AsyncFnMut(&WalkEntry) -> io::Result<FilterDecision>,
{
	if query.pattern.is_empty() {
		return Ok(SearchReport::default());
	}
	if opts.max_matches == Some(0) {
		return Ok(SearchReport {
			truncated: Some(TruncatedBy::MaxMatches),
			..SearchReport::default()
		});
	}
	if opts.max_files == Some(0) {
		return Ok(SearchReport {
			truncated: Some(TruncatedBy::MaxFiles),
			..SearchReport::default()
		});
	}
	if opts.max_scanned_bytes == Some(0) {
		return Ok(SearchReport {
			truncated: Some(TruncatedBy::MaxScannedBytes),
			..SearchReport::default()
		});
	}

	let active_index = index.filter(|i| i.options().enabled);
	let default_max = active_index
		.map(|i| i.options().max_file_size)
		.unwrap_or_else(|| IndexOptions::default().max_file_size);
	let use_index = active_index.is_some_and(|i| i.is_reconciled(root));
	let max_file_size = if use_index {
		opts.max_file_size
			.map_or(default_max, |m| m.min(default_max))
	} else {
		opts.max_file_size.unwrap_or(default_max)
	};

	let mut report = SearchReport::default();
	let mut visited_files = 0usize;
	let mut scanned_bytes = 0u64;

	if let Some(idx) = active_index.filter(|_| use_index) {
		let buckets = query_buckets(query.pattern.as_bytes(), query.case_sensitive);
		let mut entered_dirs: Vec<PathBuf> = Vec::new();
		let mut skipped_prefix: Option<PathBuf> = None;

		for entry in idx.paths.paths_under(root) {
			if let Some(ref skip) = skipped_prefix {
				if entry.path.starts_with(skip) {
					continue;
				}
				skipped_prefix = None;
			}
			while let Some(top) = entered_dirs.last() {
				if entry.path.starts_with(top) {
					break;
				}
				entered_dirs.pop();
			}

			// Check any proper ancestor missing from PathIndex.
			let mut pruned = false;
			if let Some(parent) = entry.path.parent()
				&& !parent.as_os_str().is_empty()
			{
				let mut missing = Vec::new();
				let mut cur = Some(parent);
				while let Some(dir) = cur {
					if dir.as_os_str().is_empty() || entered_dirs.last().is_some_and(|t| t == dir) {
						break;
					}
					missing.push(dir.to_path_buf());
					cur = dir.parent();
				}
				for anc in missing.into_iter().rev() {
					let anc_entry = WalkEntry {
						path: anc.clone(),
						attr: Attr {
							mode: S_IFDIR,
							..Attr::default()
						},
					};
					match allow_entry(&anc_entry).await? {
						FilterDecision::Include | FilterDecision::Skip => {
							entered_dirs.push(anc);
						}
						FilterDecision::SkipSubtree => {
							skipped_prefix = Some(anc);
							pruned = true;
							break;
						}
						FilterDecision::Stop => return Ok(report),
					}
				}
			}
			if pruned {
				continue;
			}

			let is_dir = entry.attr.mode & S_IFMT == S_IFDIR;
			match allow_entry(&entry).await? {
				FilterDecision::Include => {
					if is_dir {
						entered_dirs.push(entry.path);
						continue;
					}
				}
				FilterDecision::Skip => {
					if is_dir {
						entered_dirs.push(entry.path);
					}
					continue;
				}
				FilterDecision::SkipSubtree => {
					if is_dir {
						skipped_prefix = Some(entry.path);
					}
					continue;
				}
				FilterDecision::Stop => return Ok(report),
			}

			let attr = entry.attr;
			if attr.mode & S_IFMT != S_IFREG || attr.size == 0 || attr.size > max_file_size {
				continue;
			}
			let path = root.join(&entry.path);
			let Some(cached) = idx.content.get(&path, &attr) else {
				continue;
			};
			if opts.max_files.is_some_and(|max| visited_files >= max) {
				report.truncated = Some(TruncatedBy::MaxFiles);
				break;
			}
			if opts
				.max_scanned_bytes
				.is_some_and(|max| scanned_bytes >= max)
			{
				report.truncated = Some(TruncatedBy::MaxScannedBytes);
				break;
			}
			visited_files += 1;

			let size = usize::try_from(attr.size)
				.map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))?;
			let candidates = candidate_pages(&cached, &buckets);
			let mut seen = BTreeSet::new();
			let mut seen_lines = BTreeSet::new();
			let mut matched_in_file = false;
			let mut i = 0;
			while i < candidates.len() {
				let first = candidates[i];
				let mut last = first;
				while i + 1 < candidates.len() && candidates[i + 1] == last + 1 {
					i += 1;
					last += 1;
				}
				i += 1;
				let mut start = first * SEARCH_PAGE_SIZE;
				let line = 1 + cached.sigs.newlines[..first]
					.iter()
					.map(|&n| n as usize)
					.sum::<usize>();
				let mut end = ((last + 1) * SEARCH_PAGE_SIZE)
					.saturating_add(query.pattern.len().max(SEARCH_OVERLAP))
					.min(size);
				let Some(mut bytes) = read_range_limited(
					vol,
					&path,
					start,
					end,
					opts.max_scanned_bytes,
					&mut scanned_bytes,
				)
				.await?
				else {
					report.truncated = Some(TruncatedBy::MaxScannedBytes);
					return Ok(report);
				};
				// Include the complete leading line, including a newline at start - 1.
				while start > 0 {
					let prev_start = start.saturating_sub(SEARCH_PAGE_SIZE);
					let Some(prev) = read_range_limited(
						vol,
						&path,
						prev_start,
						start,
						opts.max_scanned_bytes,
						&mut scanned_bytes,
					)
					.await?
					else {
						report.truncated = Some(TruncatedBy::MaxScannedBytes);
						return Ok(report);
					};
					if let Some(n) = prev.iter().rposition(|&b| b == b'\n') {
						bytes.splice(..0, prev[n + 1..].iter().copied());
						break;
					}
					bytes.splice(..0, prev);
					start = prev_start;
				}
				// Include the complete trailing line.
				while end < size && bytes.last() != Some(&b'\n') {
					let next_end = (end + SEARCH_PAGE_SIZE).min(size);
					let Some(next) = read_range_limited(
						vol,
						&path,
						end,
						next_end,
						opts.max_scanned_bytes,
						&mut scanned_bytes,
					)
					.await?
					else {
						report.truncated = Some(TruncatedBy::MaxScannedBytes);
						return Ok(report);
					};
					if next.is_empty() {
						break;
					}
					end += next.len();
					if let Some(n) = next.iter().position(|&b| b == b'\n') {
						bytes.extend_from_slice(&next[..=n]);
						break;
					}
					bytes.extend_from_slice(&next);
				}
				if !bytes.contains(&0) {
					if scan_with(
						&path,
						&bytes,
						line,
						query,
						opts.grouping,
						opts.max_matches,
						&mut report.matches,
						&mut seen,
						&mut seen_lines,
						&mut matched_in_file,
					) {
						report.truncated = Some(TruncatedBy::MaxMatches);
						return Ok(report);
					}
					if opts.grouping == MatchGrouping::FirstPerFile && matched_in_file {
						break;
					}
				}
			}
		}
		return Ok(report);
	}

	let mut walker = Walker::new(root);
	while let Some(entry) = walker.next(vol).await? {
		let is_dir = entry.attr.mode & S_IFMT == S_IFDIR;
		match allow_entry(&entry).await? {
			FilterDecision::Include => {
				if is_dir {
					continue;
				}
			}
			FilterDecision::Skip => continue,
			FilterDecision::SkipSubtree => {
				if is_dir {
					walker.skip_dir();
				}
				continue;
			}
			FilterDecision::Stop => break,
		}

		let attr = entry.attr;
		if attr.mode & S_IFMT != S_IFREG || attr.size == 0 || attr.size > max_file_size {
			continue;
		}
		if opts.max_files.is_some_and(|max| visited_files >= max) {
			report.truncated = Some(TruncatedBy::MaxFiles);
			break;
		}
		if opts
			.max_scanned_bytes
			.is_some_and(|max| scanned_bytes.saturating_add(attr.size) > max)
		{
			report.truncated = Some(TruncatedBy::MaxScannedBytes);
			break;
		}
		visited_files += 1;
		let path = root.join(&entry.path);
		let data = vol.read(&path).await?;
		scanned_bytes = scanned_bytes.saturating_add(data.len() as u64);
		if !data.contains(&0) {
			let mut seen = BTreeSet::new();
			let mut seen_lines = BTreeSet::new();
			let mut matched_in_file = false;
			if scan_with(
				&path,
				&data,
				1,
				query,
				opts.grouping,
				opts.max_matches,
				&mut report.matches,
				&mut seen,
				&mut seen_lines,
				&mut matched_in_file,
			) {
				report.truncated = Some(TruncatedBy::MaxMatches);
				break;
			}
		}
	}

	Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn scan_with(
	path: &Path,
	bytes: &[u8],
	first_line: usize,
	query: &SearchQuery,
	grouping: MatchGrouping,
	max_matches: Option<usize>,
	out: &mut Vec<SearchMatch>,
	seen: &mut BTreeSet<(usize, usize)>,
	seen_lines: &mut BTreeSet<usize>,
	matched_in_file: &mut bool,
) -> bool {
	if grouping == MatchGrouping::FirstPerFile && *matched_in_file {
		return false;
	}
	let needle = query.pattern.as_bytes();
	for pos in 0..bytes.len().saturating_sub(needle.len()).saturating_add(1) {
		let Some(window) = bytes.get(pos..pos + needle.len()) else {
			continue;
		};
		let matches = if query.case_sensitive {
			window == needle
		} else {
			window.eq_ignore_ascii_case(needle)
		};
		if !matches {
			continue;
		}
		let line = first_line + bytes[..pos].iter().filter(|&&b| b == b'\n').count();
		let start = bytes[..pos]
			.iter()
			.rposition(|&b| b == b'\n')
			.map_or(0, |n| n + 1);
		let end = bytes[pos..]
			.iter()
			.position(|&b| b == b'\n')
			.map_or(bytes.len(), |n| pos + n);
		let column = pos - start + 1;
		let emit = match grouping {
			MatchGrouping::All => seen.insert((line, column)),
			MatchGrouping::FirstPerLine => seen_lines.insert(line),
			MatchGrouping::FirstPerFile => !*matched_in_file,
		};
		if !emit {
			continue;
		}
		if max_matches.is_some_and(|max| out.len() >= max) {
			return true;
		}
		out.push(SearchMatch {
			path: path.to_path_buf(),
			line,
			column,
			line_text: String::from_utf8_lossy(&bytes[start..end]).into_owned(),
		});
		*matched_in_file = true;
		if grouping == MatchGrouping::FirstPerFile {
			return false;
		}
	}
	false
}

#[cfg(test)]
mod tests {
	use std::cell::RefCell;
	use std::collections::BTreeMap;
	use std::future::Future;
	use std::io;
	use std::path::{Path, PathBuf};
	use std::task::{Context, Poll, Waker};

	use super::sig::{
		FileSignatures, SEARCH_PAGE_SIZE, compute_file_sigs, decode_sig_xattr, encode_sig_xattr,
		query_buckets,
	};
	use super::{
		FilterDecision, IndexOptions, MatchGrouping, SearchIndex, SearchOptions, SearchQuery,
		TruncatedBy, search,
	};
	use crate::{Attr, Volume, WalkEntry, Walker, should_skip_subtree};

	const S_IFMT: u32 = 0o170000;
	const S_IFDIR: u32 = 0o040000;
	const S_IFREG: u32 = 0o100000;
	const S_IFLNK: u32 = 0o120000;

	fn block_on<F: Future>(future: F) -> F::Output {
		let mut future = std::pin::pin!(future);
		let mut cx = Context::from_waker(Waker::noop());
		loop {
			if let Poll::Ready(val) = future.as_mut().poll(&mut cx) {
				return val;
			}
		}
	}

	enum Node {
		Dir,
		File(Vec<u8>),
		Symlink,
	}

	struct MockVol {
		nodes: BTreeMap<PathBuf, (u64, Node)>,
		lists: RefCell<Vec<PathBuf>>,
		stats: RefCell<Vec<PathBuf>>,
		reads: RefCell<Vec<PathBuf>>,
		ranges: RefCell<Vec<PathBuf>>,
	}

	impl MockVol {
		fn new() -> Self {
			let mut nodes = BTreeMap::new();
			nodes.insert(PathBuf::from("/"), (1, Node::Dir));
			Self {
				nodes,
				lists: RefCell::default(),
				stats: RefCell::default(),
				reads: RefCell::default(),
				ranges: RefCell::default(),
			}
		}

		fn mkdir(&mut self, path: &str) {
			let ino = (self.nodes.len() + 1) as u64;
			self.nodes.insert(PathBuf::from(path), (ino, Node::Dir));
		}

		fn write_file(&mut self, path: &str, data: &[u8]) {
			let ino = (self.nodes.len() + 1) as u64;
			self.nodes
				.insert(PathBuf::from(path), (ino, Node::File(data.to_vec())));
		}

		fn add_symlink(&mut self, path: &str) {
			let ino = (self.nodes.len() + 1) as u64;
			self.nodes.insert(PathBuf::from(path), (ino, Node::Symlink));
		}

		fn attr_of(ino: u64, node: &Node) -> Attr {
			match node {
				Node::Dir => Attr {
					ino,
					mode: S_IFDIR | 0o755,
					..Attr::default()
				},
				Node::File(data) => Attr {
					ino,
					size: data.len() as u64,
					mode: S_IFREG | 0o644,
					..Attr::default()
				},
				Node::Symlink => Attr {
					ino,
					mode: S_IFLNK | 0o777,
					..Attr::default()
				},
			}
		}

		fn reset_counts(&self) {
			self.lists.borrow_mut().clear();
			self.stats.borrow_mut().clear();
			self.reads.borrow_mut().clear();
			self.ranges.borrow_mut().clear();
		}
	}

	impl Volume for MockVol {
		async fn stat(&self, path: &Path) -> io::Result<Attr> {
			self.stats.borrow_mut().push(path.to_path_buf());
			let (ino, node) = self
				.nodes
				.get(path)
				.ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
			Ok(Self::attr_of(*ino, node))
		}

		async fn list(&self, path: &Path) -> io::Result<Vec<WalkEntry>> {
			self.lists.borrow_mut().push(path.to_path_buf());
			let (_, node) = self
				.nodes
				.get(path)
				.ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
			if !matches!(node, Node::Dir) {
				return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
			}
			let mut out = Vec::new();
			for (p, (ino, n)) in &self.nodes {
				if p.parent() == Some(path) && p != path {
					out.push(WalkEntry {
						path: PathBuf::from(p.file_name().unwrap()),
						attr: Self::attr_of(*ino, n),
					});
				}
			}
			out.sort_by(|a, b| a.path.cmp(&b.path));
			Ok(out)
		}

		async fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
			self.reads.borrow_mut().push(path.to_path_buf());
			match self.nodes.get(path) {
				Some((_, Node::File(data))) => Ok(data.clone()),
				Some((_, Node::Dir)) => Err(io::Error::from_raw_os_error(libc::EISDIR)),
				Some((_, Node::Symlink)) => Err(io::Error::from_raw_os_error(libc::EPERM)),
				None => Err(io::Error::from_raw_os_error(libc::ENOENT)),
			}
		}

		async fn read_range(&self, path: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
			self.ranges.borrow_mut().push(path.to_path_buf());
			match self.nodes.get(path) {
				Some((_, Node::File(data))) => {
					let start = usize::try_from(offset)
						.unwrap_or(data.len())
						.min(data.len());
					let end = start.saturating_add(len).min(data.len());
					Ok(data[start..end].to_vec())
				}
				_ => Err(io::Error::from_raw_os_error(libc::ENOENT)),
			}
		}
	}

	#[test]
	fn signature_prefix_has_no_false_negatives() {
		let mut data = Vec::new();
		for i in 0..SEARCH_PAGE_SIZE * 3 {
			data.push(b'A' + (i * 17 % 26) as u8);
		}
		let sigs = compute_file_sigs(&data);
		for start in [0, 4000, 4095, 4096, 8180] {
			for len in [2, 3, 64, 200] {
				for sensitive in [true, false] {
					let pattern = data[start..start + len].to_vec();
					for b in query_buckets(&pattern, sensitive) {
						assert_ne!(sigs[start / SEARCH_PAGE_SIZE][b / 8] & (1 << (b % 8)), 0);
					}
				}
			}
		}
	}

	#[test]
	fn signature_xattr_validates_stamp_and_payload() {
		let data = b"line\n".repeat(1000);
		let attr = Attr {
			size: data.len() as u64,
			mtime: 1234,
			mtimensec: 5678,
			..Attr::default()
		};
		let sigs = FileSignatures::compute(&data);
		let raw = encode_sig_xattr(&attr, &sigs);
		assert_eq!(decode_sig_xattr(&attr, &raw), Some(sigs));
		for end in 0..raw.len() {
			assert!(decode_sig_xattr(&attr, &raw[..end]).is_none());
		}
		for changed in [
			Attr {
				mtime: 1235,
				..attr
			},
			Attr {
				mtimensec: 1,
				..attr
			},
			Attr {
				size: attr.size + 1,
				..attr
			},
		] {
			assert!(decode_sig_xattr(&changed, &raw).is_none());
		}
	}

	#[test]
	fn should_skip_subtree_supports_anchored_and_suffix_rules() {
		assert!(should_skip_subtree(Path::new("git"), &["/git"]));
		assert!(should_skip_subtree(Path::new("git/objects"), &["/git"]));
		assert!(!should_skip_subtree(Path::new("sub/git"), &["/git"]));
		assert!(!should_skip_subtree(Path::new("gitignore"), &["/git"]));
		assert!(should_skip_subtree(
			Path::new(".git/objects"),
			&[".git/objects"]
		));
		assert!(should_skip_subtree(
			Path::new("sub/.git/objects"),
			&[".git/objects"]
		));
		assert!(!should_skip_subtree(Path::new(""), &["/git", ""]));
	}

	#[test]
	fn walker_is_dfs_lexicographical_with_skip_dir_and_max_depth() {
		let mut vol = MockVol::new();
		vol.mkdir("/a");
		vol.write_file("/a/z.txt", b"z");
		vol.write_file("/a-b", b"ab");
		vol.mkdir("/git");
		vol.write_file("/git/secret", b"s");
		vol.mkdir("/gitignore");
		vol.write_file("/gitignore/keep", b"k");
		vol.mkdir("/sub");
		vol.mkdir("/sub/git");
		vol.write_file("/sub/git/keep", b"k");
		vol.add_symlink("/link");

		block_on(async {
			let mut walker = Walker::new("/");
			let mut seen = Vec::new();
			while let Some(entry) = walker.next(&vol).await.unwrap() {
				if entry.attr.mode & S_IFMT == S_IFDIR
					&& should_skip_subtree(&entry.path, &["/git"])
				{
					walker.skip_dir();
					continue;
				}
				seen.push(entry.path);
			}
			assert_eq!(
				seen,
				vec![
					PathBuf::from("a"),
					PathBuf::from("a/z.txt"),
					PathBuf::from("a-b"),
					PathBuf::from("gitignore"),
					PathBuf::from("gitignore/keep"),
					PathBuf::from("link"),
					PathBuf::from("sub"),
					PathBuf::from("sub/git"),
					PathBuf::from("sub/git/keep"),
				]
			);
			assert!(!vol.lists.borrow().iter().any(|p| p == Path::new("/git")));
			assert!(vol.stats.borrow().is_empty());

			// max_depth = 0 enumerates nothing.
			vol.reset_counts();
			assert!(
				Walker::new("/")
					.with_max_depth(Some(0))
					.next(&vol)
					.await
					.unwrap()
					.is_none()
			);
			assert!(vol.lists.borrow().is_empty());

			// max_depth = 1 yields only direct children.
			vol.reset_counts();
			let mut walker = Walker::new("/").with_max_depth(Some(1));
			let mut top = Vec::new();
			while let Some(entry) = walker.next(&vol).await.unwrap() {
				top.push(entry.path);
			}
			assert_eq!(
				top,
				vec![
					PathBuf::from("a"),
					PathBuf::from("a-b"),
					PathBuf::from("git"),
					PathBuf::from("gitignore"),
					PathBuf::from("link"),
					PathBuf::from("sub"),
				]
			);
			assert_eq!(*vol.lists.borrow(), vec![PathBuf::from("/")]);
		});
	}

	#[test]
	fn search_prunes_cold_and_hot_enforces_negation_grouping_and_limits() {
		let mut vol = MockVol::new();
		vol.mkdir("/skip");
		vol.write_file("/skip/hit.txt", b"hit hit\n");
		vol.mkdir("/build");
		vol.write_file("/build/drop.txt", b"hit\n");
		vol.write_file("/build/keep.txt", b"hit one\n");
		vol.write_file("/a.txt", b"hit first hit second\nhit line2\n");
		vol.write_file("/b.txt", b"hit b1\nhit b2\n");
		vol.write_file("/big.txt", &b"hit ".repeat(20));

		let index = SearchIndex::new(IndexOptions {
			persist_xattr: false,
			..IndexOptions::default()
		});

		async fn negation_filter(entry: &WalkEntry) -> io::Result<FilterDecision> {
			if entry.path == Path::new("skip") {
				Ok(FilterDecision::SkipSubtree)
			} else if entry.path == Path::new("build") || entry.path == Path::new("build/drop.txt")
			{
				// Returning Skip on directory "build" must still descend for "build/keep.txt".
				Ok(FilterDecision::Skip)
			} else {
				Ok(FilterDecision::Include)
			}
		}

		block_on(async {
			let root = Path::new("/");
			let query = SearchQuery::new("hit");

			// Cold path must not pollute reconciled_roots or touch pruned subtrees.
			vol.reset_counts();
			let cold = search(
				&vol,
				Some(&index),
				root,
				&query,
				&SearchOptions {
					grouping: MatchGrouping::All,
					max_file_size: Some(64),
					..SearchOptions::default()
				},
				negation_filter,
			)
			.await
			.unwrap();
			assert!(!index.is_reconciled(root));
			assert!(cold.truncated.is_none());
			assert_eq!(cold.matches.len(), 6);
			assert!(!vol.lists.borrow().iter().any(|p| p == Path::new("/skip")));
			assert!(!vol.reads.borrow().iter().any(|p| p.starts_with("/skip")));
			assert!(
				!vol.reads
					.borrow()
					.iter()
					.any(|p| p == Path::new("/build/drop.txt"))
			);
			assert!(
				!vol.reads
					.borrow()
					.iter()
					.any(|p| p == Path::new("/big.txt"))
			);

			// Grouping: FirstPerLine and FirstPerFile.
			let per_line = search(
				&vol,
				None,
				root,
				&query,
				&SearchOptions {
					grouping: MatchGrouping::FirstPerLine,
					max_file_size: Some(64),
					..SearchOptions::default()
				},
				negation_filter,
			)
			.await
			.unwrap();
			assert_eq!(per_line.matches.len(), 5);
			assert_eq!(
				(per_line.matches[0].line, per_line.matches[0].column),
				(1, 1)
			);

			let per_file = search(
				&vol,
				None,
				root,
				&query,
				&SearchOptions {
					grouping: MatchGrouping::FirstPerFile,
					max_file_size: Some(64),
					..SearchOptions::default()
				},
				negation_filter,
			)
			.await
			.unwrap();
			assert_eq!(
				per_file
					.matches
					.iter()
					.map(|m| m.path.as_path())
					.collect::<Vec<_>>(),
				vec![
					Path::new("/a.txt"),
					Path::new("/b.txt"),
					Path::new("/build/keep.txt"),
				]
			);

			// Reconcile once; hot path prunes PathIndex directly with zero list/stat/read I/O.
			index.ensure_reconciled(&vol, root).await.unwrap();
			assert!(index.is_reconciled(root));
			vol.reset_counts();
			let hot = index
				.search(
					&vol,
					root,
					&query,
					&SearchOptions {
						grouping: MatchGrouping::FirstPerLine,
						max_file_size: Some(64),
						..SearchOptions::default()
					},
					negation_filter,
				)
				.await
				.unwrap();
			assert!(vol.lists.borrow().is_empty());
			assert!(vol.stats.borrow().is_empty());
			assert!(vol.reads.borrow().is_empty());
			assert!(!vol.ranges.borrow().iter().any(|p| p.starts_with("/skip")));
			assert!(
				!vol.ranges
					.borrow()
					.iter()
					.any(|p| p == Path::new("/build/drop.txt"))
			);
			assert_eq!(hot.matches, per_line.matches);

			// Bounds accuracy on both hot (Some(&index)) and cold (None) paths.
			for idx in [Some(&index), None] {
				let m0 = search(
					&vol,
					idx,
					root,
					&query,
					&SearchOptions {
						max_matches: Some(0),
						..SearchOptions::default()
					},
					negation_filter,
				)
				.await
				.unwrap();
				assert!(m0.matches.is_empty());
				assert_eq!(m0.truncated, Some(TruncatedBy::MaxMatches));

				let m2 = search(
					&vol,
					idx,
					root,
					&query,
					&SearchOptions {
						max_matches: Some(2),
						max_file_size: Some(64),
						..SearchOptions::default()
					},
					negation_filter,
				)
				.await
				.unwrap();
				assert_eq!(m2.matches.len(), 2);
				assert_eq!(m2.truncated, Some(TruncatedBy::MaxMatches));

				let f1 = search(
					&vol,
					idx,
					root,
					&query,
					&SearchOptions {
						max_files: Some(1),
						max_file_size: Some(64),
						..SearchOptions::default()
					},
					negation_filter,
				)
				.await
				.unwrap();
				assert_eq!(f1.truncated, Some(TruncatedBy::MaxFiles));
				assert!(f1.matches.iter().all(|m| m.path == Path::new("/a.txt")));

				let b10 = search(
					&vol,
					idx,
					root,
					&query,
					&SearchOptions {
						max_scanned_bytes: Some(10),
						max_file_size: Some(64),
						..SearchOptions::default()
					},
					negation_filter,
				)
				.await
				.unwrap();
				assert_eq!(b10.truncated, Some(TruncatedBy::MaxScannedBytes));
				assert!(b10.matches.is_empty());
			}
		});
	}
}
