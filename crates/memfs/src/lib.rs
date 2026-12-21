//! An in-memory file system with structural-sharing Copy-on-Write trees.
//!
//! [`MemFs`] implements [`api::Fuse`] and [`api::Volume`]
//! over persistent [`imbl`] trees:
//!
//! - The inode table is an [`imbl::HashMap`] and directories/extended attributes
//!   are [`imbl::OrdMap`]s.
//! - Regular file data is stored as an [`imbl::Vector`] of 4 KiB pages
//!   (`Option<Arc<[u8; PAGE_SIZE]>>`, where `None` represents a sparse zero
//!   page), so [`Volume::clone_tree`] shares all underlying file pages and a
//!   small edit after cloning copies only the touched 4 KiB pages.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::CStr;
use std::io;
use std::path::{Component, Path};
use std::sync::Arc;

use api::sig::FileSignatures;
use api::{
	Attr, Context, CreateArgs, DirEntry, DirentInfo, Entry, Fuse, GetxattrReply, Kstatfs,
	ListxattrReply, Volume, WalkEntry, ZeroCopyReader, ZeroCopyWriter, name_to_path,
};
use api::{IndexOptions, SearchIndex};
use imbl::{HashMap as ImHashMap, OrdMap, Vector};

const PAGE_SIZE: usize = 4096;
const ROOT_ID: u64 = 1;
const NO_CACHE: (u64, u32) = (0, 0);

const FATTR_MODE: u32 = 1 << 0;
const FATTR_UID: u32 = 1 << 1;
const FATTR_GID: u32 = 1 << 2;
const FATTR_SIZE: u32 = 1 << 3;
const FATTR_ATIME: u32 = 1 << 4;
const FATTR_MTIME: u32 = 1 << 5;
const FATTR_ATIME_NOW: u32 = 1 << 7;
const FATTR_MTIME_NOW: u32 = 1 << 8;
const FATTR_CTIME: u32 = 1 << 10;

const FOPEN_DIRECT_IO: u32 = 1 << 0;
const FUSE_ASYNC_READ: u32 = 1 << 0;
const FUSE_BIG_WRITES: u32 = 1 << 5;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

const DT_DIR: u32 = 4;
const DT_REG: u32 = 8;
const DT_LNK: u32 = 10;

const O_RDONLY: u32 = 0;
const O_WRONLY: u32 = 1;
const O_ACCMODE: u32 = 3;
const O_EXCL: u32 = libc::O_EXCL as u32;
const O_TRUNC: u32 = libc::O_TRUNC as u32;
const O_APPEND: u32 = libc::O_APPEND as u32;

const RENAME_NOREPLACE: u32 = 1;
const RENAME_EXCHANGE: u32 = 2;

const XATTR_CREATE: u32 = 1;
const XATTR_REPLACE: u32 = 2;

type Inode = u64;
type Handle = u64;
type Page = Arc<[u8; PAGE_SIZE]>;

#[derive(Clone)]
enum NodeKind {
	Dir {
		parent: Inode,
		entries: OrdMap<Vec<u8>, Inode>,
	},
	File {
		pages: Vector<Option<Page>>,
	},
	Symlink {
		target: Vec<u8>,
	},
}

#[derive(Clone)]
struct Node {
	attr: Attr,
	xattrs: OrdMap<Vec<u8>, Vec<u8>>,
	kind: NodeKind,
}

impl Node {
	fn is_dir(&self) -> bool {
		matches!(self.kind, NodeKind::Dir { .. })
	}

	fn is_file(&self) -> bool {
		matches!(self.kind, NodeKind::File { .. })
	}

	fn is_symlink(&self) -> bool {
		matches!(self.kind, NodeKind::Symlink { .. })
	}

	fn dt_type(&self) -> u32 {
		match self.kind {
			NodeKind::Dir { .. } => DT_DIR,
			NodeKind::File { .. } => DT_REG,
			NodeKind::Symlink { .. } => DT_LNK,
		}
	}
}

/// The persistent, structural-sharing filesystem tree. Cloning this struct is
/// $O(1)$.
#[derive(Clone)]
struct TreeState {
	nodes: ImHashMap<Inode, Node>,
	next_inode: Inode,
}

impl TreeState {
	fn new() -> Self {
		let mut nodes = ImHashMap::new();
		nodes.insert(
			ROOT_ID,
			Node {
				attr: Attr {
					ino: ROOT_ID,
					size: 0,
					blocks: 0,
					atime: 0,
					mtime: 0,
					ctime: 0,
					atimensec: 0,
					mtimensec: 0,
					ctimensec: 0,
					mode: S_IFDIR | 0o755,
					nlink: 2,
					uid: 0,
					gid: 0,
					rdev: 0,
					blksize: PAGE_SIZE as u32,
					flags: 0,
				},
				xattrs: OrdMap::new(),
				kind: NodeKind::Dir {
					parent: ROOT_ID,
					entries: OrdMap::new(),
				},
			},
		);
		Self {
			nodes,
			next_inode: ROOT_ID + 1,
		}
	}

	fn node(&self, ino: Inode) -> io::Result<&Node> {
		self.nodes.get(&ino).ok_or_else(|| errno(libc::ENOENT))
	}

	fn node_mut(&mut self, ino: Inode) -> io::Result<&mut Node> {
		self.nodes.get_mut(&ino).ok_or_else(|| errno(libc::ENOENT))
	}

	fn allocate_inode(&mut self) -> io::Result<Inode> {
		let ino = self.next_inode;
		self.next_inode = self
			.next_inode
			.checked_add(1)
			.ok_or_else(|| errno(libc::EOVERFLOW))?;
		Ok(ino)
	}
}

struct OpenHandle {
	inode: Inode,
	flags: u32,
	directory: bool,
}

struct FsState {
	read_only: bool,
	tree: TreeState,
	handles: HashMap<Handle, OpenHandle>,
	next_handle: Handle,
}

/// An in-memory file system with page-level Copy-on-Write data sharing.
pub struct MemFs {
	index: Option<Arc<SearchIndex>>,
	state: RefCell<FsState>,
}

impl Default for MemFs {
	fn default() -> Self {
		Self::new(false)
	}
}

impl MemFs {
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

	/// Computes page signatures and exact newline counts directly from in-memory pages.
	pub fn native_file_signatures(&self, path: &Path) -> io::Result<Option<FileSignatures>> {
		self.with(|state| {
			let (parent, name) = state.resolve_parent(path)?;
			let ino = state.lookup_child(parent, &name)?;
			let node = state.tree.node(ino)?;
			let NodeKind::File { pages } = &node.kind else {
				return Ok(None);
			};
			let size = node.attr.size as usize;
			let mut sigs = FileSignatures {
				pages: Vec::new(),
				newlines: Vec::new(),
			};
			for p in 0..size.div_ceil(PAGE_SIZE) {
				let start = p * PAGE_SIZE;
				let end = (start + PAGE_SIZE + api::sig::SEARCH_OVERLAP).min(size);
				let mut window = Vec::with_capacity(end - start);
				for offset in start..end {
					window.push(
						pages
							.get(offset / PAGE_SIZE)
							.and_then(|p| p.as_ref())
							.map_or(0, |p| p[offset % PAGE_SIZE]),
					);
				}
				if window.contains(&0) {
					return Ok(Some(FileSignatures {
						pages: Vec::new(),
						newlines: Vec::new(),
					}));
				}
				sigs.pages.push(api::sig::compute_page_sig(&window));
				sigs.newlines.push(
					window[..PAGE_SIZE.min(size - start)]
						.iter()
						.filter(|&&b| b == b'\n')
						.count() as u16,
				);
			}
			Ok(Some(sigs))
		})
	}

	/// Creates a new empty in-memory file system.
	pub fn new(read_only: bool) -> Self {
		Self {
			index: None,
			state: RefCell::new(FsState {
				read_only,
				tree: TreeState::new(),
				handles: HashMap::new(),
				next_handle: 1,
			}),
		}
	}

	fn with<R>(&self, f: impl FnOnce(&mut FsState) -> io::Result<R>) -> io::Result<R> {
		f(&mut self.state.borrow_mut())
	}
}

impl FsState {
	fn writable(&self) -> io::Result<()> {
		if self.read_only {
			Err(errno(libc::EROFS))
		} else {
			Ok(())
		}
	}

	fn allocate_handle(&mut self, handle: OpenHandle) -> io::Result<Handle> {
		let id = self.next_handle;
		self.next_handle = self
			.next_handle
			.checked_add(1)
			.ok_or_else(|| errno(libc::EOVERFLOW))?;
		self.handles.insert(id, handle);
		Ok(id)
	}

	fn entry(node: &Node) -> Entry {
		Entry {
			inode: node.attr.ino,
			generation: 0,
			attr: node.attr,
			attr_timeout: NO_CACHE,
			entry_timeout: NO_CACHE,
		}
	}

	fn lookup_child(&self, parent: Inode, name: &[u8]) -> io::Result<Inode> {
		validate_component(name)?;
		let dir = self.tree.node(parent)?;
		match &dir.kind {
			NodeKind::Dir { entries, .. } => entries
				.get(name)
				.copied()
				.ok_or_else(|| errno(libc::ENOENT)),
			_ => Err(errno(libc::ENOTDIR)),
		}
	}

	fn lookup(&self, parent: Inode, name: &CStr) -> io::Result<Entry> {
		let child_ino = self.lookup_child(parent, name.to_bytes())?;
		let node = self.tree.node(child_ino)?;
		Ok(Self::entry(node))
	}

	fn getattr(&self, inode: Inode) -> io::Result<Attr> {
		Ok(self.tree.node(inode)?.attr)
	}

	fn setattr(&mut self, inode: Inode, attr: Attr, valid: u32) -> io::Result<Attr> {
		self.writable()?;
		if valid & FATTR_CTIME != 0 {
			return Err(errno(libc::EOPNOTSUPP));
		}
		if valid & (FATTR_ATIME | FATTR_ATIME_NOW) == (FATTR_ATIME | FATTR_ATIME_NOW)
			|| valid & (FATTR_MTIME | FATTR_MTIME_NOW) == (FATTR_MTIME | FATTR_MTIME_NOW)
		{
			return Err(errno(libc::EINVAL));
		}
		let node = self.tree.node_mut(inode)?;
		if node.is_symlink() {
			return Err(errno(libc::ELOOP));
		}
		if valid & FATTR_MODE != 0 {
			let file_type = node.attr.mode & S_IFMT;
			node.attr.mode = file_type | (attr.mode & 0o7777);
		}
		if valid & FATTR_UID != 0 {
			node.attr.uid = attr.uid;
		}
		if valid & FATTR_GID != 0 {
			node.attr.gid = attr.gid;
		}
		if valid & (FATTR_UID | FATTR_GID) != 0 {
			clear_capability(node);
			clear_suid_sgid_node(node);
		}
		if valid & FATTR_SIZE != 0 {
			truncate_node(node, attr.size)?;
			clear_capability(node);
			if valid & api::FATTR_KILL_SUIDGID != 0 {
				clear_suid_sgid_node(node);
			}
		}
		if valid & FATTR_ATIME != 0 {
			node.attr.atime = attr.atime;
			node.attr.atimensec = attr.atimensec;
		}
		if valid & FATTR_MTIME != 0 {
			node.attr.mtime = attr.mtime;
			node.attr.mtimensec = attr.mtimensec;
		}
		Ok(node.attr)
	}

	fn read_link(&self, inode: Inode) -> io::Result<Vec<u8>> {
		match &self.tree.node(inode)?.kind {
			NodeKind::Symlink { target } => Ok(target.clone()),
			_ => Err(errno(libc::EINVAL)),
		}
	}

	fn create_node(
		&mut self,
		ctx: &Context,
		parent: Inode,
		name: &[u8],
		mode: u32,
		rdev: u32,
		kind: NodeKind,
	) -> io::Result<Entry> {
		self.writable()?;
		validate_component(name)?;
		let dir = self.tree.node(parent)?;
		let NodeKind::Dir { entries, .. } = &dir.kind else {
			return Err(errno(libc::ENOTDIR));
		};
		if entries.contains_key(name) {
			return Err(errno(libc::EEXIST));
		}
		let is_dir = matches!(kind, NodeKind::Dir { .. });
		let ino = self.tree.allocate_inode()?;
		let node = Node {
			attr: Attr {
				ino,
				size: match &kind {
					NodeKind::Symlink { target } => target.len() as u64,
					_ => 0,
				},
				blocks: 0,
				atime: 0,
				mtime: 0,
				ctime: 0,
				atimensec: 0,
				mtimensec: 0,
				ctimensec: 0,
				mode,
				nlink: if is_dir { 2 } else { 1 },
				uid: ctx.uid,
				gid: ctx.gid,
				rdev,
				blksize: PAGE_SIZE as u32,
				flags: 0,
			},
			xattrs: OrdMap::new(),
			kind,
		};
		let entry = Self::entry(&node);
		self.tree.nodes.insert(ino, node);
		let parent_node = self.tree.node_mut(parent)?;
		if let NodeKind::Dir { entries, .. } = &mut parent_node.kind {
			entries.insert(name.to_vec(), ino);
		}
		if is_dir {
			parent_node.attr.nlink = parent_node.attr.nlink.saturating_add(1);
		}
		Ok(entry)
	}

	fn mkdir(
		&mut self,
		ctx: &Context,
		parent: Inode,
		name: &[u8],
		mode: u32,
		umask: u32,
	) -> io::Result<Entry> {
		self.create_node(
			ctx,
			parent,
			name,
			S_IFDIR | (mode & !umask & 0o7777),
			0,
			NodeKind::Dir {
				parent,
				entries: OrdMap::new(),
			},
		)
	}

	fn mknod(
		&mut self,
		ctx: &Context,
		parent: Inode,
		name: &[u8],
		mode: u32,
		rdev: u32,
		umask: u32,
	) -> io::Result<Entry> {
		if mode & S_IFMT != S_IFREG {
			return Err(errno(libc::EPERM));
		}
		self.create_node(
			ctx,
			parent,
			name,
			S_IFREG | (mode & !umask & 0o7777),
			rdev,
			NodeKind::File {
				pages: Vector::new(),
			},
		)
	}

	fn symlink(
		&mut self,
		ctx: &Context,
		parent: Inode,
		name: &[u8],
		target: &[u8],
	) -> io::Result<Entry> {
		self.create_node(
			ctx,
			parent,
			name,
			S_IFLNK | 0o777,
			0,
			NodeKind::Symlink {
				target: target.to_vec(),
			},
		)
	}

	fn link(&mut self, inode: Inode, new_parent: Inode, new_name: &[u8]) -> io::Result<Entry> {
		self.writable()?;
		validate_component(new_name)?;
		if self.tree.node(inode)?.is_dir() {
			return Err(errno(libc::EPERM));
		}
		let parent_dir = self.tree.node(new_parent)?;
		let NodeKind::Dir { entries, .. } = &parent_dir.kind else {
			return Err(errno(libc::ENOTDIR));
		};
		if entries.contains_key(new_name) {
			return Err(errno(libc::EEXIST));
		}
		let parent_mut = self.tree.node_mut(new_parent)?;
		if let NodeKind::Dir { entries, .. } = &mut parent_mut.kind {
			entries.insert(new_name.to_vec(), inode);
		}
		let target = self.tree.node_mut(inode)?;
		target.attr.nlink = target.attr.nlink.saturating_add(1);
		Ok(Self::entry(target))
	}

	fn unlink(&mut self, parent: Inode, name: &[u8], directory: bool) -> io::Result<()> {
		self.writable()?;
		validate_component(name)?;
		let child_ino = self.lookup_child(parent, name)?;
		let child = self.tree.node(child_ino)?;
		if directory {
			let NodeKind::Dir { entries, .. } = &child.kind else {
				return Err(errno(libc::ENOTDIR));
			};
			if !entries.is_empty() {
				return Err(errno(libc::ENOTEMPTY));
			}
		} else if child.is_dir() {
			return Err(errno(libc::EISDIR));
		}

		let parent_node = self.tree.node_mut(parent)?;
		if let NodeKind::Dir { entries, .. } = &mut parent_node.kind {
			entries.remove(name);
		}
		if directory {
			parent_node.attr.nlink = parent_node.attr.nlink.saturating_sub(1);
			self.tree.nodes.remove(&child_ino);
		} else {
			let remove = {
				let node = self.tree.node_mut(child_ino)?;
				node.attr.nlink = node.attr.nlink.saturating_sub(1);
				node.attr.nlink == 0
					&& !self
						.handles
						.values()
						.any(|handle| handle.inode == child_ino)
			};
			if remove {
				self.tree.nodes.remove(&child_ino);
			}
		}
		Ok(())
	}

	fn is_ancestor(&self, ancestor: Inode, mut current: Inode) -> bool {
		while current != ROOT_ID {
			if current == ancestor {
				return true;
			}
			let Some(node) = self.tree.nodes.get(&current) else {
				break;
			};
			match node.kind {
				NodeKind::Dir { parent, .. } => current = parent,
				_ => break,
			}
		}
		ancestor == ROOT_ID
	}

	fn rename(
		&mut self,
		old_parent: Inode,
		old_name: &[u8],
		new_parent: Inode,
		new_name: &[u8],
		flags: u32,
	) -> io::Result<()> {
		self.writable()?;
		validate_component(old_name)?;
		validate_component(new_name)?;
		if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE) != 0 {
			return Err(errno(libc::EINVAL));
		}
		let src_ino = self.lookup_child(old_parent, old_name)?;
		let dst_ino = self.lookup_child(new_parent, new_name).ok();

		if flags & RENAME_EXCHANGE != 0 {
			let Some(dst_ino) = dst_ino else {
				return Err(errno(libc::ENOENT));
			};
			if self.is_ancestor(src_ino, new_parent) || self.is_ancestor(dst_ino, old_parent) {
				return Err(errno(libc::EINVAL));
			}
			let src_is_dir = self.tree.node(src_ino)?.is_dir();
			let dst_is_dir = self.tree.node(dst_ino)?.is_dir();
			if let NodeKind::Dir { entries, .. } = &mut self.tree.node_mut(old_parent)?.kind {
				entries.insert(old_name.to_vec(), dst_ino);
			}
			if let NodeKind::Dir { entries, .. } = &mut self.tree.node_mut(new_parent)?.kind {
				entries.insert(new_name.to_vec(), src_ino);
			}
			if src_is_dir
				&& let NodeKind::Dir { parent, .. } = &mut self.tree.node_mut(src_ino)?.kind
			{
				*parent = new_parent;
			}
			if dst_is_dir
				&& let NodeKind::Dir { parent, .. } = &mut self.tree.node_mut(dst_ino)?.kind
			{
				*parent = old_parent;
			}
			return Ok(());
		}

		if flags & RENAME_NOREPLACE != 0 && dst_ino.is_some() {
			return Err(errno(libc::EEXIST));
		}
		if old_parent == new_parent && old_name == new_name {
			return Ok(());
		}
		if self.is_ancestor(src_ino, new_parent) {
			return Err(errno(libc::EINVAL));
		}

		let src_is_dir = self.tree.node(src_ino)?.is_dir();
		if let Some(dst_ino) = dst_ino {
			if dst_ino == src_ino {
				if let NodeKind::Dir { entries, .. } = &mut self.tree.node_mut(old_parent)?.kind {
					entries.remove(old_name);
				}
				let target = self.tree.node_mut(src_ino)?;
				target.attr.nlink = target.attr.nlink.saturating_sub(1);
				return Ok(());
			}
			let dst = self.tree.node(dst_ino)?;
			if src_is_dir {
				let NodeKind::Dir { entries, .. } = &dst.kind else {
					return Err(errno(libc::ENOTDIR));
				};
				if !entries.is_empty() {
					return Err(errno(libc::ENOTEMPTY));
				}
			} else if dst.is_dir() {
				return Err(errno(libc::EISDIR));
			}
			self.unlink(new_parent, new_name, src_is_dir)?;
		}

		let old_dir = self.tree.node_mut(old_parent)?;
		if let NodeKind::Dir { entries, .. } = &mut old_dir.kind {
			entries.remove(old_name);
		}
		if src_is_dir {
			old_dir.attr.nlink = old_dir.attr.nlink.saturating_sub(1);
		}

		let new_dir = self.tree.node_mut(new_parent)?;
		if let NodeKind::Dir { entries, .. } = &mut new_dir.kind {
			entries.insert(new_name.to_vec(), src_ino);
		}
		if src_is_dir {
			new_dir.attr.nlink = new_dir.attr.nlink.saturating_add(1);
			if let NodeKind::Dir { parent, .. } = &mut self.tree.node_mut(src_ino)?.kind {
				*parent = new_parent;
			}
		}
		Ok(())
	}

	fn open(
		&mut self,
		inode: Inode,
		flags: u32,
		fuse_flags: u32,
		directory: bool,
	) -> io::Result<Handle> {
		let access = flags & O_ACCMODE;
		if self.read_only && (access != O_RDONLY || flags & O_TRUNC != 0) {
			return Err(errno(libc::EROFS));
		}
		let node = self.tree.node_mut(inode)?;
		if node.is_symlink() {
			return Err(errno(libc::ELOOP));
		}
		if directory {
			if !node.is_dir() {
				return Err(errno(libc::ENOTDIR));
			}
		} else if node.is_dir() {
			return Err(errno(libc::EISDIR));
		}
		if !directory && flags & O_TRUNC != 0 {
			truncate_node(node, 0)?;
			clear_capability(node);
			if fuse_flags & api::FUSE_OPEN_KILL_SUIDGID != 0 {
				clear_suid_sgid_node(node);
			}
		}
		self.allocate_handle(OpenHandle {
			inode,
			flags,
			directory,
		})
	}

	fn create(
		&mut self,
		ctx: &Context,
		parent: Inode,
		name: &[u8],
		flags: u32,
		fuse_flags: u32,
		mode: u32,
		umask: u32,
	) -> io::Result<(Entry, Handle)> {
		self.writable()?;
		validate_component(name)?;
		if let Ok(existing_ino) = self.lookup_child(parent, name) {
			if flags & O_EXCL != 0 {
				return Err(errno(libc::EEXIST));
			}
			let handle = self.open(existing_ino, flags, fuse_flags, false)?;
			let entry = Self::entry(self.tree.node(existing_ino)?);
			return Ok((entry, handle));
		}
		let entry = self.create_node(
			ctx,
			parent,
			name,
			S_IFREG | (mode & !umask & 0o7777),
			0,
			NodeKind::File {
				pages: Vector::new(),
			},
		)?;
		let handle = self.allocate_handle(OpenHandle {
			inode: entry.inode,
			flags,
			directory: false,
		})?;
		Ok((entry, handle))
	}

	fn release(&mut self, handle: Handle, directory: bool) -> io::Result<()> {
		let Some(open) = self.handles.get(&handle) else {
			return Err(errno(libc::EBADF));
		};
		if open.directory != directory {
			return Err(errno(libc::EBADF));
		}
		let ino = open.inode;
		self.handles.remove(&handle);
		if !directory
			&& let Some(node) = self.tree.nodes.get(&ino)
			&& node.attr.nlink == 0
			&& !self.handles.values().any(|h| h.inode == ino)
		{
			self.tree.nodes.remove(&ino);
		}
		Ok(())
	}

	fn read_bytes(
		&self,
		inode: Inode,
		offset: u64,
		size: usize,
		mut visit: impl FnMut(&[u8]) -> io::Result<()>,
	) -> io::Result<usize> {
		let node = self.tree.node(inode)?;
		let NodeKind::File { pages } = &node.kind else {
			return Err(errno(libc::EISDIR));
		};
		if offset >= node.attr.size || size == 0 {
			return Ok(0);
		}
		let avail = (node.attr.size - offset).min(size as u64) as usize;
		let zero_page = [0u8; PAGE_SIZE];
		let mut read = 0usize;
		while read < avail {
			let pos = offset as usize + read;
			let page_idx = pos / PAGE_SIZE;
			let page_off = pos % PAGE_SIZE;
			let chunk = (PAGE_SIZE - page_off).min(avail - read);
			let slice = match pages.get(page_idx).and_then(|page| page.as_deref()) {
				Some(page) => &page[page_off..page_off + chunk],
				None => &zero_page[..chunk],
			};
			visit(slice)?;
			read += chunk;
		}
		Ok(read)
	}

	fn write_slice(&mut self, inode: Inode, offset: u64, data: &[u8]) -> io::Result<usize> {
		self.writable()?;
		let node = self.tree.node_mut(inode)?;
		write_into_node(node, offset, data)
	}

	fn set_xattr(&mut self, inode: Inode, name: &CStr, value: &[u8], flags: u32) -> io::Result<()> {
		self.writable()?;
		ensure_user_xattr(name)?;
		let node = self.tree.node_mut(inode)?;
		if node.is_symlink() {
			return Err(errno(libc::EPERM));
		}
		let key = name.to_bytes().to_vec();
		let exists = node.xattrs.contains_key(&key);
		if flags & XATTR_CREATE != 0 && exists {
			return Err(errno(libc::EEXIST));
		}
		if flags & XATTR_REPLACE != 0 && !exists {
			return Err(errno(libc::ENODATA));
		}
		node.xattrs.insert(key, value.to_vec());
		Ok(())
	}

	fn get_xattr(&self, inode: Inode, name: Option<&CStr>, size: usize) -> io::Result<Vec<u8>> {
		if let Some(name) = name
			&& !name.to_bytes().starts_with(b"user.")
		{
			return Err(errno(libc::ENODATA));
		}
		let node = self.tree.node(inode)?;
		if node.is_symlink() {
			return match name {
				Some(_) => Err(errno(libc::ENODATA)),
				None => Ok(Vec::new()),
			};
		}
		let data = match name {
			Some(name) => node
				.xattrs
				.get(name.to_bytes())
				.cloned()
				.ok_or_else(|| errno(libc::ENODATA))?,
			None => {
				let mut list = Vec::new();
				for key in node.xattrs.keys() {
					list.extend_from_slice(key);
					list.push(0);
				}
				list
			}
		};
		if size != 0 && data.len() > size {
			return Err(errno(libc::ERANGE));
		}
		Ok(data)
	}

	fn remove_xattr(&mut self, inode: Inode, name: &CStr) -> io::Result<()> {
		self.writable()?;
		ensure_user_xattr(name)?;
		let node = self.tree.node_mut(inode)?;
		if node.is_symlink() {
			return Err(errno(libc::EPERM));
		}
		node.xattrs
			.remove(name.to_bytes())
			.ok_or_else(|| errno(libc::ENODATA))?;
		Ok(())
	}

	fn access(&self, ctx: &Context, inode: Inode, mask: u32) -> io::Result<()> {
		if mask == 0 {
			return Ok(());
		}
		if self.read_only && mask & 2 != 0 {
			return Err(errno(libc::EROFS));
		}
		let node = self.tree.node(inode)?;
		let mode = node.attr.mode;
		if ctx.uid == 0 {
			if mask & 1 != 0 && !node.is_dir() && mode & 0o111 == 0 {
				return Err(errno(libc::EACCES));
			}
			return Ok(());
		}
		let bits = if ctx.uid == node.attr.uid {
			(mode >> 6) & 0o7
		} else if ctx.gid == node.attr.gid {
			(mode >> 3) & 0o7
		} else {
			mode & 0o7
		};
		if mask & !bits != 0 {
			return Err(errno(libc::EACCES));
		}
		Ok(())
	}

	fn read_dir(
		&self,
		handle: Handle,
		offset: u64,
		max: usize,
	) -> io::Result<(Inode, Vec<DirEntry>)> {
		let Some(open) = self.handles.get(&handle) else {
			return Err(errno(libc::EBADF));
		};
		if !open.directory {
			return Err(errno(libc::EBADF));
		}
		let dir = self.tree.node(open.inode)?;
		let NodeKind::Dir { entries, .. } = &dir.kind else {
			return Err(errno(libc::ENOTDIR));
		};
		let mut out = Vec::new();
		let mut bytes = 0usize;
		for (index, (name, &child_ino)) in entries.iter().enumerate().skip(offset as usize) {
			let entry_len = (24 + name.len() + 7) & !7;
			if entry_len > max || bytes + entry_len > max {
				break;
			}
			let kind = self
				.tree
				.nodes
				.get(&child_ino)
				.map(Node::dt_type)
				.unwrap_or(DT_REG);
			out.push(DirEntry {
				ino: child_ino,
				offset: (index + 1) as u64,
				type_: kind,
				name: name.clone(),
			});
			bytes += entry_len;
		}
		Ok((open.inode, out))
	}

	fn resolve_dir(&self, parts: &[Vec<u8>]) -> io::Result<Inode> {
		let mut current = ROOT_ID;
		for part in parts {
			current = self.lookup_child(current, part)?;
			if !self.tree.node(current)?.is_dir() {
				return Err(errno(libc::ENOTDIR));
			}
		}
		Ok(current)
	}

	fn resolve_parent(&self, path: &Path) -> io::Result<(Inode, Vec<u8>)> {
		let mut parts = split_path(path)?;
		let name = parts.pop().ok_or_else(|| errno(libc::EINVAL))?;
		let parent = self.resolve_dir(&parts)?;
		Ok((parent, name))
	}

	fn list(&self, path: &Path) -> io::Result<Vec<WalkEntry>> {
		let parts = split_path(path)?;
		let dir_ino = self.resolve_dir(&parts)?;
		let node = self.tree.node(dir_ino)?;
		let NodeKind::Dir { entries, .. } = &node.kind else {
			return Err(errno(libc::ENOTDIR));
		};
		let mut out = Vec::with_capacity(entries.len());
		for (name, &child_ino) in entries {
			let child = self.tree.node(child_ino)?;
			out.push(WalkEntry {
				path: name_to_path(name)?,
				attr: child.attr,
			});
		}
		out.sort_by(|a, b| a.path.cmp(&b.path));
		Ok(out)
	}

	fn remove_subtree(&mut self, parent: Inode, name: &[u8]) -> io::Result<()> {
		let child_ino = self.lookup_child(parent, name)?;
		if self.tree.node(child_ino)?.is_dir() {
			let names: Vec<Vec<u8>> = match &self.tree.node(child_ino)?.kind {
				NodeKind::Dir { entries, .. } => entries.keys().cloned().collect(),
				_ => Vec::new(),
			};
			for sub in names {
				self.remove_subtree(child_ino, &sub)?;
			}
			self.unlink(parent, name, true)
		} else {
			self.unlink(parent, name, false)
		}
	}
}

fn mark_modified(node: &mut Node) {
	let now = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.unwrap_or_default();
	let next = (u128::from(node.attr.mtime) * 1_000_000_000 + u128::from(node.attr.mtimensec) + 1)
		.max(now.as_nanos());
	node.attr.mtime = (next / 1_000_000_000) as u64;
	node.attr.mtimensec = (next % 1_000_000_000) as u32;
}

fn truncate_node(node: &mut Node, size: u64) -> io::Result<()> {
	let NodeKind::File { pages } = &mut node.kind else {
		return Err(errno(libc::EISDIR));
	};
	let needed_pages = (size as usize).div_ceil(PAGE_SIZE);
	if pages.len() > needed_pages {
		pages.truncate(needed_pages);
	}
	let tail = (size as usize) % PAGE_SIZE;
	if tail != 0
		&& let Some(Some(last)) = pages.get_mut(needed_pages - 1)
	{
		let buf = Arc::make_mut(last);
		buf[tail..].fill(0);
	}
	node.attr.size = size;
	node.attr.blocks = size.div_ceil(512);
	mark_modified(node);
	Ok(())
}

fn write_into_node(node: &mut Node, offset: u64, data: &[u8]) -> io::Result<usize> {
	let NodeKind::File { pages } = &mut node.kind else {
		return Err(errno(libc::EISDIR));
	};
	if data.is_empty() {
		return Ok(0);
	}
	let end = offset
		.checked_add(data.len() as u64)
		.ok_or_else(|| errno(libc::EFBIG))?;
	let needed_pages = (end as usize).div_ceil(PAGE_SIZE);
	while pages.len() < needed_pages {
		pages.push_back(None);
	}
	let mut written = 0usize;
	while written < data.len() {
		let pos = offset as usize + written;
		let page_idx = pos / PAGE_SIZE;
		let page_off = pos % PAGE_SIZE;
		let chunk = (PAGE_SIZE - page_off).min(data.len() - written);
		let slot = pages.get_mut(page_idx).expect("page allocated");
		let page = slot.get_or_insert_with(|| Arc::new([0u8; PAGE_SIZE]));
		let buf = Arc::make_mut(page);
		buf[page_off..page_off + chunk].copy_from_slice(&data[written..written + chunk]);
		written += chunk;
	}
	if end > node.attr.size {
		node.attr.size = end;
		node.attr.blocks = end.div_ceil(512);
	}
	mark_modified(node);
	Ok(written)
}

fn clear_capability(node: &mut Node) {
	node.xattrs.remove(b"security.capability".as_slice());
}

fn clear_suid_sgid_node(node: &mut Node) {
	let file_type = node.attr.mode & S_IFMT;
	let perm = node.attr.mode & 0o7777;
	node.attr.mode = file_type | api::clear_suid_sgid(perm);
}

impl Fuse for MemFs {
	type Inode = u64;
	type Handle = u64;

	async fn init(&self, capable: u32) -> io::Result<u32> {
		Ok(capable
			& (FUSE_ASYNC_READ
				| FUSE_BIG_WRITES
				| api::FUSE_PARALLEL_DIROPS
				| api::FUSE_HANDLE_KILLPRIV_V2))
	}

	async fn lookup(&self, _ctx: &Context, parent: u64, name: &CStr) -> io::Result<Entry> {
		self.with(|state| state.lookup(parent, name))
	}

	async fn forget(&self, _ctx: &Context, _inode: u64, _count: u64) {}

	async fn batch_forget(&self, _ctx: &Context, _requests: Vec<(u64, u64)>) {}

	async fn getattr(
		&self,
		_ctx: &Context,
		inode: u64,
		_handle: Option<u64>,
	) -> io::Result<(Attr, (u64, u32))> {
		self.with(|state| state.getattr(inode).map(|attr| (attr, NO_CACHE)))
	}

	async fn setattr(
		&self,
		_ctx: &Context,
		inode: u64,
		attr: Attr,
		_handle: Option<u64>,
		valid: u32,
	) -> io::Result<(Attr, (u64, u32))> {
		self.with(|state| {
			state
				.setattr(inode, attr, valid)
				.map(|attr| (attr, NO_CACHE))
		})
	}

	async fn readlink(&self, _ctx: &Context, inode: u64) -> io::Result<Vec<u8>> {
		self.with(|state| state.read_link(inode))
	}

	async fn symlink(
		&self,
		ctx: &Context,
		linkname: &CStr,
		parent: u64,
		name: &CStr,
	) -> io::Result<Entry> {
		self.with(|state| state.symlink(ctx, parent, name.to_bytes(), linkname.to_bytes()))
	}

	async fn mknod(
		&self,
		ctx: &Context,
		parent: u64,
		name: &CStr,
		mode: u32,
		rdev: u32,
		umask: u32,
	) -> io::Result<Entry> {
		self.with(|state| state.mknod(ctx, parent, name.to_bytes(), mode, rdev, umask))
	}

	async fn mkdir(
		&self,
		ctx: &Context,
		parent: u64,
		name: &CStr,
		mode: u32,
		umask: u32,
	) -> io::Result<Entry> {
		self.with(|state| state.mkdir(ctx, parent, name.to_bytes(), mode, umask))
	}

	async fn unlink(&self, _ctx: &Context, parent: u64, name: &CStr) -> io::Result<()> {
		self.with(|state| state.unlink(parent, name.to_bytes(), false))
	}

	async fn rmdir(&self, _ctx: &Context, parent: u64, name: &CStr) -> io::Result<()> {
		self.with(|state| state.unlink(parent, name.to_bytes(), true))
	}

	async fn rename(
		&self,
		_ctx: &Context,
		olddir: u64,
		oldname: &CStr,
		newdir: u64,
		newname: &CStr,
		flags: u32,
	) -> io::Result<()> {
		self.with(|state| {
			state.rename(
				olddir,
				oldname.to_bytes(),
				newdir,
				newname.to_bytes(),
				flags,
			)
		})
	}

	async fn link(
		&self,
		_ctx: &Context,
		inode: u64,
		newparent: u64,
		newname: &CStr,
	) -> io::Result<Entry> {
		self.with(|state| state.link(inode, newparent, newname.to_bytes()))
	}

	async fn open(
		&self,
		_ctx: &Context,
		inode: u64,
		flags: u32,
		fuse_flags: u32,
	) -> io::Result<(u64, u32)> {
		self.with(|state| {
			state
				.open(inode, flags, fuse_flags, false)
				.map(|h| (h, FOPEN_DIRECT_IO))
		})
	}

	async fn create(
		&self,
		ctx: &Context,
		parent: u64,
		name: &CStr,
		args: CreateArgs,
	) -> io::Result<(Entry, u64, u32)> {
		self.with(|state| {
			state
				.create(
					ctx,
					parent,
					name.to_bytes(),
					args.flags,
					args.fuse_flags,
					args.mode,
					args.umask,
				)
				.map(|(entry, h)| (entry, h, FOPEN_DIRECT_IO))
		})
	}

	async fn read(
		&self,
		_ctx: &Context,
		_inode: u64,
		handle: u64,
		out: &mut dyn ZeroCopyWriter,
		size: u32,
		offset: u64,
	) -> io::Result<usize> {
		let written = self.with(|state| {
			let Some(open) = state.handles.get(&handle) else {
				return Err(errno(libc::EBADF));
			};
			if open.directory || open.flags & O_ACCMODE == O_WRONLY {
				return Err(errno(libc::EBADF));
			}
			let memory = out.memory();
			let extents = out.extents();
			let mut ext_idx = 0usize;
			let mut ext_off = 0usize;
			state.read_bytes(open.inode, offset, size as usize, |mut src| {
				while !src.is_empty() && ext_idx < extents.len() {
					let extent = extents[ext_idx];
					let rem = extent.len.saturating_sub(ext_off);
					if rem == 0 {
						ext_idx += 1;
						ext_off = 0;
						continue;
					}
					let take = src.len().min(rem);
					let range = memory.resolve(extent.offset as usize + ext_off, take)?;
					unsafe {
						std::ptr::copy_nonoverlapping(src.as_ptr(), range.ptr, take);
					}
					src = &src[take..];
					ext_off += take;
				}
				Ok(())
			})
		})?;
		out.written(written)?;
		Ok(written)
	}

	async fn write(
		&self,
		_ctx: &Context,
		_inode: u64,
		handle: u64,
		input: &mut dyn ZeroCopyReader,
		size: u32,
		offset: u64,
		write_flags: u32,
	) -> io::Result<usize> {
		self.with(|state| {
			state.writable()?;
			let Some(open) = state.handles.get(&handle) else {
				return Err(errno(libc::EBADF));
			};
			if open.directory || open.flags & O_ACCMODE == O_RDONLY {
				return Err(errno(libc::EBADF));
			}
			let ino = open.inode;
			let append = open.flags & O_APPEND != 0;
			let memory = input.memory();
			let extents = input.extents(size as usize);
			let node = state.tree.node_mut(ino)?;
			let mut at = if append { node.attr.size } else { offset };
			let mut total = 0usize;
			for extent in extents {
				if extent.len == 0 {
					continue;
				}
				let range = memory.resolve(extent.offset as usize, extent.len)?;
				let slice = unsafe { std::slice::from_raw_parts(range.ptr, range.len) };
				let n = write_into_node(node, at, slice)?;
				at += n as u64;
				total += n;
			}
			clear_capability(node);
			if write_flags & api::FUSE_WRITE_KILL_SUIDGID != 0 {
				clear_suid_sgid_node(node);
			}
			Ok(total)
		})
	}

	async fn flush(&self, _ctx: &Context, _inode: u64, handle: u64) -> io::Result<()> {
		self.with(|state| match state.handles.get(&handle) {
			Some(open) if !open.directory => Ok(()),
			_ => Err(errno(libc::EBADF)),
		})
	}

	async fn fsync(
		&self,
		_ctx: &Context,
		_inode: u64,
		_datasync: bool,
		handle: u64,
	) -> io::Result<()> {
		self.with(|state| match state.handles.get(&handle) {
			Some(open) if !open.directory => Ok(()),
			_ => Err(errno(libc::EBADF)),
		})
	}

	async fn release(
		&self,
		_ctx: &Context,
		_inode: u64,
		_flags: u32,
		handle: u64,
	) -> io::Result<()> {
		self.with(|state| state.release(handle, false))
	}

	async fn statfs(&self, _ctx: &Context, _inode: u64) -> io::Result<Kstatfs> {
		self.with(|state| {
			Ok(Kstatfs {
				blocks: 1 << 20,
				bfree: 1 << 20,
				bavail: 1 << 20,
				files: state.tree.nodes.len() as u64,
				ffree: 1 << 20,
				bsize: PAGE_SIZE as u32,
				namelen: 255,
				frsize: PAGE_SIZE as u32,
				..Kstatfs::default()
			})
		})
	}

	async fn setxattr(
		&self,
		_ctx: &Context,
		inode: u64,
		name: &CStr,
		value: &[u8],
		flags: u32,
	) -> io::Result<()> {
		self.with(|state| state.set_xattr(inode, name, value, flags))
	}

	async fn getxattr(
		&self,
		_ctx: &Context,
		inode: u64,
		name: &CStr,
		size: u32,
	) -> io::Result<GetxattrReply> {
		self.with(|state| {
			let value = state.get_xattr(inode, Some(name), size as usize)?;
			if size == 0 {
				Ok(GetxattrReply::Size(value.len() as u32))
			} else {
				Ok(GetxattrReply::Value(value))
			}
		})
	}

	async fn listxattr(&self, _ctx: &Context, inode: u64, size: u32) -> io::Result<ListxattrReply> {
		self.with(|state| {
			let value = state.get_xattr(inode, None, size as usize)?;
			if size == 0 {
				Ok(ListxattrReply::Size(value.len() as u32))
			} else {
				Ok(ListxattrReply::Names(value))
			}
		})
	}

	async fn removexattr(&self, _ctx: &Context, inode: u64, name: &CStr) -> io::Result<()> {
		self.with(|state| state.remove_xattr(inode, name))
	}

	async fn opendir(&self, _ctx: &Context, inode: u64) -> io::Result<u64> {
		self.with(|state| state.open(inode, O_RDONLY, 0, true))
	}

	async fn readdirplus(
		&self,
		_ctx: &Context,
		_inode: u64,
		handle: u64,
		size: u32,
		offset: u64,
	) -> io::Result<Vec<(Entry, DirentInfo)>> {
		self.with(|state| {
			let (_, entries) = state.read_dir(handle, offset, size as usize)?;
			let mut out = Vec::with_capacity(entries.len());
			for item in entries {
				if let Ok(node) = state.tree.node(item.ino) {
					out.push((
						FsState::entry(node),
						DirentInfo {
							ino: item.ino,
							offset: item.offset,
							type_: item.type_,
							name: item.name,
						},
					));
				}
			}
			Ok(out)
		})
	}

	async fn fsyncdir(
		&self,
		_ctx: &Context,
		_inode: u64,
		_datasync: bool,
		handle: u64,
	) -> io::Result<()> {
		self.with(|state| match state.handles.get(&handle) {
			Some(open) if open.directory => Ok(()),
			_ => Err(errno(libc::EBADF)),
		})
	}

	async fn releasedir(&self, _ctx: &Context, _inode: u64, handle: u64) -> io::Result<()> {
		self.with(|state| state.release(handle, true))
	}

	async fn access(&self, ctx: &Context, inode: u64, mask: u32) -> io::Result<()> {
		self.with(|state| state.access(ctx, inode, mask))
	}
}

impl Volume for MemFs {
	async fn getxattr(&self, path: &Path, name: &CStr) -> io::Result<Vec<u8>> {
		self.with(|state| {
			let ino = if split_path(path)?.is_empty() {
				ROOT_ID
			} else {
				let (parent, name) = state.resolve_parent(path)?;
				state.lookup_child(parent, &name)?
			};
			state.get_xattr(ino, Some(name), 0)
		})
	}
	async fn setxattr(&self, path: &Path, name: &CStr, value: &[u8], flags: u32) -> io::Result<()> {
		self.with(|state| {
			let ino = if split_path(path)?.is_empty() {
				ROOT_ID
			} else {
				let (parent, name) = state.resolve_parent(path)?;
				state.lookup_child(parent, &name)?
			};
			state.set_xattr(ino, name, value, flags)
		})
	}
	async fn removexattr(&self, path: &Path, name: &CStr) -> io::Result<()> {
		self.with(|state| {
			let ino = if split_path(path)?.is_empty() {
				ROOT_ID
			} else {
				let (parent, name) = state.resolve_parent(path)?;
				state.lookup_child(parent, &name)?
			};
			state.remove_xattr(ino, name)
		})
	}

	async fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
		self.with(|state| {
			let (parent, name) = state.resolve_parent(path)?;
			let ino = state.lookup_child(parent, &name)?;
			let node = state.tree.node(ino)?;
			if node.is_dir() {
				return Err(errno(libc::EISDIR));
			}
			if !node.is_file() {
				return Err(errno(libc::EPERM));
			}
			let len = node.attr.size as usize;
			let mut out = Vec::with_capacity(len);
			state.read_bytes(ino, 0, len, |slice| {
				out.extend_from_slice(slice);
				Ok(())
			})?;
			Ok(out)
		})
	}

	async fn read_range(&self, path: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
		self.with(|state| {
			let (parent, name) = state.resolve_parent(path)?;
			let ino = state.lookup_child(parent, &name)?;
			let node = state.tree.node(ino)?;
			if node.is_dir() {
				return Err(errno(libc::EISDIR));
			}
			if !node.is_file() {
				return Err(errno(libc::EPERM));
			}
			let cap = node.attr.size.saturating_sub(offset).min(len as u64) as usize;
			let mut out = Vec::with_capacity(cap);
			state.read_bytes(ino, offset, cap, |slice| {
				out.extend_from_slice(slice);
				Ok(())
			})?;
			Ok(out)
		})
	}

	async fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
		async {
			self.with(|state| {
				state.writable()?;
				let (parent, name) = state.resolve_parent(path)?;
				let ino = match state.lookup_child(parent, &name) {
					Ok(ino) => {
						let node = state.tree.node_mut(ino)?;
						if node.is_dir() {
							return Err(errno(libc::EISDIR));
						}
						if !node.is_file() {
							return Err(errno(libc::EPERM));
						}
						truncate_node(node, 0)?;
						ino
					}
					Err(_) => {
						state
							.create_node(
								&Context::default(),
								parent,
								&name,
								S_IFREG | 0o644,
								0,
								NodeKind::File {
									pages: Vector::new(),
								},
							)?
							.inode
					}
				};
				state.write_slice(ino, 0, data)?;

				Ok(())
			})
		}
		.await?;
		if let Some(idx) = &self.index {
			let attr = Volume::stat(self, path).await?;
			if let Some((name, raw)) = idx.notify_write(path, &attr, data) {
				let _result = Volume::setxattr(self, path, name, &raw, 0).await;
			}
			idx.persist_roots(self).await;
		}
		Ok(())
	}

	async fn stat(&self, path: &Path) -> io::Result<Attr> {
		self.with(|state| {
			let parts = split_path(path)?;
			if parts.is_empty() {
				return state.getattr(ROOT_ID);
			}
			let (parent, name) = state.resolve_parent(path)?;
			let ino = state.lookup_child(parent, &name)?;
			state.getattr(ino)
		})
	}

	async fn readlink(&self, path: &Path) -> io::Result<Vec<u8>> {
		self.with(|state| {
			let (parent, name) = state.resolve_parent(path)?;
			let ino = state.lookup_child(parent, &name)?;
			state.read_link(ino)
		})
	}

	async fn symlink(&self, target: &Path, link: &Path) -> io::Result<()> {
		self.with(|state| {
			let (parent, name) = state.resolve_parent(link)?;
			let target_bytes = path_bytes(target)?;
			state.symlink(&Context::default(), parent, &name, &target_bytes)?;
			Ok(())
		})
	}

	async fn list(&self, path: &Path) -> io::Result<Vec<WalkEntry>> {
		self.with(|state| state.list(path))
	}

	async fn create_dir(&self, path: &Path) -> io::Result<()> {
		async {
			self.with(|state| {
				let (parent, name) = state.resolve_parent(path)?;
				state.mkdir(&Context::default(), parent, &name, 0o755, 0)?;
				Ok(())
			})
		}
		.await?;
		if let Some(idx) = &self.index {
			for dir in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
				if let Ok(attr) = Volume::stat(self, dir).await {
					idx.notify_mkdir(dir, &attr);
				}
			}
			idx.persist_roots(self).await;
		}
		Ok(())
	}

	async fn create_dir_all(&self, path: &Path) -> io::Result<()> {
		async {
			self.with(|state| {
				state.writable()?;
				let parts = split_path(path)?;
				let mut current = ROOT_ID;
				for part in parts {
					match state.lookup_child(current, &part) {
						Ok(next) => {
							if !state.tree.node(next)?.is_dir() {
								return Err(errno(libc::ENOTDIR));
							}
							current = next;
						}
						Err(_) => {
							current = state
								.mkdir(&Context::default(), current, &part, 0o755, 0)?
								.inode;
						}
					}
				}
				Ok(())
			})
		}
		.await?;
		if let Some(idx) = &self.index {
			for dir in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
				if let Ok(attr) = Volume::stat(self, dir).await {
					idx.notify_mkdir(dir, &attr);
				}
			}
			idx.persist_roots(self).await;
		}
		Ok(())
	}

	async fn remove_file(&self, path: &Path) -> io::Result<()> {
		async {
			self.with(|state| {
				let (parent, name) = state.resolve_parent(path)?;
				state.unlink(parent, &name, false)
			})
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
			self.with(|state| {
				let (parent, name) = state.resolve_parent(path)?;
				state.unlink(parent, &name, true)
			})
		}
		.await?;
		if let Some(idx) = &self.index {
			idx.notify_remove(path);
			idx.persist_roots(self).await;
		}
		Ok(())
	}

	async fn remove_all(&self, path: &Path) -> io::Result<()> {
		async {
			self.with(|state| {
				state.writable()?;
				let parts = split_path(path)?;
				if parts.is_empty() {
					let names: Vec<Vec<u8>> = match &state.tree.node(ROOT_ID)?.kind {
						NodeKind::Dir { entries, .. } => entries.keys().cloned().collect(),
						_ => Vec::new(),
					};
					for name in names {
						state.remove_subtree(ROOT_ID, &name)?;
					}
					return Ok(());
				}
				let (parent, name) = state.resolve_parent(path)?;
				state.remove_subtree(parent, &name)
			})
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
			self.with(|state| {
				let (old_parent, old_name) = state.resolve_parent(from)?;
				let (new_parent, new_name) = state.resolve_parent(to)?;
				state.rename(old_parent, &old_name, new_parent, &new_name, 0)
			})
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
			self.with(|state| {
				state.writable()?;
				let (src_parent, src_name) = state.resolve_parent(from)?;
				let src_ino = state.lookup_child(src_parent, &src_name)?;
				let (pages, size, mode) = {
					let src = state.tree.node(src_ino)?;
					let NodeKind::File { pages } = &src.kind else {
						return Err(if src.is_dir() {
							errno(libc::EISDIR)
						} else {
							errno(libc::EINVAL)
						});
					};
					(pages.clone(), src.attr.size, src.attr.mode)
				};

				let (dst_parent, dst_name) = state.resolve_parent(to)?;
				match state.lookup_child(dst_parent, &dst_name) {
					Ok(dst_ino) => {
						let dst = state.tree.node_mut(dst_ino)?;
						if dst.is_dir() {
							return Err(errno(libc::EISDIR));
						}
						dst.kind = NodeKind::File { pages };
						dst.attr.size = size;
						dst.attr.blocks = size.div_ceil(512);
						mark_modified(dst);
					}
					Err(_) => {
						let entry = state.create_node(
							&Context::default(),
							dst_parent,
							&dst_name,
							mode,
							0,
							NodeKind::File { pages },
						)?;
						let dst = state.tree.node_mut(entry.inode)?;
						dst.attr.size = size;
						dst.attr.blocks = size.div_ceil(512);
						mark_modified(dst);
					}
				}
				Ok(size)
			})
		}
		.await?;
		if let Some(idx) = &self.index {
			idx.index_file(self, to).await?;
		}
		Ok(result)
	}

	async fn clone_tree(&self, src: &Path, dst: &Path) -> io::Result<()> {
		async {
			self.with(|state| {
				state.writable()?;
				let (src_parent, src_name) = state.resolve_parent(src)?;
				let src_ino = state.lookup_child(src_parent, &src_name)?;
				let (dst_parent, dst_name) = state.resolve_parent(dst)?;
				if state.lookup_child(dst_parent, &dst_name).is_ok() {
					return Err(errno(libc::EEXIST));
				}
				if state.is_ancestor(src_ino, dst_parent) {
					return Err(errno(libc::EINVAL));
				}
				state.clone_subtree(src_ino, dst_parent, &dst_name)
			})
		}
		.await?;
		if let Some(idx) = &self.index {
			idx.notify_reset();
		}
		Ok(())
	}
}

impl FsState {
	fn clone_subtree(
		&mut self,
		src_ino: Inode,
		dst_parent: Inode,
		dst_name: &[u8],
	) -> io::Result<()> {
		let src_node = self.tree.node(src_ino)?.clone();
		let new_ino = self.tree.allocate_inode()?;
		let mut new_node = src_node.clone();
		new_node.attr.ino = new_ino;
		match &src_node.kind {
			NodeKind::Dir { entries, .. } => {
				new_node.kind = NodeKind::Dir {
					parent: dst_parent,
					entries: OrdMap::new(),
				};
				new_node.attr.nlink = 2;
				self.tree.nodes.insert(new_ino, new_node);
				let children: Vec<(Vec<u8>, Inode)> =
					entries.iter().map(|(k, v)| (k.clone(), *v)).collect();
				for (child_name, child_ino) in children {
					self.clone_subtree(child_ino, new_ino, &child_name)?;
				}
			}
			NodeKind::File { .. } | NodeKind::Symlink { .. } => {
				new_node.attr.nlink = 1;
				self.tree.nodes.insert(new_ino, new_node);
			}
		}

		let parent = self.tree.node_mut(dst_parent)?;
		let NodeKind::Dir { entries, .. } = &mut parent.kind else {
			return Err(errno(libc::ENOTDIR));
		};
		entries.insert(dst_name.to_vec(), new_ino);
		if src_node.is_dir() {
			parent.attr.nlink += 1;
		}
		mark_modified(parent);
		Ok(())
	}
}

fn validate_component(name: &[u8]) -> io::Result<()> {
	if name.is_empty() || name == b"." || name == b".." || name.contains(&0) || name.contains(&b'/')
	{
		Err(errno(libc::EINVAL))
	} else {
		Ok(())
	}
}

fn split_path(path: &Path) -> io::Result<Vec<Vec<u8>>> {
	let mut parts = Vec::new();
	for component in path.components() {
		match component {
			Component::RootDir | Component::CurDir => {}
			Component::Normal(name) => {
				let bytes = name.as_encoded_bytes();
				validate_component(bytes)?;
				parts.push(bytes.to_vec());
			}
			Component::ParentDir | Component::Prefix(_) => {
				return Err(errno(libc::EINVAL));
			}
		}
	}
	Ok(parts)
}

fn path_bytes(path: &Path) -> io::Result<Vec<u8>> {
	let bytes = path.as_os_str().as_encoded_bytes();
	if bytes.is_empty() || bytes.contains(&0) {
		return Err(errno(libc::EINVAL));
	}
	Ok(bytes.to_vec())
}

fn ensure_user_xattr(name: &CStr) -> io::Result<()> {
	if name.to_bytes().starts_with(b"user.") {
		Ok(())
	} else {
		Err(errno(libc::EPERM))
	}
}

fn errno(code: libc::c_int) -> io::Error {
	io::Error::from_raw_os_error(code)
}

#[cfg(test)]
mod tests {
	use api::sig::XATTR_SIG_NAME;
	#[test]
	fn indexed_search_short_folded_binary_and_multiple_groups() {
		block_on(async {
			for options in [IndexOptions::default(), IndexOptions::disabled()] {
				let fs = MemFs::new(false).with_index(options);
				let path = Path::new("/text");
				let mut data = b"padding\n".repeat(40960);
				data.extend_from_slice("préfix MixedCase!\n".as_bytes());
				Volume::write(&fs, path, &data).await.unwrap();
				let found = api::search_volume(
					&fs,
					fs.search_index(),
					Path::new("/"),
					&api::SearchQuery::case_insensitive("mixedcase"),
				)
				.await
				.unwrap();
				assert_eq!(found.len(), 1);
				assert_eq!((found[0].line, found[0].column), (40961, 9));
				assert!(
					api::search_volume(
						&fs,
						fs.search_index(),
						Path::new("/"),
						&api::SearchQuery::new("mixedcase"),
					)
					.await
					.unwrap()
					.is_empty()
				);
				assert_eq!(
					api::search_volume(
						&fs,
						fs.search_index(),
						Path::new("/"),
						&api::SearchQuery::new("!"),
					)
					.await
					.unwrap()
					.len(),
					1
				);
				assert!(
					api::search_volume(
						&fs,
						fs.search_index(),
						Path::new("/missing"),
						&api::SearchQuery::new(""),
					)
					.await
					.unwrap()
					.is_empty()
				);
				Volume::write(&fs, path, b"binary\0MixedCase")
					.await
					.unwrap();
				assert!(
					api::search_volume(
						&fs,
						fs.search_index(),
						Path::new("/"),
						&api::SearchQuery::new("MixedCase"),
					)
					.await
					.unwrap()
					.is_empty()
				);
			}
		});
	}

	#[test]
	fn path_xattrs_and_indexed_search_clone_tree() {
		let fs = MemFs::new(false).with_index(IndexOptions::default());
		block_on(async {
			Volume::create_dir_all(&fs, Path::new("/main"))
				.await
				.unwrap();
			let path = Path::new("/main/text");
			let mut data = b"padding padding\n".repeat(1600);
			data.extend_from_slice(b"before Needle after\n");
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
			assert_eq!(
				api::sig::decode_sig_xattr(&attr, &raw),
				Some(FileSignatures::compute(&data))
			);
			Volume::clone_tree(&fs, Path::new("/main"), Path::new("/snap"))
				.await
				.unwrap();
			let found = api::search_volume(
				&fs,
				fs.search_index(),
				Path::new("/main"),
				&api::SearchQuery::new("Needle"),
			)
			.await
			.unwrap();
			assert_eq!(found.len(), 1);
			assert_eq!((found[0].line, found[0].column), (1601, 8));
			assert_eq!(found[0].line_text, "before Needle after");
			Volume::write(&fs, path, b"replacement\n").await.unwrap();
			assert!(
				api::search_volume(
					&fs,
					fs.search_index(),
					Path::new("/main"),
					&api::SearchQuery::new("Needle"),
				)
				.await
				.unwrap()
				.is_empty()
			);
			let cloned_found = api::search_volume(
				&fs,
				fs.search_index(),
				Path::new("/snap"),
				&api::SearchQuery::new("Needle"),
			)
			.await
			.unwrap();
			assert_eq!(cloned_found.len(), 1);
			assert_eq!(cloned_found[0].line_text, "before Needle after");
			let snap_attr = Volume::stat(&fs, Path::new("/snap/text")).await.unwrap();
			let snap_raw = Volume::getxattr(&fs, Path::new("/snap/text"), XATTR_SIG_NAME)
				.await
				.unwrap();
			assert_eq!(
				api::sig::decode_sig_xattr(&snap_attr, &snap_raw),
				Some(FileSignatures::compute(&data))
			);
		});
	}

	struct SearchReads<'a> {
		fs: &'a MemFs,
		ranges: RefCell<Vec<(u64, usize)>>,
	}

	impl Volume for SearchReads<'_> {
		async fn list(&self, path: &Path) -> io::Result<Vec<WalkEntry>> {
			Volume::list(self.fs, path).await
		}
		async fn getxattr(&self, path: &Path, name: &CStr) -> io::Result<Vec<u8>> {
			Volume::getxattr(self.fs, path, name).await
		}
		async fn read(&self, _path: &Path) -> io::Result<Vec<u8>> {
			panic!("indexed search must not read the whole file")
		}
		async fn read_range(&self, path: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
			self.ranges.borrow_mut().push((offset, len));
			self.fs.read_range(path, offset, len.min(97)).await
		}
	}

	#[test]
	fn indexed_ranges_skip_pages_and_handle_long_boundary_matches() {
		block_on(async {
			let fs = MemFs::new(false).with_index(IndexOptions::default());
			let mut data = b"a\n".repeat(16 * 4096);
			let needle = "UniqueBoundary".repeat(12);
			let pos = 12 * 4096 - 5;
			data.splice(pos..pos + needle.len(), needle.bytes());
			Volume::write(&fs, Path::new("/text"), &data).await.unwrap();
			fs.search_index().unwrap().clear();
			let counted = SearchReads {
				fs: &fs,
				ranges: RefCell::new(Vec::new()),
			};
			let found = api::search_volume(
				&counted,
				fs.search_index(),
				Path::new("/"),
				&api::SearchQuery::new(&needle),
			)
			.await
			.unwrap();
			assert_eq!(found.len(), 1);
			assert_eq!((found[0].line, found[0].column), (pos / 2 + 1, 2));
			assert!(
				counted
					.ranges
					.borrow()
					.iter()
					.all(|&(start, _)| start >= 10 * 4096)
			);
			counted.ranges.borrow_mut().clear();
			assert!(
				api::search_volume(
					&counted,
					fs.search_index(),
					Path::new("/"),
					&api::SearchQuery::new("ZZnotpresentZZ"),
				)
				.await
				.unwrap()
				.is_empty()
			);
			assert!(counted.ranges.borrow().is_empty());
		});
	}

	use std::future::Future;
	use std::path::{Path, PathBuf};
	use std::sync::{Arc, Mutex};
	use std::task::{Context as TaskContext, Poll, Waker};

	use api::{
		Context, CreateArgs, DiffKind, Extent, Fuse, Memory, MemoryRange, SubVolume, Volume,
		ZeroCopyReader, ZeroCopyWriter, diff_trees, diff_volumes,
	};

	use super::*;

	const O_RDWR: u32 = 2;

	pub(super) fn block_on<F: Future>(future: F) -> F::Output {
		let mut future = std::pin::pin!(future);
		let mut cx = TaskContext::from_waker(Waker::noop());
		loop {
			if let Poll::Ready(val) = future.as_mut().poll(&mut cx) {
				return val;
			}
		}
	}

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
		written: usize,
	}

	impl TestBuf {
		fn new(data: Vec<u8>) -> Self {
			Self {
				mem: Arc::new(TestMem(Mutex::new(data))),
				written: 0,
			}
		}

		fn bytes(&self) -> Vec<u8> {
			self.mem.0.lock().unwrap()[..self.written].to_vec()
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

	impl ZeroCopyWriter for TestBuf {
		fn memory(&self) -> Arc<dyn Memory> {
			self.mem.clone()
		}

		fn extents(&self) -> Vec<Extent> {
			let len = self.mem.0.lock().unwrap().len();
			vec![Extent { offset: 0, len }]
		}

		fn written(&mut self, count: usize) -> io::Result<()> {
			self.written = count;
			Ok(())
		}
	}

	#[test]
	fn volume_and_cow_clone_tree_share_pages() {
		let fs = MemFs::new(false);
		block_on(fs.create_dir_all(Path::new("/main/src"))).unwrap();

		// Write an 8 KiB file (2 pages) and clone the tree.
		let mut initial = vec![b'A'; PAGE_SIZE];
		initial.extend_from_slice(&[b'B'; PAGE_SIZE]);
		block_on(Volume::write(&fs, Path::new("/main/src/lib.rs"), &initial)).unwrap();
		block_on(Volume::symlink(
			&fs,
			Path::new("src/lib.rs"),
			Path::new("/main/current.rs"),
		))
		.unwrap();

		block_on(Volume::clone_tree(
			&fs,
			Path::new("/main"),
			Path::new("/feat"),
		))
		.unwrap();
		assert!(
			block_on(Volume::clone_tree(
				&fs,
				Path::new("/main"),
				Path::new("/feat"),
			))
			.is_err()
		);

		// Modify only the second page in `/main`; the first page stays shared with `/feat`.
		let ctx = Context::default();
		let main = block_on(fs.lookup(&ctx, ROOT_ID, c"main")).unwrap();
		let src = block_on(fs.lookup(&ctx, main.inode, c"src")).unwrap();
		let file = block_on(fs.lookup(&ctx, src.inode, c"lib.rs")).unwrap();
		let (fh, _) = block_on(fs.open(&ctx, file.inode, O_RDWR, 0)).unwrap();
		let mut writer = TestBuf::new(b"PATCHED".to_vec());
		block_on(Fuse::write(
			&fs,
			&ctx,
			file.inode,
			fh,
			&mut writer,
			7,
			PAGE_SIZE as u64,
			0,
		))
		.unwrap();
		block_on(fs.release(&ctx, file.inode, 0, fh)).unwrap();

		let feat = block_on(fs.lookup(&ctx, ROOT_ID, c"feat")).unwrap();
		let feat_src = block_on(fs.lookup(&ctx, feat.inode, c"src")).unwrap();
		let feat_file = block_on(fs.lookup(&ctx, feat_src.inode, c"lib.rs")).unwrap();

		// Verify page 0 pointer identity is still shared between `/main` and `/feat`,
		// while page 1 was CoW-cloned.
		{
			let state = fs.state.borrow();
			let live_pages = match &state.tree.node(file.inode).unwrap().kind {
				NodeKind::File { pages } => pages.clone(),
				_ => panic!("expected file"),
			};
			let clone_pages = match &state.tree.node(feat_file.inode).unwrap().kind {
				NodeKind::File { pages } => pages.clone(),
				_ => panic!("expected file"),
			};
			assert!(Arc::ptr_eq(
				live_pages[0].as_ref().unwrap(),
				clone_pages[0].as_ref().unwrap()
			));
			assert!(!Arc::ptr_eq(
				live_pages[1].as_ref().unwrap(),
				clone_pages[1].as_ref().unwrap()
			));
		}

		// SubVolume scoped to `/feat` yields the untouched original bytes.
		let feat_view = SubVolume::new(&fs, "/feat").unwrap();
		assert_eq!(
			block_on(Volume::read(&feat_view, Path::new("/src/lib.rs"))).unwrap(),
			initial
		);

		block_on(Volume::remove_all(&fs, Path::new("/feat"))).unwrap();
		assert!(block_on(Volume::stat(&fs, Path::new("/feat"))).is_err());
	}

	#[test]
	fn walk_is_relative_sorted_and_does_not_follow_symlinks() {
		let fs = MemFs::new(false);
		block_on(fs.create_dir_all(Path::new("/project/src"))).unwrap();
		block_on(Volume::write(&fs, Path::new("/project/src/lib.rs"), b"lib")).unwrap();
		block_on(Volume::write(&fs, Path::new("/project/readme"), b"read")).unwrap();
		block_on(Volume::symlink(
			&fs,
			Path::new("src"),
			Path::new("/project/link"),
		))
		.unwrap();

		let entries = block_on(api::walk(&fs, Path::new("/"))).unwrap();
		let paths: Vec<PathBuf> = entries.iter().map(|entry| entry.path.clone()).collect();
		assert_eq!(
			paths,
			vec![
				PathBuf::from("project"),
				PathBuf::from("project/link"),
				PathBuf::from("project/readme"),
				PathBuf::from("project/src"),
				PathBuf::from("project/src/lib.rs"),
			]
		);
		assert!(paths.iter().all(|path| !path.is_absolute()));
		assert!(!paths.contains(&PathBuf::from("project/link/lib.rs")));
		let link = entries
			.iter()
			.find(|entry| entry.path == Path::new("project/link"))
			.unwrap();
		assert_eq!(link.attr.mode & 0o170000, 0o120000);
		let lib = entries
			.iter()
			.find(|entry| entry.path == Path::new("project/src/lib.rs"))
			.unwrap();
		assert_eq!(lib.attr.size, 3);

		let scoped = block_on(api::walk(&fs, Path::new("project/src"))).unwrap();
		assert_eq!(scoped.len(), 1);
		assert_eq!(scoped[0].path, PathBuf::from("lib.rs"));

		assert_eq!(
			block_on(api::walk(&fs, Path::new("/missing")))
				.unwrap_err()
				.raw_os_error(),
			Some(libc::ENOENT)
		);
		assert_eq!(
			block_on(api::walk(&fs, Path::new("/project/readme")))
				.unwrap_err()
				.raw_os_error(),
			Some(libc::ENOTDIR)
		);
		assert_eq!(
			block_on(api::walk(&fs, Path::new("/project/link")))
				.unwrap_err()
				.raw_os_error(),
			Some(libc::ENOTDIR)
		);
		assert_eq!(block_on(api::walk(&fs, Path::new("/"))).unwrap(), entries);
	}

	#[test]
	fn read_range_stops_at_bounds_and_end_of_file() {
		let fs = MemFs::new(false);
		block_on(fs.create_dir_all(Path::new("/dir"))).unwrap();
		block_on(Volume::write(&fs, Path::new("/text"), b"0123456789")).unwrap();
		block_on(Volume::symlink(&fs, Path::new("text"), Path::new("/link"))).unwrap();

		assert_eq!(
			block_on(Volume::read_range(&fs, Path::new("/text"), 0, 4)).unwrap(),
			b"0123"
		);
		assert_eq!(
			block_on(Volume::read_range(&fs, Path::new("/text"), 6, 100)).unwrap(),
			b"6789"
		);
		assert!(
			block_on(Volume::read_range(&fs, Path::new("/text"), 10, 4))
				.unwrap()
				.is_empty()
		);
		assert!(
			block_on(Volume::read_range(&fs, Path::new("/text"), u64::MAX, 4))
				.unwrap()
				.is_empty()
		);
		assert!(
			block_on(Volume::read_range(&fs, Path::new("/text"), 3, 0))
				.unwrap()
				.is_empty()
		);
		assert_eq!(
			block_on(Volume::read_range(&fs, Path::new("/text"), 2, usize::MAX)).unwrap(),
			b"23456789"
		);
		assert_eq!(
			block_on(Volume::read_range(&fs, Path::new("/missing"), 0, 1))
				.unwrap_err()
				.raw_os_error(),
			Some(libc::ENOENT)
		);
		assert_eq!(
			block_on(Volume::read_range(&fs, Path::new("/dir"), 0, 1))
				.unwrap_err()
				.raw_os_error(),
			Some(libc::EISDIR)
		);
		assert_eq!(
			block_on(Volume::read_range(&fs, Path::new("/link"), 0, 1))
				.unwrap_err()
				.raw_os_error(),
			Some(libc::EPERM)
		);
	}

	#[test]
	fn diff_trees_reports_nested_changes_and_honours_scope() {
		let fs = MemFs::new(false);
		block_on(fs.create_dir_all(Path::new("/base/sub"))).unwrap();
		for (path, data) in [
			("/base/keep", b"keep".as_slice()),
			("/base/edit", b"AAAA".as_slice()),
			("/base/remove", b"gone".as_slice()),
			("/base/kind", b"file".as_slice()),
			("/base/sub/nested", b"one!".as_slice()),
			("/base/sub/removed", b"old!".as_slice()),
		] {
			block_on(Volume::write(&fs, Path::new(path), data)).unwrap();
		}
		block_on(Volume::symlink(
			&fs,
			Path::new("keep"),
			Path::new("/base/link"),
		))
		.unwrap();
		block_on(Volume::clone_tree(
			&fs,
			Path::new("/base"),
			Path::new("/work"),
		))
		.unwrap();

		// A same-length edit whose timestamps memfs never updates.
		block_on(Volume::write(&fs, Path::new("/work/edit"), b"BBBB")).unwrap();
		block_on(Volume::write(&fs, Path::new("/work/sub/nested"), b"two!")).unwrap();
		block_on(Volume::write(&fs, Path::new("/work/add"), b"new")).unwrap();
		block_on(Volume::write(&fs, Path::new("/work/sub/added"), b"new")).unwrap();
		block_on(fs.remove_file(Path::new("/work/remove"))).unwrap();
		block_on(fs.remove_file(Path::new("/work/sub/removed"))).unwrap();
		block_on(fs.remove_file(Path::new("/work/kind"))).unwrap();
		block_on(fs.create_dir(Path::new("/work/kind"))).unwrap();
		block_on(Volume::write(&fs, Path::new("/work/kind/child"), b"x")).unwrap();
		block_on(fs.remove_file(Path::new("/work/link"))).unwrap();
		block_on(Volume::symlink(
			&fs,
			Path::new("add"),
			Path::new("/work/link"),
		))
		.unwrap();

		let diff = block_on(diff_trees(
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

		let scoped = block_on(diff_trees(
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
			block_on(diff_trees(
				&fs,
				Path::new("/base"),
				Path::new("/work"),
				Path::new("/missing"),
			))
			.is_err()
		);
		assert!(
			block_on(diff_trees(
				&fs,
				Path::new("/missing_a"),
				Path::new("/missing_b"),
				Path::new("/"),
			))
			.is_err()
		);
	}

	/// Uses the trait's default walk for generic walk/diff tests.
	struct ListingOnly<'a>(&'a MemFs);

	impl Volume for ListingOnly<'_> {
		async fn stat(&self, path: &Path) -> io::Result<Attr> {
			Volume::stat(self.0, path).await
		}

		async fn readlink(&self, path: &Path) -> io::Result<Vec<u8>> {
			Volume::readlink(self.0, path).await
		}

		async fn list(&self, path: &Path) -> io::Result<Vec<WalkEntry>> {
			Volume::list(self.0, path).await
		}

		async fn read_range(&self, path: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
			Volume::read_range(self.0, path, offset, len).await
		}
	}

	#[test]
	fn generic_listing_walk_and_diff_match_the_native_versions() {
		let fs = MemFs::new(false);
		block_on(fs.create_dir_all(Path::new("/base/a/b"))).unwrap();
		block_on(Volume::write(&fs, Path::new("/base/a/b/file"), b"one")).unwrap();
		block_on(Volume::symlink(
			&fs,
			Path::new("b"),
			Path::new("/base/a/link"),
		))
		.unwrap();
		block_on(Volume::clone_tree(
			&fs,
			Path::new("/base"),
			Path::new("/work"),
		))
		.unwrap();
		block_on(Volume::write(&fs, Path::new("/work/a/b/file"), b"two")).unwrap();

		let listing = ListingOnly(&fs);
		assert_eq!(
			block_on(api::walk(&listing, Path::new("/work"))).unwrap(),
			block_on(api::walk(&fs, Path::new("/work"))).unwrap()
		);

		let base_view = SubVolume::new(ListingOnly(&fs), "/base").unwrap();
		let work_view = SubVolume::new(ListingOnly(&fs), "/work").unwrap();
		let diff = block_on(diff_volumes(&base_view, &work_view, Path::new("/"))).unwrap();
		assert_eq!(diff.len(), 1);
		assert_eq!(diff[0].path, PathBuf::from("a/b/file"));
		assert_eq!(diff[0].kind, DiffKind::Modified);
	}

	/// Limits read lengths while preserving the reported file size.
	struct PartialReads<'a> {
		fs: &'a MemFs,
		max: usize,
	}

	impl Volume for PartialReads<'_> {
		async fn stat(&self, path: &Path) -> io::Result<Attr> {
			Volume::stat(self.fs, path).await
		}

		async fn readlink(&self, path: &Path) -> io::Result<Vec<u8>> {
			Volume::readlink(self.fs, path).await
		}

		async fn list(&self, path: &Path) -> io::Result<Vec<WalkEntry>> {
			Volume::list(self.fs, path).await
		}

		async fn read_range(&self, path: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
			let mut bytes = Volume::read_range(self.fs, path, offset, len).await?;
			bytes.truncate(self.max);
			Ok(bytes)
		}
	}

	#[test]
	fn diff_loops_over_partial_reads_and_rejects_premature_eof() {
		let fs = MemFs::new(false);
		block_on(fs.create_dir_all(Path::new("/base"))).unwrap();
		block_on(Volume::write(&fs, Path::new("/base/file"), b"AAAA")).unwrap();
		block_on(Volume::clone_tree(
			&fs,
			Path::new("/base"),
			Path::new("/work"),
		))
		.unwrap();

		let base_partial = SubVolume::new(PartialReads { fs: &fs, max: 1 }, "/base").unwrap();
		let work_partial = SubVolume::new(PartialReads { fs: &fs, max: 1 }, "/work").unwrap();

		let unchanged =
			block_on(diff_volumes(&base_partial, &work_partial, Path::new("/"))).unwrap();
		assert!(unchanged.is_empty());

		block_on(Volume::write(&fs, Path::new("/work/file"), b"BBBB")).unwrap();
		let changed = block_on(diff_volumes(&base_partial, &work_partial, Path::new("/"))).unwrap();
		assert_eq!(changed.len(), 1);
		assert_eq!(changed[0].path, PathBuf::from("file"));
		assert_eq!(changed[0].kind, DiffKind::Modified);

		let base_eof = SubVolume::new(PartialReads { fs: &fs, max: 0 }, "/base").unwrap();
		let work_eof = SubVolume::new(PartialReads { fs: &fs, max: 0 }, "/work").unwrap();
		let error = block_on(diff_volumes(&base_eof, &work_eof, Path::new("/"))).unwrap_err();
		assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
	}

	#[test]
	fn fuse_operations_and_hardlinks() {
		let fs = MemFs::new(false);
		let ctx = Context::default();
		let (entry, fh, _) = block_on(fs.create(
			&ctx,
			ROOT_ID,
			c"a.txt",
			CreateArgs {
				flags: O_RDWR,
				mode: 0o644,
				umask: 0o022,
				fuse_flags: 0,
			},
		))
		.unwrap();
		let mut input = TestBuf::new(b"hello".to_vec());
		assert_eq!(
			block_on(Fuse::write(&fs, &ctx, entry.inode, fh, &mut input, 5, 0, 0,)).unwrap(),
			5
		);
		block_on(fs.release(&ctx, entry.inode, 0, fh)).unwrap();

		let linked = block_on(fs.link(&ctx, entry.inode, ROOT_ID, c"b.txt")).unwrap();
		assert_eq!(linked.inode, entry.inode);
		assert_eq!(linked.attr.nlink, 2);

		block_on(Fuse::setxattr(&fs, &ctx, entry.inode, c"user.k", b"v", 0)).unwrap();
		match block_on(Fuse::getxattr(&fs, &ctx, entry.inode, c"user.k", 10)).unwrap() {
			GetxattrReply::Value(v) => assert_eq!(v, b"v"),
			GetxattrReply::Size(_) => panic!("expected value"),
		}

		block_on(fs.unlink(&ctx, ROOT_ID, c"a.txt")).unwrap();
		let (fh2, _) = block_on(fs.open(&ctx, linked.inode, O_RDONLY, 0)).unwrap();
		let mut out = TestBuf::new(vec![0u8; 8]);
		let n = block_on(Fuse::read(&fs, &ctx, linked.inode, fh2, &mut out, 8, 0)).unwrap();
		assert_eq!(n, 5);
		assert_eq!(out.bytes(), b"hello");
		block_on(fs.release(&ctx, linked.inode, 0, fh2)).unwrap();
	}

	#[test]
	fn fuse_handle_killpriv_v2() {
		let fs = MemFs::new(false);
		let ctx = Context::default();

		let caps = block_on(fs.init(u32::MAX)).unwrap();
		assert_ne!(caps & api::FUSE_HANDLE_KILLPRIV_V2, 0);
		assert_ne!(caps & api::FUSE_PARALLEL_DIROPS, 0);
		assert_eq!(block_on(fs.init(0)).unwrap(), 0);

		let create = |name: &CStr, mode: u32| -> (u64, u64) {
			let (entry, fh, _) = block_on(fs.create(
				&ctx,
				ROOT_ID,
				name,
				CreateArgs {
					flags: O_RDWR,
					mode,
					umask: 0,
					fuse_flags: 0,
				},
			))
			.unwrap();
			(entry.inode, fh)
		};
		let set_cap = |ino: u64| {
			fs.state
				.borrow_mut()
				.tree
				.node_mut(ino)
				.unwrap()
				.xattrs
				.insert(b"security.capability".to_vec(), b"cap".to_vec());
		};
		let has_cap = |ino: u64| {
			fs.state
				.borrow()
				.tree
				.node(ino)
				.unwrap()
				.xattrs
				.contains_key(b"security.capability".as_slice())
		};
		let mode = |ino: u64| fs.state.borrow().tree.node(ino).unwrap().attr.mode & 0o7777;

		// Write clears security.capability and, with the kill flag, suid/sgid.
		let (ino, fh) = create(c"write", 0o6755);
		set_cap(ino);
		let mut input = TestBuf::new(b"x".to_vec());
		assert_eq!(
			block_on(Fuse::write(
				&fs,
				&ctx,
				ino,
				fh,
				&mut input,
				1,
				0,
				api::FUSE_WRITE_KILL_SUIDGID,
			))
			.unwrap(),
			1
		);
		assert!(!has_cap(ino));
		assert_eq!(mode(ino), 0o0755);

		// A write without the kill flag still clears security.capability but keeps
		// suid/sgid.
		let (ino, fh) = create(c"write-no-kill", 0o6755);
		set_cap(ino);
		let mut input = TestBuf::new(b"x".to_vec());
		assert_eq!(
			block_on(Fuse::write(&fs, &ctx, ino, fh, &mut input, 1, 0, 0)).unwrap(),
			1
		);
		assert!(!has_cap(ino));
		assert_eq!(mode(ino), 0o6755);

		// Without group execute, kill leaves setgid intact.
		let (ino, fh) = create(c"write-nonexec", 0o2644);
		let mut input = TestBuf::new(b"x".to_vec());
		assert_eq!(
			block_on(Fuse::write(
				&fs,
				&ctx,
				ino,
				fh,
				&mut input,
				1,
				0,
				api::FUSE_WRITE_KILL_SUIDGID,
			))
			.unwrap(),
			1
		);
		assert_eq!(mode(ino), 0o2644);

		// Truncate clears security.capability; the kill flag also clears suid/sgid.
		let (ino, _) = create(c"trunc", 0o6755);
		set_cap(ino);
		block_on(Fuse::setattr(
			&fs,
			&ctx,
			ino,
			Attr::default(),
			None,
			FATTR_SIZE,
		))
		.unwrap();
		assert!(!has_cap(ino));
		assert_eq!(mode(ino), 0o6755);

		let (ino, _) = create(c"trunc-kill", 0o6755);
		set_cap(ino);
		block_on(Fuse::setattr(
			&fs,
			&ctx,
			ino,
			Attr::default(),
			None,
			FATTR_SIZE | api::FATTR_KILL_SUIDGID,
		))
		.unwrap();
		assert!(!has_cap(ino));
		assert_eq!(mode(ino), 0o0755);

		// Changing ownership clears security.capability and suid/sgid.
		let (ino, _) = create(c"chown", 0o6755);
		set_cap(ino);
		block_on(Fuse::setattr(
			&fs,
			&ctx,
			ino,
			Attr {
				uid: 1000,
				..Attr::default()
			},
			None,
			FATTR_UID,
		))
		.unwrap();
		assert!(!has_cap(ino));
		assert_eq!(mode(ino), 0o0755);

		// O_TRUNC clears security.capability, and with FUSE_OPEN_KILL_SUIDGID also
		// clears suid/sgid.
		let (ino, _) = create(c"open-trunc", 0o6755);
		set_cap(ino);
		let (fh, _) = block_on(fs.open(&ctx, ino, O_RDWR | O_TRUNC, 0)).unwrap();
		assert!(!has_cap(ino));
		assert_eq!(mode(ino), 0o6755);
		block_on(fs.release(&ctx, ino, 0, fh)).unwrap();

		let (ino, _) = create(c"open-trunc-kill", 0o6755);
		let (fh, _) =
			block_on(fs.open(&ctx, ino, O_RDWR | O_TRUNC, api::FUSE_OPEN_KILL_SUIDGID)).unwrap();
		assert_eq!(mode(ino), 0o0755);
		block_on(fs.release(&ctx, ino, 0, fh)).unwrap();
	}
}

#[cfg(test)]
mod search_tests;
