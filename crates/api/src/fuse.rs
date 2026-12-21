//! The FUSE protocol interface a back-end implements, plus the request and
//! reply types the transport passes to it.

use std::ffi::CStr;
use std::io;
use std::sync::Arc;

use crate::memory::Memory;

/// `FATTR_KILL_SUIDGID`: the setattr request asks the server to clear the
/// setuid/setgid bits (Linux `include/uapi/linux/fuse.h`).
pub const FATTR_KILL_SUIDGID: u32 = 1 << 11;

/// `FUSE_OPEN_KILL_SUIDGID`: clear suid/sgid on open, per executable-file rules.
pub const FUSE_OPEN_KILL_SUIDGID: u32 = 1 << 0;

/// `FUSE_WRITE_KILL_SUIDGID` (also `FUSE_WRITE_KILL_PRIV`): clear suid/sgid on
/// write. Not to be confused with `FUSE_WRITE_CACHE` (`1 << 0`) or
/// `FUSE_WRITE_LOCKOWNER` (`1 << 1`).
pub const FUSE_WRITE_KILL_SUIDGID: u32 = 1 << 2;

/// `FUSE_HANDLE_KILLPRIV_V2`: the server handles suid/sgid/capability clearing.
pub const FUSE_HANDLE_KILLPRIV_V2: u32 = 1 << 28;

/// `FUSE_PARALLEL_DIROPS`: allow parallel lookups and readdir.
pub const FUSE_PARALLEL_DIROPS: u32 = 1 << 18;

/// Clears setuid (`0o4000`), and clears setgid (`0o2000`) only when group-exec
/// (`0o010`) is set (per Linux `FUSE_HANDLE_KILLPRIV_V2` rules).
pub const fn clear_suid_sgid(mode: u32) -> u32 {
	let mut out = mode & !0o4000;
	if out & 0o010 != 0 {
		out &= !0o2000;
	}
	out
}

/// Per-request credentials from the guest.
#[derive(Clone, Copy, Debug, Default)]
pub struct Context {
	pub uid: u32,
	pub gid: u32,
	/// The guest process the request is attributed to.
	pub pid: u32,
}

impl Context {
	pub fn new(uid: u32, gid: u32, pid: u32) -> Self {
		Self { uid, gid, pid }
	}
}

/// A directory entry in a READDIR/READDIRPLUS reply.
#[derive(Clone, Debug, Default)]
pub struct DirEntry {
	/// Inode number.
	pub ino: u64,
	/// Offset that resumes the listing after this entry.
	pub offset: u64,
	/// Entry type (an `FUSE_DT_*` value, which matches `DT_*`).
	pub type_: u32,
	/// Name without separators: raw bytes on Unix, UTF-8 elsewhere.
	/// Convert with [`name_to_path`](crate::name_to_path).
	pub name: Vec<u8>,
}

/// A name resolution result: the inode plus its attributes.
#[derive(Clone, Debug, Default)]
pub struct Entry {
	pub inode: u64,
	pub generation: u64,
	pub attr: Attr,
	/// Attribute cache timeout, seconds and nanoseconds.
	pub attr_timeout: (u64, u32),
	/// Name cache timeout.
	pub entry_timeout: (u64, u32),
}

/// Reply to GETXATTR: either the value or the size the caller must supply.
#[derive(Clone, Debug)]
pub enum GetxattrReply {
	Value(Vec<u8>),
	Size(u32),
}

/// Reply to LISTXATTR: either the name list or the size it needs.
#[derive(Clone, Debug)]
pub enum ListxattrReply {
	Names(Vec<u8>),
	Size(u32),
}

/// The reply body a READ fills, as guest memory the back-end can write
/// straight into.
pub trait ZeroCopyWriter {
	/// The address space the ranges resolve in.
	fn memory(&self) -> Arc<dyn Memory>;

	/// The ranges left for the reply body, from the cursor on.
	fn extents(&self) -> Vec<Extent>;

	/// Records `count` body bytes as written.
	fn written(&mut self, count: usize) -> io::Result<()>;
}

/// The request bytes a WRITE takes, as guest memory the back-end can read
/// straight from.
pub trait ZeroCopyReader {
	/// The address space the ranges resolve in.
	fn memory(&self) -> Arc<dyn Memory>;

	/// The next `count` request bytes, as ranges.
	fn extents(&self, count: usize) -> Vec<Extent>;
}

/// The FUSE operations a transport dispatches to. Every method has a default
/// that reports `ENOSYS`, so a back-end implements only what it serves.
#[allow(async_fn_in_trait)]
pub trait Fuse {
	type Inode: Into<u64> + From<u64> + Copy;
	type Handle: Into<u64> + From<u64> + Copy;

	/// Handshake: `capable` are the kernel's flags, the return value is the
	/// subset the server accepts.
	async fn init(&self, _capable: u32) -> io::Result<u32> {
		Err(unsupported())
	}

	async fn lookup(
		&self,
		_ctx: &Context,
		_parent: Self::Inode,
		_name: &CStr,
	) -> io::Result<Entry> {
		Err(unsupported())
	}

	async fn forget(&self, _ctx: &Context, _inode: Self::Inode, _count: u64) {}

	async fn batch_forget(&self, _ctx: &Context, _requests: Vec<(Self::Inode, u64)>) {}

	/// `handle` is `Some` for a fstat-style lookup on an open file.
	async fn getattr(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_handle: Option<Self::Handle>,
	) -> io::Result<(Attr, (u64, u32))> {
		Err(unsupported())
	}

	async fn setattr(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_attr: Attr,
		_handle: Option<Self::Handle>,
		_valid: u32,
	) -> io::Result<(Attr, (u64, u32))> {
		Err(unsupported())
	}

	async fn readlink(&self, _ctx: &Context, _inode: Self::Inode) -> io::Result<Vec<u8>> {
		Err(unsupported())
	}

	async fn symlink(
		&self,
		_ctx: &Context,
		_linkname: &CStr,
		_parent: Self::Inode,
		_name: &CStr,
	) -> io::Result<Entry> {
		Err(unsupported())
	}

	async fn mknod(
		&self,
		_ctx: &Context,
		_parent: Self::Inode,
		_name: &CStr,
		_mode: u32,
		_rdev: u32,
		_umask: u32,
	) -> io::Result<Entry> {
		Err(unsupported())
	}

	async fn mkdir(
		&self,
		_ctx: &Context,
		_parent: Self::Inode,
		_name: &CStr,
		_mode: u32,
		_umask: u32,
	) -> io::Result<Entry> {
		Err(unsupported())
	}

	async fn unlink(&self, _ctx: &Context, _parent: Self::Inode, _name: &CStr) -> io::Result<()> {
		Err(unsupported())
	}

	async fn rmdir(&self, _ctx: &Context, _parent: Self::Inode, _name: &CStr) -> io::Result<()> {
		Err(unsupported())
	}

	async fn rename(
		&self,
		_ctx: &Context,
		_olddir: Self::Inode,
		_oldname: &CStr,
		_newdir: Self::Inode,
		_newname: &CStr,
		_flags: u32,
	) -> io::Result<()> {
		Err(unsupported())
	}

	async fn link(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_newparent: Self::Inode,
		_newname: &CStr,
	) -> io::Result<Entry> {
		Err(unsupported())
	}

	/// `fuse_flags` carries the `FUSE_OPEN_*` flags from the request, such as
	/// [`FUSE_OPEN_KILL_SUIDGID`].
	async fn open(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_flags: u32,
		_fuse_flags: u32,
	) -> io::Result<(Self::Handle, u32)> {
		Err(unsupported())
	}

	async fn create(
		&self,
		_ctx: &Context,
		_parent: Self::Inode,
		_name: &CStr,
		_args: CreateArgs,
	) -> io::Result<(Entry, Self::Handle, u32)> {
		Err(unsupported())
	}

	async fn read(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_handle: Self::Handle,
		_w: &mut dyn ZeroCopyWriter,
		_size: u32,
		_offset: u64,
	) -> io::Result<usize> {
		Err(unsupported())
	}

	/// `write_flags` carries the `FUSE_WRITE_*` flags from the request, such as
	/// [`FUSE_WRITE_KILL_SUIDGID`].
	async fn write(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_handle: Self::Handle,
		_r: &mut dyn ZeroCopyReader,
		_size: u32,
		_offset: u64,
		_write_flags: u32,
	) -> io::Result<usize> {
		Err(unsupported())
	}

	/// Preallocates or punches a range, as `fallocate(2)` asks. The default is
	/// `ENOSYS`, which the kernel reads as an unsupported operation.
	async fn fallocate(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_handle: Self::Handle,
		_offset: u64,
		_length: u64,
		_mode: u32,
	) -> io::Result<()> {
		Err(unsupported())
	}

	async fn flush(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_handle: Self::Handle,
	) -> io::Result<()> {
		Err(unsupported())
	}

	async fn fsync(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_datasync: bool,
		_handle: Self::Handle,
	) -> io::Result<()> {
		Err(unsupported())
	}

	async fn release(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_flags: u32,
		_handle: Self::Handle,
	) -> io::Result<()> {
		Err(unsupported())
	}

	async fn statfs(&self, _ctx: &Context, _inode: Self::Inode) -> io::Result<Kstatfs> {
		Err(unsupported())
	}

	async fn setxattr(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_name: &CStr,
		_value: &[u8],
		_flags: u32,
	) -> io::Result<()> {
		Err(unsupported())
	}

	async fn getxattr(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_name: &CStr,
		_size: u32,
	) -> io::Result<GetxattrReply> {
		Err(unsupported())
	}

	async fn listxattr(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_size: u32,
	) -> io::Result<ListxattrReply> {
		Err(unsupported())
	}

	async fn removexattr(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_name: &CStr,
	) -> io::Result<()> {
		Err(unsupported())
	}

	async fn opendir(&self, _ctx: &Context, _inode: Self::Inode) -> io::Result<Self::Handle> {
		Err(unsupported())
	}

	/// Defaults to calling [`readdirplus`](Self::readdirplus) and projecting
	/// each [`DirentInfo`] into a [`DirEntry`]. Back-ends where `readdirplus`
	/// performs extra lookups, inode parsing, or different pagination packing
	/// should override this method.
	async fn readdir(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		handle: Self::Handle,
		size: u32,
		offset: u64,
	) -> io::Result<Vec<DirEntry>> {
		Ok(self
			.readdirplus(ctx, inode, handle, size, offset)
			.await?
			.into_iter()
			.map(|(_, info)| DirEntry {
				ino: info.ino,
				offset: info.offset,
				type_: info.type_,
				name: info.name,
			})
			.collect())
	}

	async fn readdirplus(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_handle: Self::Handle,
		_size: u32,
		_offset: u64,
	) -> io::Result<Vec<(Entry, DirentInfo)>> {
		Err(unsupported())
	}

	async fn fsyncdir(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_datasync: bool,
		_handle: Self::Handle,
	) -> io::Result<()> {
		Err(unsupported())
	}

	async fn releasedir(
		&self,
		_ctx: &Context,
		_inode: Self::Inode,
		_handle: Self::Handle,
	) -> io::Result<()> {
		Err(unsupported())
	}

	async fn access(&self, _ctx: &Context, _inode: Self::Inode, _mask: u32) -> io::Result<()> {
		Err(unsupported())
	}
}

impl<F: Fuse + ?Sized> Fuse for Arc<F> {
	type Inode = F::Inode;
	type Handle = F::Handle;

	async fn init(&self, capable: u32) -> io::Result<u32> {
		(**self).init(capable).await
	}

	async fn lookup(&self, ctx: &Context, parent: Self::Inode, name: &CStr) -> io::Result<Entry> {
		(**self).lookup(ctx, parent, name).await
	}

	async fn forget(&self, ctx: &Context, inode: Self::Inode, count: u64) {
		(**self).forget(ctx, inode, count).await
	}

	async fn batch_forget(&self, ctx: &Context, requests: Vec<(Self::Inode, u64)>) {
		(**self).batch_forget(ctx, requests).await
	}

	async fn getattr(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		handle: Option<Self::Handle>,
	) -> io::Result<(Attr, (u64, u32))> {
		(**self).getattr(ctx, inode, handle).await
	}

	async fn setattr(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		attr: Attr,
		handle: Option<Self::Handle>,
		valid: u32,
	) -> io::Result<(Attr, (u64, u32))> {
		(**self).setattr(ctx, inode, attr, handle, valid).await
	}

	async fn readlink(&self, ctx: &Context, inode: Self::Inode) -> io::Result<Vec<u8>> {
		(**self).readlink(ctx, inode).await
	}

	async fn symlink(
		&self,
		ctx: &Context,
		linkname: &CStr,
		parent: Self::Inode,
		name: &CStr,
	) -> io::Result<Entry> {
		(**self).symlink(ctx, linkname, parent, name).await
	}

	async fn mknod(
		&self,
		ctx: &Context,
		parent: Self::Inode,
		name: &CStr,
		mode: u32,
		rdev: u32,
		umask: u32,
	) -> io::Result<Entry> {
		(**self).mknod(ctx, parent, name, mode, rdev, umask).await
	}

	async fn mkdir(
		&self,
		ctx: &Context,
		parent: Self::Inode,
		name: &CStr,
		mode: u32,
		umask: u32,
	) -> io::Result<Entry> {
		(**self).mkdir(ctx, parent, name, mode, umask).await
	}

	async fn unlink(&self, ctx: &Context, parent: Self::Inode, name: &CStr) -> io::Result<()> {
		(**self).unlink(ctx, parent, name).await
	}

	async fn rmdir(&self, ctx: &Context, parent: Self::Inode, name: &CStr) -> io::Result<()> {
		(**self).rmdir(ctx, parent, name).await
	}

	async fn rename(
		&self,
		ctx: &Context,
		olddir: Self::Inode,
		oldname: &CStr,
		newdir: Self::Inode,
		newname: &CStr,
		flags: u32,
	) -> io::Result<()> {
		(**self)
			.rename(ctx, olddir, oldname, newdir, newname, flags)
			.await
	}

	async fn link(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		newparent: Self::Inode,
		newname: &CStr,
	) -> io::Result<Entry> {
		(**self).link(ctx, inode, newparent, newname).await
	}

	async fn open(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		flags: u32,
		fuse_flags: u32,
	) -> io::Result<(Self::Handle, u32)> {
		(**self).open(ctx, inode, flags, fuse_flags).await
	}

	async fn create(
		&self,
		ctx: &Context,
		parent: Self::Inode,
		name: &CStr,
		args: CreateArgs,
	) -> io::Result<(Entry, Self::Handle, u32)> {
		(**self).create(ctx, parent, name, args).await
	}

	async fn read(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		handle: Self::Handle,
		w: &mut dyn ZeroCopyWriter,
		size: u32,
		offset: u64,
	) -> io::Result<usize> {
		(**self).read(ctx, inode, handle, w, size, offset).await
	}

	async fn write(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		handle: Self::Handle,
		r: &mut dyn ZeroCopyReader,
		size: u32,
		offset: u64,
		write_flags: u32,
	) -> io::Result<usize> {
		(**self)
			.write(ctx, inode, handle, r, size, offset, write_flags)
			.await
	}

	async fn fallocate(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		handle: Self::Handle,
		offset: u64,
		length: u64,
		mode: u32,
	) -> io::Result<()> {
		(**self)
			.fallocate(ctx, inode, handle, offset, length, mode)
			.await
	}

	async fn flush(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		handle: Self::Handle,
	) -> io::Result<()> {
		(**self).flush(ctx, inode, handle).await
	}

	async fn fsync(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		datasync: bool,
		handle: Self::Handle,
	) -> io::Result<()> {
		(**self).fsync(ctx, inode, datasync, handle).await
	}

	async fn release(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		flags: u32,
		handle: Self::Handle,
	) -> io::Result<()> {
		(**self).release(ctx, inode, flags, handle).await
	}

	async fn statfs(&self, ctx: &Context, inode: Self::Inode) -> io::Result<Kstatfs> {
		(**self).statfs(ctx, inode).await
	}

	async fn setxattr(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		name: &CStr,
		value: &[u8],
		flags: u32,
	) -> io::Result<()> {
		(**self).setxattr(ctx, inode, name, value, flags).await
	}

	async fn getxattr(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		name: &CStr,
		size: u32,
	) -> io::Result<GetxattrReply> {
		(**self).getxattr(ctx, inode, name, size).await
	}

	async fn listxattr(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		size: u32,
	) -> io::Result<ListxattrReply> {
		(**self).listxattr(ctx, inode, size).await
	}

	async fn removexattr(&self, ctx: &Context, inode: Self::Inode, name: &CStr) -> io::Result<()> {
		(**self).removexattr(ctx, inode, name).await
	}

	async fn opendir(&self, ctx: &Context, inode: Self::Inode) -> io::Result<Self::Handle> {
		(**self).opendir(ctx, inode).await
	}

	async fn readdir(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		handle: Self::Handle,
		size: u32,
		offset: u64,
	) -> io::Result<Vec<DirEntry>> {
		(**self).readdir(ctx, inode, handle, size, offset).await
	}

	async fn readdirplus(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		handle: Self::Handle,
		size: u32,
		offset: u64,
	) -> io::Result<Vec<(Entry, DirentInfo)>> {
		(**self).readdirplus(ctx, inode, handle, size, offset).await
	}

	async fn fsyncdir(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		datasync: bool,
		handle: Self::Handle,
	) -> io::Result<()> {
		(**self).fsyncdir(ctx, inode, datasync, handle).await
	}

	async fn releasedir(
		&self,
		ctx: &Context,
		inode: Self::Inode,
		handle: Self::Handle,
	) -> io::Result<()> {
		(**self).releasedir(ctx, inode, handle).await
	}

	async fn access(&self, ctx: &Context, inode: Self::Inode, mask: u32) -> io::Result<()> {
		(**self).access(ctx, inode, mask).await
	}
}

/// Arguments of a CREATE request.
#[derive(Clone, Copy, Debug, Default)]
pub struct CreateArgs {
	/// Open flags (`O_*`).
	pub flags: u32,
	/// File mode to create.
	pub mode: u32,
	/// umask the guest applied.
	pub umask: u32,
	/// `FUSE_OPEN_*` flags carried by the request, such as
	/// [`FUSE_OPEN_KILL_SUIDGID`].
	pub fuse_flags: u32,
}

/// The dirent fields a READDIRPLUS reply needs beyond [`Entry`].
#[derive(Clone, Debug, Default)]
pub struct DirentInfo {
	pub ino: u64,
	pub offset: u64,
	pub type_: u32,
	pub name: Vec<u8>,
}

/// A range of guest memory: `len` bytes at guest address `offset`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Extent {
	pub offset: u64,
	pub len: usize,
}

/// The error every unimplemented operation reports: `ENOSYS`.
pub(crate) fn unsupported() -> io::Error {
	io::Error::from_raw_os_error(libc::ENOSYS)
}

/// The attributes of one inode, as a reply reports them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attr {
	pub ino: u64,
	pub size: u64,
	pub blocks: u64,
	pub atime: u64,
	pub mtime: u64,
	pub ctime: u64,
	pub atimensec: u32,
	pub mtimensec: u32,
	pub ctimensec: u32,
	pub mode: u32,
	pub nlink: u32,
	pub uid: u32,
	pub gid: u32,
	pub rdev: u32,
	pub blksize: u32,
	pub flags: u32,
}

/// The filesystem-wide statistics a STATFS reply carries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kstatfs {
	pub blocks: u64,
	pub bfree: u64,
	pub bavail: u64,
	pub files: u64,
	pub ffree: u64,
	pub bsize: u32,
	pub namelen: u32,
	pub frsize: u32,
	pub padding: u32,
	pub spare: [u32; 6],
}
