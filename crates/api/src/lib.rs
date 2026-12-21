//! [`Fuse`] transport operations, path-addressed [`Volume`] access,
//! [`SubVolume`] scoping, tree diffing, and literal search.

mod diff;
mod fuse;
mod memory;
mod search;
mod volume;

pub use diff::{DiffEntry, DiffKind, diff_trees, diff_volumes};
pub use fuse::{
	Attr, Context, CreateArgs, DirEntry, DirentInfo, Entry, Extent, FATTR_KILL_SUIDGID,
	FUSE_HANDLE_KILLPRIV_V2, FUSE_OPEN_KILL_SUIDGID, FUSE_PARALLEL_DIROPS, FUSE_WRITE_KILL_SUIDGID,
	Fuse, GetxattrReply, Kstatfs, ListxattrReply, ZeroCopyReader, ZeroCopyWriter, clear_suid_sgid,
};
pub use memory::{Memory, MemoryRange};
pub use search::{
	FilterDecision, IndexOptions, MatchGrouping, SearchIndex, SearchMatch, SearchOptions,
	SearchQuery, SearchReport, TruncatedBy, search, search_volume, sig,
};
pub use volume::{
	BoxFuture, SubVolume, Volume, VolumeWriter, WalkEntry, Walker, name_to_path,
	should_skip_subtree, walk, walk_excluding,
};
