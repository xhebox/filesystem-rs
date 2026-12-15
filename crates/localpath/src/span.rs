//! Resolve guest descriptors into the ordered buffers of a positioned transfer.

use std::io;
use std::sync::Arc;

use api::{Extent, Memory, ZeroCopyReader, ZeroCopyWriter};
use completion::{AsIoVec, IoVec};

pub(crate) fn engine_io(error: completion::Error) -> io::Error {
	io::Error::try_from(error).unwrap_or_else(io::Error::other)
}

/// EOF is a successful short FUSE read, even in a later vectored round.
fn read_count(result: completion::Result<usize>) -> io::Result<usize> {
	result.or_else(|error| {
		let done = error.done();
		let error = engine_io(error);
		if error.kind() == io::ErrorKind::UnexpectedEof {
			Ok(done)
		} else {
			Err(error)
		}
	})
}

pub(crate) async fn read_exact<M: AsIoVec>(
	file: &completion::File,
	buffer: M,
	offset: u64,
) -> io::Result<usize> {
	read_count(file.read_exact_at(buffer, offset).await)
}

struct Span {
	_memory: Arc<dyn Memory>,
	resolved: IoVec,
}

impl Span {
	fn new(memory: &Arc<dyn Memory>, offset: u64, len: usize) -> Option<Self> {
		let range = memory.resolve(offset.try_into().ok()?, len).ok()?;
		Some(Self {
			_memory: memory.clone(),
			resolved: IoVec {
				ptr: range.ptr,
				len: range.len,
			},
		})
	}
}

// SAFETY: Memory is Send + Sync and keeps the resolved range valid for I/O
// through shared references until the last owner (including this span) drops.
unsafe impl Send for Span {}
// SAFETY: as above, moving the span doesn't move the backing memory.
unsafe impl AsIoVec for Span {
	fn as_iovec(&self) -> IoVec {
		self.resolved
	}
}

/// Resolve the valid prefix. Adjacent guest addresses may straddle separate
/// mappings, so retry a rejected run at its original descriptor boundaries.
fn spans(memory: Arc<dyn Memory>, mut extents: Vec<Extent>, mut left: usize) -> Vec<Span> {
	let mut used = 0;
	for extent in &mut extents {
		extent.len = extent.len.min(left);
		if extent.len == 0 {
			break;
		}
		left -= extent.len;
		used += 1;
	}
	let mut spans = Vec::new();
	for run in extents[..used].chunk_by(|a, b| a.offset.checked_add(a.len as u64) == Some(b.offset))
	{
		let len = run.iter().map(|e| e.len).sum();
		if let Some(span) = Span::new(&memory, run[0].offset, len) {
			spans.push(span);
		} else {
			if run.len() == 1 {
				break;
			}
			for e in run {
				let Some(span) = Span::new(&memory, e.offset, e.len) else {
					return spans;
				};
				spans.push(span);
			}
		}
	}
	spans
}

// completion's exact/all operations split Vec<Span> at MAX_SEGMENTS (1024)
// and MAX_BYTES, advancing the file and buffer cursors on partial transfers.
pub(crate) async fn read_into(
	file: &completion::File,
	out: &dyn ZeroCopyWriter,
	size: usize,
	offset: u64,
) -> io::Result<usize> {
	let buffers = spans(out.memory(), out.extents(), size);
	read_count(file.read_exact_vectored_at(buffers, offset).await)
}

pub(crate) async fn write_into(
	file: &completion::File,
	input: &dyn ZeroCopyReader,
	size: usize,
	offset: u64,
) -> io::Result<usize> {
	// Empty request descriptors are skipped; an empty reply descriptor ends a read.
	let memory = input.memory();
	let mut extents = input.extents(size);
	// A small pwrite usually has one descriptor. Avoid a second allocation.
	if let [e] = extents.as_slice()
		&& e.len != 0
		&& size != 0
	{
		let Some(span) = Span::new(&memory, e.offset, e.len.min(size)) else {
			return Ok(0);
		};
		return file.write_all_at(span, offset).await.map_err(engine_io);
	}
	extents.retain(|e| e.len != 0);
	let buffers = spans(memory, extents, size);
	file.write_all_vectored_at(buffers, offset)
		.await
		.map_err(engine_io)
}

#[cfg(all(test, unix))]
#[test]
fn coalesces_only_adjacent_extents_and_clips_to_size() {
	let guest = crate::guest::Guest::new(
		16,
		vec![
			Extent { offset: 0, len: 4 },
			Extent { offset: 4, len: 4 },
			Extent { offset: 10, len: 6 },
		],
	);
	let buffers = spans(ZeroCopyWriter::memory(&guest), guest.extents, 10);
	assert_eq!(buffers.len(), 2);
	assert_eq!(buffers[0].resolved.len, 8);
	assert_eq!(buffers[1].resolved.len, 2);
}
