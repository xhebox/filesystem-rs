use api::{Extent, Memory, MemoryRange, ZeroCopyReader, ZeroCopyWriter};
use completion::AsIoVec;
use std::{io, sync::Arc};

struct Bytes(completion::Buffer);

// SAFETY: the allocation stays alive and every range is checked against it.
unsafe impl Memory for Bytes {
	fn resolve(&self, offset: usize, len: usize) -> io::Result<MemoryRange> {
		let whole = self.0.as_iovec();
		if offset.checked_add(len).is_none_or(|end| end > whole.len) {
			return Err(io::ErrorKind::InvalidInput.into());
		}
		Ok(MemoryRange {
			ptr: whole.ptr.wrapping_add(offset),
			len,
		})
	}
}

pub(crate) struct Guest {
	memory: Arc<Bytes>,
	pub(crate) extents: Vec<Extent>,
	pub(crate) written: usize,
}
impl Guest {
	pub(crate) fn bytes(&mut self) -> &mut [u8] {
		Arc::get_mut(&mut self.memory).unwrap().0.get_mut().unwrap()
	}

	pub(crate) fn new(size: usize, extents: Vec<Extent>) -> Self {
		let mut buffer = completion::Buffer::zeroed(size);
		buffer.get_mut().unwrap().fill(0x5a);
		Self {
			memory: Arc::new(Bytes(buffer)),
			extents,
			written: 0,
		}
	}
}
impl ZeroCopyReader for Guest {
	fn memory(&self) -> Arc<dyn Memory> {
		self.memory.clone()
	}
	fn extents(&self, count: usize) -> Vec<Extent> {
		let mut left = count;
		self.extents
			.iter()
			.copied()
			.map_while(|mut e| {
				if left == 0 {
					return None;
				}
				e.len = e.len.min(left);
				left -= e.len;
				Some(e)
			})
			.collect()
	}
}
impl ZeroCopyWriter for Guest {
	fn memory(&self) -> Arc<dyn Memory> {
		self.memory.clone()
	}
	fn extents(&self) -> Vec<Extent> {
		self.extents.clone()
	}
	fn written(&mut self, count: usize) -> io::Result<()> {
		self.written = count;
		Ok(())
	}
}
