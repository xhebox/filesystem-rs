//! Synchronous callbacks invoked from JuiceFS's object storage goroutines.
use super::BlockCache;
use juicefs_sys::{juicefs_block, juicefs_block_cache_ops};
use std::ffi::{CStr, c_char, c_int, c_void};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

type Cache = Arc<dyn BlockCache>;

pub(super) fn ops(cache: Cache) -> juicefs_block_cache_ops {
	juicefs_block_cache_ops {
		ctx: Box::into_raw(Box::new(cache)).cast(),
		get: Some(get),
		put: Some(put),
		del: Some(delete),
		release: Some(release),
		drop: Some(drop_cache),
	}
}

fn invoke(
	ctx: *mut c_void,
	scope: *const c_char,
	key: *const c_char,
	f: impl FnOnce(&dyn BlockCache, &str, &str) -> io::Result<()>,
) -> c_int {
	match catch_unwind(AssertUnwindSafe(|| {
		// SAFETY: Go holds the callback read lock until we return and supplies
		// NUL-terminated strings which live for the duration of the call.
		let (cache, scope, key) = unsafe {
			(
				&*ctx.cast::<Cache>(),
				CStr::from_ptr(scope),
				CStr::from_ptr(key),
			)
		};
		let invalid = |_| io::Error::from_raw_os_error(libc::EINVAL);
		f(
			cache.as_ref(),
			scope.to_str().map_err(invalid)?,
			key.to_str().map_err(invalid)?,
		)
	})) {
		Ok(Ok(())) => 0,
		Ok(Err(e)) => e.raw_os_error().filter(|&n| n > 0).unwrap_or(libc::EIO),
		Err(_) => libc::EIO,
	}
}

unsafe extern "C" fn get(
	ctx: *mut c_void,
	scope: *const c_char,
	key: *const c_char,
	off: u64,
	limit: i64,
	out: *mut juicefs_block,
) -> c_int {
	invoke(ctx, scope, key, |cache, s, k| {
		let data = cache
			.get(s, k, off, limit)?
			.ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
		let block = juicefs_block {
			data: if data.is_empty() {
				std::ptr::null()
			} else {
				data.as_ptr()
			},
			len: data.len(),
			handle: Box::into_raw(Box::new(data)).cast(),
		};
		// SAFETY: Go provides writable output and releases the vector after Close.
		unsafe { out.write(block) };
		Ok(())
	})
}
unsafe extern "C" fn put(
	ctx: *mut c_void,
	scope: *const c_char,
	key: *const c_char,
	data: *const u8,
	len: usize,
) -> c_int {
	invoke(ctx, scope, key, |cache, s, k| {
		// SAFETY: Go lends its immutable byte slice for this synchronous call.
		let bytes = if len == 0 {
			&[]
		} else {
			unsafe { std::slice::from_raw_parts(data, len) }
		};
		cache.put(s, k, bytes)
	})
}
unsafe extern "C" fn delete(ctx: *mut c_void, scope: *const c_char, key: *const c_char) -> c_int {
	invoke(ctx, scope, key, |cache, s, k| cache.delete(s, k))
}
unsafe extern "C" fn release(handle: *mut c_void) {
	// SAFETY: called once per handle created by get.
	drop(unsafe { Box::from_raw(handle.cast::<Vec<u8>>()) });
}
unsafe extern "C" fn drop_cache(ctx: *mut c_void) {
	// SAFETY: called once after Go has drained and disabled callbacks.
	let cache = unsafe { Box::from_raw(ctx.cast::<Cache>()) };
	drop(catch_unwind(AssertUnwindSafe(|| drop(cache))));
}
