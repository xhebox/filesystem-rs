use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, SystemTime};

/// Best-effort cache of immutable JuiceFS chunk objects. Calls may overlap.
pub trait BlockCache: Send + Sync + 'static {
	/// Return None on miss. Negative limits mean through EOF.
	fn get(&self, scope: &str, key: &str, off: u64, limit: i64) -> io::Result<Option<Vec<u8>>>;
	/// Store a complete object, never just a range.
	fn put(&self, scope: &str, key: &str, data: &[u8]) -> io::Result<()>;
	fn delete(&self, scope: &str, key: &str) -> io::Result<()>;
}

/// Shared local cache with a soft byte budget per scope. Use a trusted root:
/// processes with write access can change the data returned by other readers.
pub struct DiskBlockCache {
	root: PathBuf,
	max_bytes: u64,
	written: RwLock<HashMap<String, AtomicU64>>,
}

fn valid_scope(scope: &str) -> bool {
	!scope.is_empty()
		&& scope
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

impl DiskBlockCache {
	pub fn new(root: impl Into<PathBuf>, max_bytes: u64) -> Self {
		Self {
			root: root.into(),
			max_bytes,
			written: RwLock::default(),
		}
	}
	/// The entire directory to bind into a jail. Panics for invalid scope names.
	pub fn scope_dir(&self, scope: &str) -> PathBuf {
		assert!(valid_scope(scope), "invalid cache scope");
		self.root.join(scope)
	}
	fn block(&self, scope: &str, key: &str) -> io::Result<PathBuf> {
		if !valid_scope(scope)
			|| !key.starts_with("chunks/")
			|| key == "chunks/"
			|| key.contains("..")
			|| key.contains('\0')
		{
			return Err(io::ErrorKind::InvalidInput.into());
		}
		let hash = format!("{:x}", Sha256::digest(key.as_bytes()));
		Ok(self
			.scope_dir(scope)
			.join("blocks")
			.join(&hash[..2])
			.join(hash))
	}
	fn evict(&self, dir: &Path) -> io::Result<()> {
		let lock = File::options()
			.create(true)
			.truncate(false)
			.write(true)
			.open(dir.join("evict.lock"))?;
		if lock.try_lock().is_err() {
			return Ok(());
		}
		for entry in fs::read_dir(dir.join("tmp"))?.flatten() {
			if entry.path().extension().is_some_and(|s| s == "tmp")
				&& entry
					.metadata()
					.and_then(|m| m.modified())
					.is_ok_and(|t| old(t, 300))
			{
				drop(fs::remove_file(entry.path()));
			}
		}
		let mut blocks = Vec::new();
		let mut total = 0u64;
		for shard in fs::read_dir(dir.join("blocks"))?.flatten() {
			if !shard.file_type().is_ok_and(|f| f.is_dir()) {
				continue;
			}
			for entry in fs::read_dir(shard.path())?.flatten() {
				let Ok(m) = entry.metadata() else { continue };
				if m.is_file() {
					total += m.len();
					let Ok(mtime) = m.modified() else { continue };
					blocks.push((mtime, m.len(), entry.path()));
				}
			}
		}
		if total > self.max_bytes {
			blocks.sort_unstable_by_key(|b| b.0);
			for (_, len, path) in blocks {
				if fs::remove_file(path).is_ok() {
					total -= len;
				}
				if total <= self.max_bytes - self.max_bytes / 5 {
					break;
				}
			}
		}
		Ok(())
	}
}
fn old(time: SystemTime, secs: u64) -> bool {
	time.elapsed()
		.is_ok_and(|age| age > Duration::from_secs(secs))
}

impl BlockCache for DiskBlockCache {
	fn get(&self, scope: &str, key: &str, off: u64, limit: i64) -> io::Result<Option<Vec<u8>>> {
		let path = self.block(scope, key)?;
		let mut f = match File::open(&path) {
			Ok(f) => f,
			Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
			Err(e) => return Err(e),
		};
		let m = f.metadata()?;
		let len = m
			.len()
			.saturating_sub(off)
			.min(u64::try_from(limit).unwrap_or(u64::MAX));
		let mut data = vec![0; len as usize];
		if len != 0 {
			f.seek(SeekFrom::Start(off))?;
			f.read_exact(&mut data)?;
		}
		if m.modified().is_ok_and(|t| old(t, 600)) {
			// Windows requires a writable handle to change timestamps.
			#[cfg(windows)]
			drop(
				File::options()
					.write(true)
					.open(path)
					.and_then(|f| f.set_modified(SystemTime::now())),
			);
			#[cfg(not(windows))]
			drop(f.set_modified(SystemTime::now()));
		}
		Ok(Some(data))
	}
	fn put(&self, scope: &str, key: &str, data: &[u8]) -> io::Result<()> {
		static SEQ: AtomicU64 = AtomicU64::new(0);
		let path = self.block(scope, key)?;
		let dir = self.scope_dir(scope);
		let tmp = dir.join("tmp");
		fs::create_dir_all(&tmp)?;
		fs::create_dir_all(path.parent().unwrap())?;
		let prefix = format!("{}.{}.", std::process::id(), SEQ.fetch_add(1, Relaxed));
		let mut file = tempfile::Builder::new()
			.prefix(&prefix)
			.suffix(".tmp")
			.tempfile_in(tmp)?;
		file.write_all(data)?;
		file.flush()?;
		if let Err(e) = file.persist_noclobber(path) {
			if e.error.kind() == io::ErrorKind::AlreadyExists {
				return Ok(());
			}
			return Err(e.error);
		}
		let threshold = (self.max_bytes / 16).clamp(1, 32 << 20);
		let mut counters = self.written.read().unwrap();
		if !counters.contains_key(scope) {
			drop(counters);
			self.written
				.write()
				.unwrap()
				.entry(scope.to_owned())
				.or_default();
			counters = self.written.read().unwrap();
		}
		let counter = &counters[scope];
		let n = data.len() as u64;
		if counter.fetch_add(n, Relaxed) + n >= threshold && counter.swap(0, Relaxed) >= threshold {
			drop(counters);
			drop(self.evict(&dir));
		}
		Ok(())
	}
	fn delete(&self, scope: &str, key: &str) -> io::Result<()> {
		match fs::remove_file(self.block(scope, key)?) {
			Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
			result => result,
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	const KEY: &str = "chunks/1/2";
	fn tempdir() -> io::Result<tempfile::TempDir> {
		let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-tmp");
		fs::create_dir_all(&dir)?;
		tempfile::tempdir_in(dir)
	}

	#[test]
	fn ranges_and_scopes() -> io::Result<()> {
		let root = tempdir()?;
		let c = DiskBlockCache::new(root.path(), 1024);
		c.put("a", KEY, b"abcdef")?;
		c.put("b", KEY, b"xyz")?;
		for (off, limit, want) in [
			(0, -1, "abcdef"),
			(2, 2, "cd"),
			(4, -2, "ef"),
			(2, 0, ""),
			(6, 5, ""),
			(u64::MAX, -1, ""),
			(4, i64::MAX, "ef"),
		] {
			assert_eq!(c.get("a", KEY, off, limit)?.unwrap(), want.as_bytes());
		}
		c.delete("a", KEY)?;
		c.delete("a", KEY)?;
		assert!(c.get("a", KEY, 0, -1)?.is_none());
		assert_eq!(c.get("b", KEY, 0, -1)?.unwrap(), b"xyz");
		Ok(())
	}
	#[test]
	fn concurrent_publication() {
		let root = tempdir().unwrap();
		std::thread::scope(|s| {
			for value in 0..6 {
				let root = root.path();
				s.spawn(move || {
					let cache = DiskBlockCache::new(root, 1 << 26);
					for _ in 0..20 {
						cache.put("a", KEY, &[value; 8192]).unwrap();
						let data = cache.get("a", KEY, 0, -1).unwrap().unwrap();
						assert_eq!(data.len(), 8192);
						assert!(data.iter().all(|&v| v == data[0]));
					}
				});
			}
		});
	}
	#[test]
	fn oldest_first() -> io::Result<()> {
		let root = tempdir()?;
		let c = DiskBlockCache::new(root.path(), 10);
		c.put("a", KEY, b"old!")?;
		File::options()
			.write(true)
			.open(c.block("a", KEY)?)?
			.set_modified(SystemTime::now() - Duration::from_secs(60))?;
		c.put("a", "chunks/b", b"new!")?;
		c.put("a", "chunks/c", b"last")?;
		assert!(c.get("a", KEY, 0, -1)?.is_none());
		for k in ["chunks/b", "chunks/c"] {
			assert_eq!(c.get("a", k, 0, -1)?.unwrap().len(), 4);
		}
		Ok(())
	}
	#[test]
	fn eviction_skips_busy_scope_and_cleans_stale_files() -> io::Result<()> {
		let root = tempdir()?;
		let c = DiskBlockCache::new(root.path(), 10);
		c.put("a", KEY, b"one")?;
		let dir = c.scope_dir("a");
		let stale = dir.join("tmp/stale.tmp");
		File::create(&stale)?.set_modified(SystemTime::now() - Duration::from_secs(600))?;
		let lock = File::options().write(true).open(dir.join("evict.lock"))?;
		lock.lock()?;
		c.put("a", "chunks/b", b"two")?;
		assert!(stale.exists());
		drop(lock);
		c.put("a", "chunks/c", b"new")?;
		assert!(!stale.exists());
		Ok(())
	}

	#[test]
	fn invalid_inputs() {
		let root = tempdir().unwrap();
		let c = DiskBlockCache::new(root.path(), 10);
		for s in ["", ".", "..", "foo/bar", "foo\\bar", "x\0"] {
			assert!(c.put(s, KEY, b"").is_err());
		}
		for k in ["", "chunks/", "chunks/..", "chunks/a\0", "other/a"] {
			assert!(c.get("a", k, 0, -1).is_err());
		}
	}
}
