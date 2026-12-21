use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{Builder, JoinHandle};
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
	scopes: Arc<RwLock<HashMap<String, Arc<ScopeState>>>>,
	evictor: EvictWorker,
}

struct ScopeState {
	tmp_ready: AtomicBool,
	shards: [AtomicBool; 256],
	written: AtomicU64,
	cursor: AtomicUsize,
}

impl ScopeState {
	fn new() -> Self {
		Self {
			tmp_ready: AtomicBool::new(false),
			shards: std::array::from_fn(|_| AtomicBool::new(false)),
			written: AtomicU64::new(0),
			cursor: AtomicUsize::new(0),
		}
	}
}

struct EvictQueue {
	pending: VecDeque<String>,
	shutdown: bool,
}

struct EvictWorker {
	queue: Arc<(Mutex<EvictQueue>, Condvar)>,
	handle: Mutex<Option<JoinHandle<()>>>,
}

impl EvictWorker {
	fn new() -> Self {
		Self {
			queue: Arc::new((
				Mutex::new(EvictQueue {
					pending: VecDeque::new(),
					shutdown: false,
				}),
				Condvar::new(),
			)),
			handle: Mutex::new(None),
		}
	}
	fn notify(
		&self,
		root: PathBuf,
		max_bytes: u64,
		scopes: Arc<RwLock<HashMap<String, Arc<ScopeState>>>>,
		scope: String,
	) {
		let mut handle = self.handle.lock().unwrap();
		if handle.is_none() {
			let queue = Arc::clone(&self.queue);
			let worker = move || evict_worker(queue, root, max_bytes, scopes);
			match Builder::new()
				.name("juicefs-cache-evict".to_owned())
				.spawn(worker)
			{
				Ok(thread) => *handle = Some(thread),
				Err(_) => return,
			}
		}
		drop(handle);
		let (lock, condvar) = &*self.queue;
		let mut queue = lock.lock().unwrap();
		if !queue.pending.contains(&scope) {
			queue.pending.push_back(scope);
		}
		condvar.notify_one();
	}
	fn shutdown(&self) {
		{
			let (lock, condvar) = &*self.queue;
			let mut queue = lock.lock().unwrap();
			queue.shutdown = true;
			condvar.notify_all();
		}
		let handle = self.handle.lock().unwrap().take();
		if let Some(handle) = handle {
			drop(handle.join());
		}
	}
}

fn evict_worker(
	queue: Arc<(Mutex<EvictQueue>, Condvar)>,
	root: PathBuf,
	max_bytes: u64,
	scopes: Arc<RwLock<HashMap<String, Arc<ScopeState>>>>,
) {
	let (lock, condvar) = &*queue;
	loop {
		let scope = {
			let mut queue = lock.lock().unwrap();
			loop {
				if let Some(scope) = queue.pending.pop_front() {
					break Some(scope);
				}
				if queue.shutdown {
					break None;
				}
				queue = condvar.wait(queue).unwrap();
			}
		};
		let Some(scope) = scope else {
			break;
		};
		drop(evict_scope(&root, max_bytes, &scopes, &scope));
	}
}

impl Drop for DiskBlockCache {
	fn drop(&mut self) {
		self.evictor.shutdown();
	}
}

fn valid_scope(scope: &str) -> bool {
	!scope.is_empty()
		&& scope
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn scope_state(scopes: &RwLock<HashMap<String, Arc<ScopeState>>>, scope: &str) -> Arc<ScopeState> {
	{
		let cache = scopes.read().unwrap();
		if let Some(state) = cache.get(scope) {
			return Arc::clone(state);
		}
	}
	let mut cache = scopes.write().unwrap();
	Arc::clone(
		cache
			.entry(scope.to_owned())
			.or_insert_with(|| Arc::new(ScopeState::new())),
	)
}

fn ensure_tmp_dir(dir: &Path, state: &ScopeState) -> io::Result<PathBuf> {
	let tmp = dir.join("tmp");
	if !state.tmp_ready.load(Relaxed) {
		fs::create_dir_all(&tmp)?;
		state.tmp_ready.store(true, Relaxed);
	}
	Ok(tmp)
}

fn ensure_shard_dir(shard_dir: &Path, shard_idx: usize, state: &ScopeState) -> io::Result<()> {
	if !state.shards[shard_idx].load(Relaxed) {
		fs::create_dir_all(shard_dir)?;
		state.shards[shard_idx].store(true, Relaxed);
	}
	Ok(())
}

const EVICT_SAMPLE_SHARDS: usize = 16;

fn evict_scope(
	root: &Path,
	max_bytes: u64,
	scopes: &RwLock<HashMap<String, Arc<ScopeState>>>,
	scope: &str,
) -> io::Result<()> {
	if !valid_scope(scope) {
		return Err(io::ErrorKind::InvalidInput.into());
	}
	let dir = root.join(scope);
	if !dir.exists() {
		return Ok(());
	}
	let lock = File::options()
		.create(true)
		.truncate(false)
		.write(true)
		.open(dir.join("evict.lock"))?;
	if lock.try_lock().is_err() {
		return Ok(());
	}
	match fs::read_dir(dir.join("tmp")) {
		Ok(entries) => {
			for entry in entries.flatten() {
				if entry.path().extension().is_some_and(|s| s == "tmp")
					&& entry
						.metadata()
						.and_then(|m| m.modified())
						.is_ok_and(|t| old(t, 300))
				{
					drop(fs::remove_file(entry.path()));
				}
			}
		}
		Err(e) if e.kind() == io::ErrorKind::NotFound => {}
		Err(e) => return Err(e),
	}
	let blocks_dir = dir.join("blocks");
	let mut shards = Vec::new();
	match fs::read_dir(&blocks_dir) {
		Ok(entries) => {
			for entry in entries.flatten() {
				if entry.file_type().is_ok_and(|f| f.is_dir()) {
					shards.push(entry.path());
				}
			}
		}
		Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
		Err(e) => return Err(e),
	}
	shards.sort();
	let shards_len = shards.len();
	if shards_len == 0 {
		return Ok(());
	}
	let selected: Vec<usize> = if shards_len <= EVICT_SAMPLE_SHARDS {
		(0..shards_len).collect()
	} else {
		let state = scope_state(scopes, scope);
		let start = state.cursor.fetch_add(EVICT_SAMPLE_SHARDS, Relaxed) % shards_len;
		(0..EVICT_SAMPLE_SHARDS)
			.map(|i| (start + i) % shards_len)
			.collect()
	};
	let sample_len = selected.len();
	let mut sample_total = 0u64;
	let mut blocks = Vec::new();
	for idx in selected {
		for entry in fs::read_dir(&shards[idx])?.flatten() {
			let Ok(m) = entry.metadata() else { continue };
			if m.is_file() {
				let Ok(mtime) = m.modified() else { continue };
				sample_total += m.len();
				blocks.push((mtime, m.len(), entry.path()));
			}
		}
	}
	let estimated_total = (u128::from(sample_total) * (shards_len as u128)) / (sample_len as u128);
	if estimated_total > u128::from(max_bytes) {
		let target_total = u128::from(max_bytes - max_bytes / 5);
		let sample_target = ((target_total * (sample_len as u128)) / (shards_len as u128)) as u64;
		blocks.sort_unstable_by_key(|b| b.0);
		for (_, len, path) in blocks {
			if sample_total <= sample_target {
				break;
			}
			if fs::remove_file(path).is_ok() {
				sample_total = sample_total.saturating_sub(len);
			}
		}
	}
	Ok(())
}

impl DiskBlockCache {
	pub fn new(root: impl Into<PathBuf>, max_bytes: u64) -> Self {
		Self {
			root: root.into(),
			max_bytes,
			scopes: Arc::new(RwLock::default()),
			evictor: EvictWorker::new(),
		}
	}
	/// The entire directory to bind into a jail. Panics for invalid scope names.
	pub fn scope_dir(&self, scope: &str) -> PathBuf {
		assert!(valid_scope(scope), "invalid cache scope");
		self.root.join(scope)
	}
	/// Best-effort eviction attempt for a scope. Returns without blocking when
	/// another thread or process is already evicting the same scope.
	pub fn evict(&self, scope: &str) -> io::Result<()> {
		evict_scope(&self.root, self.max_bytes, &self.scopes, scope)
	}
	fn block_parts(&self, scope: &str, key: &str) -> io::Result<(PathBuf, usize)> {
		if !valid_scope(scope)
			|| !key.starts_with("chunks/")
			|| key == "chunks/"
			|| key.contains("..")
			|| key.contains('\0')
		{
			return Err(io::ErrorKind::InvalidInput.into());
		}
		let hash = format!("{:x}", Sha256::digest(key.as_bytes()));
		let shard_idx = usize::from(
			u8::from_str_radix(&hash[..2], 16)
				.map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?,
		);
		let path = self
			.scope_dir(scope)
			.join("blocks")
			.join(&hash[..2])
			.join(&hash);
		Ok((path, shard_idx))
	}
	fn block(&self, scope: &str, key: &str) -> io::Result<PathBuf> {
		Ok(self.block_parts(scope, key)?.0)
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
		let (path, shard_idx) = self.block_parts(scope, key)?;
		if path.exists() {
			return Ok(());
		}
		let state = scope_state(&self.scopes, scope);
		let dir = self.scope_dir(scope);
		let shard_dir = path
			.parent()
			.ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
		let prefix = format!("{}.{}.", std::process::id(), SEQ.fetch_add(1, Relaxed));
		let mut tmp_retried = false;
		let mut shard_retried = false;
		loop {
			let tmp = ensure_tmp_dir(&dir, &state)?;
			ensure_shard_dir(shard_dir, shard_idx, &state)?;
			let mut file = match tempfile::Builder::new()
				.prefix(&prefix)
				.suffix(".tmp")
				.tempfile_in(&tmp)
			{
				Ok(file) => file,
				Err(e) if e.kind() == io::ErrorKind::NotFound && !tmp_retried => {
					tmp_retried = true;
					state.tmp_ready.store(false, Relaxed);
					continue;
				}
				Err(e) => return Err(e),
			};
			file.write_all(data)?;
			file.flush()?;
			match file.persist_noclobber(&path) {
				Ok(_) => break,
				Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => return Ok(()),
				Err(e) if e.error.kind() == io::ErrorKind::NotFound && !shard_retried => {
					shard_retried = true;
					state.shards[shard_idx].store(false, Relaxed);
					continue;
				}
				Err(e) => return Err(e.error),
			}
		}
		let threshold = (self.max_bytes / 16).clamp(1, 32 << 20);
		let n = data.len() as u64;
		if state.written.fetch_add(n, Relaxed) + n >= threshold
			&& state.written.swap(0, Relaxed) >= threshold
		{
			self.evictor.notify(
				self.root.clone(),
				self.max_bytes,
				Arc::clone(&self.scopes),
				scope.to_owned(),
			);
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
	use std::time::Instant;
	const KEY: &str = "chunks/1/2";
	fn tempdir() -> io::Result<tempfile::TempDir> {
		let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-tmp");
		fs::create_dir_all(&dir)?;
		tempfile::tempdir_in(dir)
	}
	fn dir_bytes(dir: &Path) -> io::Result<u64> {
		let entries = match fs::read_dir(dir) {
			Ok(entries) => entries,
			Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
			Err(e) => return Err(e),
		};
		let mut total = 0;
		for entry in entries.flatten() {
			let m = entry.metadata()?;
			if m.is_dir() {
				total += dir_bytes(&entry.path())?;
			} else {
				total += m.len();
			}
		}
		Ok(total)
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
		// Keep the background evictor idle until the explicit eviction below.
		let mut c = DiskBlockCache::new(root.path(), 1 << 20);
		c.put("a", KEY, b"old!")?;
		File::options()
			.write(true)
			.open(c.block("a", KEY)?)?
			.set_modified(SystemTime::now() - Duration::from_secs(60))?;
		c.put("a", "chunks/b", b"new!")?;
		c.put("a", "chunks/c", b"last")?;
		c.max_bytes = 10;
		c.evict("a")?;
		assert!(c.get("a", KEY, 0, -1)?.is_none());
		for k in ["chunks/b", "chunks/c"] {
			assert_eq!(c.get("a", k, 0, -1)?.unwrap().len(), 4);
		}
		Ok(())
	}
	#[test]
	fn eviction_skips_busy_scope_and_cleans_stale_files() -> io::Result<()> {
		let root = tempdir()?;
		// Keep the background evictor idle until the explicit eviction below.
		let mut c = DiskBlockCache::new(root.path(), 1 << 20);
		c.put("a", KEY, b"one")?;
		let dir = c.scope_dir("a");
		let stale = dir.join("tmp/stale.tmp");
		File::create(&stale)?.set_modified(SystemTime::now() - Duration::from_secs(600))?;
		let lock = File::options()
			.create(true)
			.truncate(false)
			.write(true)
			.open(dir.join("evict.lock"))?;
		lock.lock()?;
		c.put("a", "chunks/b", b"two")?;
		c.evict("a")?;
		assert!(stale.exists());
		drop(lock);
		c.put("a", "chunks/c", b"new")?;
		c.max_bytes = 10;
		c.evict("a")?;
		assert!(!stale.exists());
		Ok(())
	}
	#[test]
	fn background_eviction_runs_asynchronously() -> io::Result<()> {
		let root = tempdir()?;
		let c = DiskBlockCache::new(root.path(), 8);
		for i in 0..5 {
			c.put("a", &format!("chunks/{i}"), b"data")?;
		}
		let blocks = c.scope_dir("a").join("blocks");
		let deadline = Instant::now() + Duration::from_secs(2);
		loop {
			let total = dir_bytes(&blocks)?;
			if total <= 8 {
				break;
			}
			assert!(
				Instant::now() < deadline,
				"background eviction did not reduce cache: {total}"
			);
			std::thread::sleep(Duration::from_millis(10));
		}
		assert!(dir_bytes(&blocks)? <= 8);
		drop(c);
		Ok(())
	}
	#[test]
	fn sampled_eviction_handles_many_shards() -> io::Result<()> {
		let root = tempdir()?;
		let c = DiskBlockCache::new(root.path(), 64);
		let dir = c.scope_dir("a");
		fs::create_dir_all(&dir)?;
		let lock = File::options()
			.create(true)
			.truncate(false)
			.write(true)
			.open(dir.join("evict.lock"))?;
		lock.lock()?;
		for i in 0..200 {
			let key = format!("chunks/sample-{i}");
			c.put("a", &key, &[i as u8; 8])?;
		}
		let blocks = dir.join("blocks");
		let shards = fs::read_dir(&blocks)?
			.flatten()
			.filter(|e| e.file_type().is_ok_and(|f| f.is_dir()))
			.count();
		assert!(shards > 32, "expected many shards, got {shards}");
		let before = dir_bytes(&blocks)?;
		assert!(before > 64);
		drop(lock);
		for _ in 0..16 {
			c.evict("a")?;
		}
		let deadline = Instant::now() + Duration::from_secs(2);
		let after = loop {
			let after = dir_bytes(&blocks)?;
			if after < before {
				break after;
			}
			assert!(
				Instant::now() < deadline,
				"sampled eviction removed nothing: {before} -> {after}"
			);
			c.evict("a")?;
			std::thread::sleep(Duration::from_millis(10));
		};
		assert!(after < before);
		c.put("a", "chunks/final", b"ok")?;
		assert_eq!(c.get("a", "chunks/final", 0, -1)?.unwrap(), b"ok");
		drop(c);
		Ok(())
	}
	#[test]
	fn put_recovers_after_deleted_directories() -> io::Result<()> {
		let root = tempdir()?;
		let c = DiskBlockCache::new(root.path(), 1 << 20);
		c.put("a", KEY, b"before")?;
		let dir = c.scope_dir("a");
		fs::remove_dir_all(dir.join("tmp"))?;
		fs::remove_dir_all(dir.join("blocks"))?;
		c.put("a", KEY, b"after")?;
		assert_eq!(c.get("a", KEY, 0, -1)?.unwrap(), b"after");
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
