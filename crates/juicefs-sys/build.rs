//! Links the Go c-archive released for this exact sys crate version.
//!
//! The archive is looked for in three places, the first one that has it winning:
//! `target/juicefs-sys`, where `task juicefs` installs it; `JUICEFS_SYS_CACHE`,
//! for anyone who keeps one; and `OUT_DIR`, where a download from release
//! `juicefs-sys-v{version}` lands, checked against `SHA256SUMS`.

use std::env;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use sha2::{Digest, Sha256};

const BASE_URL: &str = "https://github.com/xhebox/filesystem-rs/releases/download";
const MAX_DOWNLOAD_ATTEMPTS: usize = 3;
const RETRY_BASE_DELAY: Duration = Duration::from_secs(1);

fn main() {
	println!("cargo:rerun-if-env-changed=JUICEFS_SYS_CACHE");

	let target_os = env::var("CARGO_CFG_TARGET_OS").expect("cargo sets CARGO_CFG_TARGET_OS");
	let target_arch = env::var("CARGO_CFG_TARGET_ARCH").expect("cargo sets CARGO_CFG_TARGET_ARCH");
	let version = env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
	let lib = format!("juicefs-{target_os}-{target_arch}");
	let name = format!("lib{lib}.a");
	let out = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"))
		.join(format!("v{version}"))
		.join(&name);

	let manifest =
		PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
	let local = manifest.join("../../target/juicefs-sys").join(&name);
	println!("cargo:rerun-if-changed={}", local.display());

	let cached = env::var_os("JUICEFS_SYS_CACHE")
		.filter(|dir| !dir.is_empty())
		.map(|dir| PathBuf::from(dir).join(format!("v{version}")).join(&name));
	let archive = [Some(local), cached]
		.into_iter()
		.flatten()
		.chain([out.clone()])
		.find(|file| file.is_file())
		.or_else(|| match fetch(&version, &name, &out) {
			Ok(()) => Some(out),
			Err(reason) => {
				println!(
					"cargo:warning=boxfs-juicefs-sys: {reason}; `task juicefs` builds it, and linking needs it"
				);
				None
			}
		});
	link(archive.as_deref(), &lib);
}

fn fetch(version: &str, name: &str, archive: &Path) -> Result<(), String> {
	let directory = format!("{BASE_URL}/juicefs-sys-v{version}");
	let zst = format!("{name}.zst");
	let sums_url = format!("{directory}/SHA256SUMS");
	let sums = retry(|| {
		get(&sums_url)?
			.read_to_string()
			.map_err(|error| classify_ureq(&sums_url, &error))
	})?;
	let expected = expected_digest(&sums, &zst)
		.ok_or_else(|| format!("{directory}/SHA256SUMS has no line for {zst}"))?;

	let parent = archive.parent().expect("the archive has a parent");
	fs::create_dir_all(parent)
		.map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
	let compressed = parent.join(format!(".{zst}.part"));
	let part = parent.join(format!(".{name}.part"));
	let archive_url = format!("{directory}/{zst}");
	let checked = retry(|| download_once(&archive_url, &compressed, &expected))
		.and_then(|()| unpack(&compressed, &part));
	drop(fs::remove_file(&compressed));
	if let Err(reason) = checked {
		drop(fs::remove_file(&part));
		return Err(reason);
	}

	fs::rename(&part, archive)
		.map_err(|error| format!("cannot move {} into place: {error}", part.display()))
}

enum FetchError {
	Retryable(String),
	Fatal(String),
}

fn classify_ureq(url: &str, error: &ureq::Error) -> FetchError {
	let message = format!("cannot download {url} ({error})");
	match error {
		ureq::Error::StatusCode(code) if !matches!(code, 408 | 429 | 500..=599) => {
			FetchError::Fatal(message)
		}
		_ => FetchError::Retryable(message),
	}
}

fn retry<T>(mut op: impl FnMut() -> Result<T, FetchError>) -> Result<T, String> {
	for attempt in 1..=MAX_DOWNLOAD_ATTEMPTS {
		match op() {
			Ok(value) => return Ok(value),
			Err(FetchError::Fatal(reason)) => return Err(reason),
			Err(FetchError::Retryable(reason)) if attempt == MAX_DOWNLOAD_ATTEMPTS => {
				return Err(reason);
			}
			Err(FetchError::Retryable(_)) => {
				let factor = 1_u32 << (attempt - 1);
				thread::sleep(RETRY_BASE_DELAY * factor);
			}
		}
	}
	unreachable!("MAX_DOWNLOAD_ATTEMPTS is non-zero")
}

fn expected_digest(sums: &str, file: &str) -> Option<String> {
	sums.lines().find_map(|line| {
		let mut fields = line.split_whitespace();
		let digest = fields.next()?;
		let name = fields.next()?;
		(name.trim_start_matches('*') == file).then(|| digest.to_string())
	})
}

fn get(url: &str) -> Result<ureq::Body, FetchError> {
	let config = ureq::Agent::config_builder()
		.timeout_connect(Some(Duration::from_secs(30)))
		.timeout_recv_response(Some(Duration::from_secs(30)))
		.timeout_global(Some(Duration::from_secs(180)))
		.build();
	let response = ureq::Agent::new_with_config(config)
		.get(url)
		.call()
		.map_err(|error| classify_ureq(url, &error))?;
	Ok(response.into_body())
}

fn download_once(url: &str, file: &Path, expected: &str) -> Result<(), FetchError> {
	let mut body = get(url)?.into_reader();
	let out = File::create(file).map_err(|error| FetchError::Fatal(error.to_string()))?;
	let mut hashing = Hashing {
		file: BufWriter::new(out),
		hasher: Sha256::new(),
	};
	io::copy(&mut body, &mut hashing)
		.map_err(|error| FetchError::Retryable(format!("cannot download {url} ({error})")))?;
	hashing
		.flush()
		.map_err(|error| FetchError::Fatal(error.to_string()))?;
	let actual: String = hashing
		.hasher
		.finalize()
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect();
	if actual == expected {
		return Ok(());
	}
	Err(FetchError::Fatal(format!(
		"{url} hashes to {actual}, not {expected}"
	)))
}

fn unpack(compressed: &Path, part: &Path) -> Result<(), String> {
	let input = File::open(compressed).map_err(|error| error.to_string())?;
	let mut decoder = ruzstd::decoding::StreamingDecoder::new(BufReader::new(input))
		.map_err(|error| format!("not one zstd frame: {error}"))?;
	let file = File::create(part).map_err(|error| error.to_string())?;
	let mut out = BufWriter::new(file);
	io::copy(&mut decoder, &mut out).map_err(|error| error.to_string())?;
	out.flush().map_err(|error| error.to_string())
}

struct Hashing<W> {
	file: W,
	hasher: Sha256,
}

impl<W: Write> Write for Hashing<W> {
	fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
		let written = self.file.write(buf)?;
		self.hasher.update(&buf[..written]);
		Ok(written)
	}

	fn flush(&mut self) -> io::Result<()> {
		self.file.flush()
	}
}

fn link(archive: Option<&Path>, lib: &str) {
	if let Some(archive) = archive {
		println!("cargo:rerun-if-changed={}", archive.display());
		let dir = archive.parent().expect("the archive has a parent");
		println!("cargo:rustc-link-search=native={}", dir.display());
	}
	let os = env::var("CARGO_CFG_TARGET_OS").expect("cargo sets CARGO_CFG_TARGET_OS");
	if os == "windows" {
		println!("cargo:rustc-link-lib=static:+verbatim=lib{lib}.a");
	} else {
		println!("cargo:rustc-link-lib=static={lib}");
	}
	let system: &[&str] = match os.as_str() {
		"linux" if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("musl") => &[],
		"linux" => &["pthread", "dl", "m"],
		"android" => &["dl", "m"],
		"macos" => &["framework=Security", "framework=CoreFoundation"],
		"windows" => &[
			"advapi32",
			"legacy_stdio_definitions",
			"ntdll",
			"userenv",
			"ws2_32",
		],
		_ => &[],
	};
	for lib in system {
		println!("cargo:rustc-link-lib={lib}");
	}
	if os == "windows" {
		println!("cargo:rustc-link-arg=/ignore:4078");
	}
}
