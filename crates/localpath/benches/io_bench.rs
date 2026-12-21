#![allow(clippy::print_stdout)]

#[path = "../src/guest.rs"]
mod guest;
use api::{Context, Extent, Fuse};
use boxfs_localpath::PassthroughFs;
use guest::Guest;
use std::{fs, path::Path, time::Instant};

const CASES: &[(&str, bool, usize)] = &[
	("write_32m_scattered", false, 8192),
	("read_32m_scattered", true, 8192),
	("write_32m_contiguous", false, 4096),
	("read_32m_contiguous", true, 4096),
	("pwrite_4096x1k", false, 1024),
];

fn bench(name: &str, read: bool, stride: usize) {
	let (requests, pages, len) = if stride == 1024 {
		(4096, 1, 1024)
	} else {
		(32, 256, 4096)
	};
	let size = pages * len;
	let mut guest = Guest::new(
		pages * stride,
		(0..pages)
			.map(|i| Extent {
				offset: (i * stride) as u64,
				len,
			})
			.collect(),
	);
	let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
		.join(format!("../../target/io-bench-{}", std::process::id()));
	fs::create_dir(&dir).unwrap();
	let path = dir.join("data");
	if read {
		fs::write(&path, vec![1; requests * size]).unwrap();
	} else {
		fs::File::create(&path).unwrap();
	}
	let mut options = fs::OpenOptions::new();
	#[cfg(windows)]
	{
		use std::os::windows::fs::OpenOptionsExt;
		options.custom_flags(0x02000000); // FILE_FLAG_BACKUP_SEMANTICS
	}
	let fs = PassthroughFs::new(options.read(true).open(&dir).unwrap(), false).unwrap();
	let ctx = Context::default();
	completion::block_on(async {
		let ino = fs.lookup(&ctx, 1, c"data").await.unwrap().inode;
		let (fh, _) = fs.open(&ctx, ino, 2, 0).await.unwrap();
		// Warm up once, then time seven full passes. Each write starts at EOF 0.
		let mut samples = Vec::new();
		for round in 0..8 {
			if !read {
				fs::File::create(&path).unwrap();
			}
			let start = Instant::now();
			for i in 0..requests {
				let offset = (i * size) as u64;
				let n = if read {
					fs.read(&ctx, ino, fh, &mut guest, size as u32, offset)
						.await
				} else {
					fs.write(&ctx, ino, fh, &mut guest, size as u32, offset, 0)
						.await
				}
				.unwrap();
				assert_eq!(n, size);
			}
			if round != 0 {
				samples.push(start.elapsed());
			}
		}
		if read {
			assert_eq!(guest.bytes()[0], 1);
		}
		samples.sort_unstable();
		println!("{name}: median {:.6} ms", samples[3].as_secs_f64() * 1000.);
	})
	.unwrap();
	drop(fs);
	fs::remove_dir_all(dir).unwrap();
}
fn main() {
	let mut args = std::env::args().skip(1);
	let (mut list, mut exact) = (false, false);
	let mut filters = Vec::new();
	while let Some(arg) = args.next() {
		match arg.as_str() {
			"--list" => list = true,
			"--exact" => exact = true,
			"--ignored" => return,
			"--format" => drop(args.next()),
			_ if arg.starts_with('-') => (),
			_ => filters.push(arg),
		}
	}
	for &(name, read, stride) in CASES {
		if filters.is_empty()
			|| filters
				.iter()
				.any(|f| if exact { name == f } else { name.contains(f) })
		{
			if list {
				println!("{name}: benchmark");
			} else {
				bench(name, read, stride);
			}
		}
	}
}
