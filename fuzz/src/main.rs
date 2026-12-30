//! Bounded proptest-driven fuzz driver for LingoPack's archive extraction boundary.
//!
//! Run from the repository root:
//!   cargo run --release --manifest-path fuzz/Cargo.toml -- --cases 4096

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use flate2::write::GzEncoder;
use flate2::Compression;
use lingopack_security::{extract_tar, extract_tar_gz, ExtractionLimits};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed, TestRunner};

fn limits() -> ExtractionLimits {
    ExtractionLimits {
        max_entries: 64,
        max_total_bytes: 16 * 1024,
        max_file_bytes: 16 * 1024,
        max_path_length: 256,
        max_symlink_target_bytes: 256,
        max_stream_bytes: 64 * 1024,
    }
}

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

#[derive(Debug, PartialEq, Eq)]
enum Node {
    Dir,
    File(Vec<u8>),
    UnreadableFile,
    Link(PathBuf),
}

fn tree(root: &Path) -> BTreeMap<String, Node> {
    fn walk(root: &Path, current: &Path, out: &mut BTreeMap<String, Node>) {
        let mut entries: Vec<_> = fs::read_dir(current)
            .unwrap()
            .map(|entry| entry.unwrap())
            .collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let metadata = fs::symlink_metadata(&path).unwrap();
            if metadata.file_type().is_symlink() {
                out.insert(rel, Node::Link(fs::read_link(&path).unwrap()));
            } else if metadata.is_dir() {
                out.insert(rel.clone(), Node::Dir);
                walk(root, &path, out);
            } else {
                match fs::read(&path) {
                    Ok(data) => out.insert(rel, Node::File(data)),
                    Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                        out.insert(rel, Node::UnreadableFile)
                    }
                    Err(error) => panic!("cannot read {}: {error}", path.display()),
                };
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// Every input must either fail without changing the destination (except for
/// the pre-existing destination directory) or leave only confined output.
fn assert_contained(bytes: &[u8], compressed: bool) {
    let outer = tempfile::tempdir().unwrap();
    let dest = outer.path().join("dest");
    fs::create_dir(&dest).unwrap();
    fs::write(outer.path().join("canary"), b"canary").unwrap();
    let before = tree(outer.path());
    let result = if compressed {
        let archive_dir = tempfile::tempdir().unwrap();
        let archive = archive_dir.path().join("input.tar.gz");
        fs::write(&archive, gzip(bytes)).unwrap();
        extract_tar_gz(&archive, &dest, &limits())
    } else {
        extract_tar(bytes, &dest, &limits())
    };
    let after = tree(outer.path());
    assert_eq!(
        after.get("canary"),
        before.get("canary"),
        "extraction modified a file outside the destination"
    );
    for key in after.keys() {
        assert!(
            key == "canary" || key == "dest" || key.starts_with("dest/"),
            "extraction created a path outside the destination: {key}"
        );
    }
    if result.is_err() {
        assert_eq!(
            after, before,
            "rejected archive left partial or untrusted output"
        );
    } else {
        let canonical_dest = fs::canonicalize(&dest).unwrap();
        for (key, node) in tree(&dest) {
            if let Node::Link(_) = node {
                // Internal cross-stage links may legitimately dangle, matching
                // cache restore semantics. Any resolvable target must be inside.
                if let Ok(resolved) = fs::canonicalize(canonical_dest.join(&key)) {
                    assert!(
                        resolved.starts_with(&canonical_dest),
                        "extraction left a symlink resolving outside: {key}"
                    );
                }
            }
        }
    }
}

fn archive_bytes(build: impl FnOnce(&mut tar::Builder<Vec<u8>>)) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    build(&mut builder);
    builder.into_inner().unwrap()
}

fn append_file(builder: &mut tar::Builder<Vec<u8>>, name: &str, data: &[u8], mode: u32) {
    let mut h = tar::Header::new_gnu();
    h.set_size(data.len() as u64);
    h.set_mode(mode);
    h.set_entry_type(tar::EntryType::Regular);
    builder.append_data(&mut h, name, data).unwrap();
}

const COMPONENTS: &[&str] = &[
    "a",
    "A",
    "b",
    "B",
    "c",
    "x.",
    "x ",
    ".",
    "..",
    "...",
    ".git",
    ".GIT",
    "nul",
    "CON",
    "café",
    "cafe\u{301}",
    "",
    "sub",
    "deep",
];
const KINDS: &[&str] = &[
    "file", "dir", "symlink", "hardlink", "fifo", "char", "block",
];
const TARGETS: &[&str] = &[
    "../x", "a", "sub/../a", "/abs", "", "a/b", "C:/x", "..\\x", "café", "a\u{301}",
];

fn append_structured(
    builder: &mut tar::Builder<Vec<u8>>,
    name: &str,
    kind: &str,
    data: &[u8],
    target: &str,
    mode: u32,
) {
    let entry_type = match kind {
        "file" => tar::EntryType::Regular,
        "dir" => tar::EntryType::Directory,
        "symlink" => tar::EntryType::Symlink,
        "hardlink" => tar::EntryType::Link,
        "fifo" => tar::EntryType::Fifo,
        "char" => tar::EntryType::Char,
        _ => tar::EntryType::Block,
    };
    let mut h = tar::Header::new_gnu();
    h.set_mode(mode);
    h.set_entry_type(entry_type);
    h.set_size(if entry_type.is_file() {
        data.len() as u64
    } else {
        0
    });
    {
        let gnu = h.as_gnu_mut().expect("gnu header");
        gnu.name.fill(0);
        gnu.name[..name.len()].copy_from_slice(name.as_bytes());
    }
    if entry_type.is_symlink() || entry_type.is_hard_link() {
        let _ = h.set_link_name(target);
    }
    h.set_cksum();
    let body: &[u8] = if entry_type.is_file() { data } else { &[] };
    builder.append(&h, body).unwrap();
}

fn structured_archive(entries: &[(String, &str, &str, Vec<u8>, u32)]) -> Vec<u8> {
    archive_bytes(|builder| {
        for (name, kind, target, data, mode) in entries {
            if name.is_empty() || name.len() >= 100 || name.contains('\0') {
                continue;
            }
            append_structured(builder, name, kind, data, target, *mode);
        }
    })
}

fn parse_args() -> Result<(u32, Option<u64>), String> {
    let mut cases = 1024u32;
    let mut seed = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--cases" => {
                let value = args.next().ok_or("--cases needs a value")?;
                cases = value
                    .parse()
                    .map_err(|_| "--cases must be a positive integer")?;
                if cases == 0 {
                    return Err("--cases must be positive".into());
                }
            }
            "--seed" => {
                let value = args.next().ok_or("--seed needs a value")?;
                seed = Some(value.parse().map_err(|_| "--seed must be a u64")?);
            }
            "--help" | "-h" => {
                println!("usage: lingopack-archive-fuzz [--cases N] [--seed N]");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok((cases, seed))
}

fn main() {
    let (cases, seed) = match parse_args() {
        Ok(values) => values,
        Err(message) => {
            eprintln!("error: {message}");
            std::process::exit(2);
        }
    };
    let mut config = Config::default();
    config.cases = cases;
    config.failure_persistence = None;
    if let Some(seed) = seed {
        config.rng_seed = RngSeed::Fixed(seed);
    }
    let mut runner = TestRunner::new(config);

    eprintln!("fuzzing tar/gzip extraction: {cases} cases");

    let arbitrary = prop::collection::vec(any::<u8>(), 0..8192);
    if let Err(error) = runner.run(&arbitrary, |bytes| {
        assert_contained(&bytes, false);
        assert_contained(&bytes, true);
        Ok(())
    }) {
        eprintln!("arbitrary-bytes target failed: {error}");
        std::process::exit(1);
    }

    let structured = prop::collection::vec(
        (
            prop::collection::vec(prop::sample::select(COMPONENTS), 1..5)
                .prop_map(|parts| parts.join("/")),
            prop::sample::select(KINDS),
            prop::sample::select(TARGETS),
            prop::collection::vec(any::<u8>(), 0..32),
            0u32..=0o7777u32,
        ),
        0..16,
    );
    if let Err(error) = runner.run(&structured, |entries| {
        let bytes = structured_archive(&entries);
        assert_contained(&bytes, false);
        assert_contained(&bytes, true);
        Ok(())
    }) {
        eprintln!("structured-tar target failed: {error}");
        std::process::exit(1);
    }

    let mutated = (
        prop::collection::vec(
            (
                "[a-z][a-z0-9_]{0,8}",
                prop::collection::vec(any::<u8>(), 0..128),
            ),
            1..8,
        ),
        prop::collection::vec((any::<u16>(), any::<u8>()), 0..8),
        0u8..=100u8,
    );
    if let Err(error) = runner.run(&mutated, |(files, mutations, cut)| {
        let base = archive_bytes(|builder| {
            for (index, (name, data)) in files.iter().enumerate() {
                append_file(builder, &format!("dir{index}/{name}"), data, 0o644);
            }
        });
        let mut bytes = base;
        for (position, value) in mutations {
            if bytes.is_empty() {
                break;
            }
            let index = (position as usize * bytes.len()) / 65_536;
            let index = index.min(bytes.len() - 1);
            bytes[index] ^= value;
        }
        if cut < 100 {
            let keep = bytes.len() * cut as usize / 100;
            bytes.truncate(keep);
        }
        assert_contained(&bytes, false);
        Ok(())
    }) {
        eprintln!("mutated-tar target failed: {error}");
        std::process::exit(1);
    }

    let roundtrip = prop::collection::vec(
        (
            "[a-z][a-z0-9_]{0,8}",
            prop::collection::vec(any::<u8>(), 0..256),
        ),
        1..6,
    );
    if let Err(error) = runner.run(&roundtrip, |files| {
        let bytes = archive_bytes(|builder| {
            for (index, (name, data)) in files.iter().enumerate() {
                append_file(builder, &format!("dir{index}/{name}"), data, 0o644);
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let report = extract_tar(&bytes[..], dir.path(), &limits())
            .expect("generated safe archive must extract");
        assert_eq!(report.regular_files, files.len());
        for (index, (name, data)) in files.iter().enumerate() {
            assert_eq!(
                fs::read(dir.path().join(format!("dir{index}/{name}"))).unwrap(),
                *data
            );
        }
        Ok(())
    }) {
        eprintln!("roundtrip target failed: {error}");
        std::process::exit(1);
    }

    eprintln!("all archive fuzz targets passed ({cases} cases each)");
}
