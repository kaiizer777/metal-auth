//! Compile pending `.changeset` entries into a new `CHANGELOG.md`
//! section and delete the entries consumed.
//!
//! ```text
//! rustc --edition 2024 scripts/release.rs -o /tmp/release
//! /tmp/release v0.4.0
//! ```
//! Run from the repository root or any directory inside it. The
//! dated section is inserted after the `## [Unreleased]` block and
//! before the first dated `## [` section, when one exists.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CHANGELOG_NAME: &str = "CHANGELOG.md";
const UNRELEASED_PREFIX: &str = "## [Unreleased]";

struct Bucket {
    dir: &'static str,
    heading: &'static str,
}

// Order here is also the order of the generated subsections.
const BUCKETS: [Bucket; 3] = [
    Bucket {
        dir: "major",
        heading: "Breaking Changes",
    },
    Bucket {
        dir: "minor",
        heading: "Added",
    },
    Bucket {
        dir: "patch",
        heading: "Fixed",
    },
];

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();

    if let Err(err) = run_main(&args) {
        eprintln!("release: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn run_main(args: &[String]) -> Result<(), String> {
    let root = repo_root()?;
    let today = today_utc();
    run(args, &root, &today)?;
    Ok(())
}

fn run(args: &[String], root: &Path, today: &str) -> Result<(), String> {
    if args.len() != 1 {
        return Err("usage: release vX.Y.Z".to_string());
    }
    let version = &args[0];
    if !valid_version(version) {
        return Err(format!(
            "invalid version {version:?}: expected vX.Y.Z \
             with no leading zeros, pre-release, or build metadata"
        ));
    }

    let (entries, sources) = collect_entries(root)?;
    if sources.is_empty() {
        let dir = root.join(".changeset");
        return Err(format!(
            "no changeset entries found under {}",
            dir.display()
        ));
    }

    let changelog_path = root.join(CHANGELOG_NAME);
    let doc_bytes =
        fs::read(&changelog_path).map_err(|e| format!("read {}: {e}", changelog_path.display()))?;
    let doc = String::from_utf8(doc_bytes)
        .map_err(|_| format!("read {}: not valid UTF-8", changelog_path.display()))?;

    let section = build_section(version, today, &entries);
    let updated = insert_section(&doc, version, &section)
        .map_err(|e| format!("{}: {e}", changelog_path.display()))?;

    write_file_atomic(&changelog_path, updated.as_bytes())
        .map_err(|e| format!("write {}: {e}", changelog_path.display()))?;

    let cleanup = remove_entries(root, &sources);

    println!(
        "Added {version} section to {CHANGELOG_NAME} \
         from {} changeset entr{}.",
        sources.len(),
        if sources.len() == 1 { "y" } else { "ies" }
    );

    if let Err(e) = cleanup {
        return Err(format!(
            "changelog updated but changeset cleanup failed: {e}"
        ));
    }
    Ok(())
}

fn valid_version(version: &str) -> bool {
    let Some(rest) = version.strip_prefix('v') else {
        return false;
    };
    let parts: Vec<&str> = rest.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    parts.iter().all(|part| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'))
    })
}

fn repo_root() -> Result<PathBuf, String> {
    let cwd = env::current_dir().map_err(|e| format!("current directory: {e}"))?;
    find_up(&cwd).ok_or_else(|| {
        format!(
            "cannot find repository root: no {CHANGELOG_NAME} \
             in {} or its parents",
            cwd.display()
        )
    })
}

fn find_up(dir: &Path) -> Option<PathBuf> {
    let mut current = Some(dir);
    while let Some(d) = current {
        let candidate = d.join(CHANGELOG_NAME);
        if fs::metadata(&candidate).is_ok_and(|m| m.is_file()) {
            return Some(d.to_path_buf());
        }
        current = d.parent();
    }
    None
}

// UTC: std exposes no local-time offset.
fn today_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    civil_from_epoch_secs(secs)
}

// Howard Hinnant's civil-from-days algorithm; days since 1970-01-01.
fn civil_from_epoch_secs(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}")
}

fn reject_symlink(path: &Path) -> Result<fs::Metadata, String> {
    let md = fs::symlink_metadata(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    if md.file_type().is_symlink() {
        return Err(format!(
            "{}: symlinks are not allowed in changeset entries",
            path.display()
        ));
    }
    Ok(md)
}

// Returns per-bucket entry texts (in BUCKETS order) plus the
// bucket-relative source paths to delete once the changelog is
// written. Symlinked directories and entries are rejected so a
// link cannot pull content from outside `.changeset`.
fn collect_entries(root: &Path) -> Result<([Vec<String>; 3], Vec<String>), String> {
    let changeset_dir = root.join(".changeset");
    let mut entries: [Vec<String>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut sources = Vec::new();

    match fs::symlink_metadata(&changeset_dir) {
        Ok(md) if md.file_type().is_symlink() => {
            return Err(format!(
                "{}: symlinks are not allowed in changeset entries",
                changeset_dir.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((entries, sources));
        }
        Err(e) => {
            return Err(format!("open {}: {e}", changeset_dir.display()));
        }
    }

    for (idx, bucket) in BUCKETS.iter().enumerate() {
        let dir = changeset_dir.join(bucket.dir);
        match fs::symlink_metadata(&dir) {
            Ok(md) if md.file_type().is_symlink() => {
                return Err(format!(
                    "{}: symlinks are not allowed in changeset entries",
                    dir.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                continue;
            }
            Err(e) => {
                return Err(format!("read {}: {e}", dir.display()));
            }
        }

        let mut names: Vec<String> = Vec::new();
        let read_dir = fs::read_dir(&dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
        for entry in read_dir {
            let entry = entry.map_err(|e| format!("read {}: {e}", dir.display()))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            names.push(name);
        }
        names.sort();

        for name in names {
            if !name.ends_with(".md") || name == "README.md" {
                continue;
            }
            let path = dir.join(&name);
            let md = reject_symlink(&path)?;
            if md.is_dir() {
                continue;
            }
            let raw = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let text = String::from_utf8(raw).map_err(|_| {
                format!(
                    "{}: not valid UTF-8 \
                     (save the entry as UTF-8)",
                    path.display()
                )
            })?;
            let text = text
                .trim()
                .trim_start_matches('\u{feff}')
                .trim()
                .to_string();
            if text.is_empty() {
                continue;
            }
            let first_line = text.lines().next().unwrap_or_default();
            if first_line.trim() == "---" {
                return Err(format!(
                    "{}: starts with YAML frontmatter (---); \
                     changeset entries must be description only, \
                     remove the frontmatter block",
                    path.display()
                ));
            }
            entries[idx].push(text);
            sources.push(format!("{}/{name}", bucket.dir));
        }
    }

    Ok((entries, sources))
}

fn remove_entries(root: &Path, sources: &[String]) -> Result<(), String> {
    let changeset_dir = root.join(".changeset");
    let mut errors = Vec::new();
    for rel in sources {
        let path = changeset_dir.join(rel);
        match fs::symlink_metadata(&path) {
            Ok(md) if md.file_type().is_symlink() => {
                errors.push(format!(
                    "{}: symlinks are not allowed in \
                     changeset entries",
                    path.display()
                ));
                continue;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                continue;
            }
            Err(e) => {
                errors.push(format!("open {}: {e}", path.display()));
                continue;
            }
        }
        if let Err(e) = fs::remove_file(&path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                errors.push(format!("delete {}: {e}", path.display()));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn build_section(version: &str, date: &str, entries: &[Vec<String>; 3]) -> String {
    let mut blocks = vec![format!("## [{version}] - {date}")];
    for (idx, bucket) in BUCKETS.iter().enumerate() {
        let items = &entries[idx];
        if items.is_empty() {
            continue;
        }
        let mut lines = vec![format!("### {}", bucket.heading)];
        for item in items {
            lines.push(bullet(item));
        }
        blocks.push(lines.join("\n\n"));
    }
    blocks.join("\n\n")
}

// First line becomes the list item; the rest is indented as
// continuations of that item.
fn bullet(text: &str) -> String {
    let mut lines = text.trim().lines();
    let first = lines
        .next()
        .unwrap_or_default()
        .trim()
        .trim_start_matches("- ")
        .trim();
    let mut out = format!("- {first}");
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        out.push_str("\n  ");
        out.push_str(line);
    }
    out
}

fn trim_right(s: &str) -> &str {
    s.trim_end_matches(|c| matches!(c, ' ' | '\t' | '\n'))
}

// Insert the new section after the `[Unreleased]` block, before
// the first dated `## [` section. Without `[Unreleased]`, insert
// before the first `## [` section, or after the header when none
// exists. Refuses to duplicate an existing version.
fn insert_section(doc: &str, version: &str, section: &str) -> Result<String, String> {
    let normalized = doc.replace("\r\n", "\n");
    if normalized.trim().is_empty() {
        return Err("changelog is empty; expected a header or \
             version section"
            .to_string());
    }

    let version_prefix = format!("## [{version}]");
    let lines: Vec<&str> = normalized.split('\n').collect();
    if lines.iter().any(|l| l.starts_with(&version_prefix)) {
        return Err(format!("version {version} already exists"));
    }

    let unreleased = lines.iter().position(|l| l.starts_with(UNRELEASED_PREFIX));
    let insert_at = match unreleased {
        Some(u) => lines
            .iter()
            .enumerate()
            .skip(u + 1)
            .find(|(_, l)| l.starts_with("## [") && !l.starts_with(UNRELEASED_PREFIX))
            .map(|(i, _)| i),
        None => lines.iter().position(|l| l.starts_with("## [")),
    };

    match insert_at {
        Some(i) => {
            let head = trim_right(&lines[..i].join("\n")).to_string();
            let tail = lines[i..].join("\n");
            if head.is_empty() {
                Ok(format!("{section}\n\n{tail}"))
            } else {
                Ok(format!("{head}\n\n{section}\n\n{tail}"))
            }
        }
        None => {
            let head = trim_right(&normalized);
            Ok(format!("{head}\n\n{section}\n"))
        }
    }
}

// Write to a temp file in the target directory and rename it over
// the target, so a failed write cannot truncate the changelog.
fn write_file_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("no parent directory for {}", path.display()))?;
    let base = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| CHANGELOG_NAME.to_string());
    let mode = existing_mode(path);

    let attempt = |tmp: &Path| -> Result<(), std::io::Error> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        set_mode(tmp, mode)?;
        fs::rename(tmp, path)?;
        Ok(())
    };

    let mut last_err = String::new();
    for _ in 0..16 {
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_name = format!(".{base}.{}.{nanos}.{n}.tmp", std::process::id());
        let tmp = dir.join(&tmp_name);
        match attempt(&tmp) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    last_err = e.to_string();
                    continue;
                }
                return Err(e.to_string());
            }
        }
    }
    Err(last_err)
}

#[cfg(unix)]
fn existing_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o644)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn existing_mode(_path: &Path) -> u32 {
    0o644
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    const HEADER: &str = "# Changelog\n\nAll notable changes \
        to this project will be documented in this file.\n\n\
        The format is based on [Keep a Changelog]\
        (https://keepachangelog.com/en/1.1.0/),\nand this project \
        adheres to [Semantic Versioning]\
        (https://semver.org/spec/v2.0.0.html).\n";

    const SECTION: &str = "## [v0.4.0] - 2026-12-07\n\n### Added\n\n- New feature";

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = env::temp_dir().join(format!(
                "metal-release-test-{}-{n}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn join(&self, rel: &str) -> PathBuf {
            self.0.join(rel)
        }
        fn write(&self, rel: &str, data: &[u8]) {
            let path = self.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, data).unwrap();
        }
        fn read(&self, rel: &str) -> String {
            fs::read_to_string(self.join(rel)).unwrap()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    struct RestoreMode(PathBuf, u32);

    #[cfg(unix)]
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;

            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
        }
    }

    #[test]
    fn version_validation() {
        for v in ["v0.0.0", "v0.4.0", "v10.20.30"] {
            assert!(valid_version(v), "{v}");
        }
        for v in [
            "0.4.0",
            "v04.0.0",
            "v0.04.0",
            "v0.4.0-rc1",
            "v0.4.0+build",
            "v0.4",
            "v0.4.0.1",
            "v0..0",
            "v0.4.x",
            "V0.4.0",
            "",
            "v",
        ] {
            assert!(!valid_version(v), "{v}");
        }
    }

    #[test]
    fn civil_date_from_epoch() {
        assert_eq!(civil_from_epoch_secs(0), "1970-01-01");
        assert_eq!(civil_from_epoch_secs(1_796_601_600), "2026-12-07");
        assert_eq!(civil_from_epoch_secs(951_782_400), "2000-02-29");
        assert_eq!(civil_from_epoch_secs(1_709_164_800), "2024-02-29");
        assert_eq!(civil_from_epoch_secs(-86_400), "1969-12-31");
    }

    #[test]
    fn insert_section_cases() {
        // (doc, want) with version v0.4.0 and SECTION.
        let cases: Vec<(&str, String)> = vec![
            (HEADER, format!("{HEADER}\n{SECTION}\n")),
            (
                "# Changelog\n\n   \n\t\n",
                format!("# Changelog\n\n{SECTION}\n"),
            ),
            ("# Changelog", format!("# Changelog\n\n{SECTION}\n")),
            (
                "# Changelog\n\n## [v0.3.0] - 2026-12-01\n\n\
                 ### Fixed\n\n- Old fix\n",
                format!(
                    "# Changelog\n\n{SECTION}\n\n\
                     ## [v0.3.0] - 2026-12-01\n\n### Fixed\n\n\
                     - Old fix\n"
                ),
            ),
            (
                "## [v0.3.0] - 2026-12-01\n\n- Old fix\n",
                format!(
                    "{SECTION}\n\n## [v0.3.0] - 2026-12-01\n\n\
                     - Old fix\n"
                ),
            ),
            (
                "\n\n## [v0.3.0] - 2026-12-01\n\n- Old fix\n",
                format!(
                    "{SECTION}\n\n## [v0.3.0] - 2026-12-01\n\n\
                     - Old fix\n"
                ),
            ),
            (
                "# Changelog\r\n\r\nIntro line.\r\n",
                format!("# Changelog\n\nIntro line.\n\n{SECTION}\n"),
            ),
            (
                "# Changelog\r\n\r\n## [v0.3.0] - 2026-12-01\r\n\
                 \r\n- Old fix\r\n",
                format!(
                    "# Changelog\n\n{SECTION}\n\n\
                     ## [v0.3.0] - 2026-12-01\n\n- Old fix\n"
                ),
            ),
            (
                "# Changelog\n\n## [v0.4.0-rc1] - 2026-12-01\n\n\
                 - Pre-release\n",
                format!(
                    "# Changelog\n\n{SECTION}\n\n\
                     ## [v0.4.0-rc1] - 2026-12-01\n\n\
                     - Pre-release\n"
                ),
            ),
            // Unreleased block stays above the dated section.
            (
                "# Changelog\n\n## [Unreleased]\n\n### Changed\n\n\
                 - Pending work\n\n\
                 ## [v0.3.0] - 2026-12-01\n\n- Old fix\n",
                format!(
                    "# Changelog\n\n## [Unreleased]\n\n\
                     ### Changed\n\n- Pending work\n\n{SECTION}\n\n\
                     ## [v0.3.0] - 2026-12-01\n\n- Old fix\n"
                ),
            ),
            (
                "# Changelog\n\n## [Unreleased]\n\n- Pending\n",
                format!(
                    "# Changelog\n\n## [Unreleased]\n\n\
                     - Pending\n\n{SECTION}\n"
                ),
            ),
            (
                "# Changelog\n\n## [Unreleased]\n\n\
                 ## [v0.3.0] - 2026-12-01\n\n- Old fix\n",
                format!(
                    "# Changelog\n\n## [Unreleased]\n\n{SECTION}\n\n\
                     ## [v0.3.0] - 2026-12-01\n\n- Old fix\n"
                ),
            ),
        ];
        for (doc, want) in &cases {
            let got =
                insert_section(doc, "v0.4.0", SECTION).unwrap_or_else(|e| panic!("{e}: {doc:?}"));
            assert_eq!(got.as_str(), want.as_str(), "doc={doc:?}");
        }
    }

    #[test]
    fn insert_section_rejects() {
        for doc in [
            "# Changelog\n\n## [v0.4.0] - 2026-12-01\n\n\
             - Already released\n",
            "# Changelog\r\n\r\n## [v0.4.0]\r\n",
        ] {
            let err = insert_section(doc, "v0.4.0", SECTION).unwrap_err();
            assert!(err.contains("version v0.4.0 already exists"), "{err}");
        }
        for doc in ["", " \t\r\n  \n"] {
            let err = insert_section(doc, "v0.4.0", SECTION).unwrap_err();
            assert!(err.contains("changelog is empty"), "{err}");
        }
    }

    #[test]
    fn bullet_cases() {
        assert_eq!(bullet("Add session cleanup"), "- Add session cleanup");
        assert_eq!(bullet("  - Add session cleanup  "), "- Add session cleanup");
        assert_eq!(
            bullet("- First line\n\n  Second line\n   Third line  \n"),
            "- First line\n  Second line\n  Third line"
        );
    }

    #[test]
    fn build_section_cases() {
        let entries = [
            vec!["- Drop legacy field\nUse new field".to_string()],
            vec!["Add proxy resolver".to_string(), "Add token GC".to_string()],
            vec!["Fix token check".to_string()],
        ];
        assert_eq!(
            build_section("v0.4.0", "2026-12-07", &entries),
            "## [v0.4.0] - 2026-12-07\n\n\
             ### Breaking Changes\n\n- Drop legacy field\n  \
             Use new field\n\n\
             ### Added\n\n- Add proxy resolver\n\n\
             - Add token GC\n\n\
             ### Fixed\n\n- Fix token check"
        );
        let only_patch = [Vec::new(), Vec::new(), vec!["Fix edge case".to_string()]];
        assert_eq!(
            build_section("v0.4.1", "2026-12-07", &only_patch),
            "## [v0.4.1] - 2026-12-07\n\n### Fixed\n\n- Fix edge case"
        );
    }

    #[test]
    fn collect_missing_dir() {
        let root = TempDir::new();
        let (entries, sources) = collect_entries(&root.0).unwrap();
        assert!(sources.is_empty());
        assert!(entries.iter().all(|b| b.is_empty()));
    }

    #[test]
    fn collect_sorted_bom_and_ignores() {
        let root = TempDir::new();
        root.write(".changeset/README.md", b"docs");
        root.write(".changeset/major/.gitkeep", b"");
        root.write(".changeset/major/README.md", b"ignore");
        root.write(".changeset/major/empty.md", b"  \n\t ");
        root.write(".changeset/major/b-second.md", b"Second major");
        root.write(
            ".changeset/major/a-first.md",
            "\u{feff}  First major  \n".as_bytes(),
        );
        root.write(".changeset/patch/fix.md", b"Patch fix");
        root.write(".changeset/patch/readme.txt", b"ignore");
        fs::create_dir_all(root.join(".changeset/minor/nested.md")).unwrap();

        let (entries, sources) = collect_entries(&root.0).unwrap();
        assert_eq!(
            entries[0],
            vec!["First major".to_string(), "Second major".to_string()]
        );
        assert!(entries[1].is_empty());
        assert_eq!(entries[2], vec!["Patch fix".to_string()]);
        assert_eq!(
            sources,
            vec!["major/a-first.md", "major/b-second.md", "patch/fix.md"]
        );
    }

    #[test]
    fn collect_rejects_frontmatter() {
        for body in [
            "---\ntitle: x\n---\nFix the thing.",
            "\u{feff}---\ntitle: x\n---\nFix the thing.",
            "---\nFix the thing.",
        ] {
            let root = TempDir::new();
            root.write(".changeset/patch/frontmatter.md", body.as_bytes());
            let err = collect_entries(&root.0).unwrap_err();
            assert!(err.contains("frontmatter"), "{err}");
            assert!(err.contains("frontmatter.md"), "{err}");
        }
    }

    #[test]
    fn collect_accepts_delimiter_mid_body() {
        let root = TempDir::new();
        let body = "Fix the thing.\n---\nMore detail.";
        root.write(".changeset/patch/mid.md", body.as_bytes());
        let (entries, sources) = collect_entries(&root.0).unwrap();
        assert_eq!(entries[2], vec![body.to_string()]);
        assert_eq!(sources, vec!["patch/mid.md".to_string()]);
    }

    #[test]
    fn collect_rejects_invalid_utf8() {
        let root = TempDir::new();
        root.write(".changeset/patch/bad.md", &[0xff, 0xfe, 0x00]);
        let err = collect_entries(&root.0).unwrap_err();
        assert!(err.contains("not valid UTF-8"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn collect_rejects_symlink_entry() {
        let root = TempDir::new();
        root.write("outside.md", b"Outside content");
        root.write(".changeset/patch/.gitkeep", b"");
        std::os::unix::fs::symlink(
            root.join("outside.md"),
            root.join(".changeset/patch/link.md"),
        )
        .unwrap();
        let err = collect_entries(&root.0).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn collect_rejects_symlink_bucket() {
        let root = TempDir::new();
        root.write("bucket/fix.md", b"Fix");
        root.write(".changeset/README.md", b"docs");
        std::os::unix::fs::symlink(root.join("bucket"), root.join(".changeset/patch")).unwrap();
        let err = collect_entries(&root.0).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
    }

    #[test]
    fn run_two_releases_after_unreleased() {
        let root = TempDir::new();
        let initial = format!(
            "{HEADER}\n## [Unreleased]\n\n### Changed\n\n\
             - Pending work\n"
        );
        root.write(CHANGELOG_NAME, initial.as_bytes());
        root.write(".changeset/README.md", b"readme");
        root.write(".changeset/minor/.gitkeep", b"");
        root.write(".changeset/minor/feat.md", b"Add feature A");
        root.write(".changeset/patch/bug.md", b"Fix bug B");

        run(&["v0.4.0".to_string()], &root.0, "2026-12-07").unwrap();
        let want_first = format!(
            "{initial}\n## [v0.4.0] - 2026-12-07\n\n\
             ### Added\n\n- Add feature A\n\n\
             ### Fixed\n\n- Fix bug B\n"
        );
        assert_eq!(root.read(CHANGELOG_NAME), want_first);
        for rel in ["minor/feat.md", "patch/bug.md"] {
            assert!(!root.join(&format!(".changeset/{rel}")).exists(), "{rel}");
        }
        for rel in ["README.md", "minor/.gitkeep"] {
            assert!(root.join(&format!(".changeset/{rel}")).is_file(), "{rel}");
        }

        root.write(".changeset/major/break.md", b"Remove old API");
        run(&["v0.5.0".to_string()], &root.0, "2026-12-08").unwrap();
        let want_second = format!(
            "{HEADER}\n## [Unreleased]\n\n### Changed\n\n\
             - Pending work\n\n\
             ## [v0.5.0] - 2026-12-08\n\n\
             ### Breaking Changes\n\n- Remove old API\n\n\
             ## [v0.4.0] - 2026-12-07\n\n\
             ### Added\n\n- Add feature A\n\n\
             ### Fixed\n\n- Fix bug B\n"
        );
        assert_eq!(root.read(CHANGELOG_NAME), want_second);
    }

    #[test]
    fn run_rejects_bad_args_and_versions() {
        let root = TempDir::new();
        root.write(CHANGELOG_NAME, HEADER.as_bytes());
        let cases: Vec<(Vec<String>, &str)> = vec![
            (vec![], "usage:"),
            (vec!["v0.4.0".into(), "extra".into()], "usage:"),
            (vec!["0.4.0".into()], "invalid version"),
            (vec!["v04.0.0".into()], "invalid version"),
            (vec!["v0.4.0-rc1".into()], "invalid version"),
        ];
        for (args, want) in &cases {
            let err = run(args, &root.0, "2026-12-07").unwrap_err();
            assert!(err.contains(want), "{err}");
        }
        assert_eq!(root.read(CHANGELOG_NAME), HEADER);
    }

    #[test]
    fn run_no_entries_preserves_changelog() {
        let root = TempDir::new();
        root.write(CHANGELOG_NAME, HEADER.as_bytes());
        root.write(".changeset/patch/.gitkeep", b"");
        let err = run(&["v0.4.0".into()], &root.0, "2026-12-07").unwrap_err();
        assert!(err.contains("no changeset entries found"), "{err}");
        assert_eq!(root.read(CHANGELOG_NAME), HEADER);
    }

    #[test]
    fn run_frontmatter_preserves_state() {
        let root = TempDir::new();
        root.write(CHANGELOG_NAME, HEADER.as_bytes());
        root.write(
            ".changeset/patch/fix.md",
            b"---\ntitle: x\n---\nShould remain",
        );
        let err = run(&["v0.4.0".into()], &root.0, "2026-12-07").unwrap_err();
        assert!(err.contains("frontmatter"), "{err}");
        assert_eq!(root.read(CHANGELOG_NAME), HEADER);
        assert!(root.join(".changeset/patch/fix.md").is_file());
    }

    #[test]
    fn run_duplicate_preserves_state() {
        let root = TempDir::new();
        let existing = format!("{HEADER}\n## [v0.4.0] - 2026-12-01\n\n- Existing\n");
        root.write(CHANGELOG_NAME, existing.as_bytes());
        root.write(".changeset/patch/fix.md", b"Should remain");
        let err = run(&["v0.4.0".into()], &root.0, "2026-12-07").unwrap_err();
        assert!(err.contains("version v0.4.0 already exists"), "{err}");
        assert_eq!(root.read(CHANGELOG_NAME), existing);
        assert!(root.join(".changeset/patch/fix.md").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn run_cleanup_failure_after_write_preserves_entry() {
        use std::os::unix::fs::PermissionsExt;

        let root = TempDir::new();
        root.write(CHANGELOG_NAME, HEADER.as_bytes());
        root.write(".changeset/patch/fix.md", b"Fix the thing");
        let bucket = root.join(".changeset/patch");
        let original = fs::metadata(&bucket).unwrap().permissions().mode() & 0o777;
        // Drops before `root` (reverse declaration order), so the
        // fixture stays removable even if an assertion panics.
        let _restore = RestoreMode(bucket.clone(), original);
        fs::set_permissions(&bucket, fs::Permissions::from_mode(0o500)).unwrap();

        // Root/CAP_DAC_OVERRIDE ignores directory write bits, so
        // deletion would succeed and this test would prove
        // nothing. Probe the bit instead of assuming a uid.
        let probe = bucket.join(".release-test-probe");
        if fs::write(&probe, b"probe").is_ok() {
            let _ = fs::remove_file(&probe);
            eprintln!(
                "skipping cleanup-failure test: {bucket:?} still \
                 writable at 0o500 (running as root?)"
            );
            return;
        }

        let err = run(&["v0.4.0".into()], &root.0, "2026-12-07").unwrap_err();
        assert!(
            err.contains("changelog updated but changeset cleanup failed"),
            "{err}"
        );
        assert_eq!(
            root.read(CHANGELOG_NAME),
            format!(
                "{HEADER}\n## [v0.4.0] - 2026-12-07\n\n\
                 ### Fixed\n\n- Fix the thing\n"
            )
        );
        let entry = root.join(".changeset/patch/fix.md");
        assert!(entry.is_file(), "entry retained after cleanup failure");
        assert_eq!(fs::read_to_string(&entry).unwrap(), "Fix the thing");
    }

    #[test]
    fn run_crlf_changelog_normalized() {
        let root = TempDir::new();
        root.write(
            CHANGELOG_NAME,
            b"# Changelog\r\n\r\n## [Unreleased]\r\n\r\n\
              - Pending\r\n",
        );
        root.write(".changeset/patch/fix.md", b"Fix CRLF");
        run(&["v0.4.0".into()], &root.0, "2026-12-07").unwrap();
        assert_eq!(
            root.read(CHANGELOG_NAME),
            "# Changelog\n\n## [Unreleased]\n\n- Pending\n\n\
             ## [v0.4.0] - 2026-12-07\n\n### Fixed\n\n- Fix CRLF\n"
        );
    }
}
