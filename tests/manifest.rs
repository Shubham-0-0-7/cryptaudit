//! `Cargo.toml` rules (CA040, CA041) and how manifests flow through a scan.
//!
//! Each manifest under `tests/manifests/` marks the lines it expects findings
//! on with a trailing `# expect: CA040 high`. Unlike the source fixtures, every
//! rule is checked in every manifest: there are only two, and a manifest that
//! is clean for one should be clean for the other.

use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::{Path, PathBuf};

use cryptaudit::manifest::Manifest;
use cryptaudit::suppress::Config;
use cryptaudit::{ScanOptions, ScanReport, check_manifest, rules, scan};

type Key = (usize, String, String);

fn expected(text: &str) -> BTreeSet<Key> {
    let mut out = BTreeSet::new();
    for (i, line) in text.lines().enumerate() {
        let Some((_, spec)) = line.split_once("# expect:") else {
            continue;
        };
        for item in spec.split(',') {
            let mut parts = item.split_whitespace();
            let (Some(rule), Some(conf)) = (parts.next(), parts.next()) else {
                panic!("bad expect annotation on line {}: {line}", i + 1);
            };
            out.insert((i + 1, rule.to_string(), conf.to_string()));
        }
    }
    out
}

#[test]
fn manifests() {
    let rules = rules::all();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/manifests");
    let mut paths = Vec::new();
    for dir in std::fs::read_dir(&root).unwrap() {
        for file in std::fs::read_dir(dir.unwrap().path()).unwrap() {
            paths.push(file.unwrap().path());
        }
    }
    paths.sort();
    assert!(!paths.is_empty(), "no manifests found");
    for path in &paths {
        let text = std::fs::read_to_string(path).unwrap();
        let name = path.strip_prefix(env!("CARGO_MANIFEST_DIR")).unwrap();
        let m = Manifest::parse(name.to_path_buf(), text.clone(), false)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let findings = check_manifest(&m, &rules);
        let actual: BTreeSet<Key> = findings
            .iter()
            .map(|f| (f.line, f.rule.to_string(), f.confidence.to_string()))
            .collect();
        let want = expected(&text);
        let missing: Vec<_> = want.difference(&actual).collect();
        let unexpected: Vec<_> = actual.difference(&want).collect();
        assert!(
            missing.is_empty() && unexpected.is_empty(),
            "{}\n  missing (false negatives): {missing:?}\n  unexpected (false positives): {unexpected:?}",
            path.display()
        );

        let mut snap = String::new();
        for f in &findings {
            let _ = writeln!(
                snap,
                "{}:{}-{} {} [{}/{}] {}",
                f.line,
                f.column,
                f.end_column.unwrap_or(0),
                f.rule,
                f.severity,
                f.confidence,
                f.message
            );
        }
        let snap_name = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace(['/', '\\'], "__");
        insta::assert_snapshot!(snap_name, snap);
    }
}

#[test]
fn columns_point_at_the_feature() {
    let text = "[dependencies]\ned25519-dalek = { version = \"2\", features = [\"legacy_compatibility\"] }\n";
    let m = Manifest::parse("Cargo.toml".into(), text.into(), false).unwrap();
    let f = &check_manifest(&m, &rules::all())[0];
    let line = text.lines().nth(1).unwrap();
    let start = f.column - 1;
    let end = f.end_column.unwrap() - 1;
    assert_eq!(&line[start..end], "legacy_compatibility");
}

const BAD: &str =
    "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nchacha20 = \"0.9\"\n";

fn crate_dir(name: &str, manifest: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("manifest")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("src")).unwrap();
    std::fs::write(d.join("Cargo.toml"), manifest).unwrap();
    std::fs::write(d.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
    d
}

fn run(dir: &Path, include_tests: bool, config: Option<&str>) -> ScanReport {
    let config = config.map(|c| {
        std::fs::write(dir.join("cryptaudit.toml"), c).unwrap();
        Config::load(&dir.join("cryptaudit.toml")).unwrap()
    });
    scan(
        dir,
        &ScanOptions {
            include_tests,
            config,
            suppress: true,
        },
    )
}

#[test]
fn a_crate_scan_reads_its_manifest() {
    let d = crate_dir("plain", BAD);
    let r = run(&d, false, None);
    assert_eq!(r.files_scanned, 2);
    let rules: Vec<_> = r.findings.iter().map(|f| f.rule).collect();
    assert_eq!(rules, ["CA041"]);
    assert_eq!(r.findings[0].path, d.join("Cargo.toml"));
    assert_eq!(r.findings[0].line, 6);
}

#[test]
fn a_single_manifest_can_be_scanned() {
    let d = crate_dir("single", BAD);
    let r = run(&d.join("Cargo.toml"), false, None);
    assert_eq!((r.files_scanned, r.findings.len()), (1, 1));
}

#[test]
fn hash_comment_suppresses_in_a_manifest() {
    let text = BAD.replace(
        "chacha20 = \"0.9\"\n",
        "# cryptaudit:allow(CA041) authenticated by the outer protocol\nchacha20 = \"0.9\"\n",
    );
    let r = run(&crate_dir("allow", &text), false, None);
    assert_eq!((r.findings.len(), r.suppressed), (0, 1));
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);

    let inline = BAD.replace(
        "chacha20 = \"0.9\"\n",
        "chacha20 = \"0.9\" # cryptaudit:allow(CA041) disk format, no room for a tag\n",
    );
    let r = run(&crate_dir("inline", &inline), false, None);
    assert_eq!((r.findings.len(), r.suppressed), (0, 1));
}

#[test]
fn config_disables_a_manifest_rule() {
    let r = run(
        &crate_dir("config", BAD),
        false,
        Some("disable = [\"CA041\"]\n"),
    );
    assert_eq!((r.findings.len(), r.suppressed), (0, 1));
}

#[test]
fn dev_dependencies_count_only_with_include_tests() {
    let text = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dev-dependencies]\ned25519-dalek = { version = \"2\", features = [\"legacy_compatibility\"] }\n";
    let d = crate_dir("dev", text);
    assert!(run(&d, false, None).findings.is_empty());
    let rules: Vec<_> = run(&d, true, None)
        .findings
        .iter()
        .map(|f| f.rule)
        .collect();
    assert_eq!(rules, ["CA040"]);
}

#[test]
fn manifests_in_example_and_fuzz_crates_are_skipped() {
    let d = crate_dir("nested", "[package]\nname = \"app\"\nversion = \"0.1.0\"\n");
    for sub in ["examples/demo", "fuzz"] {
        std::fs::create_dir_all(d.join(sub)).unwrap();
        std::fs::write(d.join(sub).join("Cargo.toml"), BAD).unwrap();
    }
    assert!(run(&d, false, None).findings.is_empty());
    assert_eq!(run(&d, true, None).findings.len(), 2);
}

#[test]
fn an_invalid_manifest_is_reported_not_fatal() {
    let r = run(
        &crate_dir("broken", "[dependencies\nchacha20 = \"0.9\"\n"),
        false,
        None,
    );
    assert!(r.findings.is_empty());
    assert_eq!(r.errors.len(), 1);
    assert!(r.errors[0].message.starts_with("invalid manifest"));
}
