//! `Cargo.toml` analysis, the second surface next to the source rules.
//!
//! Some hazards never appear in a `.rs` file: a Cargo feature that switches off
//! a signature check (CA040), or a raw cipher crate pulled in with nothing to
//! authenticate its output (CA041). This module reads one manifest and lists
//! its dependencies and feature references, and rules in `rules/deps.rs` decide
//! what to report.
//!
//! Only the manifest itself is read. Features turned on by another crate in the
//! dependency graph need `cargo metadata` and a resolved lockfile, which a
//! scanner that never builds the crate does not have.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::finding::{Class, Confidence, Finding, fingerprint};
use crate::rules::RuleMeta;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepKind {
    Normal,
    Dev,
    Build,
    /// `[workspace.dependencies]`: shared versions and features that members
    /// inherit with `name.workspace = true`.
    Workspace,
}

#[derive(Clone, Debug)]
pub struct Dependency {
    /// The name the manifest uses for it.
    pub name: String,
    /// The crate on crates.io: `package = ".."`, or the key.
    pub package: String,
    pub kind: DepKind,
    pub features: Vec<String>,
    pub optional: bool,
    /// The table it is declared in, normalised (see [`normalise_header`]):
    /// `dependencies`, `target.cfg(unix).dependencies`, `workspace.dependencies`.
    section: String,
}

/// `"ed25519-dalek/legacy_compatibility"` in the `[features]` table.
#[derive(Clone, Debug)]
pub struct FeatureRef {
    /// The feature of this crate that turns it on.
    pub feature: String,
    /// The dependency key, without the `?` of a weak reference.
    pub dep_name: String,
    pub dep_feature: String,
    /// `feature` is `default` or reachable from it, so every build has it.
    pub in_default: bool,
    raw: String,
}

pub struct Manifest {
    pub path: PathBuf,
    pub text: String,
    pub table: toml::Table,
    /// Read `[dev-dependencies]` and `[build-dependencies]` too.
    pub include_tests: bool,
}

impl Manifest {
    pub fn parse(
        path: PathBuf,
        text: String,
        include_tests: bool,
    ) -> Result<Self, toml::de::Error> {
        let table = text.parse::<toml::Table>()?;
        Ok(Manifest {
            path,
            text,
            table,
            include_tests,
        })
    }

    pub fn package_name(&self) -> Option<&str> {
        self.table.get("package")?.get("name")?.as_str()
    }

    /// Every dependency declared here, including target-specific ones. Dev and
    /// build dependencies only with `include_tests`: they never reach a release
    /// binary's handling of attacker input.
    pub fn dependencies(&self) -> Vec<Dependency> {
        let mut out = Vec::new();
        let kinds = [
            ("dependencies", DepKind::Normal),
            ("dev-dependencies", DepKind::Dev),
            ("dev_dependencies", DepKind::Dev),
            ("build-dependencies", DepKind::Build),
            ("build_dependencies", DepKind::Build),
        ];
        let wanted = |kind: DepKind| kind == DepKind::Normal || self.include_tests;
        for (name, kind) in kinds {
            if wanted(kind) {
                read_deps(self.table.get(name), kind, name.to_string(), &mut out);
            }
        }
        if let Some(targets) = self.table.get("target").and_then(toml::Value::as_table) {
            for (cfg, body) in targets {
                for (name, kind) in kinds {
                    if wanted(kind) {
                        let section = normalise_header(&format!("target.{cfg}.{name}"));
                        read_deps(body.get(name), kind, section, &mut out);
                    }
                }
            }
        }
        let workspace = self
            .table
            .get("workspace")
            .and_then(|w| w.get("dependencies"));
        read_deps(
            workspace,
            DepKind::Workspace,
            "workspace.dependencies".to_string(),
            &mut out,
        );
        out
    }

    /// `dep/feature` and `dep?/feature` entries of the `[features]` table.
    pub fn feature_refs(&self) -> Vec<FeatureRef> {
        let Some(features) = self.table.get("features").and_then(toml::Value::as_table) else {
            return Vec::new();
        };
        let items = |name: &str| -> Vec<String> {
            features
                .get(name)
                .and_then(toml::Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        };
        // Features every default build has.
        let mut default = BTreeSet::new();
        let mut stack = vec!["default".to_string()];
        while let Some(f) = stack.pop() {
            if features.contains_key(&f) && default.insert(f.clone()) {
                stack.extend(items(&f).into_iter().filter(|i| !i.contains('/')));
            }
        }
        let mut out = Vec::new();
        for name in features.keys() {
            for raw in items(name) {
                let Some((dep, feat)) = raw.split_once('/') else {
                    continue;
                };
                out.push(FeatureRef {
                    feature: name.clone(),
                    dep_name: dep.trim_end_matches('?').to_string(),
                    dep_feature: feat.to_string(),
                    in_default: default.contains(name),
                    raw,
                });
            }
        }
        out
    }

    /// The real crate behind a dependency key, for references in `[features]`.
    pub fn package_of(&self, key: &str) -> String {
        self.dependencies()
            .into_iter()
            .find(|d| d.name == key)
            .map_or_else(|| key.to_string(), |d| d.package)
    }

    /// Where a dependency is declared: (line, column, length), 1-based.
    pub fn locate_dep(&self, dep: &Dependency) -> (usize, usize, usize) {
        let mut section = String::new();
        for (i, line) in self.text.lines().enumerate() {
            let trimmed = line.trim();
            if let Some(header) = header_of(trimmed) {
                section = normalise_header(header);
                if section == format!("{}.{}", dep.section, normalise_header(&dep.name)) {
                    let col = line.find(&dep.name).unwrap_or(0);
                    return (i + 1, col + 1, dep.name.len());
                }
                continue;
            }
            if section == dep.section && starts_with_key(trimmed, &dep.name) {
                let col = line.find(&dep.name).unwrap_or(0);
                return (i + 1, col + 1, dep.name.len());
            }
        }
        (1, 1, 0)
    }

    /// A feature named in a dependency's `features = [..]`, searched from the
    /// dependency's own line up to the next table header.
    pub fn locate_dep_feature(&self, dep: &Dependency, feature: &str) -> (usize, usize, usize) {
        let start = self.locate_dep(dep);
        let quoted = [format!("\"{feature}\""), format!("'{feature}'")];
        for (i, line) in self.text.lines().enumerate().skip(start.0 - 1) {
            if i + 1 > start.0 && header_of(line.trim()).is_some() {
                break;
            }
            if let Some(col) = quoted.iter().find_map(|q| line.find(q.as_str())) {
                return (i + 1, col + 2, feature.len());
            }
        }
        start
    }

    /// A `dep/feature` string inside `[features]`.
    pub fn locate_feature_ref(&self, r: &FeatureRef) -> (usize, usize, usize) {
        let mut in_features = false;
        let mut first = (1, 1, 0);
        for (i, line) in self.text.lines().enumerate() {
            if let Some(header) = header_of(line.trim()) {
                in_features = normalise_header(header) == "features";
                if in_features {
                    first = (i + 1, 1, 0);
                }
                continue;
            }
            if in_features {
                for quote in ['"', '\''] {
                    if let Some(col) = line.find(&format!("{quote}{}{quote}", r.raw)) {
                        return (i + 1, col + 2, r.raw.len());
                    }
                }
            }
        }
        first
    }

    pub fn finding(
        &self,
        meta: &RuleMeta,
        confidence: Confidence,
        (line, column, len): (usize, usize, usize),
        message: String,
        help: &str,
    ) -> Finding {
        let snippet = self.text.lines().nth(line.saturating_sub(1)).unwrap_or("");
        let path = self.path.to_string_lossy().replace('\\', "/");
        Finding {
            rule: meta.id,
            class: Class::of(meta.id),
            severity: meta.severity,
            confidence,
            fingerprint: fingerprint(meta.id, &path, snippet),
            path: self.path.clone(),
            line,
            column,
            end_column: (len > 0).then_some(column + len),
            message,
            help: help.to_string(),
            snippet: snippet.to_string(),
        }
    }
}

fn read_deps(
    table: Option<&toml::Value>,
    kind: DepKind,
    section: String,
    out: &mut Vec<Dependency>,
) {
    let Some(table) = table.and_then(toml::Value::as_table) else {
        return;
    };
    let deps: BTreeMap<&String, &toml::Value> = table.iter().collect();
    for (key, value) in deps {
        let detail = value.as_table();
        let get = |name: &str| detail.and_then(|d| d.get(name));
        out.push(Dependency {
            name: key.clone(),
            package: get("package")
                .and_then(toml::Value::as_str)
                .unwrap_or(key)
                .to_string(),
            kind,
            features: get("features")
                .and_then(toml::Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            optional: get("optional")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false),
            section: section.clone(),
        });
    }
}

/// The inside of a `[table]` header line; `None` for `[[array]]` headers too,
/// which never hold dependencies.
fn header_of(trimmed: &str) -> Option<&str> {
    let line = trimmed
        .split_once(" #")
        .map_or(trimmed, |(h, _)| h)
        .trim_end();
    if line.starts_with("[[") {
        return Some("");
    }
    line.strip_prefix('[')?.strip_suffix(']')
}

/// Drops whitespace and quotes, so `target.'cfg(target_os = "linux")'.dependencies`
/// and the key cargo stores compare equal.
fn normalise_header(header: &str) -> String {
    header
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
        .collect()
}

/// `key = ..`, `key.workspace = ..`, `"key" = ..`.
fn starts_with_key(trimmed: &str, key: &str) -> bool {
    let rest = trimmed
        .strip_prefix(key)
        .or_else(|| trimmed.strip_prefix(&format!("\"{key}\"")))
        .or_else(|| trimmed.strip_prefix(&format!("'{key}'")));
    rest.is_some_and(|r| {
        let r = r.trim_start();
        r.starts_with('=') || r.starts_with('.')
    })
}

/// Whether a path is a manifest this module reads.
pub fn is_manifest(path: &Path) -> bool {
    path.file_name().is_some_and(|n| n == "Cargo.toml")
}
