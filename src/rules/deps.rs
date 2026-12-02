//! CA040, CA041: hazards that live in `Cargo.toml`, not in any source line.

use super::{Rule, RuleMeta};
use crate::finding::{Confidence, Finding, Severity};
use crate::manifest::{DepKind, Manifest};

pub static FEATURE_META: RuleMeta = RuleMeta {
    id: "CA040",
    name: "insecure-cargo-feature",
    severity: Severity::High,
    explain: "\
CA040: a Cargo feature that switches off a security check

    [dependencies]
    ed25519-dalek = { version = \"2\", features = [\"legacy_compatibility\"] }

Some crypto crates keep a weaker behaviour behind a Cargo feature, for
compatibility with older or sloppier implementations. Turning the feature on
changes what the library accepts, with no change to any line of Rust: no
source scanner and no code review of the `.rs` files will see it. Cargo
features are also additive across the whole build, so a feature one crate
turns on applies to every other crate that uses the same library.

Detected (each checked against the crate's own documentation):
  ed25519-dalek     `legacy_compatibility`  disables signature checks, so
                                            signatures become malleable
  curve25519-dalek  `legacy_compatibility`  enables `Scalar::from_bits`, which
                                            builds unreduced scalars whose
                                            arithmetic is broken
  ed25519-dalek     `hazmat`                exposes raw signing functions;
                                            misuse leaks the private key
  rustls (<= 0.21)  `dangerous_configuration`  lets code replace certificate
                                            verification (see CA064)

Found in `[dependencies]` (and target-specific tables), in
`[workspace.dependencies]`, and as `dep/feature` in the `[features]` table.

Fix: remove the feature. If you must accept signatures from a malleable
Ed25519 implementation, keep the feature behind an opt-in feature of your own
crate and document why.

Confidence:
  as listed  turned on directly, or from your crate's `default` features
  one lower  only inside an opt-in feature of your crate (`[features]`), so
             only users who ask for it get it

The `hazmat` and `dangerous_configuration` entries are low: they unlock an API
that can be used safely, and CA064 checks how a custom verifier is written.

Not detected: features turned on by another crate in the dependency graph
(needs `cargo metadata`), and backend choices made with `RUSTFLAGS`
(curve25519-dalek selects its backend with `--cfg curve25519_dalek_backend`,
not a feature).
",
};

pub static RAW_CIPHER_META: RuleMeta = RuleMeta {
    id: "CA041",
    name: "raw-cipher-without-aead",
    severity: Severity::Medium,
    explain: "\
CA041: a raw cipher crate is a dependency, and no AEAD crate is

    [dependencies]
    chacha20 = \"0.9\"
    # no chacha20poly1305, aes-gcm, ...

RustCrypto ships the bare cipher (`chacha20`, `ctr`, `cbc`) and the
authenticated construction built on it (`chacha20poly1305`, `aes-gcm`) as
separate crates, so picking the wrong one is a one-line mistake in
`Cargo.toml`. A bare cipher gives confidentiality only: an attacker who flips
a bit of the ciphertext flips the same bit of the plaintext, and nothing
notices. With CBC, a server that reports padding errors also lets an attacker
decrypt the message (a padding oracle).

It is the manifest-level form of CA022 in the taxonomy (a raw stream cipher
used in source), and it fires before any code is written.

Raw cipher crates: chacha20, salsa20, ctr, cbc, cfb-mode, cfb8, ofb, ecb,
block-modes, rc4, hc-256, rabbit.

Not reported when the same manifest depends on an AEAD or a high-level
library: aes-gcm, aes-gcm-siv, aes-siv, chacha20poly1305, xsalsa20poly1305,
crypto_box, crypto_secretbox, ccm, eax, ocb3, deoxys, ascon-aead, aead, ring,
aws-lc-rs, openssl, boring, orion, sodiumoxide, libsodium-sys, dryoc, age,
hpke. Not reported in a crate that is itself one of these libraries, nor for
`chacha20` with its `rng` feature (a random number generator, not
encryption).

Fix: use the AEAD crate (`chacha20poly1305` instead of `chacha20`, `aes-gcm`
instead of `aes` + `ctr`).

Confidence:
  medium  no MAC crate either
  low     a MAC crate (hmac, poly1305, cmac, pmac, blake2, blake3) is a
          dependency, so the code may encrypt-then-MAC by hand. Protocol
          implementations (SSH, older TLS) do exactly this.

Known false positives: disk encryption and other formats that have no room
for a tag; protocol implementations that authenticate in another layer.
",
};

/// (crate, feature, confidence, what it does).
const HAZARDS: &[(&str, &str, Confidence, &str)] = &[
    (
        "ed25519-dalek",
        "legacy_compatibility",
        Confidence::High,
        "disables signature checks, so signatures become malleable",
    ),
    (
        "curve25519-dalek",
        "legacy_compatibility",
        Confidence::Medium,
        "enables `Scalar::from_bits`, which builds unreduced scalars whose arithmetic is broken",
    ),
    (
        "ed25519-dalek",
        "hazmat",
        Confidence::Low,
        "exposes raw signing functions; signing with a mismatched public key leaks the private key",
    ),
    (
        "rustls",
        "dangerous_configuration",
        Confidence::Low,
        "lets code replace certificate verification; check that any custom verifier verifies",
    ),
];

const FEATURE_HELP: &str =
    "remove the feature, or keep it behind an opt-in feature of your own crate and document why";

fn lower(c: Confidence) -> Confidence {
    match c {
        Confidence::High => Confidence::Medium,
        _ => Confidence::Low,
    }
}

fn hazard(package: &str, feature: &str) -> Option<(Confidence, &'static str)> {
    HAZARDS
        .iter()
        .find(|(p, f, _, _)| *p == package && *f == feature)
        .map(|(_, _, c, what)| (*c, *what))
}

pub struct FeatureHazard;

impl Rule for FeatureHazard {
    fn meta(&self) -> &'static RuleMeta {
        &FEATURE_META
    }

    fn check_manifest(&self, m: &Manifest) -> Vec<Finding> {
        let mut out = Vec::new();
        for dep in m.dependencies() {
            for feature in &dep.features {
                if let Some((confidence, what)) = hazard(&dep.package, feature) {
                    out.push(m.finding(
                        &FEATURE_META,
                        confidence,
                        m.locate_dep_feature(&dep, feature),
                        format!("feature `{feature}` of `{}` {what}", dep.package),
                        FEATURE_HELP,
                    ));
                }
            }
        }
        for r in m.feature_refs() {
            let package = m.package_of(&r.dep_name);
            if let Some((confidence, what)) = hazard(&package, &r.dep_feature) {
                let (confidence, how) = if r.in_default {
                    (
                        confidence,
                        format!("feature `{}`, on by default,", r.feature),
                    )
                } else {
                    (lower(confidence), format!("opt-in feature `{}`", r.feature))
                };
                out.push(m.finding(
                    &FEATURE_META,
                    confidence,
                    m.locate_feature_ref(&r),
                    format!(
                        "{how} turns on feature `{}` of `{package}`, which {what}",
                        r.dep_feature
                    ),
                    FEATURE_HELP,
                ));
            }
        }
        out
    }
}

const RAW_CIPHERS: &[&str] = &[
    "chacha20",
    "salsa20",
    "ctr",
    "cbc",
    "cfb-mode",
    "cfb8",
    "ofb",
    "ecb",
    "block-modes",
    "rc4",
    "hc-256",
    "rabbit",
];

const AUTHENTICATED: &[&str] = &[
    "aes-gcm",
    "aes-gcm-siv",
    "aes-siv",
    "chacha20poly1305",
    "xsalsa20poly1305",
    "crypto_box",
    "crypto_secretbox",
    "ccm",
    "eax",
    "ocb3",
    "deoxys",
    "ascon-aead",
    "aead",
    "ring",
    "aws-lc-rs",
    "openssl",
    "boring",
    "orion",
    "sodiumoxide",
    "libsodium-sys",
    "dryoc",
    "age",
    "hpke",
];

const MACS: &[&str] = &["hmac", "poly1305", "cmac", "pmac", "blake2", "blake3"];

pub struct RawCipherDep;

impl Rule for RawCipherDep {
    fn meta(&self) -> &'static RuleMeta {
        &RAW_CIPHER_META
    }

    fn check_manifest(&self, m: &Manifest) -> Vec<Finding> {
        if m.package_name().is_some_and(|n| {
            RAW_CIPHERS.contains(&n) || AUTHENTICATED.contains(&n) || MACS.contains(&n)
        }) {
            return Vec::new();
        }
        // `[workspace.dependencies]` is a catalogue of versions, not a use;
        // each member's own manifest is checked instead.
        let deps: Vec<_> = m
            .dependencies()
            .into_iter()
            .filter(|d| d.kind != DepKind::Workspace)
            .collect();
        if deps
            .iter()
            .any(|d| AUTHENTICATED.contains(&d.package.as_str()))
        {
            return Vec::new();
        }
        let has_mac = deps.iter().any(|d| MACS.contains(&d.package.as_str()));
        let confidence = if has_mac {
            Confidence::Low
        } else {
            Confidence::Medium
        };
        let mut seen = std::collections::BTreeSet::new();
        deps.iter()
            .filter(|d| RAW_CIPHERS.contains(&d.package.as_str()))
            .filter(|d| !(d.package == "chacha20" && d.features.iter().any(|f| f == "rng")))
            .filter(|d| seen.insert(d.package.clone()))
            .map(|d| {
                let also = if has_mac {
                    "; a MAC crate is present, so check that every ciphertext is authenticated"
                } else {
                    ""
                };
                m.finding(
                    &RAW_CIPHER_META,
                    confidence,
                    m.locate_dep(d),
                    format!(
                        "`{}` encrypts without authentication, and no AEAD crate is a dependency: modified ciphertext goes undetected{also}",
                        d.package
                    ),
                    "use an AEAD crate instead (`chacha20poly1305` for `chacha20`, `aes-gcm` for AES with `ctr` or `cbc`)",
                )
            })
            .collect()
    }
}
