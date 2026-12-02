use crate::finding::{Finding, Severity};
use crate::manifest::Manifest;
use crate::source::ParsedFile;

mod bytes;
mod ca010;
mod compare;
mod credential;
mod deps;
mod derives;
mod kdf;
mod keys;
mod legacy;
mod logging;
mod nonce;
mod results;
mod rng;
mod tls;
mod zeroize;

pub use legacy::declares_primitive;

pub struct RuleMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub severity: Severity,
    /// Long-form documentation, printed by `--explain`.
    pub explain: &'static str,
}

pub trait Rule: Sync {
    fn meta(&self) -> &'static RuleMeta;
    /// Findings in one `.rs` file.
    fn check(&self, _file: &ParsedFile) -> Vec<Finding> {
        Vec::new()
    }
    /// Findings in one `Cargo.toml`.
    fn check_manifest(&self, _manifest: &Manifest) -> Vec<Finding> {
        Vec::new()
    }
}

pub fn all() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(ca010::DebugLeak),
        Box::new(derives::copy_rule()),
        Box::new(derives::serialize_rule()),
        Box::new(derives::eq_rule()),
        Box::new(logging::SecretInLog),
        Box::new(compare::MacEq),
        Box::new(compare::MacAssert),
        Box::new(results::UnwrapOnCrypto),
        Box::new(results::DiscardedVerify),
        Box::new(keys::HardcodedKey),
        Box::new(keys::FixedCbcIv),
        Box::new(nonce::NonceReuse),
        Box::new(rng::WeakRng),
        Box::new(rng::FixedSeed),
        Box::new(rng::TimeSeed),
        Box::new(zeroize::MissingZeroize),
        Box::new(zeroize::ManualZeroing),
        Box::new(credential::PasswordEq),
        Box::new(kdf::WeakCost),
        Box::new(kdf::FastPasswordHash),
        Box::new(legacy::WeakPrimitive),
        Box::new(legacy::EcbMode),
        Box::new(tls::CertValidation),
        Box::new(tls::HostnameValidation),
        Box::new(tls::JwtValidation),
        Box::new(deps::FeatureHazard),
        Box::new(deps::RawCipherDep),
    ]
}

pub fn find(id: &str) -> Option<Box<dyn Rule>> {
    all()
        .into_iter()
        .find(|r| r.meta().id.eq_ignore_ascii_case(id))
}
