//! Outpost detection rules: pure, versioned, deterministic predicates.
//!
//! Rules compare typed facts against documented predicates. No script
//! interpreter, no remote rule code, no shell interpolation (DETECTION_ENGINE_SPEC.md).

pub mod advisories;
pub mod agents;
pub mod credentials;
pub mod engine;
pub mod filevault;
pub mod finding;
pub mod fingerprint;
pub mod gatekeeper;
pub mod pack;
pub mod system;
pub mod version;

pub use engine::{EvaluatedRule, Evaluation, RuleEngine, RuleInputs};
pub use filevault::FilevaultDisabledRule;
pub use finding::RuleFinding;
pub use pack::{RULE_PACK, RuleCategory, RuleDescriptor, descriptor, validate_rule_pack};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("rule error: {0}")]
    Rule(String),
    #[error("unknown rule: {0}")]
    UnknownRule(String),
    #[error("invalid rule pack: {0}")]
    InvalidPack(String),
}
