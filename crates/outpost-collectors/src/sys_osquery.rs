//! osquery-backed system collectors: `sys.apps`, `sys.listeners`,
//! `sys.persistence` (U02, shipped in R4).
//!
//! The daemon runs a pinned, verified `osqueryi` binary (packaged in
//! `Outpost.app/Contents/MacOS/osqueryi`, or an explicit
//! `OUTPOST_OSQUERYI_PATH` development override) with fixed,
//! allowlisted queries — never user-supplied SQL, never `PATH`
//! lookup, never a shell. Each query runs through the bounded
//! subprocess helper (`process::run_bounded`: minimal environment,
//! timeout with kill/reap, stdout cap). Output is parsed fail-closed:
//! unexpected shapes are partial coverage with redacted reason codes,
//! never authoritative negatives.
//!
//! Binary trust (SECURITY_AND_PRIVACY.md / DETECTION_ENGINE_SPEC.md):
//! the packaged binary comes from the signature-verified osquery
//! 5.24.1 installer (SHA-256 pinned in `packaging/macos/`) and is
//! re-signed with the app's Developer ID at packaging time. At runtime
//! the located path must be a regular, non-writable-by-others file
//! owned by the current user or root. A user-supplied `PATH` entry is
//! never trusted merely by being found.
//!
//! Scopes are current-user only: listeners are filtered to processes
//! owned by the current uid, and persistence items cover the user's
//! LaunchAgents plus login items (see `parse_persistence`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use outpost_core::{
    Confidence,
    asset::AssetKind,
    coverage::{CollectorCoverage, CoverageStatus},
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::model::{
    CollectorContext, CoverageNotes, DiscoveredAsset, sanitize_label, validate_version,
};
use crate::process::{ProcessError, run_bounded};

/// Collector ID for installed-application inventory.
pub const APPS_ID: &str = "sys.apps";
/// Collector ID for listening-socket metadata.
pub const LISTENERS_ID: &str = "sys.listeners";
/// Collector ID for user launch/persistence items.
pub const PERSISTENCE_ID: &str = "sys.persistence";

/// Per-query subprocess timeout.
const QUERY_TIMEOUT: Duration = Duration::from_secs(15);
/// Stdout caps per query (osquery `--json` emits stringified columns).
const APPS_STDOUT_CAP: usize = 8 * 1024 * 1024;
const LISTENERS_STDOUT_CAP: usize = 4 * 1024 * 1024;
const LAUNCHD_STDOUT_CAP: usize = 4 * 1024 * 1024;
const STARTUP_STDOUT_CAP: usize = 2 * 1024 * 1024;

/// Allowlisted queries (compiled in; no external SQL is ever accepted).
const APPS_SQL: &str = "SELECT name, bundle_identifier, bundle_short_version, path FROM apps;";
const LISTENERS_SQL: &str = "SELECT lp.address AS address, lp.port AS port, \
     lp.protocol AS protocol, lp.pid AS pid, p.name AS name, p.uid AS uid \
     FROM listening_ports lp JOIN processes p ON lp.pid = p.pid;";
const LAUNCHD_SQL: &str = "SELECT label, path, program_arguments FROM launchd;";
const STARTUP_SQL: &str = "SELECT name, path, type FROM startup_items;";

/// Environment override for the osqueryi binary (development only;
/// must be an absolute path to a validated file).
pub const OSQUERYI_ENV: &str = "OUTPOST_OSQUERYI_PATH";

/// Observed bind class for a listening socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BindClass {
    Loopback,
    NonLoopback,
    Unknown,
}

impl BindClass {
    /// Stable lowercase token for evidence/observations.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::NonLoopback => "non_loopback",
            Self::Unknown => "unknown",
        }
    }
}

/// One deduplicated listener observation (current-user processes only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerObservation {
    pub label: String,
    pub bind_class: BindClass,
    pub port: u16,
}

/// One raw persistence item before baseline classification. Only a
/// hash of the program details is retained — never the raw program
/// path or argument list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistenceItem {
    pub label: String,
    pub program_hash: String,
}

/// Baseline change classification for a persistence item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersistenceChange {
    Baseline,
    New,
    Changed,
    Removed,
    Unknown,
}

impl PersistenceChange {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::New => "new",
            Self::Changed => "changed",
            Self::Removed => "removed",
            Self::Unknown => "unknown",
        }
    }
}

/// One classified persistence observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistenceObservation {
    pub label: String,
    pub change: PersistenceChange,
}

/// Aggregate output of one osquery collection pass.
#[derive(Clone, Debug, Default)]
pub struct OsqueryOutput {
    pub apps: Vec<DiscoveredAsset>,
    pub listeners: Vec<ListenerObservation>,
    pub persistence_items: Vec<PersistenceItem>,
}

/// The osquery collector suite. `binary` is resolved once at
/// construction; `None` means every collector reports unsupported.
#[derive(Clone, Debug)]
pub struct OsqueryCollector {
    binary: Option<PathBuf>,
}

impl OsqueryCollector {
    /// Locate the pinned osqueryi binary (bundled sibling preferred,
    /// then the development override). See module docs for trust rules.
    pub fn new() -> Self {
        Self {
            binary: locate_binary(),
        }
    }

    /// Construct with an explicit binary path (tests / callers that
    /// already resolved and validated the path).
    pub fn with_binary(binary: Option<PathBuf>) -> Self {
        Self { binary }
    }

    /// The resolved binary path, if any.
    pub fn binary(&self) -> Option<&Path> {
        self.binary.as_deref()
    }

    /// Run all three collectors. Each returns its own coverage entry;
    /// a failed query degrades only its own collector.
    pub fn collect(&self, ctx: &CollectorContext) -> (OsqueryOutput, Vec<CollectorCoverage>) {
        let started = Utc::now();
        let mut apps_notes = CoverageNotes::default();
        let mut listeners_notes = CoverageNotes::default();
        let mut persistence_notes = CoverageNotes::default();
        let mut output = OsqueryOutput::default();

        let Some(binary) = self.binary.as_deref() else {
            return (
                output,
                vec![
                    apps_notes.finish(
                        APPS_ID,
                        "apps.bundle,bundle_version",
                        started,
                        Some((CoverageStatus::Unsupported, "osquery_unavailable")),
                    ),
                    listeners_notes.finish(
                        LISTENERS_ID,
                        "listeners.bind,port",
                        started,
                        Some((CoverageStatus::Unsupported, "osquery_unavailable")),
                    ),
                    persistence_notes.finish(
                        PERSISTENCE_ID,
                        "launchd.user_agents,startup_items.user",
                        started,
                        Some((CoverageStatus::Unsupported, "osquery_unavailable")),
                    ),
                ],
            );
        };

        // --- sys.apps ---
        match run_query(binary, APPS_SQL, APPS_STDOUT_CAP) {
            Ok(json) => match parse_apps(&json, ctx.entry_cap(), &ctx.home) {
                Ok(parsed) => {
                    note_parse(&mut apps_notes, parsed.skipped, parsed.capped);
                    output.apps = parsed.value;
                }
                Err(reason) => apps_notes.add(reason),
            },
            Err(e) => {
                apps_notes.add(e.reason_code());
            }
        }

        // --- sys.listeners ---
        let uid = current_uid();
        match run_query(binary, LISTENERS_SQL, LISTENERS_STDOUT_CAP) {
            Ok(json) => match parse_listeners(&json, ctx.entry_cap(), uid) {
                Ok(parsed) => {
                    note_parse(&mut listeners_notes, parsed.skipped, parsed.capped);
                    output.listeners = parsed.value;
                }
                Err(reason) => listeners_notes.add(reason),
            },
            Err(e) => {
                listeners_notes.add(e.reason_code());
            }
        }

        // --- sys.persistence (both queries must succeed: a partial
        // item set would misclassify baseline changes) ---
        let launchd = run_query(binary, LAUNCHD_SQL, LAUNCHD_STDOUT_CAP);
        let startup = run_query(binary, STARTUP_SQL, STARTUP_STDOUT_CAP);
        match (launchd, startup) {
            (Ok(launchd_json), Ok(startup_json)) => {
                match parse_persistence(&launchd_json, &startup_json, ctx.entry_cap(), &ctx.home) {
                    Ok(parsed) => {
                        note_parse(&mut persistence_notes, parsed.skipped, parsed.capped);
                        output.persistence_items = parsed.value;
                    }
                    Err(reason) => persistence_notes.add(reason),
                }
            }
            (Err(e), _) => persistence_notes.add(e.reason_code()),
            (_, Err(e)) => persistence_notes.add(e.reason_code()),
        }

        let coverage = vec![
            apps_notes.finish(APPS_ID, "apps.bundle,bundle_version", started, None),
            listeners_notes.finish(LISTENERS_ID, "listeners.bind,port", started, None),
            persistence_notes.finish(
                PERSISTENCE_ID,
                "launchd.user_agents,startup_items.user",
                started,
                None,
            ),
        ];
        (output, coverage)
    }
}

impl Default for OsqueryCollector {
    fn default() -> Self {
        Self::new()
    }
}

fn note_parse(notes: &mut CoverageNotes, skipped: usize, capped: bool) {
    if skipped > 0 {
        notes.add("osquery_rows_skipped");
    }
    if capped {
        notes.add("osquery_rows_capped");
    }
}

fn run_query(binary: &Path, sql: &str, stdout_cap: usize) -> Result<String, ProcessError> {
    let Some(binary_str) = binary.to_str() else {
        return Err(ProcessError::Unavailable);
    };
    run_bounded(
        binary_str,
        &["--json", "--query", sql],
        QUERY_TIMEOUT,
        stdout_cap,
    )
}

/// Current effective uid (listener scoping).
pub fn current_uid() -> u32 {
    // SAFETY: getuid has no preconditions and always succeeds.
    unsafe { libc::getuid() }
}

/// Resolve a trusted osqueryi path: bundled sibling of the running
/// executable first (packaged layout), then the explicit development
/// override. Both must pass `validate_binary`. `None` when unavailable.
pub fn locate_binary() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("osqueryi");
        if let Some(valid) = validate_binary(&sibling) {
            return Some(valid);
        }
    }
    let override_path = std::env::var_os(OSQUERYI_ENV)?;
    validate_binary(Path::new(&override_path))
}

/// Validate a candidate osqueryi path fail-closed: absolute, exists as
/// a regular file after canonicalization, owned by the current user
/// or root, and not group/world-writable. Returns the path as given
/// (not canonicalized): the `osqueryi` argv[0] name selects shell mode
/// in the osquery binary, and canonicalizing a development symlink to
/// `osqueryd` would silently invoke daemon mode instead.
pub fn validate_binary(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let canonical = path.canonicalize().ok()?;
    let meta = canonical.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let owner_ok = meta.uid() == current_uid() || meta.uid() == 0;
    let writable_ok = meta.mode() & 0o022 == 0;
    if owner_ok && writable_ok {
        Some(path.to_path_buf())
    } else {
        None
    }
}

pub(crate) struct Parsed<T> {
    value: T,
    skipped: usize,
    capped: bool,
}

/// Parse the top-level JSON array. Any other shape is unrecognized.
fn parse_rows(json: &str) -> Result<Vec<Value>, &'static str> {
    let value: Value = serde_json::from_str(json).map_err(|_| "osquery_output_unrecognized")?;
    match value {
        Value::Array(rows) => Ok(rows),
        _ => Err("osquery_output_unrecognized"),
    }
}

fn row_str<'a>(row: &'a Value, field: &str) -> Option<&'a str> {
    row.get(field).and_then(Value::as_str)
}

/// osquery emits integer columns as strings; accept both shapes but
/// parse strictly (digits only, no sign/space tolerance beyond trim).
fn row_u64(row: &Value, field: &str) -> Option<u64> {
    match row.get(field)? {
        Value::String(s) => s.trim().parse::<u64>().ok(),
        Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

fn valid_canonical(raw: &str) -> Option<String> {
    let v = raw.trim();
    if v.is_empty()
        || v.len() > 128
        || v.contains('/')
        || v.contains(char::is_whitespace)
        || v.chars().any(|c| c.is_control())
    {
        None
    } else {
        Some(v.to_string())
    }
}

/// Parse `apps` rows into inventory assets. Rows with a missing or
/// invalid identity are skipped (counted); version strings that fail
/// validation become `None` (unknown, never invented).
pub(crate) fn parse_apps(
    json: &str,
    cap: usize,
    home: &Path,
) -> Result<Parsed<Vec<DiscoveredAsset>>, &'static str> {
    let rows = parse_rows(json)?;
    let mut assets = Vec::new();
    let mut skipped = 0usize;
    let mut capped = false;
    for row in &rows {
        if assets.len() >= cap {
            capped = true;
            break;
        }
        let Some(path) = row_str(row, "path") else {
            skipped += 1;
            continue;
        };
        let canonical = row_str(row, "bundle_identifier")
            .and_then(valid_canonical)
            .or_else(|| row_str(row, "name").and_then(valid_canonical));
        let Some(canonical_name) = canonical else {
            skipped += 1;
            continue;
        };
        let version = row_str(row, "bundle_short_version").and_then(validate_version);
        assets.push(DiscoveredAsset {
            kind: AssetKind::System,
            ecosystem: None,
            canonical_name,
            version,
            source: APPS_ID.to_string(),
            location_label: app_location_label(path, home).to_string(),
            confidence: Confidence::High,
        });
    }
    if capped {
        // Remaining rows were not examined; that is truncation, not skips.
    }
    Ok(Parsed {
        value: assets,
        skipped,
        capped,
    })
}

fn app_location_label(path: &str, home: &Path) -> &'static str {
    let home_apps = home.join("Applications");
    if path.starts_with("/Applications/")
        || path.starts_with("/System/Applications/")
        || path == "/Applications"
    {
        "system_applications"
    } else if Path::new(path).starts_with(&home_apps) {
        "user_applications"
    } else {
        "other_applications"
    }
}

/// Classify a bind address: loopback literals are Loopback, parseable
/// non-loopback addresses (including wildcards) are NonLoopback, and
/// anything unparseable is Unknown (never assumed safe).
pub(crate) fn classify_bind(address: &str) -> BindClass {
    let bare = address.split('%').next().unwrap_or(address).trim();
    match bare.parse::<IpAddr>() {
        Ok(ip) if ip.is_loopback() => BindClass::Loopback,
        Ok(_) => BindClass::NonLoopback,
        Err(_) => BindClass::Unknown,
    }
}

/// Parse listener rows, keeping only processes owned by `uid`.
/// Deduplicated by (label, port), preferring NonLoopback evidence.
pub(crate) fn parse_listeners(
    json: &str,
    cap: usize,
    uid: u32,
) -> Result<Parsed<Vec<ListenerObservation>>, &'static str> {
    let rows = parse_rows(json)?;
    let mut by_key: BTreeMap<(String, u16), BindClass> = BTreeMap::new();
    let mut skipped = 0usize;
    let mut capped = false;
    for row in &rows {
        if by_key.len() >= cap {
            capped = true;
            break;
        }
        let (Some(address), Some(port_raw), Some(row_uid)) = (
            row_str(row, "address"),
            row_u64(row, "port"),
            row_u64(row, "uid"),
        ) else {
            skipped += 1;
            continue;
        };
        if row_uid != u64::from(uid) {
            // Another user's process: outside the current-user scope,
            // neither evidence nor a coverage gap.
            continue;
        }
        let Ok(port) = u16::try_from(port_raw) else {
            skipped += 1;
            continue;
        };
        if port == 0 {
            skipped += 1;
            continue;
        }
        let label = listener_label(row_str(row, "name").unwrap_or(""));
        let class = classify_bind(address);
        let entry = by_key.entry((label, port)).or_insert(class);
        if *entry != BindClass::NonLoopback && class == BindClass::NonLoopback {
            *entry = class;
        }
    }
    let value = by_key
        .into_iter()
        .map(|((label, port), bind_class)| ListenerObservation {
            label,
            bind_class,
            port,
        })
        .collect();
    Ok(Parsed {
        value,
        skipped,
        capped,
    })
}

fn listener_label(process_name: &str) -> String {
    let base = process_name.rsplit('/').next().unwrap_or(process_name);
    sanitize_label(base).unwrap_or_else(|| "unknown-process".to_string())
}

fn program_hash(label: &str, path: &str, details: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(label.as_bytes());
    hasher.update(b"\0");
    hasher.update(path.as_bytes());
    hasher.update(b"\0");
    hasher.update(details.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Parse launchd + startup_items output into raw user persistence
/// items. Scope: launchd jobs whose plist lives in the user's
/// `~/Library/LaunchAgents`, login items of any path, and legacy
/// user-scope agents (`agent` / `agent, legacy` under the home dir or
/// `/Library/LaunchAgents`). System daemons and arbitrary apps are
/// out of scope. Launchd rows win over startup rows for the same label.
pub(crate) fn parse_persistence(
    launchd_json: &str,
    startup_json: &str,
    cap: usize,
    home: &Path,
) -> Result<Parsed<Vec<PersistenceItem>>, &'static str> {
    let launchd_rows = parse_rows(launchd_json)?;
    let startup_rows = parse_rows(startup_json)?;
    let user_agents_dir = home.join("Library").join("LaunchAgents");
    let mut skipped = 0usize;
    let mut capped = false;
    let mut items: BTreeMap<String, String> = BTreeMap::new();

    for row in &launchd_rows {
        if items.len() >= cap {
            capped = true;
            break;
        }
        let Some(path) = row_str(row, "path") else {
            skipped += 1;
            continue;
        };
        if !Path::new(path).starts_with(&user_agents_dir) {
            // Out-of-scope system job: not a malformed-row skip.
            continue;
        }
        let Some(label_raw) = row_str(row, "label") else {
            skipped += 1;
            continue;
        };
        let Some(label) = sanitize_label(label_raw) else {
            skipped += 1;
            continue;
        };
        let details = row_str(row, "program_arguments").unwrap_or("");
        items.insert(label.clone(), program_hash(&label, path, details));
    }

    for row in &startup_rows {
        if items.len() >= cap {
            capped = true;
            break;
        }
        let Some(kind) = row_str(row, "type") else {
            skipped += 1;
            continue;
        };
        let agent_kind = kind == "agent" || kind == "agent, legacy";
        if kind != "login item" && !agent_kind {
            // Out-of-scope ("app", "unknown", system daemons, ...).
            continue;
        }
        let (Some(name), Some(path)) = (row_str(row, "name"), row_str(row, "path")) else {
            skipped += 1;
            continue;
        };
        let in_scope = kind == "login item"
            || (agent_kind
                && (Path::new(path).starts_with(home)
                    || path.starts_with("/Library/LaunchAgents/")));
        if !in_scope {
            continue;
        }
        let Some(label) = sanitize_label(name) else {
            skipped += 1;
            continue;
        };
        items
            .entry(label.clone())
            .or_insert_with(|| program_hash(&label, path, kind));
    }

    let value = items
        .into_iter()
        .map(|(label, program_hash)| PersistenceItem {
            label,
            program_hash,
        })
        .collect();
    Ok(Parsed {
        value,
        skipped,
        capped,
    })
}

/// Classify current persistence items against the previous scan's
/// `(label, program_hash)` pairs. An empty previous set is the first
/// completed baseline: everything is `Baseline` and never fires.
pub fn classify_persistence(
    previous: &[(String, String)],
    current: &[PersistenceItem],
) -> Vec<PersistenceObservation> {
    let previous_map: BTreeMap<&str, &str> = previous
        .iter()
        .map(|(label, hash)| (label.as_str(), hash.as_str()))
        .collect();
    let mut out = Vec::new();
    for item in current {
        let change = match previous_map.get(item.label.as_str()) {
            None if previous_map.is_empty() => PersistenceChange::Baseline,
            None => PersistenceChange::New,
            Some(hash) if *hash == item.program_hash => PersistenceChange::Baseline,
            Some(_) => PersistenceChange::Changed,
        };
        out.push(PersistenceObservation {
            label: item.label.clone(),
            change,
        });
    }
    if !previous_map.is_empty() {
        let current_labels: BTreeSet<&str> = current.iter().map(|i| i.label.as_str()).collect();
        for label in previous_map.keys() {
            if !current_labels.contains(label) {
                out.push(PersistenceObservation {
                    label: (*label).to_string(),
                    change: PersistenceChange::Removed,
                });
            }
        }
    }
    out.sort_by(|a, b| a.label.cmp(&b.label));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const ME: u32 = 501;

    #[test]
    fn bind_classification_covers_loopback_wildcard_and_garbage() {
        assert_eq!(classify_bind("127.0.0.1"), BindClass::Loopback);
        assert_eq!(classify_bind("127.53.0.9"), BindClass::Loopback);
        assert_eq!(classify_bind("::1"), BindClass::Loopback);
        assert_eq!(classify_bind("0.0.0.0"), BindClass::NonLoopback);
        assert_eq!(classify_bind("::"), BindClass::NonLoopback);
        assert_eq!(classify_bind("192.168.1.20"), BindClass::NonLoopback);
        assert_eq!(classify_bind("fe80::1%en0"), BindClass::NonLoopback);
        assert_eq!(classify_bind("not-an-address"), BindClass::Unknown);
        assert_eq!(classify_bind(""), BindClass::Unknown);
    }

    #[test]
    fn listeners_filter_uid_dedupe_and_prefer_nonloopback() {
        let json = r#"[
          {"address":"127.0.0.1","port":"5432","protocol":"TCP","pid":"10","name":"postgres","uid":"501"},
          {"address":"0.0.0.0","port":"5432","protocol":"TCP","pid":"10","name":"postgres","uid":"501"},
          {"address":"127.0.0.1","port":"8080","protocol":"TCP","pid":"11","name":"/usr/local/bin/devserver","uid":"501"},
          {"address":"192.168.1.5","port":"9000","protocol":"TCP","pid":"12","name":"/opt/tool/bin/agent","uid":"501"},
          {"address":"10.0.0.2","port":"22","protocol":"TCP","pid":"13","name":"sshd","uid":"0"},
          {"address":"127.0.0.1","port":"70000","protocol":"TCP","pid":"14","name":"bogus","uid":"501"},
          {"address":"127.0.0.1","port":3000,"protocol":"TCP","pid":"15","name":"","uid":"501"}
        ]"#;
        let parsed = parse_listeners(json, 100, ME).unwrap();
        assert_eq!(parsed.skipped, 1); // out-of-range port; other-uid row is scope, not skip
        assert_eq!(
            parsed.value,
            vec![
                ListenerObservation {
                    label: "agent".into(),
                    bind_class: BindClass::NonLoopback,
                    port: 9000,
                },
                ListenerObservation {
                    label: "devserver".into(),
                    bind_class: BindClass::Loopback,
                    port: 8080,
                },
                ListenerObservation {
                    label: "postgres".into(),
                    bind_class: BindClass::NonLoopback,
                    port: 5432,
                },
                ListenerObservation {
                    label: "unknown-process".into(),
                    bind_class: BindClass::Loopback,
                    port: 3000,
                },
            ]
        );
    }

    #[test]
    fn listeners_fail_closed_on_bad_shape_and_cap() {
        assert!(parse_listeners("{}", 10, ME).is_err());
        assert!(parse_listeners("not json", 10, ME).is_err());
        let json = r#"[{"address":"127.0.0.1","port":"1","name":"a","uid":"501"},
                         {"address":"127.0.0.1","port":"2","name":"b","uid":"501"}]"#;
        let parsed = parse_listeners(json, 1, ME).unwrap();
        assert!(parsed.capped);
        assert_eq!(parsed.value.len(), 1);
    }

    #[test]
    fn apps_parse_identity_version_and_location() {
        let home = Path::new("/Users/dev");
        let json = r#"[
          {"name":"Foo","bundle_identifier":"com.example.foo","bundle_short_version":"1.2.3","path":"/Applications/Foo.app"},
          {"name":"Bar","bundle_identifier":"","bundle_short_version":"not a version!","path":"/Users/dev/Applications/Bar.app"},
          {"name":"Baz","bundle_identifier":"com.example.baz","bundle_short_version":"","path":"/opt/baz/Baz.app"},
          {"bundle_short_version":"9.9","path":"/Applications/NoName.app"}
        ]"#;
        let parsed = parse_apps(json, 100, home).unwrap();
        assert_eq!(parsed.skipped, 1);
        assert_eq!(parsed.value.len(), 3);
        assert_eq!(parsed.value[0].canonical_name, "com.example.foo");
        assert_eq!(parsed.value[0].version.as_deref(), Some("1.2.3"));
        assert_eq!(parsed.value[0].location_label, "system_applications");
        assert_eq!(parsed.value[0].source, APPS_ID);
        assert_eq!(parsed.value[0].kind, AssetKind::System);
        // Empty bundle id falls back to name; invalid version is unknown.
        assert_eq!(parsed.value[1].canonical_name, "Bar");
        assert_eq!(parsed.value[1].version, None);
        assert_eq!(parsed.value[1].location_label, "user_applications");
        assert_eq!(parsed.value[2].location_label, "other_applications");
    }

    #[test]
    fn persistence_scope_filters_system_items() {
        let home = Path::new("/Users/dev");
        let launchd = r#"[
          {"label":"com.example.user-agent","path":"/Users/dev/Library/LaunchAgents/com.example.user-agent.plist","program_arguments":"/usr/bin/true"},
          {"label":"com.apple.system-agent","path":"/System/Library/LaunchAgents/com.apple.x.plist","program_arguments":"/usr/sbin/syslogd"},
          {"label":"com.example.daemon","path":"/Library/LaunchDaemons/com.example.d.plist","program_arguments":"/usr/bin/d"}
        ]"#;
        let startup = r#"[
          {"name":"My Login App","path":"/Applications/My Login App.app","type":"login item"},
          {"name":"user.helper","path":"/Users/dev/Library/LaunchAgents/user.helper.plist","type":"agent, legacy"},
          {"name":"SystemTool","path":"/Library/LaunchAgents/com.vendor.tool.plist","type":"agent"},
          {"name":"SomeApp","path":"/Applications/SomeApp.app","type":"app"},
          {"name":"com.example.user-agent","path":"/Users/dev/Library/LaunchAgents/duplicate.plist","type":"agent"}
        ]"#;
        let parsed = parse_persistence(launchd, startup, 100, home).unwrap();
        let labels: Vec<&str> = parsed.value.iter().map(|i| i.label.as_str()).collect();
        assert_eq!(
            labels,
            vec![
                "My Login App",
                "SystemTool",
                "com.example.user-agent",
                "user.helper"
            ]
        );
        // Hashes are opaque: 64 hex chars, no path material.
        for item in &parsed.value {
            assert_eq!(item.program_hash.len(), 64);
            assert!(item.program_hash.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn persistence_classification_baseline_new_changed_removed() {
        let item = |label: &str, hash: &str| PersistenceItem {
            label: label.into(),
            program_hash: hash.into(),
        };
        // First scan: empty previous -> all baseline, never fires.
        let first = classify_persistence(&[], &[item("a", "h1"), item("b", "h2")]);
        assert!(
            first
                .iter()
                .all(|o| o.change == PersistenceChange::Baseline)
        );
        // Later scan: same/new/changed/removed.
        let previous = vec![
            ("a".to_string(), "h1".to_string()),
            ("gone".to_string(), "h9".to_string()),
            ("b".to_string(), "h2".to_string()),
        ];
        let out = classify_persistence(
            &previous,
            &[item("a", "h1"), item("b", "h2-changed"), item("c", "h3")],
        );
        let by_label: Vec<(&str, PersistenceChange)> =
            out.iter().map(|o| (o.label.as_str(), o.change)).collect();
        assert_eq!(
            by_label,
            vec![
                ("a", PersistenceChange::Baseline),
                ("b", PersistenceChange::Changed),
                ("c", PersistenceChange::New),
                ("gone", PersistenceChange::Removed),
            ]
        );
    }

    #[test]
    fn collect_without_binary_is_unsupported_not_partial() {
        let ctx = CollectorContext {
            home: PathBuf::from("/nonexistent-home"),
            approved_project_roots: Vec::new(),
            max_entries: 100,
        };
        let collector = OsqueryCollector::with_binary(None);
        let (output, coverage) = collector.collect(&ctx);
        assert!(output.apps.is_empty());
        assert!(output.listeners.is_empty());
        assert!(output.persistence_items.is_empty());
        assert_eq!(coverage.len(), 3);
        assert!(
            coverage
                .iter()
                .all(|c| c.status == CoverageStatus::Unsupported
                    && c.reason_code.as_deref() == Some("osquery_unavailable"))
        );
    }

    #[test]
    fn collect_with_failing_binary_is_partial_not_panic() {
        let ctx = CollectorContext {
            home: PathBuf::from("/nonexistent-home"),
            approved_project_roots: Vec::new(),
            max_entries: 100,
        };
        // /bin/false exits non-zero for every query.
        let collector = OsqueryCollector::with_binary(Some(PathBuf::from("/bin/false")));
        let (output, coverage) = collector.collect(&ctx);
        assert!(output.listeners.is_empty());
        assert_eq!(coverage.len(), 3);
        assert!(coverage.iter().all(|c| c.status == CoverageStatus::Partial));
    }

    #[test]
    fn validate_binary_rejects_relative_and_writable() {
        assert!(validate_binary(Path::new("relative/osqueryi")).is_none());
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("osqueryi");
        std::fs::write(&file, b"fake").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(validate_binary(&file).is_none(), "world-writable must fail");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(validate_binary(&file).is_some());
        // A symlink to a valid binary validates and keeps its own
        // (argv[0]-significant) name.
        let link = dir.path().join("osqueryi-link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(validate_binary(&link), Some(link.clone()));
    }
}
