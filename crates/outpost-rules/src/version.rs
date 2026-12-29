//! Ecosystem-aware version semantics for advisory matching.
//!
//! Never lexical string comparison: npm/Cargo use SemVer 2.0, PyPI uses a
//! bounded PEP 440 implementation, editors/Homebrew require exact curated
//! versions, and unsupported ecosystems yield no definitive match.

use std::cmp::Ordering;

use outpost_core::{Advisory, AdvisorySource};

/// Result of matching one advisory against one installed asset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchOutcome {
    /// Advisory explicitly covers this ecosystem/name/version.
    Match,
    /// Advisory does not apply or the asset is outside its ranges.
    NoMatch,
    /// Version/range data could not be interpreted definitively. Callers must
    /// not treat this as cleared (fail closed).
    Indeterminate,
}

/// Normalize a supported ecosystem identifier. Unsupported ecosystems return
/// `None` and are never matched by heuristic.
pub fn normalize_ecosystem(raw: &str) -> Option<&'static str> {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "npm" | "node" | "nodejs" => Some("npm"),
        "pypi" | "pip" | "python" => Some("pypi"),
        "crates.io" | "cargo" | "rust" => Some("cargo"),
        "homebrew" | "brew" => Some("homebrew"),
        "go" => Some("go"),
        "vscode" => Some("vscode"),
        "cursor" => Some("cursor"),
        _ => None,
    }
}

/// Canonicalize a package name for the given normalized ecosystem.
/// PyPI implements PEP 503 (`[-_.]+` collapsed to `-`, lowercase).
pub fn normalize_package_name(normalized_ecosystem: &str, name: &str) -> Option<String> {
    let name = name.trim();
    if name.is_empty() || name.len() > 214 {
        return None;
    }
    let out = match normalized_ecosystem {
        "pypi" => {
            let lower = name.to_ascii_lowercase();
            let mut out = String::with_capacity(lower.len());
            let mut in_sep = false;
            for ch in lower.chars() {
                if matches!(ch, '-' | '_' | '.') {
                    if !in_sep {
                        out.push('-');
                    }
                    in_sep = true;
                } else {
                    if !(ch.is_ascii_alphanumeric()) {
                        return None;
                    }
                    out.push(ch);
                    in_sep = false;
                }
            }
            out
        }
        "npm" | "homebrew" | "vscode" | "cursor" => {
            if !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '/'))
            {
                return None;
            }
            name.to_ascii_lowercase()
        }
        "cargo" | "go" => {
            if !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
            {
                return None;
            }
            name.to_string()
        }
        _ => return None,
    };
    Some(out)
}

/// Canonicalize a VS Code/Cursor extension identity (`publisher.name`).
pub fn normalize_editor_identity(publisher: &str, name: &str) -> Option<String> {
    let p = publisher.trim().to_ascii_lowercase();
    let n = name.trim().to_ascii_lowercase();
    if p.is_empty()
        || n.is_empty()
        || p.len() + n.len() > 200
        || !p
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        || !n
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return None;
    }
    Some(format!("{p}.{n}"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PreId {
    Num(u64),
    Alpha(String),
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (PreId::Num(a), PreId::Num(b)) => a.cmp(b),
            (PreId::Num(_), PreId::Alpha(_)) => Ordering::Less,
            (PreId::Alpha(_), PreId::Num(_)) => Ordering::Greater,
            (PreId::Alpha(a), PreId::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SemverVersion {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreId>,
}

impl Ord for SemverVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then(self.minor.cmp(&other.minor))
            .then(self.patch.cmp(&other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                // A release has higher precedence than a pre-release.
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for SemverVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_semver(raw: &str, allow_v: bool) -> Option<SemverVersion> {
    let mut s = raw.trim();
    if allow_v && let Some(rest) = s.strip_prefix('v').or_else(|| s.strip_prefix('V')) {
        s = rest;
    }
    if s.is_empty() || s.len() > 128 {
        return None;
    }
    let (core_and_pre, build) = match s.split_once('+') {
        Some((left, right)) => {
            if right.is_empty()
                || !right.split('.').all(|p| {
                    !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                })
            {
                return None;
            }
            (left, true)
        }
        None => (s, false),
    };
    let _ = build;
    let (core, pre_str) = match core_and_pre.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (core_and_pre, None),
    };
    let mut parts = core.split('.');
    let major = parse_semver_num(parts.next()?)?;
    let minor = parse_semver_num(parts.next()?)?;
    let patch = parse_semver_num(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    let mut pre = Vec::new();
    if let Some(pre_str) = pre_str {
        if pre_str.is_empty() {
            return None;
        }
        for ident in pre_str.split('.') {
            if ident.is_empty() || !ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return None;
            }
            if ident.chars().all(|c| c.is_ascii_digit()) {
                if ident.len() > 1 && ident.starts_with('0') {
                    return None;
                }
                pre.push(PreId::Num(ident.parse::<u64>().ok()?));
            } else {
                pre.push(PreId::Alpha(ident.to_string()));
            }
        }
    }
    Some(SemverVersion {
        major,
        minor,
        patch,
        pre,
    })
}

fn parse_semver_num(part: &str) -> Option<u64> {
    if part.is_empty() || part.len() > 18 {
        return None;
    }
    if !part.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse::<u64>().ok()
}

/// Bounded PEP 440 version. Local labels are validated and ignored for range
/// comparison (public version ordering); epoch, release, pre/post/dev follow
/// PEP 440 ordering.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pep440Version {
    epoch: u64,
    release: Vec<u64>,
    pre: Option<(u8, u64)>,
    post: Option<u64>,
    dev: Option<u64>,
    /// Normalized local-version segments: `(is_numeric, value)`.
    local: Vec<(bool, String)>,
}

fn strip_sep(s: &str) -> &str {
    s.strip_prefix(['-', '_', '.']).unwrap_or(s)
}

fn take_digits(s: &str) -> Option<(u64, &str)> {
    let end = s
        .char_indices()
        .take_while(|(_, c)| c.is_ascii_digit())
        .last()
        .map(|(i, c)| i + c.len_utf8())
        .unwrap_or(0);
    if end == 0 {
        return None;
    }
    let (digits, rest) = s.split_at(end);
    if digits.len() > 18 {
        return None;
    }
    Some((digits.parse::<u64>().ok()?, rest))
}

fn take_optional_num(s: &str) -> Option<(u64, &str)> {
    if let Some(rest) = s.strip_prefix(['-', '_', '.']) {
        // A separator followed by a number is an explicit segment number.
        if let Some((n, r)) = take_digits(rest) {
            return Some((n, r));
        }
        // Separator followed by another tag is left for the next segment.
        if rest.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
            return Some((0, s));
        }
        return None;
    }
    if let Some((n, r)) = take_digits(s) {
        return Some((n, r));
    }
    Some((0, s))
}

fn take_tag<'a>(s: &'a str, tags: &[(&str, u8)]) -> Option<(u8, &'a str)> {
    let rest = strip_sep(s);
    for (tag, value) in tags {
        if let Some(after) = rest.strip_prefix(tag) {
            let boundary = after
                .chars()
                .next()
                .is_none_or(|c| !c.is_ascii_alphabetic());
            if boundary {
                return Some((*value, after));
            }
        }
    }
    None
}

fn parse_pep440(raw: &str) -> Option<Pep440Version> {
    let mut s = raw.trim();
    if s.len() > 128 || s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('v').or_else(|| s.strip_prefix('V')) {
        s = rest;
    }
    // Local version label: validated and normalized for ordering.
    let mut local: Vec<(bool, String)> = Vec::new();
    if let Some((public, raw_local)) = s.split_once('+') {
        if raw_local.is_empty()
            || !raw_local
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return None;
        }
        for seg in raw_local.split(['.', '-', '_']) {
            if seg.is_empty() {
                return None;
            }
            let seg_lower = seg.to_ascii_lowercase();
            if seg_lower.chars().all(|c| c.is_ascii_digit()) {
                let trimmed = seg_lower.trim_start_matches('0');
                local.push((
                    true,
                    if trimmed.is_empty() {
                        "0".into()
                    } else {
                        trimmed.into()
                    },
                ));
            } else if seg_lower.chars().all(|c| c.is_ascii_alphabetic()) {
                local.push((false, seg_lower));
            } else {
                return None;
            }
        }
        s = public;
    }
    let mut lower = s.to_ascii_lowercase();
    // Epoch.
    let mut epoch = 0u64;
    if let Some((epoch_str, rest)) = lower.split_once('!') {
        if epoch_str.is_empty() || !epoch_str.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        epoch = epoch_str.parse::<u64>().ok()?;
        lower = rest.to_string();
    }
    // Release segment.
    let mut release = Vec::new();
    let mut rest = lower.as_str();
    loop {
        let digits_end = rest
            .char_indices()
            .take_while(|(_, c)| c.is_ascii_digit())
            .last()
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        if digits_end == 0 {
            return None;
        }
        let (digits, after) = rest.split_at(digits_end);
        if digits.len() > 18 {
            return None;
        }
        release.push(digits.parse::<u64>().ok()?);
        if let Some(after_dot) = after.strip_prefix('.')
            && after_dot.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            rest = after_dot;
            continue;
        }
        rest = after;
        break;
    }
    let mut pre = None;
    let mut post = None;
    let mut dev = None;

    // Optional pre-release: a|alpha|b|beta|c|rc|pre|preview.
    const PRE_TAGS: &[(&str, u8)] = &[
        ("alpha", 0),
        ("beta", 1),
        ("preview", 2),
        ("pre", 2),
        ("rc", 2),
        ("a", 0),
        ("b", 1),
        ("c", 2),
    ];
    if !rest.is_empty() {
        let candidate = strip_sep(rest);
        if let Some((kind, after)) = take_tag(candidate, PRE_TAGS) {
            let (num, after) = take_optional_num(after)?;
            pre = Some((kind, num));
            rest = after;
        }
    }
    // Implicit post release `-N`.
    if (pre.is_some() || post.is_some() || dev.is_some() || !rest.is_empty())
        && let Some(after_dash) = rest.strip_prefix('-')
        && after_dash
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit())
    {
        let (n, after) = take_digits(after_dash)?;
        post = Some(n);
        rest = after;
    }
    if !rest.is_empty() {
        const POST_TAGS: &[(&str, u8)] = &[("post", 0), ("rev", 0), ("r", 0)];
        let candidate = strip_sep(rest);
        if let Some((_, after)) = take_tag(candidate, POST_TAGS) {
            let (n, after) = take_optional_num(after)?;
            post = Some(n);
            rest = after;
        }
    }
    if !rest.is_empty() {
        const DEV_TAGS: &[(&str, u8)] = &[("dev", 0)];
        let candidate = strip_sep(rest);
        if let Some((_, after)) = take_tag(candidate, DEV_TAGS) {
            let (n, after) = take_optional_num(after)?;
            dev = Some(n);
            rest = after;
        }
    }
    if !rest.is_empty() {
        return None;
    }
    Some(Pep440Version {
        epoch,
        release,
        pre,
        post,
        dev,
        local,
    })
}

fn cmp_pep440(a: &Pep440Version, b: &Pep440Version) -> Ordering {
    fn pre_key(v: &Pep440Version) -> (i8, u8, u64) {
        match v.pre {
            Some((kind, n)) => (0, kind, n),
            None if v.dev.is_some() && v.post.is_none() => (-1, 0, 0),
            None => (2, 0, 0),
        }
    }
    fn post_key(v: &Pep440Version) -> (u8, u64) {
        match v.post {
            Some(n) => (1, n),
            None => (0, 0),
        }
    }
    fn dev_key(v: &Pep440Version) -> (u8, u64) {
        match v.dev {
            Some(n) => (0, n),
            None => (1, 0),
        }
    }
    fn cmp_release(a: &[u64], b: &[u64]) -> Ordering {
        let len = a.len().max(b.len());
        for i in 0..len {
            let av = a.get(i).copied().unwrap_or(0);
            let bv = b.get(i).copied().unwrap_or(0);
            match av.cmp(&bv) {
                Ordering::Equal => continue,
                other => return other,
            }
        }
        Ordering::Equal
    }
    fn cmp_local(a: &[(bool, String)], b: &[(bool, String)]) -> Ordering {
        match (a.is_empty(), b.is_empty()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            (false, false) => {}
        }
        for (av, bv) in a.iter().zip(b.iter()) {
            let ord = match (av.0, bv.0) {
                (true, true) => av.1.len().cmp(&bv.1.len()).then_with(|| av.1.cmp(&bv.1)),
                (false, false) => av.1.cmp(&bv.1),
                // Numeric local segments sort after alphanumeric ones.
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
            };
            if ord != Ordering::Equal {
                return ord;
            }
        }
        a.len().cmp(&b.len())
    }
    a.epoch
        .cmp(&b.epoch)
        .then_with(|| cmp_release(&a.release, &b.release))
        .then_with(|| pre_key(a).cmp(&pre_key(b)))
        .then_with(|| post_key(a).cmp(&post_key(b)))
        .then_with(|| dev_key(a).cmp(&dev_key(b)))
        .then_with(|| cmp_local(&a.local, &b.local))
}

/// Comparison scheme derived from the normalized ecosystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scheme {
    Semver { allow_v: bool },
    Pep440,
    Exact,
}

fn scheme_for(ecosystem: &str) -> Option<Scheme> {
    match ecosystem {
        "npm" | "cargo" => Some(Scheme::Semver { allow_v: false }),
        "go" => Some(Scheme::Semver { allow_v: true }),
        "pypi" => Some(Scheme::Pep440),
        "homebrew" | "vscode" | "cursor" => Some(Scheme::Exact),
        _ => None,
    }
}

fn compare_versions(ecosystem: &str, a: &str, b: &str) -> Option<Ordering> {
    match scheme_for(ecosystem)? {
        Scheme::Semver { allow_v } => {
            let av = parse_semver(a, allow_v)?;
            let bv = parse_semver(b, allow_v)?;
            Some(av.cmp(&bv))
        }
        Scheme::Pep440 => {
            let av = parse_pep440(a)?;
            let bv = parse_pep440(b)?;
            Some(cmp_pep440(&av, &bv))
        }
        Scheme::Exact => {
            let a = a.trim();
            let b = b.trim();
            if a.is_empty() || b.is_empty() {
                None
            } else {
                Some(a.cmp(b))
            }
        }
    }
}

/// Public helper used by tests and diagnostics: compare two versions for an
/// ecosystem. Returns `None` for unsupported ecosystems or unparseable input.
pub fn compare_ecosystem_versions(ecosystem: &str, a: &str, b: &str) -> Option<Ordering> {
    let eco = normalize_ecosystem(ecosystem)?;
    compare_versions(eco, a, b)
}

fn matches_single_cmp(ordering: Ordering, op: &str) -> bool {
    match op {
        ">=" => ordering != Ordering::Less,
        "<=" => ordering != Ordering::Greater,
        ">" => ordering == Ordering::Greater,
        "<" => ordering == Ordering::Less,
        "=" | "==" => ordering == Ordering::Equal,
        _ => false,
    }
}

/// Parse a GitHub-style comparator range like `>= 1.0.0, < 2.0.0`.
/// Returns `None` if unsupported syntax is present (indeterminate, not false).
fn version_range_matches(range: &str, ecosystem: &str, version: &str) -> Option<bool> {
    let scheme = scheme_for(ecosystem)?;
    let mut rest = range.trim();
    if rest.is_empty() {
        return None;
    }
    let mut saw_comparator = false;
    while !rest.is_empty() {
        // Skip separators.
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ',' || c == ';');
        if rest.is_empty() {
            break;
        }
        let op = if rest.starts_with(">=") {
            ">="
        } else if rest.starts_with("<=") {
            "<="
        } else if rest.starts_with("==") {
            "=="
        } else if rest.starts_with('>') {
            ">"
        } else if rest.starts_with('<') {
            "<"
        } else if rest.starts_with('=') {
            "="
        } else {
            ""
        };
        if !op.is_empty() {
            rest = &rest[op.len()..];
            rest = rest.trim_start();
        }
        let end = rest
            .char_indices()
            .find(|(_, c)| c.is_whitespace() || *c == ',')
            .map(|(i, _)| i)
            .unwrap_or(rest.len());
        let token = &rest[..end];
        if token.is_empty() {
            return None;
        }
        // Range syntax characters not understood by exact comparators.
        if token
            .chars()
            .any(|c| matches!(c, '*' | '|' | '^' | '~' | '<' | '>' | '=' | '!'))
        {
            return None;
        }
        if scheme == Scheme::Exact && !op.is_empty() && op != "=" && op != "==" {
            return None;
        }
        let ord = compare_versions(ecosystem, version, token)?;
        let effective_op = if op.is_empty() { "=" } else { op };
        if !matches_single_cmp(ord, effective_op) {
            return Some(false);
        }
        saw_comparator = true;
        rest = &rest[end..];
    }
    if saw_comparator { Some(true) } else { None }
}

fn range_matches(
    ecosystem: &str,
    range: &outpost_core::AdvisoryRange,
    version: &str,
) -> Option<bool> {
    let range_type = range.range_type.trim().to_ascii_uppercase();
    match range_type.as_str() {
        "SEMVER" => {
            // SemVer ranges apply to SemVer ecosystems only.
            let scheme = scheme_for(ecosystem)?;
            match scheme {
                Scheme::Semver { allow_v } => {
                    let _ = parse_semver(version, allow_v)?;
                    eval_events(&range.events, |raw| {
                        let b = parse_semver(raw, allow_v)?;
                        Some(parse_semver(version, allow_v)?.cmp(&b))
                    })
                }
                _ => None,
            }
        }
        "ECOSYSTEM" => {
            let scheme = scheme_for(ecosystem)?;
            if scheme == Scheme::Exact {
                return None;
            }
            // Ensure the version parses under the ecosystem scheme first.
            match scheme {
                Scheme::Semver { allow_v } => {
                    parse_semver(version, allow_v)?;
                }
                Scheme::Pep440 => {
                    parse_pep440(version)?;
                }
                Scheme::Exact => unreachable!(),
            }
            eval_events(&range.events, |raw| {
                compare_versions(ecosystem, version, raw)
            })
        }
        // GIT and unknown range types are not evaluated.
        _ => None,
    }
}

fn eval_events<F>(events: &[outpost_core::AdvisoryEvent], cmp: F) -> Option<bool>
where
    F: Fn(&str) -> Option<Ordering>,
{
    if events.is_empty() {
        return None;
    }
    let mut affected = false;
    for event in events {
        let kind = event.kind.trim().to_ascii_lowercase();
        let value = event.value.trim();
        match kind.as_str() {
            "introduced" => {
                if value == "0" {
                    affected = true;
                } else {
                    let ord = cmp(value)?;
                    // version >= introduced
                    if ord != Ordering::Less {
                        affected = true;
                    }
                }
            }
            "fixed" => {
                let ord = cmp(value)?;
                // version >= fixed
                if ord != Ordering::Less {
                    affected = false;
                }
            }
            "last_affected" => {
                let ord = cmp(value)?;
                // version > last_affected
                if ord == Ordering::Greater {
                    affected = false;
                }
            }
            "limit" => {
                let ord = cmp(value)?;
                // version >= limit
                if ord != Ordering::Less {
                    affected = false;
                }
            }
            _ => return None,
        }
    }
    Some(affected)
}

/// Match one advisory against a toolchain asset using ecosysyem-aware version
/// semantics. Withdrawn advisories and CISA KEV records never match an asset
/// directly (KEV is applied as an escalation in the advisory rule).
pub fn advisory_matches_asset(
    advisory: &Advisory,
    asset_ecosystem: &str,
    asset_name: &str,
    asset_version: Option<&str>,
) -> MatchOutcome {
    if advisory.is_withdrawn() || advisory.source == AdvisorySource::CisaKev {
        return MatchOutcome::NoMatch;
    }
    let Some(eco) = normalize_ecosystem(&advisory.ecosystem) else {
        return MatchOutcome::NoMatch;
    };
    if matches!(eco, "vscode" | "cursor") {
        return MatchOutcome::NoMatch;
    }
    let Some(asset_eco) = normalize_ecosystem(asset_ecosystem) else {
        return MatchOutcome::NoMatch;
    };
    if eco != asset_eco {
        return MatchOutcome::NoMatch;
    }
    let Some(adv_name) = normalize_package_name(eco, &advisory.canonical_name) else {
        return MatchOutcome::NoMatch;
    };
    let Some(asset_name_norm) = normalize_package_name(eco, asset_name) else {
        return MatchOutcome::NoMatch;
    };
    if adv_name != asset_name_norm {
        return MatchOutcome::NoMatch;
    }
    let Some(version) = asset_version.map(str::trim).filter(|v| !v.is_empty()) else {
        return MatchOutcome::Indeterminate;
    };
    let scheme = scheme_for(eco);
    if scheme.is_none() {
        return MatchOutcome::NoMatch;
    }

    let mut saw_criterion = false;
    let mut indeterminate = false;

    if !advisory.affected_versions.is_empty() {
        saw_criterion = true;
        if advisory
            .affected_versions
            .iter()
            .any(|v| v.trim() == version)
        {
            return MatchOutcome::Match;
        }
    }
    for range in &advisory.ranges {
        saw_criterion = true;
        match range_matches(eco, range, version) {
            Some(true) => return MatchOutcome::Match,
            Some(false) => {}
            None => indeterminate = true,
        }
    }
    if let Some(range) = advisory.version_range.as_deref() {
        let trimmed = range.trim();
        if !trimmed.is_empty() {
            saw_criterion = true;
            match version_range_matches(trimmed, eco, version) {
                Some(true) => return MatchOutcome::Match,
                Some(false) => {}
                None => indeterminate = true,
            }
        }
    }
    if indeterminate {
        MatchOutcome::Indeterminate
    } else if saw_criterion {
        MatchOutcome::NoMatch
    } else {
        MatchOutcome::Indeterminate
    }
}

/// Exact curated matching for editor extension advisories.
///
/// Requires the advisory ecosystem to be `vscode` or `cursor`, the canonical
/// `publisher.name` identity to match exactly (case-insensitive) and the
/// installed version to be explicitly listed (or an exact literal range).
pub fn editor_advisory_matches(
    advisory: &Advisory,
    editor_ecosystem: &str,
    canonical_name: &str,
    version: Option<&str>,
) -> MatchOutcome {
    if advisory.is_withdrawn() || advisory.source == AdvisorySource::CisaKev {
        return MatchOutcome::NoMatch;
    }
    let adv_eco = advisory.ecosystem.trim().to_ascii_lowercase();
    let editor_eco = editor_ecosystem.trim().to_ascii_lowercase();
    if !matches!(adv_eco.as_str(), "vscode" | "cursor") || adv_eco != editor_eco {
        return MatchOutcome::NoMatch;
    }
    let adv_name = advisory.canonical_name.trim().to_ascii_lowercase();
    let name = canonical_name.trim().to_ascii_lowercase();
    if adv_name != name || adv_name.is_empty() {
        return MatchOutcome::NoMatch;
    }
    let Some(version) = version.map(str::trim).filter(|v| !v.is_empty()) else {
        return MatchOutcome::Indeterminate;
    };
    let mut saw_criterion = false;
    if !advisory.affected_versions.is_empty() {
        saw_criterion = true;
        if advisory
            .affected_versions
            .iter()
            .any(|v| v.trim() == version)
        {
            return MatchOutcome::Match;
        }
    }
    if let Some(range) = advisory.version_range.as_deref() {
        let trimmed = range.trim();
        if !trimmed.is_empty() {
            saw_criterion = true;
            if trimmed
                .chars()
                .any(|c| matches!(c, '<' | '>' | '=' | '*' | '^' | '~' | '|'))
            {
                return MatchOutcome::Indeterminate;
            }
            if trimmed == version {
                return MatchOutcome::Match;
            }
        }
    }
    if !advisory.ranges.is_empty() {
        // SemVer range interpretation is not used for curated editor maps.
        return MatchOutcome::Indeterminate;
    }
    if saw_criterion {
        MatchOutcome::NoMatch
    } else {
        MatchOutcome::Indeterminate
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use outpost_core::{AdvisoryEvent, AdvisoryRange};

    fn advisory(ecosystem: &str, name: &str) -> Advisory {
        Advisory {
            source: AdvisorySource::Osv,
            source_id: "OSV-TEST-0001".into(),
            aliases: vec!["CVE-2099-00001".into()],
            ecosystem: ecosystem.into(),
            canonical_name: name.into(),
            version_range: None,
            severity: Some("high".into()),
            published: None,
            modified: None,
            withdrawn: None,
            ref_url: None,
            attribution: Some("TEST FIXTURE".into()),
            fetched_at: Utc::now(),
            ranges: vec![],
            affected_versions: vec![],
        }
    }

    fn range(range_type: &str, events: &[(&str, &str)]) -> AdvisoryRange {
        AdvisoryRange {
            range_type: range_type.into(),
            events: events
                .iter()
                .map(|(k, v)| AdvisoryEvent {
                    kind: k.to_string(),
                    value: v.to_string(),
                })
                .collect(),
        }
    }

    #[test]
    fn semver_orders_prerelease_and_build() {
        assert_eq!(
            compare_ecosystem_versions("npm", "1.0.0-alpha", "1.0.0-alpha.1"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_ecosystem_versions("npm", "1.0.0-alpha.1", "1.0.0-alpha.beta"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_ecosystem_versions("npm", "1.0.0-beta.2", "1.0.0-beta.11"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_ecosystem_versions("npm", "1.0.0-rc.1", "1.0.0"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_ecosystem_versions("cargo", "1.2.3+build.5", "1.2.3+build.9"),
            Some(Ordering::Equal)
        );
        assert_eq!(
            compare_ecosystem_versions("npm", "1.10.0", "1.9.9"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_ecosystem_versions("npm", "1.0", "1.0.0"), None);
        assert_eq!(
            compare_ecosystem_versions("go", "v1.2.3", "v1.2.4"),
            Some(Ordering::Less)
        );
    }

    #[test]
    fn pep440_orders_epochs_pre_post_dev_and_local() {
        let ordered = [
            "1.0.dev1",
            "1.0a1",
            "1.0a2.dev1",
            "1.0a2",
            "1.0b1",
            "1.0rc1",
            "1.0",
            "1.0+local.1",
            "1.0.post1.dev1",
            "1.0.post1",
            "1!0.1",
        ];
        for pair in ordered.windows(2) {
            assert_eq!(
                compare_ecosystem_versions("pypi", pair[0], pair[1]),
                Some(Ordering::Less),
                "{} should be < {}",
                pair[0],
                pair[1]
            );
        }
        assert_eq!(
            compare_ecosystem_versions("pypi", "1.0-1", "1.0.post1"),
            Some(Ordering::Equal)
        );
        assert_eq!(
            compare_ecosystem_versions("pypi", "1.0_alpha_2", "1.0a2"),
            Some(Ordering::Equal)
        );
    }

    #[test]
    fn canonicalization_pep503_npm_and_editor() {
        assert_eq!(
            normalize_package_name("pypi", "Foo_Bar..baz"),
            Some("foo-bar-baz".into())
        );
        assert_eq!(
            normalize_package_name("npm", "Left-Pad"),
            Some("left-pad".into())
        );
        assert_eq!(normalize_ecosystem("PyPI"), Some("pypi"));
        assert_eq!(normalize_ecosystem("crates.io"), Some("cargo"));
        assert_eq!(normalize_ecosystem("maven"), None);
        assert_eq!(
            normalize_editor_identity("MS-Python", "Python"),
            Some("ms-python.python".into())
        );
    }

    #[test]
    fn osv_semver_range_matches_introduced_fixed_and_prerelease() {
        let mut adv = advisory("npm", "left-pad");
        adv.ranges = vec![range(
            "SEMVER",
            &[("introduced", "1.0.0"), ("fixed", "1.2.0")],
        )];
        assert_eq!(
            advisory_matches_asset(&adv, "npm", "left-pad", Some("0.9.9")),
            MatchOutcome::NoMatch
        );
        assert_eq!(
            advisory_matches_asset(&adv, "npm", "left-pad", Some("1.0.0")),
            MatchOutcome::Match
        );
        assert_eq!(
            advisory_matches_asset(&adv, "npm", "left-pad", Some("1.1.9")),
            MatchOutcome::Match
        );
        assert_eq!(
            advisory_matches_asset(&adv, "npm", "left-pad", Some("1.2.0")),
            MatchOutcome::NoMatch
        );
        assert_eq!(
            advisory_matches_asset(&adv, "npm", "left-pad", Some("2.0.0-rc.1")),
            MatchOutcome::NoMatch
        );
    }

    #[test]
    fn osv_ecosystem_range_pypi_and_last_affected() {
        let mut adv = advisory("PyPI", "Requests");
        adv.ranges = vec![range(
            "ECOSYSTEM",
            &[("introduced", "2.0"), ("last_affected", "2.5")],
        )];
        assert_eq!(
            advisory_matches_asset(&adv, "pypi", "requests", Some("2.0")),
            MatchOutcome::Match
        );
        assert_eq!(
            advisory_matches_asset(&adv, "pypi", "requests", Some("2.5")),
            MatchOutcome::Match
        );
        assert_eq!(
            advisory_matches_asset(&adv, "pypi", "requests", Some("2.5.1")),
            MatchOutcome::NoMatch
        );
    }

    #[test]
    fn github_comparator_range_is_parsed_strictly() {
        let mut adv = advisory("npm", "left-pad");
        adv.source = AdvisorySource::GitHubAdvisory;
        adv.version_range = Some(">= 1.0.0, < 2.0.0".into());
        assert_eq!(
            advisory_matches_asset(&adv, "npm", "left-pad", Some("1.5.0")),
            MatchOutcome::Match
        );
        assert_eq!(
            advisory_matches_asset(&adv, "npm", "left-pad", Some("2.0.0")),
            MatchOutcome::NoMatch
        );
        adv.version_range = Some(">= 1.0.0 || < 0.5.0".into());
        assert_eq!(
            advisory_matches_asset(&adv, "npm", "left-pad", Some("1.5.0")),
            MatchOutcome::Indeterminate
        );
    }

    #[test]
    fn unsupported_ecosystem_git_range_and_unknown_version_are_not_matches() {
        let adv = advisory("Maven", "org.example:lib");
        assert_eq!(
            advisory_matches_asset(&adv, "maven", "org.example:lib", Some("1.0")),
            MatchOutcome::NoMatch
        );
        let mut git = advisory("cargo", "serde");
        git.ranges = vec![range("GIT", &[("introduced", "0"), ("fixed", "abc123")])];
        assert_eq!(
            advisory_matches_asset(&git, "cargo", "serde", Some("1.0.0")),
            MatchOutcome::Indeterminate
        );
        let mut simple = advisory("npm", "left-pad");
        simple.affected_versions = vec!["1.0.0".into()];
        assert_eq!(
            advisory_matches_asset(&simple, "npm", "left-pad", None),
            MatchOutcome::Indeterminate
        );
        assert_eq!(
            advisory_matches_asset(&simple, "npm", "other-package", Some("1.0.0")),
            MatchOutcome::NoMatch
        );
    }

    #[test]
    fn withdrawn_advisory_and_kev_never_match_assets_directly() {
        let mut adv = advisory("npm", "left-pad");
        adv.affected_versions = vec!["1.0.0".into()];
        adv.withdrawn = Some(Utc::now());
        assert_eq!(
            advisory_matches_asset(&adv, "npm", "left-pad", Some("1.0.0")),
            MatchOutcome::NoMatch
        );
        let mut kev = advisory("cve", "cve-2099-00001");
        kev.source = AdvisorySource::CisaKev;
        kev.ecosystem = "cve".into();
        assert_eq!(
            advisory_matches_asset(&kev, "cve", "cve-2099-00001", Some("1.0.0")),
            MatchOutcome::NoMatch
        );
    }

    #[test]
    fn editor_matching_is_exact_and_curated() {
        let mut adv = advisory("vscode", "ms-python.python");
        adv.source = AdvisorySource::Curated;
        adv.affected_versions = vec!["2024.1.0".into()];
        assert_eq!(
            editor_advisory_matches(&adv, "vscode", "ms-python.python", Some("2024.1.0")),
            MatchOutcome::Match
        );
        assert_eq!(
            editor_advisory_matches(&adv, "vscode", "ms-python.python", Some("2024.2.0")),
            MatchOutcome::NoMatch
        );
        assert_eq!(
            editor_advisory_matches(&adv, "cursor", "ms-python.python", Some("2024.1.0")),
            MatchOutcome::NoMatch
        );
        assert_eq!(
            editor_advisory_matches(&adv, "vscode", "ms-python.python", None),
            MatchOutcome::Indeterminate
        );
        assert_eq!(
            editor_advisory_matches(&adv, "vscode", "other.python", Some("2024.1.0")),
            MatchOutcome::NoMatch
        );
    }
}
