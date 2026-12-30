//! REL04. No network, process launch, system inventory or real data.

use chrono::Utc;
use outpost_core::{
    AdvisorySource, CollectorCoverage, CoverageStatus, FindingLifecycle, Scan, ScanId, ScanState,
    ScanTrigger,
};
use outpost_daemon::ScanPipeline;
use outpost_intel::{CommandOutput, CommandRunner, IntelConsent, IntelError, LiveFetcher};
use outpost_rules::{RuleEngine, RuleInputs, advisories::ToolchainAsset};
use outpost_storage::{Database, EvaluatedRule, ObservedFinding, ScanCommit, ScanCommitResult};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

const SOURCE: AdvisorySource = AdvisorySource::GitHubAdvisory;
const OLD: &str = "GHSA-0000-0000-0000";

struct Pages(AtomicUsize);

impl CommandRunner for Pages {
    fn run(
        &self,
        _: &str,
        _: &[String],
        _: Duration,
        _: usize,
    ) -> Result<CommandOutput, IntelError> {
        // Two valid but different 100-row responses. The old record falls off
        // the page without any upstream withdrawal. No actual curl is invoked.
        let offset = self.0.fetch_add(1, Ordering::SeqCst);
        let rows: Vec<_> = (offset..offset + 100)
            .map(|i| {
                serde_json::json!({
                    "ghsa_id": format!("GHSA-0000-0000-{i:04}"),
                    "severity": "HIGH",
                    "vulnerabilities": [{
                        "package": {"ecosystem": "npm", "name": format!("synthetic-{i}")},
                        "vulnerable_version_range": ">= 1.0.0, < 1.2.0"
                    }]
                })
            })
            .collect();
        Ok(CommandOutput {
            exit_code: Some(0),
            stdout: serde_json::to_vec(&rows).unwrap(),
        })
    }
}

fn commit(pipeline: &ScanPipeline, exact_ref: bool, complete: bool) -> ScanCommitResult {
    // Mirror scan.rs load_intel and rule_finding while avoiding all host collectors.
    let mut inputs = RuleInputs {
        intel_available: pipeline
            .intel_status()
            .unwrap()
            .sources
            .iter()
            .any(|s| s.fetched_at.is_some()),
        advisories: pipeline.storage().list_advisories().unwrap(),
        toolchain_assets: vec![ToolchainAsset {
            asset_key: "fixture".into(),
            origin_collector: "dev.node".into(),
            ecosystem: "npm".into(),
            canonical_name: "synthetic-0".into(),
            version: Some("1.1.0".into()),
            location_label: "fixture".into(),
        }],
        ..Default::default()
    };
    let mut coverage = Vec::new();
    for id in ["dev.node", "dev.rust", "dev.python", "dev.homebrew"] {
        let status = if complete || id != "dev.rust" {
            inputs.mark_complete(id);
            CoverageStatus::Complete
        } else {
            CoverageStatus::Partial
        };
        coverage.push(CollectorCoverage {
            collector_id: id.into(),
            status,
            scope: "synthetic".into(),
            reason_code: None,
            observed_at: Utc::now(),
            duration_ms: 1,
            error: None,
        });
    }
    let eval = RuleEngine::new().evaluate_all(&inputs);
    let observed_findings = eval
        .findings
        .into_iter()
        .map(|rf| ObservedFinding {
            fingerprint: rf.fingerprint,
            rule_id: rf.rule_id,
            rule_version: rf.rule_version,
            asset_id: None,
            severity: rf.severity,
            confidence: rf.confidence,
            coverage_status: if complete {
                CoverageStatus::Complete
            } else {
                CoverageStatus::Partial
            },
            title: rf.title,
            summary: rf.summary,
            guidance_id: Some(rf.guidance_id),
            evidence_refs: if exact_ref {
                vec![outpost_storage::advisory_evidence_ref(SOURCE, OLD)]
            } else {
                rf.evidence_refs
            },
        })
        .collect();
    let evaluated_rules = eval
        .evaluated
        .into_iter()
        .map(|r| EvaluatedRule {
            rule_id: r.rule_id,
            rule_version: r.rule_version,
            authoritative: r.authoritative,
        })
        .collect();
    let now = Utc::now();
    let scan = Scan {
        id: ScanId::new(),
        trigger: ScanTrigger::Manual,
        started_at: now,
        ended_at: Some(now),
        state: ScanState::Completed,
        ruleset_version: "3".into(),
        intel_snapshot: None,
        generation: 0,
        collector_count: 4,
        completed_collectors: if complete { 4 } else { 3 },
    };
    pipeline
        .storage()
        .commit_scan(&ScanCommit {
            scan,
            coverage,
            assets: vec![],
            observations: vec![],
            agents: vec![],
            mcp_servers: vec![],
            evaluated_rules,
            observed_findings,
        })
        .unwrap()
}

#[test]
fn rotating_page_preserves_findings() {
    for (exact_ref, complete) in [(false, true), (false, false), (true, true)] {
        let dir = tempfile::tempdir().unwrap();
        let pipeline = ScanPipeline::with_fetcher(
            Database::open(Some(dir.path())).unwrap(),
            Arc::new(LiveFetcher::with_runner(Pages(AtomicUsize::new(0)))),
        );
        let refresh = || {
            pipeline
                .refresh_intel(SOURCE, IntelConsent::network_update_only())
                .unwrap()
        };
        refresh();
        let first = commit(&pipeline, exact_ref, complete);
        assert_eq!(first.opened.len(), 1);
        let id = first.opened[0];
        assert_eq!(
            pipeline.get_finding(id).unwrap().0.lifecycle,
            FindingLifecycle::Open
        );
        assert!(matches!(
            refresh(),
            outpost_daemon::scan::RefreshOutcome::Updated {
                record_count: 101,
                ..
            }
        ));
        let after = pipeline.get_finding(id).unwrap().0.lifecycle;
        let cached = pipeline
            .storage()
            .list_advisories()
            .unwrap()
            .iter()
            .any(|a| a.source_id == OLD);
        commit(&pipeline, exact_ref, complete);
        let (finding, history) = pipeline.get_finding(id).unwrap();
        assert!(cached);
        assert_eq!(after, FindingLifecycle::Open);
        assert_eq!(finding.lifecycle, FindingLifecycle::Open);
        assert!(
            history
                .iter()
                .all(|h| h.lifecycle != FindingLifecycle::Resolved)
        );
    }
}

fn entry(at: chrono::DateTime<Utc>) -> outpost_core::Advisory {
    outpost_intel::parse_github_advisory_response(
        br#"[{"ghsa_id":"GHSA-0000-0000-0000","vulnerabilities":[{"package":{"ecosystem":"npm","name":"synthetic-0"},"vulnerable_version_range":"< 1.2.0"}]}]"#,
        at,
    ).unwrap().pop().unwrap()
}

#[test]
fn merging_respects_identity_preserves_age_and_rolls_back_at_capacity() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(Some(dir.path())).unwrap();
    let now = Utc::now();
    let old = now - chrono::Duration::days(4);
    let prior = entry(old);
    db.merge_github_page(std::slice::from_ref(&prior), old, old, 2)
        .unwrap();
    let mut next = entry(now);
    next.canonical_name = "synthetic-1".into(); // Same advisory, different package.
    let status = db
        .merge_github_page(std::slice::from_ref(&next), now, now, 2)
        .unwrap();
    assert_eq!(status.record_count, 2);
    assert!(status.stale);
    let before = db.list_advisories().unwrap();
    assert_eq!(before[0], prior);
    next.severity = Some("high".into());
    let mut extra = next.clone();
    extra.canonical_name = "synthetic-2".into();
    for rejected in [vec![next.clone(), extra], vec![next.clone(), next.clone()]] {
        assert!(db.merge_github_page(&rejected, now, now, 2).is_err());
        assert_eq!(db.list_advisories().unwrap(), before);
        assert_eq!(
            db.intel_status(now).unwrap().sources,
            std::slice::from_ref(&status)
        );
    }
    db.merge_github_page(std::slice::from_ref(&next), now, now, 2)
        .unwrap();
    assert_eq!(db.list_advisories().unwrap(), [prior, next]);
}

#[test]
fn empty_page_preserves_open_finding_and_cached_advisory() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(Some(dir.path())).unwrap();
    let now = Utc::now();
    let previous = entry(now);
    db.replace_source_advisories(SOURCE, std::slice::from_ref(&previous), now, now)
        .unwrap();
    let fetcher = outpost_intel::FixtureFetcher::new().with_feed(SOURCE, b"[]".to_vec());
    let pipeline = ScanPipeline::with_fetcher(db, Arc::new(fetcher));
    let id = commit(&pipeline, false, true).opened[0];
    let result = pipeline
        .refresh_intel(SOURCE, IntelConsent::network_update_only())
        .unwrap();
    assert!(
        matches!(result, outpost_daemon::scan::RefreshOutcome::Failed { ref code,.. } if code=="unsafe_refresh")
    );
    assert_eq!(pipeline.storage().list_advisories().unwrap(), [previous]);
    assert_eq!(pipeline.intel_status().unwrap().sources[0].status, "error");
    commit(&pipeline, false, true);
    assert_eq!(
        pipeline.get_finding(id).unwrap().0.lifecycle,
        FindingLifecycle::Open
    );
}

#[test]
fn explicit_withdrawal_can_resolve_at_complete_evaluation() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(Some(dir.path())).unwrap();
    let now = Utc::now();
    let mut record = entry(now);
    db.merge_github_page(std::slice::from_ref(&record), now, now, 2)
        .unwrap();
    let pipeline = ScanPipeline::with_fetcher(db, Arc::new(outpost_intel::FixtureFetcher::new()));
    let id = commit(&pipeline, false, true).opened[0];
    record.withdrawn = Some(now);
    pipeline
        .storage()
        .merge_github_page(&[record], now, now, 2)
        .unwrap();
    commit(&pipeline, false, false);
    assert_eq!(
        pipeline.get_finding(id).unwrap().0.lifecycle,
        FindingLifecycle::Open
    );
    assert_eq!(commit(&pipeline, false, true).resolved, [id]);
}

#[test]
fn missing_stale_and_failed_evidence_cannot_resolve_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(Some(dir.path())).unwrap();
    let now = Utc::now();
    let mut record = entry(now);
    db.merge_github_page(std::slice::from_ref(&record), now, now, 2)
        .unwrap();
    let pipeline = ScanPipeline::with_fetcher(db, Arc::new(outpost_intel::FixtureFetcher::new()));
    let id = commit(&pipeline, false, true).opened[0];
    drop(pipeline);
    let db = Database::open(Some(dir.path())).unwrap();
    let pipeline = ScanPipeline::with_fetcher(db, Arc::new(outpost_intel::FixtureFetcher::new()));
    let db = pipeline.storage();
    let check = || {
        assert!(commit(&pipeline, false, true).resolved.is_empty());
        let (finding, history) = pipeline.get_finding(id).unwrap();
        assert_eq!(finding.lifecycle, FindingLifecycle::Open);
        assert_eq!(finding.coverage_status, CoverageStatus::Partial);
        assert!(
            history
                .iter()
                .all(|h| h.lifecycle != FindingLifecycle::Resolved)
        );
    };
    // Simulate a prior release that already discarded the original row.
    let mut unrelated = entry(now);
    unrelated.canonical_name = "other".into();
    db.replace_source_advisories(SOURCE, &[unrelated], now, now)
        .unwrap();
    db.replace_source_advisories(AdvisorySource::CisaKev, &[], now, now)
        .unwrap();
    check();
    let old = now - chrono::Duration::days(4);
    record.withdrawn = Some(old);
    db.merge_github_page(std::slice::from_ref(&record), old, now, 2)
        .unwrap();
    check();
    db.merge_github_page(&[record], now, now, 2).unwrap();
    db.record_intel_failure(SOURCE, "network", now).unwrap();
    check();
}
