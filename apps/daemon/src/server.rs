//! Daemon IPC server: serves protocol v1 methods backed by the scan pipeline.
//!
//! One request per connection, peer-UID validated (same-user only), frames
//! capped at 1 MiB with a 5s read deadline. Method params are strict:
//! unknown fields are rejected, required fields must have the right types,
//! and storage validation errors map to typed protocol errors — never a
//! false "safe" result. Scans run asynchronously (coalesced); intel update
//! is the one synchronous long operation (explicit user opt-in).

use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use outpost_core::{ActivityKind, AssetKind, FindingId, ScanId, ScanTrigger, Severity};
use outpost_intel::IntelConsent;
use outpost_ipc::{
    Error, ProtocolError, Request, Response,
    framing::{read_frame, write_frame},
    protocol::{PROTOCOL_VERSION, READ_DEADLINE_SECS},
};
use outpost_storage::{FindingCategory, FindingFilter, FindingStateFilter};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::{debug, error, info, warn};

use crate::Error as DaemonError;
use crate::scan::{RefreshOutcome, ScanPipeline, ScanViewData};

/// Concurrent connection cap (TECHNICAL_ARCHITECTURE.md protocol v1).
const MAX_CLIENTS: usize = 16;

/// IPC server for the Outpost daemon.
pub struct DaemonServer {
    listener: UnixListener,
    #[allow(dead_code)]
    socket_path: std::path::PathBuf,
}

impl DaemonServer {
    pub async fn bind(socket_path: &Path) -> Result<Self, Error> {
        let socket_path = socket_path.to_path_buf();

        if socket_path.exists() {
            let metadata = std::fs::symlink_metadata(&socket_path)?;
            if metadata.file_type().is_symlink() {
                return Err(Error::PeerValidation("socket path is a symlink".into()));
            }
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            if !metadata.file_type().is_socket() || metadata.uid() != unsafe { libc::geteuid() } {
                return Err(Error::PeerValidation("not an owned socket".into()));
            }
            match tokio::net::UnixStream::connect(&socket_path).await {
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => (),
                _ => return Err(Error::PeerValidation("socket already in use".into())),
            }
            let current = std::fs::symlink_metadata(&socket_path)?;
            if (current.dev(), current.ino()) != (metadata.dev(), metadata.ino()) {
                return Err(Error::PeerValidation("socket changed".into()));
            }
            std::fs::remove_file(&socket_path)?;
        }

        let listener = UnixListener::bind(&socket_path)?;
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::symlink_metadata(&socket_path)?;
        let mut perms = metadata.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(&socket_path, perms)?;

        info!("Daemon IPC server listening on {:?}", socket_path);

        Ok(Self {
            listener,
            socket_path,
        })
    }

    pub async fn run(self, pipeline: ScanPipeline) -> Result<(), Error> {
        info!("Daemon IPC server run loop starting");
        let permits = Arc::new(Semaphore::new(MAX_CLIENTS));
        loop {
            match self.listener.accept().await {
                Ok((stream, _addr)) => {
                    let Ok(permit) = permits.clone().try_acquire_owned() else {
                        warn!("daemon IPC client cap reached; dropping connection");
                        continue;
                    };
                    let pipeline = pipeline.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(_e) = Self::handle_connection(stream, pipeline).await {
                            warn!("Daemon IPC connection error");
                        }
                    });
                }
                Err(e) => {
                    error!("Daemon IPC accept error: {e}");
                }
            }
        }
    }

    async fn handle_connection(stream: UnixStream, pipeline: ScanPipeline) -> Result<(), Error> {
        // Validate peer UID (same-user only).
        let info = peer_info(&stream)?;
        validate_same_user(&info)?;
        debug!("Daemon IPC peer validated: uid={}", info.uid);

        let mut stream = stream;
        let raw: serde_json::Value = match timeout(
            std::time::Duration::from_secs(READ_DEADLINE_SECS),
            read_frame(&mut stream),
        )
        .await
        {
            Ok(Ok(value)) => value,
            Ok(Err(Error::Serialization(_))) => {
                let response = error_response(
                    "invalid-request".to_string(),
                    ProtocolError::InvalidRequest,
                    None,
                );
                let _ = write_frame(&mut stream, &response).await;
                return Ok(());
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(Error::Timeout),
        };

        let request: Request = match serde_json::from_value(raw.clone()) {
            Ok(request) => request,
            Err(_) => {
                let request_id = raw
                    .get("request_id")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| "invalid-request".to_string());
                let response = error_response(request_id, ProtocolError::InvalidRequest, None);
                write_frame(&mut stream, &response).await?;
                return Ok(());
            }
        };

        debug!(
            "Daemon IPC request: {} (id={})",
            request.method, request.request_id
        );

        if let Err(code) = request.validate() {
            let response = error_response(request.request_id.clone(), code, None);
            write_frame(&mut stream, &response).await?;
            return Ok(());
        }

        let response = dispatch(request, &pipeline);
        write_frame(&mut stream, &response).await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Param validation helpers (strict: unknown fields and bad types rejected)
// ---------------------------------------------------------------------------

type Params = serde_json::Map<String, serde_json::Value>;

fn params_obj(request: &Request) -> Result<&Params, ProtocolError> {
    request
        .params
        .as_object()
        .ok_or(ProtocolError::InvalidRequest)
}

fn empty_params_ok(request: &Request) -> Result<(), ProtocolError> {
    reject_unknown(params_obj(request)?, &[])
}

fn reject_unknown(params: &Params, allowed: &[&str]) -> Result<(), ProtocolError> {
    if params.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(ProtocolError::InvalidRequest);
    }
    Ok(())
}

fn req_str<'a>(params: &'a Params, key: &str) -> Result<&'a str, ProtocolError> {
    params
        .get(key)
        .and_then(|v| v.as_str())
        .ok_or(ProtocolError::InvalidRequest)
}

fn opt_str<'a>(params: &'a Params, key: &str) -> Result<Option<&'a str>, ProtocolError> {
    match params.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(ProtocolError::InvalidRequest),
    }
}

fn opt_u64(params: &Params, key: &str) -> Result<Option<u64>, ProtocolError> {
    match params.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(n)) => {
            n.as_u64().map(Some).ok_or(ProtocolError::InvalidRequest)
        }
        Some(_) => Err(ProtocolError::InvalidRequest),
    }
}

fn req_bool(params: &Params, key: &str) -> Result<bool, ProtocolError> {
    params
        .get(key)
        .and_then(|v| v.as_bool())
        .ok_or(ProtocolError::InvalidRequest)
}

fn opt_limit(params: &Params) -> Result<Option<u32>, ProtocolError> {
    match opt_u64(params, "limit")? {
        None => Ok(None),
        Some(v) => u32::try_from(v)
            .map(Some)
            .map_err(|_| ProtocolError::InvalidRequest),
    }
}

fn parse_enum<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T, ProtocolError> {
    serde_json::from_value(serde_json::Value::String(raw.to_ascii_lowercase()))
        .map_err(|_| ProtocolError::InvalidRequest)
}

fn parse_finding_id(raw: &str) -> Result<FindingId, ProtocolError> {
    uuid::Uuid::parse_str(raw)
        .map(FindingId::from)
        .map_err(|_| ProtocolError::InvalidRequest)
}

fn parse_scan_id(raw: &str) -> Result<ScanId, ProtocolError> {
    uuid::Uuid::parse_str(raw)
        .map(ScanId::from)
        .map_err(|_| ProtocolError::InvalidRequest)
}

// ---------------------------------------------------------------------------
// Response helpers + storage error mapping
// ---------------------------------------------------------------------------

fn success_response(
    request_id: String,
    result: serde_json::Value,
    generation: Option<u64>,
) -> Response {
    Response {
        protocol_version: PROTOCOL_VERSION,
        request_id,
        ok: true,
        generation,
        observed_at: Some(Utc::now()),
        result: Some(result),
        error: None,
    }
}

fn error_response(request_id: String, code: ProtocolError, generation: Option<u64>) -> Response {
    Response {
        protocol_version: PROTOCOL_VERSION,
        request_id,
        ok: false,
        generation,
        observed_at: Some(Utc::now()),
        result: None,
        error: Some(code),
    }
}

fn protocol_code(err: &DaemonError) -> ProtocolError {
    match err {
        DaemonError::Storage(outpost_storage::Error::NotFound(_)) => ProtocolError::NotFound,
        DaemonError::Storage(outpost_storage::Error::Validation(_)) => {
            ProtocolError::InvalidRequest
        }
        DaemonError::Storage(outpost_storage::Error::InvalidState(_)) => ProtocolError::Denied,
        DaemonError::Storage(outpost_storage::Error::StaleCursor) => ProtocolError::InvalidRequest,
        DaemonError::Cancelled => ProtocolError::Busy,
        _ => ProtocolError::Internal,
    }
}

fn fail(request_id: String, pipeline: &ScanPipeline, err: DaemonError) -> Response {
    let generation = pipeline.latest_generation().ok();
    error_response(request_id, protocol_code(&err), generation)
}

fn latest(pipeline: &ScanPipeline) -> Option<u64> {
    pipeline.latest_generation().ok()
}

fn dispatch(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    match request.method.as_str() {
        "status.get" => handle_status_get(request, pipeline),
        "scan.start" => handle_scan_start(request, pipeline),
        "scan.get" => handle_scan_get(request, pipeline),
        "findings.list" => handle_findings_list(request, pipeline),
        "findings.get" => handle_findings_get(request, pipeline),
        "finding.recheck" => handle_finding_recheck(request, pipeline),
        "finding.ack" => handle_finding_ack(request, pipeline),
        "finding.suppress" => handle_finding_suppress(request, pipeline),
        "inventory.list" => handle_inventory_list(request, pipeline),
        "agents.list" => handle_agents_list(request, pipeline),
        "activity.list" => handle_activity_list(request, pipeline),
        "agents.server.review" => handle_agent_server_review(request, pipeline),
        "settings.get" => handle_settings_get(request, pipeline),
        "settings.update" => handle_settings_update(request, pipeline),
        "intel.status" => handle_intel_status(request, pipeline),
        "intel.update" => handle_intel_update(request, pipeline),
        "intel.match_dependency" => handle_intel_match_dependency(request, pipeline),
        "diagnostics.get" => handle_diagnostics(request, pipeline),
        _ => error_response(request_id, ProtocolError::InvalidRequest, latest(pipeline)),
    }
}

fn scan_json(view: &ScanViewData) -> serde_json::Value {
    serde_json::json!({
        "id": view.id.to_string(),
        "scan_id": view.id.to_string(),
        "state": view.state,
        "generation": view.generation,
        "trigger": view.trigger,
        "started_at": view.started_at.to_rfc3339(),
        "ended_at": view.ended_at.map(|t| t.to_rfc3339()),
        "collector_count": view.collector_count,
        "completed_collectors": view.completed_collectors,
    })
}

fn coverage_json(coverage: &[outpost_core::CollectorCoverage]) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    let mut by_collector = Vec::new();
    let mut totals = std::collections::BTreeMap::new();
    for c in coverage {
        *totals.entry(c.status.as_str()).or_insert(0u64) += 1;
        let entry = serde_json::json!({
            "status": c.status.as_str(),
            "scope": c.scope,
            "reason_code": c.reason_code,
        });
        map.insert(c.collector_id.clone(), entry);
        by_collector.push(serde_json::json!({
            "collector_id": c.collector_id,
            "status": c.status.as_str(),
            "scope": c.scope,
            "reason_code": c.reason_code,
        }));
    }
    map.insert(
        "by_collector".to_string(),
        serde_json::Value::Array(by_collector),
    );
    let overall = if coverage.is_empty() {
        "unknown"
    } else if totals.get("complete") == Some(&(coverage.len() as u64)) {
        "complete"
    } else {
        "incomplete"
    };
    map.insert("overall".into(), serde_json::json!(overall));
    map.insert("totals".into(), serde_json::json!(totals));
    serde_json::Value::Object(map)
}

fn handle_status_get(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    if let Err(code) = empty_params_ok(&request) {
        return error_response(request_id, code, latest(pipeline));
    }
    match pipeline.status_snapshot() {
        Ok(status) => {
            let intel = serde_json::to_value(&status.intel).unwrap_or(serde_json::Value::Null);
            let result = serde_json::json!({
                "daemon": "running",
                "generation": status.generation,
                "scan": status.scan.as_ref().map(scan_json),
                "coverage": status
                    .scan
                    .as_ref()
                    .map(|s| coverage_json(&s.coverage))
                    .unwrap_or_else(|| coverage_json(&[])),
                "counts": status.counts,
                "status_contract": 2,
                "daemon_version": env!("CARGO_PKG_VERSION"),
                "daemon_build": include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../BUILD_NUMBER"))
                    .trim().parse::<u64>().expect("numeric Outpost build number"),
                "intel": intel,
                "intel_freshness": status.intel.mode,
                "paused": status.paused,
                "background_monitoring": status.background_monitoring,
                "onboarding_completed": status.onboarding_completed,
                "first_run": status.first_run,
                "service_mode": if std::env::var_os("OUTPOST_SESSION_CHILD").is_some() { "session_only" } else { outpost_platform_macos::service_mode(
                    outpost_platform_macos::bundled_app(),
                    outpost_platform_macos::background_status(),
                ) },
                "background_status": outpost_platform_macos::background_status().as_str(),
            });
            success_response(request_id, result, Some(status.generation))
        }
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn handle_scan_start(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    let params = match params_obj(&request) {
        Ok(p) => p,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    if let Err(code) = reject_unknown(params, &["trigger"]) {
        return error_response(request_id, code, latest(pipeline));
    }
    let trigger = match opt_str(params, "trigger") {
        Ok(None) | Ok(Some("manual")) => ScanTrigger::Manual,
        Ok(Some("scheduled")) => ScanTrigger::Scheduled,
        Ok(Some("recheck")) => ScanTrigger::Recheck,
        Ok(Some(_)) => {
            return error_response(request_id, ProtocolError::InvalidRequest, latest(pipeline));
        }
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let started = pipeline.start_scan(trigger);
    success_response(
        request_id,
        serde_json::json!({
            "scan_id": started.scan_id.to_string(),
            "state": started.state,
            "generation": started.generation,
            "coalesced": started.coalesced,
        }),
        Some(started.generation),
    )
}

fn handle_scan_get(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    let params = match params_obj(&request) {
        Ok(p) => p,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    if let Err(code) = reject_unknown(params, &["scan_id"]) {
        return error_response(request_id, code, latest(pipeline));
    }
    let scan_id = match req_str(params, "scan_id")
        .and_then(|s| parse_scan_id(s).map_err(|_| ProtocolError::InvalidRequest))
    {
        Ok(id) => id,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    match pipeline.scan_view(scan_id) {
        Ok(Some(view)) => {
            let mut result = match scan_json(&view).as_object() {
                Some(map) => serde_json::Value::Object(map.clone()),
                None => serde_json::Value::Null,
            };
            if let Some(obj) = result.as_object_mut() {
                obj.insert(
                    "coverage".to_string(),
                    serde_json::to_value(&view.coverage).unwrap_or(serde_json::Value::Null),
                );
            }
            let generation = view.generation;
            success_response(request_id, result, Some(generation))
        }
        Ok(None) => error_response(request_id, ProtocolError::NotFound, latest(pipeline)),
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn handle_findings_list(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    let params = match params_obj(&request) {
        Ok(p) => p,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    if let Err(code) = reject_unknown(
        params,
        &["severity", "state", "category", "cursor", "limit"],
    ) {
        return error_response(request_id, code, latest(pipeline));
    }
    let severity = match opt_str(params, "severity") {
        Ok(Some(s)) => match parse_enum::<Severity>(s) {
            Ok(v) => Some(v),
            Err(code) => return error_response(request_id, code, latest(pipeline)),
        },
        Ok(None) => None,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let state = match opt_str(params, "state") {
        Ok(Some(s)) => match parse_enum::<FindingStateFilter>(s) {
            Ok(v) => Some(v),
            Err(code) => return error_response(request_id, code, latest(pipeline)),
        },
        Ok(None) => None,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let category = match opt_str(params, "category") {
        Ok(Some(s)) => match parse_enum::<FindingCategory>(s) {
            Ok(v) => Some(v),
            Err(code) => return error_response(request_id, code, latest(pipeline)),
        },
        Ok(None) => None,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let cursor = match opt_str(params, "cursor") {
        Ok(v) => v.map(str::to_string),
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let limit = match opt_limit(params) {
        Ok(v) => v,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let filter = FindingFilter {
        severity,
        state,
        category,
        cursor,
        limit,
    };
    match pipeline.list_findings(&filter) {
        Ok(page) => success_response(
            request_id,
            serde_json::json!({
                "items": serde_json::to_value(&page.items).unwrap_or(serde_json::Value::Null),
                "next_cursor": page.next_cursor,
            }),
            latest(pipeline),
        ),
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn handle_findings_get(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    let params = match params_obj(&request) {
        Ok(p) => p,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    if let Err(code) = reject_unknown(params, &["finding_id"]) {
        return error_response(request_id, code, latest(pipeline));
    }
    let finding_id = match req_str(params, "finding_id").and_then(parse_finding_id) {
        Ok(id) => id,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    match pipeline.get_finding(finding_id) {
        Ok((finding, history)) => {
            let guidance = finding
                .guidance_id
                .as_deref()
                .and_then(outpost_core::guidance)
                .map(|g| g.to_response());
            // Flat finding fields at top level (CLI/MCP readers) plus the
            // nested `finding` object (desktop parser) — additive compat.
            let finding_value = serde_json::to_value(&finding).unwrap_or(serde_json::Value::Null);
            let mut result = match finding_value.as_object() {
                Some(map) => map.clone(),
                None => serde_json::Map::new(),
            };
            result.insert("finding".to_string(), finding_value);
            result.insert(
                "guidance".to_string(),
                serde_json::to_value(guidance).unwrap_or(serde_json::Value::Null),
            );
            result.insert(
                "history".to_string(),
                serde_json::to_value(&history).unwrap_or(serde_json::Value::Null),
            );
            success_response(
                request_id,
                serde_json::Value::Object(result),
                latest(pipeline),
            )
        }
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn handle_finding_recheck(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    let params = match params_obj(&request) {
        Ok(p) => p,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    if let Err(code) = reject_unknown(params, &["finding_id"]) {
        return error_response(request_id, code, latest(pipeline));
    }
    let finding_id = match req_str(params, "finding_id").and_then(parse_finding_id) {
        Ok(id) => id,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    match pipeline.recheck(finding_id) {
        Ok(started) => success_response(
            request_id,
            serde_json::json!({
                "finding_id": finding_id.to_string(),
                "scan_id": started.scan_id.to_string(),
                "state": started.state,
                "generation": started.generation,
                "coalesced": started.coalesced,
            }),
            Some(started.generation),
        ),
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn handle_finding_ack(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    let params = match params_obj(&request) {
        Ok(p) => p,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    if let Err(code) = reject_unknown(params, &["finding_id", "reason"]) {
        return error_response(request_id, code, latest(pipeline));
    }
    let finding_id = match req_str(params, "finding_id").and_then(parse_finding_id) {
        Ok(id) => id,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let reason = match req_str(params, "reason") {
        Ok(r) => r.to_string(),
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    match pipeline.acknowledge_finding(finding_id, &reason) {
        Ok(finding) => success_response(
            request_id,
            serde_json::json!({
                "finding_id": finding_id.to_string(),
                "lifecycle": finding.lifecycle.as_str(),
                "finding": serde_json::to_value(&finding).unwrap_or(serde_json::Value::Null),
            }),
            latest(pipeline),
        ),
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn handle_finding_suppress(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    let params = match params_obj(&request) {
        Ok(p) => p,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    if let Err(code) = reject_unknown(params, &["finding_id", "reason", "until"]) {
        return error_response(request_id, code, latest(pipeline));
    }
    let finding_id = match req_str(params, "finding_id").and_then(parse_finding_id) {
        Ok(id) => id,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let reason = match req_str(params, "reason") {
        Ok(r) => r.to_string(),
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let until_raw = match req_str(params, "until") {
        Ok(r) => r.to_string(),
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let until = match DateTime::parse_from_rfc3339(&until_raw) {
        Ok(dt) => dt.with_timezone(&Utc),
        Err(_) => {
            return error_response(request_id, ProtocolError::InvalidRequest, latest(pipeline));
        }
    };
    match pipeline.suppress_finding(finding_id, &reason, until) {
        Ok(finding) => success_response(
            request_id,
            serde_json::json!({
                "finding_id": finding_id.to_string(),
                "lifecycle": finding.lifecycle.as_str(),
                "suppression_until": finding.suppression_until.map(|t| t.to_rfc3339()),
                "finding": serde_json::to_value(&finding).unwrap_or(serde_json::Value::Null),
            }),
            latest(pipeline),
        ),
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn handle_inventory_list(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    let params = match params_obj(&request) {
        Ok(p) => p,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    if let Err(code) = reject_unknown(params, &["kind", "ecosystem", "cursor", "limit"]) {
        return error_response(request_id, code, latest(pipeline));
    }
    let kind = match opt_str(params, "kind") {
        Ok(Some(s)) => match parse_enum::<AssetKind>(s) {
            Ok(v) => Some(v),
            Err(code) => return error_response(request_id, code, latest(pipeline)),
        },
        Ok(None) => None,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let ecosystem = match opt_str(params, "ecosystem") {
        Ok(v) => v.map(str::to_string),
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let cursor = match opt_str(params, "cursor") {
        Ok(v) => v.map(str::to_string),
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let limit = match opt_limit(params) {
        Ok(v) => v,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    match pipeline.list_inventory(kind, ecosystem, cursor, limit) {
        Ok(page) => success_response(
            request_id,
            serde_json::json!({
                "items": serde_json::to_value(&page.items).unwrap_or(serde_json::Value::Null),
                "next_cursor": page.next_cursor,
            }),
            latest(pipeline),
        ),
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn handle_agents_list(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    let params = match params_obj(&request) {
        Ok(p) => p,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    // cursor/limit accepted for forward compatibility; agents are returned
    // in full (the detected set is small and bounded by config sources).
    if let Err(code) = reject_unknown(params, &["cursor", "limit"]) {
        return error_response(request_id, code, latest(pipeline));
    }
    match pipeline.list_agents() {
        Ok(agents) => success_response(
            request_id,
            serde_json::json!({
                "agents": serde_json::to_value(&agents).unwrap_or(serde_json::Value::Null),
                "next_cursor": serde_json::Value::Null,
            }),
            latest(pipeline),
        ),
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn handle_activity_list(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    let params = match params_obj(&request) {
        Ok(p) => p,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    if let Err(code) = reject_unknown(params, &["kind", "cursor", "limit"]) {
        return error_response(request_id, code, latest(pipeline));
    }
    let kind = match opt_str(params, "kind") {
        Ok(Some(s)) => match parse_enum::<ActivityKind>(s) {
            Ok(v) => Some(v),
            Err(code) => return error_response(request_id, code, latest(pipeline)),
        },
        Ok(None) => None,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let cursor = match opt_str(params, "cursor") {
        Ok(v) => v.map(str::to_string),
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let limit = match opt_limit(params) {
        Ok(v) => v,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    match pipeline.list_activity(kind, cursor, limit) {
        Ok(page) => success_response(
            request_id,
            serde_json::json!({
                "items": serde_json::to_value(&page.items).unwrap_or(serde_json::Value::Null),
                "next_cursor": page.next_cursor,
            }),
            latest(pipeline),
        ),
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn handle_agent_server_review(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    let params = match params_obj(&request) {
        Ok(p) => p,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    if let Err(code) = reject_unknown(params, &["server_id", "reviewed"]) {
        return error_response(request_id, code, latest(pipeline));
    }
    let server_id = match req_str(params, "server_id") {
        Ok(s) => s.to_string(),
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let reviewed = match req_bool(params, "reviewed") {
        Ok(b) => b,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    match pipeline.review_agent_server(&server_id, reviewed) {
        Ok(view) => success_response(
            request_id,
            serde_json::json!({
                "server_id": view.id,
                "reviewed": view.reviewed,
                "reviewed_at": view.reviewed_at.map(|t| t.to_rfc3339()),
            }),
            latest(pipeline),
        ),
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn handle_settings_get(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    if let Err(code) = empty_params_ok(&request) {
        return error_response(request_id, code, latest(pipeline));
    }
    match pipeline.get_settings() {
        Ok(settings) => success_response(
            request_id,
            serde_json::json!({ "settings": settings }),
            latest(pipeline),
        ),
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn handle_settings_update(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    let params = match params_obj(&request) {
        Ok(p) => p,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    if let Err(code) = reject_unknown(params, &["key", "value"]) {
        return error_response(request_id, code, latest(pipeline));
    }
    let key = match req_str(params, "key") {
        Ok(k) => k.to_string(),
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let value = match params.get("value") {
        Some(v) => v.clone(),
        None => return error_response(request_id, ProtocolError::InvalidRequest, latest(pipeline)),
    };
    match pipeline.update_setting(&key, value) {
        Ok(settings) => {
            let stored = settings
                .get(&key)
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            success_response(
                request_id,
                serde_json::json!({
                    "key": key,
                    "value": stored,
                    "settings": settings,
                }),
                latest(pipeline),
            )
        }
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn intel_status_result(pipeline: &ScanPipeline) -> Result<serde_json::Value, DaemonError> {
    let status = pipeline.intel_status()?;
    let value = serde_json::to_value(&status).unwrap_or(serde_json::Value::Null);
    let mut object = match value.as_object() {
        Some(map) => map.clone(),
        None => serde_json::Map::new(),
    };
    object.insert("intel".to_string(), value);
    Ok(serde_json::Value::Object(object))
}

fn handle_intel_status(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    if let Err(code) = empty_params_ok(&request) {
        return error_response(request_id, code, latest(pipeline));
    }
    match intel_status_result(pipeline) {
        Ok(result) => success_response(request_id, result, latest(pipeline)),
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn handle_intel_update(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    let params = match params_obj(&request) {
        Ok(p) => p,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    if let Err(code) = reject_unknown(params, &["source", "consent"]) {
        return error_response(request_id, code, latest(pipeline));
    }
    let source = match req_str(params, "source") {
        Ok("osv") => outpost_core::AdvisorySource::Osv,
        Ok("github_advisory") => outpost_core::AdvisorySource::GitHubAdvisory,
        Ok("cisa_kev") => outpost_core::AdvisorySource::CisaKev,
        Ok(_) => {
            return error_response(request_id, ProtocolError::InvalidRequest, latest(pipeline));
        }
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let consent = match req_bool(params, "consent") {
        Ok(true) => true,
        Ok(false) => {
            return error_response(request_id, ProtocolError::InvalidRequest, latest(pipeline));
        }
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    debug_assert!(consent);
    match pipeline.refresh_intel(source, IntelConsent::network_update_only()) {
        Ok(outcome) => {
            let mut result = match outcome {
                RefreshOutcome::Updated {
                    record_count,
                    fetched_at,
                    stale_after,
                    ..
                } => serde_json::json!({
                    "source": source.as_str(),
                    "status": "updated",
                    "record_count": record_count,
                    "fetched_at": fetched_at.to_rfc3339(),
                    "stale_after": stale_after.map(|t| t.to_rfc3339()),
                }),
                RefreshOutcome::Failed { code, .. } => serde_json::json!({
                    "source": source.as_str(),
                    "status": "error",
                    "error_code": code,
                }),
            };
            if let Ok(status) = intel_status_result(pipeline)
                && let (Some(result_obj), Some(status_obj)) =
                    (result.as_object_mut(), status.as_object())
            {
                for (k, v) in status_obj {
                    result_obj.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
            success_response(request_id, result, latest(pipeline))
        }
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn handle_intel_match_dependency(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    let params = match params_obj(&request) {
        Ok(p) => p,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    if let Err(code) = reject_unknown(params, &["ecosystem", "name", "version"]) {
        return error_response(request_id, code, latest(pipeline));
    }
    let bounded = |key: &str| -> Result<String, ProtocolError> {
        let value = req_str(params, key)?;
        if value.is_empty() || value.len() > 256 {
            return Err(ProtocolError::InvalidRequest);
        }
        Ok(value.to_string())
    };
    let ecosystem = match bounded("ecosystem") {
        Ok(v) => v,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let name = match bounded("name") {
        Ok(v) => v,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    let version = match bounded("version") {
        Ok(v) => v,
        Err(code) => return error_response(request_id, code, latest(pipeline)),
    };
    match pipeline.match_dependency(&ecosystem, &name, &version) {
        Ok(data) => success_response(
            request_id,
            serde_json::json!({
                "ecosystem": ecosystem,
                "name": name,
                "version": version,
                "match": data.outcome,
                "status": data.outcome,
                "advisories": data.advisories.iter().map(|a| serde_json::json!({
                    "source": a.source,
                    "source_id": a.source_id,
                    "severity": a.severity,
                    "ref_url": a.ref_url,
                })).collect::<Vec<_>>(),
            }),
            latest(pipeline),
        ),
        Err(e) => fail(request_id, pipeline, e),
    }
}

fn handle_diagnostics(request: Request, pipeline: &ScanPipeline) -> Response {
    let request_id = request.request_id.clone();
    if let Err(code) = empty_params_ok(&request) {
        return error_response(request_id, code, latest(pipeline));
    }
    match pipeline.diagnostics() {
        Ok(diag) => success_response(request_id, diag, latest(pipeline)),
        Err(e) => fail(request_id, pipeline, e),
    }
}

/// Validate the peer's effective UID on a connected Unix socket.
fn peer_info(stream: &UnixStream) -> Result<outpost_ipc::PeerInfo, Error> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();

    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;

    let ret = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
    if ret != 0 {
        return Err(Error::PeerValidation(format!(
            "getpeereid failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    Ok(outpost_ipc::PeerInfo {
        uid: uid as u32,
        gid: gid as u32,
    })
}

fn validate_same_user(info: &outpost_ipc::PeerInfo) -> Result<(), Error> {
    let current_uid = unsafe { libc::geteuid() as u32 };
    if info.uid != current_uid {
        return Err(Error::PeerValidation(format!(
            "peer UID {} does not match current UID {}",
            info.uid, current_uid
        )));
    }
    Ok(())
}
