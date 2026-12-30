//! Outpost CLI composition root: commands that talk to the daemon over IPC v1.
//!
//! Commands: status, scan, findings [show], inventory, agents, activity,
//! intel [status|update], doctor, recheck, mcp (per AGENT_INTEGRATION_SPEC.md).
//! Intel update is the only network-capable command and requires an
//! explicit `--consent` flag. Output goes to
//! stdout, errors to stderr; `--json` emits one versioned envelope.

use std::io::Write;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use outpost_ipc::protocol::{ProtocolError, Response, socket_path};
use serde_json::{Value, json};

const SCHEMA_VERSION: u64 = 1;

#[derive(Parser, Debug)]
#[command(
    name = "outpost",
    arg_required_else_help = true,
    args_conflicts_with_subcommands = true,
    about = "Outpost workstation exposure monitor (local, read-mostly, no remediation execution)"
)]
struct Cli {
    /// Print the installed CLI version without contacting the daemon.
    #[arg(short = 'V', long)]
    version: bool,
    /// Include the build number with --version.
    #[arg(long, requires = "version")]
    verbose: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Show daemon, scan, coverage, finding counts and intel freshness.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Start or coalesce a manual scan (optional wait with deadline).
    Scan {
        #[arg(long)]
        wait: bool,
        #[arg(long)]
        json: bool,
    },
    /// List sanitized findings, or show one finding with `findings show ID`.
    Findings {
        #[arg(long)]
        severity: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        cursor: Option<String>,
        /// Exit 10 when a finding at/above this severity exists and coverage is complete.
        #[arg(long, value_name = "SEVERITY")]
        fail_on: Option<String>,
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        command: Option<FindingsSubcommand>,
    },
    /// List discovered inventory assets.
    Inventory {
        #[arg(short, long)]
        kind: Option<String>,
        #[arg(short, long)]
        ecosystem: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show agent metadata and declared MCP servers.
    Agents {
        #[arg(long)]
        json: bool,
    },
    /// Show recent local activity.
    Activity {
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Non-secret diagnostics.
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Advisory cache status and explicit opt-in refresh.
    Intel {
        #[command(subcommand)]
        command: IntelCommands,
    },
    /// Recheck a finding (scoped rescan; never executes remediation).
    Recheck {
        id: String,
        #[arg(long)]
        wait: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run the read-only MCP stdio server in-process.
    Mcp,
}

#[derive(Subcommand, Debug)]
enum IntelCommands {
    /// Show advisory cache mode, freshness and per-source status.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Refresh one allowlisted advisory source (network opt-in required).
    Update {
        #[arg(long, value_name = "SOURCE", value_parser = ["osv", "github_advisory", "cisa_kev"])]
        source: String,
        /// Explicit network opt-in for this refresh.
        #[arg(long)]
        consent: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum FindingsSubcommand {
    /// Show finding details, evidence, guidance and history.
    Show {
        id: String,
        #[arg(long)]
        json: bool,
    },
}

/// Transport abstraction so CLI behavior (envelopes, exit codes, rendering)
/// can be unit tested without a live daemon.
pub trait CliClient {
    fn call(&self, method: &str, params: Value) -> Result<Response, outpost_ipc::Error>;
}

/// Live daemon client using protocol v1 over the local Unix socket.
pub struct IpcClient;

impl CliClient for IpcClient {
    fn call(&self, method: &str, params: Value) -> Result<Response, outpost_ipc::Error> {
        outpost_ipc::client::call_blocking_at(&socket_path(), method, params)
    }
}

/// Run the CLI from process arguments. Returns the process exit code.
pub fn run() -> i32 {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let code = match err.kind() {
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion => 0,
                _ => 2,
            };
            let _ = err.print();
            return code;
        }
    };
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    run_cli(cli, &IpcClient, &mut out, &mut err)
}

fn run_cli(cli: Cli, client: &dyn CliClient, out: &mut impl Write, err: &mut impl Write) -> i32 {
    let Some(command) = cli.command else {
        let version = concat!("Outpost ", env!("CARGO_PKG_VERSION"));
        let result = if cli.verbose {
            let build = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../BUILD_NUMBER"));
            writeln!(out, "{version} (build {})", build.trim())
        } else {
            writeln!(out, "{version}")
        };
        return i32::from(result.is_err());
    };
    match command {
        Commands::Status { json } => cmd_simple(
            client,
            "status.get",
            json!({}),
            json,
            out,
            err,
            render_status,
        ),
        Commands::Scan { wait, json } => cmd_scan(client, wait, json, out, err),
        Commands::Findings {
            severity,
            state,
            limit,
            cursor,
            fail_on,
            json,
            command,
        } => match command {
            Some(FindingsSubcommand::Show { id, json }) => {
                if !is_uuid(&id) {
                    return usage_error("finding id must be a UUID", json, out, err);
                }
                cmd_simple(
                    client,
                    "findings.get",
                    json!({"finding_id": id}),
                    json,
                    out,
                    err,
                    render_finding,
                )
            }
            None => cmd_findings(
                client, severity, state, limit, cursor, fail_on, json, out, err,
            ),
        },
        Commands::Inventory {
            kind,
            ecosystem,
            limit,
            cursor,
            json,
        } => {
            let mut params = serde_json::Map::new();
            if let Some(kind) = kind {
                if !matches!(
                    kind.as_str(),
                    "tool"
                        | "runtime"
                        | "package"
                        | "extension"
                        | "agent"
                        | "mcp_server"
                        | "system"
                ) {
                    return usage_error("invalid --kind", json, out, err);
                }
                params.insert("kind".into(), json!(kind));
            }
            if let Some(eco) = ecosystem {
                if !is_plain_token(&eco, 64) {
                    return usage_error("invalid --ecosystem", json, out, err);
                }
                params.insert("ecosystem".into(), json!(eco));
            }
            if let Some(limit) = limit {
                if !(1..=100).contains(&limit) {
                    return usage_error("--limit must be 1..100", json, out, err);
                }
                params.insert("limit".into(), json!(limit));
            }
            if let Some(cursor) = cursor {
                params.insert("cursor".into(), json!(cursor));
            }
            cmd_simple(
                client,
                "inventory.list",
                Value::Object(params),
                json,
                out,
                err,
                render_inventory,
            )
        }
        Commands::Agents { json } => cmd_simple(
            client,
            "agents.list",
            json!({}),
            json,
            out,
            err,
            render_agents,
        ),
        Commands::Activity {
            kind,
            limit,
            cursor,
            json,
        } => {
            let mut params = serde_json::Map::new();
            if let Some(kind) = kind {
                if !is_activity_kind(&kind) {
                    return usage_error("invalid --kind", json, out, err);
                }
                params.insert("kind".into(), json!(kind));
            }
            if let Some(limit) = limit {
                if !(1..=100).contains(&limit) {
                    return usage_error("--limit must be 1..100", json, out, err);
                }
                params.insert("limit".into(), json!(limit));
            }
            if let Some(cursor) = cursor {
                params.insert("cursor".into(), json!(cursor));
            }
            cmd_simple(
                client,
                "activity.list",
                Value::Object(params),
                json,
                out,
                err,
                render_activity,
            )
        }
        Commands::Doctor { json } => cmd_simple(
            client,
            "diagnostics.get",
            json!({}),
            json,
            out,
            err,
            render_doctor,
        ),
        Commands::Intel { command } => match command {
            IntelCommands::Status { json } => cmd_simple(
                client,
                "intel.status",
                json!({}),
                json,
                out,
                err,
                render_intel_status,
            ),
            IntelCommands::Update {
                source,
                consent,
                json,
            } => {
                if !consent {
                    return usage_error(
                        "refusing to update advisory data without --consent (explicit network opt-in required)",
                        json,
                        out,
                        err,
                    );
                }
                cmd_simple(
                    client,
                    "intel.update",
                    json!({"source": source, "consent": true}),
                    json,
                    out,
                    err,
                    render_intel_update,
                )
            }
        },
        Commands::Recheck { id, wait, json } => cmd_recheck(client, &id, wait, json, out, err),
        Commands::Mcp => match outpost_mcp::run() {
            Ok(()) => 0,
            Err(e) => {
                let _ = writeln!(err, "outpost: MCP server error: {e}");
                1
            }
        },
    }
}

struct Failure {
    exit: i32,
    code: String,
    message: String,
}

fn call_daemon(client: &dyn CliClient, method: &str, params: Value) -> Result<Response, Failure> {
    match client.call(method, params) {
        Ok(resp) if resp.ok => Ok(resp),
        Ok(resp) => {
            let pe = resp.error.clone().unwrap_or(ProtocolError::Internal);
            let code = protocol_error_code(&pe);
            let exit = if pe == ProtocolError::Timeout { 4 } else { 1 };
            Err(Failure {
                exit,
                code: code.to_string(),
                message: format!("Outpost daemon error: {code}"),
            })
        }
        Err(outpost_ipc::Error::Timeout) => Err(Failure {
            exit: 4,
            code: "TIMEOUT".into(),
            message: "Outpost daemon request timed out".into(),
        }),
        Err(outpost_ipc::Error::PeerValidation(_)) => Err(Failure {
            exit: 3,
            code: "DAEMON_MISMATCH".into(),
            message: "Daemon identity or protocol mismatch. Use the daemon from this Outpost bundle.".into(),
        }),
        Err(outpost_ipc::Error::Protocol(p)) => Err(Failure {
            exit: 1,
            code: protocol_error_code(&p).to_string(),
            message: format!("Outpost protocol error: {}", protocol_error_code(&p)),
        }),
        Err(_) => Err(Failure {
            exit: 3,
            code: "DAEMON_UNAVAILABLE".into(),
            message: "Outpost daemon is unavailable (is outpost-daemon running?)".into(),
        }),
    }
}

fn protocol_error_code(err: &ProtocolError) -> &'static str {
    match err {
        ProtocolError::InvalidRequest => "INVALID_REQUEST",
        ProtocolError::UnsupportedVersion => "UNSUPPORTED_VERSION",
        ProtocolError::Denied => "DENIED",
        ProtocolError::Unavailable => "UNAVAILABLE",
        ProtocolError::Busy => "BUSY",
        ProtocolError::Timeout => "TIMEOUT",
        ProtocolError::NotFound => "NOT_FOUND",
        ProtocolError::CoverageUnknown => "COVERAGE_UNKNOWN",
        ProtocolError::Internal => "INTERNAL",
    }
}

fn is_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok()
}

fn is_plain_token(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '/' | '+'))
}

fn is_activity_kind(kind: &str) -> bool {
    matches!(
        kind,
        "scan_completed"
            | "scan_partial"
            | "finding_opened"
            | "finding_acknowledged"
            | "finding_suppressed"
            | "finding_resolved"
            | "setting_changed"
            | "daemon_started"
            | "daemon_stopped"
    )
}

fn severity_rank(sev: &str) -> Option<u8> {
    match sev {
        "critical" => Some(0),
        "high" => Some(1),
        "medium" => Some(2),
        "low" => Some(3),
        "info" => Some(4),
        "unknown" => Some(5),
        _ => None,
    }
}

fn emit_json(out: &mut impl Write, value: &Value) -> bool {
    match serde_json::to_string_pretty(value) {
        Ok(text) => writeln!(out, "{text}").is_ok(),
        Err(_) => false,
    }
}

fn emit_failure(failure: &Failure, json: bool, out: &mut impl Write, err: &mut impl Write) -> i32 {
    if json {
        let envelope = json!({
            "schema_version": SCHEMA_VERSION,
            "ok": false,
            "error": {"code": failure.code, "message": failure.message}
        });
        let _ = emit_json(out, &envelope);
    } else {
        let _ = writeln!(err, "outpost: {}", failure.message);
    }
    failure.exit
}

fn usage_error(message: &str, json: bool, out: &mut impl Write, err: &mut impl Write) -> i32 {
    let failure = Failure {
        exit: 2,
        code: "USAGE".into(),
        message: message.to_string(),
    };
    emit_failure(&failure, json, out, err)
}

fn success_envelope(client: &dyn CliClient, resp: &Response) -> Value {
    let data = resp.result.clone().unwrap_or(Value::Null);
    let coverage = if let Some(cov) = data.get("coverage") {
        cov.clone()
    } else {
        client
            .call("status.get", json!({}))
            .ok()
            .and_then(|r| r.result)
            .and_then(|d| d.get("coverage").cloned())
            .unwrap_or(Value::Null)
    };
    let observed_at = resp.observed_at.map(|t| t.to_rfc3339()).unwrap_or_default();
    json!({
        "schema_version": SCHEMA_VERSION,
        "generation": resp.generation.unwrap_or(0),
        "observed_at": observed_at,
        "data": data,
        "coverage": coverage
    })
}

fn cmd_simple(
    client: &dyn CliClient,
    method: &str,
    params: Value,
    json_out: bool,
    out: &mut impl Write,
    err: &mut impl Write,
    render: fn(&Value, &mut dyn Write),
) -> i32 {
    match call_daemon(client, method, params) {
        Ok(resp) => {
            let data = resp.result.clone().unwrap_or(Value::Null);
            if json_out {
                let envelope = success_envelope(client, &resp);
                if emit_json(out, &envelope) { 0 } else { 1 }
            } else {
                render(&data, out);
                0
            }
        }
        Err(f) => emit_failure(&f, json_out, out, err),
    }
}

fn cmd_scan(
    client: &dyn CliClient,
    wait: bool,
    json_out: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> i32 {
    let resp = match call_daemon(client, "scan.start", json!({"trigger": "manual"})) {
        Ok(resp) => resp,
        Err(f) => return emit_failure(&f, json_out, out, err),
    };
    let mut data = resp.result.clone().unwrap_or(Value::Null);
    let mut last_resp = resp;
    if wait {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let state = data
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            if is_terminal_scan_state(&state) {
                break;
            }
            let Some(scan_id) = data
                .get("scan_id")
                .and_then(Value::as_str)
                .map(str::to_string)
            else {
                break;
            };
            if Instant::now() >= deadline {
                let failure = Failure {
                    exit: 4,
                    code: "TIMEOUT".into(),
                    message: "Timed out waiting for scan completion; coverage is partial".into(),
                };
                return emit_failure(&failure, json_out, out, err);
            }
            match client.call("scan.get", json!({"scan_id": scan_id})) {
                Ok(r) if r.ok => {
                    if let Some(result) = r.result.clone() {
                        data = result;
                    }
                    last_resp = r;
                }
                Ok(r) => {
                    let pe = r.error.clone().unwrap_or(ProtocolError::Internal);
                    let failure = Failure {
                        exit: if pe == ProtocolError::Timeout { 4 } else { 1 },
                        code: protocol_error_code(&pe).to_string(),
                        message: format!("Outpost daemon error: {}", protocol_error_code(&pe)),
                    };
                    return emit_failure(&failure, json_out, out, err);
                }
                Err(outpost_ipc::Error::Timeout) => {
                    let failure = Failure {
                        exit: 4,
                        code: "TIMEOUT".into(),
                        message: "Timed out waiting for scan completion".into(),
                    };
                    return emit_failure(&failure, json_out, out, err);
                }
                Err(_) => {
                    let failure = Failure {
                        exit: 3,
                        code: "DAEMON_UNAVAILABLE".into(),
                        message: "Outpost daemon became unavailable while waiting".into(),
                    };
                    return emit_failure(&failure, json_out, out, err);
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    } else {
        // Non-waiting mode just reports the state returned by scan.start.
    }
    last_resp.result = Some(data.clone());
    if json_out {
        let envelope = success_envelope(client, &last_resp);
        if emit_json(out, &envelope) { 0 } else { 1 }
    } else {
        render_scan(&data, out);
        let state = data
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        if state == "partial" || state == "failed" {
            4
        } else {
            0
        }
    }
}

fn is_terminal_scan_state(state: &str) -> bool {
    matches!(state, "completed" | "partial" | "failed" | "cancelled")
}

fn cmd_recheck(
    client: &dyn CliClient,
    id: &str,
    wait: bool,
    json_out: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> i32 {
    if !is_uuid(id) {
        return usage_error("finding id must be a UUID", json_out, out, err);
    }
    let resp = match call_daemon(client, "finding.recheck", json!({"finding_id": id})) {
        Ok(resp) => resp,
        Err(f) => return emit_failure(&f, json_out, out, err),
    };
    let mut data = resp.result.clone().unwrap_or(Value::Null);
    let mut last_resp = resp;
    let mut scan_state = data
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("completed")
        .to_string();
    if wait {
        // Poll the scan itself (findings.get has no scan state to wait on).
        let scan_id = data
            .get("scan_id")
            .and_then(Value::as_str)
            .map(str::to_string);
        if let Some(scan_id) = scan_id {
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                if is_terminal_scan_state(&scan_state) {
                    break;
                }
                if Instant::now() >= deadline {
                    let failure = Failure {
                        exit: 4,
                        code: "TIMEOUT".into(),
                        message: "Timed out waiting for recheck completion; coverage is partial"
                            .into(),
                    };
                    return emit_failure(&failure, json_out, out, err);
                }
                match client.call("scan.get", json!({"scan_id": scan_id})) {
                    Ok(r) if r.ok => {
                        if let Some(result) = r.result.clone() {
                            scan_state = result
                                .get("state")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown")
                                .to_string();
                            data = result;
                        }
                        last_resp = r;
                    }
                    Ok(r) => {
                        let pe = r.error.clone().unwrap_or(ProtocolError::Internal);
                        let failure = Failure {
                            exit: if pe == ProtocolError::Timeout { 4 } else { 1 },
                            code: protocol_error_code(&pe).to_string(),
                            message: format!("Outpost daemon error: {}", protocol_error_code(&pe)),
                        };
                        return emit_failure(&failure, json_out, out, err);
                    }
                    Err(outpost_ipc::Error::Timeout) => {
                        let failure = Failure {
                            exit: 4,
                            code: "TIMEOUT".into(),
                            message: "Timed out waiting for recheck completion".into(),
                        };
                        return emit_failure(&failure, json_out, out, err);
                    }
                    Err(_) => {
                        let failure = Failure {
                            exit: 3,
                            code: "DAEMON_UNAVAILABLE".into(),
                            message: "Outpost daemon became unavailable while waiting".into(),
                        };
                        return emit_failure(&failure, json_out, out, err);
                    }
                }
                if !is_terminal_scan_state(&scan_state) {
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
            // Terminal: render the refreshed finding when available.
            if let Ok(r) = client.call("findings.get", json!({"finding_id": id}))
                && r.ok
                && let Some(result) = r.result.clone()
            {
                data = result;
                last_resp = r;
            }
        }
    }
    last_resp.result = Some(data.clone());
    if json_out {
        let envelope = success_envelope(client, &last_resp);
        if emit_json(out, &envelope) { 0 } else { 1 }
    } else {
        render_recheck(&data, out);
        if scan_state == "partial" || scan_state == "failed" {
            4
        } else {
            0
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_findings(
    client: &dyn CliClient,
    severity: Option<String>,
    state: Option<String>,
    limit: Option<u32>,
    cursor: Option<String>,
    fail_on: Option<String>,
    json_out: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> i32 {
    let mut params = serde_json::Map::new();
    if let Some(sev) = severity {
        if severity_rank(&sev).is_none() {
            return usage_error("invalid --severity", json_out, out, err);
        }
        params.insert("severity".into(), json!(sev));
    }
    if let Some(state) = state {
        if !matches!(
            state.as_str(),
            "open" | "acknowledged" | "suppressed" | "resolved"
        ) {
            return usage_error("invalid --state", json_out, out, err);
        }
        params.insert("state".into(), json!(state));
    }
    let limit = limit.unwrap_or(100);
    if !(1..=100).contains(&limit) {
        return usage_error("--limit must be 1..100", json_out, out, err);
    }
    params.insert("limit".into(), json!(limit));
    if let Some(cursor) = cursor {
        params.insert("cursor".into(), json!(cursor));
    }
    let fail_threshold = match fail_on {
        Some(value) => match severity_rank(&value) {
            Some(rank) if value != "unknown" => Some(rank),
            _ => return usage_error("invalid --fail-on", json_out, out, err),
        },
        None => None,
    };
    let resp = match call_daemon(client, "findings.list", Value::Object(params)) {
        Ok(resp) => resp,
        Err(f) => return emit_failure(&f, json_out, out, err),
    };
    let data = resp.result.clone().unwrap_or(Value::Null);
    if json_out {
        let envelope = success_envelope(client, &resp);
        if !emit_json(out, &envelope) {
            return 1;
        }
    } else {
        render_findings(&data, out);
    }
    if let Some(threshold) = fail_threshold {
        let items = data
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        // Unknown/partial coverage must never pass a requested policy gate.
        let coverage_unknown = items
            .iter()
            .any(|item| item.get("coverage_status").and_then(Value::as_str) != Some("complete"));
        if coverage_unknown {
            let failure = Failure {
                exit: 4,
                code: "COVERAGE_UNKNOWN".into(),
                message:
                    "Policy gate not passed: one or more findings have unknown/partial coverage"
                        .into(),
            };
            return emit_failure(&failure, false, out, err);
        }
        let hit = items.iter().any(|item| {
            item.get("severity")
                .and_then(Value::as_str)
                .and_then(severity_rank)
                .is_some_and(|rank| rank <= threshold)
        });
        if hit {
            return 10;
        }
    }
    0
}

fn s<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("unknown")
}

fn render_status(data: &Value, out: &mut dyn Write) {
    let _ = writeln!(out, "Daemon: {}", s(data, "daemon"));
    let _ = writeln!(
        out,
        "Generation: {}",
        data.get("generation").and_then(Value::as_u64).unwrap_or(0)
    );
    match data.get("scan") {
        Some(scan) if !scan.is_null() => {
            let _ = writeln!(out, "Latest scan: {} ({})", s(scan, "state"), s(scan, "id"));
        }
        _ => {
            let _ = writeln!(out, "Latest scan: none yet");
        }
    }
    if data["scan"]["state"] == "completed" && data["status_contract"] == 2 {
        let counts = &data["counts"];
        let _ = write!(out, "Findings:");
        for key in [
            "open",
            "actionable",
            "acknowledged",
            "suppressed",
            "resolved",
        ] {
            let n = counts[key]
                .as_u64()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".into());
            let _ = write!(out, " {key}={n}");
        }
        let _ = writeln!(
            out,
            "\nOpen severity: {}\nLast completed: {}",
            counts["severity"],
            s(&data["scan"], "ended_at")
        );
    } else {
        let _ = writeln!(out, "Findings: unknown (no current completed status)");
    }
    if let Some(cov) = data.get("coverage") {
        let _ = writeln!(
            out,
            "Coverage: {}",
            cov.get("overall")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
        );
        if let Some(items) = cov.get("by_collector").and_then(Value::as_array) {
            for item in items {
                let reason = item
                    .get("reason_code")
                    .and_then(Value::as_str)
                    .map(|r| format!(" ({r})"))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "  {}: {}{}",
                    s(item, "collector_id"),
                    s(item, "status"),
                    reason
                );
            }
        }
    }
    if let Some(intel) = data.get("intel") {
        let last = intel
            .get("last_refresh")
            .and_then(Value::as_str)
            .unwrap_or("never");
        let _ = writeln!(
            out,
            "Intel: {} (last refresh: {})",
            intel
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("offline"),
            last
        );
    }
}

fn render_scan(data: &Value, out: &mut dyn Write) {
    let _ = writeln!(out, "Scan: {}", s(data, "state"));
    if let Some(id) = data.get("scan_id").and_then(Value::as_str) {
        let _ = writeln!(out, "Scan ID: {id}");
    }
    if let Some(g) = data.get("generation").and_then(Value::as_u64) {
        let _ = writeln!(out, "Generation: {g}");
    }
    if let Some(cov) = data
        .get("coverage")
        .or_else(|| data.get("coverage_summary"))
        && let Some(overall) = cov.get("overall").and_then(Value::as_str)
    {
        let _ = writeln!(out, "Coverage: {overall}");
    }
}

fn render_findings(data: &Value, out: &mut dyn Write) {
    let items = data
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if items.is_empty() {
        let _ = writeln!(out, "No findings.");
    } else {
        for item in &items {
            let _ = writeln!(
                out,
                "{:<8} {:<12} {:<32} {}  {}",
                s(item, "severity"),
                s(item, "lifecycle"),
                s(item, "rule_id"),
                s(item, "id"),
                s(item, "title")
            );
        }
    }
    if let Some(cursor) = data.get("next_cursor").and_then(Value::as_str) {
        let _ = writeln!(out, "Next cursor: {cursor}");
    }
}

fn render_finding(data: &Value, out: &mut dyn Write) {
    let _ = writeln!(out, "{}", s(data, "title"));
    let _ = writeln!(out, "ID: {}", s(data, "id"));
    let _ = writeln!(
        out,
        "Rule: {} (version {})",
        s(data, "rule_id"),
        data.get("rule_version")
            .and_then(Value::as_u64)
            .unwrap_or(0)
    );
    let _ = writeln!(
        out,
        "Severity: {}  Confidence: {}  Lifecycle: {}  Coverage: {}",
        s(data, "severity"),
        s(data, "confidence"),
        s(data, "lifecycle"),
        s(data, "coverage_status")
    );
    let _ = writeln!(out, "Summary: {}", s(data, "summary"));
    let _ = writeln!(
        out,
        "First seen: {}  Last seen: {}  Verified: {}",
        s(data, "first_seen"),
        s(data, "last_seen"),
        data.get("last_verified_at")
            .and_then(Value::as_str)
            .unwrap_or("never")
    );
    if let Some(reason) = data.get("acknowledgement_reason").and_then(Value::as_str) {
        let _ = writeln!(out, "Acknowledged reason: {reason}");
    }
    if let Some(reason) = data.get("suppression_reason").and_then(Value::as_str) {
        let until = data
            .get("suppression_until")
            .and_then(Value::as_str)
            .unwrap_or("");
        let _ = writeln!(out, "Suppressed reason: {reason} until {until}");
    }
    if let Some(reason) = data.get("resolved_reason").and_then(Value::as_str) {
        let at = data
            .get("resolved_at")
            .and_then(Value::as_str)
            .unwrap_or("");
        let _ = writeln!(out, "Resolved: {reason} at {at}");
    }
    let _ = writeln!(out, "Evidence:");
    if let Some(refs) = data.get("evidence_refs").and_then(Value::as_array) {
        for r in refs {
            if let Some(r) = r.as_str() {
                let _ = writeln!(out, "  - {r}");
            }
        }
    }
    if let Some(g) = data.get("guidance").filter(|g| !g.is_null()) {
        let _ = writeln!(out, "Guidance: {}", s(g, "title"));
        let _ = writeln!(out, "  {}", s(g, "summary"));
        if let Some(steps) = g.get("steps").and_then(Value::as_array) {
            let _ = writeln!(out, "  Steps (manual):");
            for (i, step) in steps.iter().filter_map(Value::as_str).enumerate() {
                let _ = writeln!(out, "    {}. {step}", i + 1);
            }
        }
        if let Some(risks) = g.get("risks").and_then(Value::as_array) {
            let _ = writeln!(out, "  Risks:");
            for risk in risks.iter().filter_map(Value::as_str) {
                let _ = writeln!(out, "    - {risk}");
            }
        }
    }
    if let Some(history) = data.get("history").and_then(Value::as_array) {
        let _ = writeln!(out, "History:");
        for entry in history {
            let _ = writeln!(
                out,
                "  {} {} {} {}",
                s(entry, "observed_at"),
                s(entry, "lifecycle"),
                entry.get("reason").and_then(Value::as_str).unwrap_or(""),
                s(entry, "coverage_status")
            );
        }
    }
}

fn render_inventory(data: &Value, out: &mut dyn Write) {
    let items = data
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if items.is_empty() {
        let _ = writeln!(out, "No inventory assets.");
    } else {
        for item in &items {
            let version = item
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let eco = item.get("ecosystem").and_then(Value::as_str).unwrap_or("-");
            let _ = writeln!(
                out,
                "{:<9} {:<10} {:<32} {:<16} {}",
                s(item, "kind"),
                eco,
                s(item, "canonical_name"),
                version,
                s(item, "location_label")
            );
        }
    }
    if let Some(cursor) = data.get("next_cursor").and_then(Value::as_str) {
        let _ = writeln!(out, "Next cursor: {cursor}");
    }
}

fn render_agents(data: &Value, out: &mut dyn Write) {
    let agents = data
        .get("agents")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if agents.is_empty() {
        let _ = writeln!(out, "No supported agent configurations discovered.");
    }
    for agent in &agents {
        let _ = writeln!(
            out,
            "{} ({}) declared={} adapter={} confidence={} source={}",
            agent
                .get("family")
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
            agent.get("id").and_then(Value::as_str).unwrap_or(""),
            s(agent, "permission_mode"),
            s(agent, "adapter_status"),
            s(agent, "confidence"),
            s(agent, "source_label")
        );
        if let Some(servers) = agent.get("mcp_servers").and_then(Value::as_array) {
            for server in servers {
                let _ = writeln!(
                    out,
                    "  mcp {} [{}] reviewed={} id={}",
                    s(server, "label"),
                    s(server, "transport"),
                    server
                        .get("reviewed")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    server.get("id").and_then(Value::as_str).unwrap_or("")
                );
            }
        }
    }
    if let Some(cursor) = data.get("next_cursor").and_then(Value::as_str) {
        let _ = writeln!(out, "Next cursor: {cursor}");
    }
}

fn render_activity(data: &Value, out: &mut dyn Write) {
    let items = data
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if items.is_empty() {
        let _ = writeln!(out, "No activity yet.");
    }
    for item in &items {
        let _ = writeln!(
            out,
            "{} {:<20} {}",
            s(item, "timestamp"),
            s(item, "kind"),
            s(item, "sanitized_summary")
        );
    }
    if let Some(cursor) = data.get("next_cursor").and_then(Value::as_str) {
        let _ = writeln!(out, "Next cursor: {cursor}");
    }
}

fn render_doctor(data: &Value, out: &mut dyn Write) {
    for key in [
        "schema_version",
        "generation",
        "scans_count",
        "findings_count",
        "assets_count",
        "advisories_count",
        "intel_mode",
        "quick_check_ok",
    ] {
        if let Some(value) = data.get(key) {
            let _ = writeln!(out, "{key}: {value}");
        }
    }
    if let Some(notes) = data.get("notes").and_then(Value::as_array) {
        for note in notes.iter().filter_map(Value::as_str) {
            let _ = writeln!(out, "note: {note}");
        }
    }
}

fn render_intel_status(data: &Value, out: &mut dyn Write) {
    let _ = writeln!(out, "Advisory cache: {}", s(data, "mode"));
    if let Some(last) = data.get("last_refresh").filter(|v| !v.is_null()) {
        let _ = writeln!(out, "Last refresh: {last}");
    }
    if let Some(sources) = data.get("sources").and_then(Value::as_array) {
        for source in sources {
            let _ = writeln!(
                out,
                "{}: {} · {} records · stale: {}",
                s(source, "source"),
                s(source, "status"),
                source
                    .get("record_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                source
                    .get("stale")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            if let Some(error) = source.get("last_error").filter(|v| !v.is_null()) {
                let _ = writeln!(out, "  last error: {error}");
            }
        }
    }
}

fn render_intel_update(data: &Value, out: &mut dyn Write) {
    match s(data, "status") {
        "updated" => {
            let _ = writeln!(
                out,
                "Updated {} · {} records · fetched {}",
                s(data, "source"),
                data.get("record_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                s(data, "fetched_at"),
            );
        }
        "error" => {
            let _ = writeln!(
                out,
                "Update failed for {} ({}) · cached data kept",
                s(data, "source"),
                s(data, "error_code"),
            );
        }
        other => {
            let _ = writeln!(out, "Advisory update: {other}");
        }
    }
}

fn render_recheck(data: &Value, out: &mut dyn Write) {
    if data.get("title").is_some() {
        // findings.get shape after waiting
        let _ = writeln!(out, "Finding {} rechecked", s(data, "id"));
        let _ = writeln!(
            out,
            "Lifecycle: {}  Coverage: {}  Last verified: {}",
            s(data, "lifecycle"),
            s(data, "coverage_status"),
            data.get("last_verified_at")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
        );
        if let Some(reason) = data.get("resolved_reason").and_then(Value::as_str) {
            let _ = writeln!(out, "Resolved reason: {reason}");
        }
    } else {
        let _ = writeln!(
            out,
            "Recheck state: {} (finding {}, scan {}, generation {})",
            s(data, "state"),
            s(data, "finding_id"),
            s(data, "scan_id"),
            data.get("generation").and_then(Value::as_u64).unwrap_or(0)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    struct MockClient {
        responses: RefCell<VecDeque<Result<Response, outpost_ipc::Error>>>,
        calls: RefCell<Vec<(String, Value)>>,
    }

    impl MockClient {
        fn new(responses: Vec<Result<Response, outpost_ipc::Error>>) -> Self {
            Self {
                responses: RefCell::new(responses.into()),
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl CliClient for MockClient {
        fn call(&self, method: &str, params: Value) -> Result<Response, outpost_ipc::Error> {
            self.calls.borrow_mut().push((method.to_string(), params));
            self.responses
                .borrow_mut()
                .pop_front()
                .unwrap_or(Err(outpost_ipc::Error::Timeout))
        }
    }

    fn ok(result: Value, generation: u64) -> Result<Response, outpost_ipc::Error> {
        Ok(Response {
            protocol_version: 1,
            request_id: "req-test".into(),
            ok: true,
            generation: Some(generation),
            observed_at: None,
            result: Some(result),
            error: None,
        })
    }

    fn err(pe: ProtocolError) -> Result<Response, outpost_ipc::Error> {
        Ok(Response {
            protocol_version: 1,
            request_id: "req-test".into(),
            ok: false,
            generation: None,
            observed_at: None,
            result: None,
            error: Some(pe),
        })
    }

    fn parse(args: &[&str]) -> Cli {
        let mut all = vec!["outpost"];
        all.extend_from_slice(args);
        Cli::try_parse_from(all).unwrap()
    }

    fn run_args(client: &MockClient, args: &[&str]) -> (i32, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_cli(parse(args), client, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn version_is_local_and_only_verbose_discloses_the_build() {
        let client = MockClient::new(vec![]);
        let version = concat!("Outpost ", env!("CARGO_PKG_VERSION"));
        let build = include_str!("../../../BUILD_NUMBER").trim();
        for flag in ["--version", "-V"] {
            assert_eq!(
                run_args(&client, &[flag]),
                (0, format!("{version}\n"), String::new())
            );
            assert_eq!(
                run_args(&client, &[flag, "--verbose"]),
                (0, format!("{version} (build {build})\n"), String::new())
            );
        }
        assert!(client.calls.borrow().is_empty());
        assert!(Cli::try_parse_from(["outpost"]).is_err());
        assert!(Cli::try_parse_from(["outpost", "--verbose"]).is_err());
        assert!(Cli::try_parse_from(["outpost", "--version", "scan"]).is_err());
    }

    #[test]
    fn status_json_is_single_versioned_envelope() {
        let client = MockClient::new(vec![ok(
            json!({
                "daemon": "running",
                "generation": 4,
                "scan": {"id": "s1", "state": "completed"},
                "coverage": {"overall": "complete", "by_collector": []},
                "counts": {"open": 1},
                "intel": {"mode": "offline", "last_refresh": null}
            }),
            4,
        )]);
        let (code, out, err) = run_args(&client, &["status", "--json"]);
        assert_eq!(code, 0);
        assert!(err.is_empty());
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["generation"], 4);
        assert_eq!(v["data"]["daemon"], "running");
        assert!(v["coverage"].is_object());
        assert_eq!(client.calls.borrow()[0].0, "status.get");
    }

    #[test]
    fn daemon_unavailable_exits_3_with_typed_json_error() {
        let client = MockClient::new(vec![Err(outpost_ipc::Error::Io(std::io::Error::other(
            "No such file or directory",
        )))]);
        let (code, out, _err) = run_args(&client, &["status", "--json"]);
        assert_eq!(code, 3);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"]["code"], "DAEMON_UNAVAILABLE");
        let (code, _out, err) = run_args(
            &MockClient::new(vec![Err(outpost_ipc::Error::Io(std::io::Error::other(
                "x",
            )))]),
            &["status"],
        );
        assert_eq!(code, 3);
        assert!(err.contains("unavailable"));
    }

    #[test]
    fn daemon_errors_map_typed_exit_codes() {
        let client = MockClient::new(vec![err(ProtocolError::NotFound)]);
        let (code, out, _err) = run_args(
            &client,
            &[
                "findings",
                "show",
                "00000000-0000-4000-8000-000000000001",
                "--json",
            ],
        );
        assert_eq!(code, 1);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["error"]["code"], "NOT_FOUND");
        let client = MockClient::new(vec![err(ProtocolError::Timeout)]);
        let (code, _out, _err) = run_args(&client, &["status", "--json"]);
        assert_eq!(code, 4);
    }

    #[test]
    fn invalid_inputs_exit_2_without_calling_daemon() {
        let client = MockClient::new(vec![]);
        for args in [
            vec!["findings", "--severity", "bogus"],
            vec!["findings", "--state", "closed"],
            vec!["findings", "--limit", "101"],
            vec!["findings", "show", "not-a-uuid"],
            vec!["recheck", "not-a-uuid"],
            vec!["inventory", "--kind", "bogus"],
            vec!["activity", "--kind", "bogus"],
        ] {
            let (code, _out, err) = run_args(&client, &args);
            assert_eq!(code, 2, "args {args:?} err {err}");
        }
        assert!(client.calls.borrow().is_empty());
    }

    #[test]
    fn findings_list_renders_and_uses_filters() {
        let client = MockClient::new(vec![ok(
            json!({
                "items": [{
                    "id": "00000000-0000-4000-8000-000000000001",
                    "rule_id": "system.filevault.disabled",
                    "severity": "medium",
                    "lifecycle": "open",
                    "coverage_status": "complete",
                    "title": "FileVault is disabled"
                }],
                "next_cursor": null,
                "coverage": {"overall": "complete", "by_collector": []}
            }),
            5,
        )]);
        let (code, out, _err) = run_args(
            &client,
            &[
                "findings",
                "--severity",
                "medium",
                "--state",
                "open",
                "--json",
            ],
        );
        assert_eq!(code, 0);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["data"]["items"][0]["rule_id"],
            "system.filevault.disabled"
        );
        let calls = client.calls.borrow();
        assert_eq!(calls[0].0, "findings.list");
        assert_eq!(calls[0].1["severity"], "medium");
        assert_eq!(calls[0].1["state"], "open");
        assert_eq!(calls[0].1["limit"], 100);
    }

    #[test]
    fn fail_on_gate_exit_codes_and_unknown_coverage() {
        let hit = json!({
            "items": [{
                "id": "00000000-0000-4000-8000-000000000001",
                "severity": "high",
                "coverage_status": "complete"
            }],
            "next_cursor": null,
            "coverage": {"overall": "complete"}
        });
        let (code, out, _err) = run_args(
            &MockClient::new(vec![ok(hit.clone(), 1)]),
            &["findings", "--fail-on", "high", "--json"],
        );
        assert_eq!(code, 10);
        assert!(serde_json::from_str::<Value>(&out).is_ok());

        let below = json!({
            "items": [{"id":"00000000-0000-4000-8000-000000000001","severity":"low","coverage_status":"complete"}],
            "coverage": {"overall": "complete"}
        });
        let (code, _out, _err) = run_args(
            &MockClient::new(vec![ok(below, 1)]),
            &["findings", "--fail-on", "high"],
        );
        assert_eq!(code, 0);

        let partial = json!({
            "items": [{"id":"00000000-0000-4000-8000-000000000001","severity":"high","coverage_status":"partial"}],
            "coverage": {"overall": "partial"}
        });
        let (code, _out, err) = run_args(
            &MockClient::new(vec![ok(partial, 1)]),
            &["findings", "--fail-on", "high"],
        );
        assert_eq!(code, 4);
        assert!(err.contains("unknown/partial coverage"));
    }

    #[test]
    fn finding_show_renders_guidance_and_history_without_raw_errors() {
        let client = MockClient::new(vec![ok(
            json!({
                "id": "00000000-0000-4000-8000-000000000001",
                "rule_id": "system.filevault.disabled",
                "rule_version": 1,
                "severity": "medium",
                "confidence": "high",
                "lifecycle": "open",
                "coverage_status": "complete",
                "title": "FileVault is disabled",
                "summary": "FileVault is not enabled.",
                "first_seen": "2026-01-01T00:00:00Z",
                "last_seen": "2026-01-01T00:00:00Z",
                "last_verified_at": "2026-01-01T00:00:00Z",
                "evidence_refs": ["rule:system.filevault.disabled:filevault_state=disabled"],
                "guidance": {"id": "enable_filevault", "title": "Review full-disk encryption", "summary": "x", "steps": ["Step one"], "prerequisites": [], "risks": ["Risk one"]},
                "history": [{"observed_at": "2026-01-01T00:00:00Z", "lifecycle": "open", "coverage_status": "complete", "reason": null}],
                "coverage": {"overall": "complete"}
            }),
            1,
        )]);
        let (code, out, err) = run_args(
            &client,
            &["findings", "show", "00000000-0000-4000-8000-000000000001"],
        );
        assert_eq!(code, 0);
        assert!(err.is_empty());
        assert!(out.contains("Guidance: Review full-disk encryption"));
        assert!(out.contains("Step one"));
        assert!(out.contains("Risk one"));
        assert!(out.contains("History:"));
    }

    #[test]
    fn scan_wait_polls_until_terminal_and_handles_partial() {
        let client = MockClient::new(vec![
            ok(
                json!({"scan_id":"00000000-0000-4000-8000-000000000010","state":"running","generation":2,"coverage":{"overall":"partial"}}),
                2,
            ),
            ok(
                json!({"scan_id":"00000000-0000-4000-8000-000000000010","state":"partial","generation":2,"coverage":{"overall":"partial"}}),
                2,
            ),
        ]);
        let (code, out, _err) = run_args(&client, &["scan", "--wait", "--json"]);
        assert_eq!(code, 0);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["data"]["state"], "partial");
        assert_eq!(client.calls.borrow()[0].0, "scan.start");
        assert_eq!(client.calls.borrow()[1].0, "scan.get");

        let (code, out, _err) = run_args(
            &MockClient::new(vec![ok(
                json!({"scan_id":"00000000-0000-4000-8000-000000000010","state":"partial","generation":2,"coverage":{"overall":"partial"}}),
                2,
            )]),
            &["scan"],
        );
        assert_eq!(code, 4);
        assert!(out.contains("Scan: partial"));
    }

    #[test]
    fn recheck_and_agent_and_inventory_activity_renderers() {
        let (code, out, _) = run_args(
            &MockClient::new(vec![ok(
                json!({"finding_id":"00000000-0000-4000-8000-000000000001","scan_id":"00000000-0000-4000-8000-000000000010","state":"completed","generation":2,"coverage":{"overall":"complete"}}),
                2,
            )]),
            &["recheck", "00000000-0000-4000-8000-000000000001"],
        );
        assert_eq!(code, 0);
        assert!(out.contains("Recheck state: completed"));

        let (code, out, _) = run_args(
            &MockClient::new(vec![ok(
                json!({"assets": [], "findings": [], "messages": []}),
                0,
            )]),
            &["doctor"],
        );
        assert_eq!(code, 0);
        assert!(out.is_empty());

        let (code, out, _) = run_args(
            &MockClient::new(vec![ok(
                json!({
                    "agents": [{
                        "id": "a1", "family": "codex", "permission_mode": "unrestricted",
                        "adapter_status": "supported", "confidence": "high", "source_label": "agent.codex.config",
                        "mcp_servers": [{"id": "s1", "label": "tools", "transport": "remote", "reviewed": false}]
                    }],
                    "next_cursor": null
                }),
                1,
            )]),
            &["agents"],
        );
        assert_eq!(code, 0);
        assert!(out.contains("mcp tools [remote] reviewed=false"));

        let (code, out, _) = run_args(
            &MockClient::new(vec![ok(
                json!({
                    "items": [{"id":"00000000-0000-4000-8000-000000000020","kind":"scan_completed","timestamp":"2026-01-01T00:00:00Z","sanitized_summary":"Scan completed"}],
                    "next_cursor": null
                }),
                1,
            )]),
            &["activity"],
        );
        assert_eq!(code, 0);
        assert!(out.contains("scan_completed"));

        let (code, out, _) = run_args(
            &MockClient::new(vec![ok(
                json!({
                    "items": [{"id":"00000000-0000-4000-8000-000000000021","kind":"package","ecosystem":"npm","canonical_name":"left-pad","version":null,"location_label":"node.global"}],
                    "next_cursor": null
                }),
                1,
            )]),
            &["inventory", "--kind", "package"],
        );
        assert_eq!(code, 0);
        assert!(out.contains("left-pad"));
        assert!(out.contains("unknown"));
    }

    #[test]
    fn recheck_wait_polls_scan_then_renders_finding() {
        let finding_id = "00000000-0000-4000-8000-000000000001";
        let client = MockClient::new(vec![
            ok(
                json!({"finding_id": finding_id, "scan_id": "scan-9", "state": "running", "generation": 1}),
                1,
            ),
            ok(
                json!({"scan_id": "scan-9", "state": "running", "generation": 1}),
                1,
            ),
            ok(
                json!({"scan_id": "scan-9", "state": "completed", "generation": 2}),
                2,
            ),
            ok(
                json!({
                    "id": finding_id, "rule_id": "system.filevault.disabled", "rule_version": 1,
                    "title": "FileVault is disabled", "severity": "medium", "confidence": "high",
                    "lifecycle": "open", "coverage_status": "complete",
                    "summary": "FileVault is off", "evidence_refs": ["filevault_state=disabled"],
                    "guidance_id": "enable_filevault",
                    "first_seen": "2026-12-22T00:00:00Z", "last_seen": "2026-12-22T01:00:00Z",
                    "last_verified_at": "2026-12-22T01:00:00Z"
                }),
                2,
            ),
        ]);
        let (code, out, _err) = run_args(&client, &["recheck", finding_id, "--wait"]);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("rechecked"), "{out}");
        assert!(out.contains("Lifecycle: open"), "{out}");
        let calls: Vec<String> = client
            .calls
            .borrow()
            .iter()
            .map(|(m, _)| m.clone())
            .collect();
        assert_eq!(
            calls,
            vec![
                "finding.recheck".to_string(),
                "scan.get".to_string(),
                "scan.get".to_string(),
                "findings.get".to_string()
            ]
        );
    }

    #[test]
    fn intel_status_calls_daemon_and_renders_sources() {
        let client = MockClient::new(vec![ok(
            json!({
                "mode": "cached",
                "last_refresh": "2026-12-22T00:00:00Z",
                "sources": [
                    {"source": "osv", "status": "ok", "record_count": 42, "stale": false, "last_error": null}
                ]
            }),
            3,
        )]);
        let (code, out, _err) = run_args(&client, &["intel", "status"]);
        assert_eq!(code, 0);
        assert!(out.contains("Advisory cache: cached"), "{out}");
        assert!(out.contains("osv: ok · 42 records"), "{out}");
        assert_eq!(client.calls.borrow()[0].0, "intel.status");
        assert_eq!(client.calls.borrow()[0].1, json!({}));
    }

    #[test]
    fn intel_update_without_consent_never_calls_daemon() {
        let client = MockClient::new(vec![]);
        let (code, _out, err) = run_args(&client, &["intel", "update", "--source", "osv"]);
        assert_eq!(code, 2);
        assert!(err.contains("--consent"), "{err}");
        assert!(client.calls.borrow().is_empty());
    }

    #[test]
    fn intel_update_with_consent_sends_explicit_opt_in() {
        let client = MockClient::new(vec![ok(
            json!({
                "source": "osv", "status": "updated", "record_count": 7,
                "fetched_at": "2026-12-22T00:00:00Z"
            }),
            1,
        )]);
        let (code, out, _err) = run_args(
            &client,
            &["intel", "update", "--source", "osv", "--consent", "--json"],
        );
        assert_eq!(code, 0);
        assert_eq!(client.calls.borrow()[0].0, "intel.update");
        assert_eq!(
            client.calls.borrow()[0].1,
            json!({"source": "osv", "consent": true})
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["data"]["status"], "updated");
    }
}
