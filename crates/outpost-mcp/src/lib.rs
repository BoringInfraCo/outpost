//! Outpost read-only MCP stdio adapter.
//!
//! JSON-RPC 2.0 over newline-delimited stdio. Stdout is reserved for protocol
//! messages. All nine tools are read-only and call the Outpost daemon over
//! local IPC protocol v1; no tool triggers scans, changes settings, executes
//! remediation, accepts paths/SQL/shell text, or accesses the network.
//! `check_dependency` reads the local advisory cache only (offline unknown if
//! no cache entry).

use serde_json::{Map, Value, json};
use std::io::{BufRead, BufReader, Write};

use outpost_ipc::client::call_blocking;
use outpost_ipc::protocol::{Response, socket_path};

pub const SCHEMA_VERSION: u64 = 1;
const MAX_RESULTS: u64 = 100;
const MAX_STRING_BYTES: usize = 256;
const MAX_CURSOR_BYTES: usize = 1024;
/// MCP protocol versions negotiated verbatim when the client proposes
/// one. `2025-11-25` added in R4 after the official Inspector (current
/// TS SDK) proposed it and was rejected by our fallback reply. The
/// read-only tool surface used here (initialize, tools/list, tools/call)
/// is shape-compatible across these versions.
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"];
#[cfg(test)]
const TEST_FINDING_ID: &str = "00000000-0000-4000-8000-000000000001";

/// Minimal daemon transport abstraction so tool behavior can be unit tested
/// without a live daemon or network.
pub trait DaemonCall {
    fn call(&self, method: &str, params: Value) -> Result<Response, String>;
}

/// Live IPC daemon client.
pub struct IpcDaemon;
impl DaemonCall for IpcDaemon {
    fn call(&self, method: &str, params: Value) -> Result<Response, String> {
        call_blocking(method, params).map_err(|e| format!("daemon unavailable: {e}"))
    }
}

struct ToolSpec {
    name: &'static str,
    description: &'static str,
    schema: fn() -> Value,
}

fn tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "get_security_posture",
            description: "Counts, coverage, scan age and intel mode/freshness from the local daemon.",
            schema: get_security_posture_schema,
        },
        ToolSpec {
            name: "list_findings",
            description: "Sanitized finding summaries with filters and cursor pagination (max 100).",
            schema: list_findings_schema,
        },
        ToolSpec {
            name: "get_finding",
            description: "One sanitized finding with evidence, reason, guidance and source refs.",
            schema: get_finding_schema,
        },
        ToolSpec {
            name: "check_toolchain",
            description: "Cached toolchain inventory and related toolchain findings.",
            schema: check_toolchain_schema,
        },
        ToolSpec {
            name: "inspect_agent_permissions",
            description: "Declared agent permission modes, adapter confidence and MCP metadata.",
            schema: inspect_agent_permissions_schema,
        },
        ToolSpec {
            name: "check_dependency",
            description: "Offline cached exact ecosystem/name/version advisory match; unknown when no cache.",
            schema: check_dependency_schema,
        },
        ToolSpec {
            name: "check_secret_exposure",
            description: "Metadata-only credential hygiene findings (never file contents).",
            schema: check_secret_exposure_schema,
        },
        ToolSpec {
            name: "propose_remediation",
            description: "Curated manual guidance with prerequisites and risks; never executable.",
            schema: propose_remediation_schema,
        },
        ToolSpec {
            name: "verify_remediation",
            description: "Latest finding verification/recheck state; does not start a scan.",
            schema: verify_remediation_schema,
        },
    ]
}

fn empty_schema() -> Value {
    json!({
        "type": "object",
        "properties": {},
        "additionalProperties": false
    })
}

fn limit_prop() -> Value {
    json!({"type": "integer", "minimum": 1, "maximum": MAX_RESULTS})
}

fn cursor_prop() -> Value {
    json!({"type": "string", "minLength": 1, "maxLength": MAX_CURSOR_BYTES})
}

fn id_prop() -> Value {
    json!({"type": "string", "minLength": 36, "maxLength": 36})
}

fn get_security_posture_schema() -> Value {
    empty_schema()
}

fn list_findings_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info", "unknown"]},
            "state": {"type": "string", "enum": ["open", "acknowledged", "suppressed", "resolved"]},
            "limit": limit_prop(),
            "cursor": cursor_prop()
        },
        "additionalProperties": false
    })
}

fn get_finding_schema() -> Value {
    json!({
        "type": "object",
        "properties": {"finding_id": id_prop()},
        "required": ["finding_id"],
        "additionalProperties": false
    })
}

fn check_toolchain_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "kind": {"type": "string", "enum": ["tool", "runtime", "package", "extension"]},
            "limit": limit_prop(),
            "cursor": cursor_prop()
        },
        "additionalProperties": false
    })
}

fn inspect_agent_permissions_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "agent_id": id_prop(),
            "limit": limit_prop(),
            "cursor": cursor_prop()
        },
        "additionalProperties": false
    })
}

fn check_dependency_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "ecosystem": {"type": "string", "minLength": 1, "maxLength": MAX_STRING_BYTES},
            "name": {"type": "string", "minLength": 1, "maxLength": MAX_STRING_BYTES},
            "version": {"type": "string", "minLength": 1, "maxLength": MAX_STRING_BYTES}
        },
        "required": ["ecosystem", "name", "version"],
        "additionalProperties": false
    })
}

fn check_secret_exposure_schema() -> Value {
    json!({
        "type": "object",
        "properties": {"limit": limit_prop(), "cursor": cursor_prop()},
        "additionalProperties": false
    })
}

fn propose_remediation_schema() -> Value {
    json!({
        "type": "object",
        "properties": {"finding_id": id_prop()},
        "required": ["finding_id"],
        "additionalProperties": false
    })
}

fn verify_remediation_schema() -> Value {
    json!({
        "type": "object",
        "properties": {"finding_id": id_prop()},
        "required": ["finding_id"],
        "additionalProperties": false
    })
}

/// Run the MCP stdio server.
pub fn run() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let daemon = IpcDaemon;

    // Do not log to stdout: it carries JSON-RPC only.
    let _ = socket_path();

    loop {
        let mut line = String::new();
        let bytes = reader.read_line(&mut line)?;
        if bytes == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let response = error_response(Value::Null, -32700, "Parse error");
                write_response(&mut writer, &response)?;
                continue;
            }
        };
        if let Some(response) = handle_message(request, &daemon) {
            write_response(&mut writer, &response)?;
        }
    }
    Ok(())
}

fn write_response(
    writer: &mut impl Write,
    response: &Value,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    writeln!(writer, "{}", serde_json::to_string(response)?)?;
    writer.flush()?;
    Ok(())
}

/// Handle a parsed JSON-RPC message. Returns `None` for notifications.
pub fn handle_message(message: Value, daemon: &dyn DaemonCall) -> Option<Value> {
    let id = message.get("id").cloned();
    let method = message.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = message.get("params").cloned().unwrap_or(Value::Null);

    // JSON-RPC notifications must not receive a response.
    if id.is_none() || id.as_ref().is_some_and(Value::is_null) {
        return None;
    }
    let id = id.unwrap_or(Value::Null);

    let response = match method {
        "initialize" => handle_initialize(id.clone(), &params),
        "ping" => ok_response(id.clone(), json!({})),
        "tools/list" => handle_tools_list(id.clone()),
        "tools/call" => handle_tools_call(id.clone(), &params, daemon),
        _ => error_response(id.clone(), -32601, "Method not found"),
    };
    Some(response)
}

fn handle_initialize(id: Value, params: &Value) -> Value {
    let requested = params
        .get("protocolVersion")
        .and_then(|v| v.as_str())
        .unwrap_or(SUPPORTED_PROTOCOL_VERSIONS[0]);
    let negotiated = if SUPPORTED_PROTOCOL_VERSIONS.contains(&requested) {
        requested
    } else {
        SUPPORTED_PROTOCOL_VERSIONS[0]
    };
    ok_response(
        id,
        json!({
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": {"listChanged": false}
            },
            "serverInfo": {"name": "outpost", "version": env!("CARGO_PKG_VERSION")},
            "instructions": "Read-only Outpost workstation exposure tools. No state changes, no network."
        }),
    )
}

fn handle_tools_list(id: Value) -> Value {
    let tools: Vec<Value> = tool_specs()
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "inputSchema": (t.schema)(),
                "annotations": {"readOnlyHint": true}
            })
        })
        .collect();
    ok_response(id, json!({"tools": tools}))
}

fn handle_tools_call(id: Value, params: &Value, daemon: &dyn DaemonCall) -> Value {
    let Some(obj) = params.as_object() else {
        return error_response(id, -32602, "Invalid params");
    };
    let Some(name) = obj.get("name").and_then(|v| v.as_str()) else {
        return error_response(id, -32602, "Invalid params: missing tool name");
    };
    let args = obj.get("arguments").cloned().unwrap_or(json!({}));
    // Reject unknown keys in params too.
    if obj.keys().any(|k| k != "name" && k != "arguments") {
        return error_response(id, -32602, "Invalid params: unknown field");
    }
    let Some(spec) = tool_specs().into_iter().find(|t| t.name == name) else {
        return error_response(id, -32601, "Tool not found");
    };
    if let Err(reason) = validate_args(name, &args, &(spec.schema)()) {
        return error_response(id, -32602, format!("Invalid params: {reason}"));
    }

    match call_tool(name, &args, daemon) {
        Ok((data, limitations)) => {
            let status = if limitations.is_empty() {
                "ok"
            } else {
                "partial"
            };
            let envelope = json!({
                "schema_version": SCHEMA_VERSION,
                "status": status,
                "observed_at": chrono_now(),
                "generation": data.get("generation").cloned().unwrap_or(Value::Null),
                "data": data.get("data").cloned().unwrap_or(data.clone()),
                "limitations": limitations
            });
            let summary = human_summary(name, &envelope);
            ok_response(
                id,
                json!({
                    "content": [{"type": "text", "text": summary}],
                    "structuredContent": envelope,
                    "isError": false
                }),
            )
        }
        Err(ToolError::Daemon(message)) => tool_error(id, message),
        Err(ToolError::Invalid(message)) => error_response(id, -32602, message),
    }
}

enum ToolError {
    Daemon(String),
    Invalid(String),
}

fn call_tool(
    name: &str,
    args: &Value,
    daemon: &dyn DaemonCall,
) -> Result<(Value, Vec<String>), ToolError> {
    let call = |method: &str, params: Value| match daemon.call(method, params) {
        Ok(resp) if resp.ok => {
            let generation = resp.generation;
            let observed_at = resp
                .observed_at
                .map(|t| t.to_rfc3339())
                .unwrap_or_else(chrono_now);
            Ok((resp.result.unwrap_or(json!({})), generation, observed_at))
        }
        Ok(resp) => Err(ToolError::Daemon(format!(
            "daemon error: {}",
            resp.error
                .map(|e| format!("{e:?}"))
                .unwrap_or_else(|| "unknown".into())
        ))),
        Err(e) => Err(ToolError::Daemon(sanitize_message(&e))),
    };

    match name {
        "get_security_posture" => {
            let (result, generation, observed_at) = call("status.get", json!({}))?;
            let mut limits = Vec::new();
            if result
                .get("coverage")
                .and_then(|c| c.get("by_collector"))
                .and_then(|b| b.as_array())
                .is_none_or(|arr| {
                    arr.is_empty()
                        || arr
                            .iter()
                            .any(|c| c.get("status").and_then(|s| s.as_str()) != Some("complete"))
                })
            {
                limits.push("incomplete checks; see individual collector statuses".into());
            }
            if result
                .get("intel")
                .and_then(|i| i.get("last_refresh"))
                .is_none_or(Value::is_null)
            {
                limits.push("advisory cache has no refresh; local deterministic rules only".into());
            }
            Ok((
                json!({"generation": generation, "observed_at": observed_at, "data": result}),
                limits,
            ))
        }
        "list_findings" => {
            let mut params = Map::new();
            if let Some(v) = args.get("severity") {
                params.insert("severity".into(), v.clone());
            }
            if let Some(v) = args.get("state") {
                params.insert("state".into(), v.clone());
            }
            params.insert(
                "limit".into(),
                json!(
                    args.get("limit")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(MAX_RESULTS)
                ),
            );
            if let Some(v) = args.get("cursor") {
                params.insert("cursor".into(), v.clone());
            }
            let (mut result, generation, observed_at) =
                call("findings.list", Value::Object(params))?;
            cap_items(&mut result);
            let limits = findings_limits(&result);
            Ok((
                json!({"generation": generation, "observed_at": observed_at, "data": result}),
                limits,
            ))
        }
        "get_finding" => {
            let id = args
                .get("finding_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let (result, generation, observed_at) =
                call("findings.get", json!({"finding_id": id}))?;
            let limits = finding_limits(&result);
            Ok((
                json!({"generation": generation, "observed_at": observed_at, "data": result}),
                limits,
            ))
        }
        "check_toolchain" => {
            let mut iparams = Map::new();
            if let Some(v) = args.get("kind") {
                iparams.insert("kind".into(), v.clone());
            }
            iparams.insert(
                "limit".into(),
                json!(
                    args.get("limit")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(MAX_RESULTS)
                ),
            );
            if let Some(v) = args.get("cursor") {
                iparams.insert("cursor".into(), v.clone());
            }
            let (inventory, generation, observed_at) =
                call("inventory.list", Value::Object(iparams))?;
            let (findings, _, _) = call(
                "findings.list",
                json!({"category": "toolchain", "limit": MAX_RESULTS}),
            )?;
            let mut limits = Vec::new();
            if inventory
                .get("items")
                .and_then(|v| v.as_array())
                .is_some_and(|a| {
                    a.iter()
                        .any(|i| i.get("version").is_none_or(Value::is_null))
                })
            {
                limits.push("some assets have unknown versions".into());
            }
            Ok((
                json!({
                    "generation": generation,
                    "observed_at": observed_at,
                    "data": {
                        "assets": inventory.get("items").cloned().unwrap_or(json!([])),
                        "next_cursor": inventory.get("next_cursor").cloned().unwrap_or(Value::Null),
                        "findings": findings.get("items").cloned().unwrap_or(json!([]))
                    }
                }),
                limits,
            ))
        }
        "inspect_agent_permissions" => {
            let mut params = Map::new();
            if let Some(v) = args.get("agent_id") {
                params.insert("agent_id".into(), v.clone());
            }
            params.insert(
                "limit".into(),
                json!(
                    args.get("limit")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(MAX_RESULTS)
                ),
            );
            if let Some(v) = args.get("cursor") {
                params.insert("cursor".into(), v.clone());
            }
            let (result, generation, observed_at) = call("agents.list", Value::Object(params))?;
            let mut limits =
                vec!["declared configuration only; not verified effective sandbox state".into()];
            let legacy = result.clone();
            if legacy
                .get("agents")
                .and_then(|v| v.as_array())
                .is_some_and(|a| {
                    a.iter().any(|agent| {
                        agent.get("adapter_status").and_then(|s| s.as_str()) == Some("partial")
                            || agent.get("adapter_status").and_then(|s| s.as_str())
                                == Some("unsupported")
                    })
                })
            {
                limits.push("one or more agent configs were partial or unsupported".into());
            }
            Ok((
                json!({"generation": generation, "observed_at": observed_at, "data": result}),
                limits,
            ))
        }
        "check_dependency" => {
            let ecosystem = args.get("ecosystem").and_then(|v| v.as_str()).unwrap_or("");
            let dep_name = args.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let version = args.get("version").and_then(|v| v.as_str()).unwrap_or("");
            let (result, generation, observed_at) = call(
                "intel.match_dependency",
                json!({"ecosystem": ecosystem, "name": dep_name, "version": version}),
            )?;
            let mut limits = Vec::new();
            if result
                .get("status")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s == "unknown")
            {
                limits.push(
                    "no local advisory cache data for this ecosystem/package; offline unknown"
                        .into(),
                );
            }
            Ok((
                json!({"generation": generation, "observed_at": observed_at, "data": result}),
                limits,
            ))
        }
        "check_secret_exposure" => {
            let mut params = Map::new();
            params.insert("category".into(), json!("secret_exposure"));
            params.insert(
                "limit".into(),
                json!(
                    args.get("limit")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(MAX_RESULTS)
                ),
            );
            if let Some(v) = args.get("cursor") {
                params.insert("cursor".into(), v.clone());
            }
            let (mut result, generation, observed_at) =
                call("findings.list", Value::Object(params))?;
            cap_items(&mut result);
            let limits = findings_limits(&result);
            Ok((
                json!({"generation": generation, "observed_at": observed_at, "data": result}),
                limits,
            ))
        }
        "propose_remediation" => {
            let id = args
                .get("finding_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let (finding, generation, observed_at) =
                call("findings.get", json!({"finding_id": id}))?;
            let guidance = finding.get("guidance").cloned().unwrap_or(Value::Null);
            Ok((
                json!({
                    "generation": generation,
                    "observed_at": observed_at,
                    "data": {
                        "finding_id": id,
                        "guidance": guidance,
                        "manual_action_only": true,
                        "executes": false,
                        "note": "Curated manual guidance only; Outpost never executes remediation."
                    }
                }),
                vec!["manual action outside Outpost followed by a user-initiated recheck".into()],
            ))
        }
        "verify_remediation" => {
            let id = args
                .get("finding_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let (finding, generation, observed_at) =
                call("findings.get", json!({"finding_id": id}))?;
            let lifecycle = finding.get("lifecycle").cloned().unwrap_or(Value::Null);
            let last_verified_at = finding
                .get("last_verified_at")
                .cloned()
                .unwrap_or(Value::Null);
            let resolved_at = finding.get("resolved_at").cloned().unwrap_or(Value::Null);
            let resolved_reason = finding
                .get("resolved_reason")
                .cloned()
                .unwrap_or(Value::Null);
            let coverage_status = finding
                .get("coverage_status")
                .cloned()
                .unwrap_or(Value::Null);
            let mut limits = Vec::new();
            if lifecycle.as_str() != Some("resolved") {
                limits.push(
                    "finding is not resolved; authoritative recheck has not cleared it".into(),
                );
            }
            Ok((
                json!({
                    "generation": generation,
                    "observed_at": observed_at,
                    "data": {
                        "finding_id": id,
                        "lifecycle": lifecycle,
                        "last_verified_at": last_verified_at,
                        "resolved_at": resolved_at,
                        "resolved_reason": resolved_reason,
                        "coverage_status": coverage_status,
                        "scan_triggered": false
                    }
                }),
                limits,
            ))
        }
        _ => Err(ToolError::Invalid("unknown tool".into())),
    }
}

fn findings_limits(result: &Value) -> Vec<String> {
    let mut limits = Vec::new();
    if result
        .get("items")
        .and_then(|v| v.as_array())
        .is_some_and(|items| {
            items
                .iter()
                .any(|i| i.get("coverage_status").and_then(|c| c.as_str()) != Some("complete"))
        })
    {
        limits.push(
            "some findings are based on partial/unknown coverage and are not definitive".into(),
        );
    }
    limits
}

fn finding_limits(result: &Value) -> Vec<String> {
    if result
        .get("coverage_status")
        .and_then(|c| c.as_str())
        .is_some_and(|s| s != "complete")
    {
        vec!["finding coverage is not complete; evidence may be stale or partial".into()]
    } else {
        vec![]
    }
}

fn cap_items(result: &mut Value) {
    if let Some(items) = result.get_mut("items").and_then(|v| v.as_array_mut())
        && items.len() > MAX_RESULTS as usize
    {
        items.truncate(MAX_RESULTS as usize);
    }
}

fn human_summary(tool: &str, envelope: &Value) -> String {
    let status = envelope
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("ok");
    let data = envelope.get("data").cloned().unwrap_or(Value::Null);
    match tool {
        "get_security_posture" => {
            let open = data
                .get("counts")
                .and_then(|c| c.get("open"))
                .and_then(|v| v.as_u64())
                .filter(|_| data["status_contract"] == 2 && data["scan"]["state"] == "completed");
            match open {
                Some(n) => format!("Outpost posture ({status}): {n} open finding(s)."),
                None => format!("Outpost posture ({status}): finding count unknown."),
            }
        }
        "list_findings" | "check_secret_exposure" => {
            let n = data
                .get("items")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            format!("Outpost {tool} ({status}): {n} item(s) returned.")
        }
        "get_finding" => {
            let title = data
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("finding");
            let sev = data
                .get("severity")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            format!("Outpost finding ({status}): [{sev}] {title}")
        }
        "check_toolchain" => {
            let n = data
                .get("assets")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            format!("Outpost toolchain ({status}): {n} asset(s) returned.")
        }
        "inspect_agent_permissions" => {
            let n = data
                .get("agents")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            format!(
                "Outpost agent permissions ({status}): {n} agent record(s); declared metadata only."
            )
        }
        "check_dependency" => {
            let s = data
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            format!("Outpost dependency cache check: {s} (offline cache only).")
        }
        "propose_remediation" => format!(
            "Outpost remediation guidance ({status}): manual action only, nothing executed."
        ),
        "verify_remediation" => {
            let lifecycle = data
                .get("lifecycle")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            format!(
                "Outpost verification state ({status}): lifecycle {lifecycle}; no scan started."
            )
        }
        _ => format!("Outpost tool result ({status})."),
    }
}

fn tool_error(id: Value, message: String) -> Value {
    ok_response(
        id,
        json!({
            "content": [{"type": "text", "text": format!("Outpost unavailable or error: {message}")}],
            "isError": true
        }),
    )
}

fn sanitize_message(message: &str) -> String {
    let clean: String = message
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect();
    clean
}

fn chrono_now() -> String {
    chrono::Utc::now().to_rfc3339()
}

/// Validate arguments strictly against the tool's input schema. Only
/// primitive object schemas used by the nine tools are supported; unknown
/// keys, types, bounds and formats are rejected (I04 probes).
fn validate_args(tool: &str, args: &Value, schema: &Value) -> Result<(), String> {
    let Some(obj) = args.as_object() else {
        return Err("arguments must be an object".into());
    };
    let allowed = schema
        .get("properties")
        .and_then(|p| p.as_object())
        .ok_or_else(|| "invalid tool schema".to_string())?;
    for key in obj.keys() {
        if !allowed.contains_key(key) {
            return Err(format!("unknown field '{key}'"));
        }
    }
    if let Some(required) = schema.get("required").and_then(|r| r.as_array()) {
        for req in required.iter().filter_map(|v| v.as_str()) {
            if !obj.contains_key(req) {
                return Err(format!("missing required field '{req}'"));
            }
        }
    }
    for (key, value) in obj {
        let prop = &allowed[key];
        let ty = prop.get("type").and_then(|v| v.as_str()).unwrap_or("");
        match ty {
            "string" => {
                let Some(s) = value.as_str() else {
                    return Err(format!("field '{key}' must be a string"));
                };
                if s.is_empty() || s.len() > MAX_STRING_BYTES {
                    return Err(format!("field '{key}' has invalid length"));
                }
                if s.len() > MAX_CURSOR_BYTES {
                    return Err(format!("field '{key}' is too long"));
                }
                if s.chars().any(|c| c.is_control()) {
                    return Err(format!("field '{key}' contains control characters"));
                }
                if s.chars().any(char::is_whitespace) && key == "finding_id" {
                    return Err(format!("field '{key}' is invalid"));
                }
                if let Some(max_len) = prop.get("maxLength").and_then(|v| v.as_u64())
                    && s.len() as u64 > max_len
                {
                    return Err(format!("field '{key}' exceeds maximum length"));
                }
                if let Some(min_len) = prop.get("minLength").and_then(|v| v.as_u64())
                    && (s.len() as u64) < min_len
                {
                    return Err(format!("field '{key}' is too short"));
                }
                if let Some(values) = prop.get("enum").and_then(|v| v.as_array())
                    && !values.iter().any(|v| v.as_str() == Some(s))
                {
                    return Err(format!("field '{key}' has unsupported value"));
                }
                if (key == "finding_id" || key == "agent_id") && !is_uuid(s) {
                    return Err(format!("field '{key}' must be a UUID"));
                }
                if tool == "check_dependency"
                    && (key == "ecosystem" || key == "name" || key == "version")
                    && !is_safe_dependency_token(s)
                {
                    return Err(format!("field '{key}' contains unsupported characters"));
                }
            }
            "integer" => {
                let Some(n) = value.as_u64() else {
                    return Err(format!("field '{key}' must be an integer"));
                };
                if let Some(min) = prop.get("minimum").and_then(|v| v.as_u64())
                    && n < min
                {
                    return Err(format!("field '{key}' is below minimum"));
                }
                if let Some(max) = prop.get("maximum").and_then(|v| v.as_u64())
                    && n > max
                {
                    return Err(format!("field '{key}' exceeds maximum"));
                }
            }
            _ => return Err("unsupported schema type".into()),
        }
    }
    Ok(())
}

fn is_uuid(s: &str) -> bool {
    uuid::Uuid::parse_str(s).is_ok()
}

fn is_safe_dependency_token(s: &str) -> bool {
    // Package identities/versions: bounded printable tokens; reject path/SQL/
    // shell syntaxes. Ecosystem/name/version should not contain whitespace,
    // slashes, quotes, or control characters.
    !s.is_empty()
        && s.len() <= MAX_STRING_BYTES
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '@' | ':' | '~')
        })
}

fn ok_response(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error_response(id: Value, code: i32, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": sanitize_message(&message.into())}
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockDaemon;
    impl DaemonCall for MockDaemon {
        fn call(&self, method: &str, _params: Value) -> Result<Response, String> {
            assert_ne!(method, "scan.start");
            let result = match method {
                "status.get" => json!({
                    "daemon": "running",
                    "generation": 3,
                    "scan": {"state": "completed"},
                    "coverage": {"by_collector": [{"collector_id":"sys.posture","status":"complete"}]},
                    "counts": {"open": 1},
                    "intel": {"last_refresh": null, "sources": []}
                }),
                "findings.list" => json!({
                    "items": [{
                        "id": TEST_FINDING_ID,
                        "rule_id": "system.filevault.disabled",
                        "severity": "medium",
                        "coverage_status": "complete",
                        "lifecycle": "open",
                        "title": "FileVault is disabled"
                    }],
                    "next_cursor": null
                }),
                "findings.get" => json!({
                    "id": TEST_FINDING_ID,
                    "rule_id": "system.filevault.disabled",
                    "severity": "medium",
                    "lifecycle": "open",
                    "coverage_status": "complete",
                    "title": "FileVault is disabled",
                    "evidence_refs": ["rule:system.filevault.disabled:filevault_state=disabled"],
                    "guidance": {"id": "enable_filevault", "steps": ["Open settings"], "prerequisites": [], "risks": []},
                    "history": []
                }),
                "inventory.list" => json!({"items": [], "next_cursor": null}),
                "agents.list" => json!({"agents": [], "next_cursor": null}),
                "intel.match_dependency" => json!({"status": "unknown", "advisories": []}),
                _ => json!({}),
            };
            Ok(Response {
                protocol_version: 1,
                request_id: "test".into(),
                ok: true,
                generation: Some(3),
                observed_at: None,
                result: Some(result),
                error: None,
            })
        }
    }

    fn call_tool(tool: &str, args: Value) -> Value {
        let req = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":tool,"arguments":args}});
        handle_message(req, &MockDaemon).unwrap()
    }

    #[test]
    fn initialize_negotiates_supported_version() {
        let resp = handle_message(
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
            &MockDaemon,
        )
        .unwrap();
        assert_eq!(resp["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(resp["result"]["serverInfo"]["name"], "outpost");
    }

    #[test]
    fn initialize_negotiates_2025_11_25() {
        // Regression: current SDK clients propose 2025-11-25; falling
        // back to our newest version made the Inspector reject us.
        let resp = handle_message(
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
            &MockDaemon,
        )
        .unwrap();
        assert_eq!(resp["result"]["protocolVersion"], "2025-11-25");
    }

    #[test]
    fn notifications_get_no_response() {
        let resp = handle_message(
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            &MockDaemon,
        );
        assert!(resp.is_none());
    }

    #[test]
    fn tools_list_has_nine_strict_readonly_tools() {
        let resp = handle_message(
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            &MockDaemon,
        )
        .unwrap();
        let tools = resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 9);
        for tool in tools {
            assert_eq!(tool["annotations"]["readOnlyHint"], true);
            assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        }
    }

    #[test]
    fn rejects_path_sql_and_unknown_fields() {
        for (tool, args) in [
            ("check_toolchain", json!({"path": "/etc/passwd"})),
            ("list_findings", json!({"sql": "SELECT * FROM settings"})),
            (
                "get_finding",
                json!({"finding_id": TEST_FINDING_ID, "command": "rm -rf"}),
            ),
            ("get_finding", json!({"finding_id": "not-a-uuid"})),
            (
                "check_dependency",
                json!({"ecosystem":"npm","name":"../secret","version":"1.0.0"}),
            ),
            ("list_findings", json!({"limit": 101})),
        ] {
            let resp = call_tool(tool, args);
            assert_eq!(resp["error"]["code"], -32602, "resp: {resp}");
        }
    }

    #[test]
    fn all_tools_return_structured_envelopes() {
        let cases = [
            ("get_security_posture", json!({})),
            ("list_findings", json!({"limit": 10})),
            ("get_finding", json!({"finding_id": TEST_FINDING_ID})),
            ("check_toolchain", json!({"kind": "package"})),
            ("inspect_agent_permissions", json!({})),
            (
                "check_dependency",
                json!({"ecosystem": "npm", "name": "left-pad", "version": "1.0.0"}),
            ),
            ("check_secret_exposure", json!({})),
            (
                "propose_remediation",
                json!({"finding_id": TEST_FINDING_ID}),
            ),
            ("verify_remediation", json!({"finding_id": TEST_FINDING_ID})),
        ];
        for (tool, args) in cases {
            let resp = call_tool(tool, args);
            assert!(resp.get("error").is_none(), "tool {tool} failed: {resp}");
            let result = &resp["result"];
            assert_eq!(result["isError"], false, "tool {tool}: {resp}");
            assert!(result["content"][0]["text"].is_string());
            assert_eq!(result["structuredContent"]["schema_version"], 1);
            assert!(result["structuredContent"].get("limitations").is_some());
        }
    }

    #[test]
    fn propose_remediation_is_manual_only() {
        let resp = call_tool(
            "propose_remediation",
            json!({"finding_id": TEST_FINDING_ID}),
        );
        let data = &resp["result"]["structuredContent"]["data"];
        assert_eq!(data["executes"], false);
        assert_eq!(data["manual_action_only"], true);
    }

    #[test]
    fn dependency_check_is_offline_unknown_without_cache() {
        let resp = call_tool(
            "check_dependency",
            json!({"ecosystem": "npm", "name": "left-pad", "version": "1.0.0"}),
        );
        let sc = &resp["result"]["structuredContent"];
        assert_eq!(sc["data"]["status"], "unknown");
        assert!(
            sc["limitations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|l| l.as_str().unwrap().contains("offline"))
        );
    }
}
