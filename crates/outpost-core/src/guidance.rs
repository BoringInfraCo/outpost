//! Curated, deterministic manual remediation guidance.
//!
//! v0.1 never executes remediation. Guidance is plain data: steps are manual
//! instructions the user performs outside Outpost, then rechecks. No command
//! is executed by Outpost and no network is contacted.

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct GuidanceResponse {
    pub id: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub steps: &'static [&'static str],
    pub prerequisites: &'static [&'static str],
    pub risks: &'static [&'static str],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guidance {
    pub id: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub steps: &'static [&'static str],
    pub prerequisites: &'static [&'static str],
    pub risks: &'static [&'static str],
}

pub const GUIDANCE: &[Guidance] = &[
    Guidance {
        id: "enable_filevault",
        title: "Review full-disk encryption",
        summary: "FileVault is reported disabled. Disk encryption protects local data at rest.",
        steps: &[
            "Open System Settings > Privacy & Security > FileVault.",
            "Choose Turn On FileVault and follow the system prompts, storing the recovery key safely.",
            "Return to Outpost and recheck the finding after encryption finishes.",
        ],
        prerequisites: &["Administrator access is required for system settings changes."],
        risks: &[
            "Recovery key loss can make data unrecoverable.",
            "Encryption may take time and use background CPU/IO.",
        ],
    },
    Guidance {
        id: "enable_gatekeeper",
        title: "Review Gatekeeper assessment settings",
        summary: "Gatekeeper is reported disabled. Review whether this was intentional.",
        steps: &[
            "Open System Settings > Privacy & Security and review Allow applications from.",
            "Re-enable Gatekeeper protections unless you have a documented reason not to.",
            "Recheck the finding in Outpost after the change.",
        ],
        prerequisites: &["Administrator access may be required for system settings changes."],
        risks: &["Changing Gatekeeper settings affects which apps macOS will open."],
    },
    Guidance {
        id: "restrict_env_access",
        title: "Restrict environment file permissions",
        summary: "A project environment file is readable by other users on this workstation.",
        steps: &[
            "Inspect which teammates or local accounts need access to this project file.",
            "Restrict the file's group/other permission bits to owner-only if it is not intended to be shared.",
            "Recheck the finding in Outpost.",
        ],
        prerequisites: &["You must own the file or have permission to change its mode."],
        risks: &[
            "Changing permissions may break shared build or deployment workflows that rely on group access.",
            "Outpost never reads the file contents.",
        ],
    },
    Guidance {
        id: "restrict_ssh_key_permissions",
        title: "Restrict SSH private key permissions",
        summary: "A conventional SSH private key file grants group or other access.",
        steps: &[
            "Confirm the file is an SSH private key you intend to keep.",
            "Restrict its permissions to owner-only using your normal system tools (chmod 600).",
            "Recheck the finding in Outpost. Outpost never reads key contents.",
        ],
        prerequisites: &["You must own the key file."],
        risks: &["Incorrect permissions can cause SSH clients to refuse the key."],
    },
    Guidance {
        id: "review_agent_permissions",
        title: "Review declared agent permission mode",
        summary: "An agent client configuration explicitly declares an unrestricted mode.",
        steps: &[
            "Open the client configuration file referenced by the evidence source label.",
            "Decide whether unrestricted or bypassed approvals are appropriate for this workspace.",
            "Apply a safer mode in the client's own settings and recheck in Outpost.",
        ],
        prerequisites: &[
            "Outpost reports declared configuration only, not effective sandbox state.",
        ],
        risks: &["An agent may block or behave differently after permission changes."],
    },
    Guidance {
        id: "review_remote_mcp",
        title: "Review a remote MCP server declaration",
        summary: "An agent configuration declares a remote MCP server that has not been marked reviewed.",
        steps: &[
            "Identify the publisher and purpose of the remote MCP server in the client configuration.",
            "Confirm the endpoint and scope are expected, then mark the server reviewed in Outpost if it is intentional.",
            "Remove the server declaration if it is not expected, then recheck.",
        ],
        prerequisites: &["Outpost never connects to remote MCP endpoints automatically."],
        risks: &["Remote MCP servers may expose tools or data depending on their configuration."],
    },
    Guidance {
        id: "review_local_mcp",
        title: "Review a local MCP server declaration",
        summary: "An agent configuration declares a local command MCP server that has not been marked reviewed.",
        steps: &[
            "Verify the local MCP server comes from a trusted source and is expected for this project.",
            "Mark it reviewed in Outpost if intentional, or remove the declaration and recheck.",
        ],
        prerequisites: &["Outpost stores no command arguments and never launches MCP servers."],
        risks: &["Local MCP servers run with your user privileges when your agent launches them."],
    },
    Guidance {
        id: "update_affected_package",
        title: "Review affected package version",
        summary: "An installed package version matches a cached advisory for its ecosystem and name.",
        steps: &[
            "Confirm the installed package and version in the evidence.",
            "Consult the attributed advisory source for the fixed version.",
            "Update the package through its normal package manager and recheck.",
        ],
        prerequisites: &["Advisory data is cached locally and may be stale unless refreshed."],
        risks: &["Upgrading may change package behavior or require lockfile updates."],
    },
    Guidance {
        id: "update_extension",
        title: "Review affected editor extension",
        summary: "An installed editor extension matches a curated advisory mapping.",
        steps: &[
            "Confirm the extension publisher, name and version in the evidence.",
            "Check the attributed advisory source for a fixed version.",
            "Update or remove the extension in the editor and recheck.",
        ],
        prerequisites: &["Curated extension mappings are required; no generic name matching."],
        risks: &["Updating may change extension behavior or settings."],
    },
    Guidance {
        id: "review_listener",
        title: "Review non-loopback network listener",
        summary: "A user-visible service is listening on a non-loopback interface.",
        steps: &[
            "Identify the listed service label and confirm it is expected.",
            "Use the service's own configuration to bind loopback or disable it if unnecessary.",
            "Recheck in Outpost after the change.",
        ],
        prerequisites: &["Outpost reports observable bindings only, not external exposure."],
        risks: &["Changing a listener may interrupt local or network services."],
    },
    Guidance {
        id: "review_persistence",
        title: "Review changed user launch item",
        summary: "A user-visible launch item changed relative to the first completed baseline.",
        steps: &[
            "Review the label and source of the user launch item in the evidence.",
            "Confirm the change was intentional; remove the item using its source tool if not.",
            "Recheck in Outpost.",
        ],
        prerequisites: &["Outpost does not claim malware detection from persistence changes."],
        risks: &["Removing a launch item may stop an expected background utility."],
    },
];

impl Guidance {
    pub fn to_response(&self) -> GuidanceResponse {
        GuidanceResponse {
            id: self.id,
            title: self.title,
            summary: self.summary,
            steps: self.steps,
            prerequisites: self.prerequisites,
            risks: self.risks,
        }
    }
}

/// Look up curated guidance by ID. Unknown IDs return `None`.
pub fn guidance(id: &str) -> Option<Guidance> {
    GUIDANCE.iter().copied().find(|g| g.id == id)
}

/// Validate that every rule's guidance ID exists in the curated catalog.
pub fn guidance_exists(id: &str) -> bool {
    guidance(id).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_guidance_is_found_and_unique() {
        let mut seen = std::collections::HashSet::new();
        for g in GUIDANCE {
            assert!(seen.insert(g.id), "duplicate guidance id: {}", g.id);
            assert!(guidance_exists(g.id));
            assert!(!g.steps.is_empty());
        }
        assert!(guidance("missing_guidance").is_none());
    }
}
