//! Discovered developer tooling / inventory asset.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    Tool,
    Runtime,
    Package,
    Extension,
    Agent,
    McpServer,
    System,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    pub id: crate::ids::AssetId,
    pub kind: AssetKind,
    pub ecosystem: Option<String>,
    pub canonical_name: String,
    pub version: Option<String>,
    pub source: String,
    pub location_label: String, // user-relative label, never a full path
    pub first_seen: chrono::DateTime<chrono::Utc>,
    pub last_seen: chrono::DateTime<chrono::Utc>,
    pub confidence: crate::severity::Confidence,
}
