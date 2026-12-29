//! Allowlisted, typed settings repository methods.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use outpost_core::ActivityKind;
use rusqlite::{Connection, params};
use serde_json::{Value, json};

use crate::db::{Database, Error};
use crate::repo_activity::insert_activity;
use crate::types::{
    SETTING_ADVISORY_UPDATES, SETTING_BACKGROUND_MONITORING, SETTING_DATA_RETENTION_DAYS,
    SETTING_NOTIFICATIONS, SETTING_ONBOARDING_COMPLETED, SETTING_PACKAGE_LOOKUP_CONSENT,
    SETTING_PAUSED, SettingsMap,
};

const BOOL_SETTINGS: &[&str] = &[
    SETTING_BACKGROUND_MONITORING,
    SETTING_PAUSED,
    SETTING_NOTIFICATIONS,
    SETTING_ADVISORY_UPDATES,
    SETTING_PACKAGE_LOOKUP_CONSENT,
    SETTING_ONBOARDING_COMPLETED,
];

fn default_settings() -> SettingsMap {
    let mut map = BTreeMap::new();
    for key in BOOL_SETTINGS {
        map.insert((*key).to_string(), Value::Bool(false));
    }
    map.insert(
        SETTING_DATA_RETENTION_DAYS.to_string(),
        json!(DEFAULT_RETENTION_DAYS),
    );
    map
}

const DEFAULT_RETENTION_DAYS: u32 = 30;
const MIN_RETENTION_DAYS: u32 = 1;
const MAX_RETENTION_DAYS: u32 = 365;

/// Allowlist + typed value validation for settings.
fn validate_setting(key: &str, value: &Value) -> Result<Value, Error> {
    if BOOL_SETTINGS.contains(&key) {
        return match value {
            Value::Bool(b) => Ok(Value::Bool(*b)),
            _ => Err(Error::Validation(format!(
                "setting {key} must be a boolean"
            ))),
        };
    }
    if key == SETTING_DATA_RETENTION_DAYS {
        let days = value.as_u64().ok_or_else(|| {
            Error::Validation("setting data_retention_days must be an integer".into())
        })?;
        if !(MIN_RETENTION_DAYS as u64..=MAX_RETENTION_DAYS as u64).contains(&days) {
            return Err(Error::Validation(
                "setting data_retention_days must be between 1 and 365".into(),
            ));
        }
        return Ok(json!(days as u32));
    }
    Err(Error::Validation("unknown setting key".into()))
}

fn read_settings(conn: &Connection) -> Result<SettingsMap, Error> {
    let mut map = default_settings();
    let mut stmt = conn.prepare("SELECT key, value FROM settings")?;
    let mapped = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    for row in mapped {
        let (key, raw) = row?;
        if !map.contains_key(&key) {
            continue; // ignore unknown keys left by future versions
        }
        let Ok(parsed) = serde_json::from_str::<Value>(&raw) else {
            continue; // corrupt row falls back to safe default
        };
        if let Ok(valid) = validate_setting(&key, &parsed) {
            map.insert(key, valid);
        }
    }
    Ok(map)
}

impl Database {
    /// All allowlisted settings with defaults:
    /// background_monitoring=false, notifications=false, advisory_updates=false,
    /// package_lookup_consent=false, data_retention_days=30.
    pub fn get_settings(&self) -> Result<SettingsMap, Error> {
        let conn = self.lock_conn()?;
        read_settings(&conn)
    }

    /// Update one allowlisted setting after typed validation and record a
    /// sanitized `SettingChanged` activity ("Setting updated: &lt;key&gt;").
    pub fn update_setting(
        &self,
        key: &str,
        value: Value,
        now: DateTime<Utc>,
    ) -> Result<SettingsMap, Error> {
        let valid = validate_setting(key, &value)?;
        let stored = serde_json::to_string(&valid)
            .map_err(|_| Error::Validation("setting value is not serializable".into()))?;
        let conn = self.lock_conn()?;
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, stored],
        )?;
        insert_activity(
            &tx,
            ActivityKind::SettingChanged,
            None,
            &format!("Setting updated: {key}"),
            &now,
        )?;
        let map = read_settings(&tx)?;
        tx.commit()?;
        Ok(map)
    }
}
