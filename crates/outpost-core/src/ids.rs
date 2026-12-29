//! Typed identifiers for domain entities.
//!
//! Local asset IDs are derived from canonical identity plus user-local install
//! location; they never export full paths. No cross-machine identifier by
//! default (TECHNICAL_ARCHITECTURE.md domain schema).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! id_type {
    ($name:ident) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }

            pub fn to_string(&self) -> String {
                self.0.to_string()
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                std::fmt::Display::fmt(&self.0, f)
            }
        }

        impl From<Uuid> for $name {
            fn from(u: Uuid) -> Self {
                Self(u)
            }
        }

        impl From<$name> for Uuid {
            fn from(id: $name) -> Uuid {
                id.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self(Uuid::nil())
            }
        }
    };
}

id_type!(ScanId);
id_type!(FindingId);
id_type!(AssetId);
id_type!(ActivityId);

/// Opaque, generation-bound pagination cursor.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor(pub String);

impl Cursor {
    pub fn new(generation: u64, id: &str) -> Self {
        Self(format!("{}:{}", generation, id))
    }

    pub fn generation(&self) -> Option<u64> {
        self.0.split(':').next().and_then(|g| g.parse().ok())
    }
}

impl std::fmt::Display for Cursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}
