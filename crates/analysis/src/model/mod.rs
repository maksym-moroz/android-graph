//! Shared domain model types for all four analysis domains.
//!
//! All persisted/hashed structures use deterministic `BTreeMap`/`BTreeSet`/`Vec`
//! ordering and derive `Clone, Debug, Eq, PartialEq, Serialize, Deserialize`.

pub mod di;
pub mod gradle;
pub mod manifest;
pub mod room;
