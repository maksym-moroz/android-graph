//! Canonical percent-encoding and nominal typed ID newtypes for all graph domains.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Error returned when parsing or validating a canonical ID string.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum IdError {
    #[error("ID must not be empty")]
    Empty,
    #[error("ID must not contain NUL bytes")]
    ContainsNul,
    #[error("ID does not match required namespace prefix '{expected}'")]
    WrongNamespace { expected: &'static str },
}

/// Canonical percent-encoding leaving only ASCII `[A-Za-z0-9._~-]` unencoded.
///
/// Every other UTF-8 byte is encoded as uppercase `%XX`. Used across canonical graph IDs
/// and `projections` wire IDs.
pub fn pct_enc(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// ASCII-only identifier folding matching SQLite's case-insensitive object lookup rules.
pub fn sqlite_ident_fold(name: &str) -> String {
    name.to_ascii_lowercase()
}

fn validate_prefixed_id(raw: &str, prefix: &'static str) -> Result<(), IdError> {
    if raw.is_empty() {
        return Err(IdError::Empty);
    }
    if raw.as_bytes().contains(&0) {
        return Err(IdError::ContainsNul);
    }
    if !raw.starts_with(prefix) || raw.len() == prefix.len() {
        return Err(IdError::WrongNamespace { expected: prefix });
    }
    Ok(())
}

fn validate_generic_node_id(raw: &str) -> Result<(), IdError> {
    if raw.is_empty() {
        return Err(IdError::Empty);
    }
    if raw.as_bytes().contains(&0) {
        return Err(IdError::ContainsNul);
    }
    let Some((ns_kind, rest)) = raw.split_once(':') else {
        return Err(IdError::WrongNamespace {
            expected: "<ns>.<kind>:<id>",
        });
    };
    let Some((ns, kind)) = ns_kind.split_once('.') else {
        return Err(IdError::WrongNamespace {
            expected: "<ns>.<kind>:<id>",
        });
    };
    if ns.is_empty()
        || kind.is_empty()
        || rest.is_empty()
        || matches!(ns, "edge" | "diag")
        || !ns.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || !kind.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(IdError::WrongNamespace {
            expected: "<ns>.<kind>:<id>",
        });
    }
    Ok(())
}

macro_rules! define_typed_id {
    ($(#[$doc:meta])* $name:ident, $prefix:literal) => {
        $(#[$doc])*
        #[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub const PREFIX: &'static str = $prefix;

            pub fn from_raw(raw: impl Into<String>) -> Result<Self, IdError> {
                let s = raw.into();
                validate_prefixed_id(&s, Self::PREFIX)?;
                Ok(Self(s))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_inner(self) -> String {
                self.0
            }

            pub fn as_node_id(&self) -> NodeId {
                NodeId(self.0.clone())
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::from_raw(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

macro_rules! define_edge_or_meta_id {
    ($(#[$doc:meta])* $name:ident, $prefix:literal) => {
        $(#[$doc])*
        #[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub const PREFIX: &'static str = $prefix;

            pub fn from_raw(raw: impl Into<String>) -> Result<Self, IdError> {
                let s = raw.into();
                validate_prefixed_id(&s, Self::PREFIX)?;
                Ok(Self(s))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::from_raw(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

/// Globally unique canonical graph node identifier (`<ns>.<kind>:<payload>`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NodeId(String);

impl NodeId {
    pub fn from_raw(raw: impl Into<String>) -> Result<Self, IdError> {
        let s = raw.into();
        validate_generic_node_id(&s)?;
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> String {
        self.0
    }
}

impl TryFrom<String> for NodeId {
    type Error = IdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::from_raw(value)
    }
}

impl From<NodeId> for String {
    fn from(value: NodeId) -> Self {
        value.0
    }
}

impl AsRef<str> for NodeId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

define_edge_or_meta_id!(
    /// Globally unique canonical graph edge identifier.
    EdgeId,
    "edge."
);

// Gradle domain IDs.
define_typed_id!(BuildId, "gradle.build:");
define_typed_id!(ModuleId, "gradle.module:");
define_typed_id!(ExternalCoordId, "gradle.ext_coord:");
define_typed_id!(CatalogLibraryId, "gradle.cat_lib:");
define_typed_id!(CatalogPluginId, "gradle.cat_plugin:");
define_typed_id!(CatalogVersionId, "gradle.cat_ver:");
define_typed_id!(CatalogBundleId, "gradle.cat_bundle:");
define_typed_id!(PluginId, "gradle.plugin:");
define_typed_id!(SourceSetId, "gradle.source_set:");
define_typed_id!(InclusionId, "gradle.inclusion:");
define_typed_id!(SubstitutionRuleId, "gradle.subst:");
define_typed_id!(DeclarationId, "gradle.decl:");

// Room domain IDs.
define_typed_id!(RoomHistoryId, "room.history:");
define_typed_id!(RoomDatabaseId, "room.database:");
define_typed_id!(RoomSchemaVersionId, "room.schema_ver:");
define_typed_id!(RoomTableId, "room.table:");
define_typed_id!(RoomViewId, "room.view:");
define_typed_id!(RoomColumnId, "room.column:");
define_typed_id!(RoomIndexId, "room.index:");
define_typed_id!(RoomDaoId, "room.dao:");

// Android Manifest domain IDs.
define_typed_id!(ManifestFileId, "android.manifest:");
define_typed_id!(ManifestComponentId, "android.component:");
define_typed_id!(ManifestMergeDirectiveId, "android.merge_dir:");
define_typed_id!(ManifestIntentFilterId, "android.intent_filter:");
define_typed_id!(PermissionId, "android.permission:");

// DI domain IDs.
define_typed_id!(DiModuleId, "di.module:");
define_typed_id!(DiServiceId, "di.service:");
define_typed_id!(DiRegistrationId, "di.registration:");
define_typed_id!(DiImplId, "di.impl:");
define_typed_id!(DiRequestId, "di.request:");
define_typed_id!(DiQualifierId, "di.qualifier:");
define_typed_id!(DiComponentId, "di.component:");
define_typed_id!(KoinContextId, "di.koin_ctx:");

// Cross-cutting IDs.
define_typed_id!(UnresolvedRefId, "unresolved.ref:");
define_edge_or_meta_id!(DiagnosticId, "diag.");

// Canonical typed constructors — every constructed value round-trips through `from_raw` and serde.

impl EdgeId {
    pub fn new(kind: &str, from: &NodeId, to: &NodeId, discriminator: &str) -> Self {
        Self(format!(
            "edge.{}:{}/{}/{}",
            pct_enc(kind),
            pct_enc(from.as_str()),
            pct_enc(to.as_str()),
            pct_enc(discriminator)
        ))
    }

    /// Prefix ending with `/` (empty discriminator `""` is valid per `enc("") = ""`).
    pub fn expected_prefix(kind: &str, from: &NodeId, to: &NodeId) -> String {
        format!(
            "edge.{}:{}/{}/",
            pct_enc(kind),
            pct_enc(from.as_str()),
            pct_enc(to.as_str())
        )
    }
}

impl BuildId {
    pub fn root() -> Self {
        Self("gradle.build:%3A".to_string())
    }

    pub fn try_new(build_path: &str) -> Result<Self, IdError> {
        if build_path.is_empty() {
            return Err(IdError::Empty);
        }
        Self::from_raw(format!("gradle.build:{}", pct_enc(build_path)))
    }
}

impl ModuleId {
    pub fn new(build_id: &BuildId, project_path: &str) -> Self {
        Self(format!(
            "gradle.module:{}/{}",
            pct_enc(build_id.as_str()),
            pct_enc(project_path)
        ))
    }
}

impl ExternalCoordId {
    pub fn new(group: &str, artifact: &str) -> Self {
        Self(format!(
            "gradle.ext_coord:{}/{}",
            pct_enc(group),
            pct_enc(artifact)
        ))
    }
}

impl CatalogLibraryId {
    pub fn new(build_id: &BuildId, catalog_name: &str, alias_key: &str) -> Self {
        Self(format!(
            "gradle.cat_lib:{}/{}/{}",
            pct_enc(build_id.as_str()),
            pct_enc(catalog_name),
            pct_enc(alias_key)
        ))
    }
}

impl CatalogPluginId {
    pub fn new(build_id: &BuildId, catalog_name: &str, alias_key: &str) -> Self {
        Self(format!(
            "gradle.cat_plugin:{}/{}/{}",
            pct_enc(build_id.as_str()),
            pct_enc(catalog_name),
            pct_enc(alias_key)
        ))
    }
}

impl CatalogVersionId {
    pub fn new(build_id: &BuildId, catalog_name: &str, alias_key: &str) -> Self {
        Self(format!(
            "gradle.cat_ver:{}/{}/{}",
            pct_enc(build_id.as_str()),
            pct_enc(catalog_name),
            pct_enc(alias_key)
        ))
    }
}

impl CatalogBundleId {
    pub fn new(build_id: &BuildId, catalog_name: &str, alias_key: &str) -> Self {
        Self(format!(
            "gradle.cat_bundle:{}/{}/{}",
            pct_enc(build_id.as_str()),
            pct_enc(catalog_name),
            pct_enc(alias_key)
        ))
    }
}

impl PluginId {
    pub fn try_new(plugin_id: &str) -> Result<Self, IdError> {
        if plugin_id.is_empty() {
            return Err(IdError::Empty);
        }
        Self::from_raw(format!("gradle.plugin:{}", pct_enc(plugin_id)))
    }
}

impl SourceSetId {
    pub fn new(module_id: &ModuleId, source_set_name: &str) -> Self {
        Self(format!(
            "gradle.source_set:{}/{}",
            pct_enc(module_id.as_str()),
            pct_enc(source_set_name)
        ))
    }
}

impl InclusionId {
    pub fn new(owner_build: &BuildId, role: &str, target_expr: &str, ordinal: usize) -> Self {
        Self(format!(
            "gradle.inclusion:{}/{}/{}/{}",
            pct_enc(owner_build.as_str()),
            pct_enc(role),
            pct_enc(target_expr),
            ordinal
        ))
    }
}

impl SubstitutionRuleId {
    pub fn new(
        inclusion_id: &InclusionId,
        module_coord: &str,
        target_project_path: &str,
        ordinal: usize,
    ) -> Self {
        Self(format!(
            "gradle.subst:{}/{}/{}/{}",
            pct_enc(inclusion_id.as_str()),
            pct_enc(module_coord),
            pct_enc(target_project_path),
            ordinal
        ))
    }
}

impl DeclarationId {
    pub fn new(
        module_id: &ModuleId,
        physical_source_root: &str,
        structural_decl_signature: &str,
        sibling_ordinal: usize,
    ) -> Self {
        Self(format!(
            "gradle.decl:{}/{}/{}/{}",
            pct_enc(module_id.as_str()),
            pct_enc(physical_source_root),
            pct_enc(structural_decl_signature),
            sibling_ordinal
        ))
    }
}

impl RoomHistoryId {
    pub fn new(export_root: &str, database_fqn: &str) -> Self {
        Self(format!(
            "room.history:{}/{}",
            pct_enc(export_root),
            pct_enc(database_fqn)
        ))
    }
}

impl RoomDatabaseId {
    pub fn new(module_id: &ModuleId, physical_source_root: &str, database_fqn: &str) -> Self {
        Self(format!(
            "room.database:{}/{}/{}",
            pct_enc(module_id.as_str()),
            pct_enc(physical_source_root),
            pct_enc(database_fqn)
        ))
    }
}

impl RoomSchemaVersionId {
    pub fn new(history_id: &RoomHistoryId, version: i32) -> Self {
        Self(format!(
            "room.schema_ver:{}/{}",
            pct_enc(history_id.as_str()),
            version
        ))
    }
}

impl RoomTableId {
    pub fn new(schema_version_id: &RoomSchemaVersionId, table_name: &str) -> Self {
        Self(format!(
            "room.table:{}/{}",
            pct_enc(schema_version_id.as_str()),
            pct_enc(&sqlite_ident_fold(table_name))
        ))
    }
}

impl RoomViewId {
    pub fn new(schema_version_id: &RoomSchemaVersionId, view_name: &str) -> Self {
        Self(format!(
            "room.view:{}/{}",
            pct_enc(schema_version_id.as_str()),
            pct_enc(&sqlite_ident_fold(view_name))
        ))
    }
}

impl RoomColumnId {
    pub fn for_table(table_id: &RoomTableId, column_name: &str) -> Self {
        Self(format!(
            "room.column:{}/{}",
            pct_enc(table_id.as_str()),
            pct_enc(&sqlite_ident_fold(column_name))
        ))
    }

    pub fn for_view(view_id: &RoomViewId, column_name: &str) -> Self {
        Self(format!(
            "room.column:{}/{}",
            pct_enc(view_id.as_str()),
            pct_enc(&sqlite_ident_fold(column_name))
        ))
    }
}

impl RoomIndexId {
    pub fn new(table_id: &RoomTableId, index_name: &str) -> Self {
        Self(format!(
            "room.index:{}/{}",
            pct_enc(table_id.as_str()),
            pct_enc(&sqlite_ident_fold(index_name))
        ))
    }
}

impl RoomDaoId {
    pub fn new(module_id: &ModuleId, physical_source_root: &str, dao_fqcn: &str) -> Self {
        Self(format!(
            "room.dao:{}/{}/{}",
            pct_enc(module_id.as_str()),
            pct_enc(physical_source_root),
            pct_enc(dao_fqcn)
        ))
    }
}

impl ManifestFileId {
    pub fn try_new(repo_path: &str) -> Result<Self, IdError> {
        if repo_path.is_empty() {
            return Err(IdError::Empty);
        }
        Self::from_raw(format!("android.manifest:{}", pct_enc(repo_path)))
    }
}

impl ManifestComponentId {
    pub fn new(
        manifest_file_id: &ManifestFileId,
        component_kind: &str,
        declared_name: &str,
        sibling_ordinal: usize,
    ) -> Self {
        Self(format!(
            "android.component:{}/{}/{}/{}",
            pct_enc(manifest_file_id.as_str()),
            pct_enc(component_kind),
            pct_enc(declared_name),
            sibling_ordinal
        ))
    }
}

impl ManifestMergeDirectiveId {
    pub fn new(
        manifest_file_id: &ManifestFileId,
        element_kind: &str,
        directive: &str,
        ordinal: usize,
    ) -> Self {
        Self(format!(
            "android.merge_dir:{}/{}/{}/{}",
            pct_enc(manifest_file_id.as_str()),
            pct_enc(element_kind),
            pct_enc(directive),
            ordinal
        ))
    }
}

impl ManifestIntentFilterId {
    pub fn new(component_id: &ManifestComponentId, ordinal: usize) -> Self {
        Self(format!(
            "android.intent_filter:{}/{}",
            pct_enc(component_id.as_str()),
            ordinal
        ))
    }
}

impl PermissionId {
    pub fn try_new(name_or_expr: &str) -> Result<Self, IdError> {
        if name_or_expr.is_empty() {
            return Err(IdError::Empty);
        }
        Self::from_raw(format!("android.permission:{}", pct_enc(name_or_expr)))
    }
}

impl DiQualifierId {
    pub fn absent() -> Self {
        Self("di.qualifier:none".to_string())
    }

    pub fn new(qualifier_fqcn: &str, canonical_args: &str) -> Self {
        Self(format!(
            "di.qualifier:{}/{}",
            pct_enc(qualifier_fqcn),
            pct_enc(canonical_args)
        ))
    }
}

impl DiComponentId {
    pub fn new(framework: &str, canonical_component_path: &str) -> Self {
        Self(format!(
            "di.component:{}/{}",
            pct_enc(framework),
            pct_enc(canonical_component_path)
        ))
    }
}

impl DiModuleId {
    pub fn new(
        framework: &str,
        build_id: &BuildId,
        project_or_root: &str,
        source_set: &str,
        decl_symbol: &str,
        sibling_ordinal: usize,
    ) -> Self {
        Self(format!(
            "di.module:{}/{}/{}/{}/{}/{}",
            pct_enc(framework),
            pct_enc(build_id.as_str()),
            pct_enc(project_or_root),
            pct_enc(source_set),
            pct_enc(decl_symbol),
            sibling_ordinal
        ))
    }
}

impl DiServiceId {
    pub fn new(family: &str, lookup_key: &str, qualifier_key: &str) -> Self {
        Self(format!(
            "di.service:{}/{}/{}",
            pct_enc(family),
            pct_enc(lookup_key),
            pct_enc(qualifier_key)
        ))
    }
}

impl DiRegistrationId {
    pub fn new(owner_id: &str, decl_signature: &str, sibling_ordinal: usize) -> Self {
        Self(format!(
            "di.registration:{}/{}/{}",
            pct_enc(owner_id),
            pct_enc(decl_signature),
            sibling_ordinal
        ))
    }
}

impl DiImplId {
    pub fn new(registration_id: &DiRegistrationId) -> Self {
        Self(format!("di.impl:{}", pct_enc(registration_id.as_str())))
    }
}

impl DiRequestId {
    pub fn new(owner_id: &str, request_role: &str, ordinal: usize) -> Self {
        Self(format!(
            "di.request:{}/{}/{}",
            pct_enc(owner_id),
            pct_enc(request_role),
            ordinal
        ))
    }
}

impl KoinContextId {
    pub fn new(
        module_id: &ModuleId,
        physical_source_root: &str,
        context_kind: &str,
        owner_decl: &str,
        sibling_ordinal: usize,
    ) -> Self {
        Self(format!(
            "di.koin_ctx:{}/{}/{}/{}/{}",
            pct_enc(module_id.as_str()),
            pct_enc(physical_source_root),
            pct_enc(context_kind),
            pct_enc(owner_decl),
            sibling_ordinal
        ))
    }
}

impl UnresolvedRefId {
    pub fn new(owner_id: &str, kind: &str, normalized_expr: &str, sibling_ordinal: usize) -> Self {
        Self(format!(
            "unresolved.ref:{}/{}/{}/{}",
            pct_enc(owner_id),
            pct_enc(kind),
            pct_enc(normalized_expr),
            sibling_ordinal
        ))
    }
}

impl DiagnosticId {
    pub fn new(domain: &str, reason_code: &str, owner_key: &str, ordinal: usize) -> Self {
        Self(format!(
            "diag.{}:{}/{}/{}",
            pct_enc(domain),
            pct_enc(reason_code),
            pct_enc(owner_key),
            ordinal
        ))
    }
}
