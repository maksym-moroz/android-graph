//! Safe 3-way Room schema JSON classifier and `formatVersion: 1` structural parser.
//!
//! Unrelated JSON files (such as JSON Schema Draft 2020-12 files) classify silently to
//! [`RoomJsonCandidate::NotRoom`] with zero raw keys or values retained. Unknown fields
//! inside Room v1 exports are recorded strictly as scoped SHA-256 digests over canonical JSON.

use std::collections::BTreeMap;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::contracts::{AnalysisError, canonical_json_bytes};
use crate::model::room::{
    DefaultKind, DeferrableState, OrdersState, RoomColumn, RoomForeignKey, RoomIndex,
    RoomJsonCandidate, RoomRawExport, RoomTable, RoomView, UnknownFieldScope, UnknownFieldSummary,
};

/// Classifies a parsed JSON document without leaking raw keys or values into error strings.
pub fn classify_json_value(val: &Value) -> RoomJsonCandidate {
    let Some(obj) = val.as_object() else {
        return RoomJsonCandidate::NotRoom;
    };
    let has_db = obj.get("database").is_some_and(Value::is_object);
    let fmt_ver = obj.get("formatVersion").and_then(Value::as_i64);
    match (fmt_ver, has_db) {
        // Check formatVersion != 1 BEFORE requiring v1 fields.
        (Some(v), true) if v != 1 => RoomJsonCandidate::UnsupportedFormatVersion {
            format_version: v,
        },
        (Some(1), true) => match parse_v1_export(obj) {
            Ok(raw) => RoomJsonCandidate::ParsedV1(Box::new(raw)),
            Err(reason_key) => RoomJsonCandidate::Malformed {
                reason_key: reason_key.to_string(),
            },
        },
        _ => RoomJsonCandidate::NotRoom,
    }
}

fn unknown_field_digest(
    scope: UnknownFieldScope,
    key: &str,
    value: &Value,
) -> Result<UnknownFieldSummary, &'static str> {
    let bytes = canonical_json_bytes(value).map_err(|_: AnalysisError| "unserializable_json_value")?;
    let mut h = Sha256::new();
    h.update(b"agm:room-unknown-field:v1\0");
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(&bytes);
    Ok(UnknownFieldSummary {
        scope,
        key: key.to_string(),
        value_sha256: h.finalize().into(),
    })
}

fn parse_v1_export(root: &Map<String, Value>) -> Result<RoomRawExport, &'static str> {
    let mut unknown_fields = Vec::new();
    for (k, v) in root {
        if !matches!(k.as_str(), "formatVersion" | "database") {
            unknown_fields.push(unknown_field_digest(UnknownFieldScope::Document, k, v)?);
        }
    }

    let db = root
        .get("database")
        .and_then(Value::as_object)
        .ok_or("missing_database_object")?;

    for (k, v) in db {
        if !matches!(
            k.as_str(),
            "version" | "identityHash" | "entities" | "views" | "setupQueries"
        ) {
            unknown_fields.push(unknown_field_digest(UnknownFieldScope::Database, k, v)?);
        }
    }

    let version = db
        .get("version")
        .and_then(Value::as_i64)
        .ok_or("missing_or_invalid_database_version")?;
    let identity_hash = db
        .get("identityHash")
        .and_then(Value::as_str)
        .ok_or("missing_or_invalid_identity_hash")?
        .to_string();

    let entities_arr = db
        .get("entities")
        .and_then(Value::as_array)
        .ok_or("missing_or_invalid_entities_array")?;
    let mut tables = Vec::with_capacity(entities_arr.len());
    for entity_val in entities_arr {
        let entity_obj = entity_val
            .as_object()
            .ok_or("invalid_entity_not_object")?;
        tables.push(parse_entity(entity_obj, &mut unknown_fields)?);
    }

    let views = match db.get("views") {
        None => Vec::new(),
        Some(v) => {
            let arr = v.as_array().ok_or("invalid_views_not_array")?;
            let mut out = Vec::with_capacity(arr.len());
            for view_val in arr {
                let view_obj = view_val.as_object().ok_or("invalid_view_not_object")?;
                out.push(parse_view(view_obj, &mut unknown_fields)?);
            }
            out
        }
    };

    let setup_queries = match db.get("setupQueries") {
        None => Vec::new(),
        Some(v) => parse_string_array(v, "invalid_setup_queries")?,
    };

    // Sort deterministically while preserving multiplicities across repeated FK endpoints.
    unknown_fields.sort();

    Ok(RoomRawExport {
        version,
        identity_hash,
        tables,
        views,
        setup_queries,
        unknown_fields,
    })
}

fn parse_entity(
    obj: &Map<String, Value>,
    unknown_fields: &mut Vec<UnknownFieldSummary>,
) -> Result<RoomTable, &'static str> {
    let table_name = obj
        .get("tableName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing_or_invalid_table_name")?
        .to_string();
    let raw_create_sql = obj
        .get("createSql")
        .and_then(Value::as_str)
        .ok_or("missing_or_invalid_entity_create_sql")?
        .to_string();

    for (k, v) in obj {
        if !matches!(
            k.as_str(),
            "tableName"
                | "createSql"
                | "fields"
                | "primaryKey"
                | "indices"
                | "foreignKeys"
                | "ftsVersion"
                | "ftsOptions"
                | "contentSyncTriggers"
        ) {
            unknown_fields.push(unknown_field_digest(
                UnknownFieldScope::Entity {
                    table: table_name.clone(),
                },
                k,
                v,
            )?);
        }
    }

    let fts_version = match obj.get("ftsVersion") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v.as_str().ok_or("invalid_fts_version")?;
            if s != "FTS3" && s != "FTS4" {
                return Err("unsupported_fts_version");
            }
            Some(s.to_string())
        }
    };

    let fts_options = match obj.get("ftsOptions") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let opt_obj = v.as_object().ok_or("invalid_fts_options_not_object")?;
            let mut map = BTreeMap::new();
            for (k, ov) in opt_obj {
                match k.as_str() {
                    "tokenizer"
                    | "contentTable"
                    | "languageIdColumnName"
                    | "matchInfo"
                    | "preferredOrder" => {
                        let s = ov.as_str().ok_or("invalid_fts_option_value")?;
                        map.insert(k.clone(), s.to_string());
                    }
                    "tokenizerArgs" | "notIndexedColumns" => {
                        let arr = parse_string_array(ov, "invalid_fts_option_value")?;
                        let bytes = canonical_json_bytes(&arr)
                            .map_err(|_| "invalid_fts_option_value")?;
                        let encoded =
                            String::from_utf8(bytes).map_err(|_| "invalid_fts_option_value")?;
                        map.insert(k.clone(), encoded);
                    }
                    "prefixSizes" => {
                        let arr = ov.as_array().ok_or("invalid_fts_option_value")?;
                        let mut ints = Vec::with_capacity(arr.len());
                        for item in arr {
                            ints.push(item.as_i64().ok_or("invalid_fts_option_value")?);
                        }
                        let bytes = canonical_json_bytes(&ints)
                            .map_err(|_| "invalid_fts_option_value")?;
                        let encoded =
                            String::from_utf8(bytes).map_err(|_| "invalid_fts_option_value")?;
                        map.insert(k.clone(), encoded);
                    }
                    _ => {
                        unknown_fields.push(unknown_field_digest(
                            UnknownFieldScope::FtsOptions {
                                table: table_name.clone(),
                            },
                            k,
                            ov,
                        )?);
                    }
                }
            }
            Some(map)
        }
    };

    let content_sync_triggers = match obj.get("contentSyncTriggers") {
        None => Vec::new(),
        Some(v) => parse_string_array(v, "invalid_content_sync_triggers")?,
    };

    let is_virtual = fts_version.is_some()
        || fts_options.is_some()
        || is_virtual_table_ddl(&raw_create_sql);

    let fields_arr = obj
        .get("fields")
        .and_then(Value::as_array)
        .ok_or("missing_or_invalid_entity_fields")?;
    let mut columns = Vec::with_capacity(fields_arr.len());
    for field_val in fields_arr {
        let field_obj = field_val.as_object().ok_or("invalid_field_not_object")?;
        columns.push(parse_field(&table_name, field_obj, unknown_fields)?);
    }

    let primary_key_columns = match obj.get("primaryKey") {
        None => return Err("missing_primary_key_object"),
        Some(v) => parse_primary_key(&table_name, v, unknown_fields)?,
    };

    let indices = match obj.get("indices") {
        None => Vec::new(),
        Some(v) => {
            let arr = v.as_array().ok_or("invalid_indices_not_array")?;
            let mut out = Vec::with_capacity(arr.len());
            for idx_val in arr {
                let idx_obj = idx_val.as_object().ok_or("invalid_index_not_object")?;
                out.push(parse_index(&table_name, idx_obj, unknown_fields)?);
            }
            out
        }
    };

    let foreign_keys = match obj.get("foreignKeys") {
        None => Vec::new(),
        Some(v) => {
            let arr = v.as_array().ok_or("invalid_foreign_keys_not_array")?;
            let mut out = Vec::with_capacity(arr.len());
            for fk_val in arr {
                let fk_obj = fk_val.as_object().ok_or("invalid_foreign_key_not_object")?;
                out.push(parse_foreign_key(&table_name, fk_obj, unknown_fields)?);
            }
            out
        }
    };

    Ok(RoomTable {
        table_name,
        is_virtual,
        fts_version,
        fts_options,
        content_sync_triggers,
        primary_key_columns,
        columns,
        indices,
        foreign_keys,
        raw_create_sql,
    })
}

fn is_virtual_table_ddl(create_sql: &str) -> bool {
    let mut parts = create_sql.split_ascii_whitespace();
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), Some(c))
            if a.eq_ignore_ascii_case("CREATE")
                && b.eq_ignore_ascii_case("VIRTUAL")
                && c.eq_ignore_ascii_case("TABLE")
    )
}

fn parse_field(
    table_name: &str,
    obj: &Map<String, Value>,
    unknown_fields: &mut Vec<UnknownFieldSummary>,
) -> Result<RoomColumn, &'static str> {
    let column_name = obj
        .get("columnName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing_or_invalid_column_name")?
        .to_string();
    let field_path = obj
        .get("fieldPath")
        .and_then(Value::as_str)
        .ok_or("missing_or_invalid_field_path")?
        .to_string();
    let affinity = obj
        .get("affinity")
        .and_then(Value::as_str)
        .ok_or("missing_or_invalid_field_affinity")?
        .to_string();
    let not_null = match obj.get("notNull") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("missing_or_invalid_field_not_null"),
    };

    let default_kind = match obj.get("defaultValue") {
        None => DefaultKind::Absent,
        Some(Value::Null) => DefaultKind::NullLiteral,
        Some(Value::String(s)) => DefaultKind::Expr { value: s.clone() },
        Some(_) => return Err("invalid_field_default_value"),
    };

    for (k, v) in obj {
        if !matches!(
            k.as_str(),
            "fieldPath" | "columnName" | "affinity" | "notNull" | "defaultValue"
        ) {
            unknown_fields.push(unknown_field_digest(
                UnknownFieldScope::Field {
                    table: table_name.to_string(),
                    column: column_name.clone(),
                },
                k,
                v,
            )?);
        }
    }

    Ok(RoomColumn {
        column_name,
        field_path,
        affinity,
        not_null,
        default_kind,
    })
}

fn parse_primary_key(
    table_name: &str,
    val: &Value,
    unknown_fields: &mut Vec<UnknownFieldSummary>,
) -> Result<Vec<String>, &'static str> {
    let obj = val.as_object().ok_or("invalid_primary_key_not_object")?;
    if let Some(auto_gen) = obj.get("autoGenerate") {
        if !auto_gen.is_boolean() {
            return Err("invalid_primary_key_auto_generate");
        }
        // Preserve autoGenerate digest under PrimaryKey scope since frozen RoomTable lacks it.
        unknown_fields.push(unknown_field_digest(
            UnknownFieldScope::PrimaryKey {
                table: table_name.to_string(),
            },
            "autoGenerate",
            auto_gen,
        )?);
    }
    for (k, v) in obj {
        if !matches!(k.as_str(), "columnNames" | "autoGenerate") {
            unknown_fields.push(unknown_field_digest(
                UnknownFieldScope::PrimaryKey {
                    table: table_name.to_string(),
                },
                k,
                v,
            )?);
        }
    }
    let cols_val = obj
        .get("columnNames")
        .ok_or("missing_primary_key_columns")?;
    parse_string_array(cols_val, "invalid_primary_key_columns")
}

fn parse_index(
    table_name: &str,
    obj: &Map<String, Value>,
    unknown_fields: &mut Vec<UnknownFieldSummary>,
) -> Result<RoomIndex, &'static str> {
    let index_name = obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing_or_invalid_index_name")?
        .to_string();
    let is_unique = match obj.get("unique") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("missing_or_invalid_index_unique"),
    };
    let columns = obj
        .get("columnNames")
        .ok_or("missing_index_column_names")
        .and_then(|v| parse_string_array(v, "invalid_index_column_names"))?;
    let raw_create_sql = obj
        .get("createSql")
        .and_then(Value::as_str)
        .ok_or("missing_or_invalid_index_create_sql")?
        .to_string();

    let orders_state = match obj.get("orders") {
        None => OrdersState::Omitted,
        Some(v) => {
            let orders = parse_string_array(v, "invalid_index_orders")?;
            if orders.is_empty() {
                OrdersState::Empty
            } else {
                for dir in &orders {
                    if !dir.eq_ignore_ascii_case("ASC") && !dir.eq_ignore_ascii_case("DESC") {
                        return Err("invalid_index_order_direction");
                    }
                }
                OrdersState::Explicit { orders }
            }
        }
    };

    for (k, v) in obj {
        if !matches!(
            k.as_str(),
            "name" | "unique" | "columnNames" | "orders" | "createSql"
        ) {
            unknown_fields.push(unknown_field_digest(
                UnknownFieldScope::Index {
                    table: table_name.to_string(),
                    index: index_name.clone(),
                },
                k,
                v,
            )?);
        }
    }

    Ok(RoomIndex {
        index_name,
        is_unique,
        columns,
        orders_state,
        raw_create_sql,
    })
}

fn is_valid_fk_action(action: &str) -> bool {
    matches!(
        action.to_ascii_uppercase().as_str(),
        "NO ACTION" | "RESTRICT" | "SET NULL" | "SET DEFAULT" | "CASCADE"
    )
}

fn parse_foreign_key(
    table_name: &str,
    obj: &Map<String, Value>,
    unknown_fields: &mut Vec<UnknownFieldSummary>,
) -> Result<RoomForeignKey, &'static str> {
    let to_table_name = obj
        .get("table")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing_or_invalid_fk_table")?
        .to_string();
    let on_delete = obj
        .get("onDelete")
        .and_then(Value::as_str)
        .filter(|s| is_valid_fk_action(s))
        .ok_or("missing_or_invalid_fk_on_delete")?
        .to_string();
    let on_update = obj
        .get("onUpdate")
        .and_then(Value::as_str)
        .filter(|s| is_valid_fk_action(s))
        .ok_or("missing_or_invalid_fk_on_update")?
        .to_string();
    let columns = obj
        .get("columns")
        .ok_or("missing_fk_columns")
        .and_then(|v| parse_string_array(v, "invalid_fk_columns"))?;
    let ref_columns = obj
        .get("referencedColumns")
        .ok_or("missing_fk_referenced_columns")
        .and_then(|v| parse_string_array(v, "invalid_fk_referenced_columns"))?;

    let is_deferrable = match (obj.get("isDeferrable"), obj.get("is_deferrable")) {
        (None, None) => DeferrableState::Unknown,
        (Some(v), None) | (None, Some(v)) => match v.as_bool() {
            Some(true) => DeferrableState::True,
            Some(false) => DeferrableState::False,
            None => return Err("invalid_fk_deferrable"),
        },
        (Some(v1), Some(v2)) => match (v1.as_bool(), v2.as_bool()) {
            (Some(b1), Some(b2)) if b1 == b2 => {
                if b1 {
                    DeferrableState::True
                } else {
                    DeferrableState::False
                }
            }
            _ => return Err("conflicting_fk_deferrable_keys"),
        },
    };

    // Key FK unknown-field scope by canonical semantic properties (NOT JSON array position!)
    // so reordering FK entries never creates false unknown_field_changed drift.
    let endpoint = format!(
        "{}({})->{}({}):{}:{}:{}",
        table_name,
        serde_json::to_string(&columns).unwrap_or_default(),
        to_table_name,
        serde_json::to_string(&ref_columns).unwrap_or_default(),
        on_delete.to_ascii_uppercase(),
        on_update.to_ascii_uppercase(),
        is_deferrable.as_str()
    );

    for (k, v) in obj {
        if !matches!(
            k.as_str(),
            "table"
                | "onDelete"
                | "onUpdate"
                | "columns"
                | "referencedColumns"
                | "isDeferrable"
                | "is_deferrable"
        ) {
            unknown_fields.push(unknown_field_digest(
                UnknownFieldScope::ForeignKey {
                    table: table_name.to_string(),
                    endpoint: endpoint.clone(),
                },
                k,
                v,
            )?);
        }
    }

    Ok(RoomForeignKey {
        to_table_name,
        columns,
        ref_columns,
        on_delete,
        on_update,
        is_deferrable,
    })
}

fn parse_view(
    obj: &Map<String, Value>,
    unknown_fields: &mut Vec<UnknownFieldSummary>,
) -> Result<RoomView, &'static str> {
    let view_name = obj
        .get("viewName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing_or_invalid_view_name")?
        .to_string();
    let raw_create_sql = obj
        .get("createSql")
        .and_then(Value::as_str)
        .ok_or("missing_or_invalid_view_create_sql")?
        .to_string();

    for (k, v) in obj {
        if !matches!(k.as_str(), "viewName" | "createSql") {
            unknown_fields.push(unknown_field_digest(
                UnknownFieldScope::View {
                    view: view_name.clone(),
                },
                k,
                v,
            )?);
        }
    }

    Ok(RoomView {
        view_name,
        raw_create_sql,
    })
}

fn parse_string_array(val: &Value, err_key: &'static str) -> Result<Vec<String>, &'static str> {
    let arr = val.as_array().ok_or(err_key)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(item.as_str().ok_or(err_key)?.to_string());
    }
    Ok(out)
}
