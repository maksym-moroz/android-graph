//! Unit and live duplex `AsyncRwTransport` tests for the read-only local MCP server.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use analysis::contracts::{
    AnalysisError, DomainKind, DomainOutput, DomainProjections, EXTRACTOR_VERSION, EdgeRecord,
    IntrinsicFile, NodeRecord, ParseStatus, ParsedFileFacts, ParserKind, compute_facts_hash,
};
use analysis::id::{
    BuildId, DiModuleId, DiRegistrationId, DiServiceId, DiagnosticId, EdgeId,
    ManifestComponentId, ManifestFileId, ManifestIntentFilterId, ModuleId, RoomHistoryId,
};
use analysis::model::di::{
    BindingFamily, BindingOwner, DaggerOriginTag, DiBindingProjection, DiBindingVariant,
    DiExposeProjection, DiModuleKind, DiModuleProjection, DiProjections, Lifetime, Purpose,
    QualifierRef,
};
use analysis::model::gradle::{
    ApplicabilityKind, ComponentKind, DepOrigin, DepRole, DepVersionSpec, GradleDepProjection,
    GradleProjections, TargetRequest, VersionConstraintKind,
};
use analysis::model::manifest::{
    BooleanDeclaration, DataElement, IntentFilter, ManifestComponent, ManifestComponentKind,
    ManifestComponentProjection, ManifestFileProjection, ManifestProjections, MergerDirectives,
    NamespaceEvidence, NamespaceResolution, SourceSetRegistration, SourceSetRegistrationOrigin,
    StringAttribute,
};
use analysis::provenance::{
    Diagnostic, DiagnosticLocation, DiagnosticScope, DiagnosticSeverity, Evidence,
    GlobalDiagnosticKind, Knowledge, ReasonCode, Span,
};
use analysis::source::RepoPath;
use rmcp::model::{CallToolResult, ProtocolVersion, RequestId};
use rmcp::service::{QuitReason, serve_server};
use rmcp::transport::async_rw::AsyncRwTransport;
use serde_json::{Value, json};
use store::PublicationPlan;
use store::index::{open_writer, publish};
use store::query::{Completeness, CursorValue, KeyedItem, QueryError};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::types::AppError;

use super::server::{
    AndroidGraphMcpServer, BoundedTransport, MAX_CONCURRENT_QUERIES, acquire_query_permit,
};
use super::tools::{build_tool_catalog, execute_tool_call, parse_and_validate_call};
use super::wire::{
    MAX_MCP_RESPONSE_BYTES, MAX_REQUEST_ID_BYTES, MAX_REQUEST_LINE_BYTES, map_app_error,
    map_query_error, paginate_to_wire, serialized_wire_size,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("agm-mcp-test-{tag}-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn cleanup(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
}

fn mk_file(path: &str, byte: u8) -> IntrinsicFile {
    let rp = RepoPath::new_non_empty(path).unwrap();
    let facts = ParsedFileFacts::default();
    let facts_hash =
        compute_facts_hash(ParserKind::GradleKts, ParseStatus::Ok, &facts, &[]).unwrap();
    IntrinsicFile {
        path: rp,
        content_sha256: [byte; 32],
        byte_len: 42,
        parser_kind: ParserKind::GradleKts,
        extractor_version: EXTRACTOR_VERSION,
        parse_status: ParseStatus::Ok,
        facts_hash,
        facts,
        file_diagnostics: Vec::new(),
    }
}

fn ev(path: &str, line: u32, col: u32) -> Evidence {
    Evidence {
        path: RepoPath::new_non_empty(path).unwrap(),
        span: Span::new(line, col, Some(line), Some(col + 1)).unwrap(),
        snippet_role: "decl".to_string(),
    }
}

fn empty_map() -> BTreeMap<String, String> {
    BTreeMap::new()
}

fn gradle_node(id: &ModuleId, label: &str, path: &str) -> NodeRecord {
    NodeRecord::new_source_backed(
        id.as_node_id(),
        DomainKind::Gradle,
        "module",
        label,
        Knowledge::Declared,
        None,
        None,
        &empty_map(),
        vec![ev(path, 1, 1)],
    )
    .unwrap()
}

fn gradle_dep(
    from: &ModuleId,
    to: &ModuleId,
    cfg: &str,
    comp: ComponentKind,
    role: DepRole,
    path: &str,
) -> (EdgeRecord, GradleDepProjection) {
    let eid = EdgeId::new("depends_on", &from.as_node_id(), &to.as_node_id(), cfg);
    let edge = EdgeRecord::new_source_backed(
        eid.clone(),
        DomainKind::Gradle,
        "depends_on",
        from.as_node_id(),
        to.as_node_id(),
        Knowledge::Declared,
        None,
        None,
        &empty_map(),
        vec![ev(path, 5, 1)],
    )
    .unwrap();
    let proj = GradleDepProjection {
        edge_id: eid,
        config_name: cfg.to_string(),
        component_kind: comp,
        dep_role: role,
        target_request: TargetRequest::Default,
        applicability_kind: ApplicabilityKind::Main,
        variant_hint: None,
        applicability_json: "{}".to_string(),
        source_set: None,
        origin: DepOrigin::Direct,
        substitution_rule_id: None,
        modifiers: Vec::new(),
        guards: Vec::new(),
        version_spec: DepVersionSpec::NotApplicable,
        version_constraint_kind: VersionConstraintKind::None,
    };
    (edge, proj)
}

fn publish_sample_db(repo_dir: &Path, db_path: &Path, manifest_count: usize, escape_heavy: bool) {
    let canonical_root = std::fs::canonicalize(repo_dir)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let mut writer = open_writer(db_path, &canonical_root).unwrap();

    let b = BuildId::root();
    let m_core = ModuleId::new(&b, ":core");
    let m_feat = ModuleId::new(&b, ":feature");
    let m_app = ModuleId::new(&b, ":app");

    let f_core = mk_file("core/build.gradle.kts", 1);
    let f_feat = mk_file("feature/build.gradle.kts", 2);
    let f_app = mk_file("app/build.gradle.kts", 3);
    let f_di = mk_file("app/src/main/AppModule.kt", 4);
    let f_manifest = mk_file("app/src/main/AndroidManifest.xml", 5);

    let (e_feat_core, p_feat_core) = gradle_dep(
        &m_feat,
        &m_core,
        "api",
        ComponentKind::Main,
        DepRole::Api,
        "feature/build.gradle.kts",
    );
    let (e_app_feat, p_app_feat) = gradle_dep(
        &m_app,
        &m_feat,
        "implementation",
        ComponentKind::Main,
        DepRole::Implementation,
        "app/build.gradle.kts",
    );
    let (e_app_core_test, p_app_core_test) = gradle_dep(
        &m_app,
        &m_core,
        "testImplementation",
        ComponentKind::UnitTest,
        DepRole::Implementation,
        "app/build.gradle.kts",
    );
    let diag = Diagnostic {
        id: DiagnosticId::new("gradle", "UNRESOLVED_SYMBOL", "sample", 0),
        domain: DiagnosticScope::Gradle,
        severity: DiagnosticSeverity::Warning,
        reason_code: ReasonCode::UnresolvedSymbol,
        message_key: "sample_unresolved".to_string(),
        params: BTreeMap::new(),
        location: DiagnosticLocation::Global {
            global_kind: GlobalDiagnosticKind::IncompleteDomainCoverage,
        },
        related_node_id: Some(m_app.as_node_id()),
    };

    let gradle_out = DomainOutput {
        domain: DomainKind::Gradle,
        input_digest: [11u8; 32],
        nodes: vec![
            gradle_node(&m_core, ":core", "core/build.gradle.kts"),
            gradle_node(&m_feat, ":feature", "feature/build.gradle.kts"),
            gradle_node(&m_app, ":app", "app/build.gradle.kts"),
        ],
        edges: vec![e_feat_core, e_app_feat, e_app_core_test],
        diagnostics: vec![diag],
        projections: DomainProjections::Gradle(GradleProjections {
            deps: vec![p_feat_core, p_app_feat, p_app_core_test],
            inclusions: Vec::new(),
            declarations: Vec::new(),
        }),
    };

    // DI: one production binding + one test replacement binding for com.example.Repo.
    let di_mod_prod = DiModuleId::new("hilt", &b, ":app", "main", "AppModule", 0);
    let di_reg_prod = DiRegistrationId::new(di_mod_prod.as_str(), "bindRepo", 0);
    let di_mod_test = DiModuleId::new("hilt", &b, ":app", "test", "TestAppModule", 0);
    let di_reg_test = DiRegistrationId::new(di_mod_test.as_str(), "bindFakeRepo", 0);
    let di_svc = DiServiceId::new("dagger", "com.example.Repo", "absent");
    let exp_prod = EdgeId::new("exposes", &di_svc.as_node_id(), &di_reg_prod.as_node_id(), "");
    let exp_test = EdgeId::new("exposes", &di_svc.as_node_id(), &di_reg_test.as_node_id(), "");

    let di_out = DomainOutput {
        domain: DomainKind::Di,
        input_digest: [22u8; 32],
        nodes: vec![
            NodeRecord::new_source_backed(
                di_mod_prod.as_node_id(),
                DomainKind::Di,
                "di_module",
                "AppModule",
                Knowledge::Declared,
                None,
                None,
                &empty_map(),
                vec![ev("app/src/main/AppModule.kt", 1, 1)],
            )
            .unwrap(),
            NodeRecord::new_source_backed(
                di_mod_test.as_node_id(),
                DomainKind::Di,
                "di_module",
                "TestAppModule",
                Knowledge::Declared,
                None,
                None,
                &empty_map(),
                vec![ev("app/src/main/AppModule.kt", 10, 1)],
            )
            .unwrap(),
            NodeRecord::new_source_backed(
                di_svc.as_node_id(),
                DomainKind::Di,
                "di_service",
                "com.example.Repo",
                Knowledge::Declared,
                None,
                None,
                &empty_map(),
                vec![ev("app/src/main/AppModule.kt", 2, 1)],
            )
            .unwrap(),
            NodeRecord::new_source_backed(
                di_reg_prod.as_node_id(),
                DomainKind::Di,
                "di_binding",
                "bindRepo",
                Knowledge::Declared,
                None,
                None,
                &empty_map(),
                vec![ev("app/src/main/AppModule.kt", 3, 1)],
            )
            .unwrap(),
            NodeRecord::new_source_backed(
                di_reg_test.as_node_id(),
                DomainKind::Di,
                "di_binding",
                "bindFakeRepo",
                Knowledge::Declared,
                None,
                None,
                &empty_map(),
                vec![ev("app/src/main/AppModule.kt", 12, 1)],
            )
            .unwrap(),
        ],
        edges: vec![
            EdgeRecord::new_source_backed(
                exp_prod.clone(),
                DomainKind::Di,
                "exposes",
                di_svc.as_node_id(),
                di_reg_prod.as_node_id(),
                Knowledge::Declared,
                None,
                None,
                &empty_map(),
                vec![ev("app/src/main/AppModule.kt", 3, 1)],
            )
            .unwrap(),
            EdgeRecord::new_source_backed(
                exp_test.clone(),
                DomainKind::Di,
                "exposes",
                di_svc.as_node_id(),
                di_reg_test.as_node_id(),
                Knowledge::Declared,
                None,
                None,
                &empty_map(),
                vec![ev("app/src/main/AppModule.kt", 12, 1)],
            )
            .unwrap(),
        ],
        diagnostics: Vec::new(),
        projections: DomainProjections::Di(DiProjections {
            modules: vec![
                DiModuleProjection {
                    node_id: di_mod_prod.clone(),
                    binding_family: BindingFamily::Dagger,
                    kind: DiModuleKind::DaggerModule,
                    build_id: b.clone(),
                    gradle_project_id: Some(m_app.clone()),
                    source_set: "main".to_string(),
                    purpose: Purpose::Production,
                    installed_in: vec!["SingletonComponent".to_string()],
                    replaces: Vec::new(),
                    implements_expect_id: None,
                },
                DiModuleProjection {
                    node_id: di_mod_test.clone(),
                    binding_family: BindingFamily::Dagger,
                    kind: DiModuleKind::DaggerModule,
                    build_id: b.clone(),
                    gradle_project_id: Some(m_app.clone()),
                    source_set: "test".to_string(),
                    purpose: Purpose::TestReplacement,
                    installed_in: vec!["SingletonComponent".to_string()],
                    replaces: vec!["AppModule".to_string()],
                    implements_expect_id: None,
                },
            ],
            bindings: vec![
                DiBindingProjection {
                    node_id: di_reg_prod.clone(),
                    variant: DiBindingVariant::Dagger {
                        origin_tag: DaggerOriginTag::Hilt,
                    },
                    owner: BindingOwner::Module { id: di_mod_prod },
                    gradle_project_id: Some(m_app.clone()),
                    build_id: b.clone(),
                    source_set: "main".to_string(),
                    purpose: Purpose::Production,
                    binding_kind: "binds".to_string(),
                    lifetime: Some(Lifetime::Singleton),
                    scope_label: None,
                    multibinding_kind: None,
                },
                DiBindingProjection {
                    node_id: di_reg_test.clone(),
                    variant: DiBindingVariant::Dagger {
                        origin_tag: DaggerOriginTag::Hilt,
                    },
                    owner: BindingOwner::Module { id: di_mod_test },
                    gradle_project_id: Some(m_app.clone()),
                    build_id: b.clone(),
                    source_set: "test".to_string(),
                    purpose: Purpose::TestReplacement,
                    binding_kind: "binds".to_string(),
                    lifetime: Some(Lifetime::Singleton),
                    scope_label: None,
                    multibinding_kind: None,
                },
            ],
            exposes: vec![
                DiExposeProjection {
                    edge_id: exp_prod,
                    service_id: di_svc.clone(),
                    reg_id: di_reg_prod,
                    is_primary: true,
                    type_lookup_key: "com.example.Repo".to_string(),
                    qualifier_key: "absent".to_string(),
                    registry_key: None,
                    declared_type: "com.example.Repo".to_string(),
                    declared_qualifier: QualifierRef::Absent,
                },
                DiExposeProjection {
                    edge_id: exp_test,
                    service_id: di_svc,
                    reg_id: di_reg_test,
                    is_primary: true,
                    type_lookup_key: "com.example.Repo".to_string(),
                    qualifier_key: "absent".to_string(),
                    registry_key: None,
                    declared_type: "com.example.Repo".to_string(),
                    declared_qualifier: QualifierRef::Absent,
                },
            ],
            requests: Vec::new(),
        }),
    };

    let manifest_path = RepoPath::new_non_empty("app/src/main/AndroidManifest.xml").unwrap();
    let mf_id = ManifestFileId::try_new(manifest_path.as_str()).unwrap();
    let mut m_nodes = vec![
        NodeRecord::new_source_backed(
            mf_id.as_node_id(),
            DomainKind::Manifest,
            "manifest_file",
            "app/src/main/AndroidManifest.xml",
            Knowledge::Declared,
            None,
            None,
            &empty_map(),
            vec![ev("app/src/main/AndroidManifest.xml", 1, 1)],
        )
        .unwrap(),
    ];
    let mut m_comps = Vec::new();
    for i in 0..manifest_count {
        let name = if escape_heavy {
            let pad = "\"\\a".repeat(260);
            format!("com.example.Activity{i:02}_{pad}")
        } else {
            format!("com.example.Activity{i:02}")
        };
        let cid = ManifestComponentId::new(
            &mf_id,
            ManifestComponentKind::Activity.as_str(),
            &name,
            i,
        );
        let fid = ManifestIntentFilterId::new(&cid, 0);
        let span = Span::new((i + 2) as u32, 3, Some((i + 2) as u32), Some(4)).unwrap();
        m_nodes.push(
            NodeRecord::new_source_backed(
                cid.as_node_id(),
                DomainKind::Manifest,
                "manifest_component",
                &name,
                Knowledge::Declared,
                None,
                None,
                &empty_map(),
                vec![ev("app/src/main/AndroidManifest.xml", (i + 2) as u32, 3)],
            )
            .unwrap(),
        );
        m_nodes.push(
            NodeRecord::new_source_backed(
                fid.as_node_id(),
                DomainKind::Manifest,
                "manifest_intent_filter",
                "filter",
                Knowledge::Declared,
                None,
                None,
                &empty_map(),
                vec![ev("app/src/main/AndroidManifest.xml", (i + 2) as u32, 5)],
            )
            .unwrap(),
        );
        let filter = IntentFilter {
            actions: vec!["android.intent.action.VIEW".to_string()],
            categories: vec!["android.intent.category.DEFAULT".to_string()],
            auto_verify: BooleanDeclaration::Absent,
            priority: StringAttribute::Absent,
            order: StringAttribute::Absent,
            data: vec![DataElement {
                scheme: Some("https".to_string()),
                host: Some("example.com".to_string()),
                port: Some("443".to_string()),
                path_prefix: Some("/item".to_string()),
                ..DataElement::default()
            }],
            relative_filter_groups: Vec::new(),
            merger: MergerDirectives::default(),
        };
        m_comps.push(ManifestComponentProjection {
            node_id: cid,
            manifest_file_id: mf_id.clone(),
            component: ManifestComponent {
                component_kind: ManifestComponentKind::Activity,
                declared_name: name.clone(),
                target_activity: None,
                declared_exported: BooleanDeclaration::Literal { value: true },
                declared_enabled: BooleanDeclaration::Absent,
                permission: StringAttribute::Absent,
                read_permission: StringAttribute::Absent,
                write_permission: StringAttribute::Absent,
                authorities: Vec::new(),
                grant_uri_permissions: BooleanDeclaration::Absent,
                intent_filters: vec![filter],
                merger: MergerDirectives::default(),
                parent_directive: None,
                child_directives: Vec::new(),
                span,
            },
            resolved_fqcn: Some(name),
        });
    }
    let manifest_out = DomainOutput {
        domain: DomainKind::Manifest,
        input_digest: [33u8; 32],
        nodes: m_nodes,
        edges: Vec::new(),
        diagnostics: Vec::new(),
        projections: DomainProjections::Manifest(ManifestProjections {
            files: vec![ManifestFileProjection {
                node_id: mf_id,
                path: manifest_path,
                physical_module_dir: Some(RepoPath::new_non_empty("app").unwrap()),
                source_directory: Some("src/main".to_string()),
                registered_source_sets: vec![SourceSetRegistration {
                    owner_build_file: RepoPath::new_non_empty("app/build.gradle.kts").unwrap(),
                    owner_module_id: Some(m_app.clone()),
                    source_set_name: "main".to_string(),
                    origin: SourceSetRegistrationOrigin::Conventional,
                }],
                has_unresolved_source_set_config: false,
                namespace: NamespaceEvidence {
                    resolution: NamespaceResolution::ResolvedGradle("com.example".to_string()),
                    manifest_package: None,
                    observations: Vec::new(),
                },
                application: None,
                uses_permissions: Vec::new(),
                top_level_directives: Vec::new(),
            }],
            components: m_comps,
        }),
    };

    let plan = PublicationPlan {
        baseline: None,
        canonical_analysis_root: canonical_root,
        resolution_options_hash: [0u8; 32],
        input_manifest_digest: [1u8; 32],
        root_project_name: Some("DemoApp".to_string()),
        settings_path: Some(RepoPath::new_non_empty("settings.gradle.kts").unwrap()),
        git_commit: Some("deadbeef".to_string()),
        git_dirty: Some(false),
        upserted_files: vec![f_core, f_feat, f_app, f_di, f_manifest],
        removed_files: Vec::new(),
        affected_domains: vec![gradle_out, di_out, manifest_out],
    };
    publish(&mut writer, &plan, || Ok(())).unwrap();
}

async fn send_json_line(writer: &mut (impl AsyncWriteExt + Unpin), value: &Value) {
    let mut line = serde_json::to_string(value).unwrap();
    line.push('\n');
    writer.write_all(line.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();
}

async fn recv_json_line(reader: &mut BufReader<impl tokio::io::AsyncRead + Unpin>) -> (Value, usize) {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.unwrap();
    assert!(n > 0, "expected JSON-RPC response line before EOF");
    let v: Value = serde_json::from_str(&line).expect("response line must be valid JSON");
    (v, line.len())
}

async fn recv_eof(reader: &mut BufReader<impl tokio::io::AsyncRead + Unpin>) {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.unwrap();
    assert_eq!(n, 0, "expected clean transport EOF, got: {line}");
}

struct DuplexHarness {
    server: AndroidGraphMcpServer,
    reader: BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
    writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    handle: tokio::task::JoinHandle<Result<QuitReason, String>>,
}

fn spawn_duplex_server(repo_dir: &Path, db_path: &Path) -> DuplexHarness {
    let canonical_root_path = std::fs::canonicalize(repo_dir).unwrap();
    let canonical_root = canonical_root_path.to_str().unwrap().to_string();
    let server =
        AndroidGraphMcpServer::new(canonical_root_path, canonical_root, db_path.to_path_buf());
    let server_clone = server.clone();

    let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
    let (client_read, client_write) = tokio::io::split(client_stream);
    let (server_read, server_write) = tokio::io::split(server_stream);

    let handle = tokio::spawn(async move {
        let inner = AsyncRwTransport::new_server(server_read, server_write)
            .with_max_line_length(MAX_REQUEST_LINE_BYTES);
        let transport = BoundedTransport::new(inner);
        match serve_server(server_clone, transport).await {
            Ok(running) => running.waiting().await.map_err(|e| e.to_string()),
            Err(rmcp::service::ServerInitializeError::ConnectionClosed(_)) => {
                Ok(QuitReason::Closed)
            }
            Err(err) => Err(format!("initialize failed: {err}")),
        }
    });
    DuplexHarness {
        server,
        reader: BufReader::new(client_read),
        writer: client_write,
        handle,
    }
}

fn assert_clean_quit(res: Result<Result<QuitReason, String>, tokio::task::JoinError>) {
    let inner = res.expect("server task panicked").expect("server returned error");
    assert!(
        matches!(inner, QuitReason::Closed | QuitReason::Cancelled),
        "unexpected quit reason: {inner:?}"
    );
}

#[test]
fn protocol_negotiation_and_tool_catalog_annotations() {
    let dir = temp_dir("negotiation");
    let db = dir.join("graph.db");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        for (requested, expected) in [
            ("2025-06-18", "2025-06-18"),
            ("2025-11-25", "2025-11-25"),
            ("2026-07-28", "2025-06-18"),
        ] {
            let DuplexHarness { reader: mut r, writer: mut w, handle, .. } = spawn_duplex_server(&dir, &db);
            send_json_line(
                &mut w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": requested,
                        "capabilities": {},
                        "clientInfo": { "name": "test-client", "version": "1.0" }
                    }
                }),
            )
            .await;
            let (resp, _) = recv_json_line(&mut r).await;
            assert_eq!(resp["result"]["protocolVersion"], expected);
            assert!(resp["result"]["capabilities"]["tools"].is_object());
            assert!(resp["result"]["capabilities"].get("resources").is_none());
            assert!(resp["result"]["capabilities"].get("prompts").is_none());

            send_json_line(
                &mut w,
                &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            )
            .await;
            send_json_line(
                &mut w,
                &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
            )
            .await;
            let (list_resp, _) = recv_json_line(&mut r).await;
            let tools = list_resp["result"]["tools"].as_array().unwrap();
            assert_eq!(tools.len(), 6);
            for tool in tools {
                let ann = &tool["annotations"];
                assert_eq!(ann["readOnlyHint"], true);
                assert_eq!(ann["destructiveHint"], false);
                assert_eq!(ann["idempotentHint"], true);
                assert_eq!(ann["openWorldHint"], false);
                assert_eq!(tool["inputSchema"]["type"], "object");
                assert_eq!(tool["inputSchema"]["additionalProperties"], false);
            }

            drop(w);
            drop(r);
            assert_clean_quit(handle.await);
        }

        // Verify 2026-07-28 no-initialize inline lifecycle is rejected with exact -32022.
        let DuplexHarness { reader: mut r, writer: mut w, handle, .. } = spawn_duplex_server(&dir, &db);
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/list",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {}
                    }
                }
            }),
        )
        .await;
        let (err_resp, _) = recv_json_line(&mut r).await;
        assert_eq!(
            err_resp["error"]["code"], -32022,
            "inline 2026-07-28 must be rejected as UNSUPPORTED_PROTOCOL_VERSION, got {err_resp}"
        );
        assert_eq!(
            err_resp["error"]["data"],
            json!({ "supported": ["2025-06-18", "2025-11-25"] })
        );
        assert!(!err_resp.to_string().contains("2026-07-28"));
        drop(w);
        drop(r);
        assert_clean_quit(handle.await);
    });

    cleanup(&dir);
}

#[test]
fn oversized_and_escape_heavy_request_ids_close_transport_cleanly() {
    let dir = temp_dir("oversized-id");
    let db = dir.join("graph.db");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        // 1. Plain oversized initialize ID (> 256 serialized bytes) closes cleanly without echo.
        let DuplexHarness { reader: mut r, writer: mut w, handle, .. } = spawn_duplex_server(&dir, &db);
        let huge_id = "a".repeat(MAX_REQUEST_ID_BYTES + 10);
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": huge_id,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "test-client", "version": "1.0" }
                }
            }),
        )
        .await;
        recv_eof(&mut r).await;
        assert_clean_quit(handle.await);

        // 2. Escape-heavy ID (200 quotes => 402 serialized JSON bytes) closes cleanly mid-session.
        let DuplexHarness { reader: mut r, writer: mut w, handle, .. } = spawn_duplex_server(&dir, &db);
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "test-client", "version": "1.0" }
                }
            }),
        )
        .await;
        let _ = recv_json_line(&mut r).await;
        let escaped_id = "\"".repeat(200);
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": escaped_id,
                "method": "tools/list",
                "params": {}
            }),
        )
        .await;
        recv_eof(&mut r).await;
        assert_clean_quit(handle.await);
    });

    cleanup(&dir);
}

#[test]
fn invalid_params_and_di_mode_validation_return_minus_32602() {
    let dir = temp_dir("invalid-params");
    let db = dir.join("graph.db");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let DuplexHarness { reader: mut r, writer: mut w, handle, .. } = spawn_duplex_server(&dir, &db);
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "test-client", "version": "1.0" }
                }
            }),
        )
        .await;
        let _ = recv_json_line(&mut r).await;

        let cases = vec![
            (2, "unknown_tool", json!({})),
            (3, "module_blast_radius", json!({ "target": ":core", "bogus": true })),
            (4, "find_di_binding", json!({ "type": "Repository<User>" })),
            (5, "find_di_binding", json!({ "type": "com.example.Repo", "match_mode": "simple_name" })),
            (6, "find_di_binding", json!({ "type": " Repo " })),
            (7, "find_di_binding", json!({ "type": "Repo\u{0000}" })),
            (8, "find_di_binding", json!({ "type": "Foo()" })),
            (9, "find_di_binding", json!({ "type": "com..Repo", "match_mode": "exact_fqn" })),
            (10, "find_di_binding", json!({ "type": "com/example/Repository" })),
            (11, "find_di_binding", json!({ "type": "Repository{}" })),
            (12, "find_di_binding", json!({ "type": "com.example.*" })),
            (13, "find_di_binding", json!({ "type": "foo:bar" })),
            (14, "find_di_binding", json!({ "type": "com.example.`Repo`" })),
            (15, "find_di_binding", json!({ "type": "`Repo`" })),
            (16, "find_di_binding", json!({ "type": "`com/example/Repository`" })),
            (17, "room_schema_diff", json!({ "from_version": 1 })),
            (18, "trace_dependency_path", json!({ "from": ":app", "to": ":core", "max_hops": 99 })),
            (19, "graph_status", json!({ "include_top_unresolved": false, "unresolved_limit": 0 })),
            (20, "manifest_entrypoints", json!({ "view": "invalid_view" })),
        ];
        for (id, name, args) in cases {
            send_json_line(
                &mut w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": args }
                }),
            )
            .await;
            let (resp, _) = recv_json_line(&mut r).await;
            assert_eq!(resp["id"], id);
            assert_eq!(resp["error"]["code"], -32602, "expected -32602 for {name} {args}");
            let msg = resp["error"]["message"].as_str().unwrap();
            assert!(msg.len() <= 128, "error message must be bounded: {msg}");
        }

        // Valid Unicode and default-package exact_fqn identifiers must be accepted.
        assert!(
            parse_and_validate_call(
                "find_di_binding",
                Some(serde_json::from_value(json!({ "type": "com.example.ÜberRepo" })).unwrap())
            )
            .is_ok()
        );
        assert!(
            parse_and_validate_call(
                "find_di_binding",
                Some(serde_json::from_value(json!({ "type": "DefaultPkgRepo", "match_mode": "exact_fqn" })).unwrap())
            )
            .is_ok()
        );

        drop(w);
        drop(r);
        assert_clean_quit(handle.await);
    });

    cleanup(&dir);
}

#[test]
fn live_tools_call_privacy_and_raw_target_non_leak() {
    let dir = temp_dir("live-tools");
    let db = dir.join("graph.db");
    publish_sample_db(&dir, &db, 2, false);
    let canonical_root = std::fs::canonicalize(&dir)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let db_str = db.to_str().unwrap().to_string();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let DuplexHarness { reader: mut r, writer: mut w, handle, .. } = spawn_duplex_server(&dir, &db);
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "test-client", "version": "1.0" }
                }
            }),
        )
        .await;
        let _ = recv_json_line(&mut r).await;

        let secret_target = "/private/host/alice/Secret.kt";
        let calls = vec![
            (2, "module_blast_radius", json!({ "target": ":core" })),
            (3, "find_di_binding", json!({ "type": "com.example.Repo" })),
            (4, "manifest_entrypoints", json!({ "module": ":app", "source_set": "main", "scheme": "https", "host": "example.com", "port": "443", "path_prefix": "/item" })),
            (5, "manifest_entrypoints", json!({ "view": "intent_filters", "scheme": "https", "host": "example.com" })),
            (6, "trace_dependency_path", json!({ "from": ":app", "to": ":core" })),
            (7, "graph_status", json!({ "verify": false })),
            (8, "room_schema_diff", json!({})),
            // Unknown target containing an unrelated host path must NEVER be echoed back.
            (9, "module_blast_radius", json!({ "target": secret_target })),
            // Simple-name DI lookup against the same fixture returns unique (consistent with FQN).
            (10, "find_di_binding", json!({ "type": "Repo", "match_mode": "simple_name" })),
        ];

        for (id, name, args) in calls {
            send_json_line(
                &mut w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": args }
                }),
            )
            .await;
            let (resp, wire_len) = recv_json_line(&mut r).await;
            assert!(wire_len <= MAX_MCP_RESPONSE_BYTES, "{name} exceeded 32 KiB: {wire_len}");
            let raw_text = resp.to_string();
            assert!(!raw_text.contains(&canonical_root), "{name} leaked repo root");
            assert!(!raw_text.contains(&db_str), "{name} leaked db path");
            assert!(
                !raw_text.contains("/private/host/alice"),
                "{name} leaked local user path"
            );
            assert!(!raw_text.contains("Secret.kt"), "{name} echoed secret raw target");

            let res = &resp["result"];
            let structured = &res["structuredContent"];
            let content_text = res["content"][0]["text"].as_str().unwrap();
            let parsed_text: Value = serde_json::from_str(content_text).unwrap();
            assert_eq!(&parsed_text, structured, "dual output must be identical for {name}");

            match id {
                2 => {
                    assert_eq!(res["isError"], false);
                    assert_eq!(structured["summary"]["truth_boundary"], "static_declarations_only");
                    assert_eq!(structured["summary"]["compile_abi_impact"], 2);
                    assert_eq!(structured["summary"]["runtime_impact"], 2);
                    assert!(structured["summary"]["test_codegen_impact"]["unit_test"].as_u64().unwrap() >= 1);
                    assert!(structured["summary"]["unresolved_cone"].is_object());
                    assert!(structured["completeness"]["limitations"].is_array());
                }
                3 => {
                    assert_eq!(res["isError"], false);
                    assert_eq!(structured["lookup_outcome"], "unique");
                    assert_eq!(structured["excluded_test_count"], 1);
                    assert_eq!(structured["coverage"]["java_bindings"], "unsupported");
                    assert_eq!(structured["items"][0]["confidence"], "exact");
                    assert!(structured["items"][0]["provenance"]["file"].is_string());
                }
                4 => {
                    assert_eq!(res["isError"], false);
                    assert_eq!(structured["manifest_view"], "source");
                    assert_eq!(structured["items"].as_array().unwrap().len(), 2);
                }
                5 => {
                    assert_eq!(res["isError"], false);
                    assert_eq!(structured["items"][0]["row_kind"], "intent_filter");
                }
                6 => {
                    assert_eq!(res["isError"], false);
                    assert_eq!(structured["found"], true);
                    assert_eq!(structured["hop_confidence_scope"], "declaration_knowledge_only");
                    assert_eq!(structured["shortest_length"], 2);
                    assert_eq!(structured["hops"].as_array().unwrap().len(), 2);
                    assert_eq!(structured["hops"][0]["confidence"], "exact");
                }
                7 => {
                    assert_eq!(res["isError"], false);
                    assert!(structured["meta"].get("canonical_analysis_root").is_none());
                    assert!(structured.get("repo_root").is_none());
                    assert!(structured.get("db_path").is_none());
                    assert_eq!(structured["counts"]["files"], 5);
                    assert!(structured["confidence_breakdown"]["exact"].as_u64().unwrap() > 0);
                    assert_eq!(structured["top_unresolved_limit_applied"], 10);
                    assert_eq!(structured["top_unresolved_fetched"], 1);
                    assert_eq!(structured["top_unresolved_returned"], 1);
                    assert_eq!(structured["top_unresolved_wire_truncated"], false);
                }
                8 => {
                    assert_eq!(res["isError"], false);
                    assert_eq!(structured["mode"], "no_exports");
                }
                9 => {
                    assert_eq!(res["isError"], true);
                    assert_eq!(structured["code"], "NOT_FOUND");
                    assert_eq!(structured["message"], "requested item was not found in the index");
                }
                10 => {
                    assert_eq!(res["isError"], false);
                    assert_eq!(structured["lookup_outcome"], "unique");
                }
                _ => unreachable!(),
            }
        }

        drop(w);
        drop(r);
        assert_clean_quit(handle.await);
    });

    cleanup(&dir);
}

#[test]
fn prefix_truncation_pagination_matches_live_wire_bytes_and_stale_cursor() {
    let dir = temp_dir("pagination");
    let db = dir.join("graph.db");
    publish_sample_db(&dir, &db, 25, true);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let DuplexHarness { reader: mut r, writer: mut w, handle, .. } = spawn_duplex_server(&dir, &db);
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "test-client", "version": "1.0" }
                }
            }),
        )
        .await;
        let _ = recv_json_line(&mut r).await;

        let mut seen_ids = Vec::new();
        let mut cursor: Option<String> = None;
        let mut first_cursor: Option<String> = None;
        let mut page_count = 0usize;

        loop {
            page_count += 1;
            assert!(page_count <= 25, "pagination must strictly advance and terminate");
            let req_id_str = format!("req-paginate-{page_count}");
            let mut args = json!({ "limit": 25 });
            if let Some(ref c) = cursor {
                args["cursor"] = json!(c);
            }
            send_json_line(
                &mut w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id_str,
                    "method": "tools/call",
                    "params": { "name": "manifest_entrypoints", "arguments": args }
                }),
            )
            .await;
            let (resp, live_wire_bytes) = recv_json_line(&mut r).await;
            assert!(
                live_wire_bytes <= MAX_MCP_RESPONSE_BYTES,
                "live page {page_count} exceeded 32 KiB: {live_wire_bytes}"
            );
            let res: CallToolResult = serde_json::from_value(resp["result"].clone()).unwrap();
            let predicted = serialized_wire_size(
                &RequestId::String(req_id_str.into()),
                &res,
                Some(&ProtocolVersion::V_2025_06_18),
            );
            assert_eq!(predicted, live_wire_bytes, "predicted wire size must match live transport exactly");

            let body = &resp["result"]["structuredContent"];
            let items = body["items"].as_array().unwrap();
            assert!(!items.is_empty(), "nonterminal page must make strict progress");
            for item in items {
                seen_ids.push(item["component_id"].as_str().unwrap().to_string());
            }
            cursor = body["next_cursor"].as_str().map(str::to_string);
            if first_cursor.is_none() {
                first_cursor = cursor.clone();
            }
            if cursor.is_none() {
                assert_eq!(body["completeness"]["delivery"], "complete");
                break;
            } else {
                assert_eq!(body["completeness"]["delivery"], "has_more");
            }
        }

        assert!(page_count >= 2, "escape-heavy items must trigger multi-page prefix truncation");
        assert_eq!(seen_ids.len(), 25, "must deliver all 25 items with zero skips");
        let unique: std::collections::BTreeSet<_> = seen_ids.iter().collect();
        assert_eq!(unique.len(), 25, "must deliver zero duplicates");

        // INVALID_CURSOR when changing query params.
        let stale_c = first_cursor.expect("must have emitted a continuation cursor");
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": 90,
                "method": "tools/call",
                "params": {
                    "name": "manifest_entrypoints",
                    "arguments": { "exported_only": true, "cursor": stale_c }
                }
            }),
        )
        .await;
        let (bad_resp, _) = recv_json_line(&mut r).await;
        assert_eq!(bad_resp["result"]["isError"], true);
        assert_eq!(bad_resp["result"]["structuredContent"]["code"], "INVALID_CURSOR");

        // STALE_CURSOR after DB delete + recreate (new db_instance_id).
        for ext in ["", "-wal", "-shm"] {
            let mut p = db.as_os_str().to_os_string();
            p.push(ext);
            let _ = std::fs::remove_file(p);
        }
        publish_sample_db(&dir, &db, 25, true);
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": 91,
                "method": "tools/call",
                "params": {
                    "name": "manifest_entrypoints",
                    "arguments": { "cursor": stale_c }
                }
            }),
        )
        .await;
        let (stale_resp, _) = recv_json_line(&mut r).await;
        assert_eq!(stale_resp["result"]["isError"], true);
        assert_eq!(stale_resp["result"]["structuredContent"]["code"], "STALE_CURSOR");

        drop(w);
        drop(r);
        assert_clean_quit(handle.await);
    });

    cleanup(&dir);
}

#[test]
fn cancellation_before_admission_and_before_worker_open() {
    let dir = temp_dir("cancel");
    let db = dir.join("missing.db");
    let canonical_root_path = std::fs::canonicalize(&dir).unwrap();
    let canonical_root = canonical_root_path.to_str().unwrap().to_string();

    // 1. Pre-cancelled token inside execute_tool_call never opens SQLite (returns CANCELLED, not INDEX_MISSING).
    let call = parse_and_validate_call("graph_status", Some(serde_json::Map::new())).unwrap();
    let res = execute_tool_call(
        call,
        &db,
        &canonical_root_path,
        &canonical_root,
        &RequestId::Number(1),
        Some(&ProtocolVersion::V_2025_06_18),
        &|| true,
    );
    assert_eq!(res.is_error, Some(true));
    assert_eq!(res.structured_content.unwrap()["code"], "CANCELLED");

    // 2. Deterministic queued cancellation while all permits remain held.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_QUERIES));
        let held = sem.acquire_many(MAX_CONCURRENT_QUERIES as u32).await.unwrap();
        let cancel_notify = std::sync::Arc::new(tokio::sync::Notify::new());
        let sem_wait = std::sync::Arc::clone(&sem);
        let notify_wait = std::sync::Arc::clone(&cancel_notify);

        let waiter = tokio::spawn(async move {
            acquire_query_permit(&sem_wait, notify_wait.notified()).await
        });
        tokio::task::yield_now().await;
        assert_eq!(sem.available_permits(), 0);
        assert!(!waiter.is_finished(), "waiter must stay blocked while permits are held");

        cancel_notify.notify_one();
        let res = tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
            .await
            .expect("cancelled waiter must exit immediately while permits are held")
            .expect("waiter task panicked");
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().message, "request cancelled");
        assert_eq!(sem.available_permits(), 0, "permits must still be held");
        drop(held);
    });

    cleanup(&dir);
}

#[test]
fn sdk_generated_errors_are_sanitized_and_bounded() {
    let dir = temp_dir("sdk-errors");
    let db = dir.join("graph.db");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let DuplexHarness { reader: mut r, writer: mut w, handle, .. } = spawn_duplex_server(&dir, &db);
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "test-client", "version": "1.0" }
                }
            }),
        )
        .await;
        let _ = recv_json_line(&mut r).await;

        // 1. 40 KiB unsupported _meta protocol version -> bounded static -32022, no reflection.
        let huge_pv = "x".repeat(40_000);
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "graph_status",
                    "arguments": {},
                    "_meta": { "io.modelcontextprotocol/protocolVersion": huge_pv }
                }
            }),
        )
        .await;
        let (resp, len) = recv_json_line(&mut r).await;
        assert!(len <= MAX_MCP_RESPONSE_BYTES, "oversized _meta error leaked: {len}");
        assert_eq!(resp["error"]["code"], -32022);
        assert_eq!(resp["error"]["message"], "unsupported protocol version");
        assert_eq!(
            resp["error"]["data"],
            json!({ "supported": ["2025-06-18", "2025-11-25"] })
        );
        assert!(!resp.to_string().contains(&huge_pv));

        // 2. String-valued arguments containing private path -> static -32602, no leak.
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "graph_status",
                    "arguments": "/private/host/alice/Secret.kt"
                }
            }),
        )
        .await;
        let (resp, len) = recv_json_line(&mut r).await;
        assert!(len <= MAX_MCP_RESPONSE_BYTES);
        assert_eq!(resp["error"]["code"], -32602);
        assert_eq!(resp["error"]["message"], "invalid parameters");
        assert!(resp["error"].get("data").is_none());
        assert!(!resp.to_string().contains("Secret.kt"));

        // 3. 40 KiB malformed arguments string -> bounded static -32602.
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "graph_status",
                    "arguments": "z".repeat(40_000)
                }
            }),
        )
        .await;
        let (resp, len) = recv_json_line(&mut r).await;
        assert!(len <= MAX_MCP_RESPONSE_BYTES, "oversized malformed args leaked: {len}");
        assert_eq!(resp["error"]["code"], -32602);
        assert!(resp["error"].get("data").is_none());

        // 4. Unknown method containing sensitive marker -> static -32601, zero reflection.
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "secret/method/alice/private"
            }),
        )
        .await;
        let (resp, len) = recv_json_line(&mut r).await;
        assert!(len <= MAX_MCP_RESPONSE_BYTES);
        assert_eq!(resp["error"]["code"], -32601);
        assert_eq!(resp["error"]["message"], "method not found");
        assert!(!resp.to_string().contains("alice"));

        drop(w);
        drop(r);
        assert_clean_quit(handle.await);
    });

    cleanup(&dir);
}

#[test]
fn in_flight_eof_drain_does_not_panic() {
    let dir = temp_dir("inflight-eof");
    let db = dir.join("graph.db");
    publish_sample_db(&dir, &db, 10, false);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let DuplexHarness { server: srv, reader: mut r, writer: mut w, handle } =
            spawn_duplex_server(&dir, &db);
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "test-client", "version": "1.0" }
                }
            }),
        )
        .await;
        let _ = recv_json_line(&mut r).await;

        let sem = srv.query_permits();
        let held = sem.acquire_many(MAX_CONCURRENT_QUERIES as u32).await.unwrap();

        // Best-effort EOF smoke test while all permits are held and a query has been dispatched
        // (deterministic permit-blocked cancellation is covered directly in acquire_query_permit test).
        send_json_line(
            &mut w,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "module_blast_radius", "arguments": { "target": ":core" } }
            }),
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        drop(w);
        drop(r);
        drop(held);
        assert_clean_quit(handle.await);
    });

    cleanup(&dir);
}

#[test]
fn bounded_errors_item_too_large_empty_corrupt_and_selection_cap() {
    let id = RequestId::Number(7);
    let pv = Some(ProtocolVersion::V_2025_06_18);
    let snap = store::SnapshotIdentity {
        db_instance_id: "0123456789abcdef0123456789abcdef".to_string(),
        write_generation: 1,
        canonical_digest: [0u8; 32],
    };
    let comp = Completeness {
        analysis: "complete".to_string(),
        search: "complete".to_string(),
        delivery: "complete".to_string(),
        limitations: Vec::new(),
    };

    // Oversized AppError across every mapped branch stays strictly <= 32 KiB with zero raw text leak.
    let huge_secret = format!("/private/host/secret/{}", "x".repeat(40_000));
    let app_errors = [
        AppError::Unsupported(huge_secret.clone()),
        AppError::InvalidArgument(huge_secret.clone()),
        AppError::Analysis(AnalysisError::DomainInvariant(huge_secret.clone())),
        AppError::SourceIo(crate::source::SourceIoError::InvalidPath(
            huge_secret.clone(),
            huge_secret.clone(),
        )),
        AppError::Io(huge_secret.clone()),
    ];
    for err in &app_errors {
        let mapped = map_app_error(err, &id, pv.as_ref());
        assert_eq!(mapped.is_error, Some(true));
        let wire = serialized_wire_size(&id, &mapped, pv.as_ref());
        assert!(wire <= MAX_MCP_RESPONSE_BYTES, "oversized AppError exceeded 32 KiB: {wire}");
        assert!(
            !mapped
                .structured_content
                .unwrap()
                .to_string()
                .contains("/private/host/secret/")
        );
    }

    // Single oversized item across 50 items hits ITEM_TOO_LARGE cleanly.
    let items: Vec<KeyedItem<usize>> = (0..50)
        .map(|i| KeyedItem {
            item: i,
            cursor_key: vec![CursorValue::Text(format!("id{i:02}"))],
        })
        .collect();
    let projected: Vec<Value> = (0..50)
        .map(|i| {
            if i == 0 {
                json!("x".repeat(20_000))
            } else {
                json!("ok")
            }
        })
        .collect();
    let too_large: CallToolResult = paginate_to_wire(
        &id,
        pv.as_ref(),
        &snap,
        "test_tool",
        [0u8; 32],
        None,
        &items,
        &projected,
        false,
        &comp,
        |slice, cursor, c| json!({ "items": slice, "next_cursor": cursor, "completeness": c }),
    );
    assert_eq!(too_large.is_error, Some(true));
    assert_eq!(too_large.structured_content.as_ref().unwrap()["code"], "ITEM_TOO_LARGE");
    assert!(serialized_wire_size(&id, &too_large, pv.as_ref()) <= MAX_MCP_RESPONSE_BYTES);

    // Empty page with has_more_in_store == true -> CORRUPT_INDEX.
    let empty_bad = paginate_to_wire::<String, _>(
        &id,
        pv.as_ref(),
        &snap,
        "test_tool",
        [0u8; 32],
        None,
        &[],
        &[],
        true,
        &comp,
        |slice, cursor, c| json!({ "items": slice, "next_cursor": cursor, "completeness": c }),
    );
    assert_eq!(empty_bad.is_error, Some(true));
    assert_eq!(empty_bad.structured_content.as_ref().unwrap()["code"], "CORRUPT_INDEX");

    // SelectionRequired capped at 10 candidates + total_candidates, AND bounded when IDs are huge.
    let candidates: Vec<RoomHistoryId> = (0..15)
        .map(|i| RoomHistoryId::new(&format!("schemas{i}"), &format!("com.example.Db{i}")))
        .collect();
    let sel_err = map_query_error(
        &QueryError::SelectionRequired {
            candidates,
            total_candidates: 15,
        },
        &id,
        pv.as_ref(),
    );
    let body = sel_err.structured_content.as_ref().unwrap();
    assert_eq!(body["code"], "SELECTION_REQUIRED");
    assert_eq!(body["candidates"].as_array().unwrap().len(), 10);
    assert_eq!(body["total_candidates"], 15);
    assert!(serialized_wire_size(&id, &sel_err, pv.as_ref()) <= MAX_MCP_RESPONSE_BYTES);

    let huge_candidates: Vec<RoomHistoryId> = (0..12)
        .map(|i| RoomHistoryId::new(&format!("s{i}/{}", "a".repeat(2_000)), "com.example.Db"))
        .collect();
    let sel_huge = map_query_error(
        &QueryError::SelectionRequired {
            candidates: huge_candidates,
            total_candidates: 12,
        },
        &id,
        pv.as_ref(),
    );
    assert!(serialized_wire_size(&id, &sel_huge, pv.as_ref()) <= MAX_MCP_RESPONSE_BYTES);

    // Catalog sanity.
    assert_eq!(build_tool_catalog().len(), 6);
}
