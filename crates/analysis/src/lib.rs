//! Pure static analysis contracts, syntax helpers, and domain models for `android-graph`.
//!
//! This crate performs zero filesystem I/O, SQLite access, networking, or process spawning.

pub mod contracts;
pub mod di;
pub mod dispatch;
pub mod gradle;
pub mod id;
pub mod manifest;
pub mod model;
pub mod provenance;
pub mod room;
pub mod source;
mod syntax;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::contracts::{
        AnalysisError, DomainKind, EdgeRecord, ExtractionInput, NodeRecord, ParseStatus,
        ParsedFileFacts, ParserKind, RESOLVER_VERSION, SyntaxInput, compute_domain_input_digest,
        parse_json_no_dup_keys,
    };
    use crate::dispatch::extract_intrinsic;
    use crate::id::{
        BuildId, DiRegistrationId, EdgeId, ModuleId, NodeId, RoomHistoryId, pct_enc,
    };
    use crate::model::di::QualifierRef;
    use crate::model::manifest::{
        BooleanDeclaration, ExportedState, IntentFilter, ManifestComponentKind, MergerDirectives,
        MergerNodeAction, ParentRemovalDirective, StringAttribute, interpret_exported,
        is_launcher_only,
    };
    use crate::model::room::{
        DefaultKind, RoomColumn, RoomJsonCandidate, RoomSchemaSnapshot, RoomTable,
    };
    use crate::provenance::{Evidence, Knowledge, LineIndex, ReasonCode, Span};
    use crate::source::{
        DeclaredLiteral, DeclaredPathKind, DeclaredPathRef, PathResolutionEntry, RepoPath,
        ResolutionOutcome, SourceFile,
    };
    use crate::syntax::{SyntaxGrammar, parse_source};

    #[test]
    fn pct_enc_and_typed_id_round_trip_and_namespace_guards() {
        assert_eq!(pct_enc("Az09._~-"), "Az09._~-");
        assert_eq!(pct_enc(":core/ui:a b"), "%3Acore%2Fui%3Aa%20b");
        assert_eq!(pct_enc("é"), "%C3%A9");
        assert_eq!(pct_enc(""), "");

        assert!(BuildId::try_new("").is_err());
        let root = BuildId::root();
        assert_eq!(BuildId::from_raw(root.as_str()).unwrap(), root);
        assert!(RoomHistoryId::from_raw("gradle.build:x").is_err());
        assert!(RoomHistoryId::from_raw("room.history:").is_err());
        assert!(RoomHistoryId::from_raw("room.history:schemas/com.example.Db").is_ok());
        assert!(NodeId::from_raw(".:x").is_err());
        assert!(NodeId::from_raw("edge.foo:x").is_err());
        assert!(NodeId::from_raw("diag.foo:x").is_err());
        assert!(NodeId::from_raw("gradle.module:x").is_ok());
    }

    #[test]
    fn repo_path_posix_vs_windows_safety_and_declared_literal_hygiene() {
        assert!(RepoPath::new("").unwrap().is_root());
        assert!(RepoPath::new_non_empty("").is_err());
        assert!(RepoPath::new("app/src/main/AndroidManifest.xml").is_ok());

        // Valid POSIX names stay allowed in RepoPath; rejected strictly by validate_windows_safe().
        for posix_only in ["file.kt:stream", "app/CON.kt", "aux"] {
            let p = RepoPath::new(posix_only).expect("valid POSIX path");
            assert!(p.validate_windows_safe().is_err(), "windows accepted {posix_only}");
        }

        for bad in [
            "/abs/path",
            "app//build.gradle.kts",
            "./app/build.gradle.kts",
            "app/./build.gradle.kts",
            "../other/build.gradle.kts",
            "app/../other",
            "app/trailing/",
            "app\\win.kt",
            "app/\0bad",
            "app/\x1fbad",
        ] {
            assert!(RepoPath::new(bad).is_err(), "constructor accepted {bad:?}");
            let json = serde_json::to_string(bad).unwrap();
            let res: Result<RepoPath, _> = serde_json::from_str(&json);
            assert!(res.is_err(), "serde accepted {bad:?}");
        }

        // Unsafe absolute build declaration and manifest.srcFile MUST NOT persist raw host path!
        let dref = DeclaredPathRef::from_raw_literal(
            RepoPath::new_non_empty("settings.gradle.kts").unwrap(),
            "/private/workspace/secret-plugin",
            DeclaredPathKind::BuildInclusion,
        );
        let manifest_obs = crate::model::manifest::ManifestSrcFileObservation {
            source_set_name: "main".to_string(),
            target_literal: Some(DeclaredLiteral::from_source_literal(
                "/private/workspace/other/AndroidManifest.xml",
            )),
            is_dynamic_or_conditional: false,
            span: Span::point(1, 1).unwrap(),
        };
        let facts = ParsedFileFacts {
            gradle: Some(crate::model::gradle::GradleFileFacts {
                settings: None,
                build_file: None,
                catalog: None,
                properties: None,
                plugin_source: None,
                declared_refs: vec![dref.clone()],
            }),
            room: None,
            manifest: Some(crate::model::manifest::ManifestFileFacts {
                manifest_package: None,
                application: None,
                uses_permissions: Vec::new(),
                top_level_directives: Vec::new(),
                components: Vec::new(),
                gradle_namespaces: Vec::new(),
                gradle_src_files: vec![manifest_obs],
            }),
            di: None,
        };
        let serialized = serde_json::to_string(&facts).unwrap();
        assert!(!serialized.contains("secret-plugin"));
        assert!(!serialized.contains("private/workspace"));
        assert!(matches!(
            dref.literal,
            DeclaredLiteral::InvalidOrAbsolute { .. }
        ));
    }

    #[test]
    fn line_index_handles_bom_crlf_consistency_and_sparse_multibyte_deltas() {
        let src = "\u{FEFF}a😀b\r\nc\rd\ne";
        let idx = LineIndex::new(src);
        assert_eq!(idx.position(0), Some((1, 1)));
        assert_eq!(idx.position(1), None);
        assert_eq!(idx.position(2), None);
        assert_eq!(idx.position(3), Some((1, 1))); // 'a'
        assert_eq!(idx.position(4), Some((1, 2))); // 😀 (4 bytes)
        assert_eq!(idx.position(5), None); // mid UTF-8 sequence
        assert_eq!(idx.position(8), Some((1, 3))); // 'b'
        assert_eq!(idx.position(11), Some((2, 1))); // after \r\n
        assert_eq!(idx.position(13), Some((3, 1))); // after \r
        assert_eq!(idx.position(15), Some((4, 1))); // after \n
        let span = idx.span(4, 8).unwrap();
        assert_eq!(
            (span.line(), span.col(), span.end_line(), span.end_col()),
            (1, 2, Some(1), Some(3))
        );

        // ASCII and Unicode CRLF LF-byte consistency!
        assert_eq!(LineIndex::new("a\r\n").position(2), Some((1, 3)));
        assert_eq!(LineIndex::new("é\r\n").position(3), Some((1, 3)));
        assert_eq!(LineIndex::new("\nx").position(2), Some((2, 2)));
    }

    #[test]
    fn line_index_unicode_emoji_bom_and_mixed_newlines_accuracy() {
        let src = "\u{FEFF}// 😀🎉日本語\r\nval αβγ = \"🚀\" // col check\rline3\n/* 🦀 */ val z = 1";
        let idx = LineIndex::new(src);

        let line2_byte = src.find("val αβγ").unwrap();
        assert_eq!(idx.position(line2_byte), Some((2, 1)));
        let alpha_byte = src.find('α').unwrap();
        assert_eq!(idx.position(alpha_byte), Some((2, 5)));
        let rocket_byte = src.find('🚀').unwrap();
        assert_eq!(idx.position(rocket_byte), Some((2, 12)));
        let after_rocket = rocket_byte + '🚀'.len_utf8();
        assert_eq!(idx.position(after_rocket), Some((2, 13)));
        assert_eq!(idx.position(rocket_byte + 1), None);
        assert_eq!(idx.position(rocket_byte + 2), None);
        assert_eq!(idx.position(rocket_byte + 3), None);

        let line3_byte = src.find("line3").unwrap();
        assert_eq!(idx.position(line3_byte), Some((3, 1)));

        let val_z_byte = src.find("val z").unwrap();
        assert_eq!(idx.position(val_z_byte), Some((4, 9)));
    }

    #[test]
    fn node_and_edge_records_enforce_evidence_pk_and_empty_discriminator_round_trip() {
        let p = RepoPath::new_non_empty("a.kt").unwrap();
        let ev1 = Evidence {
            path: p.clone(),
            span: Span::new(10, 4, Some(10), Some(8)).unwrap(),
            snippet_role: "declaration".to_string(),
        };
        let ev2 = Evidence {
            path: p,
            span: Span::new(10, 4, Some(10), Some(15)).unwrap(),
            snippet_role: "declaration".to_string(),
        };
        let b = BuildId::root();
        let m1 = ModuleId::new(&b, ":a").as_node_id();
        let m2 = ModuleId::new(&b, ":b").as_node_id();
        let sem = BTreeMap::<String, String>::new();

        assert_eq!(
            NodeRecord::new_source_backed(
                m1.clone(),
                DomainKind::Gradle,
                "module",
                ":a",
                Knowledge::Declared,
                None,
                None,
                &sem,
                vec![ev1.clone(), ev2],
            ),
            Err(AnalysisError::ConflictingEvidence)
        );

        // Empty discriminator is valid and round-trips.
        let empty_disc = EdgeId::new("dep", &m1, &m2, "");
        let edge = EdgeRecord::new_source_backed(
            empty_disc,
            DomainKind::Gradle,
            "dep",
            m1.clone(),
            m2.clone(),
            Knowledge::Declared,
            None,
            None,
            &sem,
            vec![ev1.clone()],
        )
        .expect("empty discriminator accepted");
        let rt: EdgeRecord = serde_json::from_str(&serde_json::to_string(&edge).unwrap()).unwrap();
        assert_eq!(rt, edge);

        // Host path in reason_detail rejected.
        assert_eq!(
            NodeRecord::new_source_backed(
                m1.clone(),
                DomainKind::Gradle,
                "module",
                ":a",
                Knowledge::Heuristic,
                Some(ReasonCode::ConventionPluginPartial),
                Some("contains /slashes".to_string()),
                &sem,
                vec![ev1.clone()],
            ),
            Err(AnalysisError::InvalidReasonDetail)
        );

        let wrong_id = EdgeId::new("dep", &m2, &m1, "0");
        assert_eq!(
            EdgeRecord::new_source_backed(
                wrong_id,
                DomainKind::Gradle,
                "dep",
                m1,
                m2,
                Knowledge::Declared,
                None,
                None,
                &sem,
                vec![ev1],
            ),
            Err(AnalysisError::EdgeIdMismatch)
        );
    }

    #[test]
    fn qualifier_keys_distinguish_empty_vs_zero_args_and_commas() {
        let q_comma = QualifierRef::Known {
            key: "Q".to_string(),
            args: vec!["a,b".to_string()],
        };
        let q_two = QualifierRef::Known {
            key: "Q".to_string(),
            args: vec!["a".to_string(), "b".to_string()],
        };
        assert_ne!(q_comma.qualifier_key(), q_two.qualifier_key());

        let q_zero = QualifierRef::Known {
            key: "Q".to_string(),
            args: Vec::new(),
        };
        let q_empty = QualifierRef::Known {
            key: "Q".to_string(),
            args: vec![String::new()],
        };
        assert_ne!(q_zero.qualifier_key(), q_empty.qualifier_key());

        let q_named_absent = QualifierRef::Known {
            key: "absent".to_string(),
            args: Vec::new(),
        };
        assert_ne!(
            q_named_absent.qualifier_key(),
            QualifierRef::Absent.qualifier_key()
        );

        let r = DiRegistrationId::new("owner", "sig", 0);
        assert!(
            QualifierRef::Unresolved { reg_id: r }
                .qualifier_key()
                .starts_with("unresolved:")
        );
    }

    #[test]
    fn room_json_candidate_sanitizes_secrets_and_marks_malformed_error() {
        let p_secret = RepoPath::new_non_empty("123.json").unwrap();
        let secret = extract_intrinsic(
            SourceFile {
                path: &p_secret,
                bytes: br#"{"token":"TOP_SECRET_VALUE","host":"internal.example"}"#,
            },
            ParserKind::Json,
        )
        .unwrap();
        let serialized = serde_json::to_string(&secret).unwrap();
        assert!(!serialized.contains("TOP_SECRET_VALUE"));
        assert!(!serialized.contains("internal.example"));
        assert_eq!(secret.parse_status, ParseStatus::Ok);
        assert_eq!(
            secret.facts.room.as_ref().unwrap().json_candidate,
            Some(RoomJsonCandidate::NotRoom)
        );

        let p_mal = RepoPath::new_non_empty("2.json").unwrap();
        let malformed = extract_intrinsic(
            SourceFile {
                path: &p_mal,
                bytes: br#"{bad"#,
            },
            ParserKind::Json,
        )
        .unwrap();
        assert_eq!(malformed.parse_status, ParseStatus::Error);
        assert!(matches!(
            malformed.facts.room.as_ref().unwrap().json_candidate,
            Some(RoomJsonCandidate::Malformed { .. })
        ));

        let p_bad = RepoPath::new_non_empty("1.json").unwrap();
        let bad_utf8 = extract_intrinsic(
            SourceFile {
                path: &p_bad,
                bytes: &[0xFF, 0xFE, 0xFD],
            },
            ParserKind::Json,
        )
        .unwrap();
        assert_eq!(bad_utf8.parse_status, ParseStatus::Error);
        assert_eq!(
            bad_utf8.facts.room.as_ref().unwrap().json_candidate,
            Some(RoomJsonCandidate::InvalidUtf8)
        );

        // Single authoritative primary_key_columns + validation.
        let mut snap = RoomSchemaSnapshot {
            history_id: RoomHistoryId::new("schemas", "com.example.Db"),
            export_root: RepoPath::new_non_empty("schemas").unwrap(),
            database_fqn: "com.example.Db".to_string(),
            version: 1,
            db_id: None,
            identity_hash: "abc".to_string(),
            format_version: 1,
            tables: vec![RoomTable {
                table_name: "users".to_string(),
                is_virtual: false,
                fts_version: None,
                fts_options: None,
                content_sync_triggers: Vec::new(),
                primary_key_columns: vec!["ID".to_string()],
                columns: vec![RoomColumn {
                    column_name: "id".to_string(),
                    field_path: "id".to_string(),
                    affinity: "INTEGER".to_string(),
                    not_null: true,
                    default_kind: DefaultKind::Absent,
                }],
                indices: Vec::new(),
                foreign_keys: Vec::new(),
                raw_create_sql: "CREATE TABLE users (id INTEGER PRIMARY KEY)".to_string(),
            }],
            views: Vec::new(),
            setup_queries: Vec::new(),
            unknown_fields: Vec::new(),
        };
        assert_eq!(snap.tables[0].pk_position("id").map(|n| n.get()), Some(1));
        assert!(snap.validate().is_ok());
        snap.tables[0].primary_key_columns.push("missing".to_string());
        assert!(snap.validate().is_err());
    }

    #[test]
    fn extraction_input_enforces_grammar_invariant() {
        let path = RepoPath::new_non_empty("app/build.gradle.kts").unwrap();
        let src = SourceFile {
            path: &path,
            bytes: b"dependencies {}",
        };
        let kt = parse_source("dependencies {}", SyntaxGrammar::Kotlin).unwrap();
        let java = parse_source("class A {}", SyntaxGrammar::Java).unwrap();

        assert!(ExtractionInput::new(src, ParserKind::Xml, SyntaxInput::NotApplicable).is_ok());
        assert!(ExtractionInput::new(src, ParserKind::Xml, SyntaxInput::ParseFailed).is_err());
        assert!(
            ExtractionInput::new(src, ParserKind::GradleKts, SyntaxInput::NotApplicable).is_err()
        );
        assert!(
            ExtractionInput::new(src, ParserKind::GradleKts, SyntaxInput::Parsed(&java)).is_err()
        );
        assert!(ExtractionInput::new(src, ParserKind::GradleKts, SyntaxInput::Parsed(&kt)).is_ok());
        assert!(ExtractionInput::new(src, ParserKind::GradleKts, SyntaxInput::ParseFailed).is_ok());
    }

    #[test]
    fn syntax_parse_source_supports_kotlin_java_groovy_and_reports_errors() {
        let kt_ok = parse_source("class Demo(val x: Int = 1)", SyntaxGrammar::Kotlin).unwrap();
        assert!(!kt_ok.has_errors());
        let kt_err = parse_source("class Demo(val x: = )", SyntaxGrammar::Kotlin).unwrap();
        assert!(kt_err.has_errors());

        let java_ok = parse_source("class Demo { int x = 1; }", SyntaxGrammar::Java).unwrap();
        assert!(!java_ok.has_errors());
        let java_err = parse_source("class Demo { int x = ; }", SyntaxGrammar::Java).unwrap();
        assert!(java_err.has_errors());

        let groovy_ok = parse_source(
            "dependencies { implementation project(':core') }",
            SyntaxGrammar::Groovy,
        )
        .unwrap();
        assert!(!groovy_ok.has_errors());
        let groovy_err =
            parse_source("dependencies { implementation( }", SyntaxGrammar::Groovy).unwrap();
        assert!(groovy_err.has_errors());
    }

    #[test]
    fn interpret_exported_and_launcher_only_match_contract() {
        assert_eq!(
            interpret_exported(
                &BooleanDeclaration::Literal { value: true },
                ManifestComponentKind::Activity,
                0,
                &MergerNodeAction::Remove,
                None
            ),
            ExportedState::RemovedByMerger
        );
        assert_eq!(
            interpret_exported(
                &BooleanDeclaration::Literal { value: true },
                ManifestComponentKind::Activity,
                0,
                &MergerNodeAction::Absent,
                Some(ParentRemovalDirective::RemoveAll)
            ),
            ExportedState::RemovedByMerger
        );
        assert_eq!(
            interpret_exported(
                &BooleanDeclaration::Literal { value: true },
                ManifestComponentKind::Activity,
                0,
                &MergerNodeAction::Unknown {
                    raw: "custom".to_string()
                },
                None
            ),
            ExportedState::Unknown
        );
        assert_eq!(
            interpret_exported(
                &BooleanDeclaration::Absent,
                ManifestComponentKind::Provider,
                0,
                &MergerNodeAction::Absent,
                None
            ),
            ExportedState::AbsentProviderLegacyDefault
        );
        assert_eq!(
            interpret_exported(
                &BooleanDeclaration::Absent,
                ManifestComponentKind::Activity,
                1,
                &MergerNodeAction::Absent,
                None
            ),
            ExportedState::AbsentExplicitRequired
        );

        let launcher = IntentFilter {
            actions: vec![
                "android.intent.action.MAIN".to_string(),
                "android.intent.action.MAIN".to_string(),
            ],
            categories: vec!["android.intent.category.LAUNCHER".to_string()],
            auto_verify: BooleanDeclaration::Absent,
            priority: StringAttribute::Absent,
            order: StringAttribute::Absent,
            data: Vec::new(),
            relative_filter_groups: Vec::new(),
            merger: MergerDirectives {
                node: MergerNodeAction::Strict,
                ..MergerDirectives::default()
            },
        };
        assert!(!is_launcher_only(&[]));
        assert!(is_launcher_only(std::slice::from_ref(&launcher)));

        let mut with_placeholder = launcher.clone();
        with_placeholder.priority = StringAttribute::Placeholder {
            raw: "${prio}".to_string(),
        };
        assert!(!is_launcher_only(&[with_placeholder]));
    }

    #[test]
    fn compute_domain_input_digest_is_order_independent_deduped_and_topology_sensitive() {
        let p_a = RepoPath::new_non_empty("a.kt").unwrap();
        let p_b = RepoPath::new_non_empty("b.kt").unwrap();
        let f_a = extract_intrinsic(
            SourceFile {
                path: &p_a,
                bytes: b"class A",
            },
            ParserKind::Kotlin,
        )
        .unwrap();
        let f_b = extract_intrinsic(
            SourceFile {
                path: &p_b,
                bytes: b"class B",
            },
            ParserKind::Kotlin,
        )
        .unwrap();
        let r1 = PathResolutionEntry {
            logical_path: p_a.clone(),
            resolved_path: Some(p_a.clone()),
            outcome: ResolutionOutcome::RegularFile,
        };
        let r2 = PathResolutionEntry {
            logical_path: p_b.clone(),
            resolved_path: Some(p_b.clone()),
            outcome: ResolutionOutcome::RegularFile,
        };
        let d1 = compute_domain_input_digest(
            DomainKind::Di,
            RESOLVER_VERSION,
            [1u8; 32],
            &[[2u8; 32], [3u8; 32]],
            &[&f_a, &f_b],
            &[r1.clone(), r2.clone()],
            &[],
            &[],
            &[],
        );
        let d2 = compute_domain_input_digest(
            DomainKind::Di,
            RESOLVER_VERSION,
            [1u8; 32],
            &[[3u8; 32], [2u8; 32], [2u8; 32]],
            &[&f_b, &f_a, &f_a],
            &[r2, r1.clone(), r1.clone()],
            &[],
            &[],
            &[],
        );
        assert_eq!(d1, d2);

        let r2_symlink = PathResolutionEntry {
            logical_path: p_b.clone(),
            resolved_path: Some(p_a.clone()),
            outcome: ResolutionOutcome::SymlinkInRepo,
        };
        let d3 = compute_domain_input_digest(
            DomainKind::Di,
            RESOLVER_VERSION,
            [1u8; 32],
            &[[2u8; 32], [3u8; 32]],
            &[&f_a, &f_b],
            &[r1, r2_symlink],
            &[],
            &[],
            &[],
        );
        assert_ne!(d1, d3);
    }

    #[test]
    fn dispatch_handles_invalid_utf8_kotlin_and_sanitizes_dup_json_keys() {
        let p = RepoPath::new_non_empty("bad.kt").unwrap();
        let out = extract_intrinsic(
            SourceFile {
                path: &p,
                bytes: &[0xFF, 0xFE, 0xFD],
            },
            ParserKind::Kotlin,
        )
        .unwrap();
        assert_eq!(out.parse_status, ParseStatus::Error);
        assert_eq!(out.facts, ParsedFileFacts::default());
        assert_eq!(out.file_diagnostics.len(), 1);
        assert_eq!(
            out.file_diagnostics[0].reason_code,
            ReasonCode::SourceDecodeError
        );

        let err =
            parse_json_no_dup_keys(r#"{"secret at line 1":1,"secret at line 1":2}"#).unwrap_err();
        assert_eq!(err, AnalysisError::DuplicateJsonKey);
        assert!(!err.to_string().contains("secret"));
        assert!(parse_json_no_dup_keys(r#"{"a":1,"b":{"c":2}}"#).is_ok());
    }

    #[test]
    fn parser_dependencies_smoke_check() {
        let dialect = sqlparser::dialect::SQLiteDialect {};
        let stmts = sqlparser::parser::Parser::parse_sql(
            &dialect,
            "SELECT t.id FROM topics AS t JOIN news_resources_topics j ON j.topic_id = t.id",
        )
        .expect("sqlparser parses SQLite join");
        assert_eq!(stmts.len(), 1);

        let doc = roxmltree::Document::parse(
            "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\"/>",
        )
        .expect("roxmltree parses XML");
        assert_eq!(doc.root_element().tag_name().name(), "manifest");

        let parsed: BTreeMap<String, toml::Value> =
            toml::from_str("[versions]\nkotlin = \"2.1.0\"\n").expect("toml parses");
        assert!(parsed.contains_key("versions"));

        assert_eq!(ReasonCode::ALL.len(), 22);
    }
}
