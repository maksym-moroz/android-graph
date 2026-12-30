//! Android Manifest Phase A extractor and Phase B resolver.

mod gradle_enrich;
mod resolve;
mod xml;

pub use xml::classify_string;

use crate::contracts::{
    AnalysisError, DomainOutput, ExtractionInput, ExtractionOutput, IntrinsicFile, ParseStatus,
    ParserKind, ResolutionOptions, SyntaxInput,
};
use crate::model::gradle::GradleContextFacts;
use crate::model::manifest::ManifestFileFacts;
use crate::source::RepoInventory;

/// Phase A intrinsic extraction for `AndroidManifest.xml` and Gradle namespace/`manifest.srcFile` facts.
pub(crate) fn extract_file(
    input: &ExtractionInput<'_>,
) -> Result<ExtractionOutput<ManifestFileFacts>, AnalysisError> {
    match input.kind() {
        ParserKind::Xml => {
            let source = input.source();
            let text = match source.decode_utf8() {
                Ok(t) => t,
                Err(_) => {
                    return Ok(ExtractionOutput {
                        facts: xml::empty_facts(),
                        parse_status: ParseStatus::Error,
                        diagnostics: Vec::new(),
                    });
                }
            };
            Ok(xml::extract_xml_manifest(source.path, source.bytes, text))
        }
        ParserKind::GradleKts | ParserKind::GradleGroovy => match input.syntax() {
            SyntaxInput::Parsed(parsed) => {
                let text = input
                    .source()
                    .decode_utf8()
                    .map_err(|_| AnalysisError::DomainInvariant("invalid UTF-8 source".to_string()))?;
                match gradle_enrich::extract_gradle_manifest_facts(text, parsed) {
                    Ok((gradle_namespaces, gradle_src_files)) => {
                        Ok(ExtractionOutput::ok(ManifestFileFacts {
                            gradle_namespaces,
                            gradle_src_files,
                            ..xml::empty_facts()
                        }))
                    }
                    Err(msg_key) => {
                        let diag = crate::provenance::Diagnostic {
                            id: crate::id::DiagnosticId::new(
                                "file",
                                crate::provenance::ReasonCode::MalformedInput.as_str(),
                                &format!("/manifest/{}", input.source().path.as_str()),
                                0,
                            ),
                            domain: crate::provenance::DiagnosticScope::File,
                            severity: crate::provenance::DiagnosticSeverity::Error,
                            reason_code: crate::provenance::ReasonCode::MalformedInput,
                            message_key: msg_key.to_string(),
                            params: std::collections::BTreeMap::new(),
                            location: crate::provenance::DiagnosticLocation::Source {
                                path: input.source().path.clone(),
                                span: crate::provenance::Span::point(1, 1).expect("1:1 is valid"),
                            },
                            related_node_id: None,
                        };
                        Ok(ExtractionOutput {
                            facts: xml::empty_facts(),
                            parse_status: ParseStatus::Error,
                            diagnostics: vec![diag],
                        })
                    }
                }
            }
            SyntaxInput::ParseFailed => Ok(ExtractionOutput::ok(xml::empty_facts())),
            SyntaxInput::NotApplicable => Err(AnalysisError::SyntaxMismatch {
                kind: input.kind().as_str(),
                detail: "Gradle build script requires Parsed or ParseFailed syntax input",
            }),
        },
        _ => Ok(ExtractionOutput::ok(xml::empty_facts())),
    }
}

/// Phase B resolver computing source-set attribution, namespace resolution, and manifest records.
pub fn resolve(
    input_digest: [u8; 32],
    facts: &[(&IntrinsicFile, &ManifestFileFacts)],
    inv: &RepoInventory,
    gradle: &GradleContextFacts,
    opts: &ResolutionOptions,
) -> DomainOutput {
    resolve::resolve_manifests(input_digest, facts, inv, gradle, opts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::{DomainProjections, EXTRACTOR_VERSION, compute_facts_hash};
    use crate::dispatch::extract_intrinsic;
    use crate::id::{BuildId, ManifestComponentId, ManifestFileId, ModuleId, PermissionId};
    use crate::model::gradle::GradleModuleContext;
    use crate::model::manifest::{
        BooleanDeclaration, ExportedState, ManifestComponentKind, MergerNodeAction,
        NamespaceResolution, ParentRemovalDirective, SourceSetRegistrationOrigin, StringAttribute,
        interpret_exported, is_launcher_only,
    };
    use crate::provenance::{Knowledge, ReasonCode};
    use crate::source::{
        DeclaredPathKind, DeclaredPathRef, DeclaredPathResolution, DeclaredResolutionOutcome,
        DiscoveredFile, RepoPath, ResolutionOutcome, ResolvedTargetKind, SourceFile,
    };

    fn path(s: &str) -> RepoPath {
        RepoPath::new_non_empty(s).expect("valid repo path")
    }

    fn extract_xml(rel: &str, content: &str) -> ExtractionOutput<ManifestFileFacts> {
        let p = path(rel);
        let input = ExtractionInput::new(
            SourceFile {
                path: &p,
                bytes: content.as_bytes(),
            },
            ParserKind::Xml,
            SyntaxInput::NotApplicable,
        )
        .expect("valid input");
        extract_file(&input).expect("extraction succeeds")
    }

    fn intrinsic_xml(rel: &str, content: &str) -> IntrinsicFile {
        let p = path(rel);
        extract_intrinsic(
            SourceFile {
                path: &p,
                bytes: content.as_bytes(),
            },
            ParserKind::Xml,
        )
        .expect("intrinsic xml")
    }

    fn intrinsic_gradle(rel: &str, content: &str, kind: ParserKind) -> IntrinsicFile {
        let p = path(rel);
        extract_intrinsic(
            SourceFile {
                path: &p,
                bytes: content.as_bytes(),
            },
            kind,
        )
        .expect("intrinsic gradle")
    }

    fn manifest_proj(out: &DomainOutput) -> &crate::model::manifest::ManifestProjections {
        match &out.projections {
            DomainProjections::Manifest(mp) => mp,
            _ => panic!("expected manifest projections"),
        }
    }

    fn make_resolved_src_file(
        base: &str,
        raw_literal: &str,
        resolved: &str,
    ) -> DeclaredPathResolution {
        let dref = DeclaredPathRef::from_raw_literal(
            path(base),
            raw_literal,
            DeclaredPathKind::ManifestSrcFile,
        );
        let literal_sha256 = dref.literal_sha256();
        DeclaredPathResolution {
            base: dref.base,
            kind: dref.kind,
            literal_sha256,
            resolved_path: Some(path(resolved)),
            target_kind: Some(ResolvedTargetKind::File),
            outcome: DeclaredResolutionOutcome::Resolved(ResolutionOutcome::RegularFile),
        }
    }

    #[test]
    fn rejects_dtd_and_xxe_but_allows_doctype_in_comment() {
        let dtd = r#"<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE manifest [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:name="&xxe;" />
</manifest>"#;
        let out = extract_xml("app/src/main/AndroidManifest.xml", dtd);
        assert_eq!(out.parse_status, ParseStatus::Error);
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.message_key == "manifest_dtd_rejected")
        );

        let commented = r#"<?xml version="1.0" encoding="utf-8"?>
<!-- <!DOCTYPE manifest> -->
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:name=".App" />
</manifest>"#;
        let out_ok = extract_xml("app/src/main/AndroidManifest.xml", commented);
        assert_eq!(out_ok.parse_status, ParseStatus::Ok);
        assert_eq!(out_ok.facts.application.as_ref().unwrap().name.as_deref(), Some(".App"));
    }

    #[test]
    fn rejects_non_utf8_encoding_and_accepts_bom() {
        let latin1 = r#"<?xml version="1.0" encoding="ISO-8859-1"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" />"#;
        let out = extract_xml("app/src/main/AndroidManifest.xml", latin1);
        assert_eq!(out.parse_status, ParseStatus::Error);
        assert_eq!(out.diagnostics[0].reason_code, ReasonCode::SourceDecodeError);
        assert_eq!(out.diagnostics[0].message_key, "unsupported_encoding");

        let with_bom = "\u{FEFF}<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\">\n  <application>\n    <activity android:name=\".Main\" android:exported=\"true\" />\n  </application>\n</manifest>";
        let out_bom = extract_xml("app/src/main/AndroidManifest.xml", with_bom);
        assert_eq!(out_bom.parse_status, ParseStatus::Ok);
        assert_eq!(out_bom.facts.components.len(), 1);
        assert_eq!(out_bom.facts.components[0].span.line(), 4);
        assert_eq!(out_bom.facts.components[0].span.col(), 5);
    }

    #[test]
    fn enforces_size_depth_element_and_attr_budgets() {
        // Size > 4 MiB
        let huge = vec![b' '; xml::MAX_XML_BYTES + 1];
        let p = path("app/src/main/AndroidManifest.xml");
        let input = ExtractionInput::new(
            SourceFile { path: &p, bytes: &huge },
            ParserKind::Xml,
            SyntaxInput::NotApplicable,
        )
        .unwrap();
        let out = extract_file(&input).unwrap();
        assert_eq!(out.parse_status, ParseStatus::Error);
        assert_eq!(out.diagnostics[0].message_key, "manifest_size_limit_exceeded");

        // Exact depth boundary: 64 nested elements OK, 65 rejected.
        let mut depth_64 = String::from("<manifest>");
        for _ in 0..(xml::MAX_XML_DEPTH - 1) {
            depth_64.push_str("<a>");
        }
        for _ in 0..(xml::MAX_XML_DEPTH - 1) {
            depth_64.push_str("</a>");
        }
        depth_64.push_str("</manifest>");
        assert_eq!(
            extract_xml("app/src/main/AndroidManifest.xml", &depth_64).parse_status,
            ParseStatus::Ok
        );

        let mut depth_65 = String::from("<manifest>");
        for _ in 0..xml::MAX_XML_DEPTH {
            depth_65.push_str("<a>");
        }
        for _ in 0..xml::MAX_XML_DEPTH {
            depth_65.push_str("</a>");
        }
        depth_65.push_str("</manifest>");
        let out = extract_xml("app/src/main/AndroidManifest.xml", &depth_65);
        assert_eq!(out.parse_status, ParseStatus::Error);
        assert_eq!(out.diagnostics[0].message_key, "manifest_depth_limit_exceeded");

        // Elements > 20_000
        let mut many = String::from("<manifest>");
        for _ in 0..xml::MAX_XML_ELEMENTS {
            many.push_str("<x/>");
        }
        many.push_str("</manifest>");
        let out = extract_xml("app/src/main/AndroidManifest.xml", &many);
        assert_eq!(out.parse_status, ParseStatus::Error);
        assert_eq!(out.diagnostics[0].message_key, "manifest_element_limit_exceeded");

        // Attrs per element > 128 (regular and xmlns both counted).
        let mut attrs = String::from("<manifest");
        for i in 0..=xml::MAX_ATTRS_PER_ELEMENT {
            attrs.push_str(&format!(" a{i}=\"1\""));
        }
        attrs.push_str("/>");
        let out = extract_xml("app/src/main/AndroidManifest.xml", &attrs);
        assert_eq!(out.parse_status, ParseStatus::Error);
        assert_eq!(out.diagnostics[0].message_key, "manifest_attr_count_limit_exceeded");

        let mut xmlns_attrs = String::from("<manifest");
        for i in 0..=xml::MAX_ATTRS_PER_ELEMENT {
            xmlns_attrs.push_str(&format!(" xmlns:n{i}=\"urn:x:{i}\""));
        }
        xmlns_attrs.push_str("/>");
        let out = extract_xml("app/src/main/AndroidManifest.xml", &xmlns_attrs);
        assert_eq!(out.parse_status, ParseStatus::Error);
        assert_eq!(out.diagnostics[0].message_key, "manifest_attr_count_limit_exceeded");

        // Oversized xmlns URI rejected before DOM build.
        let long_uri = "u".repeat(xml::MAX_XMLNS_URI_BYTES + 1);
        let out = extract_xml(
            "app/src/main/AndroidManifest.xml",
            &format!("<manifest xmlns:x=\"{long_uri}\" />"),
        );
        assert_eq!(out.parse_status, ParseStatus::Error);
        assert_eq!(out.diagnostics[0].message_key, "manifest_xmlns_uri_limit_exceeded");

        // Attr value > 16 KiB
        let big_val = "x".repeat(xml::MAX_ATTR_VALUE_BYTES + 1);
        let big_attr = format!(
            "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"{big_val}\" />"
        );
        let out = extract_xml("app/src/main/AndroidManifest.xml", &big_attr);
        assert_eq!(out.parse_status, ParseStatus::Error);
        assert_eq!(out.diagnostics[0].message_key, "manifest_attr_length_limit_exceeded");
    }

    #[test]
    fn malformed_xml_decl_terminates_and_wrong_root_nonstandard_rejected() {
        let bad_decl = "<?xml version \"1.0\"?>\n<manifest/>";
        let out = extract_xml("app/src/main/AndroidManifest.xml", bad_decl);
        assert_eq!(out.parse_status, ParseStatus::Error);
        assert_eq!(out.diagnostics[0].reason_code, ReasonCode::MalformedInput);

        let wrong_root = "<resources><string name=\"a\">b</string></resources>";
        let out_nonstd = extract_xml("app/config/custom.xml", wrong_root);
        assert_eq!(out_nonstd.parse_status, ParseStatus::Error);
        assert_eq!(out_nonstd.diagnostics[0].message_key, "manifest_root_not_manifest");
    }

    #[test]
    fn canonical_semantic_hash_detects_swapped_data_authorities_and_mergers() {
        let doc_a = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
            xmlns:tools="http://schemas.android.com/tools">
            <permission android:name="com.example.SHARED" />
            <uses-permission android:name="com.example.SHARED" />
            <application android:allowBackup="true" tools:replace="android:allowBackup">
                <activity android:name=".DeepLink" android:exported="true">
                    <intent-filter tools:node="merge">
                        <action android:name="android.intent.action.VIEW" />
                        <data android:scheme="https" android:host="a.example" android:port="80" />
                        <data android:scheme="https" android:host="b.example" android:port="81" />
                    </intent-filter>
                </activity>
            </application>
        </manifest>"#;
        let doc_b = doc_a
            .replace("android:port=\"80\"", "android:port=\"XX\"")
            .replace("android:port=\"81\"", "android:port=\"80\"")
            .replace("android:port=\"XX\"", "android:port=\"81\"");

        let fa = intrinsic_xml("app/src/main/AndroidManifest.xml", doc_a);
        let fb = intrinsic_xml("app/src/main/AndroidManifest.xml", &doc_b);
        let out_a = resolve(
            [10; 32],
            &[(&fa, fa.facts.manifest.as_ref().unwrap())],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        let out_b = resolve(
            [10; 32],
            &[(&fb, fb.facts.manifest.as_ref().unwrap())],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out_a.validate().unwrap();
        out_b.validate().unwrap();

        let if_a = out_a.nodes.iter().find(|n| n.kind() == "android-intent-filter").unwrap();
        let if_b = out_b.nodes.iter().find(|n| n.kind() == "android-intent-filter").unwrap();
        assert_ne!(if_a.semantic_hash(), if_b.semantic_hash());

        // `tools:replace` without `tools:node` AND `<intent-filter tools:node="merge">` emit merge directives.
        let md_kinds: Vec<_> = out_a
            .nodes
            .iter()
            .filter(|n| n.kind() == "android-merge-directive")
            .map(|n| n.label())
            .collect();
        assert!(md_kinds.iter().any(|l| l.starts_with("application:")));
        assert!(md_kinds.iter().any(|l| l.starts_with("intent-filter:")));

        // Shared permission keeps both declaration kinds.
        let perm = out_a.nodes.iter().find(|n| n.kind() == "android-permission").unwrap();
        assert!(perm.semantic_json().contains("\"permission\""));
        assert!(perm.semantic_json().contains("\"uses-permission\""));
    }

    #[test]
    fn gradle_owner_hygiene_collection_callbacks_chains_and_closures() {
        let kts = r#"
android {
    namespace = "com.real.ns"
    namespace += ".extra"
    run {
        var namespace = "com.shadowed"
        namespace = "com.shadowed.two"
    }
    plugins.withId("optional.plugin") {
        namespace = "com.deferred"
    }
    sourceSets {
        configureEach {
            manifest.srcFile("shared.xml")
        }
        getByName("main") {
            if (true) {
                manifest.srcFile("config/cond.xml")
            }
        }
        getByName("escaped") {
            manifest.srcFile("\$projectDir/literal.xml")
        }
    }
    sourceSets.getByName("chained").manifest.srcFile("src/chained/AndroidManifest.xml")
    sourceSets.direct.manifest.srcFile("src/direct/AndroidManifest.xml")
}
"#;
        let g = intrinsic_gradle("app/build.gradle.kts", kts, ParserKind::GradleKts);
        let mf = g.facts.manifest.as_ref().unwrap();
        // Only `com.real.ns` and `+=` dynamic observation — NO shadowed `run` or `plugins.withId`!
        assert_eq!(mf.gradle_namespaces.len(), 2);
        assert_eq!(mf.gradle_namespaces[0].namespace.as_deref(), Some("com.real.ns"));
        assert!(mf.gradle_namespaces[1].is_dynamic_or_conditional);
        assert!(mf.gradle_namespaces[1].namespace.is_none());

        // `configureEach` has empty `source_set_name` (never fabricated "configureEach"!).
        assert!(mf.gradle_src_files.iter().any(|s| s.source_set_name.is_empty()));
        assert!(!mf.gradle_src_files.iter().any(|s| s.source_set_name == "configureEach"));
        // Chained and direct receiver forms captured!
        assert!(mf.gradle_src_files.iter().any(|s| s.source_set_name == "chained"));
        assert!(mf.gradle_src_files.iter().any(|s| s.source_set_name == "direct"));
        // Escaped `\$projectDir/literal.xml` NOT stripped as interpolation!
        let esc = mf.gradle_src_files.iter().find(|s| s.source_set_name == "escaped").unwrap();
        match &esc.target_literal {
            Some(crate::source::DeclaredLiteral::Relative(rel)) => {
                assert_eq!(rel.as_str(), "$projectDir/literal.xml");
            }
            other => panic!("expected unstripped escaped literal, got {other:?}"),
        }

        // Conditional literal suppresses conventional `main`, emits NO explicit reg, sets unresolved!
        let cond_xml = intrinsic_xml(
            "app/config/cond.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
                <application><activity android:name=".Cond" /></application>
            </manifest>"#,
        );
        let main_xml = intrinsic_xml(
            "app/src/main/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" />"#,
        );
        let helper_kts = intrinsic_gradle(
            "app/src/sub/helper.gradle.kts",
            r#"android { namespace = "com.phantom" }"#,
            ParserKind::GradleKts,
        );
        let sub_xml = intrinsic_xml(
            "app/src/sub/src/main/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" />"#,
        );
        let inv = RepoInventory {
            files: vec![DiscoveredFile {
                path: path("app/src/sub/helper.gradle.kts"),
                parser_kind: ParserKind::GradleKts,
                content_sha256: [0; 32],
                byte_len: 10,
            }],
            resolutions: Vec::new(),
            declared_resolutions: vec![make_resolved_src_file(
                "app/build.gradle.kts",
                "config/cond.xml",
                "app/config/cond.xml",
            )],
            room_schema_roots: Vec::new(),
            referenced_missing_paths: Vec::new(),
        };
        let out = resolve(
            [11; 32],
            &[
                (&g, mf),
                (&helper_kts, helper_kts.facts.manifest.as_ref().unwrap()),
                (&cond_xml, cond_xml.facts.manifest.as_ref().unwrap()),
                (&main_xml, main_xml.facts.manifest.as_ref().unwrap()),
                (&sub_xml, sub_xml.facts.manifest.as_ref().unwrap()),
            ],
            &inv,
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out.validate().unwrap();
        let mp = manifest_proj(&out);
        let cond_proj = mp.files.iter().find(|f| f.path.as_str() == "app/config/cond.xml").unwrap();
        assert!(cond_proj.registered_source_sets.is_empty());
        let main_proj = mp.files.iter().find(|f| f.path.as_str() == "app/src/main/AndroidManifest.xml").unwrap();
        assert!(main_proj.registered_source_sets.is_empty());
        assert!(main_proj.has_unresolved_source_set_config);
        // `helper.gradle.kts` MUST NOT become physical module owner of `app/src/sub/src/main/AndroidManifest.xml`.
        let sub_proj = mp.files.iter().find(|f| f.path.as_str() == "app/src/sub/src/main/AndroidManifest.xml").unwrap();
        assert_eq!(sub_proj.physical_module_dir.as_ref().map(|p| p.as_str()), Some("app"));
    }

    #[test]
    fn groovy_triple_single_quotes_comments_and_missing_owner_namespace() {
        let groovy = r#"
android {
    namespace 'com.example.a'
    sourceSets {
        custom {
            manifest.srcFile(/* comment */ '''src/custom/AndroidManifest.xml''')
        }
    }
}
"#;
        let ga = intrinsic_gradle("a/build.gradle", groovy, ParserKind::GradleGroovy);
        let gb = intrinsic_gradle("b/build.gradle", "android {\n    sourceSets {\n        debug {\n            manifest.srcFile '../a/src/custom/AndroidManifest.xml'\n        }\n    }\n}\n", ParserKind::GradleGroovy);
        let ga_mf = ga.facts.manifest.as_ref().unwrap();
        assert_eq!(ga_mf.gradle_src_files.len(), 1);
        match &ga_mf.gradle_src_files[0].target_literal {
            Some(crate::source::DeclaredLiteral::Relative(rel)) => {
                assert_eq!(rel.as_str(), "src/custom/AndroidManifest.xml");
            }
            other => panic!("expected clean triple-single-quoted literal, got {other:?}"),
        }

        let xml_shared = intrinsic_xml(
            "a/src/custom/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
                <application><activity android:name="com.example.Full" /></application>
            </manifest>"#,
        );
        let inv = RepoInventory {
            files: Vec::new(),
            resolutions: Vec::new(),
            declared_resolutions: vec![
                make_resolved_src_file("a/build.gradle", "src/custom/AndroidManifest.xml", "a/src/custom/AndroidManifest.xml"),
                make_resolved_src_file("b/build.gradle", "../a/src/custom/AndroidManifest.xml", "a/src/custom/AndroidManifest.xml"),
            ],
            room_schema_roots: Vec::new(),
            referenced_missing_paths: Vec::new(),
        };
        let out = resolve(
            [12; 32],
            &[
                (&ga, ga_mf),
                (&gb, gb.facts.manifest.as_ref().unwrap()),
                (&xml_shared, xml_shared.facts.manifest.as_ref().unwrap()),
            ],
            &inv,
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out.validate().unwrap();
        let mp = manifest_proj(&out);
        // Owner B has NO namespace observation -> MUST be AmbiguousMultiple, NOT ResolvedGradle!
        assert_eq!(mp.files[0].namespace.resolution, NamespaceResolution::AmbiguousMultiple);
        // Already-qualified FQCN still resolves even with ambiguous namespace!
        assert_eq!(mp.components[0].resolved_fqcn.as_deref(), Some("com.example.Full"));

        // Symbolic package name never produces fabricated `${applicationId}.Main` FQCN.
        let sym_xml = intrinsic_xml(
            "sym/src/main/AndroidManifest.xml",
            r#"<manifest package="${applicationId}" xmlns:android="http://schemas.android.com/apk/res/android">
                <application><activity android:name=".Main" /></application>
            </manifest>"#,
        );
        let out_sym = resolve(
            [13; 32],
            &[(&sym_xml, sym_xml.facts.manifest.as_ref().unwrap())],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out_sym.validate().unwrap();
        let sym_mp = manifest_proj(&out_sym);
        assert_eq!(sym_mp.files[0].namespace.resolution, NamespaceResolution::Unresolved);
        assert_eq!(sym_mp.components[0].resolved_fqcn, None);
    }

    #[test]
    fn deep_receiver_chains_terminate_without_recursion() {
        // Standalone chained expressions (NOT wrapped in `val x =` / `def x =`) so the
        // iterative receiver splitters actually execute on the deep chains, followed by
        // a valid `namespace` assignment proving traversal completes normally.
        let mut kt = String::from("android {\n    root");
        for _ in 0..1_000 {
            kt.push_str(".a()");
        }
        kt.push_str("\n    namespace = \"com.after.kt\"\n}\n");
        let g_kt = intrinsic_gradle("app/build.gradle.kts", &kt, ParserKind::GradleKts);
        let mf_kt = g_kt.facts.manifest.as_ref().unwrap();
        assert!(mf_kt.gradle_src_files.is_empty());
        assert_eq!(mf_kt.gradle_namespaces.len(), 1);
        assert_eq!(
            mf_kt.gradle_namespaces[0].namespace.as_deref(),
            Some("com.after.kt")
        );

        let mut gr = String::from("android {\n    root");
        for _ in 0..1_000 {
            gr.push_str(".a()");
        }
        gr.push_str("\n    namespace 'com.after.gr'\n}\n");
        let g_gr = intrinsic_gradle("app/build.gradle", &gr, ParserKind::GradleGroovy);
        let mf_gr = g_gr.facts.manifest.as_ref().unwrap();
        assert!(mf_gr.gradle_src_files.is_empty());
        assert_eq!(mf_gr.gradle_namespaces.len(), 1);
        assert_eq!(
            mf_gr.gradle_namespaces[0].namespace.as_deref(),
            Some("com.after.gr")
        );
    }

    #[test]
    fn graph_expansion_budget_is_per_file_covers_namespace_and_leaves_no_dangling_refs() {
        // 1. Oversized filter manifest WITH `package="${applicationId}"` must emit zero
        //    dangling `related_node_id` diagnostics referencing the rejected manifest node.
        let long_name = format!(".{}", "A".repeat(16 * 1024 - 1));
        let mut xml_doc = format!(
            "<manifest package=\"${{applicationId}}\" xmlns:android=\"http://schemas.android.com/apk/res/android\"><application><activity android:name=\"{long_name}\" android:exported=\"true\">"
        );
        for _ in 0..600 {
            xml_doc.push_str("<intent-filter/>");
        }
        xml_doc.push_str("</activity></application></manifest>");

        let f = intrinsic_xml("app/src/main/AndroidManifest.xml", &xml_doc);
        let out = resolve(
            [20; 32],
            &[(&f, f.facts.manifest.as_ref().unwrap())],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out.validate().unwrap();
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.message_key == "manifest_graph_expansion_limit_exceeded")
        );
        assert!(manifest_proj(&out).components.is_empty());
        assert!(
            out.nodes
                .iter()
                .all(|n| n.kind() != "android-intent-filter")
        );
        let node_ids: std::collections::BTreeSet<&str> =
            out.nodes.iter().map(|n| n.id().as_str()).collect();
        for diag in &out.diagnostics {
            if let Some(rel) = &diag.related_node_id {
                assert!(
                    node_ids.contains(rel.as_str()),
                    "dangling diagnostic related_node_id: {}",
                    rel.as_str()
                );
            }
        }

        // 2. Long 16 KiB ASCII package x 600 short relative activities exceeds 16 MiB via namespace multiplication.
        let long_pkg = format!("a.{}", "b".repeat(16 * 1024 - 4));
        let mut ns_xml = format!(
            "<manifest package=\"{long_pkg}\" xmlns:android=\"http://schemas.android.com/apk/res/android\"><application>"
        );
        for i in 0..600 {
            ns_xml.push_str(&format!("<activity android:name=\".A{i}\" />"));
        }
        ns_xml.push_str("</application></manifest>");
        let f_ns = intrinsic_xml("ns/src/main/AndroidManifest.xml", &ns_xml);
        let out_ns = resolve(
            [26; 32],
            &[(&f_ns, f_ns.facts.manifest.as_ref().unwrap())],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out_ns.validate().unwrap();
        assert!(
            out_ns
                .diagnostics
                .iter()
                .any(|d| d.message_key == "manifest_graph_expansion_limit_exceeded")
        );

        // 3. Two individually valid manifests (~11 MiB estimated each, > 16 MiB combined)
        //    MUST BOTH survive (per-file budget, not repo-wide!).
        let mid_name = format!(".{}", "M".repeat(4 * 1024));
        let mut m_doc = format!(
            "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\"><application><activity android:name=\"{mid_name}\">"
        );
        for _ in 0..300 {
            m_doc.push_str("<intent-filter/>");
        }
        m_doc.push_str("</activity></application></manifest>");
        let f1 = intrinsic_xml("m1/src/main/AndroidManifest.xml", &m_doc);
        let f2 = intrinsic_xml("m2/src/main/AndroidManifest.xml", &m_doc);
        let out_both = resolve(
            [27; 32],
            &[
                (&f1, f1.facts.manifest.as_ref().unwrap()),
                (&f2, f2.facts.manifest.as_ref().unwrap()),
            ],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out_both.validate().unwrap();
        assert_eq!(manifest_proj(&out_both).files.len(), 2);
        assert!(
            out_both
                .diagnostics
                .iter()
                .all(|d| d.message_key != "manifest_graph_expansion_limit_exceeded")
        );
    }

    #[test]
    fn explicit_module_script_wins_over_conventional_sibling() {
        let custom = intrinsic_gradle(
            "app/custom.gradle.kts",
            r#"android { namespace = "com.example.selected" }"#,
            ParserKind::GradleKts,
        );
        let sibling = intrinsic_gradle(
            "app/build.gradle.kts",
            r#"android { namespace = "com.example.ignored" }"#,
            ParserKind::GradleKts,
        );
        let manifest = intrinsic_xml(
            "app/src/main/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" />"#,
        );
        let mut gradle = GradleContextFacts::empty();
        let mod_id = ModuleId::new(&BuildId::root(), ":app");
        gradle.modules.insert(
            mod_id.clone(),
            GradleModuleContext {
                module_id: mod_id,
                build_id: BuildId::root(),
                gradle_path: ":app".to_string(),
                project_dir: Some(path("app")),
                build_script: Some(path("app/custom.gradle.kts")),
                applied_plugins: Vec::new(),
            },
        );
        let out = resolve(
            [21; 32],
            &[
                (&custom, custom.facts.manifest.as_ref().unwrap()),
                (&sibling, sibling.facts.manifest.as_ref().unwrap()),
                (&manifest, manifest.facts.manifest.as_ref().unwrap()),
            ],
            &RepoInventory::empty(),
            &gradle,
            &ResolutionOptions::v1_default(),
        );
        out.validate().unwrap();
        let fp = &manifest_proj(&out).files[0];
        assert_eq!(
            fp.namespace.resolution,
            NamespaceResolution::ResolvedGradle("com.example.selected".to_string())
        );
    }

    #[test]
    fn imported_conventional_registration_respects_dynamic_override() {
        let g = intrinsic_gradle(
            "app/build.gradle.kts",
            r#"android { sourceSets { getByName("main") { manifest.srcFile(dynPath()) } } }"#,
            ParserKind::GradleKts,
        );
        let main = intrinsic_xml(
            "app/src/main/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" />"#,
        );
        let mut gradle = GradleContextFacts::empty();
        gradle.source_set_registrations.insert(
            path("app/src/main/AndroidManifest.xml"),
            vec![crate::model::manifest::SourceSetRegistration {
                owner_build_file: path("app/build.gradle.kts"),
                owner_module_id: None,
                source_set_name: "main".to_string(),
                origin: SourceSetRegistrationOrigin::Conventional,
            }],
        );
        let out = resolve(
            [22; 32],
            &[
                (&g, g.facts.manifest.as_ref().unwrap()),
                (&main, main.facts.manifest.as_ref().unwrap()),
            ],
            &RepoInventory::empty(),
            &gradle,
            &ResolutionOptions::v1_default(),
        );
        out.validate().unwrap();
        let fp = &manifest_proj(&out).files[0];
        assert!(fp.registered_source_sets.is_empty());
        assert!(fp.has_unresolved_source_set_config);
    }

    #[test]
    fn empty_conditional_manifest_discoverable_and_isolated_from_other_owner() {
        let ga = intrinsic_gradle(
            "a/build.gradle.kts",
            r#"android { sourceSets { configureEach { manifest.srcFile("shared.xml") } } }"#,
            ParserKind::GradleKts,
        );
        let gb = intrinsic_gradle(
            "b/build.gradle.kts",
            r#"android { sourceSets { getByName("debug") { manifest.srcFile("../a/config/empty.xml") } } }"#,
            ParserKind::GradleKts,
        );
        let empty = intrinsic_xml("a/config/empty.xml", "<manifest/>");
        let inv = RepoInventory {
            files: Vec::new(),
            resolutions: Vec::new(),
            declared_resolutions: vec![make_resolved_src_file(
                "b/build.gradle.kts",
                "../a/config/empty.xml",
                "a/config/empty.xml",
            )],
            room_schema_roots: Vec::new(),
            referenced_missing_paths: Vec::new(),
        };
        let out = resolve(
            [23; 32],
            &[
                (&ga, ga.facts.manifest.as_ref().unwrap()),
                (&gb, gb.facts.manifest.as_ref().unwrap()),
                (&empty, empty.facts.manifest.as_ref().unwrap()),
            ],
            &inv,
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out.validate().unwrap();
        let fp = &manifest_proj(&out).files[0];
        assert_eq!(fp.path.as_str(), "a/config/empty.xml");
        // Registered exclusively by B -> A's `configureEach` must NOT contaminate it!
        assert!(!fp.has_unresolved_source_set_config);
        assert_eq!(fp.registered_source_sets.len(), 1);
        assert_eq!(fp.registered_source_sets[0].owner_build_file.as_str(), "b/build.gradle.kts");

        // Also verify named physical-owner `a/src/custom/AndroidManifest.xml` registered
        // exclusively by B does NOT inherit A's unresolved dynamic `custom` config.
        let ga_named = intrinsic_gradle(
            "a/build.gradle.kts",
            r#"android { sourceSets { getByName("custom") { manifest.srcFile(dynCustom()) } } }"#,
            ParserKind::GradleKts,
        );
        let gb_named = intrinsic_gradle(
            "b/build.gradle.kts",
            r#"android { sourceSets { getByName("debug") { manifest.srcFile("../a/src/custom/AndroidManifest.xml") } } }"#,
            ParserKind::GradleKts,
        );
        let named_xml = intrinsic_xml("a/src/custom/AndroidManifest.xml", "<manifest/>");
        let inv_named = RepoInventory {
            files: Vec::new(),
            resolutions: Vec::new(),
            declared_resolutions: vec![make_resolved_src_file(
                "b/build.gradle.kts",
                "../a/src/custom/AndroidManifest.xml",
                "a/src/custom/AndroidManifest.xml",
            )],
            room_schema_roots: Vec::new(),
            referenced_missing_paths: Vec::new(),
        };
        let out3 = resolve(
            [28; 32],
            &[
                (&ga_named, ga_named.facts.manifest.as_ref().unwrap()),
                (&gb_named, gb_named.facts.manifest.as_ref().unwrap()),
                (&named_xml, named_xml.facts.manifest.as_ref().unwrap()),
            ],
            &inv_named,
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out3.validate().unwrap();
        let fp3 = &manifest_proj(&out3).files[0];
        assert!(!fp3.has_unresolved_source_set_config);
        assert_eq!(fp3.registered_source_sets.len(), 1);
        assert_eq!(fp3.registered_source_sets[0].owner_build_file.as_str(), "b/build.gradle.kts");

        // Also verify an empty conditional manifest with zero registrations stays discoverable.
        let cond_empty = intrinsic_xml("a/config/cond_empty.xml", "<manifest/>");
        let out2 = resolve(
            [24; 32],
            &[(&cond_empty, cond_empty.facts.manifest.as_ref().unwrap())],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out2.validate().unwrap();
        assert_eq!(manifest_proj(&out2).files.len(), 1);
        assert_eq!(manifest_proj(&out2).files[0].path.as_str(), "a/config/cond_empty.xml");
    }

    #[test]
    fn local_variable_shadowing_and_unexecuted_functions_do_not_leak_namespace() {
        // Unexecuted function placed BEFORE local declaration so function exclusion is
        // verified independently of local shadowing!
        let kts = r#"
android {
    namespace = "com.real.first"
    fun unused() {
        namespace = "com.never.executed"
    }
    if (flag) {
        val namespace = "com.branch.local"
    } else {
        namespace = "com.branch.alt"
    }
    var namespace = "com.local.init"
    namespace = "com.local.assign"
    sourceSets {
        getByName("main") {
            val projectDir = "../another-module"
            manifest.srcFile("$projectDir/custom.xml")
        }
    }
}
"#;
        let g = intrinsic_gradle("app/build.gradle.kts", kts, ParserKind::GradleKts);
        let mf = g.facts.manifest.as_ref().unwrap();
        // Expect `com.real.first` (unconditional) + `com.branch.alt` (conditional from `else`,
        // proving `then`'s `val namespace` did NOT leak into sibling `else`!).
        assert_eq!(mf.gradle_namespaces.len(), 2);
        assert_eq!(mf.gradle_namespaces[0].namespace.as_deref(), Some("com.real.first"));
        assert!(!mf.gradle_namespaces[0].is_dynamic_or_conditional);
        assert_eq!(mf.gradle_namespaces[1].namespace.as_deref(), Some("com.branch.alt"));
        assert!(mf.gradle_namespaces[1].is_dynamic_or_conditional);

        // Shadowed `projectDir` MUST treat `$projectDir/custom.xml` as dynamic!
        assert_eq!(mf.gradle_src_files.len(), 1);
        assert!(mf.gradle_src_files[0].target_literal.is_none());
        assert!(mf.gradle_src_files[0].is_dynamic_or_conditional);
    }

    #[test]
    fn double_bom_rejected_and_multiple_escapes_preserved() {
        let double_bom = "\u{FEFF}\u{FEFF}<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><manifest/>";
        let out = extract_xml("app/src/main/AndroidManifest.xml", double_bom);
        assert_eq!(out.parse_status, ParseStatus::Error);
        assert_eq!(out.diagnostics[0].reason_code, ReasonCode::SourceDecodeError);
        assert_eq!(out.diagnostics[0].message_key, "manifest_multiple_bom");

        let kts = r#"
android {
    sourceSets {
        getByName("main") {
            manifest.srcFile("\"dir\"/manifest.xml")
        }
    }
}
"#;
        let g = intrinsic_gradle("app/build.gradle.kts", kts, ParserKind::GradleKts);
        let mf = g.facts.manifest.as_ref().unwrap();
        match &mf.gradle_src_files[0].target_literal {
            Some(crate::source::DeclaredLiteral::Relative(rel)) => {
                assert_eq!(rel.as_str(), "\"dir\"/manifest.xml");
            }
            other => panic!("expected both escaped quotes preserved, got {other:?}"),
        }
    }

    #[test]
    fn placeholder_diagnostics_cover_permission_flags_and_merger_attr_refs() {
        let xml_doc = intrinsic_xml(
            "app/src/main/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
                xmlns:tools="http://schemas.android.com/tools">
                <uses-permission android:name="android.permission.BLUETOOTH_SCAN" android:usesPermissionFlags="${permFlags}" />
                <application tools:replace="${replaceAttr}" />
            </manifest>"#,
        );
        let out = resolve(
            [25; 32],
            &[(&xml_doc, xml_doc.facts.manifest.as_ref().unwrap())],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out.validate().unwrap();
        let fields: Vec<&str> = out
            .diagnostics
            .iter()
            .filter(|d| d.reason_code == ReasonCode::PlaceholderUnresolved)
            .filter_map(|d| match d.params.get("field") {
                Some(crate::provenance::DiagnosticValue::String(s)) => Some(s.as_str()),
                _ => None,
            })
            .collect();
        assert!(fields.contains(&"uses_permission_flags"));
        assert!(fields.contains(&"merger_attr_ref"));
    }

    #[test]
    fn empty_authorities_and_repeated_placeholders_are_deduplicated() {
        // 1. 200 empty semicolon-delimited provider authorities -> exactly 1 warning.
        let auths = format!("a.auth;{}b.auth", ";".repeat(200));
        let xml_auth = format!(
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
                <application>
                    <provider android:name=".P" android:authorities="{auths}" android:exported="false" />
                </application>
            </manifest>"#
        );
        let out_xml = extract_xml("app/src/main/AndroidManifest.xml", &xml_auth);
        assert_eq!(
            out_xml.facts.components[0].authorities,
            vec!["a.auth", "b.auth"]
        );
        assert_eq!(
            out_xml
                .diagnostics
                .iter()
                .filter(|d| d.message_key == "manifest_empty_authority_entry")
                .count(),
            1
        );

        // 2. Repeated placeholder-bearing relative groups and child directives -> 1 diagnostic each.
        let mut xml_ph = String::from(
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
                xmlns:tools="http://schemas.android.com/tools">
                <application>
                    <activity android:name=".A" android:exported="true">
                        <intent-filter>
                            <action android:name="android.intent.action.VIEW" />"#,
        );
        for _ in 0..200 {
            xml_ph.push_str(r#"<uri-relative-filter-group android:allow="${flag}" />"#);
        }
        xml_ph.push_str("</intent-filter>");
        for _ in 0..200 {
            xml_ph.push_str(r#"<meta-data android:name="${cd}" tools:node="remove" />"#);
        }
        xml_ph.push_str("</activity></application></manifest>");

        let f = intrinsic_xml("app/src/main/AndroidManifest.xml", &xml_ph);
        let out = resolve(
            [29; 32],
            &[(&f, f.facts.manifest.as_ref().unwrap())],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out.validate().unwrap();
        let rfg_diags = out
            .diagnostics
            .iter()
            .filter(|d| {
                d.reason_code == ReasonCode::PlaceholderUnresolved
                    && d.params.get("field")
                        == Some(&crate::provenance::DiagnosticValue::String(
                            "relative_filter_group".to_string(),
                        ))
            })
            .count();
        let cd_diags = out
            .diagnostics
            .iter()
            .filter(|d| {
                d.reason_code == ReasonCode::PlaceholderUnresolved
                    && d.params.get("field")
                        == Some(&crate::provenance::DiagnosticValue::String(
                            "child_directive_name".to_string(),
                        ))
            })
            .count();
        assert_eq!(rfg_diags, 1);
        assert_eq!(cd_diags, 1);
        // All underlying facts remain intact.
        assert_eq!(
            manifest_proj(&out).components[0].component.intent_filters[0]
                .relative_filter_groups
                .len(),
            200
        );
        assert_eq!(
            manifest_proj(&out).components[0].component.child_directives.len(),
            200
        );
    }

    #[test]
    fn locally_bound_source_set_receiver_does_not_fabricate_registration() {
        let kts = r#"
android {
    sourceSets {
        val selected = getByName("main")
        selected.manifest.srcFile("config/main.xml")
    }
}
"#;
        let g = intrinsic_gradle("app/build.gradle.kts", kts, ParserKind::GradleKts);
        let mf = g.facts.manifest.as_ref().unwrap();
        assert!(!mf.gradle_src_files.iter().any(|s| s.source_set_name == "selected"));
        assert!(mf.gradle_src_files.is_empty());

        let gr = r#"
android {
    sourceSets {
        def selected = getByName('main')
        selected.manifest.srcFile 'config/main.xml'
    }
}
"#;
        let g_gr = intrinsic_gradle("app/build.gradle", gr, ParserKind::GradleGroovy);
        let mf_gr = g_gr.facts.manifest.as_ref().unwrap();
        assert!(!mf_gr.gradle_src_files.iter().any(|s| s.source_set_name == "selected"));
        assert!(mf_gr.gradle_src_files.is_empty());

        // Destructured Kotlin local receiver (`val (selected, other) = ...`) must NOT fabricate `selected`.
        let kts_destruct = r#"
android {
    sourceSets {
        val (selected, other) = getByName("main") to getByName("debug")
        selected.manifest.srcFile("config/main.xml")
        other.manifest.srcFile("config/debug.xml")
    }
}
"#;
        let g_d = intrinsic_gradle("app/build.gradle.kts", kts_destruct, ParserKind::GradleKts);
        let mf_d = g_d.facts.manifest.as_ref().unwrap();
        assert!(mf_d.gradle_src_files.is_empty());

        // Destructured Groovy local receiver (`def (selected, other) = [...]`) must NOT fabricate `selected`.
        let gr_destruct = r#"
android {
    sourceSets {
        def (selected, other) = [getByName('main'), getByName('debug')]
        selected.manifest.srcFile 'config/main.xml'
        other.manifest.srcFile 'config/debug.xml'
    }
}
"#;
        let g_gd = intrinsic_gradle("app/build.gradle", gr_destruct, ParserKind::GradleGroovy);
        let mf_gd = g_gd.facts.manifest.as_ref().unwrap();
        assert!(mf_gd.gradle_src_files.is_empty());

        // Wide AST inside a long `SourceSet` name context (zero String cloning across frames!).
        let long_ss = "s".repeat(16 * 1024);
        let mut wide = format!("android {{\n    sourceSets {{\n        getByName(\"{long_ss}\") {{\n");
        for i in 0..500 {
            wide.push_str(&format!("            val v{i} = {i}\n"));
        }
        wide.push_str("            consume(");
        for i in 0..500 {
            if i > 0 {
                wide.push_str(", ");
            }
            wide.push_str(&format!("{i}"));
        }
        wide.push_str(")\n            manifest.srcFile(\"config/wide.xml\")\n        }\n    }\n}\n");
        let g_w = intrinsic_gradle("app/build.gradle.kts", &wide, ParserKind::GradleKts);
        let mf_w = g_w.facts.manifest.as_ref().unwrap();
        assert_eq!(mf_w.gradle_src_files.len(), 1);
        assert_eq!(mf_w.gradle_src_files[0].source_set_name.len(), 16 * 1024);

        // Repeated `manifest.srcFile("x.xml")` inside a 64 KiB source-set name PLUS a
        // recoverable syntax error MUST hit the Phase A observation budget, return empty
        // facts, and produce UNIQUE `DiagnosticId`s alongside `dispatch.rs` syntax diagnostics!
        let huge_ss = "z".repeat(64 * 1024);
        let mut amp = format!("android {{\n    sourceSets {{\n        create(\"{huge_ss}\") {{\n");
        for _ in 0..80 {
            amp.push_str("            manifest.srcFile(\"x.xml\")\n");
        }
        amp.push_str("        }\n    }\n}\nval broken = (\n");
        let g_amp = intrinsic_gradle("app/build.gradle.kts", &amp, ParserKind::GradleKts);
        assert_eq!(g_amp.parse_status, ParseStatus::Error);
        assert!(
            g_amp
                .file_diagnostics
                .iter()
                .any(|d| d.message_key == "manifest_gradle_expansion_limit_exceeded")
        );
        assert!(
            g_amp.file_diagnostics.iter().any(|d| matches!(
                d.message_key.as_str(),
                "syntax_error_node" | "syntax_missing_node"
            )),
            "expected recoverable syntax diagnostic alongside expansion error: {:?}",
            g_amp.file_diagnostics
        );
        assert!(g_amp.facts.manifest.as_ref().unwrap().gradle_src_files.is_empty());
        let diag_ids: std::collections::BTreeSet<&str> = g_amp
            .file_diagnostics
            .iter()
            .map(|d| d.id.as_str())
            .collect();
        assert_eq!(
            diag_ids.len(),
            g_amp.file_diagnostics.len(),
            "duplicate DiagnosticId in file_diagnostics: {:?}",
            g_amp.file_diagnostics
        );
    }

    #[test]
    fn rejects_duplicate_expanded_attributes_and_malformed_xml_without_quoting() {
        let dup = r#"<manifest xmlns:a="http://schemas.android.com/apk/res/android"
            xmlns:b="http://schemas.android.com/apk/res/android">
            <application><activity a:name=".One" b:name=".Two" /></application>
        </manifest>"#;
        let out = extract_xml("app/src/main/AndroidManifest.xml", dup);
        assert_eq!(out.parse_status, ParseStatus::Error);
        assert_eq!(out.diagnostics[0].message_key, "manifest_duplicate_attribute");

        let malformed = r#"<manifest><application><activity android:name="TOP_SECRET_VALUE"></manifest>"#;
        let out_bad = extract_xml("app/src/main/AndroidManifest.xml", malformed);
        assert_eq!(out_bad.parse_status, ParseStatus::Error);
        let serialized = serde_json::to_string(&out_bad.diagnostics).unwrap();
        assert!(!serialized.contains("TOP_SECRET_VALUE"));
    }

    #[test]
    fn excludes_metadata_value_and_captures_merger_directives() {
        let xml_doc = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
            xmlns:tools="http://schemas.android.com/tools">
            <uses-permission android:name="com.example.AD_ID" tools:node="remove" />
            <permission android:name="com.example.CUSTOM" android:protectionLevel="signature" />
            <application android:name="${applicationClass}" tools:replace="name">
                <meta-data android:name="api_key" android:value="SUPER_SECRET_KEY_12345" />
                <meta-data android:name="toggle" android:value="ANOTHER_SECRET_999" tools:replace="android:value" />
                <property android:name="android.adservices.AD_SERVICES_CONFIG" tools:node="remove" />
                <provider
                    android:name="androidx.startup.InitializationProvider"
                    android:authorities="${applicationId}.startup; ; ${applicationId}.extra"
                    android:exported="false"
                    android:grantUriPermissions="true"
                    android:readPermission="com.example.READ"
                    android:writePermission="com.example.WRITE"
                    tools:node="merge">
                    <meta-data android:name="lib.Initializer" android:value="PROVIDER_SECRET" tools:node="remove" />
                </provider>
            </application>
        </manifest>"#;
        let out = extract_xml("app/src/main/AndroidManifest.xml", xml_doc);
        let facts_json = serde_json::to_string(&out.facts).unwrap();
        assert!(!facts_json.contains("SUPER_SECRET_KEY_12345"));
        assert!(!facts_json.contains("ANOTHER_SECRET_999"));
        assert!(!facts_json.contains("PROVIDER_SECRET"));

        let app = out.facts.application.as_ref().unwrap();
        assert_eq!(app.merger.replace.len(), 1);
        assert_eq!(app.merger.replace[0].raw, "name");
        assert!(app.merger.replace[0].namespace_uri.is_none());
        // Only the two merger-directive children (toggle + property), not plain `api_key`.
        assert_eq!(app.child_directives.len(), 2);

        assert_eq!(out.facts.components.len(), 1);
        let prov = &out.facts.components[0];
        assert_eq!(prov.component_kind, ManifestComponentKind::Provider);
        assert_eq!(prov.merger.node, MergerNodeAction::Merge);
        assert_eq!(prov.authorities, vec!["${applicationId}.startup", "${applicationId}.extra"]);
        assert_eq!(prov.grant_uri_permissions, BooleanDeclaration::Literal { value: true });
        assert_eq!(prov.child_directives.len(), 1);
        assert_eq!(prov.child_directives[0].merger.node, MergerNodeAction::Remove);
        // Empty `; ;` authority segment emits a warning.
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.message_key == "manifest_empty_authority_entry")
        );
    }

    #[test]
    fn preserves_data_pairing_relative_filter_groups_and_launcher_only() {
        let xml_a = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
            <application>
                <activity android:name=".DeepLink" android:exported="true">
                    <intent-filter android:autoVerify="true">
                        <action android:name="android.intent.action.VIEW" />
                        <category android:name="android.intent.category.DEFAULT" />
                        <data android:scheme="https" android:host="a.example" android:port="443" />
                        <data android:scheme="https" android:host="b.example" android:port="8443" />
                        <uri-relative-filter-group android:allow="true">
                            <data android:pathPrefix="/first" />
                            <data android:pathPrefix="/second" />
                        </uri-relative-filter-group>
                        <uri-relative-filter-group android:allow="false">
                            <data android:pathPrefix="/blocked" />
                        </uri-relative-filter-group>
                    </intent-filter>
                </activity>
                <activity android:name=".LauncherOnly" android:exported="true">
                    <intent-filter>
                        <action android:name="android.intent.action.MAIN" />
                        <category android:name="android.intent.category.LAUNCHER" />
                    </intent-filter>
                </activity>
                <activity android:name=".MixedLauncher" android:exported="true">
                    <intent-filter>
                        <action android:name="android.intent.action.MAIN" />
                        <category android:name="android.intent.category.LAUNCHER" />
                        <data android:scheme="https" />
                    </intent-filter>
                </activity>
            </application>
        </manifest>"#;
        let xml_swapped = xml_a
            .replace("android:port=\"443\"", "android:port=\"TMP\"")
            .replace("android:port=\"8443\"", "android:port=\"443\"")
            .replace("android:port=\"TMP\"", "android:port=\"8443\"");

        let out_a = extract_xml("app/src/main/AndroidManifest.xml", xml_a);
        let out_b = extract_xml("app/src/main/AndroidManifest.xml", &xml_swapped);
        assert_eq!(out_a.parse_status, ParseStatus::Ok);
        assert_ne!(out_a.facts.components[0].intent_filters, out_b.facts.components[0].intent_filters);

        let rfgs = &out_a.facts.components[0].intent_filters[0].relative_filter_groups;
        assert_eq!(rfgs.len(), 2);
        assert_eq!(rfgs[0].allow, BooleanDeclaration::Literal { value: true });
        assert_eq!(rfgs[0].data[0].path_prefix.as_deref(), Some("/first"));
        assert_eq!(rfgs[0].data[1].path_prefix.as_deref(), Some("/second"));
        assert_eq!(rfgs[1].allow, BooleanDeclaration::Literal { value: false });

        assert!(!is_launcher_only(&out_a.facts.components[0].intent_filters));
        assert!(is_launcher_only(&out_a.facts.components[1].intent_filters));
        assert!(!is_launcher_only(&out_a.facts.components[2].intent_filters));

        // Verify `interpret_exported` for removed parent directive.
        assert_eq!(
            interpret_exported(
                &BooleanDeclaration::Literal { value: true },
                ManifestComponentKind::Activity,
                1,
                &MergerNodeAction::Absent,
                Some(ParentRemovalDirective::RemoveAll),
            ),
            ExportedState::RemovedByMerger
        );
    }

    #[test]
    fn benchmark_shared_and_main_source_set_attribution() {
        let build_kts = r#"
android {
    namespace = "com.example.app"
    sourceSets {
        getByName("mocked") {
            manifest.srcFile("$projectDir/src/benchmarkShared/AndroidManifest.xml")
        }
        getByName("benchmark") {
            manifest.srcFile("$projectDir/src/benchmarkShared/AndroidManifest.xml")
            manifest.srcFile("src/main/AndroidManifest.xml")
        }
    }
}
"#;
        let g = intrinsic_gradle("app/build.gradle.kts", build_kts, ParserKind::GradleKts);
        let shared = intrinsic_xml(
            "app/src/benchmarkShared/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
                <application><activity android:name=".BenchActivity" android:exported="true" /></application>
            </manifest>"#,
        );
        let main = intrinsic_xml(
            "app/src/main/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
                <application><activity android:name=".MainActivity" android:exported="true" /></application>
            </manifest>"#,
        );

        let inv = RepoInventory {
            files: vec![DiscoveredFile {
                path: path("app/build.gradle.kts"),
                parser_kind: ParserKind::GradleKts,
                content_sha256: [0; 32],
                byte_len: 10,
            }],
            resolutions: Vec::new(),
            declared_resolutions: vec![
                make_resolved_src_file(
                    "app/build.gradle.kts",
                    "src/benchmarkShared/AndroidManifest.xml",
                    "app/src/benchmarkShared/AndroidManifest.xml",
                ),
                make_resolved_src_file(
                    "app/build.gradle.kts",
                    "src/main/AndroidManifest.xml",
                    "app/src/main/AndroidManifest.xml",
                ),
            ],
            room_schema_roots: Vec::new(),
            referenced_missing_paths: Vec::new(),
        };

        let mut gradle = GradleContextFacts::empty();
        let mod_id = ModuleId::new(&BuildId::root(), ":app");
        gradle.modules.insert(
            mod_id.clone(),
            GradleModuleContext {
                module_id: mod_id.clone(),
                build_id: BuildId::root(),
                gradle_path: ":app".to_string(),
                project_dir: Some(path("app")),
                build_script: Some(path("app/build.gradle.kts")),
                applied_plugins: Vec::new(),
            },
        );

        let facts = vec![
            (&g, g.facts.manifest.as_ref().unwrap()),
            (&shared, shared.facts.manifest.as_ref().unwrap()),
            (&main, main.facts.manifest.as_ref().unwrap()),
        ];
        let out = resolve([1; 32], &facts, &inv, &gradle, &ResolutionOptions::v1_default());
        out.validate().expect("valid DomainOutput");

        let mp = manifest_proj(&out);
        let shared_proj = mp
            .files
            .iter()
            .find(|f| f.path.as_str() == "app/src/benchmarkShared/AndroidManifest.xml")
            .unwrap();
        let shared_ss: Vec<(&str, SourceSetRegistrationOrigin)> = shared_proj
            .registered_source_sets
            .iter()
            .map(|r| (r.source_set_name.as_str(), r.origin))
            .collect();
        assert_eq!(
            shared_ss,
            vec![
                ("benchmark", SourceSetRegistrationOrigin::ManifestSrcFile),
                ("mocked", SourceSetRegistrationOrigin::ManifestSrcFile),
            ]
        );
        assert_eq!(
            shared_proj.namespace.resolution,
            NamespaceResolution::ResolvedGradle("com.example.app".to_string())
        );

        let main_proj = mp
            .files
            .iter()
            .find(|f| f.path.as_str() == "app/src/main/AndroidManifest.xml")
            .unwrap();
        let main_ss: Vec<(&str, SourceSetRegistrationOrigin)> = main_proj
            .registered_source_sets
            .iter()
            .map(|r| (r.source_set_name.as_str(), r.origin))
            .collect();
        assert_eq!(
            main_ss,
            vec![
                ("benchmark", SourceSetRegistrationOrigin::ManifestSrcFile),
                ("main", SourceSetRegistrationOrigin::Conventional),
            ]
        );
    }

    #[test]
    fn kmp_namespace_groovy_dsl_and_dynamic_invalidation() {
        let kmp_kts = r#"
kotlin {
    android {
        namespace = "net.example.feature.notify"
    }
}
"#;
        let g_kmp = intrinsic_gradle("feature/build.gradle.kts", kmp_kts, ParserKind::GradleKts);
        let mf_kmp = g_kmp.facts.manifest.as_ref().unwrap();
        assert_eq!(mf_kmp.gradle_namespaces.len(), 1);
        assert_eq!(
            mf_kmp.gradle_namespaces[0].namespace.as_deref(),
            Some("net.example.feature.notify")
        );
        assert!(!mf_kmp.gradle_namespaces[0].is_dynamic_or_conditional);

        let groovy = r#"
android {
    namespace 'com.example.legacy'
    sourceSets {
        custom {
            manifest.srcFile 'src/custom/AndroidManifest.xml'
        }
    }
}
"#;
        let g_groovy = intrinsic_gradle("legacy/build.gradle", groovy, ParserKind::GradleGroovy);
        let mf_groovy = g_groovy.facts.manifest.as_ref().unwrap();
        assert_eq!(mf_groovy.gradle_namespaces.len(), 1);
        assert_eq!(
            mf_groovy.gradle_namespaces[0].namespace.as_deref(),
            Some("com.example.legacy")
        );
        assert_eq!(mf_groovy.gradle_src_files.len(), 1);
        assert_eq!(mf_groovy.gradle_src_files[0].source_set_name, "custom");

        // Dynamic namespace assignment after literal invalidates unique resolution (no legacy fallback!).
        let dyn_kts = r#"
android {
    namespace = "com.example.good"
    namespace = computeNs()
}
"#;
        let g_dyn = intrinsic_gradle("dyn/build.gradle.kts", dyn_kts, ParserKind::GradleKts);
        let xml_dyn = intrinsic_xml(
            "dyn/src/main/AndroidManifest.xml",
            r#"<manifest package="com.example.manifestpkg" xmlns:android="http://schemas.android.com/apk/res/android" />"#,
        );
        let out = resolve(
            [2; 32],
            &[
                (&g_dyn, g_dyn.facts.manifest.as_ref().unwrap()),
                (&xml_dyn, xml_dyn.facts.manifest.as_ref().unwrap()),
            ],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out.validate().unwrap();
        let f = &manifest_proj(&out).files[0];
        assert_eq!(f.namespace.resolution, NamespaceResolution::AmbiguousMultiple);
        assert!(f.namespace.resolution.resolved_value().is_none());
    }

    #[test]
    fn activity_alias_matching_and_placeholder_isolation() {
        let app_a = intrinsic_xml(
            "appA/src/main/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
                xmlns:tools="http://schemas.android.com/tools">
                <uses-permission android:name="${applicationId}.ACCESS_SECRETS" />
                <application>
                    <activity android:name="MainActivity" android:exported="true" />
                    <activity-alias android:name=".LauncherAlias" android:targetActivity=".MainActivity" android:exported="true" />
                    <activity-alias android:name=".RemovedAlias" android:targetActivity=".MainActivity" tools:node="remove" />
                    <activity android:name=".Dup" />
                    <activity android:name="Dup" />
                    <activity-alias android:name=".DupAlias" android:targetActivity=".Dup" />
                    <activity-alias android:name=".ForwardAlias" android:targetActivity=".Later" />
                    <activity android:name=".Later" />
                </application>
            </manifest>"#,
        );
        let app_b = intrinsic_xml(
            "appB/src/main/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
                <uses-permission android:name="${applicationId}.ACCESS_SECRETS" />
                <uses-permission android:name="${applicationid}.ACCESS_SECRETS" />
            </manifest>"#,
        );

        let out = resolve(
            [3; 32],
            &[
                (&app_a, app_a.facts.manifest.as_ref().unwrap()),
                (&app_b, app_b.facts.manifest.as_ref().unwrap()),
            ],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out.validate().unwrap();

        // Exactly one alias edge: `.LauncherAlias` -> `MainActivity` (namespace_independent, Derived).
        let alias_edges: Vec<_> = out.edges.iter().filter(|e| e.kind() == "aliases-activity").collect();
        assert_eq!(alias_edges.len(), 1);
        let mf_a = ManifestFileId::try_new("appA/src/main/AndroidManifest.xml").unwrap();
        let expected_from = ManifestComponentId::new(&mf_a, "activity_alias", ".LauncherAlias", 0);
        let expected_to = ManifestComponentId::new(&mf_a, "activity", "MainActivity", 0);
        assert_eq!(alias_edges[0].from_id().as_str(), expected_from.as_str());
        assert_eq!(alias_edges[0].to_id().as_str(), expected_to.as_str());
        assert_eq!(alias_edges[0].knowledge(), Knowledge::Derived);

        // Two apps declaring `${applicationId}.ACCESS_SECRETS` + case-sensitive `${applicationid}` => 3 distinct Unresolved PermissionId nodes.
        let perm_nodes: Vec<_> = out
            .nodes
            .iter()
            .filter(|n| n.id().as_str().starts_with(PermissionId::PREFIX))
            .collect();
        assert_eq!(perm_nodes.len(), 3);
        for pn in &perm_nodes {
            assert_eq!(pn.knowledge(), Knowledge::Unresolved);
            assert_eq!(pn.reason_code(), Some(ReasonCode::PlaceholderUnresolved));
        }

        // Verify deduplicated PLACEHOLDER_UNRESOLVED diagnostics (1 per `(manifest, field)`).
        assert_eq!(
            out.diagnostics
                .iter()
                .filter(|d| d.reason_code == ReasonCode::PlaceholderUnresolved)
                .count(),
            2
        );
    }

    #[test]
    fn placeholder_precedence_and_legacy_namespace_alias_is_heuristic() {
        assert_eq!(
            xml::classify_boolean(Some("${exportedFlag}")),
            BooleanDeclaration::Placeholder {
                raw: "${exportedFlag}".to_string()
            }
        );
        assert_eq!(
            xml::classify_boolean(Some("@bool/is_exported")),
            BooleanDeclaration::Resource {
                raw: "@bool/is_exported".to_string()
            }
        );
        assert_eq!(
            xml::classify_string(Some("@string/${key}")),
            StringAttribute::Placeholder {
                raw: "@string/${key}".to_string()
            }
        );
        assert_eq!(xml::classify_string(Some("")), StringAttribute::Empty);

        let xml_legacy = intrinsic_xml(
            "legacy/src/main/AndroidManifest.xml",
            r#"<manifest package="com.example.old" xmlns:android="http://schemas.android.com/apk/res/android">
                <application>
                    <activity android:name="com.example.old.Main" android:exported="true" />
                    <activity-alias android:name=".MainAlias" android:targetActivity=".Main" android:exported="true" />
                </application>
            </manifest>"#,
        );
        let out = resolve(
            [4; 32],
            &[(&xml_legacy, xml_legacy.facts.manifest.as_ref().unwrap())],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out.validate().unwrap();
        let alias_edges: Vec<_> = out.edges.iter().filter(|e| e.kind() == "aliases-activity").collect();
        assert_eq!(alias_edges.len(), 1);
        assert_eq!(alias_edges[0].knowledge(), Knowledge::Heuristic);
        assert_eq!(
            alias_edges[0].reason_code(),
            Some(ReasonCode::VariantApplicabilityUnknown)
        );
        let _ = (EXTRACTOR_VERSION, compute_facts_hash);
    }

    #[test]
    fn dynamic_manifest_src_file_suppresses_conventional_and_flags_unresolved() {
        let build_kts = r#"
android {
    sourceSets {
        getByName("main") {
            manifest.srcFile(dynamicManifestPath())
        }
    }
}
"#;
        let g = intrinsic_gradle("app/build.gradle.kts", build_kts, ParserKind::GradleKts);
        let main = intrinsic_xml(
            "app/src/main/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" />"#,
        );
        let out = resolve(
            [5; 32],
            &[
                (&g, g.facts.manifest.as_ref().unwrap()),
                (&main, main.facts.manifest.as_ref().unwrap()),
            ],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out.validate().unwrap();
        let proj = &manifest_proj(&out).files[0];
        assert!(proj.registered_source_sets.is_empty());
        assert!(proj.has_unresolved_source_set_config);
    }

    #[test]
    fn application_remove_sets_parent_directive_and_blocks_alias() {
        let xml_doc = intrinsic_xml(
            "app/src/main/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
                xmlns:tools="http://schemas.android.com/tools">
                <application tools:node="remove">
                    <activity android:name=".Main" android:exported="true" />
                    <activity-alias android:name=".Alias" android:targetActivity=".Main" android:exported="true" />
                </application>
            </manifest>"#,
        );
        let out = resolve(
            [6; 32],
            &[(&xml_doc, xml_doc.facts.manifest.as_ref().unwrap())],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &ResolutionOptions::v1_default(),
        );
        out.validate().unwrap();
        for c in &manifest_proj(&out).components {
            assert_eq!(c.component.parent_directive, Some(ParentRemovalDirective::Remove));
        }
        assert!(out.edges.iter().all(|e| e.kind() != "aliases-activity"));
    }

    #[test]
    fn manifest_placeholders_substitute_configured_and_keep_unknown_unresolved() {
        let xml_doc = intrinsic_xml(
            "app/src/main/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
                <application>
                    <provider
                        android:name="androidx.core.content.FileProvider"
                        android:authorities="${applicationId}.provider;${otherId}.extra"
                        android:exported="false" />
                </application>
            </manifest>"#,
        );
        let mut opts = ResolutionOptions::v1_default();
        opts.manifest
            .placeholders
            .insert("applicationId".to_string(), "com.example.app".to_string());
        let out = resolve(
            [7; 32],
            &[(&xml_doc, xml_doc.facts.manifest.as_ref().unwrap())],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &opts,
        );
        out.validate().unwrap();
        let prov = &manifest_proj(&out).components[0].component;
        assert_eq!(
            prov.authorities,
            vec!["${otherId}.extra", "com.example.app.provider"]
        );
        let unresolved_count = out
            .diagnostics
            .iter()
            .filter(|d| d.message_key == "manifest_placeholder_unresolved")
            .count();
        assert_eq!(unresolved_count, 1, "expected only unknown ${{otherId}} to warn");
    }

    #[test]
    fn slice4_manifest_placeholder_reclassify_split_dedup_and_gradle_chains() {
        let mut opts = ResolutionOptions::v1_default();
        opts.manifest
            .placeholders
            .insert("authList".to_string(), "a.auth; b.auth ; a.auth;".to_string());
        opts.manifest
            .placeholders
            .insert("emptyPerm".to_string(), "".to_string());
        let xml = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:tools="http://schemas.android.com/tools" package="com.example">
  <application android:permission="${emptyPerm}" tools:selector="com.${unknownSel}">
    <provider android:name=".P" android:authorities="${authList}" android:exported="false" />
  </application>
</manifest>"#;
        let xml_doc = extract_intrinsic(
            SourceFile {
                path: &RepoPath::new_non_empty("app/src/main/AndroidManifest.xml").unwrap(),
                bytes: xml.as_bytes(),
            },
            ParserKind::Xml,
        )
        .unwrap();
        let out = resolve(
            [8; 32],
            &[(&xml_doc, xml_doc.facts.manifest.as_ref().unwrap())],
            &RepoInventory::empty(),
            &GradleContextFacts::empty(),
            &opts,
        );
        let mf = &manifest_proj(&out).files[0];
        let prov = &manifest_proj(&out).components[0].component;
        assert_eq!(
            prov.authorities,
            vec!["a.auth", "b.auth"],
            "substituted authorities must re-split, trim, drop empties, sort, and dedup"
        );
        assert_eq!(
            mf.application.as_ref().unwrap().permission,
            crate::model::manifest::StringAttribute::Empty
        );

        let kts = r#"android {
  sourceSets.main.manifest.srcFile("src/alt/AndroidManifest.xml")
  sourceSets.getByName("debug").manifest.srcFile("src/dbg/AndroidManifest.xml")
}"#;
        let kts_doc = extract_intrinsic(
            SourceFile {
                path: &RepoPath::new_non_empty("app/build.gradle.kts").unwrap(),
                bytes: kts.as_bytes(),
            },
            ParserKind::GradleKts,
        )
        .unwrap();
        let srcs = &kts_doc.facts.manifest.as_ref().unwrap().gradle_src_files;
        assert!(
            srcs.iter().any(|s| s.source_set_name == "main"),
            "expected chained sourceSets.main.manifest: {srcs:?}"
        );
        assert!(
            srcs.iter().any(|s| s.source_set_name == "debug"),
            "expected chained sourceSets.getByName(\"debug\").manifest: {srcs:?}"
        );

        let agp_cfg = r#"
extensions.configure<TestExtension> {
  namespace = "com.example.bench"
  sourceSets.getByName("main").manifest.srcFile("src/bench/AndroidManifest.xml")
}
extensions.configure<OtherExtension> {
  namespace = "com.example.ignored"
}
configure<com.android.build.api.dsl.LibraryExtension> {
  testNamespace = "com.example.lib.test"
}
extensions.configure<CommonExtension<*, *, *, *, *, *>> {
  sourceSets.debug.manifest.srcFile("src/dbg/AndroidManifest.xml")
}
extensions.configure(TestExtension::class.java) {
  sourceSets.release.manifest.srcFile("src/rel/AndroidManifest.xml")
}
"#;
        let cfg_doc = extract_intrinsic(
            SourceFile {
                path: &RepoPath::new_non_empty("bench/build.gradle.kts").unwrap(),
                bytes: agp_cfg.as_bytes(),
            },
            ParserKind::GradleKts,
        )
        .unwrap();
        let cfg_mf = cfg_doc.facts.manifest.as_ref().unwrap();
        let ns_vals: Vec<_> = cfg_mf
            .gradle_namespaces
            .iter()
            .filter_map(|n| n.namespace.as_deref())
            .collect();
        assert_eq!(ns_vals, vec!["com.example.bench", "com.example.lib.test"]);
        let src_sets: Vec<_> = cfg_mf
            .gradle_src_files
            .iter()
            .map(|s| s.source_set_name.as_str())
            .collect();
        assert!(
            src_sets.contains(&"main")
                && src_sets.contains(&"debug")
                && src_sets.contains(&"release"),
            "expected sourceSets from all AGP configure forms: {src_sets:?}"
        );
    }
}
