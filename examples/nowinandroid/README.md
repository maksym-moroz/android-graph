# `android/nowinandroid` Examples

End-to-end sample outputs produced by `android-graph` and upstream [`githubnext/projections`](https://github.com/githubnext/projections) (`v0.13.0`) against the public [`android/nowinandroid`](https://github.com/android/nowinandroid) repository:

- **Snapshot commit:** `2982e63cb691ad49cd009aab43dc206fee6699c2` (`392` files)
- **PR #2142 diff:** `a49ed253d75e..9398ea77d9ee`

> **Why no committed `.html` files?** Interactive `projections --html` bundles are `3.1–3.9 MiB` each (~`26 MiB` total) and GitHub does not render `.html` in the repository browser. This folder keeps only compact text, PNG, and animated APNG captures that render natively on GitHub. Run any command below with `--html <file>` to generate interactive pages locally.

---

## Reproduce Locally

```sh
git clone https://github.com/android/nowinandroid.git
cd nowinandroid
git checkout 2982e63cb691ad49cd009aab43dc206fee6699c2

# 1. Index and inspect via the CLI
android-graph index --repo .
android-graph query --repo . status
android-graph query --repo . blast-radius :core:model
android-graph query --repo . di NewsRepository
android-graph query --repo . manifest --view intent-filters
android-graph query --repo . room-diff --from-version 13 --to-version 14

# 2. Install the Projections Android Pack (use exploration mode for Gradle
#    because nowinandroid uses build-logic convention plugins)
mkdir -p .projections/android-gradle-modules-exploration
cp /path/to/android-graph/projections-pack/android-gradle-modules/projection.exploration.json \
  .projections/android-gradle-modules-exploration/projection.json
cp -R /path/to/android-graph/projections-pack/android-room-schema .projections/
cp -R /path/to/android-graph/projections-pack/android-manifest .projections/
cp -R /path/to/android-graph/projections-pack/android-di-discovery .projections/

# 3. Render snapshots (add --html <out>.html for interactive local viewing)
projections show -p android-gradle-modules-exploration --trust --no-cache
projections show -p android-room-schema --trust --no-cache
projections show -p android-manifest --trust --no-cache
projections show -p android-di-discovery --trust --no-cache

# 4. Compare real PR #2142 commits
projections compare a49ed253d75e..9398ea77d9ee \
  -p android-di-discovery --definition-revision working-tree --trust --no-cache
```

Note: `projections compare` keeps `--png` and `--apng` mutually exclusive. Save `--output <diff>.json` once and invoke `projections show --from <diff>.json` separately for `--png` and `--apng`.

---

## CLI Outputs (`2982e63cb691`)

Sanitized output from the commands above (`<cache>/graph.db` and `<repo>/nowinandroid` replace local temp paths):

### `android-graph index`

```text
Index: published (gen=1 digest=2cbb0cedaa50 elapsed=417ms)
DB path: <cache>/graph.db
Files: total=392 reparsed=392 removed=0
Versions: extractor=5 resolver=5 query_semantics=3
Domains recomputed: gradle, room, manifest, di

DOMAIN	NODES	EDGES
gradle	263	341
room	533	169
manifest	48	6
di	396	362
Unresolved diagnostics: 238
```

### `android-graph query status`

```text
Status: ok
DB path: <cache>/graph.db
Canonical root: <repo>/nowinandroid
Snapshot: db_instance=8a311a4426ad5b51efbf50b748ecbdd1 gen=1 digest=2cbb0cedaa50
Versions: extractor=5 resolver=5 query_semantics=3
Project: nowinandroid
Git: commit=2982e63cb691ad49cd009aab43dc206fee6699c2 dirty=true
Freshness: Unknown (check=stored_files_bounded reason=unverified_quick_check_no_divergence_observed)
Stored files: 392

Knowledge breakdown:
  - declared: 838
  - derived: 187
  - unresolved: 215

Top unresolved reasons:
  - UNSUPPORTED_EXPRESSION: 214
  - CONVENTION_PLUGIN_PARTIAL: 24
```

### `android-graph query blast-radius :core:model`

```text
Blast radius (truth_boundary=static_declarations_only)
Snapshot: gen=1 digest=2cbb0cedaa50
Freshness: Unknown (check=stored_files_bounded reason=unverified_quick_check_no_divergence_observed)
Distinct affected modules: 22
Summary buckets: compile_abi=22 runtime=22
Channels: owner_compile=22 owner_runtime=22 export_compile=9 export_runtime=22
Unresolved cone: on_blast_cone=99 candidate_incoming=0 unattributed_global=18
  - UNSUPPORTED_EXPRESSION: 117
Completeness: analysis=partial search=complete delivery=complete
Limitations:
  - UNRESOLVED_INCOMING_TARGETS: 18
  - UNSUPPORTED_EXPRESSION: 117
```

### `android-graph query di NewsRepository`

```text
DI lookup: outcome=unique matches=1 possible=0 blockers=0 excluded_tests=1
Freshness: Unknown (check=stored_files_bounded reason=unverified_quick_check_no_divergence_observed)
Coverage: kotlin_bindings=supported java_bindings=unsupported java_consumers=unsupported_known_gaps koin_delegated=unsupported koin_compose=unsupported koin_locators=partial single_of_deps=partial variant_selection=declaration_only
Completeness: analysis=partial search=complete delivery=complete
Limitations:
  - EXCLUDED_TEST_BINDINGS: 1

REG_ID	FAMILY	KIND	TYPE	QUALIFIER	PURPOSE	SOURCE_SET	KNOWLEDGE	LOCATION
di.registration:.../DataModule%2F0/bindsNewsResourceRepository%28OfflineFirstNewsRepository%29/0	dagger	alias	NewsRepository	absent	Production	main	derived	core/data/src/main/kotlin/com/google/samples/apps/nowinandroid/core/data/di/DataModule.kt:47:5
```

### `android-graph query manifest --view intent-filters`

```text
Manifest entrypoints (source view): 4 item(s)
Freshness: Unknown (check=stored_files_bounded reason=unverified_quick_check_no_divergence_observed)
Completeness: analysis=complete search=complete delivery=complete

.MainActivity                ordinal=0  actions=[android.intent.action.MAIN]            categories=[LAUNCHER]                 data=0  app/src/main/AndroidManifest.xml:43:9
.MainActivity                ordinal=1  actions=[android.intent.action.VIEW]            categories=[BROWSABLE, DEFAULT]       data=2  app/src/main/AndroidManifest.xml:43:9
NiaCatalogActivity           ordinal=0  actions=[android.intent.action.MAIN]            categories=[LAUNCHER]                 data=0  app-nia-catalog/src/main/AndroidManifest.xml:26:9
.services.SyncNotificationsService ordinal=0 actions=[com.google.firebase.MESSAGING_EVENT] categories=[]                   data=0  sync/work/src/prod/AndroidManifest.xml:20:9
```

### `android-graph query room-diff --from-version 13 --to-version 14`

```text
Room schema diff: mode=comparison
Freshness: Unknown (check=stored_files_bounded reason=unverified_quick_check_no_divergence_observed)
History: room.history:core%2Fdatabase%2Fschemas/com.google.samples.apps.nowinandroid.core.database.NiaDatabase
Database: com.google.samples.apps.nowinandroid.core.database.NiaDatabase
Export root: core/database/schemas
Comparison: v13 -> v14 (downgrade=false potential_data_loss=false coverage_incomplete=false)

CODE	SEVERITY	OBJECT	TABLE	SPEC
identity_hash_changed	Info	database:identity_hash	-	false
room_master_table_query_changed	Info	database:setup_queries:room_master_table	-	false
table_added	Info	table:recentSearchQueries	recentSearchQueries	false

Interpreted findings:
  - room_master_table_query_changed (Info): database:setup_queries:room_master_table
  - table_added (Info): table:recentSearchQueries
```

---

## Snapshot Visualizations (`projections show`)

### Gradle Module DAG (`android-gradle-modules-exploration`)

36 modules, 123 relationships (`graph/v0`). Uses exploration mode because `nowinandroid` relies on `build-logic` convention plugins (`CONVENTION_PLUGIN_PARTIAL`).

![nowinandroid Gradle module DAG](../../docs/images/nowinandroid-gradle-modules.png)

### Room Schema (`android-room-schema`)

`NiaDatabase`: 38 entities, 45 relationships (`database/v0`), covering all 6 exported tables, PK/IX constraints, and FK edges.

![nowinandroid Room schema](../../docs/images/nowinandroid-room-schema.png)

### Manifest Entrypoints (`android-manifest`)

49 entities, 24 relationships (`graph/v0`) across 26 source `AndroidManifest.xml` files.

![nowinandroid Manifest entrypoints](./images/manifest.png)

### DI Discovery (`android-di-discovery`)

Unified Hilt/Dagger discovery graph (`graph/v0`).

![nowinandroid DI discovery graph](./images/di-discovery.png)

---

## PR #2142 Diffs (`a49ed253d75e..9398ea77d9ee`)

### DI Discovery Diff — Animated & Static

7 changes in 1 step (`7` modified, `739` unchanged items hidden): `ForYouViewModel` shifts from `managed_view_model` to `assisted_target`, along with its 6 injected request nodes (`SavedStateHandle`, `AnalyticsHelper`, `UserDataRepository`, `UserNewsResourceRepository`, `SyncManager`, `GetFollowableTopicsUseCase`).

![PR 2142 DI diff animated](./images/pr2142-di-diff.apng)

Static frame:

![PR 2142 DI diff static](../../docs/images/nowinandroid-pr2142-di-diff.png)

```text
Android DI discovery graph (projection android-di-discovery)
Comparing commit a49ed253d75e with commit 9398ea77d9ee.
7 changes in 1 step: 7 modified.

Step 1 of 1 (restructure)
  Modified entity SavedStateHandle [di.request:.../ForYouViewModel.kt/.../direct:androidx.lifecycle.SavedStateHandle:absent/0]
  Modified entity AnalyticsHelper [di.request:.../ForYouViewModel.kt/.../direct:com.google.samples.apps.nowinandroid.core.analytics.AnalyticsHelper:absent/0]
  Modified entity UserDataRepository [di.request:.../ForYouViewModel.kt/.../direct:com.google.samples.apps.nowinandroid.core.data.repository.UserDataRepository:absent/0]
  Modified entity UserNewsResourceRepository [di.request:.../ForYouViewModel.kt/.../direct:com.google.samples.apps.nowinandroid.core.data.repository.UserNewsResourceRepository:absent/0]
  Modified entity SyncManager [di.request:.../ForYouViewModel.kt/.../direct:com.google.samples.apps.nowinandroid.core.data.util.SyncManager:absent/0]
  Modified entity GetFollowableTopicsUseCase [di.request:.../ForYouViewModel.kt/.../direct:com.google.samples.apps.nowinandroid.core.domain.GetFollowableTopicsUseCase:absent/0]
  Modified entity com.google.samples.apps.nowinandroid.feature.foryou.impl.ForYouViewModel [gradle.decl:.../ForYouViewModel.kt/...]
```

### Gradle Module Diff

1 change in 1 step: `1` added edge (`:app` → `implementation` → `:core:notifications`).

![PR 2142 Gradle diff](./images/pr2142-gradle-diff.png)

```text
Android Gradle module declarations (exploration) (projection android-gradle-modules-exploration)
Comparing commit a49ed253d75e with commit 9398ea77d9ee.
1 change in 1 step: 1 added.

Step 1 of 1 (restructure)
  Added relationship :app implementation :core:notifications
```

### Manifest Diff

No manifest declaration changes between `a49ed253d75e` and `9398ea77d9ee`.

![PR 2142 Manifest diff](./images/pr2142-manifest-diff.png)

```text
Android source manifests (projection android-manifest)
Comparing commit a49ed253d75e with commit 9398ea77d9ee.
Comparator: .projections/android-manifest/comparator.yaml.

No manifest declaration changes. Both revisions present the same items.
```

---

## See Also

- [`docs/ANDROID_SETUP.md`](../../docs/ANDROID_SETUP.md) — How to configure your own Android repository for `android-graph`.
- [`projections-pack/README.md`](../../projections-pack/README.md) — All 6 projection definitions, strict vs. exploration rules, and CI policy gates.
