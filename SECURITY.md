# Security Policy

## Scope & Threat Model

`android-graph` is an offline, read-only static analyzer:

- **No network calls and no Gradle/JVM execution:** Source files are parsed locally with native parsers (`tree-sitter`, `roxmltree`, `toml`, `sqlparser`).
- **Filesystem boundaries:** Unix file access runs through `SafeFsReader` using `openat`/`O_NOFOLLOW` with a `64 MiB` per-file read limit. Standalone CLI indexing allows contained in-repo symlinks; `projections-emit --projections-stdin` forbids all symlink traversal.
- **MCP bounds:** The stdio MCP server is read-only, uses `serde(deny_unknown_fields)` on all tool inputs, caps inbound lines at `256 KiB` and `tools/call` responses at `32,768 B`, and omits host filesystem paths from `graph_status` and error summaries.
- **`projections --trust` boundary:** The `projections` pack executes `android-graph projections-emit` from `PATH`. Review installed `.projections/` definitions and `PATH` resolution before passing `--trust` to upstream `githubnext/projections`.
- **Privacy hygiene:** `android-manifest` omits `<meta-data android:value>` and raw XML excerpts.

## Reporting a Vulnerability

Do not open public issues for suspected security vulnerabilities (such as path traversal, symlink escapes, parser panics/DoS on hostile repositories, or unexpected command execution).

Once published on GitHub, report vulnerabilities privately through **GitHub Security Advisories** on the repository. Include the version/commit, minimal reproduction fixture, and expected vs. observed behavior.
