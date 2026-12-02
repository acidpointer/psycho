# Architecture review with deslop-please

Use this workflow when a change affects module responsibilities, dependencies,
interfaces, or source layout, or when the user requests an architecture audit.
This is a static review. Keep the behavioral acceptance test and validation
gates from `AGENTS.md`.

## Run the linter

Use the host executable. The commands below were verified with v0.2.0. For
setup, use `cargo install deslop-please --version 0.2.0 --locked` or get a
matching host binary from the [official release](https://github.com/deterministic-machines/deslop-please/releases/tag/v0.2.0).
Use `deslop-please --version` and `deslop-please --help` to check the installed
CLI. The scan uses Tree-sitter and can run without the game toolchain. If the
tool is unavailable, report the skipped scan and continue the applicable
repository checks.

Run from the repository root so the model includes workspace dependencies.
Pass one positional crate or fully qualified module to focus the findings. Drop
it for a workspace audit or when changes span crates.

```bash
deslop-please atom --lang rust --target i686-pc-windows-gnu
deslop-please atom::input --lang rust --target i686-pc-windows-gnu
deslop-please --target i686-pc-windows-gnu
```

- Pass `--target i686-pc-windows-gnu` whenever scanning Psycho Rust. The
  linter defaults to the host configuration, so a Linux scan without this
  flag can miss Windows code.
- A run covers one Rust target and feature configuration. Use `-F` or
  `--features` with comma- or space-separated feature names. Use
  `crate/feature` to qualify a feature. `--all-features` and
  `--no-default-features` support other configurations. Run the configurations
  relevant to the change separately and keep custom `RUSTFLAGS` or
  `CARGO_ENCODED_RUSTFLAGS` consistent across comparisons.
- With no `--lang`, the linter scans every supported project it discovers.
  Filter with `rust`, `typescript` (`ts`, `js`, `javascript`), `go`, or
  `python` (`py`). Repeat `--lang` or pass comma-separated names to select
  several. Confirm discovery if an expected project or module is missing.
  HLSL is outside the tool's language coverage.
- Text output shows locations, notes, and diagrams of reported dependencies.
  Use `--json` for programmatic comparison or `--sarif` for SARIF 2.1.0 review
  tooling. These formats are mutually exclusive. Exit status `0` means no
  reported findings in a scan, `1` means findings, and `2` means a command or
  analysis error.

## Review and fix findings

Capture the scan before editing and rerun with the same version, scope, and
configuration. JSON provides stable `lint` and `key` pairs for matching
findings. Read the messages, notes, and implicated code too. The same key can
survive when a finding grows. Use the before scan to identify regressions and
leave pre-existing findings outside the requested scope alone.

| Finding | What to verify and fix |
|---|---|
| `module-cycle` | Trace the module dependency loop. Establish which layer owns each responsibility and give the dependencies a consistent direction. |
| `tangle` | Trace mutually dependent items, including cycles within a module. Identify the state or operation that ties them together and restore a clear owner and caller. |
| `field-leak` | Read all the callers that know the representation. Group their operations into a narrow interface that owns the invariant. |
| `shallow-module` | Read what callers actually need and which details they coordinate. Move that work behind a cohesive interface and keep implementation details private. |
| `wide-directory` | Group related source files under real subsystem boundaries. |
| `long-file` | Separate independent responsibilities where the code has a clear boundary. |

Use the diagnostics to locate relationships, then prove them from the source
and the owning Psycho contract. For a proposed structural fix, show the user
before and after diagrams of the relevant dependency arrows, state ownership,
or call surface. Avoid re-exports, trivial accessors, and file moves that only
silence the report. Verify the same scan and run the required behavioral checks
for any resulting code changes. Report the scan scope, target, features, and
any remaining in-scope findings or analyzer limitations.

## Baseline existing debt

For a noisy scope, `--update-allow` can save an existing-debt snapshot before
edits. Keep ad hoc snapshots outside the checkout. Reuse the same scope, target,
and features when reading the snapshot.

```bash
baseline=$(mktemp /tmp/psycho-deslop.XXXXXX)
deslop-please atom --lang rust --target i686-pc-windows-gnu --update-allow "$baseline"
deslop-please atom --lang rust --target i686-pc-windows-gnu --allow "$baseline"
```

The first command overwrites the file and returns success once it is written.
The second suppresses existing entries and still reports findings outside the
baseline. An entry can also cover a smaller cycle or tangle. Inspect unfiltered
output when checking whether an existing finding worsened. Use a matching
scope when interpreting the count of resolved entries.

If a shared `.deslop-please.allow` is adopted, use `--allow .deslop-please.allow`
explicitly. When maintaining it, generate a candidate from the same full
configuration into a temporary file and review the diff. Remove entries for
verified fixes and confirm any additions come from pre-existing debt.
`--update-allow` cannot be combined with `--allow`, `--json`, or `--sarif`.

[Upstream workflow](https://github.com/deterministic-machines/deslop-please/blob/v0.2.0/README.md)
and [CLI source](https://github.com/deterministic-machines/deslop-please/blob/v0.2.0/src/main.rs).
