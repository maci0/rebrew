# Rebrew documentation

[Espresso cartoon](../promo/espresso.svg) · [Promotional videos](../promo/README.md) · [Logos and icons](../assets/README.md)

[Getting started](GETTING_STARTED.md): first byte match. [Project setup](ONBOARDING.md): manual
setup and first-run errors. [Workflow](WORKFLOW.md): daily matching, multiple targets, and CI.

## Commands and project configuration

- [CLI reference](CLI.md) · commands, flags, examples, and exit codes
- [CLI migration](CLI_MIGRATION.md) · routes renamed in the October 2026 reorganization
- [Configuration](CONFIG.md) · `rebrew-project.toml` and environment variables
- [Toolchains](TOOLCHAIN.md) · compiler profiles, image builds, and execution backends
- [Compile actions](COMPILE_ACTIONS.md) · running unshare compiles through a build launcher
- [SDK media](SDK_MEDIA.md) · provenance and checksums for DirectX and Platform SDK media
- [Xtensa](XTENSA.md) · ELF, XCC linking, and disassembly

## Matching, libraries, and binary layout

- [Match types](MATCH_TYPES.md) · byte verdicts, relocation masking, and proof results
- [Compiler code generation](codegen/README.md) · per-compiler instruction patterns and C idioms
- [MSVC 6 matching patterns](CODEGEN_PATTERNS.md) · C89, SEH, and byte-matching examples
- [GA mutations](GA_MUTATIONS.md) and [flag sweep tiers](FLAG_SWEEP_TIERS.md) · search operators and compiler option sets
- [FLIRT signatures](FLIRT_SIGNATURES.md) · obtain and generate signatures to identify library code
- [reccmp adaptations](RECCMP_ADAPTATIONS.md) · assembly comparison, vtables, and float constants
- [OMF object notes](OMF_NOTES.md) · 16-bit Microsoft and 32-bit Watcom object formats
- [Post-link layout](POSTLINK.md) · layout packages and normalization against a reference binary

## Metadata, coverage, and integrations

- [Metadata ownership](METADATA.md) · stores, precedence, provenance, and writers
- [Metadata formats](METADATA_FORMAT.md) · function and data TOML schemas
- [Source annotations](ANNOTATIONS.md) · address anchors, bindings, and lint diagnostics
- [Coverage documents](COVERAGE_DOCUMENT.md) and [dashboard API](dashboard-api.yaml) · live `rebrew coverage serve`, portable snapshots, and HTTP contract
- [Ghidra and BinSync](BINSYNC_INTEGRATION.md) · field exchange, state repositories, and structural operations
- [Name normalization](NAME_NORMALIZATION.md) · symbol names from Ghidra and rizin
- [Python API](PYTHON_API.md) · library imports, registries, errors, and service clients
- [Ecosystem](ECOSYSTEM.md) and [architecture diagrams](architecture.drawio) · Rebrew, Resembl, and third-party interfaces

## Contributing

- [Contributor setup](../CONTRIBUTING.md) · prerequisites, tests, and releasing
- [Contributor guides](contributing/README.md) · code and test conventions, CLI commands, CI, composition, and documentation
- [Architecture](ARCHITECTURE.md) and [principles](PRINCIPLES.md) · module map, data flow, and invariants
- [Security policy](../SECURITY.md) and [threat model](THREAT_MODEL.md) ([review log](THREAT_MODEL_REVIEWS.md))

## Decisions, evidence, and history

- [Architecture decisions](adr/README.md), [product requirements](prd/README.md), and [requests for comments](rfc/README.md)
- [Performance log](PERFORMANCE.md) · measurements and retained optimizations, with [studies and raw data](performance/README.md)
- [Research](research/README.md) · roadmap, campaign findings, and compiler inventory
- [Changelog](../CHANGELOG.md) · release history
