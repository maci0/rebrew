# Requests for comments (RFC)

RFCs propose technical decisions. On acceptance, record the decision in the
RFC or link to the [ADR](../adr/README.md) that records it.

## Convention

- Records live in `docs/rfc/` as `NNN-short-title.md`, numbered in the order
  they were written.
- Every RFC opens with `# RFC-NNN: Title`, then `- **Status**:` and
  `- **Date**:` lines. Status values: `Open for comment`, `Accepted` (with the decision recorded in the RFC), `Accepted as ADR NNN`,
  `Declined` (with the reason).

| #   | RFC | Status |
| --- | --- | ------ |
| 001 | [Supervised subprocesses for tenant parsers](001-supervised-tenant-parsers.md) | Accepted as ADR-036 (2026-11-30). Stages (a), (b), (d), and part of (c) shipped. |
