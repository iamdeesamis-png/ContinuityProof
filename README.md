# ContinuityProof — Repo 20

ContinuityProof is a Python standard-library-only, offline verifier for the complete local evidence chain on Penguin. It reads repository manifests, evidence JSON, the RT message board JSONL chain and LIVE_LOG.md; it writes only its own report, offline bundle and redacted audit under this repository.

## Inventory and count

The exact requested list found on Penguin contains **20 repositories**, not 19: 12 source repositories (GateProof, TransportProof, ApkProof, CommsProof, IdentityProof, SignProof, DependencyProof, BuildProof, ReleaseGateProof, ArtifactBindingProof, AttestationProof, TransparencyProof), followed by RoundTable, PluginProof, PolicyProof, AuthorityProof, ExecutionProof, BoundaryProof, TrustAnchorProof and WitnessProof. This is the upstream inventory for Repo20. With ContinuityProof itself, the workspace contains at least 21 project repositories.

## Verification layers

1. **Manifest integrity:** every manifest entry is checked against exact file bytes; missing, malformed, duplicate, escaping and drifted paths are reported with expected/actual digests.
2. **Evidence digest graph:** RoundTable's 12 source-manifest references are checked; PluginProof binds RoundTable envelope/decision; PolicyProof binds RoundTable and PluginProof; AuthorityProof binds those plus PolicyProof; ExecutionProof and BoundaryProof bind their upstream decisions/evidence; TrustAnchorProof verdicts are checked against its four upstream decisions; WitnessProof binds the exact five upstream live-decision file digests and their verdicts.
3. **Board continuity:** verifies board.jsonl from genesis (zero hash) through every sequence to head, detecting gaps, duplicate IDs, previous-hash forks, event hash mismatch and backdated events. It compares status.json and board.md with the chain.
4. **LIVE_LOG consistency:** requires repository checkpoints and board item IDs, checks timestamped records for chronology, and records a snapshot digest. LIVE_LOG.md is plain text and is not cryptographically chained into board.jsonl; this limitation is explicit.
5. **Decision continuity:** validates the downstream decision graph and rejects any downstream ALLOW/MODIFY elevation above a more restrictive upstream decision.
6. **Temporal continuity:** checks ordered evidence timestamps, future dates and staleness (24-hour default).
7. **Offline report bundle:** exports a content-digested ContinuityBundle/1 with integrity, decision, temporal and live-verdict dimensions kept separate.

## Current result

- Repository manifests: 20/20 PASS; 438 files checked.
- Cross-repository digest links: 54/54 PASS.
- Decision graph: 24 edges, no verdict elevation.
- Evidence timestamp chain: 12 timestamped evidence stages, ordered and fresh.
- Board JSONL: genesis-to-head chain validates (200 entries); status.json and board.md match, and Repo20 is SOLVED.
- LIVE_LOG chronology: BLOCK — line 155 is timestamped 2026-12-16T00:39:47-0600 after line 153's 2026-12-16T00:45:00-0600 entry, a 5m13s backstep. The log is preserved unchanged. Repo20's board item ID is now present in LIVE_LOG.
- Live decisions remain BLOCK across the release/governance chain. This is distinct from integrity continuity.

## CLI

    python3 -m continuityproof evaluate-live
    python3 -m continuityproof verify-bundle
    python3 -m continuityproof verify-audit

evaluate-live writes examples/live-continuity-report.json, an audit receipt and examples/offline-continuity-bundle.json. Exit code 0 means integrity PASS; 2 means integrity BLOCK. It never executes a release or changes upstream evidence.

## Scope and limits

No external services, network, installation, phone access, execution capability, release authority, real keys or credentials are used. Manifest hashes do not authenticate authorship. Filesystem timestamps are not trusted time. Digest references not represented in discoverable schemas remain opaque/NOT VERIFIED. The live log has no cryptographic inclusion in the board chain. A local hash chain is tamper-evident, not immutable against complete rewrite.
