# ContinuityProof security boundary

- Python standard library only; no network, socket, HTTP, subprocess, dynamic import, eval or exec.
- Reads exactly 20 named upstream repositories and the local RT board; writes only ContinuityProof report/bundle/audit outputs.
- Manifest verifier resolves paths and rejects traversal outside each repository, missing files, duplicate entries, malformed rows and byte-level drift.
- Board verifier independently recomputes every event hash from genesis, checks contiguous sequence, previous-hash linkage, duplicate POST item IDs and monotonic event timestamps.
- LIVE_LOG is checked semantically and chronologically but is not part of board.jsonl's hash chain; this cannot establish non-repudiation.
- Evidence references are checked only where the upstream formats expose explicit digest fields. Opaque references are not assumed valid.
- Verdict order is BLOCK / NOT_VERIFIED (most restrictive), MODIFY, ALLOW. A downstream verdict cannot be less restrictive than any required upstream verdict.
- Missing repositories, manifests, evidence, invalid digests, board gaps/forks, backdating, staleness or verdict elevation fail closed.
- No execution, release, installation, network, phone, external publication, commit or push capability is created.
- Audit redacts secret-like fields and chains entries with SHA-256. It is local and can be rewritten by a privileged local actor.
