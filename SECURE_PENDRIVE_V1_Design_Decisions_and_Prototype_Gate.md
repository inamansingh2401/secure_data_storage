# Secure Pendrive V1 — Design Decisions and Prototype Gate

**Status:** Proposed decisions for owner and security review, 1 November 2026. These recommendations do not revise the supplied requirements baseline until accepted. They are sufficient to plan a prototype, not to claim production security.

## Decision record

| ID | Proposed decision | Reason and consequence |
| --- | --- | --- |
| D1 | Treat the three-failure, 24-hour lockout as an application policy. Never claim that it limits offline guesses against copied storage. | A USB holder can copy encrypted bytes and test passwords independently of the app. Full-state rollback also defeats a local counter or clock. Argon2id and password strength carry the offline defense. |
| D2 | Treat three recovery-key regenerations as a limit enforced by the current app state. Count three regenerations *after* initial key creation. | This defines the ambiguous count. Old snapshots can still accept old recovery keys, so regeneration does not revoke historical copies. |
| D3 | Permit recovery-key-only unlock of the MEK, but require both the current password and recovery key for host replacement and lost-drive restore as specified. **Owner decision, 1 January 2027:** the recovery key alone may reset a forgotten password. | The recovery key is already an independent MEK envelope. Requiring both credentials in selected workflows is an app rule, not a property of the ciphertext. Because the recovery key can now set a new password, its holder can also complete those two-credential workflows on the current vault. |
| D4 | For trusted-host auto-unlock, protect a random host unlock key under the registered Windows user's local credential protection. Bind its MEK envelope to the container ID and registered host identity. Use a fresh challenge-response before releasing the key to the session. | Host authentication alone cannot decrypt the MEK. This supplies a concrete third unlock path, while acknowledging that malware in the user's context may invoke or steal it. Exact Windows API, key algorithm, IPC, and service ownership require review. |
| D5 | Define host replacement as revocation in the *current committed container state*. Do not promise revocation of copied snapshots or a MEK previously obtained by the old host. | Rewrapping the same MEK leaves historical copies usable. Stronger revocation would need MEK/FEK rotation and still cannot erase old snapshots. |
| D6 | Use a regular visible outer filesystem with application-managed encrypted records for the first prototype. | It supports safer inspection and testing. The container's existence and approximate size may be visible; the protected file tree and metadata remain encrypted. Raw partition support is deferred. |
| D7 | Use a fresh random FEK for every new file version. Derive a separate chunk key from that FEK and the immutable chunk identity; use AES-256-GCM with a fixed nonce only when the derivation guarantees a unique key per chunk. | This avoids a mutable global nonce counter across USB removal and retries. The exact HKDF inputs, salt, encoding, and limits must be specified and reviewed before coding. No two different plaintexts may ever be encrypted under the same key/nonce pair. |
| D8 | Make version records immutable and publish edits through one authenticated commit manifest. Preserve the preceding committed manifest until the new manifest and referenced chunks are durable. | This gives an explicit crash-recovery rule. The byte layout, filesystem durability assumptions, and commit marker still need design and fault-injection testing. |
| D9 | Keep the original container ID when restoring a complete backup to a replacement USB. Register the replacement physical device only after the restored encrypted state verifies. | Existing chunk identities and authentication remain valid without re-encryption. The app must reject accidental coexistence of two writable copies and disclose that older backups can roll state backward. |
| D10 | Require password re-entry for every export request and bind approval to a specified file set and destination for one short-lived operation. | A general session-wide export authorization would weaken the stated confirmation requirement. |
| D11 | Require credentials for the app's uninstall and factory-reset workflows, while describing OS-level software removal and old backups as outside those guarantees. | A local administrator can remove software independently; cryptographic erasure cannot delete unknown copies. |
| D12 | Use no external editor or document converter in the first storage prototype. Add preview formats one at a time after documenting their plaintext and cache behavior. | This keeps the initial security boundary testable. It does not remove the later preview requirement. |

## Parameters to freeze before implementation

1. **Password:** UTF-8 encoding and one explicit normalization rule; Argon2id version, per-envelope random salt, memory/time/parallelism calibrated to supported Windows hardware; minimum accepted parameters on read. The 10–16 character upper limit should be reconsidered because it prevents longer passphrases.
2. **Recovery display:** 256 random bits, exact alphabet and grouping, checksum, and unambiguous decode rules. A checksum catches transcription mistakes but adds no secrecy.
3. **Envelopes:** AEAD algorithm, nonce allocation, associated-data byte encoding, KDF domain labels, and envelope length bounds. Each role needs a different domain. Bind container ID, format version, role, and generation.
4. **Chunks:** Exact HKDF construction, chunk identity encoding, AES-GCM nonce, maximum chunk count and size, whole-file manifest structure, and truncation/reordering rejection.
5. **Metadata:** Authenticated index format, encryption granularity, commit pointer, corruption response, and migration/version rules.
6. **Windows host:** Supported Windows versions; CNG/DPAPI mechanism, service account, IPC caller authentication, user binding, and behavior when the user profile or service is unavailable.

## Prototype slice and pass criteria

**Slice A — offline storage engine:** create a container, import and read arbitrary files, change password without re-encrypting file data, unlock with recovery key, regenerate recovery key, create immutable edited versions, and reject tampered chunks/metadata. Use an ordinary folder as the simulated USB so tests can inject interrupted writes. No GUI or trusted-host unlock yet.

**Pass criteria:** byte-for-byte round trips; bounded memory on large files; distinct chunk keys across identities and retries; correct rejection of wrong credentials, modified/truncated/reordered chunks, and wrong-container envelopes; last committed version survives every tested interruption point. Test state rollback to demonstrate the documented limitation.

**Slice B — Windows integration:** only after Slice A passes and the host protocol is reviewed, add USB arrival/removal, local credential protection, service IPC, auto-unlock, and lock-on-removal tests.

**Gate:** Obtain review of D1–D12 and freeze the six parameter groups before implementing Slice A. Any disagreement with the original baseline should be recorded as a requirement change rather than silently treated as approved.
