# Secure Pendrive V1 — Cryptographic Specification Draft

**Status:** Proposed design for review, 1 November 2026. This is not a production-approved protocol. It derives from the supplied architecture baseline and threat model. Every choice marked **Decision needed** requires review before implementation.

## 1. Security claims and non-claims

The container should keep file contents and sensitive metadata confidential against a person who possesses only the USB drive or an encrypted backup, provided that the password is sufficiently strong and the recovery and host credentials remain secret. It should reject unauthorized changes to the current container state and detect corrupt backups before restoration. It cannot prevent offline password guessing, rollback of a complete old snapshot, or plaintext capture by a compromised host during legitimate use. The three-attempt lockout and recovery-generation count are application policies, not cryptographic guarantees.

## 2. Keys and unlock paths

Generate all random keys using the Windows cryptographic random number generator through a maintained library. Use independent 256-bit MEK and 256-bit FEK values. Never derive FEKs directly from the password.

| Secret | Purpose | Persistent form |
| --- | --- | --- |
| MEK | Protect FEK envelopes and encrypted metadata keys | Authenticated envelopes for password, recovery, and trusted host |
| Password wrapping key | Unwrap MEK after password entry | Derived on demand with Argon2id; never stored |
| Recovery wrapping key | Unwrap MEK from independent random recovery secret | Derived on demand with a domain-separated KDF; never stored |
| Host unlock secret | Enable automatic unlock on registered Windows user/host | Protected locally with Windows credential protection; exact scheme pending |
| FEK | Encrypt one file version's chunks | Authenticated envelope under a MEK-derived wrapping key |

**Decision needed — trusted host:** Challenge-response alone authenticates a host but does not yield the MEK. Proposed direction: generate a random host unlock key during registration, protect it with Windows CNG/DPAPI for the intended user, and store an authenticated MEK envelope encrypted under that key. A fresh challenge proves possession before this envelope is used. Define the service/UI IPC and Windows account binding. Host compromise can expose or invoke this capability.

Use distinct context strings and derived subkeys for password envelopes, recovery envelopes, host envelopes, FEK envelopes, and metadata. A wrong credential, tampered envelope, or mismatched container ID must produce the same safe unlock failure without exposing partial state.

## 3. Password and recovery credentials

Encode passwords as UTF-8 after one specified Unicode normalization rule. Do not silently trim or change case. Store Argon2id version, salt, memory, iterations, and parallelism in the authenticated envelope header. Choose parameters by benchmarking the least capable supported Windows machine and set a minimum accepted cost; do not copy a library default without review. A 10–16 character rule alone does not ensure adequate entropy. **Decision needed:** define allowed characters, Unicode behavior, and whether the upper bound should be removed.

Generate the recovery key as 256 random bits, render it in a human-copyable grouped encoding with checksum, and require the user to confirm it during setup. Its wrapping key should be derived with a domain-separated KDF from the decoded random value, not by interpreting the display text as an AES key. The checksum detects transcription errors; it is not authentication.

Password change unwraps the existing MEK with the current password and atomically replaces only the password envelope. Recovery-key regeneration unwraps the existing MEK with the current password, creates a new random recovery secret, and atomically replaces the recovery envelope. The previous key stops working against the latest committed metadata, but remains effective against an attacker-held old snapshot. The recovery key may reset a forgotten password: it unwraps the existing MEK and atomically replaces only the password envelope. **Decision needed:** define the three-generation counting rule.

## 4. Container and envelope format

Use a versioned outer header containing only a magic identifier, format version, random container ID, bounded record locations/lengths, KDF parameters, and key-envelope descriptors. Never put filenames, directory paths, file types, or user name in plaintext. Authenticate the header's security-relevant fields as associated data in each envelope or in an authenticated manifest. Reject unknown critical versions and parameters; impose strict size and integer-overflow checks before allocation.

Use a vetted AEAD implementation for envelopes. Each encryption invocation under a key must use a unique nonce. Define a serialized envelope as version, algorithm ID, nonce, ciphertext, authentication tag, and authenticated context. Context includes container ID, envelope role, generation, and format version. Do not accept an envelope copied from another container or role.

**Decision needed:** Choose the precise AEAD envelope construction, subkey KDF, metadata storage format, and compatibility rules after review. Do not design a new primitive.

## 5. File chunks and nonce uniqueness

Generate a fresh random FEK for every new file version, including edits. This simplifies nonce uniqueness and keeps old versions immutable. Split a version into fixed-size chunks; benchmark 1, 4, and 8 MiB before selecting a default. For each chunk, derive a unique per-chunk encryption key from the FEK using container ID, file ID, version ID, and chunk index as context, then use a fixed nonce allowed by the chosen derivation design; alternatively use a rigorously durable unique-nonce allocation scheme. The final specification must select exactly one construction and prove that crash/retry cannot repeat a key/nonce pair with different plaintext.

Authenticate container ID, file ID, version ID, chunk index, total chunk count, plaintext chunk length, total file length, and format version as associated data. Reject missing, duplicate, reordered, truncated, extra, or cross-file chunks. Verify a whole-file authenticated manifest before presenting a file as valid. Streaming reads may authenticate each chunk before release, but must not claim whole-file integrity until the manifest is checked.

**Decision needed:** Select the exact KDF and per-chunk key/nonce construction with cryptographic review. Record limits on chunks per file and bytes per key even though the product has no artificial user-facing file-size limit.

## 6. Metadata, edits, and deletion

Encrypt and authenticate filenames, paths, sizes, timestamps, file type hints, directory structure, Recycle Bin state, and version records. Search is performed inside an unlocked session over decrypted metadata; no plaintext search index persists. Bind metadata generations to the container ID and committed manifest. A malicious old but valid full snapshot cannot be distinguished without an external monotonic anchor.

For edits, write a new file version and its encrypted chunks to uncommitted storage; verify them; then atomically publish a new authenticated manifest. Preserve the last committed manifest and version until the new one is durable. On startup, discard or safely resume incomplete transactions. Never reuse the old version's FEK with an ambiguous nonce schedule.

Recycle Bin deletion changes authenticated metadata only. Permanent deletion removes the FEK envelope and references to that file version. This is cryptographic erasure of the current container state, not physical overwrite or erasure from snapshots, backups, or retained versions. Define deletion behavior for every retained version and backup separately.

## 7. Backup and restore

Backups must include authenticated container identity, format version, committed manifest, key envelopes, and all referenced encrypted chunks. Write a new backup to a temporary name, verify it, then atomically publish it. Rotate old copies only after a new verified copy exists, retaining at least one verified copy. Restoration must verify the complete selected backup before changing the destination container and then use the same transactional commit rules.

The recovery key is an unlock path to the backed-up MEK; it need not directly encrypt backup bytes. **Decision needed:** Specify whether a replacement USB retains the original container ID or receives a new ID with re-encryption/rebinding, and how the password plus recovery-key requirement for lost-drive restoration is enforced.

## 8. Session and implementation rules

Keep keys in memory only for the active session; minimize copies and use best-effort zeroization. Lock on removal, sign-out, inactivity, and crash restart. A crash must never restore an unlocked session. Define Windows ACLs and per-user service IPC authorization. Preview and external edit components need a separate plaintext data-flow review; encrypted temporary storage cannot prevent a renderer from creating its own plaintext cache.

Use maintained cryptographic libraries and platform APIs. Record library and format versions. Reject unsigned or invalid offline updates and define how to prevent an older signed package from weakening these rules.

## 9. Review and prototype gates

Before coding, resolve all **Decision needed** items, obtain cryptographic design review, and write test vectors for envelopes, chunk associated data, corruption, wrong credentials, and version compatibility. Prototype tests must cover nonce uniqueness across crash/retry, byte-for-byte round trips for arbitrary files, chunk substitution/reordering, interrupted writes, large-file bounded memory, password changes, recovery regeneration, host unlock, and backup restore. Treat the prototype as functional evidence, not certification.
