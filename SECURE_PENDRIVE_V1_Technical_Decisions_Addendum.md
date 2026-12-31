# Secure Pendrive V1 — Technical Decisions Addendum

**Status:** Prototype design, 1 November 2026. This addendum preserves the original architecture document and its formatting. It does not change its feature set or user workflows. Where software cannot enforce a stated security property against an attacker who copies or rolls back all state, this document states the implementation boundary. Independent cryptographic review is required before production use.

## 1. Fixed product behavior

The original requirements remain: Windows-only, offline, one account per pendrive, one trusted laptop, automatic unlock on that laptop when its service runs, password entry on every connection elsewhere, password length 10–16 characters, three failed attempts followed by at least 24 hours of app lockout, at most three recovery-key regenerations, both password and recovery key for host replacement and lost-drive restore, app-only file access, password-confirmed export, encrypted backups, versions, Recycle Bin, and signed offline updates. No additional trusted host or cloud service is introduced.

## 2. Exact prototype cryptographic choices

| Item | Prototype choice | Review condition |
| --- | --- | --- |
| Randomness | Windows CNG random source through a maintained library; 32 random bytes each for MEK, FEK, recovery secret, and host unlock secret; random 16-byte IDs and salts | Test failures must abort setup/import |
| Password text | UTF-8 encoding after Unicode NFC normalization; no trimming or case conversion; enforce 10–16 Unicode code points; accept all valid Unicode except control characters | Display length rule clearly; test normalization and surrogate handling |
| Password KDF | Argon2id v=0x13, 64 MiB memory, 3 passes, 4 lanes, 32-byte output, fresh 16-byte salt per password envelope | Benchmark supported Windows hardware; if unusable, revise only with documented security review. RFC 9106 lists this as its second recommended profile |
| Recovery display | Encode 256 random bits as 52 uppercase RFC 4648 Base32 characters without padding; append four Base32 checksum characters representing the first 20 bits of SHA-256 over UTF-8 `SPV1-recovery-check` followed by the 32 raw secret bytes; display the resulting 56 characters in 14 groups of four | Require canonical final Base32 pad bits; test vectors before UI; reject ambiguous or malformed input |
| KDF for random keys | HKDF-SHA-256 with explicit, versioned role labels and length-prefixed binary fields | Verify interoperability with RFC 5869 vectors |
| AEAD | AES-256-GCM, 96-bit nonce, full 128-bit tag | Never release plaintext before tag verification; use a vetted library |
| Chunk size | 4 MiB initial prototype choice | Benchmark 1/4/8 MiB before V1 format freeze; format records selected size |

### 2.1 Key hierarchy and envelope rule

The MEK remains unchanged during password change or recovery-key regeneration. Generate a fresh 16-byte *envelope ID* for every new wrapping operation. For each envelope, derive a distinct 32-byte AES key using HKDF-SHA-256 from its parent secret. The HKDF salt is the 16-byte container ID; `info` is a versioned, length-prefixed encoding of envelope role and envelope ID. Encrypt exactly once with that derived key and the all-zero 96-bit nonce. Never reuse an envelope ID with the same parent secret. A rejected/interrupted write is retried using a new envelope ID. The authenticated associated data (AAD) includes format version, container ID, envelope role, envelope ID, and security-relevant public parameters. This makes the fixed nonce safe only because every invocation has a separate derived key; the implementation must enforce this invariant.

The parent secret is the Argon2id output for the password envelope, the raw 256-bit recovery secret for the recovery envelope, the host unlock secret for the host envelope, or the MEK for a FEK/metadata envelope. The recovery display text is decoded and checksum-checked before key derivation; it is never used directly as an AES key. The password salt and Argon2id parameters must be authenticated by the envelope AAD. On password change, use a new salt and envelope ID. On recovery regeneration, use a new random recovery secret and envelope ID. The old envelope is removed from the latest committed manifest.

### 2.2 File chunks

Each new file version receives a new random FEK and immutable 16-byte file/version IDs. For chunk index `i`, derive a unique AES-256 key with HKDF-SHA-256 from the FEK, using the container ID as salt and a versioned, length-prefixed `info` containing `file-id || version-id || uint64-be(i)`. Encrypt one chunk with the all-zero 96-bit nonce and full tag. The AAD contains format version, container ID, file ID, version ID, chunk index, total chunks, total plaintext file length, and this chunk's plaintext length. A version is never modified in place. A retry of an interrupted version uses new version ID and FEK. Reject duplicate, missing, reordered, extra, cross-file, or truncated chunks and reject lengths inconsistent with the authenticated manifest.

The format must impose a finite internal maximum for index and length fields. That maximum is an implementation capacity bound, not an arbitrary product-level file-size cap. Reject overflow and allocations exceeding configured memory limits before decryption.

### 2.3 Metadata and commit

Encrypt the directory index, names, sizes, timestamps, type hints, version records, Recycle Bin, and user settings as authenticated metadata. Each new metadata generation has a fresh random 16-byte generation ID and its own derived AES key under the MEK. Its AAD binds container ID, format version, generation ID, and referenced chunk/FEK-envelope manifest digest. Keep two durable commit slots, each containing an authenticated pointer to a complete metadata generation. Write chunks and envelopes first, flush, write and verify the new metadata generation, then write/flush the inactive commit slot. On open, select the newest valid complete slot; if neither validates, fail closed. Fault-injection tests must validate actual filesystem flush behavior on supported USB filesystems. An old complete snapshot is still cryptographically valid and cannot be detected without external trusted state.

## 3. Trusted-host and session design

Register one CNG signing key pair to identify the trusted Windows user/host. Store its public key fingerprint in authenticated container metadata. Separately generate a random 256-bit host unlock secret protected for that Windows user with DPAPI; do not give it to the background service. Store a host MEK envelope in the container using the envelope rule above. On USB arrival, the service identifies the device and signals the user's app through user-scoped, ACL-restricted IPC. The app issues a fresh random challenge bound to container ID and session ID; the host private key signs it. After verifying against the registered public key, the app unprotects the local host unlock secret and opens the host MEK envelope. The service never receives the MEK or plaintext. If the service is stopped, the profile is unavailable, or the protected host secret is missing, automatic unlock fails closed and the app follows the required authentication policy. On removal, invalidate the session before any new operation and abort pending writes.

Replacing the trusted laptop requires current password and recovery key, removes the old host entry from the latest authenticated metadata, and creates a new host credential. It cannot revoke an old copied container snapshot or erase a MEK previously taken from a compromised host. That is a software-only limitation, not a change to the replacement workflow.

## 4. Recovery, lockout, and reset

The recovery key can independently unwrap the MEK, as specified in the original key hierarchy. It can also reset a forgotten password by replacing the password envelope with a new salt and envelope ID. Recovery-key regeneration requires the current password, increments a counter from zero to three after initial setup, and atomically replaces the recovery envelope. The latest committed state accepts only the current key. Old copied states can still accept their old keys. Lost-drive restore and host replacement continue to require both password and recovery key as stated in the original requirements.

On non-trusted hosts, the app records failed attempts and enforces the 24-hour wait after three failures. It also checks for clock changes and authenticated state inconsistency and fails closed in the official app. This discourages casual repeated attempts. An attacker with a copied container can guess offline or roll back all local state, so this is not a cryptographic rate limit. A trusted-host reconnection may restore access only according to the original policy, with the exact UX state machine tested before release.

The official uninstall flow requires both credentials and revokes host registration in current state without deleting encrypted data. An OS administrator may remove the software outside that flow. Factory reset requires both credentials and final confirmation, destroys current key envelopes and protected data references, and does not erase unknown snapshots or backups. These are limits of software and removable storage.

## 5. Backup, export, preview, update

Create backups as authenticated snapshots of the committed encrypted container. Include a manifest with container ID, format version, generation, complete chunk list and digests, and required key envelopes. Write to a new temporary name, flush and verify, then publish; rotate only after another verified copy exists. Verify a backup fully before restore. Restore to a replacement USB while preserving the original logical container ID, then rebind the selected physical device in app settings. Require password and recovery key before restore. Never silently merge two writable copies of the same container.

An export password confirmation authorizes only the selected file IDs and destination for one operation. Log login success/failure and export events only, as required. Store encrypted and authenticated logs in the container; this prevents undetected edits of the current state but not full-snapshot rollback. Respect user-configured retention.

Preview formats are enabled one at a time after documenting all plaintext paths. Restrict temporary files to the signed-in Windows user, encrypt at rest where the renderer permits, and clear on lock/removal/crash recovery. External open/export is allowed only through the specified password confirmation. A compromised host or renderer cache can still expose plaintext.

Offline update packages use an embedded trusted signing public key, verified package hash and signature before execution, and a signed version number. The app refuses older signed versions in its normal update flow. Full rollback of the whole host installation remains possible to a local administrator; do not claim absolute downgrade resistance without a hardware or external anchor.

## 6. Remaining validation before valuable data

These are verification tasks, not unresolved product choices: test vectors for every binary encoding and envelope; Argon2id benchmarks on supported Windows machines; review of CNG/DPAPI and IPC implementation; parser fuzzing; power-loss and USB-removal fault injection on actual supported filesystems; backup corruption and rotation tests; preview cache inspection; installer/signature tests; and independent cryptographic/security review. The prototype may begin after the byte-level format and test vectors are written, but must not be distributed as secure storage until these checks pass.

## Primary references

- [RFC 9106: Argon2 Memory-Hard Function](https://datatracker.ietf.org/doc/rfc9106/) — Argon2id version and parameter profile.
- [RFC 5869: HKDF](https://www.rfc-editor.org/info/rfc5869/) — extract-and-expand key derivation.
- [NIST SP 800-38D: GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final) — AEAD and IV uniqueness requirements.
- [Microsoft CNG key storage providers](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers) — Windows key storage options.
