"""Small, testable encrypted-container prototype; not a production format."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import time
import unicodedata
from contextlib import contextmanager
from functools import wraps
from pathlib import Path, PurePosixPath

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from filelock import FileLock, Timeout

FORMAT = 1
CHUNK = 4 * 1024 * 1024
MAX_HEADER_BYTES = 64 * 1024
MAX_MANIFEST_BYTES = 64 * 1024 * 1024
ARGON_MEMORY_KIB = 65536
ARGON_TIME = 3
ARGON_LANES = 4
ZERO_NONCE = bytes(12)
LABEL = b"SPV1-prototype\0"
_CHUNK_NAME = re.compile(r"[0-9a-f]{32}-[0-9a-f]{16}\.bin")
MIN_PASSWORD = 10
MAX_PASSWORD = 64
_COMMON_STEMS = ("password", "passphrase", "qwerty", "letmein", "welcome", "iloveyou", "admin", "safevault")
_SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "01234567890123456789", "qwertyuiopasdfghjklzxcvbnm")


class ContainerError(Exception):
    pass


class OperationCancelled(ContainerError):
    """Raised by a progress callback to stop a long operation cleanly."""


class SourceError(ContainerError):
    """The file being imported cannot be read; the vault itself is fine."""


class _Meter:
    """Count processed bytes and pass (done, total) to an optional callback.

    The callback may raise to stop the operation; nothing is published after that.
    """

    def __init__(self, report, total: int):
        self.report, self.total, self.done = report, total, 0
        self.add(0)

    def add(self, count: int) -> None:
        self.done += count
        if self.report is not None:
            self.report(self.done, self.total)


def _all_versions(manifest: dict) -> list[dict]:
    """Every stored version: current files, saved versions, and the Recycle Bin."""
    records = [*manifest["files"].values(), *(item["file"] for item in manifest.get("trash", {}).values())]
    return [version for record in records for version in (record["current"], *record.get("history", []))]


def _writer(method):
    @wraps(method)
    def wrapped(self, *args, **kwargs):
        self._check_session()
        try:
            with FileLock(str(self.root / ".writer.lock"), timeout=10):
                self._check_session()
                return method(self, *args, **kwargs)
        except Timeout as exc:
            raise ContainerError("Container is busy") from exc
    return wrapped


def _logical_path(value: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value or value.startswith("/"):
        raise ContainerError("Invalid container path")
    parts = value.split("/")
    if len(value) > 4096 or any(len(part) > 255 or part in ("", ".", "..") or any(unicodedata.category(c).startswith("C") for c in part) for part in parts):
        raise ContainerError("Invalid container path")
    return str(PurePosixPath(*parts))


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _un64(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def _encode(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _bounded_bytes(path: Path, limit: int) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ContainerError("Invalid container record")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ContainerError("Container record exceeds size limit")
    return data


def _derive(parent: bytes, container_id: bytes, role: bytes, identity: bytes) -> bytes:
    info = LABEL + len(role).to_bytes(2, "big") + role + len(identity).to_bytes(2, "big") + identity
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=container_id, info=info).derive(parent)


def _password_key(password: str, salt: bytes) -> bytes:
    password = unicodedata.normalize("NFC", password)
    if (not MIN_PASSWORD <= len(password) <= MAX_PASSWORD or
            any(unicodedata.category(c).startswith("C") for c in password)):
        raise ContainerError(f"Password must contain {MIN_PASSWORD}–{MAX_PASSWORD} non-control characters")
    return hash_secret_raw(password.encode("utf-8"), salt, ARGON_TIME, ARGON_MEMORY_KIB, ARGON_LANES, 32, Type.ID)


def check_new_password(password: str) -> None:
    """Reject trivially guessable choices for a new password.

    Applied only when a password is set, so existing vaults still open.
    """
    text = unicodedata.normalize("NFC", password).casefold()
    if len(text) < MIN_PASSWORD:
        return  # _password_key reports the length rule.
    letters = "".join(c for c in text if c.isalnum())
    stem = letters.strip("0123456789")
    if (len(set(text)) < 5 or stem in _COMMON_STEMS or
            any(letters in run or letters in run[::-1] for run in _SEQUENCES)):
        raise ContainerError("Choose a less predictable password, for example several unrelated words")


def _seal(parent: bytes, cid: bytes, role: str, plaintext: bytes, aad_extra: bytes = b"") -> dict:
    eid = secrets.token_bytes(16)
    role_bytes = role.encode("ascii")
    key = _derive(parent, cid, role_bytes, eid)
    aad = LABEL + cid + role_bytes + eid + aad_extra
    return {"id": eid.hex(), "data": _b64(AESGCM(key).encrypt(ZERO_NONCE, plaintext, aad))}


def _open(parent: bytes, cid: bytes, role: str, record: dict, aad_extra: bytes = b"") -> bytes:
    eid = bytes.fromhex(record["id"])
    if len(eid) != 16:
        raise ContainerError("Invalid envelope")
    role_bytes = role.encode("ascii")
    key = _derive(parent, cid, role_bytes, eid)
    aad = LABEL + cid + role_bytes + eid + aad_extra
    return AESGCM(key).decrypt(ZERO_NONCE, _un64(record["data"]), aad)


def _atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".pending-" + secrets.token_hex(8))
    try:
        with tmp.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        _replace_with_retry(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _replace_with_retry(source: Path, destination: Path) -> None:
    for attempt in range(6):
        try:
            os.replace(source, destination)
            return
        except PermissionError:
            if attempt == 5:
                raise
            time.sleep(0.05 * (2 ** attempt))


@contextmanager
def _source_errors(source: Path):
    try:
        yield
    except OSError as exc:
        raise SourceError(f"Cannot read {source.name}: {exc.strerror or exc}") from exc


@contextmanager
def _export_errors():
    """Report a full or read-only destination as such, not as vault damage."""
    try:
        yield
    except OSError as exc:
        raise ContainerError(f"Could not write the exported file: {exc.strerror or exc}") from exc


def _recovery_text(secret: bytes) -> str:
    check = hashlib.sha256(b"SPV1-recovery-check" + secret).digest()[:3]
    check20 = int.from_bytes(check, "big") >> 4
    raw = base64.b32encode(secret).decode("ascii").rstrip("=") + base64.b32encode((check20 << 4).to_bytes(3, "big")).decode("ascii")[:4]
    return "-".join(raw[i:i + 4] for i in range(0, len(raw), 4))


def _recovery_bytes(text: str) -> bytes:
    compact = text.replace("-", "").upper()
    if len(compact) != 56:
        raise ContainerError("Invalid recovery key")
    try:
        secret = base64.b32decode(compact[:52] + "====", casefold=False)
    except Exception as exc:
        raise ContainerError("Invalid recovery key") from exc
    if len(secret) != 32 or _recovery_text(secret).replace("-", "") != compact:
        raise ContainerError("Invalid recovery key checksum")
    return secret


def _counter_aad(header: dict) -> bytes:
    if header.get("counter_auth") == 1:
        count = header["recovery_regenerations"]
        if not isinstance(count, int) or not 0 <= count <= 3:
            raise ContainerError("Invalid recovery counter")
        return _encode({"recovery_regenerations": count})
    return b""


def _host_identity(host: dict) -> dict:
    try:
        registration_id = bytes.fromhex(host["registration_id"])
        public_key = _un64(host["public_key"])
        if len(registration_id) != 16 or len(public_key) != 65 or public_key[0] != 4:
            raise ValueError()
        if host["registration_id"] != registration_id.hex() or host["public_key"] != _b64(public_key):
            raise ValueError()
        if not isinstance(host["envelope"], dict):
            raise ValueError()
        return {"registration_id": registration_id.hex(), "public_key": _b64(public_key)}
    except (KeyError, TypeError, ValueError) as exc:
        raise ContainerError("Invalid trusted-host registration") from exc


def _credential_aad(header: dict) -> bytes:
    aad = _counter_aad(header)
    if "header_mac_version" in header:
        if type(header["header_mac_version"]) is not int or header["header_mac_version"] != 1:
            raise ContainerError("Unsupported header authentication version")
        aad += b"\x00header-auth-v1"
    if "host" in header:
        _host_identity(header["host"])
        aad += b"\x00host\x00" + _encode(header["host"])
    return aad


def _set_header_auth(header: dict, mek: bytes, cid: bytes) -> None:
    header["header_mac_version"] = 1
    header.pop("header_mac", None)
    key = _derive(mek, cid, b"header-auth", b"")
    header["header_mac"] = hmac.new(key, _encode(header), hashlib.sha256).hexdigest()


def _check_header_auth(header: dict, mek: bytes, cid: bytes, *, required: bool = False) -> None:
    if "header_mac_version" not in header:
        if required or "header_mac" in header:
            raise ContainerError("Trusted-host header authentication is missing")
        return
    if type(header["header_mac_version"]) is not int or header["header_mac_version"] != 1:
        raise ContainerError("Unsupported header authentication version")
    supplied = header.get("header_mac")
    if not isinstance(supplied, str) or len(supplied) != 64:
        raise ContainerError("Invalid header authentication")
    try:
        supplied_bytes = bytes.fromhex(supplied)
    except ValueError as exc:
        raise ContainerError("Invalid header authentication") from exc
    authenticated = dict(header)
    authenticated.pop("header_mac")
    key = _derive(mek, cid, b"header-auth", b"")
    expected = hmac.new(key, _encode(authenticated), hashlib.sha256).digest()
    if not hmac.compare_digest(supplied_bytes, expected):
        raise ContainerError("Container header authentication failed")


class Container:
    def __init__(self, root: Path, cid: bytes, mek: bytes, header: dict):
        self.root, self.cid, self.mek, self.header = root, cid, mek, header
        self.closed = False
        self.guard = None
        self.index_damaged = False

    def _check_session(self) -> None:
        if self.closed:
            raise ContainerError("Session is locked")
        guard = self.guard
        if guard is not None and not guard.check():
            raise ContainerError("Container disconnected or changed; session locked")

    def watch_session(self) -> None:
        """Bind an unlocked session to its present directory identity."""
        self._check_session()
        from .session import SessionGuard

        self.guard = SessionGuard(self)

    def close(self) -> None:
        """Invalidate this session and release references to its key material."""
        # Closed first: a worker thread that reads the key and then passes the
        # session check is certain to hold the real key, never the blank one.
        self.closed = True
        self.mek = bytes(32)
        self.header = {}
        self.guard = None

    @classmethod
    def create(cls, root: str | Path, password: str) -> tuple["Container", str]:
        root = Path(root)
        cid, mek, recovery, salt = (secrets.token_bytes(n) for n in (16, 32, 32, 16))
        check_new_password(password)
        password_key = _password_key(password, salt)
        # The final folder must be created exclusively. A pre-existing empty
        # junction could otherwise redirect first-time setup after USB discovery.
        if root.exists() or root.is_symlink():
            raise ContainerError("Target directory already exists")
        root.mkdir(parents=True, exist_ok=False)
        (root / "chunks").mkdir()
        params = {"memory_kib": ARGON_MEMORY_KIB, "time": ARGON_TIME, "lanes": ARGON_LANES, "salt": _b64(salt)}
        header = {"format": FORMAT, "container_id": cid.hex(), "kdf": params,
                  "counter_auth": 1, "recovery_regenerations": 0, "header_mac_version": 1}
        header["password"] = _seal(password_key, cid, "password", mek, _encode(params) + _credential_aad(header))
        header["recovery"] = _seal(recovery, cid, "recovery", mek, _credential_aad(header))
        _set_header_auth(header, mek, cid)
        _atomic(root / "header.json", _encode(header))
        obj = cls(root, cid, mek, header)
        obj._commit({"files": {}, "folders": [], "trash": {}, "generation": 0})
        obj.watch_session()
        return obj, _recovery_text(recovery)

    @classmethod
    def unlock(cls, root: str | Path, *, password: str | None = None, recovery: str | None = None) -> "Container":
        root = Path(root)
        try:
            header = json.loads(_bounded_bytes(root / "header.json", MAX_HEADER_BYTES))
            if header["format"] != FORMAT or len(bytes.fromhex(header["container_id"])) != 16:
                raise ValueError()
            cid = bytes.fromhex(header["container_id"])
            if (password is None) == (recovery is None):
                raise ContainerError("Provide exactly one credential")
            if password is not None:
                params = header["kdf"]
                if (params["memory_kib"], params["time"], params["lanes"]) != (ARGON_MEMORY_KIB, ARGON_TIME, ARGON_LANES):
                    raise ContainerError("Unsupported KDF parameters")
                mek = _open(_password_key(password, _un64(params["salt"])), cid, "password", header["password"], _encode(params) + _credential_aad(header))
            else:
                mek = _open(_recovery_bytes(recovery), cid, "recovery", header["recovery"], _credential_aad(header))
            if len(mek) != 32:
                raise ValueError()
            _check_header_auth(header, mek, cid)
            obj = cls(root, cid, mek, header)
            obj._manifest()
            obj.watch_session()
            return obj
        except ContainerError:
            raise
        except Exception as exc:
            raise ContainerError("Wrong passphrase or recovery key, or the vault is damaged") from exc

    @classmethod
    def _unlock_registered_host(cls, root: str | Path) -> "Container":
        """Open the vault with this laptop's host credentials.

        Callers must first check device arrival, the service, and the binding.
        """
        from .host_secret import HostSecretStore
        from .host_signing import CngSigningKey, HostChallenge, key_name

        root = Path(root)
        obj = None
        try:
            header = json.loads(_bounded_bytes(root / "header.json", MAX_HEADER_BYTES))
            if header["format"] != FORMAT:
                raise ContainerError("Unsupported container format")
            cid = bytes.fromhex(header["container_id"])
            if len(cid) != 16:
                raise ContainerError("Invalid container identity")
            host = header["host"]
            identity = _host_identity(host)
            registration_id = bytes.fromhex(identity["registration_id"])
            public = _un64(identity["public_key"])
            key = CngSigningKey(key_name(cid, registration_id))
            if not hmac.compare_digest(key.public_key(), public):
                raise ContainerError("Registered host key does not match this container")
            challenge = HostChallenge(cid, secrets.token_bytes(16))
            if not challenge.verify_once(public, key.sign(challenge.message)):
                raise ContainerError("Trusted-host challenge failed")
            secret = HostSecretStore().load(cid, registration_id)
            mek = _open(secret, cid, "host", host["envelope"], _encode(identity))
            if len(mek) != 32:
                raise ContainerError("Invalid trusted-host envelope")
            _check_header_auth(header, mek, cid, required=True)
            obj = cls(root, cid, mek, header)
            obj._manifest()
            obj.watch_session()
            return obj
        except ContainerError:
            raise
        except Exception as exc:
            raise ContainerError("Trusted-host unlock failed or container is damaged") from exc
        finally:
            if obj is not None and obj.guard is None:
                obj.close()

    def _manifest(self) -> dict:
        self._check_session()
        slots = []
        damaged = False
        for name in ("slot0.json", "slot1.json"):
            path = self.root / name
            if path.exists():
                try:
                    rec = json.loads(_bounded_bytes(path, MAX_MANIFEST_BYTES * 2))
                    plain = _open(self.mek, self.cid, "manifest", rec["envelope"])
                    if len(plain) > MAX_MANIFEST_BYTES:
                        raise ContainerError("Container index exceeds size limit")
                    data = json.loads(plain)
                    if data["generation"] == rec["generation"] and isinstance(data["files"], dict):
                        slots.append(data)
                    else:
                        damaged = True
                except Exception:
                    damaged = True
        # Slots are replaced atomically, so an unreadable one means damage. It may
        # have held the newest state; callers must not present this as healthy.
        self.index_damaged = damaged
        if not slots:
            raise ContainerError("No valid committed manifest")
        return max(slots, key=lambda x: x["generation"])

    def _commit(self, manifest: dict) -> None:
        mek = self.mek
        self._check_session()
        plain = _encode(manifest)
        if len(plain) > MAX_MANIFEST_BYTES:
            raise ContainerError("Container index exceeds size limit")
        rec = {"generation": manifest["generation"], "envelope": _seal(mek, self.cid, "manifest", plain)}
        _atomic(self.root / f"slot{manifest['generation'] % 2}.json", _encode(rec))

    def list_files(self) -> list[str]:
        return sorted(self._manifest()["files"])

    def display_name(self) -> str:
        return self._manifest().get("display_name", "User")

    def profile(self) -> dict:
        return dict(self._manifest().get("profile", {}))

    @_writer
    def set_profile(self, name: str, vault_name: str, email: str = "",
                    phone: str = "", organization: str = "", photo: str = "") -> None:
        import base64

        fields = {"name": name.strip(), "vault_name": vault_name.strip(),
                  "email": email.strip(), "phone": phone.strip(),
                  "organization": organization.strip()}
        bounds = {"name": 80, "vault_name": 80, "email": 254,
                  "phone": 32, "organization": 120}
        if not fields["name"] or not fields["vault_name"]:
            raise ContainerError("Enter a vault name and your full name")
        if any(len(value) > bounds[key] or any(unicodedata.category(c).startswith("C") for c in value)
               for key, value in fields.items()):
            raise ContainerError("Profile field is too long or contains invalid characters")
        if photo:
            try:
                raw = base64.b64decode(photo, validate=True)
            except ValueError as exc:
                raise ContainerError("Invalid profile photo") from exc
            if len(raw) > 256 * 1024 or not (raw.startswith(b"\x89PNG\r\n\x1a\n") or raw.startswith(b"\xff\xd8\xff")):
                raise ContainerError("Choose a PNG or JPEG photo under 256 KB")
        manifest = self._manifest()
        manifest["display_name"] = fields["name"]
        manifest["profile"] = {**fields, "photo": photo}
        manifest["generation"] += 1
        self._commit(manifest)

    @_writer
    def set_display_name(self, name: str) -> None:
        name = name.strip()
        if not name or len(name) > 80 or any(unicodedata.category(c).startswith("C") for c in name):
            raise ContainerError("Enter a name of up to 80 visible characters")
        manifest = self._manifest()
        manifest["display_name"] = name
        manifest["generation"] += 1
        self._commit(manifest)

    def list_folders(self) -> list[str]:
        return sorted(self._manifest().get("folders", []))

    def list_trash(self) -> dict[str, str]:
        return {key: item["path"] for key, item in self._manifest().get("trash", {}).items()}

    @staticmethod
    def _require_parent(manifest: dict, path: str) -> None:
        parent = str(PurePosixPath(path).parent)
        if parent != "." and parent not in manifest.get("folders", []):
            raise ContainerError("Parent folder does not exist")

    @_writer
    def create_folder(self, path: str) -> None:
        path = _logical_path(path)
        manifest = self._manifest()
        self._require_parent(manifest, path)
        if path in manifest.get("folders", []) or path in manifest["files"]:
            raise ContainerError("Path already exists")
        manifest.setdefault("folders", []).append(path)
        manifest["generation"] += 1
        self._commit(manifest)

    @_writer
    def rename_file(self, old: str, new: str) -> None:
        old, new = _logical_path(old), _logical_path(new)
        manifest = self._manifest()
        self._require_parent(manifest, new)
        if old not in manifest["files"]:
            raise ContainerError("File does not exist")
        if new in manifest["files"] or new in manifest.get("folders", []):
            raise ContainerError("Destination already exists")
        manifest["files"][new] = manifest["files"].pop(old)
        manifest["generation"] += 1
        self._commit(manifest)

    @_writer
    def move_to_trash(self, path: str) -> str:
        path = _logical_path(path)
        manifest = self._manifest()
        if path not in manifest["files"]:
            raise ContainerError("File does not exist")
        item_id = secrets.token_hex(16)
        manifest.setdefault("trash", {})[item_id] = {"path": path, "file": manifest["files"].pop(path)}
        manifest["generation"] += 1
        self._commit(manifest)
        return item_id

    @_writer
    def restore_from_trash(self, item_id: str) -> str:
        manifest = self._manifest()
        try:
            item = manifest.setdefault("trash", {})[item_id]
        except KeyError as exc:
            raise ContainerError("Trash item does not exist") from exc
        path = item["path"]
        self._require_parent(manifest, path)
        if path in manifest["files"] or path in manifest.get("folders", []):
            raise ContainerError("Restore path already exists")
        manifest["files"][path] = item["file"]
        del manifest["trash"][item_id]
        manifest["generation"] += 1
        self._commit(manifest)
        return path

    @_writer
    def delete_from_trash(self, *item_ids: str) -> int:
        """Permanently delete Recycle Bin items and their saved versions.

        Returns the bytes freed on the drive. Existing backups and copies of the
        vault are not affected and can still contain these files.
        """
        manifest = self._manifest()
        if self.index_damaged:
            # The damaged copy may have been newer and still need these chunks.
            raise ContainerError("One index copy is damaged. Restore from a backup before deleting permanently")
        trash = manifest.get("trash", {})
        if not item_ids or any(item_id not in trash for item_id in item_ids):
            raise ContainerError("Trash item does not exist")

        def chunk_names(records) -> set[str]:
            return {name for record in records for version in (record["current"], *record.get("history", []))
                    for name in version["chunks"]}

        doomed = chunk_names(trash.pop(item_id)["file"] for item_id in set(item_ids))
        doomed -= chunk_names([*manifest["files"].values(), *(item["file"] for item in trash.values())])
        if not all(_CHUNK_NAME.fullmatch(name) for name in doomed):
            raise ContainerError("Invalid chunk reference")
        # Replace both slots first. Otherwise falling back to the older one could
        # bring back an entry whose chunks are already gone.
        for _ in range(2):
            manifest["generation"] += 1
            self._commit(manifest)
        freed = 0
        failed = False
        for name in sorted(doomed):
            self._check_session()
            path = self.root / "chunks" / name
            try:
                size = path.lstat().st_size
                path.unlink()
                freed += size
            except FileNotFoundError:
                continue
            except OSError:
                failed = True
        if failed:
            raise ContainerError("Deleted from the vault, but some drive space could not be freed")
        return freed

    def version_count(self, path: str) -> int:
        path = _logical_path(path)
        try:
            return len(self._manifest()["files"][path]["history"]) + 1
        except KeyError as exc:
            raise ContainerError("File does not exist") from exc

    @_writer
    def restore_version(self, path: str, history_index: int) -> None:
        path = _logical_path(path)
        if history_index < 0:
            raise ContainerError("Version does not exist")
        manifest = self._manifest()
        try:
            item = manifest["files"][path]
            old = item["history"].pop(history_index)
        except (KeyError, IndexError, TypeError) as exc:
            raise ContainerError("Version does not exist") from exc
        item["history"].append(item["current"])
        item["current"] = old
        manifest["generation"] += 1
        self._commit(manifest)

    @_writer
    def import_file(self, source: str | Path, name: str | None = None, progress=None) -> None:
        source = Path(source)
        name = _logical_path(name or source.name)
        manifest = self._manifest()
        self._check_import_name(manifest, name)
        try:
            size = source.stat().st_size
        except OSError as exc:
            raise SourceError(f"Cannot read {source.name}: {exc.strerror or exc}") from exc
        self._add_version(manifest, name, self._store(source, size, _Meter(progress, size)))
        self._publish_import(manifest)

    @_writer
    def import_files(self, sources, folders=(), progress=None) -> list[tuple[str, str]]:
        """Import (source, name) pairs and any missing folders in one commit.

        Files that cannot be read or named are left out and returned with the
        reason. Any other failure, or a cancel, adds nothing at all.
        """
        manifest = self._manifest()
        skipped: list[tuple[str, str]] = []
        changed = False
        for folder in sorted(folders):
            try:
                folder = _logical_path(folder)
                if folder in manifest.get("folders", []):
                    continue
                self._require_parent(manifest, folder)
                if folder in manifest["files"]:
                    raise ContainerError("A file with this name already exists")
            except ContainerError as exc:
                skipped.append((folder, str(exc)))
                continue
            manifest.setdefault("folders", []).append(folder)
            changed = True
        planned = []
        for source, name in sources:
            try:
                name = _logical_path(name)
                self._check_import_name(manifest, name)
                planned.append((Path(source), name, Path(source).stat().st_size))
            except ContainerError as exc:
                skipped.append((name, str(exc)))
            except OSError as exc:
                skipped.append((name, exc.strerror or str(exc)))
        added = []
        try:
            meter = _Meter(progress, sum(size for _, _, size in planned))
            finished = 0
            for source, name, size in planned:
                try:
                    entry = self._store(source, size, meter)
                    added.append(entry)
                    self._add_version(manifest, name, entry)
                    changed = True
                except SourceError as exc:
                    self._check_session()  # A removed vault drive is not a bad source file.
                    skipped.append((name, str(exc)))
                finished += size
                meter.add(finished - meter.done)
        except BaseException:
            for entry in added:
                self._discard_chunks(entry["chunks"])
            raise
        if changed:
            self._publish_import(manifest, added)
        return skipped

    def _check_import_name(self, manifest: dict, name: str) -> None:
        self._require_parent(manifest, name)
        if name in manifest.get("folders", []):
            raise ContainerError("Path is a folder")

    @staticmethod
    def _add_version(manifest: dict, name: str, entry: dict) -> None:
        old = manifest["files"].get(name)
        history = [] if old is None else old.get("history", []) + [old["current"]]
        manifest["files"][name] = {"current": entry, "history": history}

    def _publish_import(self, manifest: dict, added=()) -> None:
        manifest["generation"] += 1
        try:
            self._commit(manifest)
        except ContainerError:
            # Raised only before anything is written, so nothing refers to these.
            for entry in added:
                self._discard_chunks(entry["chunks"])
            raise

    def _discard_chunks(self, names: list[str]) -> None:
        for name in names:
            try:
                (self.root / "chunks" / name).unlink(missing_ok=True)
            except OSError:
                break

    def _store(self, source: Path, size: int, meter: _Meter) -> dict:
        """Encrypt one source into new chunks. No index refers to them yet."""
        version, fek = secrets.token_bytes(16), secrets.token_bytes(32)
        count = max(1, (size + CHUNK - 1) // CHUNK)
        chunks = []
        try:
            with _source_errors(source):
                stream = source.open("rb")
            with stream:
                total = 0
                for i in range(count):
                    self._check_session()
                    with _source_errors(source):
                        plain = stream.read(CHUNK)
                    expected = min(CHUNK, size - total)
                    if len(plain) != expected:
                        raise SourceError("Source changed during import")
                    key = _derive(fek, self.cid, b"chunk", version + i.to_bytes(8, "big"))
                    aad = LABEL + self.cid + version + i.to_bytes(8, "big") + count.to_bytes(8, "big") + size.to_bytes(8, "big") + len(plain).to_bytes(4, "big")
                    chunk_name = version.hex() + f"-{i:016x}.bin"
                    _atomic(self.root / "chunks" / chunk_name, AESGCM(key).encrypt(ZERO_NONCE, plain, aad))
                    chunks.append(chunk_name)
                    total += len(plain)
                    meter.add(len(plain))
                with _source_errors(source):
                    extra = stream.read(1)
                if extra or total != size:
                    raise SourceError("Source changed during import")
        except BaseException:
            self._discard_chunks(chunks)
            raise
        return {"version": version.hex(), "size": size, "chunks": chunks,
                "fek": _seal(self.mek, self.cid, "fek", fek, version)}

    def read_file(self, name: str, destination: str | Path, progress=None) -> None:
        try:
            name = _logical_path(name)
            entry = self._manifest()["files"][name]["current"]
            version, size = bytes.fromhex(entry["version"]), entry["size"]
            fek = _open(self.mek, self.cid, "fek", entry["fek"], version)
            count = len(entry["chunks"])
            if count != max(1, (size + CHUNK - 1) // CHUNK):
                raise ContainerError("Invalid chunk count")
            meter = _Meter(progress, size)
            destination = Path(destination)
            if not destination.parent.is_dir():
                raise ContainerError("The export folder does not exist")
            tmp = destination.with_name(destination.name + ".pending-" + secrets.token_hex(8))
            try:
                with _export_errors():
                    out = tmp.open("xb")
                with out:
                    total = 0
                    for i, chunk_name in enumerate(entry["chunks"]):
                        self._check_session()
                        if chunk_name != version.hex() + f"-{i:016x}.bin":
                            raise ContainerError("Invalid chunk identity")
                        expected = min(CHUNK, size - total)
                        cipher = _bounded_bytes(self.root / "chunks" / chunk_name, expected + 16)
                        key = _derive(fek, self.cid, b"chunk", version + i.to_bytes(8, "big"))
                        aad = LABEL + self.cid + version + i.to_bytes(8, "big") + count.to_bytes(8, "big") + size.to_bytes(8, "big") + expected.to_bytes(4, "big")
                        plain = AESGCM(key).decrypt(ZERO_NONCE, cipher, aad)
                        if len(plain) != expected:
                            raise ContainerError("Invalid chunk length")
                        with _export_errors():
                            out.write(plain)
                        total += len(plain)
                        meter.add(len(plain))
                    with _export_errors():
                        out.flush()
                        os.fsync(out.fileno())
                if total != size:
                    raise ContainerError("Invalid file length")
                self._check_session()
                with _export_errors():
                    _replace_with_retry(tmp, destination)
            finally:
                tmp.unlink(missing_ok=True)
        except ContainerError:
            raise
        except Exception as exc:
            raise ContainerError("File missing or damaged") from exc

    def _verify_entry(self, entry: dict, meter: _Meter) -> None:
        try:
            version, size = bytes.fromhex(entry["version"]), entry["size"]
            if len(version) != 16 or not isinstance(size, int) or size < 0:
                raise ValueError()
            fek = _open(self.mek, self.cid, "fek", entry["fek"], version)
            count = max(1, (size + CHUNK - 1) // CHUNK)
            if len(entry["chunks"]) != count:
                raise ValueError()
            total = 0
            for i, chunk_name in enumerate(entry["chunks"]):
                self._check_session()
                if chunk_name != version.hex() + f"-{i:016x}.bin":
                    raise ValueError()
                expected = min(CHUNK, size - total)
                aad = LABEL + self.cid + version + i.to_bytes(8, "big") + count.to_bytes(8, "big") + size.to_bytes(8, "big") + expected.to_bytes(4, "big")
                key = _derive(fek, self.cid, b"chunk", version + i.to_bytes(8, "big"))
                plain = AESGCM(key).decrypt(ZERO_NONCE, _bounded_bytes(self.root / "chunks" / chunk_name, expected + 16), aad)
                if len(plain) != expected:
                    raise ValueError()
                total += len(plain)
                meter.add(len(plain))
            if total != size:
                raise ValueError()
        except OperationCancelled:
            raise
        except Exception as exc:
            if self.closed:
                raise ContainerError("Session is locked") from exc
            raise ContainerError("Stored file is damaged") from exc

    def _stored_bytes(self) -> int:
        return sum(version["size"] for version in _all_versions(self._manifest()))

    def verify(self, progress=None) -> None:
        self._verify(_Meter(progress, self._stored_bytes()))

    def _verify(self, meter: _Meter) -> None:
        for version in _all_versions(self._manifest()):
            self._verify_entry(version, meter)

    def _copy_current_snapshot(self, staging: Path, meter: _Meter) -> None:
        manifest = self._manifest()
        staging.mkdir()
        (staging / "chunks").mkdir()
        copied_header = _bounded_bytes(self.root / "header.json", MAX_HEADER_BYTES)
        if not hmac.compare_digest(copied_header, _encode(self.header)):
            raise ContainerError("Container header changed during backup")
        _atomic(staging / "header.json", copied_header)
        slot_name = f"slot{manifest['generation'] % 2}.json"
        _atomic(staging / slot_name, _bounded_bytes(self.root / slot_name, MAX_MANIFEST_BYTES * 2))
        chunk_names = {name for version in _all_versions(manifest) for name in version["chunks"]}
        for name in sorted(chunk_names):
            self._check_session()
            if not isinstance(name, str) or not name.endswith(".bin") or "/" in name or "\\" in name:
                raise ContainerError("Invalid chunk reference")
            data = _bounded_bytes(self.root / "chunks" / name, CHUNK + 16)
            _atomic(staging / "chunks" / name, data)
            meter.add(max(0, len(data) - 16))

    @_writer
    def create_backup(self, destination: str | Path, progress=None) -> None:
        destination = Path(destination).resolve()
        root = self.root.resolve()
        if destination == root or root in destination.parents or destination in root.parents:
            raise ContainerError("Backup must be outside the container")
        if destination.exists():
            raise ContainerError("Backup destination already exists")
        # Every byte is read three times: verify, copy, then verify the copy.
        meter = _Meter(progress, 3 * self._stored_bytes())
        self._verify(meter)
        staging = destination.with_name(destination.name + ".pending-" + secrets.token_hex(8))
        try:
            self._copy_current_snapshot(staging, meter)
            if not hmac.compare_digest(_bounded_bytes(staging / "header.json", MAX_HEADER_BYTES),
                                       _encode(self.header)):
                raise ContainerError("Backup header changed before verification")
            Container(staging, self.cid, self.mek, self.header)._verify(meter)
            _replace_with_retry(staging, destination)
        finally:
            if staging.exists():
                shutil.rmtree(staging)

    @staticmethod
    def restore_backup(backup: str | Path, destination: str | Path, password: str, recovery: str,
                       progress=None) -> None:
        backup, destination = Path(backup).resolve(), Path(destination).resolve()
        if destination.exists() or backup == destination or backup in destination.parents or destination in backup.parents:
            raise ContainerError("Restore destination must be a new separate directory")
        password_view = recovery_view = staged_view = None
        staging = destination.with_name(destination.name + ".pending-" + secrets.token_hex(8))
        try:
            password_view = Container.unlock(backup, password=password)
            recovery_view = Container.unlock(backup, recovery=recovery)
            if not hmac.compare_digest(password_view.mek, recovery_view.mek):
                raise ContainerError("Credentials do not match this backup")
            meter = _Meter(progress, 3 * password_view._stored_bytes())
            password_view._verify(meter)
            password_view._copy_current_snapshot(staging, meter)
            staged_view = Container.unlock(staging, password=password)
            staged_view._verify(meter)
            _replace_with_retry(staging, destination)
        finally:
            for view in (staged_view, recovery_view, password_view):
                if view is not None:
                    view.close()
            if staging.exists():
                shutil.rmtree(staging)

    def _replace_password(self, header: dict, new: str) -> None:
        check_new_password(new)
        salt = secrets.token_bytes(16)
        params = {"memory_kib": ARGON_MEMORY_KIB, "time": ARGON_TIME, "lanes": ARGON_LANES, "salt": _b64(salt)}
        header = dict(header)
        header["kdf"] = params
        header["password"] = _seal(_password_key(new, salt), self.cid, "password", self.mek,
                                   _encode(params) + _credential_aad(header))
        if "header_mac_version" in header:
            _set_header_auth(header, self.mek, self.cid)
        _atomic(self.root / "header.json", _encode(header))
        self.header = header

    @_writer
    def change_password(self, current: str, new: str) -> None:
        verified = Container.unlock(self.root, password=current)
        try:
            if not hmac.compare_digest(verified.mek, self.mek):
                raise ContainerError("Wrong current password")
            self._replace_password(verified.header, new)
        finally:
            verified.close()

    @_writer
    def reset_password(self, recovery: str, new: str) -> None:
        """Set a new password after a forgotten one, authorised by the recovery key.

        The recovery key already unwraps the MEK, so this grants no extra access.
        """
        verified = Container.unlock(self.root, recovery=recovery)
        try:
            if not hmac.compare_digest(verified.mek, self.mek):
                raise ContainerError("Recovery key does not match this container")
            self._replace_password(verified.header, new)
        finally:
            verified.close()

    @_writer
    def regenerate_recovery(self, current_password: str) -> str:
        verified = Container.unlock(self.root, password=current_password)
        try:
            if not hmac.compare_digest(verified.mek, self.mek):
                raise ContainerError("Wrong current password")
            if verified.header["recovery_regenerations"] >= 3:
                raise ContainerError("Recovery regeneration limit reached")
            secret = secrets.token_bytes(32)
            header = dict(verified.header)
            header["recovery_regenerations"] += 1
            header["counter_auth"] = 1
            header["recovery"] = _seal(secret, self.cid, "recovery", self.mek, _credential_aad(header))
            params = header["kdf"]
            header["password"] = _seal(_password_key(current_password, _un64(params["salt"])), self.cid,
                                       "password", self.mek, _encode(params) + _credential_aad(header))
            if "header_mac_version" in header:
                _set_header_auth(header, self.mek, self.cid)
            _atomic(self.root / "header.json", _encode(header))
            self.header = header
            return _recovery_text(secret)
        finally:
            verified.close()

    @_writer
    def register_host(self, current_password: str, recovery: str) -> dict[str, str]:
        """Register or replace the one trusted host after checking both credentials.

        This prepares the CNG proof and host MEK envelope for the installed
        device-notification service and desktop arrival path.
        """
        from .host_secret import HostSecretStore
        from .host_signing import CngSigningKey, key_name

        password_view = recovery_view = None
        registration_id = secrets.token_bytes(16)
        signing_key = CngSigningKey(key_name(self.cid, registration_id))
        store = HostSecretStore()
        created = saved = published = False
        try:
            password_view = Container.unlock(self.root, password=current_password)
            recovery_view = Container.unlock(self.root, recovery=recovery)
            if (not hmac.compare_digest(password_view.mek, self.mek) or
                    not hmac.compare_digest(recovery_view.mek, self.mek)):
                raise ContainerError("Credentials do not match this container")
            header = dict(password_view.header)
            old_host = header.get("host")
            public_key = signing_key.create()
            created = True
            host_secret = secrets.token_bytes(32)
            store.save(self.cid, registration_id, host_secret)
            saved = True
            identity = {"registration_id": registration_id.hex(), "public_key": _b64(public_key)}
            header["host"] = {**identity,
                              "envelope": _seal(host_secret, self.cid, "host", self.mek, _encode(identity))}
            header["counter_auth"] = 1
            header["header_mac_version"] = 1
            params = header["kdf"]
            aad = _credential_aad(header)
            header["password"] = _seal(_password_key(current_password, _un64(params["salt"])),
                                       self.cid, "password", self.mek, _encode(params) + aad)
            header["recovery"] = _seal(_recovery_bytes(recovery), self.cid, "recovery", self.mek, aad)
            _set_header_auth(header, self.mek, self.cid)
            _atomic(self.root / "header.json", _encode(header))
            published = True
            self.header = header
            if old_host is not None:
                old_id = bytes.fromhex(old_host["registration_id"])
                try:
                    store.delete(self.cid, old_id)
                except OSError:
                    pass
                try:
                    CngSigningKey(key_name(self.cid, old_id)).delete()
                except ContainerError:
                    pass
            return {"registration_id": registration_id.hex(),
                    "fingerprint": hashlib.sha256(public_key).hexdigest()}
        finally:
            if not published:
                if saved:
                    try:
                        store.delete(self.cid, registration_id)
                    except OSError:
                        pass
                if created:
                    try:
                        signing_key.delete()
                    except ContainerError:
                        pass
            if password_view is not None:
                password_view.close()
            if recovery_view is not None:
                recovery_view.close()

    @_writer
    def revoke_host(self, current_password: str, recovery: str) -> bool:
        """Remove the current host from this vault after checking both credentials.

        Copied older vault snapshots can still contain the former registration.
        """
        from .host_binding import HostBindingStore
        from .host_secret import HostSecretStore
        from .host_signing import CngSigningKey, key_name

        password_view = recovery_view = None
        try:
            password_view = Container.unlock(self.root, password=current_password)
            recovery_view = Container.unlock(self.root, recovery=recovery)
            if (not hmac.compare_digest(password_view.mek, self.mek) or
                    not hmac.compare_digest(recovery_view.mek, self.mek)):
                raise ContainerError("Credentials do not match this container")
            header = dict(password_view.header)
            old_host = header.pop("host", None)
            old_id = bytes.fromhex(_host_identity(old_host)["registration_id"]) if old_host else None
            if old_id is not None:
                params = header["kdf"]
                aad = _credential_aad(header)
                header["password"] = _seal(_password_key(current_password, _un64(params["salt"])),
                                           self.cid, "password", self.mek, _encode(params) + aad)
                header["recovery"] = _seal(_recovery_bytes(recovery), self.cid, "recovery", self.mek, aad)
                _set_header_auth(header, self.mek, self.cid)
                _atomic(self.root / "header.json", _encode(header))
                self.header = header
            store = HostSecretStore()
            local_ids = set(store.registration_ids(self.cid))
            if old_id is not None:
                local_ids.add(old_id)
            cleanup_failed = False
            try:
                HostBindingStore().delete(self.cid.hex())
            except (ContainerError, OSError):
                cleanup_failed = True
            for registration_id in local_ids:
                try:
                    store.delete(self.cid, registration_id)
                except (ContainerError, OSError):
                    cleanup_failed = True
                try:
                    CngSigningKey(key_name(self.cid, registration_id)).delete()
                except ContainerError:
                    pass
            if cleanup_failed:
                raise ContainerError("Host revoked in the current vault, but local cleanup failed; retry revoke-host")
            # Old offline copies can still authorize the host if its secret
            # and signing key were copied before local cleanup.
            return old_id is not None
        finally:
            if password_view is not None:
                password_view.close()
            if recovery_view is not None:
                recovery_view.close()
