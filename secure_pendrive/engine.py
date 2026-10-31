"""Small, testable encrypted-container prototype; not a production format."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import unicodedata
from functools import wraps
from pathlib import Path, PurePosixPath

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from filelock import FileLock, Timeout

FORMAT = 1
CHUNK = 4 * 1024 * 1024
ARGON_MEMORY_KIB = 65536
ARGON_TIME = 3
ARGON_LANES = 4
ZERO_NONCE = bytes(12)
LABEL = b"SPV1-prototype\0"


class ContainerError(Exception):
    pass


def _writer(method):
    @wraps(method)
    def wrapped(self, *args, **kwargs):
        try:
            with FileLock(str(self.root / ".writer.lock"), timeout=10):
                return method(self, *args, **kwargs)
        except Timeout as exc:
            raise ContainerError("Container is busy") from exc
    return wrapped


def _logical_path(value: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value or value.startswith("/"):
        raise ContainerError("Invalid container path")
    parts = value.split("/")
    if any(part in ("", ".", "..") or any(unicodedata.category(c).startswith("C") for c in part) for part in parts):
        raise ContainerError("Invalid container path")
    return str(PurePosixPath(*parts))


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _un64(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def _encode(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _derive(parent: bytes, container_id: bytes, role: bytes, identity: bytes) -> bytes:
    info = LABEL + len(role).to_bytes(2, "big") + role + len(identity).to_bytes(2, "big") + identity
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=container_id, info=info).derive(parent)


def _password_key(password: str, salt: bytes) -> bytes:
    password = unicodedata.normalize("NFC", password)
    if not 10 <= len(password) <= 16 or any(unicodedata.category(c).startswith("C") for c in password):
        raise ContainerError("Password must contain 10–16 non-control characters")
    return hash_secret_raw(password.encode("utf-8"), salt, ARGON_TIME, ARGON_MEMORY_KIB, ARGON_LANES, 32, Type.ID)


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
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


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


class Container:
    def __init__(self, root: Path, cid: bytes, mek: bytes, header: dict):
        self.root, self.cid, self.mek, self.header = root, cid, mek, header

    @classmethod
    def create(cls, root: str | Path, password: str) -> tuple["Container", str]:
        root = Path(root)
        if root.exists() and any(root.iterdir()):
            raise ContainerError("Target directory is not empty")
        root.mkdir(parents=True, exist_ok=True)
        (root / "chunks").mkdir()
        cid, mek, recovery, salt = (secrets.token_bytes(n) for n in (16, 32, 32, 16))
        params = {"memory_kib": ARGON_MEMORY_KIB, "time": ARGON_TIME, "lanes": ARGON_LANES, "salt": _b64(salt)}
        header = {"format": FORMAT, "container_id": cid.hex(), "kdf": params,
                  "password": _seal(_password_key(password, salt), cid, "password", mek, _encode(params)),
                  "recovery": _seal(recovery, cid, "recovery", mek), "recovery_regenerations": 0}
        _atomic(root / "header.json", _encode(header))
        obj = cls(root, cid, mek, header)
        obj._commit({"files": {}, "folders": [], "trash": {}, "generation": 0})
        return obj, _recovery_text(recovery)

    @classmethod
    def unlock(cls, root: str | Path, *, password: str | None = None, recovery: str | None = None) -> "Container":
        root = Path(root)
        try:
            header = json.loads((root / "header.json").read_bytes())
            if header["format"] != FORMAT or len(bytes.fromhex(header["container_id"])) != 16:
                raise ValueError()
            cid = bytes.fromhex(header["container_id"])
            if (password is None) == (recovery is None):
                raise ContainerError("Provide exactly one credential")
            if password is not None:
                params = header["kdf"]
                if (params["memory_kib"], params["time"], params["lanes"]) != (ARGON_MEMORY_KIB, ARGON_TIME, ARGON_LANES):
                    raise ContainerError("Unsupported KDF parameters")
                mek = _open(_password_key(password, _un64(params["salt"])), cid, "password", header["password"], _encode(params))
            else:
                mek = _open(_recovery_bytes(recovery), cid, "recovery", header["recovery"])
            if len(mek) != 32:
                raise ValueError()
            obj = cls(root, cid, mek, header)
            obj._manifest()
            return obj
        except ContainerError:
            raise
        except Exception as exc:
            raise ContainerError("Cannot unlock or container is damaged") from exc

    def _manifest(self) -> dict:
        slots = []
        for name in ("slot0.json", "slot1.json"):
            path = self.root / name
            if path.exists():
                try:
                    rec = json.loads(path.read_bytes())
                    plain = _open(self.mek, self.cid, "manifest", rec["envelope"])
                    data = json.loads(plain)
                    if data["generation"] == rec["generation"] and isinstance(data["files"], dict):
                        slots.append(data)
                except Exception:
                    continue
        if not slots:
            raise ContainerError("No valid committed manifest")
        return max(slots, key=lambda x: x["generation"])

    def _commit(self, manifest: dict) -> None:
        rec = {"generation": manifest["generation"], "envelope": _seal(self.mek, self.cid, "manifest", _encode(manifest))}
        _atomic(self.root / f"slot{manifest['generation'] % 2}.json", _encode(rec))

    def list_files(self) -> list[str]:
        return sorted(self._manifest()["files"])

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
    def import_file(self, source: str | Path, name: str | None = None) -> None:
        source = Path(source)
        name = _logical_path(name or source.name)
        manifest = self._manifest()
        self._require_parent(manifest, name)
        if name in manifest.get("folders", []):
            raise ContainerError("Path is a folder")
        version, fek = secrets.token_bytes(16), secrets.token_bytes(32)
        size = source.stat().st_size
        count = max(1, (size + CHUNK - 1) // CHUNK)
        chunks = []
        with source.open("rb") as stream:
            total = 0
            for i in range(count):
                plain = stream.read(CHUNK)
                expected = min(CHUNK, size - total)
                if len(plain) != expected:
                    raise ContainerError("Source changed during import")
                key = _derive(fek, self.cid, b"chunk", version + i.to_bytes(8, "big"))
                aad = LABEL + self.cid + version + i.to_bytes(8, "big") + count.to_bytes(8, "big") + size.to_bytes(8, "big") + len(plain).to_bytes(4, "big")
                chunk_name = version.hex() + f"-{i:016x}.bin"
                _atomic(self.root / "chunks" / chunk_name, AESGCM(key).encrypt(ZERO_NONCE, plain, aad))
                chunks.append(chunk_name)
                total += len(plain)
            if stream.read(1) or total != size:
                raise ContainerError("Source changed during import")
        old = manifest["files"].get(name)
        history = [] if old is None else old.get("history", []) + [old["current"]]
        entry = {"version": version.hex(), "size": size, "chunks": chunks,
                 "fek": _seal(self.mek, self.cid, "fek", fek, version)}
        manifest["files"][name] = {"current": entry, "history": history}
        manifest["generation"] += 1
        self._commit(manifest)

    def read_file(self, name: str, destination: str | Path) -> None:
        try:
            name = _logical_path(name)
            entry = self._manifest()["files"][name]["current"]
            version, size = bytes.fromhex(entry["version"]), entry["size"]
            fek = _open(self.mek, self.cid, "fek", entry["fek"], version)
            count = len(entry["chunks"])
            if count != max(1, (size + CHUNK - 1) // CHUNK):
                raise ContainerError("Invalid chunk count")
            destination = Path(destination)
            tmp = destination.with_name(destination.name + ".pending-" + secrets.token_hex(8))
            try:
                with tmp.open("xb") as out:
                    total = 0
                    for i, chunk_name in enumerate(entry["chunks"]):
                        if chunk_name != version.hex() + f"-{i:016x}.bin":
                            raise ContainerError("Invalid chunk identity")
                        cipher = (self.root / "chunks" / chunk_name).read_bytes()
                        key = _derive(fek, self.cid, b"chunk", version + i.to_bytes(8, "big"))
                        expected = min(CHUNK, size - total)
                        aad = LABEL + self.cid + version + i.to_bytes(8, "big") + count.to_bytes(8, "big") + size.to_bytes(8, "big") + expected.to_bytes(4, "big")
                        plain = AESGCM(key).decrypt(ZERO_NONCE, cipher, aad)
                        if len(plain) != expected:
                            raise ContainerError("Invalid chunk length")
                        out.write(plain)
                        total += len(plain)
                    out.flush()
                    os.fsync(out.fileno())
                if total != size:
                    raise ContainerError("Invalid file length")
                os.replace(tmp, destination)
            finally:
                tmp.unlink(missing_ok=True)
        except ContainerError:
            raise
        except Exception as exc:
            raise ContainerError("File missing or damaged") from exc

    def _verify_entry(self, entry: dict) -> None:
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
                if chunk_name != version.hex() + f"-{i:016x}.bin":
                    raise ValueError()
                expected = min(CHUNK, size - total)
                aad = LABEL + self.cid + version + i.to_bytes(8, "big") + count.to_bytes(8, "big") + size.to_bytes(8, "big") + expected.to_bytes(4, "big")
                key = _derive(fek, self.cid, b"chunk", version + i.to_bytes(8, "big"))
                plain = AESGCM(key).decrypt(ZERO_NONCE, (self.root / "chunks" / chunk_name).read_bytes(), aad)
                if len(plain) != expected:
                    raise ValueError()
                total += len(plain)
            if total != size:
                raise ValueError()
        except Exception as exc:
            raise ContainerError("Stored file is damaged") from exc

    def verify(self) -> None:
        manifest = self._manifest()
        entries = list(manifest["files"].values())
        entries.extend(item["file"] for item in manifest.get("trash", {}).values())
        for item in entries:
            self._verify_entry(item["current"])
            for version in item.get("history", []):
                self._verify_entry(version)

    @_writer
    def create_backup(self, destination: str | Path) -> None:
        destination = Path(destination).resolve()
        root = self.root.resolve()
        if destination == root or root in destination.parents or destination in root.parents:
            raise ContainerError("Backup must be outside the container")
        if destination.exists():
            raise ContainerError("Backup destination already exists")
        self.verify()
        staging = destination.with_name(destination.name + ".pending-" + secrets.token_hex(8))
        try:
            shutil.copytree(root, staging)
            for path in staging.rglob("*"):
                if path.is_file():
                    with path.open("rb+") as stream:
                        os.fsync(stream.fileno())
            Container(staging, self.cid, self.mek, self.header).verify()
            os.replace(staging, destination)
        finally:
            if staging.exists():
                shutil.rmtree(staging)

    @staticmethod
    def restore_backup(backup: str | Path, destination: str | Path, password: str, recovery: str) -> None:
        backup, destination = Path(backup).resolve(), Path(destination).resolve()
        if destination.exists() or backup == destination or backup in destination.parents or destination in backup.parents:
            raise ContainerError("Restore destination must be a new separate directory")
        password_view = Container.unlock(backup, password=password)
        recovery_view = Container.unlock(backup, recovery=recovery)
        if not hmac.compare_digest(password_view.mek, recovery_view.mek):
            raise ContainerError("Credentials do not match this backup")
        password_view.verify()
        staging = destination.with_name(destination.name + ".pending-" + secrets.token_hex(8))
        try:
            shutil.copytree(backup, staging)
            Container.unlock(staging, password=password).verify()
            os.replace(staging, destination)
        finally:
            if staging.exists():
                shutil.rmtree(staging)

    @_writer
    def change_password(self, current: str, new: str) -> None:
        verified = Container.unlock(self.root, password=current)
        if not hmac.compare_digest(verified.mek, self.mek):
            raise ContainerError("Wrong current password")
        salt = secrets.token_bytes(16)
        params = {"memory_kib": ARGON_MEMORY_KIB, "time": ARGON_TIME, "lanes": ARGON_LANES, "salt": _b64(salt)}
        header = dict(verified.header)
        header["kdf"] = params
        header["password"] = _seal(_password_key(new, salt), self.cid, "password", self.mek, _encode(params))
        _atomic(self.root / "header.json", _encode(header))
        self.header = header

    @_writer
    def regenerate_recovery(self, current_password: str) -> str:
        verified = Container.unlock(self.root, password=current_password)
        if not hmac.compare_digest(verified.mek, self.mek):
            raise ContainerError("Wrong current password")
        if verified.header["recovery_regenerations"] >= 3:
            raise ContainerError("Recovery regeneration limit reached")
        secret = secrets.token_bytes(32)
        header = dict(verified.header)
        header["recovery"] = _seal(secret, self.cid, "recovery", self.mek)
        header["recovery_regenerations"] += 1
        _atomic(self.root / "header.json", _encode(header))
        self.header = header
        return _recovery_text(secret)
