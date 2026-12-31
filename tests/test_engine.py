import os
import json

import pytest

from secure_pendrive.engine import Container, ContainerError


PASSWORD = "correct horse"


def test_roundtrip_credentials_and_versions(tmp_path):
    root = tmp_path / "vault"
    vault, recovery = Container.create(root, PASSWORD)
    source = tmp_path / "input.bin"
    data = os.urandom(4 * 1024 * 1024 + 29)
    source.write_bytes(data)
    vault.import_file(source, "sample.bin")
    assert vault.list_files() == ["sample.bin"]
    out = tmp_path / "out.bin"
    Container.unlock(root, recovery=recovery).read_file("sample.bin", out)
    assert out.read_bytes() == data
    with pytest.raises(ContainerError):
        Container.unlock(root, password="wrongpass123")
    vault.change_password(PASSWORD, "new password")
    with pytest.raises(ContainerError):
        Container.unlock(root, password=PASSWORD)
    assert Container.unlock(root, password="new password").list_files() == ["sample.bin"]
    new_recovery = vault.regenerate_recovery("new password")
    with pytest.raises(ContainerError):
        Container.unlock(root, recovery=recovery)
    assert Container.unlock(root, recovery=new_recovery).list_files() == ["sample.bin"]
    source.write_bytes(b"second version")
    vault.import_file(source, "sample.bin")
    vault.read_file("sample.bin", out)
    assert out.read_bytes() == b"second version"
    assert len(vault._manifest()["files"]["sample.bin"]["history"]) == 1


def test_tamper_rejected_without_overwriting_destination(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", PASSWORD)
    source = tmp_path / "in"
    source.write_bytes(b"secret")
    vault.import_file(source)
    entry = vault._manifest()["files"]["in"]["current"]
    chunk = vault.root / "chunks" / entry["chunks"][0]
    damaged = bytearray(chunk.read_bytes())
    damaged[-1] ^= 1
    chunk.write_bytes(damaged)
    out = tmp_path / "out"
    out.write_bytes(b"keep")
    with pytest.raises(Exception):
        vault.read_file("in", out)
    assert out.read_bytes() == b"keep"


def test_damaged_latest_commit_recovers_previous(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", PASSWORD)
    source = tmp_path / "in"
    source.write_bytes(b"v1")
    vault.import_file(source)
    source.write_bytes(b"v2")
    vault.import_file(source)
    latest = vault.root / "slot0.json"  # generation 2
    latest.write_text("damaged")
    reopened = Container.unlock(vault.root, password=PASSWORD)
    out = tmp_path / "out"
    reopened.read_file("in", out)
    assert out.read_bytes() == b"v1"


def test_recovery_regeneration_limit(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", PASSWORD)
    for _ in range(3):
        vault.regenerate_recovery(PASSWORD)
    with pytest.raises(ContainerError, match="limit"):
        vault.regenerate_recovery(PASSWORD)


def test_setup_generates_unique_recovery_keys_and_encrypts_profile(tmp_path):
    first, first_key = Container.create(tmp_path / "first", PASSWORD)
    second, second_key = Container.create(tmp_path / "second", PASSWORD)
    assert first_key != second_key
    assert len(first_key.replace("-", "")) == 56
    first.set_profile("Naman", "My Space", "naman@example.com")
    first.close()
    second.close()
    password_view = Container.unlock(tmp_path / "first", password=PASSWORD)
    recovery_view = Container.unlock(tmp_path / "first", recovery=first_key)
    assert password_view.mek == recovery_view.mek
    assert recovery_view.profile()["vault_name"] == "My Space"
    assert b"naman@example.com" not in (tmp_path / "first" / "slot0.json").read_bytes()
    assert b"naman@example.com" not in (tmp_path / "first" / "slot1.json").read_bytes()
    assert first_key.encode() not in (tmp_path / "first" / "header.json").read_bytes()
    password_view.close()
    recovery_view.close()


def test_empty_file_and_wrong_recovery(tmp_path):
    vault, recovery = Container.create(tmp_path / "vault", PASSWORD)
    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    vault.import_file(empty)
    out = tmp_path / "out"
    vault.read_file("empty", out)
    assert out.read_bytes() == b""
    changed = ("B" if recovery[0] == "A" else "A") + recovery[1:]
    with pytest.raises(ContainerError):
        Container.unlock(vault.root, recovery=changed)


def test_metadata_tamper_rejected(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", PASSWORD)
    source = tmp_path / "in"
    source.write_bytes(b"data")
    vault.import_file(source)
    for slot in ("slot0.json", "slot1.json"):
        path = vault.root / slot
        payload = bytearray(path.read_bytes())
        payload[-5] ^= 1
        path.write_bytes(payload)
    with pytest.raises(ContainerError):
        Container.unlock(vault.root, password=PASSWORD)


def test_folders_rename_trash_and_restore(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", PASSWORD)
    vault.create_folder("docs")
    vault.create_folder("docs/work")
    source = tmp_path / "in"
    source.write_bytes(b"contents")
    vault.import_file(source, "docs/work/old.txt")
    vault.rename_file("docs/work/old.txt", "docs/work/new.txt")
    assert vault.list_folders() == ["docs", "docs/work"]
    assert vault.list_files() == ["docs/work/new.txt"]
    item_id = vault.move_to_trash("docs/work/new.txt")
    assert vault.list_files() == []
    assert vault.list_trash()[item_id] == "docs/work/new.txt"
    reopened = Container.unlock(vault.root, password=PASSWORD)
    assert reopened.restore_from_trash(item_id) == "docs/work/new.txt"
    out = tmp_path / "out"
    reopened.read_file("docs/work/new.txt", out)
    assert out.read_bytes() == b"contents"


def test_restore_conflict_and_path_validation(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", PASSWORD)
    source = tmp_path / "in"
    source.write_bytes(b"first")
    vault.import_file(source, "item")
    item_id = vault.move_to_trash("item")
    source.write_bytes(b"second")
    vault.import_file(source, "item")
    with pytest.raises(ContainerError, match="exists"):
        vault.restore_from_trash(item_id)
    assert item_id in vault.list_trash()
    for bad in ("../escape", "/absolute", "a//b", "a\\b"):
        with pytest.raises(ContainerError):
            vault.create_folder(bad)


def test_restore_old_version(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", PASSWORD)
    source = tmp_path / "in"
    source.write_bytes(b"first")
    vault.import_file(source, "item")
    source.write_bytes(b"second")
    vault.import_file(source, "item")
    assert vault.version_count("item") == 2
    vault.restore_version("item", 0)
    out = tmp_path / "out"
    vault.read_file("item", out)
    assert out.read_bytes() == b"first"
    with pytest.raises(ContainerError):
        vault.restore_version("item", -1)


def test_two_open_sessions_keep_sequential_changes(tmp_path):
    first, _ = Container.create(tmp_path / "vault", PASSWORD)
    second = Container.unlock(first.root, password=PASSWORD)
    first.create_folder("one")
    second.create_folder("two")
    assert Container.unlock(first.root, password=PASSWORD).list_folders() == ["one", "two"]


def test_backup_restore_requires_both_credentials_and_verifies_data(tmp_path):
    vault, recovery = Container.create(tmp_path / "vault", PASSWORD)
    source = tmp_path / "input"
    source.write_bytes(os.urandom(10000))
    vault.import_file(source, "item")
    backup = tmp_path / "backup"
    vault.create_backup(backup)
    with pytest.raises(ContainerError):
        Container.restore_backup(backup, tmp_path / "wrong", PASSWORD, "bad")
    restored_path = tmp_path / "restored"
    Container.restore_backup(backup, restored_path, PASSWORD, recovery)
    restored = Container.unlock(restored_path, password=PASSWORD)
    output = tmp_path / "output"
    restored.read_file("item", output)
    assert output.read_bytes() == source.read_bytes()


def test_corrupt_backup_cannot_restore(tmp_path):
    vault, recovery = Container.create(tmp_path / "vault", PASSWORD)
    source = tmp_path / "input"
    source.write_bytes(b"data")
    vault.import_file(source, "item")
    backup = tmp_path / "backup"
    vault.create_backup(backup)
    chunk = next((backup / "chunks").glob("*.bin"))
    chunk.write_bytes(b"corrupt")
    with pytest.raises(ContainerError):
        Container.restore_backup(backup, tmp_path / "restored", PASSWORD, recovery)
    assert not (tmp_path / "restored").exists()


def test_backup_rejects_changed_header_in_open_session(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", PASSWORD)
    header_path = vault.root / "header.json"
    header = json.loads(header_path.read_text())
    header["password"]["data"] = "tampered"
    header_path.write_text(json.dumps(header))
    assert vault.guard.check()  # The session identity alone does not authenticate it.
    with pytest.raises(ContainerError, match="header changed"):
        vault.create_backup(tmp_path / "backup")
    assert not (tmp_path / "backup").exists()


def test_create_requires_a_new_directory(tmp_path):
    target = tmp_path / "empty"
    target.mkdir()
    with pytest.raises(ContainerError, match="already exists"):
        Container.create(target, PASSWORD)
    assert list(target.iterdir()) == []


def test_invalid_passphrase_does_not_reserve_vault_directory(tmp_path):
    target = tmp_path / "vault"
    with pytest.raises(ContainerError, match="Password must"):
        Container.create(target, "short")
    assert not target.exists()


def test_interrupted_commit_keeps_last_valid_file(tmp_path, monkeypatch):
    from secure_pendrive import engine

    vault, _ = Container.create(tmp_path / "vault", PASSWORD)
    source = tmp_path / "input"
    source.write_bytes(b"committed")
    vault.import_file(source, "item")
    source.write_bytes(b"interrupted")
    real_atomic = engine._atomic

    def fail_commit(path, data):
        if path.name.startswith("slot"):
            raise OSError("simulated removal before commit")
        return real_atomic(path, data)

    monkeypatch.setattr(engine, "_atomic", fail_commit)
    with pytest.raises(OSError, match="simulated removal"):
        vault.import_file(source, "item")
    monkeypatch.setattr(engine, "_atomic", real_atomic)
    reopened = Container.unlock(vault.root, password=PASSWORD)
    output = tmp_path / "output"
    reopened.read_file("item", output)
    assert output.read_bytes() == b"committed"


def test_oversized_records_rejected_before_decryption(tmp_path):
    from secure_pendrive.engine import MAX_HEADER_BYTES

    vault, _ = Container.create(tmp_path / "vault", PASSWORD)
    (vault.root / "header.json").write_bytes(b"x" * (MAX_HEADER_BYTES + 1))
    with pytest.raises(ContainerError):
        Container.unlock(vault.root, password=PASSWORD)


def test_backup_excludes_unreferenced_chunks(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", PASSWORD)
    source = tmp_path / "input"
    source.write_bytes(b"tracked")
    vault.import_file(source, "item")
    (vault.root / "chunks" / "orphan.bin").write_bytes(b"unreferenced")
    backup = tmp_path / "backup"
    vault.create_backup(backup)
    assert not (backup / "chunks" / "orphan.bin").exists()
    assert len(list((backup / "chunks").glob("*.bin"))) == 1


def test_oversized_ciphertext_rejected(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", PASSWORD)
    source = tmp_path / "input"
    source.write_bytes(b"tracked")
    vault.import_file(source, "item")
    entry = vault._manifest()["files"]["item"]["current"]
    (vault.root / "chunks" / entry["chunks"][0]).write_bytes(b"x" * 100)
    with pytest.raises(ContainerError):
        vault.verify()


def test_recovery_counter_tamper_rejected(tmp_path):
    vault, recovery = Container.create(tmp_path / "vault", PASSWORD)
    header_path = vault.root / "header.json"
    header = json.loads(header_path.read_text())
    header["recovery_regenerations"] = 1
    header_path.write_text(json.dumps(header))
    with pytest.raises(ContainerError):
        Container.unlock(vault.root, password=PASSWORD)
    with pytest.raises(ContainerError):
        Container.unlock(vault.root, recovery=recovery)


def test_legacy_prototype_header_upgrades_on_recovery_rotation(tmp_path):
    from secure_pendrive import engine

    vault, recovery = Container.create(tmp_path / "vault", PASSWORD)
    header = dict(vault.header)
    for field in ("counter_auth", "header_mac_version", "header_mac"):
        header.pop(field)
    params = header["kdf"]
    password_key = engine._password_key(PASSWORD, engine._un64(params["salt"]))
    header["password"] = engine._seal(password_key, vault.cid, "password", vault.mek, engine._encode(params))
    header["recovery"] = engine._seal(engine._recovery_bytes(recovery), vault.cid, "recovery", vault.mek)
    (vault.root / "header.json").write_bytes(engine._encode(header))
    legacy = Container.unlock(vault.root, password=PASSWORD)
    assert Container.unlock(vault.root, recovery=recovery).mek == legacy.mek
    updated_recovery = legacy.regenerate_recovery(PASSWORD)
    assert Container.unlock(vault.root, recovery=updated_recovery).header["counter_auth"] == 1


def test_recovery_key_resets_forgotten_password(tmp_path):
    vault, recovery = Container.create(tmp_path / "vault", PASSWORD)
    source = tmp_path / "source.txt"
    source.write_text("kept")
    vault.import_file(source)
    vault.close()
    opened = Container.unlock(tmp_path / "vault", recovery=recovery)
    _, other_recovery = Container.create(tmp_path / "other", PASSWORD)
    with pytest.raises(ContainerError):
        opened.reset_password(other_recovery, "a brand new secret")
    opened.reset_password(recovery, "a brand new secret")
    with pytest.raises(ContainerError):
        Container.unlock(opened.root, password=PASSWORD)
    again = Container.unlock(opened.root, password="a brand new secret")
    again.read_file("source.txt", tmp_path / "out.txt")
    assert (tmp_path / "out.txt").read_text() == "kept"
    Container.unlock(opened.root, recovery=recovery).close()


@pytest.mark.parametrize("weak", ["aaaaaaaaaa", "1234567890", "password1234", "Password!!1", "qwertyuiop", "0987654321"])
def test_predictable_new_password_rejected(tmp_path, weak):
    with pytest.raises(ContainerError, match="less predictable"):
        Container.create(tmp_path / "vault", weak)
    assert not (tmp_path / "vault").exists()


def test_password_length_limits(tmp_path):
    long = "seven quiet otters borrow the lighthouse keys before winter now!"
    assert len(long) == 64
    vault, _ = Container.create(tmp_path / "vault", long)
    Container.unlock(vault.root, password=long).close()
    with pytest.raises(ContainerError, match="Password must"):
        vault.change_password(long, long + "x")


def test_damaged_newest_index_is_reported(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", PASSWORD)
    vault.create_folder("one")
    vault.create_folder("two")
    assert not vault.index_damaged
    newest = vault._manifest()["generation"] % 2
    (vault.root / f"slot{newest}.json").write_text("damaged")
    reopened = Container.unlock(vault.root, password=PASSWORD)
    assert reopened.index_damaged
    assert reopened.list_folders() == ["one"]


def test_new_vault_header_is_authenticated(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", PASSWORD)
    path = vault.root / "header.json"
    header = json.loads(path.read_text())
    header["unexpected"] = True
    path.write_text(json.dumps(header))
    with pytest.raises(ContainerError, match="authentication failed"):
        Container.unlock(vault.root, password=PASSWORD)


def test_export_write_failure_is_not_reported_as_damage(tmp_path, monkeypatch):
    from secure_pendrive import engine

    vault, _ = Container.create(tmp_path / "vault", PASSWORD)
    source = tmp_path / "source.txt"
    source.write_text("data")
    vault.import_file(source)

    def full(_descriptor):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(engine.os, "fsync", full)
    with pytest.raises(ContainerError, match="No space left"):
        vault.read_file("source.txt", tmp_path / "out.txt")
    assert not (tmp_path / "out.txt").exists()
