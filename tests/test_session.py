import pytest
import shutil

from secure_pendrive.engine import Container, ContainerError
from secure_pendrive.session import SessionGuard


def test_session_guard_locks_on_removal(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", "correct horse")
    guard = SessionGuard(vault)
    assert guard.check()
    vault.root.rename(tmp_path / "removed")
    assert not guard.check()
    assert vault.closed
    with pytest.raises(ContainerError, match="locked"):
        vault.list_files()


def test_export_stops_if_container_disappears_between_chunks(tmp_path, monkeypatch):
    from secure_pendrive import engine

    monkeypatch.setattr(engine, "CHUNK", 4)
    vault, _ = Container.create(tmp_path / "vault", "correct horse")
    source = tmp_path / "source"
    source.write_bytes(b"ninebytes")
    vault.import_file(source, "item")
    destination = tmp_path / "destination"
    destination.write_bytes(b"keep")
    real_read = engine._bounded_bytes
    moved = False

    def remove_after_first_chunk(path, limit):
        nonlocal moved
        data = real_read(path, limit)
        if path.suffix == ".bin" and not moved:
            vault.root.rename(tmp_path / "removed")
            moved = True
        return data

    monkeypatch.setattr(engine, "_bounded_bytes", remove_after_first_chunk)
    with pytest.raises(ContainerError, match="disconnected"):
        vault.read_file("item", destination)
    assert destination.read_bytes() == b"keep"
    assert vault.closed
    assert not list(tmp_path.glob("destination.pending-*"))


def test_import_stops_if_container_disappears_between_chunks(tmp_path, monkeypatch):
    from secure_pendrive import engine

    monkeypatch.setattr(engine, "CHUNK", 4)
    vault, _ = Container.create(tmp_path / "vault", "correct horse")
    source = tmp_path / "source"
    source.write_bytes(b"ninebytes")
    real_atomic = engine._atomic
    moved = False

    def remove_header_after_first_chunk(path, data):
        nonlocal moved
        real_atomic(path, data)
        if path.suffix == ".bin" and not moved:
            (vault.root / "header.json").rename(vault.root / "header.removed")
            moved = True

    monkeypatch.setattr(engine, "_atomic", remove_header_after_first_chunk)
    with pytest.raises(ContainerError, match="disconnected"):
        vault.import_file(source, "item")
    assert vault.closed
    assert vault.root.exists()
    (vault.root / "header.removed").rename(vault.root / "header.json")
    assert Container.unlock(vault.root, password="correct horse").list_files() == []


def test_session_guard_locks_on_identity_change(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", "correct horse")
    guard = SessionGuard(vault)
    vault.root.rename(tmp_path / "old")
    replacement, _ = Container.create(tmp_path / "vault", "correct horse")
    assert replacement.cid != vault.cid
    assert not guard.check()
    assert vault.closed


def test_session_guard_rejects_copy_at_same_path(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", "correct horse")
    vault.root.rename(tmp_path / "old")
    shutil.copytree(tmp_path / "old", vault.root)
    assert not vault.guard.check()
    assert vault.closed


def test_session_guard_locks_on_malformed_header(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", "correct horse")
    (vault.root / "header.json").write_text("[]")
    assert not vault.guard.check()
    assert vault.closed


def test_session_guard_locks_when_chunks_directory_is_replaced(tmp_path):
    vault, _ = Container.create(tmp_path / "vault", "correct horse")
    (vault.root / "chunks").rename(vault.root / "old-chunks")
    (vault.root / "chunks").mkdir()
    assert not vault.guard.check()
    assert vault.closed
    with pytest.raises(ContainerError, match="locked"):
        vault.import_file(tmp_path / "source")
