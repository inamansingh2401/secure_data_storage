import json
import os
import secrets
import sys

import pytest

from secure_pendrive.engine import ContainerError
from secure_pendrive.service_ipc import (
    ServiceEventServer, current_pipe_name, event_message, parse_event_message, pipe_name_for,
)


def test_service_message_is_bounded_and_strict():
    assert parse_event_message(event_message("arrival")) == "arrival"
    assert parse_event_message(event_message("removal")) == "removal"
    assert parse_event_message(b"{}\n") is None
    assert parse_event_message(json.dumps({"v": True, "type": "device_event",
                                           "event": "arrival"}).encode() + b"\n") is None
    assert parse_event_message(event_message("arrival") + b"extra") is None
    assert parse_event_message(b"x" * 129) is None
    with pytest.raises(ContainerError):
        event_message("unlock")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows user sessions only")
def test_pipe_name_uses_user_sid_and_session():
    name = current_pipe_name()
    assert name.startswith("SecurePendrivePrototype-S-1-")
    assert pipe_name_for("S-1-5-21-1000", 7).endswith("-7")
    with pytest.raises(ContainerError):
        pipe_name_for("../../escape", 7)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows named pipes only")
def test_pipe_accepts_expected_process_and_rejects_other_pid():
    from PySide6.QtCore import QCoreApplication
    from PySide6.QtNetwork import QLocalSocket

    app = QCoreApplication.instance() or QCoreApplication([])
    servers = []
    try:
        for expected_pid, delivered in ((os.getpid(), True), (os.getpid() + 100000, False)):
            server = ServiceEventServer(name="spv-test-" + secrets.token_hex(8),
                                        pid_provider=lambda pid=expected_pid: pid)
            servers.append(server)
            if not server.available:
                pytest.skip("Windows sandbox blocks user-restricted pipe creation")
            received = []
            server.device_event.connect(received.append)
            client = QLocalSocket()
            client.connectToServer(server.name)
            assert client.waitForConnected(2000)
            client.write(event_message("removal"))
            client.waitForBytesWritten(2000)
            for _ in range(8):
                app.processEvents()
            assert received == (["removal"] if delivered else [])
            client.close()
    finally:
        for server in servers:
            server.close()
