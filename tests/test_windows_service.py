import queue
import os
import secrets
import sys
import threading
import time

import pytest


pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows service only")


def test_service_queues_only_usb_arrival_and_removal():
    import win32con
    import win32service

    from secure_pendrive.windows_service import SecurePendriveService

    service = object.__new__(SecurePendriveService)
    service.pending = queue.Queue(maxsize=2)
    service.SvcOtherEx(win32service.SERVICE_CONTROL_DEVICEEVENT,
                       win32con.DBT_DEVICEARRIVAL, None)
    service.SvcOtherEx(win32service.SERVICE_CONTROL_DEVICEEVENT,
                       win32con.DBT_DEVICEREMOVECOMPLETE, None)
    service.SvcOtherEx(win32service.SERVICE_CONTROL_DEVICEEVENT, 12345, None)
    assert [service.pending.get_nowait(), service.pending.get_nowait()] == ["arrival", "removal"]
    assert service.pending.empty()


def test_service_sends_only_device_event_and_reverts_impersonation(monkeypatch):
    from secure_pendrive import windows_service
    from secure_pendrive.service_ipc import event_message

    calls = []

    class Handle:
        def Close(self):
            calls.append("closed")

    monkeypatch.setattr(windows_service.win32ts, "WTSEnumerateSessions",
                        lambda _server: ({"SessionId": 7, "WinStationName": "Console", "State": 0},))
    monkeypatch.setattr(windows_service.win32ts, "WTSQueryUserToken", lambda _id: Handle())
    monkeypatch.setattr(windows_service.win32security, "GetTokenInformation",
                        lambda *_args: ("sid", 0))
    monkeypatch.setattr(windows_service.win32security, "ConvertSidToStringSid",
                        lambda _sid: "S-1-5-21-1000")
    monkeypatch.setattr(windows_service.win32security, "ImpersonateLoggedOnUser",
                        lambda _token: calls.append("impersonated"))
    monkeypatch.setattr(windows_service.win32security, "RevertToSelf",
                        lambda: calls.append("reverted"))
    monkeypatch.setattr(windows_service.win32file, "CreateFile",
                        lambda path, *_args: calls.append(path) or Handle())
    monkeypatch.setattr(windows_service.win32file, "WriteFile",
                        lambda _pipe, payload: calls.append(payload) or (0, len(payload)))
    assert windows_service.send_device_event("removal") == 1
    assert event_message("removal") in calls
    assert calls.index("impersonated") < calls.index(event_message("removal")) < calls.index("reverted")
    assert calls.count("closed") == 2


def test_impersonated_service_sender_reaches_user_pipe(monkeypatch):
    from PySide6.QtCore import QCoreApplication
    import win32api
    import win32security

    from secure_pendrive import windows_service
    from secure_pendrive.service_ipc import ServiceEventServer

    app = QCoreApplication.instance() or QCoreApplication([])
    server = ServiceEventServer(name="spv-service-test-" + secrets.token_hex(8),
                                pid_provider=os.getpid)
    if not server.available:
        pytest.skip("Windows sandbox blocks user-restricted pipe creation")
    received = []
    server.device_event.connect(received.append)
    monkeypatch.setattr(windows_service.win32ts, "WTSEnumerateSessions",
                        lambda _server: ({"SessionId": 7, "WinStationName": "Console", "State": 0},))
    monkeypatch.setattr(windows_service.win32ts, "WTSQueryUserToken",
                        lambda _id: win32security.OpenProcessToken(
                            win32api.GetCurrentProcess(), win32security.TOKEN_QUERY |
                            win32security.TOKEN_DUPLICATE | win32security.TOKEN_IMPERSONATE
                        ))
    monkeypatch.setattr(windows_service, "pipe_name_for", lambda _sid, _session: server.name)
    try:
        results = []
        worker = threading.Thread(target=lambda: results.append(windows_service.send_device_event("arrival")),
                                  daemon=True)
        worker.start()
        deadline = time.monotonic() + 5
        while worker.is_alive() and time.monotonic() < deadline:
            app.processEvents()
            time.sleep(0.01)
        worker.join(timeout=0.1)
        assert not worker.is_alive(), "Service sender did not finish"
        assert results == [1]
        app.processEvents()
        assert received == ["arrival"]
    finally:
        server.close()
