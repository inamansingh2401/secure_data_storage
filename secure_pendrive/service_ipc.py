"""One-way, process-checked Windows service notifications for the user app.

Only device signals cross this pipe. The service never receives a container
key, host unlock secret, password, recovery key, or plaintext.
"""

from __future__ import annotations

import json
import re
import sys

from PySide6.QtCore import QObject, Signal
from PySide6.QtNetwork import QLocalServer

from .engine import ContainerError

SERVICE_NAME = "SecurePendrivePrototypeSvc"
_MAX_MESSAGE = 128
_SID = re.compile(r"S-1-(?:[0-9]+-)+[0-9]+\Z")


def pipe_name_for(sid: str, session_id: int) -> str:
    if not _SID.fullmatch(sid) or not isinstance(session_id, int) or not 0 <= session_id <= 0xFFFFFFFF:
        raise ContainerError("Invalid Windows session identity")
    return f"SecurePendrivePrototype-{sid}-{session_id}"


def current_pipe_name() -> str:
    if sys.platform != "win32":
        raise ContainerError("Service communication requires Windows")
    import win32api
    import win32security

    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    try:
        sid = win32security.ConvertSidToStringSid(
            win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        )
        session_id = win32security.GetTokenInformation(token, win32security.TokenSessionId)
        return pipe_name_for(sid, session_id)
    finally:
        token.Close()


def running_service_pid() -> int | None:
    """Return the SCM-reported process ID only while our service is running."""
    if sys.platform != "win32":
        return None
    import pywintypes
    import win32service

    manager = service = None
    try:
        manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        service = win32service.OpenService(manager, SERVICE_NAME, win32service.SERVICE_QUERY_STATUS)
        state = win32service.QueryServiceStatusEx(service)
        if state["CurrentState"] == win32service.SERVICE_RUNNING:
            return state["ProcessId"] or None
    except pywintypes.error:
        pass
    finally:
        if service is not None:
            service.Close()
        if manager is not None:
            manager.Close()
    return None


def _client_pid(socket) -> int | None:
    if sys.platform != "win32":
        return None
    import pywintypes
    import win32pipe

    try:
        return win32pipe.GetNamedPipeClientProcessId(int(socket.socketDescriptor()))
    except (pywintypes.error, TypeError, ValueError):
        return None


def event_message(action: str) -> bytes:
    if action not in ("arrival", "removal"):
        raise ContainerError("Invalid service device event")
    return json.dumps({"v": 1, "type": "device_event", "event": action},
                      separators=(",", ":")).encode("ascii") + b"\n"


def parse_event_message(message: bytes) -> str | None:
    if not message.endswith(b"\n") or len(message) > _MAX_MESSAGE:
        return None
    try:
        value = json.loads(message[:-1])
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if (not isinstance(value, dict) or set(value) != {"v", "type", "event"} or
            type(value["v"]) is not int or value["v"] != 1 or value["type"] != "device_event" or
            value["event"] not in ("arrival", "removal")):
        return None
    return value["event"]


class ServiceEventServer(QObject):
    device_event = Signal(str)

    def __init__(self, parent=None, *, name: str | None = None, pid_provider=None):
        super().__init__(parent)
        self.server = QLocalServer(self)
        self.server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
        self.server.setMaxPendingConnections(8)
        self._sockets = {}
        self.pid_provider = pid_provider or running_service_pid
        self.name = name or current_pipe_name()
        self.available = self.server.listen(self.name)
        if self.available:
            self.server.newConnection.connect(self._accept)

    def _accept(self):
        while self.server.hasPendingConnections():
            socket = self.server.nextPendingConnection()
            expected = self.pid_provider()
            if not expected or _client_pid(socket) != expected:
                socket.abort()
                socket.deleteLater()
                continue
            self._sockets[socket] = bytearray()
            socket.readyRead.connect(lambda peer=socket: self._read(peer))
            socket.disconnected.connect(lambda peer=socket: self._drop(peer))
            self._read(socket)

    def _read(self, socket):
        if socket not in self._sockets:
            return
        buffer = self._sockets[socket]
        buffer.extend(bytes(socket.readAll()))
        if len(buffer) > _MAX_MESSAGE:
            socket.abort()
            self._drop(socket)
            return
        if b"\n" in buffer:
            action = parse_event_message(bytes(buffer))
            if action is not None:
                self.device_event.emit(action)
            socket.disconnectFromServer()
            self._drop(socket)

    def _drop(self, socket):
        self._sockets.pop(socket, None)
        socket.deleteLater()

    def close(self):
        for socket in tuple(self._sockets):
            socket.abort()
            self._drop(socket)
        self.server.close()
