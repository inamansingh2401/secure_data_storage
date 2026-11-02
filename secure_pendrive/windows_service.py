"""Windows SCM service prototype: signal USB changes without opening vaults.

The unsigned prototype installer does not install this service. Installation,
signed packaging, and real USB/IPC tests remain release gates.
"""

from __future__ import annotations

import queue
import threading

import pywintypes
import servicemanager
import win32con
import win32event
import win32file
import win32gui
import win32gui_struct
import win32security
import win32service
import win32serviceutil
import win32ts

from .service_protocol import SERVICE_NAME, event_message, pipe_name_for

_USB_INTERFACE = "{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
_VOLUME_INTERFACE = "{53F5630D-B6BF-11D0-94F2-00A0C91EFB8B}"


def send_device_event(action: str) -> int:
    """Notify every signed-in user app; no vault or secret enters this process."""
    payload = event_message(action)
    delivered = 0
    for session in win32ts.WTSEnumerateSessions(win32ts.WTS_CURRENT_SERVER_HANDLE):
        session_id = session["SessionId"]
        token = pipe = None
        impersonating = False
        try:
            token = win32ts.WTSQueryUserToken(session_id)
            sid = win32security.ConvertSidToStringSid(
                win32security.GetTokenInformation(token, win32security.TokenUser)[0]
            )
            pipe_path = "\\\\.\\pipe\\" + pipe_name_for(sid, session_id)
            win32security.ImpersonateLoggedOnUser(token)
            impersonating = True
            pipe = win32file.CreateFile(pipe_path, win32con.GENERIC_WRITE, 0, None,
                                        win32con.OPEN_EXISTING, win32con.FILE_ATTRIBUTE_NORMAL, None)
            error, written = win32file.WriteFile(pipe, payload)
            if error == 0 and written == len(payload):
                delivered += 1
        except pywintypes.error:
            # No user token or no listening app in this session.
            pass
        finally:
            if pipe is not None:
                pipe.Close()
            if impersonating:
                win32security.RevertToSelf()
            if token is not None:
                token.Close()
    return delivered


class SecurePendriveService(win32serviceutil.ServiceFramework):
    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = "Secure Pendrive Prototype Device Service"
    _svc_description_ = "Signals USB changes to the signed-in Secure Pendrive application."

    def __init__(self, args):
        super().__init__(args)
        self.stop_handle = win32event.CreateEvent(None, 0, 0, None)
        self.notifications = []
        self.pending = queue.Queue(maxsize=64)
        self.stopping = threading.Event()
        for interface in (_USB_INTERFACE, _VOLUME_INTERFACE):
            record = win32gui_struct.PackDEV_BROADCAST_DEVICEINTERFACE(interface)
            self.notifications.append(win32gui.RegisterDeviceNotification(
                self.ssh, record, win32con.DEVICE_NOTIFY_SERVICE_HANDLE
            ))

    def GetAcceptedControls(self):
        return super().GetAcceptedControls() | win32service.SERVICE_CONTROL_DEVICEEVENT

    def SvcOtherEx(self, control, event_type, data):
        if control != win32service.SERVICE_CONTROL_DEVICEEVENT:
            return
        action = {win32con.DBT_DEVICEARRIVAL: "arrival",
                  win32con.DBT_DEVICEREMOVECOMPLETE: "removal"}.get(event_type)
        if action is not None:
            try:
                self.pending.put_nowait(action)
            except queue.Full:
                pass

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.stopping.set()
        win32event.SetEvent(self.stop_handle)

    def _send_loop(self):
        while not self.stopping.is_set():
            try:
                action = self.pending.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                send_device_event(action)
            except Exception as exc:
                servicemanager.LogErrorMsg(
                    f"Secure Pendrive device notification failed: {type(exc).__name__}: {str(exc)[:200]}"
                )

    def SvcDoRun(self):
        worker = threading.Thread(target=self._send_loop, name="spv-device-events", daemon=True)
        worker.start()
        win32event.WaitForSingleObject(self.stop_handle, win32event.INFINITE)
        self.stopping.set()
        worker.join(timeout=3)
        for notification in self.notifications:
            win32gui.UnregisterDeviceNotification(notification)


def main():
    win32serviceutil.HandleCommandLine(SecurePendriveService)


if __name__ == "__main__":
    main()
