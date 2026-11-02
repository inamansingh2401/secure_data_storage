"""Small, dependency-free wire format shared by the Windows service and app."""

from __future__ import annotations

import json
import re

SERVICE_NAME = "SecurePendrivePrototypeSvc"
MAX_MESSAGE = 128
_SID = re.compile(r"S-1-(?:[0-9]+-)+[0-9]+\Z")


def pipe_name_for(sid: str, session_id: int) -> str:
    if (not isinstance(sid, str) or not _SID.fullmatch(sid) or
            type(session_id) is not int or not 0 <= session_id <= 0xFFFFFFFF):
        raise ValueError("Invalid Windows session identity")
    return f"SecurePendrivePrototype-{sid}-{session_id}"


def event_message(action: str) -> bytes:
    if action not in ("arrival", "removal"):
        raise ValueError("Invalid service device event")
    return json.dumps({"v": 1, "type": "device_event", "event": action},
                      separators=(",", ":")).encode("ascii") + b"\n"


def parse_event_message(message: bytes) -> str | None:
    if not message.endswith(b"\n") or len(message) > MAX_MESSAGE:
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
