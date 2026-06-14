#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
from typing import Any, Dict, Optional, Tuple

from hackerone_api import HackerOneApiError
from hackerone_mcp_enhanced import call_tool, list_tools

SERVER_INFO = {"name": "hackerone", "version": "2.0.0"}
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
FRAMING_NDJSON = "ndjson"
FRAMING_CONTENT_LENGTH = "content-length"



def _parse_json_line(line: bytes) -> Dict[str, Any]:
    return json.loads(line.decode("utf-8", errors="strict").strip())



def _read_content_length_message(first_line: bytes) -> Optional[Dict[str, Any]]:
    headers: Dict[str, str] = {}
    pending = first_line
    while True:
        line = pending if pending is not None else sys.stdin.buffer.readline()
        pending = None
        if not line:
            return None if not headers else {}
        if line in (b"\r\n", b"\n"):
            break
        text = line.decode("utf-8", errors="replace").strip()
        if ":" not in text:
            continue
        key, value = text.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    length = int(headers.get("content-length", "0") or "0")
    if length <= 0:
        return {}
    body = sys.stdin.buffer.read(length)
    if not body:
        return None
    return json.loads(body.decode("utf-8"))



def _read_message() -> Tuple[Optional[Dict[str, Any]], str]:
    while True:
        line = sys.stdin.buffer.readline()
        if not line:
            return None, FRAMING_NDJSON
        if line in (b"\r\n", b"\n"):
            continue
        stripped = line.lstrip()
        if stripped.startswith((b"{", b"[")):
            return _parse_json_line(line), FRAMING_NDJSON
        return _read_content_length_message(line), FRAMING_CONTENT_LENGTH



def _write_message(payload: Dict[str, Any], framing: str) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if framing == FRAMING_NDJSON:
        sys.stdout.buffer.write(body + b"\n")
        sys.stdout.buffer.flush()
        return
    sys.stdout.buffer.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii"))
    sys.stdout.buffer.write(body)
    sys.stdout.buffer.flush()



def _result(message_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": message_id, "result": result}



def _error(message_id: Any, code: int, message: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    payload: Dict[str, Any] = {"jsonrpc": "2.0", "id": message_id, "error": {"code": code, "message": message}}
    if data is not None:
        payload["error"]["data"] = data
    return payload



def _tool_result(payload: Dict[str, Any], *, is_error: bool = False) -> Dict[str, Any]:
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    result: Dict[str, Any] = {
        "content": [{"type": "text", "text": text}],
        "structuredContent": payload,
        "isError": is_error,
    }
    return result



def _handle_initialize(message_id: Any, params: Dict[str, Any]) -> Dict[str, Any]:
    protocol_version = params.get("protocolVersion") or DEFAULT_PROTOCOL_VERSION
    return _result(
        message_id,
        {
            "protocolVersion": protocol_version,
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO,
            "instructions": "Use tools/list to inspect the HackerOne MCP surface and tools/call to execute authenticated HackerOne operations.",
        },
    )



def _handle_tools_list(message_id: Any) -> Dict[str, Any]:
    return _result(message_id, {"tools": list_tools()})



def _handle_tools_call(message_id: Any, params: Dict[str, Any]) -> Dict[str, Any]:
    tool_name = params.get("name")
    if not tool_name:
        return _error(message_id, -32602, "Missing tool name")
    arguments = params.get("arguments") or {}
    try:
        payload = call_tool(str(tool_name), dict(arguments))
    except HackerOneApiError as exc:
        return _result(message_id, _tool_result({"ok": False, "error": exc.to_dict()}, is_error=True))
    except Exception as exc:
        return _result(
            message_id,
            _tool_result({"ok": False, "error": {"type": "internal_error", "message": str(exc)}}, is_error=True),
        )
    return _result(message_id, _tool_result(payload))



def _dispatch(message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    message_id = message.get("id")
    method = message.get("method")
    params = message.get("params") or {}

    if method == "initialize":
        return _handle_initialize(message_id, params)
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return _result(message_id, {})
    if method == "tools/list":
        return _handle_tools_list(message_id)
    if method == "tools/call":
        return _handle_tools_call(message_id, params)
    if method in {"resources/list", "prompts/list"}:
        return _result(message_id, {"resources" if method.startswith("resources") else "prompts": []})
    return _error(message_id, -32601, f"Method not found: {method}")



def main() -> None:
    while True:
        message, framing = _read_message()
        if message is None:
            break
        if not message:
            continue
        response = _dispatch(message)
        if response is not None and "id" in response:
            _write_message(response, framing)


if __name__ == '__main__':
    main()
