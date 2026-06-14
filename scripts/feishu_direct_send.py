#!/opt/homebrew/bin/python3
from __future__ import annotations

import argparse
import json
import mimetypes
import os
import pathlib
import sys
import uuid
from typing import Any, Dict, List, Optional, Tuple
from urllib import error, parse, request


def load_account(account: str) -> Dict[str, Any]:
    cfg_path = pathlib.Path.home() / ".openclaw" / "openclaw.json"
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    feishu = ((data.get("channels") or {}).get("feishu") or {})
    accounts = feishu.get("accounts") or {}
    cfg = accounts.get(account)
    if not cfg:
        raise SystemExit(f"unknown feishu account: {account}")
    return cfg


def api_base(domain: str) -> str:
    if domain == "larksuite":
        return "https://open.larksuite.com"
    return "https://open.feishu.cn"


def http_json(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    body = None
    merged_headers = dict(headers or {})
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        merged_headers.setdefault("Content-Type", "application/json; charset=utf-8")
    req = request.Request(url, data=body, method=method, headers=merged_headers)
    try:
        with request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="ignore")
        raise SystemExit(f"{method} {url} failed: HTTP {exc.code} {detail[:400]}")
    except Exception as exc:
        raise SystemExit(f"{method} {url} failed: {exc}")


def build_multipart(
    field_name: str,
    file_path: pathlib.Path,
    *,
    extra_fields: Optional[Dict[str, str]] = None,
) -> Tuple[bytes, str]:
    boundary = f"----openclaw-{uuid.uuid4().hex}"
    filename = file_path.name
    mime = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    content = file_path.read_bytes()
    parts: List[bytes] = []
    for key, value in (extra_fields or {}).items():
        parts.extend(
            [
                f"--{boundary}\r\n".encode("utf-8"),
                f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode("utf-8"),
                value.encode("utf-8"),
                b"\r\n",
            ]
        )
    parts.extend(
        [
            f"--{boundary}\r\n".encode("utf-8"),
            f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'.encode("utf-8"),
            f"Content-Type: {mime}\r\n\r\n".encode("utf-8"),
            content,
            b"\r\n",
            f"--{boundary}--\r\n".encode("utf-8"),
        ]
    )
    return b"".join(parts), boundary


def tenant_access_token(cfg: Dict[str, Any]) -> Tuple[str, str]:
    base = api_base(cfg.get("domain") or "feishu")
    payload = {
        "app_id": cfg["appId"],
        "app_secret": cfg["appSecret"],
    }
    data = http_json(f"{base}/open-apis/auth/v3/tenant_access_token/internal", method="POST", payload=payload)
    token = data.get("tenant_access_token")
    if data.get("code") != 0 or not token:
        raise SystemExit(f"failed to get tenant_access_token: {json.dumps(data, ensure_ascii=False)[:400]}")
    return base, token


def resolve_receive(target: str) -> Tuple[str, str]:
    if ":" not in target:
        raise SystemExit(f"invalid target: {target}")
    kind, value = target.split(":", 1)
    if kind == "user":
        return "open_id", value
    if kind == "chat":
        return "chat_id", value
    raise SystemExit(f"unsupported target kind: {kind}")


def send_message(
    base: str,
    token: str,
    receive_id_type: str,
    receive_id: str,
    msg_type: str,
    content: Dict[str, Any],
) -> Dict[str, Any]:
    payload = {
        "receive_id": receive_id,
        "msg_type": msg_type,
        "content": json.dumps(content, ensure_ascii=False),
    }
    headers = {"Authorization": f"Bearer {token}"}
    data = http_json(
        f"{base}/open-apis/im/v1/messages?{parse.urlencode({'receive_id_type': receive_id_type})}",
        method="POST",
        headers=headers,
        payload=payload,
    )
    if data.get("code") != 0:
        raise SystemExit(f"failed to send {msg_type}: {json.dumps(data, ensure_ascii=False)[:400]}")
    return data


def upload_image(base: str, token: str, image_path: pathlib.Path) -> str:
    body, boundary = build_multipart("image", image_path, extra_fields={"image_type": "message"})
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": f"multipart/form-data; boundary={boundary}",
    }
    req = request.Request(
        f"{base}/open-apis/im/v1/images?image_type=message",
        data=body,
        method="POST",
        headers=headers,
    )
    try:
        with request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="ignore")
        raise SystemExit(f"image upload failed: HTTP {exc.code} {detail[:400]}")
    except Exception as exc:
        raise SystemExit(f"image upload failed: {exc}")
    image_key = ((data.get("data") or {}).get("image_key")) or ""
    if data.get("code") != 0 or not image_key:
        raise SystemExit(f"image upload failed: {json.dumps(data, ensure_ascii=False)[:400]}")
    return image_key


def upload_file(base: str, token: str, file_path: pathlib.Path) -> str:
    body, boundary = build_multipart(
        "file",
        file_path,
        extra_fields={
            "file_type": "stream",
            "file_name": file_path.name,
        },
    )
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": f"multipart/form-data; boundary={boundary}",
    }
    req = request.Request(
        f"{base}/open-apis/im/v1/files",
        data=body,
        method="POST",
        headers=headers,
    )
    try:
        with request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="ignore")
        raise SystemExit(f"file upload failed: HTTP {exc.code} {detail[:400]}")
    except Exception as exc:
        raise SystemExit(f"file upload failed: {exc}")
    file_key = ((data.get("data") or {}).get("file_key")) or ""
    if data.get("code") != 0 or not file_key:
        raise SystemExit(f"file upload failed: {json.dumps(data, ensure_ascii=False)[:400]}")
    return file_key


def main() -> None:
    ap = argparse.ArgumentParser(description="Send Feishu messages directly via the Feishu open API")
    ap.add_argument("--account", default="default")
    ap.add_argument("--target", required=True)
    ap.add_argument("--message", default="")
    ap.add_argument("--media")
    ap.add_argument("--file")
    args = ap.parse_args()

    cfg = load_account(args.account)
    base, token = tenant_access_token(cfg)
    receive_id_type, receive_id = resolve_receive(args.target)

    results = []
    if args.message:
        results.append(
            {
                "kind": "text",
                "result": send_message(
                    base,
                    token,
                    receive_id_type,
                    receive_id,
                    "text",
                    {"text": args.message},
                ),
            }
        )

    if args.media:
        media_path = pathlib.Path(args.media).expanduser().resolve()
        if not media_path.is_file():
            raise SystemExit(f"media file not found: {media_path}")
        image_key = upload_image(base, token, media_path)
        results.append(
            {
                "kind": "image",
                "image_key": image_key,
                "result": send_message(
                    base,
                    token,
                    receive_id_type,
                    receive_id,
                    "image",
                    {"image_key": image_key},
                ),
            }
        )

    if args.file:
        file_path = pathlib.Path(args.file).expanduser().resolve()
        if not file_path.is_file():
            raise SystemExit(f"file not found: {file_path}")
        file_key = upload_file(base, token, file_path)
        results.append(
            {
                "kind": "file",
                "file_key": file_key,
                "result": send_message(
                    base,
                    token,
                    receive_id_type,
                    receive_id,
                    "file",
                    {"file_key": file_key, "file_name": file_path.name},
                ),
            }
        )

    print(json.dumps({"ok": True, "results": results}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
