"""UPS Core audit log and sensitive field redaction service."""
from __future__ import annotations

from collections.abc import Mapping
import json

from src.plugin_sdk import PluginContext

from ..constants import SENSITIVE_SECRET_KEYS


def redact_sensitive_mapping(payload: Mapping[str, object]) -> dict[str, object]:
    """递归脱敏字典中的所有敏感凭据字段，确保不进入日志、事件或 API 响应。"""
    sanitized: dict[str, object] = {}
    for key, value in payload.items():
        key_text = str(key)
        if key_text in SENSITIVE_SECRET_KEYS or "password" in key_text.lower() or "passphrase" in key_text.lower() or "secret" in key_text.lower():
            if value:
                sanitized[key_text] = "***REDACTED***"
            else:
                sanitized[key_text] = ""
        elif isinstance(value, Mapping):
            sanitized[key_text] = redact_sensitive_mapping(value)
        elif isinstance(value, list):
            sanitized[key_text] = [
                redact_sensitive_mapping(item) if isinstance(item, Mapping) else item
                for item in value
            ]
        else:
            sanitized[key_text] = value
    return sanitized


def write_audit(
    ctx: PluginContext,
    user_id: int | None,
    action: str,
    summary: Mapping[str, object],
) -> None:
    """将脱敏后的操作摘要写入宿主审计日志（必须在数据库事务外调用）。"""
    safe_summary = redact_sensitive_mapping(summary)
    detail = json.dumps(safe_summary, ensure_ascii=False, separators=(",", ":"))[:500]
    ctx.audit.write(int(user_id or 0), action, "", detail)
