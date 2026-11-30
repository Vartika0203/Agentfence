from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from jsonschema import validators


SECRET_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
)
DANGEROUS_COMMAND_PATTERNS = (
    re.compile(r"(?:^|[;&|]\s*)rm\s+-[^\n]*r[^\n]*f\s+(?:/|~)(?:\s|$)", re.IGNORECASE),
    re.compile(r"\b(?:mkfs(?:\.[A-Za-z0-9]+)?|shutdown|reboot|poweroff)\b", re.IGNORECASE),
    re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash)\b", re.IGNORECASE),
)
TRAVERSAL_PATTERN = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")


class SecurityInputError(ValueError):
    pass


def json_bytes(value: Any) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise SecurityInputError("arguments must be JSON-compatible") from exc


def sha256_json(value: Any) -> str:
    return hashlib.sha256(json_bytes(value)).hexdigest()


def _walk(value: Any, depth: int = 0):
    if depth > 24:
        raise SecurityInputError("argument nesting is too deep")
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        if len(value) > 2048:
            raise SecurityInputError("argument object has too many properties")
        for key, item in value.items():
            if isinstance(key, str):
                yield key
            yield from _walk(item, depth + 1)
    elif isinstance(value, list):
        if len(value) > 2048:
            raise SecurityInputError("argument list is too long")
        for item in value:
            yield from _walk(item, depth + 1)
    elif value is None or isinstance(value, (bool, int, float)):
        return
    else:
        raise SecurityInputError("arguments must contain only JSON values")


def scan_arguments(arguments: dict[str, Any], max_bytes: int) -> tuple[int, str | None]:
    raw = json_bytes(arguments)
    if len(raw) > max_bytes:
        return len(raw), "arguments exceed the configured size limit"
    try:
        strings = tuple(_walk(arguments))
    except SecurityInputError as exc:
        return len(raw), str(exc)
    for text in strings:
        if any(pattern.search(text) for pattern in SECRET_PATTERNS):
            return len(raw), "secret-like material detected"
        if any(pattern.search(text) for pattern in DANGEROUS_COMMAND_PATTERNS):
            return len(raw), "destructive command pattern detected"
        if TRAVERSAL_PATTERN.search(text):
            return len(raw), "path traversal pattern detected"
    return len(raw), None


def validate_schema(value: Any, schema: dict[str, Any]) -> str | None:
    if not isinstance(schema, dict):
        return "tool supplied an invalid input schema"
    try:
        validator_type = validators.validator_for(schema)
        validator_type.check_schema(schema)
        errors = sorted(validator_type(schema).iter_errors(value), key=lambda err: list(err.path))
    except Exception:
        return "tool input schema could not be validated"
    if errors:
        path = ".".join(str(part) for part in errors[0].absolute_path)
        return f"arguments do not match the tool schema{f' at {path}' if path else ''}"
    return None


def scan_result(result: Any, max_bytes: int) -> str | None:
    try:
        raw = json_bytes(result)
        if len(raw) > max_bytes:
            return "tool result exceeds the configured size limit"
        strings = tuple(_walk(result))
    except SecurityInputError as exc:
        return str(exc)
    for text in strings:
        if any(pattern.search(text) for pattern in SECRET_PATTERNS):
            return "secret-like material detected in the tool result"
    return None
