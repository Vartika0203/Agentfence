from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from jsonschema import validators
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .security import validate_schema


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class UpstreamConfig(StrictModel):
    id: str = Field(min_length=1, max_length=32)
    command: str = Field(min_length=1, max_length=512)
    args: list[str] = Field(default_factory=list, max_length=64)
    cwd: str | None = None
    env: dict[str, str] = Field(default_factory=dict)

    @field_validator("id")
    @classmethod
    def validate_id(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
            raise ValueError("id must contain only letters, numbers, underscores, and hyphens")
        return value

    @field_validator("command")
    @classmethod
    def validate_command(cls, value: str) -> str:
        if "\x00" in value or not value.strip():
            raise ValueError("command must be a non-empty executable name")
        return value

    @field_validator("args")
    @classmethod
    def validate_args(cls, value: list[str]) -> list[str]:
        if any("\x00" in part for part in value):
            raise ValueError("arguments cannot contain NUL bytes")
        return value

    @field_validator("env")
    @classmethod
    def validate_env(cls, value: dict[str, str]) -> dict[str, str]:
        for key, item in value.items():
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) or "\x00" in item:
                raise ValueError("invalid environment variable entry")
        return value


class GatewayConfig(StrictModel):
    version: Literal[1]
    host: Literal["127.0.0.1"] = "127.0.0.1"
    port: int = Field(default=8765, ge=1024, le=65535)
    database: str = "data/agentfence.sqlite3"
    max_arguments_bytes: int = Field(default=32768, ge=256, le=262144)
    max_result_bytes: int = Field(default=131072, ge=1024, le=1048576)
    upstreams: list[UpstreamConfig] = Field(min_length=1, max_length=1)

    @field_validator("database")
    @classmethod
    def validate_database(cls, value: str) -> str:
        if not value or "\x00" in value:
            raise ValueError("database must be a valid path")
        return value

    @model_validator(mode="after")
    def validate_upstream_ids(self) -> GatewayConfig:
        ids = [entry.id for entry in self.upstreams]
        if len(ids) != len(set(ids)):
            raise ValueError("upstream ids must be unique")
        return self


class ArgumentCondition(StrictModel):
    path: str = Field(min_length=1, max_length=256)
    operator: Literal[
        "equals",
        "not_equals",
        "contains",
        "starts_with",
        "ends_with",
        "path_under",
        "exists",
        "missing",
    ]
    value: Any = None

    @field_validator("path")
    @classmethod
    def validate_path(cls, value: str) -> str:
        parts = value.split(".")
        if len(parts) > 24 or any(
            not re.fullmatch(r"(?:[A-Za-z_][A-Za-z0-9_-]*|[0-9]+)", part)
            for part in parts
        ):
            raise ValueError("argument path must use dot-separated object keys and array indexes")
        return value

    @model_validator(mode="after")
    def validate_condition(self) -> ArgumentCondition:
        if self.operator in {"exists", "missing"}:
            if self.value is not None:
                raise ValueError("exists and missing conditions do not take a value")
        elif self.operator in {"contains", "starts_with", "ends_with", "path_under"}:
            if not isinstance(self.value, str) or not self.value:
                raise ValueError(f"{self.operator} requires a non-empty string value")
        elif isinstance(self.value, (dict, list)):
            raise ValueError("equals conditions must use a JSON scalar value")
        if self.operator == "path_under":
            if not Path(self.value).expanduser().is_absolute():
                raise ValueError("path_under must use an absolute directory path")
        return self


class PolicyRule(StrictModel):
    id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=80)
    upstream: str = Field(min_length=1, max_length=32)
    tool: str = Field(min_length=1, max_length=128)
    action: Literal["allow", "block"]
    conditions: list[ArgumentCondition] = Field(default_factory=list, max_length=4)
    arguments_schema: dict[str, Any] | None = None

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("rule name cannot be blank")
        return value.strip()

    @field_validator("id")
    @classmethod
    def validate_id(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
            raise ValueError("rule id must contain only letters, numbers, underscores, and hyphens")
        return value


class PolicyFile(StrictModel):
    version: Literal[2]
    rules: list[PolicyRule] = Field(default_factory=list, max_length=1000)

    @model_validator(mode="after")
    def unique_rule_ids(self) -> PolicyFile:
        ids = [rule.id for rule in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("rule ids must be unique")
        return self


def read_yaml(path: Path) -> Any:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"could not load YAML file {path}: {exc}") from exc


def load_gateway_config(path: Path) -> GatewayConfig:
    raw = read_yaml(path)
    return GatewayConfig.model_validate(raw)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _migrate_v1_policy(raw: dict[str, Any]) -> dict[str, Any]:
    """Convert the original exact-tool allow/ask/deny policy to the rule model.

    Old ``ask`` rules become explicit block rules. The old default is intentionally
    discarded so unmatched tools always fail closed.
    """
    migrated: list[dict[str, Any]] = []
    for item in raw.get("rules", []):
        if not isinstance(item, dict):
            continue
        upstream = str(item.get("upstream", ""))
        tool = str(item.get("tool", ""))
        decision = item.get("decision")
        if decision not in {"allow", "deny", "ask"} or not upstream or not tool:
            continue
        key = hashlib.sha256(f"{upstream}\0{tool}".encode()).hexdigest()[:12]
        rule: dict[str, Any] = {
            "id": f"legacy-{key}",
            "name": f"Migrated {upstream}/{tool} {decision}",
            "upstream": upstream,
            "tool": tool,
            "action": "allow" if decision == "allow" else "block",
        }
        if item.get("arguments_schema") is not None:
            rule["arguments_schema"] = item["arguments_schema"]
        migrated.append(rule)
    return {"version": 2, "rules": migrated}


def _lookup_argument(arguments: Any, path: str) -> tuple[bool, Any]:
    current = arguments
    for segment in path.split("."):
        if isinstance(current, dict) and segment in current:
            current = current[segment]
        elif isinstance(current, list) and segment.isdigit():
            index = int(segment)
            if index >= len(current):
                return False, None
            current = current[index]
        else:
            return False, None
    return True, current


def _strict_equal(actual: Any, expected: Any) -> bool:
    if isinstance(actual, bool) or isinstance(expected, bool):
        return type(actual) is type(expected) and actual == expected
    if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
        return actual == expected
    return type(actual) is type(expected) and actual == expected


def _condition_matches(
    condition: ArgumentCondition,
    arguments: dict[str, Any],
    base_directory: Path,
) -> bool:
    found, actual = _lookup_argument(arguments, condition.path)
    operator = condition.operator
    if operator == "exists":
        return found
    if operator == "missing":
        return not found
    if not found:
        return False
    expected = condition.value
    if operator == "equals":
        return _strict_equal(actual, expected)
    if operator == "not_equals":
        return not _strict_equal(actual, expected)
    if operator == "contains":
        if isinstance(actual, str):
            return expected in actual
        if isinstance(actual, list):
            return any(_strict_equal(item, expected) for item in actual)
        return False
    if operator == "starts_with":
        return isinstance(actual, str) and actual.startswith(expected)
    if operator == "ends_with":
        return isinstance(actual, str) and actual.endswith(expected)
    if operator == "path_under":
        if not isinstance(actual, str) or "\x00" in actual:
            return False
        try:
            root = Path(expected).expanduser().resolve(strict=False)
            candidate = Path(actual).expanduser()
            if not candidate.is_absolute():
                candidate = base_directory / candidate
            candidate = candidate.resolve(strict=False)
            candidate.relative_to(root)
            return True
        except (OSError, RuntimeError, ValueError):
            return False
    return False


class PolicySnapshot:
    def __init__(self, data: PolicyFile):
        for rule in data.rules:
            if rule.arguments_schema is not None:
                try:
                    validator_type = validators.validator_for(rule.arguments_schema)
                    validator_type.check_schema(rule.arguments_schema)
                except Exception as exc:
                    raise ValueError(f"invalid arguments_schema for rule {rule.id}") from exc
        self.data = data
        self.rules = tuple(data.rules)
        self._by_tool: dict[tuple[str, str], list[PolicyRule]] = {}
        for rule in self.rules:
            self._by_tool.setdefault((rule.upstream, rule.tool), []).append(rule)
        self.digest = hashlib.sha256(
            canonical_json(data.model_dump(mode="json")).encode("utf-8")
        ).hexdigest()

    def rules_for(self, upstream: str, tool: str) -> tuple[PolicyRule, ...]:
        return tuple(self._by_tool.get((upstream, tool), ()))

    def rule_by_id(self, rule_id: str) -> PolicyRule | None:
        return next((rule for rule in self.rules if rule.id == rule_id), None)

    def matching_rules(
        self,
        upstream: str,
        tool: str,
        arguments: dict[str, Any],
        *,
        base_directory: Path | None = None,
    ) -> tuple[PolicyRule, ...]:
        base_directory = base_directory or Path.cwd()
        matches: list[PolicyRule] = []
        for rule in self.rules_for(upstream, tool):
            if not all(
                _condition_matches(condition, arguments, base_directory)
                for condition in rule.conditions
            ):
                continue
            if rule.arguments_schema is not None and validate_schema(
                arguments, rule.arguments_schema
            ) is not None:
                continue
            matches.append(rule)
        return tuple(matches)

    def decide(
        self,
        upstream: str,
        tool: str,
        arguments: dict[str, Any],
        *,
        base_directory: Path | None = None,
    ) -> tuple[str, PolicyRule | None, str]:
        matches = self.matching_rules(
            upstream, tool, arguments, base_directory=base_directory
        )
        block_rule = next((rule for rule in matches if rule.action == "block"), None)
        if block_rule is not None:
            return "block", block_rule, f"matched block rule {block_rule.id}"
        allow_rule = next((rule for rule in matches if rule.action == "allow"), None)
        if allow_rule is not None:
            return "allow", allow_rule, f"matched allow rule {allow_rule.id}"
        return "block", None, "no matching allow rule; default block"

    def can_allow_tool(self, upstream: str, tool: str) -> bool:
        rules = self.rules_for(upstream, tool)
        if any(
            rule.action == "block" and not rule.conditions and rule.arguments_schema is None
            for rule in rules
        ):
            return False
        return any(rule.action == "allow" for rule in rules)


def load_policy(path: Path) -> PolicySnapshot:
    raw = read_yaml(path)
    if isinstance(raw, dict) and raw.get("version") == 1:
        raw = _migrate_v1_policy(raw)
    return PolicySnapshot(PolicyFile.model_validate(raw))
