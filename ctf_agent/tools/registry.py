"""Tool registry and contract validation."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Literal

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError

from ..contracts import ToolSpec
from ..errors import ConfigError
from .base import BaseTool


class ToolRegistry:
    def __init__(
        self,
        tools: Iterable[BaseTool],
        *,
        profile: Literal["production", "test"] = "production",
        strict_contracts: bool = True,
        project_root: str | Path | None = None,
    ):
        self.profile = profile
        self.project_root = Path(project_root or Path.cwd()).resolve()
        self._tools: dict[str, BaseTool] = {}
        for tool in tools:
            spec = tool.spec()
            self._validate_spec(spec, strict_contracts)
            if spec.tool_id in self._tools:
                raise ConfigError(f"duplicate tool id: {spec.tool_id}")
            self._tools[spec.tool_id] = tool

    def _validate_spec(self, spec: ToolSpec, strict_contracts: bool) -> None:
        if self.profile == "production" and spec.tool_id == "fixture.replay":
            raise ConfigError("fixture.replay is a test-only tool")
        try:
            Draft202012Validator.check_schema(spec.input_schema)
            Draft202012Validator.check_schema(spec.output_schema)
        except SchemaError as exc:
            raise ConfigError(f"invalid JSON schema for {spec.tool_id}: {exc.message}") from exc
        if strict_contracts:
            ref = spec.contract_test_ref.split("::", 1)[0]
            path = Path(ref)
            if not path.is_absolute():
                path = self.project_root / path
            if not path.is_file():
                raise ConfigError(
                    f"contract_test_ref for {spec.tool_id} is not a runnable test file: {ref}"
                )

    def get(self, tool_id: str) -> BaseTool | None:
        return self._tools.get(tool_id)

    def has(self, tool_id: str) -> bool:
        return tool_id in self._tools

    def specs(self) -> list[ToolSpec]:
        return [self._tools[key].spec() for key in sorted(self._tools)]

    def tool_ids(self) -> list[str]:
        return sorted(self._tools)

    def validate_arguments(self, tool_id: str, arguments: dict[str, Any]) -> None:
        tool = self.get(tool_id)
        if tool is None:
            raise ConfigError(f"unknown tool: {tool_id}")
        try:
            Draft202012Validator(tool.spec().input_schema).validate(arguments)
        except ValidationError as exc:
            raise ConfigError(f"invalid arguments for {tool_id}: {exc.message}") from exc

    def summaries(self, *, include_schema: bool = False) -> list[dict[str, Any]]:
        result = []
        for spec in self.specs():
            item = {
                "tool_id": spec.tool_id,
                "version": spec.version,
                "description": spec.description,
                "risk_level": spec.risk_level.value,
                "evidence_class": spec.evidence_class.value,
                "scope_tags": spec.scope_tags,
                "scope_check": spec.scope_check.value,
                "side_effect_class": spec.side_effect_class.value,
                "max_output_bytes": spec.max_output_bytes,
                "max_preview_bytes": spec.max_preview_bytes,
                "retry_policy": spec.retry_policy.model_dump(mode="json"),
                "planning": spec.planning.model_dump(mode="json") if spec.planning else None,
            }
            if include_schema:
                item["input_schema"] = spec.input_schema
            result.append(item)
        return result
