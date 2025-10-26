"""Interface for prompting GPT-5 and validating beautifier responses."""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

from jsonschema import Draft7Validator, ValidationError
from openai import OpenAI, OpenAIError

LOG = logging.getLogger(__name__)

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "beautifier_response.schema.json"

with SCHEMA_PATH.open("r", encoding="utf-8") as schema_file:
    RESPONSE_SCHEMA: Dict[str, Any] = json.load(schema_file)

PROMPT_TEMPLATE = """
You are a reverse-engineering assistant specializing in decompiled
MIPS R3000A (PlayStation 1) assembly extracted from PSExe binaries.
You analyze C output from Ghidra’s decompiler and produce clear,
human-readable identifiers.

Context and conventions:
- Architecture: MIPS R3000A (32-bit, big-endian)
- Source: Decompiled PSExe from Ghidra
- Registers:
  • a0–a3 → function arguments
  • v0/v1 → return values
  • sp → stack pointer
  • s0–s7 → saved registers
- Ignore compiler artifacts like DAT_, FUN_, LAB_, local_
- Derive intent from pointer use and calls
- Output **only valid JSON** following this schema:

{schema}

Input Decompiled Code:


{code}

Return the JSON object only — no extra text or commentary.
"""


class BeautifierError(RuntimeError):
    """Base exception for GPT beautifier issues."""


class SchemaValidationError(BeautifierError):
    """Raised when the model returns malformed or invalid JSON."""

    def __init__(self, errors: list[str], payload: str) -> None:
        message = f"Response did not validate against schema: {errors}"
        super().__init__(message)
        self.errors = errors
        self.payload = payload


@dataclass
class BeautifierResult:
    """Structured response returned by the GPT beautifier."""

    new_function_name: str
    summary_comment: str
    variables: list[dict[str, str]]
    raw: Dict[str, Any]
    prompt: str

    def to_dict(self) -> Dict[str, Any]:
        """Return a serializable representation of the beautifier result."""
        payload = dict(self.raw)
        # Ensure derived fields align with explicit dataclass values.
        payload["new_function_name"] = self.new_function_name
        payload["summary_comment"] = self.summary_comment
        payload["variables"] = self.variables
        return payload

    @classmethod
    def from_dict(cls, data: Dict[str, Any], prompt: Optional[str] = None) -> "BeautifierResult":
        """Instantiate from previously recorded beautifier data."""
        return cls(
            new_function_name=data["new_function_name"],
            summary_comment=data["summary_comment"],
            variables=data.get("variables", []),
            raw=data,
            prompt=prompt or "",
        )


class GptBeautifierClient:
    """Wrapper around the OpenAI API that enforces schema validation and retries."""

    def __init__(
        self,
        model: str = "gpt-5",
        *,
        api_key: Optional[str] = None,
        temperature: Optional[float] = None,
        max_retries: int = 3,
    ) -> None:
        self._client = OpenAI(api_key=api_key)
        self._model = model
        self._schema_validator = Draft7Validator(RESPONSE_SCHEMA)
        self._schema_text = json.dumps(RESPONSE_SCHEMA, indent=2)
        self._temperature = temperature
        self._max_retries = max(1, max_retries)

    def build_prompt(self, c_code: str) -> str:
        return PROMPT_TEMPLATE.format(schema=self._schema_text, code=c_code.strip())

    def request(self, c_code: str) -> BeautifierResult:
        prompt = self.build_prompt(c_code)
        last_error: Optional[Exception] = None

        for attempt in range(1, self._max_retries + 1):
            try:
                raw_json = self._invoke_model(prompt)
                data = self._parse_and_validate(raw_json)
                LOG.info("Beautifier succeeded on attempt %s.", attempt)
                return BeautifierResult(
                    new_function_name=data["new_function_name"],
                    summary_comment=data["summary_comment"],
                    variables=data.get("variables", []),
                    raw=data,
                    prompt=prompt,
                )
            except (OpenAIError, SchemaValidationError, json.JSONDecodeError) as exc:
                last_error = exc
                LOG.warning("Beautifier attempt %s failed: %s", attempt, exc)
                if attempt < self._max_retries:
                    time.sleep(min(2 ** attempt, 8))
        raise BeautifierError("Failed to obtain a valid beautifier response.") from last_error

    def _invoke_model(self, prompt: str) -> str:
        """Send prompt to GPT-5 and return the raw JSON string."""
        request_kwargs = {
            "model": self._model,
            "input": prompt,
        }
        if self._temperature is not None:
            request_kwargs["temperature"] = self._temperature
        response = self._client.responses.create(**request_kwargs)

        # Prefer the unified output_text helper when available.
        output_text = getattr(response, "output_text", None)
        if output_text:
            return output_text

        # New responses API returns a list of content blocks.
        outputs = getattr(response, "output", None) or []
        for item in outputs:
            content = getattr(item, "content", None)
            if not content:
                continue
            for block in content:
                text = getattr(block, "text", None)
                if text:
                    return text

        # Fallback for older SDKs that expose `choices`.
        choices = getattr(response, "choices", [])
        for choice in choices:
            message = choice.get("message", {})
            text = message.get("content")
            if text:
                return text

        raise BeautifierError("OpenAI response did not contain any text output.")

    def _parse_and_validate(self, payload: str) -> Dict[str, Any]:
        data = json.loads(payload)
        errors = [error.message for error in self._schema_validator.iter_errors(data)]
        if errors:
            raise SchemaValidationError(errors=errors, payload=payload)
        return data
