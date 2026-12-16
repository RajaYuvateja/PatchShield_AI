"""Optional live-LLM patch synthesis (Gemini or OpenAI) with JSON-schema constrained output."""
import json

import httpx
from pydantic import BaseModel, Field, ValidationError

from .. import config


class LLMPatch(BaseModel):
    patched_code: str = Field(min_length=1)
    imports: list[str] = []
    explanation: str
    regression_assertion: str = ""


SCHEMA = {"type": "object", "properties": {
    "patched_code": {"type": "string"}, "imports": {"type": "array", "items": {"type": "string"}},
    "explanation": {"type": "string"}, "regression_assertion": {"type": "string"}},
    "required": ["patched_code", "imports", "explanation", "regression_assertion"], "additionalProperties": False}

SYSTEM = ("You are a secure-coding assistant. You receive ONE code region (a function or statement) with deterministic "
          "scanner findings. Return the smallest change that removes the vulnerability while preserving behaviour. "
          "`patched_code` must be the complete replacement of the given region (same indentation, same signature). "
          "List any new top-level modules needed in `imports` (module names only). "
          "`regression_assertion` is one pytest assert proving the exploit is blocked.")


def provider():
    if config.GEMINI_API_KEY:
        return "gemini"
    if config.OPENAI_API_KEY:
        return "openai"
    return None


def _prompt(code, findings, imports, feedback):
    fl = "\n".join(f"- {f['rule_id']} {f['cwe']} line {f['line']}: {f['message']}" for f in findings)
    p = f"Findings:\n{fl}\n\nFile imports:\n{chr(10).join(imports)}\n\nRegion to replace:\n```python\n{code}```\n"
    if feedback:
        p += f"\nYour previous patch FAILED verification. Fix it. Failure output:\n{feedback[:3000]}\n"
    return p


def synthesize(code, findings, imports, feedback=None) -> LLMPatch:
    prompt, prov = _prompt(code, findings, imports, feedback), provider()
    with httpx.Client(timeout=config.LLM_TIMEOUT) as c:
        if prov == "gemini":
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{config.GEMINI_MODEL}:generateContent"
            gs = {k: v for k, v in SCHEMA.items() if k != "additionalProperties"}
            r = c.post(url, params={"key": config.GEMINI_API_KEY}, json={
                "systemInstruction": {"parts": [{"text": SYSTEM}]},
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                "generationConfig": {"responseMimeType": "application/json", "responseSchema": gs, "temperature": 0}})
            r.raise_for_status()
            text = r.json()["candidates"][0]["content"]["parts"][0]["text"]
        else:
            r = c.post("https://api.openai.com/v1/chat/completions",
                       headers={"Authorization": f"Bearer {config.OPENAI_API_KEY}"},
                       json={"model": config.OPENAI_MODEL, "temperature": 0,
                             "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}],
                             "response_format": {"type": "json_schema",
                                                 "json_schema": {"name": "patch", "strict": True, "schema": SCHEMA}}})
            r.raise_for_status()
            text = r.json()["choices"][0]["message"]["content"]
    try:
        return LLMPatch.model_validate(json.loads(text))
    except (ValidationError, json.JSONDecodeError) as e:
        raise ValueError(f"LLM returned invalid structured output: {e}") from e
