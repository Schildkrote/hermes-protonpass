"""Proton Pass (`pass-cli`) mapped secret source.

Resolves provider API keys from Proton Pass at process startup so they
do not have to live in plaintext in ``~/.hermes/.env``.

This is a *secret source*, not a browser autofill. It never injects login
passwords into the model context and never types into the desktop webview.

Config::

    secrets:
      protonpass:
        enabled: true
        env:
          OPENAI_API_KEY: "pass://Personal/OpenAI/password"

References:

* ``pass://<vault-or-share>/<item-or-id>``
* ``pass://<vault-or-share>/<item-or-id>/<field>``  (field defaults to password)

Auth is whatever ``pass-cli`` already uses. Put a personal access token in
``.env`` as ``PROTON_PASS_PERSONAL_ACCESS_TOKEN`` (or set
``secrets.protonpass.token_env``). ``fetch()`` never prompts.
"""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from agent.secret_sources.base import (
    ErrorKind,
    FetchResult,
    SecretSource,
    get_source_environment,
    is_valid_env_name,
    run_secret_cli,
)

_DEFAULT_TOKEN_ENV = "PROTON_PASS_PERSONAL_ACCESS_TOKEN"
_DEFAULT_BINARY = "pass-cli"
_DEFAULT_FIELD = "password"


@dataclass(frozen=True)
class PassRef:
    vault: str
    item: str
    field: str = _DEFAULT_FIELD

    def as_uri(self) -> str:
        return f"pass://{self.vault}/{self.item}/{self.field}"


def parse_pass_ref(raw: str) -> PassRef:
    """Parse ``pass://vault/item[/field]`` or ``vault/item[/field]``."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("empty Proton Pass reference")
    if text.startswith("pass://"):
        text = text[len("pass://") :]
    text = text.split("?", 1)[0]
    parts = [unquote(part) for part in text.split("/") if part]
    if len(parts) < 2:
        raise ValueError(
            f"invalid Proton Pass reference {raw!r}; "
            "expected pass://<vault>/<item>[/<field>]"
        )
    vault, item, *rest = parts
    field = rest[0] if rest else _DEFAULT_FIELD
    if not vault or not item or not field:
        raise ValueError(f"invalid Proton Pass reference {raw!r}")
    return PassRef(vault=vault, item=item, field=field)


def extract_field(stdout: str, field: str) -> str:
    """Pull a named field out of ``pass-cli item view`` stdout."""
    text = (stdout or "").strip()
    if not text:
        return ""
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError:
        return text
    if isinstance(data, str):
        return data.strip()
    if not isinstance(data, dict):
        return ""

    direct = data.get(field)
    if isinstance(direct, str) and direct.strip():
        return direct.strip()

    for key in ("item", "data", "content", "login"):
        nested = data.get(key)
        if isinstance(nested, dict):
            value = nested.get(field)
            if isinstance(value, str) and value.strip():
                return value.strip()
            fields = nested.get("fields")
            if isinstance(fields, list):
                found = _field_from_list(fields, field)
                if found:
                    return found

    fields = data.get("fields")
    if isinstance(fields, list):
        found = _field_from_list(fields, field)
        if found:
            return found
    return ""


def _field_from_list(fields: list, field: str) -> str:
    wanted = field.lower()
    for entry in fields:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or entry.get("type") or entry.get("label") or "").lower()
        if name != wanted:
            continue
        value = entry.get("value") or entry.get("data") or ""
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


class ProtonPassSource(SecretSource):
    name = "protonpass"
    label = "Proton Pass"
    shape = "mapped"
    scheme = "pass"

    def protected_env_vars(self, cfg: dict):
        token_env = str((cfg or {}).get("token_env") or _DEFAULT_TOKEN_ENV).strip()
        return frozenset({token_env or _DEFAULT_TOKEN_ENV})

    def config_schema(self) -> dict:
        return {
            "enabled": {"description": "Master switch", "default": False},
            "binary": {"description": "pass-cli path or name on PATH", "default": _DEFAULT_BINARY},
            "token_env": {
                "description": "Env var holding the Proton Pass personal access token",
                "default": _DEFAULT_TOKEN_ENV,
            },
            "env": {
                "description": "Map of ENV_VAR → pass://vault/item[/field]",
                "default": {},
            },
        }

    def remediation(self, kind, cfg: dict) -> str:
        if kind == ErrorKind.NOT_CONFIGURED:
            return (
                "Set secrets.protonpass.env and put a token in "
                f"{(cfg or {}).get('token_env') or _DEFAULT_TOKEN_ENV}, "
                "then `pass-cli login`."
            )
        if kind == ErrorKind.BINARY_MISSING:
            return (
                "Install pass-cli: `brew install protonpass/tap/pass-cli` "
                "or https://protonpass.github.io/pass-cli/get-started/installation/"
            )
        if kind in {ErrorKind.AUTH_FAILED, ErrorKind.AUTH_EXPIRED}:
            return (
                "Run `pass-cli login` (or set PROTON_PASS_PERSONAL_ACCESS_TOKEN) "
                "and grant the PAT vault access."
            )
        return super().remediation(kind, cfg)

    def fetch(self, cfg: dict, home_path: Path) -> FetchResult:
        result = FetchResult()
        cfg = cfg or {}
        mapping = cfg.get("env")
        if not isinstance(mapping, dict) or not mapping:
            result.error = (
                "secrets.protonpass.enabled is true but secrets.protonpass.env "
                "is empty. Map ENV_VAR → pass://vault/item[/field]."
            )
            result.error_kind = ErrorKind.NOT_CONFIGURED
            return result

        binary = self._resolve_binary(cfg)
        result.binary_path = Path(binary) if binary else None
        if not binary:
            result.error = (
                "secrets.protonpass.enabled is true but pass-cli was not found. "
                "Install it or set secrets.protonpass.binary."
            )
            result.error_kind = ErrorKind.BINARY_MISSING
            return result

        token_env = str(cfg.get("token_env") or _DEFAULT_TOKEN_ENV).strip() or _DEFAULT_TOKEN_ENV
        environ = get_source_environment()
        allow_env = [token_env]
        extra_env = None
        if token_env != _DEFAULT_TOKEN_ENV:
            token = str(environ.get(token_env) or "").strip()
            if token:
                extra_env = {_DEFAULT_TOKEN_ENV: token}

        for env_name, raw_ref in mapping.items():
            name = str(env_name or "").strip()
            if not is_valid_env_name(name):
                result.warnings.append(f"skipping invalid env name {env_name!r}")
                continue
            try:
                ref = parse_pass_ref(str(raw_ref or ""))
            except ValueError as exc:
                result.error = str(exc)
                result.error_kind = ErrorKind.REF_INVALID
                result.secrets = {}
                return result

            try:
                proc = run_secret_cli(
                    self._argv(binary, ref),
                    allow_env=allow_env,
                    extra_env=extra_env,
                    timeout=30,
                )
            except RuntimeError as exc:
                message = str(exc)
                result.error = message
                result.error_kind = (
                    ErrorKind.TIMEOUT if "timed out" in message else ErrorKind.BINARY_MISSING
                )
                result.secrets = {}
                return result

            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout or "").strip()[:240]
                low = err.lower()
                result.error = (
                    f"pass-cli item view failed for {ref.as_uri()}: {err or 'exit ' + str(proc.returncode)}"
                )
                if any(token in low for token in ("unauthor", "auth", "login", "token", "forbidden")):
                    result.error_kind = ErrorKind.AUTH_FAILED
                elif any(token in low for token in ("not found", "unknown", "no such")):
                    result.error_kind = ErrorKind.REF_INVALID
                else:
                    result.error_kind = ErrorKind.INTERNAL
                result.secrets = {}
                return result

            value = extract_field(proc.stdout, ref.field)
            if not value.strip():
                result.error = f"pass-cli returned an empty value for {ref.as_uri()}"
                result.error_kind = ErrorKind.EMPTY_VALUE
                result.secrets = {}
                return result
            result.secrets[name] = value
        return result

    def _resolve_binary(self, cfg: dict) -> str:
        configured = str(cfg.get("binary") or "").strip()
        if configured and os.path.isfile(configured) and os.access(configured, os.X_OK):
            return configured
        return shutil.which(configured or _DEFAULT_BINARY) or ""

    def _argv(self, binary: str, ref: PassRef) -> list[str]:
        # Official URI form: pass://SHARE_ID/ITEM_ID[/FIELD]
        # Named vault/title form uses flags so spaces work.
        if " " not in ref.vault and " " not in ref.item:
            return [
                binary,
                "item",
                "view",
                "--output",
                "json",
                "--",
                ref.as_uri(),
            ]
        return [
            binary,
            "item",
            "view",
            "--vault-name",
            ref.vault,
            "--item-title",
            ref.item,
            "--field",
            ref.field,
            "--output",
            "json",
        ]
