from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from protonpass import ProtonPassSource, extract_field, parse_pass_ref


def test_parse_pass_ref_uri_and_default_field():
    ref = parse_pass_ref("pass://Personal/OpenAI")
    assert ref.vault == "Personal"
    assert ref.item == "OpenAI"
    assert ref.field == "password"
    assert ref.as_uri() == "pass://Personal/OpenAI/password"


def test_parse_pass_ref_explicit_field_and_url_encoding():
    ref = parse_pass_ref("pass://Work/Open%20AI/api%20key")
    assert ref.vault == "Work"
    assert ref.item == "Open AI"
    assert ref.field == "api key"


def test_parse_pass_ref_rejects_short():
    with pytest.raises(ValueError):
        parse_pass_ref("pass://only-one")


@pytest.mark.parametrize(
    "stdout, field, expected",
    [
        ('"hunter2"', "password", "hunter2"),
        (json.dumps({"password": "abc"}), "password", "abc"),
        (json.dumps({"item": {"password": "xyz"}}), "password", "xyz"),
        (
            json.dumps({"fields": [{"name": "password", "value": "from-list"}]}),
            "password",
            "from-list",
        ),
        ("bare-secret\n", "password", "bare-secret"),
        ("", "password", ""),
    ],
)
def test_extract_field(stdout, field, expected):
    assert extract_field(stdout, field) == expected


def test_fetch_unconfigured(tmp_path):
    result = ProtonPassSource().fetch({"enabled": True}, tmp_path)
    assert not result.ok
    assert result.error_kind is not None
    assert result.secrets == {}


def test_fetch_missing_binary(tmp_path, monkeypatch):
    source = ProtonPassSource()
    monkeypatch.setattr(source, "_resolve_binary", lambda cfg: "")
    result = source.fetch(
        {"enabled": True, "env": {"OPENAI_API_KEY": "pass://Personal/OpenAI"}},
        tmp_path,
    )
    assert result.error_kind.value == "binary_missing"
    assert result.secrets == {}


def test_fetch_resolves_mapped_secret(tmp_path, monkeypatch):
    source = ProtonPassSource()
    monkeypatch.setattr(source, "_resolve_binary", lambda cfg: "/usr/bin/pass-cli")

    def fake_run(argv, **kwargs):
        assert argv[0] == "/usr/bin/pass-cli"
        assert argv[-1] == "pass://Personal/OpenAI/password"
        return SimpleNamespace(returncode=0, stdout='{"password": "sk-test"}', stderr="")

    monkeypatch.setattr("protonpass.run_secret_cli", fake_run)
    result = source.fetch(
        {"enabled": True, "env": {"OPENAI_API_KEY": "pass://Personal/OpenAI"}},
        tmp_path,
    )
    assert result.ok
    assert result.secrets == {"OPENAI_API_KEY": "sk-test"}


def test_fetch_named_vault_uses_flags(tmp_path, monkeypatch):
    source = ProtonPassSource()
    monkeypatch.setattr(source, "_resolve_binary", lambda cfg: "pass-cli")
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        return SimpleNamespace(returncode=0, stdout="ok-secret", stderr="")

    monkeypatch.setattr("protonpass.run_secret_cli", fake_run)
    result = source.fetch(
        {
            "enabled": True,
            "env": {"OPENAI_API_KEY": "pass://My Vault/Open AI/password"},
        },
        tmp_path,
    )
    assert result.ok
    assert "--vault-name" in seen["argv"]
    assert "My Vault" in seen["argv"]
    assert result.secrets["OPENAI_API_KEY"] == "ok-secret"


def test_fetch_auth_failure_does_not_apply_partial(tmp_path, monkeypatch):
    source = ProtonPassSource()
    monkeypatch.setattr(source, "_resolve_binary", lambda cfg: "pass-cli")

    def fake_run(argv, **kwargs):
        return SimpleNamespace(returncode=1, stdout="", stderr="unauthorized: login required")

    monkeypatch.setattr("protonpass.run_secret_cli", fake_run)
    result = source.fetch(
        {
            "enabled": True,
            "env": {
                "OPENAI_API_KEY": "pass://Personal/OpenAI",
                "ANTHROPIC_API_KEY": "pass://Personal/Anthropic",
            },
        },
        tmp_path,
    )
    assert not result.ok
    assert result.error_kind.value == "auth_failed"
    assert result.secrets == {}


def test_disabled_by_default():
    source = ProtonPassSource()
    assert source.is_enabled({}) is False
    assert source.scheme == "pass"
    assert "PROTON_PASS_PERSONAL_ACCESS_TOKEN" in source.protected_env_vars({})
