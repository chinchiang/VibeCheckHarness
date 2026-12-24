# SPDX-License-Identifier: Apache-2.0
"""#312: the secret store of Z3 is a file that only its owner reads, and no refusal of it quotes a value (docs/08 section 5.3)."""

import os

import pytest

from vibecheck.keys.secret_store import MAX_BYTES, SecretStore

SECRET = "hunter2-hunter2"
POSIX = pytest.mark.skipif(os.name != "posix", reason="Windows has no such permission bits")


def store(tmp_path, text, mode=0o600):
    path = tmp_path / "secrets.json"
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


def refusal(path):
    try:
        SecretStore(path)
    except ValueError as error:
        return str(error)
    return None


def test_a_reference_has_its_value(tmp_path):
    secrets = SecretStore(store(tmp_path, f'{{"vault://a": "{SECRET}"}}'))
    assert secrets.get("vault://a") == SECRET and SECRET not in repr(secrets)
    with pytest.raises(ValueError, match="does not have vault://b") as error:
        secrets.get("vault://b")
    assert str(tmp_path) not in str(error.value)


@pytest.mark.parametrize("text, problem", [
    (f'{{"a": "{SECRET}"', "strict JSON"), (f'{{"a": "x", "a": "{SECRET}"}}', "strict JSON"), ('{"a": 1e999}', "strict JSON"),
    (f'["{SECRET}"]', "references to texts"), (f'{{"a": {{"b": "{SECRET}"}}}}', "references to texts"), ('{"a": ""}', "references to texts"),
    ('{"a": 1}', "references to texts"), pytest.param(" " * (MAX_BYTES + 1), "larger", id="too-large")])      # an id of 1 MiB does not fit a Windows environment
def test_a_store_that_is_not_one(tmp_path, text, problem):
    said = refusal(store(tmp_path, text))
    assert said is not None and problem in said and SECRET not in said and "1e999" not in said


def test_a_store_that_is_not_there(tmp_path):
    assert "cannot read the secret store" in (refusal(tmp_path / "missing.json") or "")


@POSIX
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o620, 0o610])
def test_a_store_that_others_can_reach(tmp_path, mode):
    assert "only that user" in (refusal(store(tmp_path, f'{{"a": "{SECRET}"}}', mode)) or "")


@POSIX
def test_a_store_of_somebody_else(tmp_path, monkeypatch):
    path = store(tmp_path, f'{{"a": "{SECRET}"}}')
    owner = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: owner + 1)
    assert "must belong" in (refusal(path) or "")


@POSIX
def test_a_store_that_is_a_link_or_no_file(tmp_path):
    path = store(tmp_path, f'{{"a": "{SECRET}"}}')
    (tmp_path / "link").symlink_to(path)
    os.mkfifo(tmp_path / "pipe", 0o600)
    assert refusal(tmp_path / "link") is not None and "not a file" in (refusal(tmp_path / "pipe") or "")
    assert refusal(tmp_path) is not None
