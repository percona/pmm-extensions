# Copyright (C) 2026 Percona LLC
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

"""Test that no form of a step's secrets stays in a text."""

import base64
import json
import shlex
from collections.abc import Callable
from urllib.parse import quote, quote_plus, urlencode

import pytest
from pydantic import SecretStr

from app.extensions.apps.shared.om.scrub import scrub_secrets, SCRUBBED

_KEY_ID = "AKIACANARY0000000001"
_SECRET_KEY = "canary/se'cret+k%y=0001"
_KEY = (SecretStr(_KEY_ID), SecretStr(_SECRET_KEY))


@pytest.mark.parametrize(
    "text",
    [
        f"id {_KEY_ID} key {_SECRET_KEY}",
        json.dumps({"id": _KEY_ID, "key": _SECRET_KEY}),
        json.dumps({"id": _KEY_ID, "key": _SECRET_KEY}).replace("/", "\\/"),
        shlex.join(["put", _KEY_ID, _SECRET_KEY]),
        f"/put/{quote(_KEY_ID)}/{quote(_SECRET_KEY)}",
        f"/put/{quote(_KEY_ID, safe='')}/{quote_plus(_SECRET_KEY)}",
        urlencode({"id": _KEY_ID, "key": _SECRET_KEY}),
        repr({"id": _KEY_ID, "key": _SECRET_KEY}),
    ],
    ids=["plain", "json", "json-slash", "shell", "url", "url-all", "form", "repr"],
)
def test_both_halves_of_a_key_are_removed(text: str) -> None:
    """Remove the id and the secret from a text, however it quotes them."""
    scrubbed = scrub_secrets(text, _KEY)

    assert scrubbed.count(SCRUBBED) == len(_KEY)
    assert not any(part in scrubbed for part in ("CANARY", "canary", "cret", "0001"))


def test_a_secret_inside_another_leaves_no_rest() -> None:
    """Replace the longer secret first, whichever is given first."""
    scrubbed = scrub_secrets("key abcdef", [SecretStr("abc"), SecretStr("abcdef")])

    assert scrubbed == f"key {SCRUBBED}"


def test_a_key_that_go_escaped_is_removed() -> None:
    """Remove a key whose ``&``, ``<`` and ``>`` Go's JSON encoder escaped."""
    text = r'{"key":"canary\u0026\u003ccret\u003e/0001"}'

    scrubbed = scrub_secrets(text, [SecretStr("canary&<cret>/0001")])

    assert scrubbed == f'{{"key":"{SCRUBBED}"}}'


@pytest.mark.parametrize("encode", [base64.b64encode, base64.urlsafe_b64encode])
@pytest.mark.parametrize("before", ["", "a", "ab", "abc"])
@pytest.mark.parametrize("after", ["", "z", "yz"])
@pytest.mark.parametrize(
    "key", ["canary?>~~?>~secret", "canary?>~~?>~secre", "canary?>~~"]
)
def test_a_key_in_base64_is_removed(
    encode: Callable[[bytes], bytes], before: str, after: str, key: str
) -> None:
    """Remove a key from base64 wherever it stands in the encoded text."""
    encoded = encode(f"{before}{key}{after}".encode()).decode()

    scrubbed = scrub_secrets(f"body {encoded}", [SecretStr(key)])

    kept = scrubbed.removeprefix("body ").replace(SCRUBBED, "")
    assert SCRUBBED in scrubbed
    assert len(kept.rstrip("=")) <= len(encode(f"{before}{after}".encode())) + 2


def test_a_short_secret_does_not_match_unrelated_text() -> None:
    """Look for no base64 form so short that it says nothing about the secret."""
    encoded = base64.b64encode(b"abc").decode()

    assert scrub_secrets(f"id {encoded}", [SecretStr("abc")]) == f"id {encoded}"


@pytest.mark.parametrize("secrets", [[], [SecretStr("")]], ids=["none", "empty"])
def test_a_text_without_secrets_stays(secrets: list[SecretStr]) -> None:
    """Return the text as it is when there is nothing to look for."""
    assert scrub_secrets("the storage refused", secrets) == "the storage refused"
