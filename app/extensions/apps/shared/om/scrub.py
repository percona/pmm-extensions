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

"""Take a step's secrets out of text that is not under this app's control.

A host step reports fixed words, but what refuses or fails its dispatch, its
observation or its cancellation answers with its own text, which may quote the request.
"""

import base64
import json
import shlex
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from typing import Any
from urllib.parse import quote, quote_plus

from pydantic import SecretStr

__all__ = ["SCRUBBED", "scrub_secrets", "scrubbed_errors"]

#: What stands in the text where a secret was.
SCRUBBED = "[redacted]"
#: The text of the error that stands for one that could not be scrubbed.
_WITHHELD_ERROR = "an error is withheld, as it may hold a secret of the step"
#: How many characters of a secret's base64 form it takes to look for that form. Fewer
#: would also match text that has nothing to do with the secret.
_MIN_BASE64_LENGTH = 8
#: The characters Go's JSON encoder escapes although JSON does not ask for it.
_GO_ESCAPES = str.maketrans({"&": "\\u0026", "<": "\\u003c", ">": "\\u003e"})


def _base64_forms(value: str) -> set[str]:
    """Return a value as base64 shows it, alone or anywhere in a longer text.

    :param value: The value.
    :return: The padded form, and for each of the three positions the value can have
        in base64's groups of three bytes the characters that it alone decides; both
        in the standard and the URL alphabet.
    """
    raw = value.encode()
    forms: set[str] = set()
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        forms.add(encode(raw).decode())
        for shift in range(3):
            shifted = encode(bytes(shift) + raw).decode()
            # A character holds 6 bits: skip those the bytes on either side reach into.
            forms.add(shifted[-(-shift * 8 // 6) : (shift + len(raw)) * 8 // 6])
    return {form for form in forms if len(form) >= _MIN_BASE64_LENGTH}


def _forms(value: str) -> set[str]:
    """Return a value as written and as JSON, a shell, a URL or base64 would show it.

    :param value: The value.
    :return: Every form, without the quotes around it.
    """
    escaped = {
        json.dumps(value, ensure_ascii=ascii_only)[1:-1] for ascii_only in (True, False)
    }
    return {
        value,
        *escaped,
        *(form.replace("/", "\\/") for form in escaped),
        *(form.translate(_GO_ESCAPES) for form in escaped),
        shlex.quote(f" {value}")[2:-1],
        quote(value, safe=""),
        quote(value),
        quote_plus(value),
        *_base64_forms(value),
    }


def scrub_secrets(text: str, secrets: Iterable[SecretStr]) -> str:
    """Replace every secret in a text, also where the text quotes it.

    Every secret a step holds is to be given: a storage key is two of them. The text is
    to be given whole and cut afterwards: a cut through a secret leaves a part of it that
    no form matches.

    :param text: The text, such as an error's.
    :param secrets: The secrets; an empty one is passed over.
    :return: The text with :data:`SCRUBBED` in place of each form of each secret, a longer
        one first, so that no part of it stays.
    """
    forms: set[str] = set()
    for secret in secrets:
        if value := secret.get_secret_value():
            forms |= _forms(value)
    for form in sorted(forms, key=len, reverse=True):
        text = text.replace(form, SCRUBBED)
    return text


def _scrubbed(value: Any, secrets: Sequence[SecretStr]) -> Any:
    """Return a value with every secret replaced in each text it holds.

    :param value: A text, or dicts, lists and tuples of texts at any depth, as an error's
        detail may be. Any other value is returned as it is.
    :param secrets: The secrets.
    :return: The value without them.
    """
    if isinstance(value, str):
        return scrub_secrets(value, secrets)
    if isinstance(value, dict):
        return {
            _scrubbed(key, secrets): _scrubbed(item, secrets)
            for key, item in value.items()
        }
    if type(value) in (list, tuple):
        return type(value)(_scrubbed(item, secrets) for item in value)
    return value


def _scrub_error(error: BaseException, secrets: Sequence[SecretStr]) -> None:
    """Take secrets out of an error's arguments and attributes, and of its causes.

    :param error: The error, changed in place.
    :param secrets: The secrets.
    :raises Exception: Whatever an error raises that does not let its attributes change.
    """
    pending: list[BaseException | None] = [error]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        current.args = _scrubbed(current.args, secrets)
        pending += [current.__cause__, current.__context__]
        for name, value in list(vars(current).items()):
            if isinstance(value, BaseException):
                pending.append(value)
            else:
                setattr(current, name, _scrubbed(value, secrets))


@contextmanager
def scrubbed_errors(secrets: Sequence[SecretStr]) -> Iterator[None]:
    """Take secrets out of every error that leaves the block, and of its causes.

    :param secrets: The secrets the block handles; with none, errors pass unchanged.
    :return: Nothing; the error itself goes on, its arguments and attributes scrubbed.
    :raises RuntimeError: In place of an error that does not let itself be scrubbed, with
        a fixed text and nothing of that error.
    :raises Exception: Whatever else the block raises.
    """
    try:
        yield
    except Exception as error:
        if secrets:
            try:
                _scrub_error(error, secrets)
            except Exception:  # noqa: BLE001 - whatever it is, the error may hold a secret
                withheld = RuntimeError(_WITHHELD_ERROR)
                try:
                    raise withheld from None
                finally:
                    withheld.__context__ = None
        raise
