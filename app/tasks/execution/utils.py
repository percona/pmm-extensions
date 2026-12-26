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

"""Define utilities shared across the task executors."""

import ast
from functools import lru_cache
from gzip import GzipFile
from io import BytesIO
from threading import Lock

from python_minifier import minify

MINIFIER_ERRORS = (SyntaxError, ValueError, RuntimeError, TypeError, AssertionError)
# One script is sent to every host of a scan, and minifying it takes up to half a second.
MINIFIED_SCRIPTS_KEPT = 16


def holds_requotable_f_string(content: str) -> bool:
    """Return whether ``content`` has an f-string the minifier could re-quote.

    A string or bytes literal, or another f-string, inside a replacement field
    is where the minifier may reuse the enclosing quote, which parses only on
    Python 3.12 and later.

    :param content: Python source.
    :return: Whether any replacement field holds a quoted literal.
    :raises SyntaxError: When ``content`` is not Python source.
    :raises RecursionError: When ``content`` nests too deeply to parse.
    """
    for node in ast.walk(ast.parse(content)):
        if not isinstance(node, ast.FormattedValue):
            continue
        for inner in ast.walk(node.value):
            if isinstance(inner, ast.JoinedStr):
                return True
            if isinstance(inner, ast.Constant) and isinstance(inner.value, str | bytes):
                return True
    return False


def minify_file_content(content: str, file_ext: str = "") -> str:
    """Return Python source minified for dispatch, unless that could break old hosts.

    Content with a file extension other than ``py`` is returned as is. So is
    Python source holding an f-string the minifier could re-quote: minified on
    Python 3.12 or later, it may not parse on an executor host's older
    interpreter. Source the minifier cannot parse or represent is returned as is
    too, since minifying only shrinks the payload.

    :param content: The file content.
    :param file_ext: The file extension; anything but empty or ``py`` is returned as is.
    :return: The minified source, or ``content`` when it is not Python, holds an
        f-string the minifier could re-quote, or cannot be minified.
    """
    file_ext = file_ext.lstrip(".").lower()
    if file_ext and file_ext != "py":
        return content
    try:
        if holds_requotable_f_string(content):
            return content
        return minify(
            content,
            remove_annotations=True,
            remove_pass=True,
            remove_literal_statements=True,
            combine_imports=True,
            hoist_literals=True,
            rename_locals=True,
            rename_globals=True,
            remove_object_base=True,
            remove_asserts=True,
            remove_debug=True,
            remove_explicit_return_none=True,
            remove_builtin_exception_brackets=True,
        )
    except MINIFIER_ERRORS:
        return content


_minify_lock = Lock()
_minify_kept = lru_cache(maxsize=MINIFIED_SCRIPTS_KEPT)(minify_file_content)


def minify_shipped_script(content: str) -> str:
    """Return a shipped script minified, once per process for all its hosts.

    One caller minifies at a time, so hosts sent the same script together share
    one result. The latest sources and results stay in memory: pass no text that
    a submitter wrote, which may hold a secret.

    :param content: The source of a script that ships with the application.
    :return: What :func:`minify_file_content` returns for it.
    """
    with _minify_lock:
        return _minify_kept(content)


def gzip_compress(data: str, encoding: str = "utf-8") -> bytes:
    """Compress a given string using gzip and return the compressed data as bytes.

    :param data: The input string to compress.
    :type data: str
    :param encoding: The encoding to use for the compressed data. Defaults to "utf-8".
    :type encoding: str
    :return: The compressed data in gzip format.
    :rtype: bytes
    """
    buffer = BytesIO()
    with GzipFile(fileobj=buffer, mode="wb", mtime=0) as gz:
        gz.write(data.encode(encoding))
    return buffer.getvalue()
