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

"""Define tests for the app.core.exceptions module."""

import pytest
from fastapi import FastAPI, status
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient

from app.core.exceptions import (
    HTTPBadRequestException,
    HTTPConflictException,
    HTTPGoneException,
    HTTPNotFoundException,
    request_validation_exception_handler,
)
from app.core.utils.fields import LogLevel


def test_http_not_found_exception():
    """Test HTTPNotFoundException initialization."""
    exception = HTTPNotFoundException("Resource not found")
    assert type(exception).__name__ == "HTTPNotFoundException"
    assert exception.status_code == status.HTTP_404_NOT_FOUND
    assert exception.detail == "Resource not found"
    assert exception.headers is None


def test_http_not_found_exception_with_headers():
    """Test HTTPNotFoundException preserves headers (e.g. a PMM ``X-Error-Code``)."""
    exc = HTTPNotFoundException("Not Found", headers={"X-Error-Code": "5"})
    assert exc.status_code == status.HTTP_404_NOT_FOUND
    assert exc.detail == "Not Found"
    assert exc.headers == {"X-Error-Code": "5"}


def test_http_conflict_exception():
    """Test HTTPConflictException initialization."""
    exception = HTTPConflictException("Resource conflict occurred")
    assert type(exception).__name__ == "HTTPConflictException"
    assert exception.status_code == status.HTTP_409_CONFLICT
    assert exception.detail == "Resource conflict occurred"


def test_http_bad_request_exception():
    """Test HTTPBadRequestException initialization."""
    exception = HTTPBadRequestException("Invalid input provided")
    assert type(exception).__name__ == "HTTPBadRequestException"
    assert exception.status_code == status.HTTP_400_BAD_REQUEST
    assert exception.detail == "Invalid input provided"


def test_http_gone_exception_string_detail():
    """Test HTTPGoneException with a string detail."""
    exc = HTTPGoneException("Stale resource")
    assert exc.status_code == status.HTTP_410_GONE
    assert exc.detail == "Stale resource"


def test_http_gone_exception_structured_detail():
    """Test HTTPGoneException with structured detail (e.g. Tasks API executor payload)."""
    payload = {"message": "gone", "resource_type": "allocation"}
    exc = HTTPGoneException(payload, headers={"X-Error-Code": "E1"})
    assert exc.status_code == status.HTTP_410_GONE
    assert exc.detail == payload
    assert exc.headers == {"X-Error-Code": "E1"}


@pytest.mark.parametrize(
    ("path", "canary"),
    [
        ("/int", "canary-not-an-int"),
        ("/enum", "canary-not-a-value"),
        ("/enum", 987654321),
    ],
    ids=["int-parsing", "enum-name-lookup", "enum-non-string"],
)
def test_request_validation_exception_handler_withholds_the_failing_value(
    path: str, canary: str | int
):
    """Assert a 422 keeps each error's location and message but not its value."""
    app = FastAPI()
    app.exception_handler(RequestValidationError)(request_validation_exception_handler)

    @app.post("/int")
    async def _validate_int(payload: dict[str, int]) -> None:
        """Reject a malformed body through FastAPI's own validation."""

    @app.post("/enum")
    async def _validate_enum(payload: dict[str, LogLevel]) -> None:
        """Reject a body through a project Enum field's own validator."""

    response = TestClient(app).post(path, json={"n": canary})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    detail = response.json()["detail"]
    assert detail, "the malformed body should have failed validation"
    assert all({"loc", "msg"} <= error.keys() for error in detail)
    assert not any("input" in error for error in detail)
    assert str(canary) not in response.text
