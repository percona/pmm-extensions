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

"""Test that a credential-bearing body never comes back in its own 422."""

from typing import Annotated

import pytest
from fastapi import APIRouter, FastAPI, status
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field, SecretStr, TypeAdapter, ValidationError

from app.extensions.apps.shared.om.secret_route import (
    MIN_PASSWORD_LENGTH,
    SecretBodyRoute,
    StepPassword,
)

_SECRET = "pw-that-must-not-come-back"


class _Body(BaseModel):
    """Carry a password beside a constrained field.

    :param password: The credential.
    :param port: A port, constrained so a bad value fails validation.
    :param name: A required name.
    """

    password: SecretStr
    port: Annotated[int, Field(gt=0, le=65535)]
    name: str


def _client(route_class: type[APIRoute]) -> TestClient:
    """Mount one POST route on a router of ``route_class``.

    :param route_class: The router's route class.
    :return: A client for the app.
    """
    router = APIRouter(route_class=route_class)

    @router.post("/things")
    async def create(body: _Body) -> dict[str, int]:
        """Accept the body.

        :param body: The validated body.
        :return: The port, so a success is visible.
        """
        return {"port": body.port}

    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


@pytest.mark.parametrize(
    "body",
    [
        {"password": _SECRET, "port": 0, "name": "x"},
        {"password": _SECRET, "port": 1},
        {"password": [_SECRET], "port": 1, "name": "x"},
    ],
    ids=["bad-port", "missing-name", "bad-password"],
)
def test_a_failed_body_comes_back_without_its_values(body: dict[str, object]) -> None:
    """Return the location and message of each error, and none of the inputs."""
    response = _client(SecretBodyRoute).post("/things", json=body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert _SECRET not in response.text
    errors = response.json()["detail"]
    assert errors
    assert all("input" not in error and error["loc"] for error in errors)


def test_fastapis_own_route_would_echo_the_secret() -> None:
    """Show the leak the route class exists for, so the test above is not vacuous."""
    response = _client(APIRoute).post("/things", json={"password": _SECRET, "port": 1})

    assert _SECRET in response.text


def test_a_valid_body_is_served() -> None:
    """Serve a body that validates as the route returns it."""
    response = _client(SecretBodyRoute).post(
        "/things", json={"password": _SECRET, "port": 1, "name": "x"}
    )

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {"port": 1}


def test_a_step_password_shorter_than_the_minimum_is_refused() -> None:
    """Refuse a password one character short of the minimum, without echoing it."""
    short = "p" * (MIN_PASSWORD_LENGTH - 1)
    adapter = TypeAdapter(StepPassword)

    with pytest.raises(ValidationError) as caught:
        adapter.validate_python(short)

    assert caught.value.errors()[0]["type"] == "too_short"
    assert short not in str(adapter.validate_python(short + "p"))
