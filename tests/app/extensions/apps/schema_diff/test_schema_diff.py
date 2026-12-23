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

"""Test the arguments and exit statuses at the pt-schema-diff boundary."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core.exceptions import HTTPUnprocessableEntityException
from app.extensions.apps.framework.spec import ResolvedEntities
from app.extensions.apps.schema_diff import spec
from app.extensions.apps.schema_diff.models import SchemaDiffForm
from tests.app.factories import (
    CreatedNodeFactory,
    CreatedSchemaFactory,
    CreatedServiceFactory,
)


@pytest.fixture
def form() -> SchemaDiffForm:
    """Select an inventory source and a typed target on another service."""
    return SchemaDiffForm(
        hostname="executor",
        task_name="compare",
        service_id=1,
        source_schema=3,
        source_file="/etc/source.cnf",
        target_service_id=2,
        target_schema="test",
        target_file="/etc/target.cnf",
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("source_file", "relative.cnf"),
        ("target_file", "/etc/client.cnf,p=secret"),
        ("source_schema", "shop,h=elsewhere"),
        ("target_schema", "shop=other"),
        ("tables", "orders, ,regions"),
        ("ignore_tables", ",orders"),
        ("report_format", "sql"),
    ],
)
def test_reject_invalid_fields(form: SchemaDiffForm, field: str, value: str) -> None:
    """Reject ambiguous DSNs and malformed filters before scheduling."""
    with pytest.raises(ValidationError):
        SchemaDiffForm.model_validate({**form.model_dump(), field: value})


def test_reference_and_target(form: SchemaDiffForm) -> None:
    """Keep each database, nonstandard port and client file with its service."""
    source = CreatedServiceFactory.build(
        id=1, node=CreatedNodeFactory.build(address="reference"), port=3307
    )
    target = CreatedServiceFactory.build(
        id=2, node=CreatedNodeFactory.build(address="target"), port=3308
    )
    db = CreatedSchemaFactory.build(id=3, service_id=1, name="shop")
    refs = ResolvedEntities(
        service=source,
        entities={
            "service_id": source,
            "source_schema": db,
            "target_service_id": target,
            "target_schema": None,
        },
    )
    dsns = [
        "h=reference,P=3307,D=shop,F=/etc/source.cnf",
        "h=target,P=3308,D=test,F=/etc/target.cnf",
    ]
    assert json.loads(spec.build_schema_diff_spec(form, refs).config) == [
        "--format=text",
        "--ddl-diff",
        *dsns,
    ]
    filtered = SchemaDiffForm.model_validate(
        {
            **form.model_dump(),
            "tables": "orders, regions",
            "ignore_tables": "regions",
            "show_same": True,
            "ddl_diff": False,
            "report_format": "json",
        }
    )
    assert json.loads(spec.build_schema_diff_spec(filtered, refs).config) == [
        "--format=json",
        "--tables=orders,regions",
        "--ignore-tables=regions",
        "--show-same",
        *dsns,
    ]
    db.service_id = 2
    with pytest.raises(HTTPUnprocessableEntityException):
        spec.build_schema_diff_spec(form, refs)


@pytest.mark.parametrize(
    ("status", "fmt", "report", "expected", "message"),
    [
        (0, "text", "# 1 tables: 1 identical", 0, "Schemas match."),
        (2, "markdown", "## Changes", 0, "Schema drift detected."),
        (0, "json", '{"summary":{"tables":1}}', 0, ""),
        (2, "json", '{"differences":true}', 0, ""),
        (0, "text", "# 0 tables: 0 identical", 1, "No tables matched"),
        (0, "markdown", "0 tables: 0 identical", 1, "No tables matched"),
        (0, "json", '{"summary":{"tables":0}}', 1, "No tables matched"),
        (0, "json", '{"summary":{"tables":null}}', 1, "Unable to confirm"),
        (0, "json", '{"summary":{"tables":-1}}', 1, "Unable to confirm"),
        (0, "json", '{"summary":{"tables":"3"}}', 1, "Unable to confirm"),
        (0, "text", "unknown", 1, "Unable to confirm"),
        (1, "text", "error", 1, "error"),
        (3, "text", "failed", 3, "failed"),
    ],
)
def test_task_status(
    tmp_path: Path, status: int, fmt: str, report: str, expected: int, message: str
) -> None:
    """A difference is a completed comparison. Preserve errors and JSON."""
    tool = tmp_path / "pt-schema-diff"
    tool.write_text('#!/bin/sh\necho "$REPORT"\nexit "$STATUS"\n')
    tool.chmod(0o700)
    config = tmp_path / "config"
    config.write_text(json.dumps([f"--format={fmt}"]))
    result = subprocess.run(
        [sys.executable, Path(spec.__file__).with_name("payload"), "--config", config],
        env={"PATH": str(tmp_path), "REPORT": report, "STATUS": str(status)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == expected
    assert message in result.stdout + result.stderr
    if expected == 0 and fmt == "json":
        assert result.stdout.strip() == report


def test_missing_tool(tmp_path: Path) -> None:
    """Name the missing executable and the host that needs it."""
    config = tmp_path / "config"
    config.write_text("[]")
    result = subprocess.run(
        [sys.executable, Path(spec.__file__).with_name("payload"), "--config", config],
        env={"PATH": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "pt-schema-diff" in result.stderr
    assert "execution host" in result.stderr
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_large_report(tmp_path: Path, fmt: str) -> None:
    """Stream a long line and reject oversized JSON before decoding."""
    tool = tmp_path / "pt-schema-diff"
    tool.write_text(
        f"#!{sys.executable}\nprint('x' * (17 * 1024 * 1024))\nprint('1 table:')\n"
    )
    tool.chmod(0o700)
    config = tmp_path / "config"
    config.write_text(json.dumps([f"--format={fmt}"]))
    output = tmp_path / "out"
    with output.open("wb") as stream:
        result = subprocess.run(
            [
                sys.executable,
                Path(spec.__file__).with_name("payload"),
                "--config",
                config,
            ],
            env={"PATH": str(tmp_path)},
            stdout=stream,
            stderr=subprocess.PIPE,
            check=False,
        )
    if fmt == "json":
        assert result.returncode
        assert b"16 MiB" in result.stderr
    else:
        assert result.returncode == 0
        assert output.stat().st_size > 17 * 1024 * 1024
