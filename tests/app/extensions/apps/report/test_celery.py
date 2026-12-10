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

"""Define tests for the app.extensions.apps.report.celery module."""

import re
from collections.abc import Callable, Coroutine
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from aioresponses import aioresponses, CallbackResult
from celery.exceptions import Ignore
from pydantic import SecretStr

import app.extensions.apps.report.celery as report_celery
from app.core.config import settings
from app.core.exceptions import HTTPInternalServerErrorException
from app.core.requests.registry import ClientRegistry
from app.extensions.bundle_upload.plan import DeliveryPlanError
from app.extensions.clients.pmm import PMMRemoteAPI

MODULE = "app.extensions.apps.report.celery"


class TestGenerateHealthReportCooperativeCancel:
    """``_generate_health_report`` honours the cooperative-cancel safe points."""

    @staticmethod
    def _mock_report() -> MagicMock:
        report = MagicMock()
        report.metadata.title = "Health Report"
        report.monitored.total_nodes = 1
        report.monitored.total_services = 1
        return report

    @pytest.mark.asyncio
    async def test_skips_generation_when_pmm_not_configured(self, mocker):
        """Skip report generation when PMM is not configured (``resolve_pmm_api`` -> ``None``)."""
        mocker.patch(
            "app.extensions.apps.report.celery.resolve_pmm_api",
            new=AsyncMock(return_value=None),
        )
        generate = mocker.patch(
            "app.extensions.apps.report.celery.generate_report",
            new=AsyncMock(return_value=self._mock_report()),
        )

        await report_celery._generate_health_report(upload=True)

        generate.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_stops_before_generation_on_cancel(self, mocker):
        """A cancel before generation skips report generation entirely."""
        mocker.patch(
            "app.extensions.apps.report.celery.resolve_pmm_api",
            new=AsyncMock(return_value=MagicMock()),
        )
        generate = mocker.patch(
            "app.extensions.apps.report.celery.generate_report",
            new=AsyncMock(return_value=self._mock_report()),
        )
        mocker.patch(f"{MODULE}.should_cancel", new=AsyncMock(return_value=True))

        await report_celery._generate_health_report(upload=True)

        generate.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_scheduled_upload_reuses_generated_report(self, mocker):
        """Scheduled upload renders/uploads same report without second collection."""
        report = self._mock_report()
        mocker.patch(
            "app.extensions.apps.report.celery.resolve_pmm_api",
            new=AsyncMock(return_value=MagicMock()),
        )
        mock_settings = mocker.patch(f"{MODULE}.health_report_settings")
        mock_settings.is_upload_configured = True
        generate = mocker.patch(
            "app.extensions.apps.report.celery.generate_report",
            new=AsyncMock(return_value=report),
        )
        generate_pdf = mocker.patch(
            "app.extensions.apps.report.celery.generate_pdf_report",
            new=AsyncMock(return_value=b"%PDF-1.4"),
        )
        upload = mocker.patch(
            "app.extensions.apps.report.celery.upload_pdf_report",
            new=AsyncMock(return_value={"sys_id": "abc123", "status": "uploaded"}),
        )
        mocker.patch(f"{MODULE}.should_cancel", new=AsyncMock(return_value=False))

        await report_celery._generate_health_report(upload=True)

        generate.assert_awaited_once()
        generate_pdf.assert_awaited_once_with(report)
        upload.assert_awaited_once_with(report, b"%PDF-1.4")

    @pytest.mark.parametrize(
        "failure",
        [
            HTTPInternalServerErrorException(),
            DeliveryPlanError("Bundle is 1 bytes, above the configured 30 MiB limit."),
        ],
    )
    @pytest.mark.asyncio
    async def test_scheduled_upload_failure_is_logged_not_raised(
        self, mocker, caplog, failure
    ):
        """Keep the scheduled task alive when the upload fails, logging the cause."""
        mocker.patch(
            "app.extensions.apps.report.celery.resolve_pmm_api",
            new=AsyncMock(return_value=MagicMock()),
        )
        mock_settings = mocker.patch(f"{MODULE}.health_report_settings")
        mock_settings.is_upload_configured = True
        mocker.patch(
            "app.extensions.apps.report.celery.generate_report",
            new=AsyncMock(return_value=self._mock_report()),
        )
        mocker.patch(
            "app.extensions.apps.report.celery.generate_pdf_report",
            new=AsyncMock(return_value=b"%PDF-1.4"),
        )
        mocker.patch(
            "app.extensions.apps.report.celery.upload_pdf_report",
            new=AsyncMock(side_effect=failure),
        )
        mocker.patch(f"{MODULE}.should_cancel", new=AsyncMock(return_value=False))

        with caplog.at_level("ERROR", logger=MODULE):
            await report_celery._generate_health_report(upload=True)

        assert "Failed to upload health report" in caplog.text


class TestReportSnapshotJobs:
    """Report snapshot Celery jobs expose structured validation failures."""

    def test_render_pdf_invalid_snapshot_sets_failure_meta(self, mocker) -> None:
        """Invalid PDF snapshot stores safe structured FAILURE metadata."""
        update_state = mocker.patch.object(
            report_celery.render_report_pdf_job, "update_state"
        )

        with pytest.raises(Ignore):
            report_celery.render_report_pdf_job.run({})

        update_state.assert_called_once()
        _, kwargs = update_state.call_args
        assert kwargs["state"] == "FAILURE"
        assert kwargs["meta"]["error"] == "Invalid report snapshot"
        assert isinstance(kwargs["meta"]["errors"], list)

    def test_upload_invalid_snapshot_sets_failure_meta(self, mocker) -> None:
        """Invalid upload snapshot stores safe structured FAILURE metadata."""
        update_state = mocker.patch.object(
            report_celery.upload_report_snapshot_job, "update_state"
        )

        with pytest.raises(Ignore):
            report_celery.upload_report_snapshot_job.run({})

        update_state.assert_called_once()
        _, kwargs = update_state.call_args
        assert kwargs["state"] == "FAILURE"
        assert kwargs["meta"]["error"] == "Invalid report snapshot"
        assert isinstance(kwargs["meta"]["errors"], list)

    @pytest.mark.parametrize(
        "job",
        [report_celery.render_report_pdf_job, report_celery.upload_report_snapshot_job],
        ids=["render-pdf", "upload"],
    )
    def test_invalid_snapshot_failure_meta_leaves_out_the_snapshot(
        self, mocker, job
    ) -> None:
        """Store each failure's location and message but none of the snapshot."""
        update_state = mocker.patch.object(job, "update_state")
        canary = "canary-snapshot-value"

        with pytest.raises(Ignore):
            job.run({"canary": canary})

        errors = update_state.call_args.kwargs["meta"]["errors"]
        assert errors, "the snapshot should have failed validation"
        assert not any("input" in error for error in errors)
        assert canary not in repr(errors)


_GENERATION_READS = 2
"""How many PMM reads the ``generate_report`` stand-in makes."""


@pytest.fixture
def pmm_endpoint(mocker) -> str:
    """Configure PMM with an API key, so the task resolves a client, and return its endpoint."""
    mocker.patch.object(
        settings,
        "PMM",
        settings.PMM.model_copy(update={"api_key": SecretStr("test-key")}),
    )
    return str(settings.PMM.endpoint).rstrip("/")


def _read_twice(
    used: list[PMMRemoteAPI],
) -> Callable[..., Coroutine[Any, Any, MagicMock]]:
    """Stand in for ``generate_report`` with sequential PMM reads, recording the client.

    :param used: Collects the client each call was handed.
    :return: The replacement for ``generate_report``.
    """

    async def read_twice(pmm_api: PMMRemoteAPI, **_kwargs: Any) -> MagicMock:
        used.append(pmm_api)
        await pmm_api.get("/v1/inventory/nodes")
        await pmm_api.get("/v1/inventory/services")
        return TestGenerateHealthReportCooperativeCancel._mock_report()

    return read_twice


@pytest.mark.asyncio
async def test_generation_survives_rebind_between_pmm_requests(
    mocker, pmm_endpoint: str, isolated_client_registry: ClientRegistry
):
    """Finish generating the report on the PMM client its first read retired.

    Generation makes many sequential PMM reads. The first one retires the client, as
    a PMM override rebind would; the task holds it, so the close waits for the
    report rather than failing the reads after it.
    """
    reads: list[str] = []
    used: list[PMMRemoteAPI] = []

    async def rebind_once(url: Any, **_kwargs: Any) -> CallbackResult:
        if not reads:
            await isolated_client_registry.invalidate(pmm_endpoint)
        reads.append(str(url))
        return CallbackResult(payload={})

    mocker.patch(f"{MODULE}.should_cancel", new=AsyncMock(return_value=False))
    mocker.patch(f"{MODULE}.generate_report", new=_read_twice(used))

    with aioresponses() as pmm:
        pmm.get(
            re.compile(rf"{re.escape(pmm_endpoint)}/.*"),
            callback=rebind_once,
            repeat=True,
        )
        await report_celery._generate_health_report()

    assert len(reads) == _GENERATION_READS
    [pmm_api] = used
    assert pmm_api._session is None


@pytest.mark.asyncio
async def test_generation_survives_rebind_during_cancel_check(
    mocker, pmm_endpoint: str, isolated_client_registry: ClientRegistry
):
    """Finish generating the report on the PMM client the cancellation check retired.

    The cancellation check awaits a database read after the client is resolved. A PMM
    override rebind landing during it retires the client; the task already holds it,
    so the close waits for the report rather than failing its first read.
    """
    reads: list[str] = []
    used: list[PMMRemoteAPI] = []

    async def rebind_during_check(_name: str) -> bool:
        await isolated_client_registry.invalidate(pmm_endpoint)
        return False

    def record_read(url: Any, **_kwargs: Any) -> CallbackResult:
        reads.append(str(url))
        return CallbackResult(payload={})

    mocker.patch(
        f"{MODULE}.should_cancel", new=AsyncMock(side_effect=rebind_during_check)
    )
    mocker.patch(f"{MODULE}.generate_report", new=_read_twice(used))

    with aioresponses() as pmm:
        pmm.get(
            re.compile(rf"{re.escape(pmm_endpoint)}/.*"),
            callback=record_read,
            repeat=True,
        )
        await report_celery._generate_health_report()

    assert len(reads) == _GENERATION_READS
    [pmm_api] = used
    assert pmm_api._session is None
