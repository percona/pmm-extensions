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

"""Test the scan request and observation read routes om_inventory serves pmm-managed.

``POST /scans`` accepts a scan request, fulfils once per idempotency key and queues
the run, or refuses one that yields to an open scan; ``GET /observations/{subject_key}``
returns a subject's stored facts or 404.
The observations are seeded directly here because ``om_observation_put`` is PL/pgSQL
and the unit suite runs on SQLite; its ingest path is covered against real PostgreSQL
in ``test_om_observation_postgres.py``.
"""

import os
from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from fastapi import status
from httpx import AsyncClient
from kombu.exceptions import OperationalError as KombuOperationalError
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlmodel.ext.asyncio.session import AsyncSession

from app.celery import celery
from app.core.db.utils import try_pg_advisory_xact_lock
from app.core.exceptions import HTTPConflictException
from app.core.utils.date_time import utc_now
from app.extensions.apps.om_inventory import celery as celery_module
from app.extensions.apps.om_inventory.api_routes import (
    _record_scan_unless_open,
    QUEUE_UNAVAILABLE_DETAIL,
)
from app.extensions.apps.om_inventory.config import (
    om_inventory_settings,
    OmInventorySettings,
)
from app.extensions.apps.om_inventory.crud import (
    INTERRUPTED_DETAIL,
    NOT_STARTED_DETAIL,
    ProbeRunManager,
    RUN_LEASE,
    SCAN_LOCK_NAMESPACE,
    scan_time_limit,
    START_WAIT,
    stuck_detail,
)
from app.extensions.apps.om_inventory.models import (
    ObservationSubjectKind,
    OmObservation,
    ProbeRun,
    ProbeRunStatus,
    ScanProfile,
    ScanWrite,
)
from tests.app.extensions.apps.om_inventory.conftest import BASE


@pytest.fixture(autouse=True)
def _enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """Turn the app on for this module, since a disabled app refuses a scan.

    :param monkeypatch: Restores the real value after the test.
    """
    monkeypatch.setattr(om_inventory_settings, "ENABLED", True)


async def _seed_observation(
    session: AsyncSession,
    *,
    subject_key: str,
    profile: ScanProfile = ScanProfile.MANAGED,
    facts: dict[str, Any] | None = None,
) -> OmObservation:
    """Store one observation row directly, without the PL/pgSQL upsert.

    :param session: The database session.
    :param subject_key: The subject the facts are keyed to.
    :param profile: The scan profile the facts belong to.
    :param facts: The stored facts, or a single public fact when omitted.
    :return: The stored observation.
    """
    observation = OmObservation(
        subject_kind=ObservationSubjectKind.MEMBER,
        subject_key=subject_key,
        profile=profile,
        scan_id=uuid4(),
        collected_at=utc_now(),
        facts=facts or {"unit.mongod.service.active_state": "active"},
        digest="seed-digest",
    )
    session.add(observation)
    await session.commit()
    await session.refresh(observation)
    return observation


class TestRequestScan:
    """Assert the scan request contract."""

    @pytest.mark.asyncio
    async def test_queues_a_managed_cluster_scan(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Record the run under the key and profile, and queue it.

        :param api: The authenticated client.
        :param session: The database session the route shares.
        """
        with patch.object(celery_module.run_om_scan, "delay") as delay:
            response = await api.post(
                f"{BASE}/scans",
                json={
                    "profile": "managed",
                    "cluster_id": "cl-1",
                    "idempotency_key": "cl-1:managed:42",
                },
            )

        assert response.status_code == status.HTTP_202_ACCEPTED
        (run,) = await ProbeRunManager.list(session)
        assert run.profile is ScanProfile.MANAGED
        assert run.idempotency_key == "cl-1:managed:42"
        assert response.json()["run_id"] == str(run.id)
        delay.assert_called_once_with(str(run.id))

    @pytest.mark.asyncio
    async def test_persists_the_subjects_with_the_run(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Store the members a scan collects on so the worker reads them off the row.

        :param api: The authenticated client.
        :param session: The database session the route shares.
        """
        with patch.object(celery_module.run_om_scan, "delay"):
            await api.post(
                f"{BASE}/scans",
                json={
                    "profile": "managed",
                    "cluster_id": "cl-1",
                    "idempotency_key": "cl-1:managed:43",
                    "subjects": [
                        {
                            "subject_kind": "member",
                            "subject_key": "m-1",
                            "host": "host-a",
                            "service_id": "svc-1",
                        }
                    ],
                },
            )

        (run,) = await ProbeRunManager.list(session)
        assert run.subjects == [
            {
                "subject_kind": "member",
                "subject_key": "m-1",
                "host": "host-a",
                "connect_host": None,
                "service_id": "svc-1",
                "port": None,
            }
        ]

    @pytest.mark.asyncio
    async def test_a_repeated_key_fulfils_once(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Return the same run for a repeated key, queuing it only the first time.

        :param api: The authenticated client.
        :param session: The database session the route shares.
        """
        body = {
            "profile": "managed",
            "cluster_id": "cl-1",
            "idempotency_key": "cl-1:managed:42",
        }
        with patch.object(celery_module.run_om_scan, "delay") as delay:
            first = await api.post(f"{BASE}/scans", json=body)
            second = await api.post(f"{BASE}/scans", json=body)

        assert first.json()["run_id"] == second.json()["run_id"]
        assert len(await ProbeRunManager.list(session)) == 1
        delay.assert_called_once()

    @pytest.mark.asyncio
    async def test_an_operation_id_is_recorded_as_a_uuid(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Store a UUID operation id as the run's trace link.

        :param api: The authenticated client.
        :param session: The database session the route shares.
        """
        operation_id = str(uuid4())
        with patch.object(celery_module.run_om_scan, "delay"):
            await api.post(
                f"{BASE}/scans",
                json={
                    "profile": "install_check",
                    "operation_id": operation_id,
                    "idempotency_key": f"{operation_id}:1",
                },
            )

        (run,) = await ProbeRunManager.list(session)
        assert str(run.requested_by_operation) == operation_id

    @pytest.mark.asyncio
    async def test_refused_while_disabled(
        self, api: AsyncClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Answer 503 while the app is switched off.

        :param api: The authenticated client.
        :param monkeypatch: Restores the real value after the test.
        """
        monkeypatch.setattr(om_inventory_settings, "ENABLED", False)

        response = await api.post(
            f"{BASE}/scans",
            json={"profile": "managed", "cluster_id": "cl-1", "idempotency_key": "k"},
        )

        assert response.status_code == status.HTTP_503_SERVICE_UNAVAILABLE

    @pytest.mark.asyncio
    async def test_a_scan_that_cannot_be_queued_is_failed(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Answer 503 and fail the run, rather than leave it running, without a broker.

        :param api: The authenticated client.
        :param session: The database session the route shares.
        """
        with patch.object(
            celery_module.run_om_scan,
            "delay",
            side_effect=KombuOperationalError("Connection refused"),
        ):
            response = await api.post(
                f"{BASE}/scans",
                json={
                    "profile": "managed",
                    "cluster_id": "cl-1",
                    "idempotency_key": "k",
                },
            )

        assert response.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
        (run,) = await ProbeRunManager.list(session)
        assert (run.status, run.error) == (
            ProbeRunStatus.FAILED,
            QUEUE_UNAVAILABLE_DETAIL,
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "body",
        [
            pytest.param(
                {"profile": "monitored", "cluster_id": "c", "idempotency_key": "k"},
                id="monitored-is-not-a-scan",
            ),
            pytest.param(
                {
                    "profile": "managed",
                    "operation_id": "o",
                    "cluster_id": "c",
                    "idempotency_key": "k",
                },
                id="both-subjects",
            ),
            pytest.param(
                {"profile": "managed", "idempotency_key": "k"},
                id="no-subject",
            ),
            pytest.param(
                {"profile": "managed", "cluster_id": "c", "idempotency_key": ""},
                id="empty-key",
            ),
        ],
    )
    async def test_rejects_a_malformed_request(
        self, api: AsyncClient, body: dict
    ) -> None:
        """Reject a request that names no scan, no subject, both subjects or no key.

        :param api: The authenticated client.
        :param body: The malformed request body.
        """
        response = await api.post(f"{BASE}/scans", json=body)
        assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def _cluster_scan(
    cluster: str, tick: int, *, host: str = "shared", skip_if_open: bool = True
) -> dict[str, Any]:
    """Build the scan request one cadence tick posts for a cluster of one member.

    :param cluster: The cluster's id, which names its member too.
    :param tick: The cadence window the key is made from.
    :param host: The member's host, shared between the clusters unless given.
    :param skip_if_open: Whether the request yields to open scans.
    :return: The request body.
    """
    return {
        "profile": "managed",
        "cluster_id": cluster,
        "idempotency_key": f"{cluster}:managed:{tick}",
        "subjects": [
            {"subject_kind": "member", "subject_key": f"{cluster}-m", "host": host}
        ],
        "skip_if_open": skip_if_open,
    }


class TestSkipIfOpen:
    """Assert what a scan request that yields to open scans is refused for."""

    @pytest.fixture(autouse=True)
    def delay(self, monkeypatch: pytest.MonkeyPatch) -> Iterator[MagicMock]:
        """Run four workers and keep the queued scans off the broker.

        :param monkeypatch: Restores the real worker count after the test.
        :return: The mock standing in for the task's ``delay``.
        """
        monkeypatch.setattr(celery.conf, "worker_concurrency", 4)
        with patch.object(celery_module.run_om_scan, "delay") as delay:
            yield delay

    @pytest.mark.asyncio
    async def test_a_tick_is_refused_behind_the_clusters_open_scan(
        self, api: AsyncClient, session: AsyncSession, delay: MagicMock
    ) -> None:
        """Refuse each later tick of a cluster while its scan is open, recording none.

        :param api: The authenticated client.
        :param session: The database session the route shares.
        :param delay: The task's queueing.
        """
        first = await api.post(f"{BASE}/scans", json=_cluster_scan("cl-1", 1))
        later = [
            await api.post(f"{BASE}/scans", json=_cluster_scan("cl-1", tick))
            for tick in range(2, 5)
        ]

        assert first.status_code == status.HTTP_202_ACCEPTED
        assert [response.status_code for response in later] == [
            status.HTTP_409_CONFLICT
        ] * 3
        assert len(await ProbeRunManager.list(session)) == 1
        delay.assert_called_once()

    @pytest.mark.asyncio
    async def test_the_same_key_still_finds_its_run(self, api: AsyncClient) -> None:
        """Answer a retried tick with its own open run rather than a refusal.

        :param api: The authenticated client.
        """
        first = await api.post(f"{BASE}/scans", json=_cluster_scan("cl-1", 1))
        again = await api.post(f"{BASE}/scans", json=_cluster_scan("cl-1", 1))

        assert again.status_code == status.HTTP_202_ACCEPTED
        assert again.json()["run_id"] == first.json()["run_id"]

    @pytest.mark.asyncio
    async def test_a_key_recorded_after_the_first_look_finds_its_run(
        self, session: AsyncSession
    ) -> None:
        """Give a repeat its run when that run appeared after the route looked for it.

        :param session: The database session.
        """
        body = ScanWrite.model_validate(_cluster_scan("cl-1", 1))
        first, _ = await _record_scan_unless_open(session, body)

        again, recorded = await _record_scan_unless_open(session, body)

        assert (again.id, recorded) == (first.id, False)

    @pytest.mark.asyncio
    async def test_a_cluster_sharing_a_host_is_not_refused(
        self, api: AsyncClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Scan two clusters at once although one host serves members of both.

        :param api: The authenticated client.
        :param monkeypatch: Restores the real worker count after the test.
        """
        monkeypatch.setattr(celery.conf, "worker_concurrency", 8)

        first = await api.post(f"{BASE}/scans", json=_cluster_scan("cl-1", 1))
        second = await api.post(f"{BASE}/scans", json=_cluster_scan("cl-2", 1))

        assert second.status_code == status.HTTP_202_ACCEPTED
        assert second.json()["run_id"] != first.json()["run_id"]

    @pytest.mark.asyncio
    async def test_a_scan_of_another_profile_does_not_hold_the_subject(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Scan a cluster while an operation's check of the same member is open.

        :param api: The authenticated client.
        :param session: The database session the route shares.
        """
        request = _cluster_scan("cl-1", 1)
        await ProbeRunManager.save(
            session,
            ProbeRun(
                profile=ScanProfile.UNINSTALL_CHECK,
                subjects=request["subjects"],
                updated_at=utc_now(),
            ),
        )

        response = await api.post(f"{BASE}/scans", json=request)

        assert response.status_code == status.HTTP_202_ACCEPTED

    @pytest.mark.asyncio
    async def test_a_request_without_the_flag_always_starts(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Start a scan that does not yield, behind an open one and past the cap alike.

        :param api: The authenticated client.
        :param session: The database session the route shares.
        """
        responses = [
            await api.post(
                f"{BASE}/scans", json=_cluster_scan("cl-1", tick, skip_if_open=False)
            )
            for tick in range(4)
        ]

        assert {response.status_code for response in responses} == {
            status.HTTP_202_ACCEPTED
        }
        assert len(await ProbeRunManager.list(session)) == len(responses)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("workers", "accepted"),
        [
            pytest.param(4, 1, id="shipped"),
            pytest.param(8, 5, id="more"),
            pytest.param(2, 1, id="too-few-to-spare"),
            pytest.param(None, 3, id="one-per-cpu"),
        ],
    )
    async def test_open_scans_leave_workers_free(
        self,
        api: AsyncClient,
        monkeypatch: pytest.MonkeyPatch,
        workers: int | None,
        accepted: int,
    ) -> None:
        """Accept scans of different clusters only until three workers are left.

        :param api: The authenticated client.
        :param monkeypatch: Restores the real worker and CPU counts after the test.
        :param workers: How many tasks the worker runs at once, or ``None`` for
            Celery's default of one per CPU.
        :param accepted: How many of the scans may be open together.
        """
        monkeypatch.setattr(celery.conf, "worker_concurrency", workers)
        monkeypatch.setattr(os, "cpu_count", lambda: 6)

        codes = [
            (
                await api.post(f"{BASE}/scans", json=_cluster_scan(f"cl-{n}", 1))
            ).status_code
            for n in range(accepted + 1)
        ]

        assert codes == [status.HTTP_202_ACCEPTED] * accepted + [
            status.HTTP_409_CONFLICT
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("others", "expected"),
        [
            pytest.param(2, status.HTTP_202_ACCEPTED, id="two-workers-free"),
            pytest.param(3, status.HTTP_409_CONFLICT, id="one-worker-free"),
        ],
    )
    async def test_open_runs_of_other_profiles_leave_one_worker_free(
        self, api: AsyncClient, session: AsyncSession, others: int, expected: int
    ) -> None:
        """Yield to the sweep and to operations' checks once one worker is left.

        :param api: The authenticated client.
        :param session: The database session the route shares.
        :param others: How many such runs are open.
        :param expected: The status the request is answered with.
        """
        profiles = [ScanProfile.MONITORED, *[ScanProfile.INSTALL_CHECK] * (others - 1)]
        for profile in profiles:
            await ProbeRunManager.save(
                session, ProbeRun(profile=profile, updated_at=utc_now())
            )

        response = await api.post(f"{BASE}/scans", json=_cluster_scan("cl-1", 1))

        assert response.status_code == expected

    @pytest.mark.asyncio
    async def test_a_queued_scan_is_not_on_the_lease(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Keep a scan no worker has started open past the lease of a started one.

        :param api: The authenticated client.
        :param session: The database session the route shares.
        """
        await api.post(f"{BASE}/scans", json=_cluster_scan("cl-1", 1))
        (run,) = await ProbeRunManager.list(session)
        assert run.updated_at is None
        run.created_at = utc_now() - RUN_LEASE * 2
        await ProbeRunManager.save(session, run)

        response = await api.post(f"{BASE}/scans", json=_cluster_scan("cl-1", 2))

        assert response.status_code == status.HTTP_409_CONFLICT

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("lost", "error"),
        [
            pytest.param(
                {"updated_at": RUN_LEASE * 2}, INTERRUPTED_DETAIL, id="silent"
            ),
            pytest.param(
                {"created_at": START_WAIT * 2}, NOT_STARTED_DETAIL, id="never-started"
            ),
            pytest.param(
                {"updated_at": timedelta(0), "started_at": timedelta(days=1)},
                stuck_detail(OmInventorySettings().STALE_RUN_AFTER),
                id="too-old",
            ),
            pytest.param(
                {"updated_at": -RUN_LEASE * 2}, INTERRUPTED_DETAIL, id="silent-ahead"
            ),
            pytest.param(
                {"created_at": -RUN_LEASE * 2},
                NOT_STARTED_DETAIL,
                id="never-started-ahead",
            ),
            pytest.param(
                {"updated_at": -RUN_LEASE * 2, "started_at": -RUN_LEASE * 2},
                INTERRUPTED_DETAIL,
                id="started-and-silent-ahead",
            ),
        ],
    )
    async def test_a_lost_scan_is_failed_and_does_not_count(
        self,
        api: AsyncClient,
        session: AsyncSession,
        lost: dict[str, timedelta],
        error: str,
    ) -> None:
        """Fail the lost scans of any cluster, so neither check counts them.

        :param api: The authenticated client.
        :param session: The database session the route shares.
        :param lost: How long ago each of the lost runs' timestamps lies, or how far
            ahead when negative, as after the clock was set back.
        :param error: The detail the lost runs are failed with.
        """
        ages = {name: utc_now() - age for name, age in lost.items()}
        for cluster in ("cl-1", "cl-2", "cl-3"):
            await ProbeRunManager.save(
                session,
                ProbeRun(
                    profile=ScanProfile.MANAGED,
                    subjects=_cluster_scan(cluster, 0)["subjects"],
                    **ages,
                ),
            )

        response = await api.post(f"{BASE}/scans", json=_cluster_scan("cl-1", 1))

        assert response.status_code == status.HTTP_202_ACCEPTED
        session.expire_all()
        failed = await ProbeRunManager.list(session, status=ProbeRunStatus.FAILED)
        assert [run.error for run in failed] == [error] * 3

    @pytest.mark.asyncio
    async def test_a_live_scan_started_ahead_still_counts(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Keep a scan whose heartbeat is fresh when the clock was set back under it.

        :param api: The authenticated client.
        :param session: The database session the route shares.
        """
        ahead = utc_now() + timedelta(hours=1)
        run = await ProbeRunManager.save(
            session,
            ProbeRun(
                profile=ScanProfile.MANAGED,
                subjects=_cluster_scan("cl-1", 0)["subjects"],
                created_at=ahead,
                started_at=ahead,
                updated_at=utc_now(),
            ),
        )

        response = await api.post(f"{BASE}/scans", json=_cluster_scan("cl-1", 1))

        assert response.status_code == status.HTTP_409_CONFLICT
        await session.refresh(run)
        assert run.status is ProbeRunStatus.RUNNING

    @pytest.mark.asyncio
    @pytest.mark.parametrize("hosts", [3, 40])
    @pytest.mark.parametrize(
        ("profile", "past", "expected", "failed"),
        [
            pytest.param(
                ScanProfile.MANAGED, True, status.HTTP_202_ACCEPTED, True, id="hung"
            ),
            pytest.param(
                ScanProfile.MANAGED,
                False,
                status.HTTP_409_CONFLICT,
                False,
                id="still-in-time",
            ),
            pytest.param(
                ScanProfile.INSTALL_CHECK,
                True,
                status.HTTP_202_ACCEPTED,
                False,
                id="other-profile",
            ),
        ],
    )
    async def test_a_live_scan_past_its_time_limit_is_failed(
        self,
        api: AsyncClient,
        session: AsyncSession,
        hosts: int,
        profile: ScanProfile,
        expected: int,
        *,
        past: bool,
        failed: bool,
    ) -> None:
        """Fail a scan of the profile that hangs, by a limit that grows with its hosts.

        :param api: The authenticated client.
        :param session: The database session the route shares.
        :param hosts: How many hosts the open scan probes.
        :param profile: The open scan's profile.
        :param expected: The status another cluster's request is answered with.
        :param past: Whether the open scan is older than its limit.
        :param failed: Whether it is expected failed.
        """
        limit = scan_time_limit(
            hosts,
            probe_timeout=timedelta(seconds=om_inventory_settings.TASK_TIMEOUT),
            probes_at_once=om_inventory_settings.MAX_CONCURRENT_PROBES,
        )
        margin = timedelta(seconds=30)
        started_at = utc_now() - limit - (margin if past else -margin)
        run = await ProbeRunManager.save(
            session,
            ProbeRun(
                profile=profile,
                subjects=[
                    _cluster_scan("cl-1", 0, host=f"db{n}")["subjects"][0]
                    for n in range(hosts)
                ],
                created_at=started_at,
                started_at=started_at,
                updated_at=utc_now(),
            ),
        )

        response = await api.post(f"{BASE}/scans", json=_cluster_scan("cl-2", 1))

        assert response.status_code == expected
        await session.refresh(run)
        assert run.error == (stuck_detail(limit) if failed else None)

    @pytest.mark.parametrize(
        ("hosts", "minutes"),
        [
            pytest.param(3, 21, id="replica-set"),
            pytest.param(4, 21, id="one-batch"),
            pytest.param(5, 27, id="two-batches"),
            pytest.param(40, 75, id="sharded"),
        ],
    )
    def test_the_time_limit_grows_with_the_batches(
        self, hosts: int, minutes: int
    ) -> None:
        """Allow the wait for a worker and twice the batches' timeouts.

        :param hosts: How many hosts the scan probes.
        :param minutes: The limit with three-minute probes, four at once.
        """
        limit = scan_time_limit(
            hosts, probe_timeout=timedelta(minutes=3), probes_at_once=4
        )

        assert limit == timedelta(minutes=minutes)


@pytest.mark.postgres
class TestTheScanLock:
    """Assert that requests arriving together cannot both find nothing open."""

    @pytest.mark.asyncio
    async def test_a_request_is_refused_while_another_checks(
        self, postgres_session_maker: async_sessionmaker[AsyncSession]
    ) -> None:
        """Refuse the request that finds the lock taken, unless its run is recorded.

        :param postgres_session_maker: Sessions on connections of their own.
        """
        body = ScanWrite.model_validate(_cluster_scan("cl-1", 1))
        async with (
            postgres_session_maker() as first,
            postgres_session_maker() as second,
        ):
            async with try_pg_advisory_xact_lock(first, SCAN_LOCK_NAMESPACE, 0) as held:
                assert held
                with pytest.raises(HTTPConflictException, match="being requested"):
                    await _record_scan_unless_open(second, body)

            run, recorded = await _record_scan_unless_open(second, body)
            assert recorded

            async with try_pg_advisory_xact_lock(first, SCAN_LOCK_NAMESPACE, 0) as held:
                assert held
                again, recorded = await _record_scan_unless_open(second, body)

        assert (again.id, recorded) == (run.id, False)


class TestReadObservation:
    """Assert the observation read contract."""

    @pytest.mark.asyncio
    async def test_returns_facts_and_collected_at(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Return the subject's stored facts and their collection time.

        :param api: The authenticated client.
        :param session: The database session the route shares.
        """
        stored = await _seed_observation(
            session,
            subject_key="m-1",
            facts={"unit.mongod.service.active_state": "active"},
        )

        response = await api.get(
            f"{BASE}/observations/m-1",
            params={"subject_kind": "member", "profile": "managed"},
        )

        assert response.status_code == status.HTTP_200_OK
        payload = response.json()
        assert payload["facts"] == {"unit.mongod.service.active_state": "active"}
        assert payload["collected_at"].startswith(stored.collected_at.isoformat()[:19])

    @pytest.mark.asyncio
    async def test_an_unreported_subject_is_404(self, api: AsyncClient) -> None:
        """Answer 404 for a subject no scan has reported, which reads as absent.

        :param api: The authenticated client.
        """
        response = await api.get(
            f"{BASE}/observations/nobody",
            params={"subject_kind": "member", "profile": "managed"},
        )
        assert response.status_code == status.HTTP_404_NOT_FOUND

    @pytest.mark.asyncio
    async def test_a_subject_is_read_per_profile(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Keep one subject's facts apart by profile, so a profile miss is 404.

        :param api: The authenticated client.
        :param session: The database session the route shares.
        """
        await _seed_observation(session, subject_key="m-1", profile=ScanProfile.MANAGED)

        response = await api.get(
            f"{BASE}/observations/m-1",
            params={"subject_kind": "member", "profile": "import_check"},
        )
        assert response.status_code == status.HTTP_404_NOT_FOUND
