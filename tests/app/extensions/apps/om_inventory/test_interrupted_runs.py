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

"""Test that a scan whose sweep was lost does not hold every later one.

A live sweep writes its run every ``HEARTBEAT_INTERVAL``. A started run that goes
``RUN_LEASE`` without a write lost its sweep, to a worker restart or kill, or to a
PMM Server restart that took the database its failure would have been written to,
and the next scan fails it. A run no worker started is given ``START_WAIT``. A sweep
whose run was failed under it stops.

Every row is refreshed from the database before it is asserted on, so a test sees
what was written rather than what an ORM update painted onto the object in memory.
"""

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager, nullcontext
from datetime import datetime, timedelta, UTC
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID

import pytest
from sqlmodel import col
from sqlmodel.ext.asyncio.session import AsyncSession

from app.core.utils.date_time import make_datetime_utc, utc_now
from app.extensions.apps.om_inventory import crud as crud_module
from app.extensions.apps.om_inventory import service as service_module
from app.extensions.apps.om_inventory.config import om_inventory_settings
from app.extensions.apps.om_inventory.crud import (
    conflicting_run,
    fail_expired_runs,
    fail_running_run,
    INTERRUPTED_DETAIL,
    NOT_STARTED_DETAIL,
    ProbeRunManager,
    RUN_LEASE,
    scan_refusal,
    skip_running_run,
    START_WAIT,
    stuck_detail,
    touch_run,
)
from app.extensions.apps.om_inventory.models import (
    ProbeRun,
    ProbeRunStatus,
    ScanProfile,
)
from app.extensions.apps.om_inventory.service import (
    finalise,
    run_probe,
    run_scan,
    RunLostError,
    RunProgress,
)
from tests.app.extensions.apps.om_inventory.conftest import CLEAN_OUTCOME, host

#: Far longer than any run in these tests, so only the lease can reap one.
STALE_AFTER = timedelta(hours=4)
#: Writes to wait for, so a test sees the timer repeat and not only the first one.
BEATS = 3
#: Long enough that a block still waiting on it was stopped from outside.
FOREVER = 60


async def _last_written(session: AsyncSession, run: ProbeRun, when: datetime) -> None:
    """Make ``when`` the run's last write, as a sweep that stopped then would leave it.

    :param session: The database session.
    :param run: The run.
    :param when: Its last write.
    """
    await ProbeRunManager.update_where(
        session, {"updated_at": when}, col(ProbeRun.id) == run.id
    )


async def _stored(session: AsyncSession, run: ProbeRun) -> ProbeRun:
    """Read the run back from the database, not from the session's memory.

    :param session: The database session.
    :param run: The run.
    :return: The run as stored.
    """
    await session.refresh(run)
    return run


#: A started run, reaped after the lease, and one no worker started, after the wait.
LOST = [
    pytest.param(True, id="started"),
    pytest.param(False, id="never-started"),
]


async def _lost_run(
    session: AsyncSession, *, started: bool
) -> tuple[ProbeRun, datetime]:
    """Store a running run silent for just longer than it is allowed.

    :param session: The database session.
    :param started: Whether a worker ever wrote it.
    :return: The run, and when it was last written or, never started, created.
    """
    since = utc_now() - (RUN_LEASE if started else START_WAIT) - timedelta(seconds=1)
    run = await ProbeRunManager.save(
        session, ProbeRun(created_at=since, started_at=since)
    )
    if started:
        await _last_written(session, run, since)
    return run, since


async def _assert_reaped(session: AsyncSession, *, started: bool) -> None:
    """Assert a run silent for longer than it is allowed is failed, not honoured.

    :param session: The database session.
    :param started: Whether a worker ever wrote it.
    """
    run, _ = await _lost_run(session, started=started)

    assert await conflicting_run(session, None, stale_after=STALE_AFTER) is None

    stored = await _stored(session, run)
    detail = INTERRUPTED_DETAIL if started else NOT_STARTED_DETAIL
    assert (stored.status, stored.error) == (ProbeRunStatus.FAILED, detail)
    assert stored.finished_at is not None


async def _assert_a_renewed_run_still_blocks(
    session: AsyncSession, *, started: bool
) -> None:
    """Assert a run renewed between the conflict check's read and its write is kept.

    :param session: The database session.
    :param started: Whether a worker ever wrote it.
    """
    run, since = await _lost_run(session, started=started)
    read = ProbeRun(
        id=run.id,
        created_at=since,
        started_at=since,
        updated_at=since if started else None,
    )
    assert await touch_run(session, run.id)

    with patch.object(crud_module, "running_runs", AsyncMock(return_value=[read])):
        blocking = await conflicting_run(session, None, stale_after=STALE_AFTER)

    assert blocking is read
    stored = await _stored(session, run)
    assert (stored.status, stored.error) == (ProbeRunStatus.RUNNING, None)


class TestALostRunIsReaped:
    """Fail a running run whose sweep stopped writing it, and only that one."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("started", LOST)
    async def test_a_silent_run_is_failed(
        self, session: AsyncSession, *, started: bool
    ) -> None:
        """Fail the run and let the new scan through.

        :param session: The database session.
        :param started: Whether a worker ever wrote it.
        """
        await _assert_reaped(session, started=started)

    @pytest.mark.postgres
    @pytest.mark.asyncio
    @pytest.mark.parametrize("started", LOST)
    async def test_a_silent_run_is_failed_on_postgres(
        self, postgres_session: AsyncSession, *, started: bool
    ) -> None:
        """Do the same on PostgreSQL.

        :param postgres_session: A session on real PostgreSQL.
        :param started: Whether a worker ever wrote it.
        """
        await _assert_reaped(postgres_session, started=started)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("started", LOST)
    async def test_a_run_renewed_before_the_write_still_blocks(
        self, session: AsyncSession, *, started: bool
    ) -> None:
        """Keep a run its heartbeat or its worker renewed after the run was read.

        The read found it silent for too long; the failure write checks again and
        finds it renewed, so it is not failed and still holds its hosts.

        :param session: The database session.
        :param started: Whether a worker had written it before the read.
        """
        await _assert_a_renewed_run_still_blocks(session, started=started)

    @pytest.mark.postgres
    @pytest.mark.asyncio
    @pytest.mark.parametrize("started", LOST)
    async def test_a_run_renewed_before_the_write_still_blocks_on_postgres(
        self, postgres_session: AsyncSession, *, started: bool
    ) -> None:
        """Do the same on PostgreSQL.

        :param postgres_session: A session on real PostgreSQL.
        :param started: Whether a worker had written it before the read.
        """
        await _assert_a_renewed_run_still_blocks(postgres_session, started=started)

    @pytest.mark.asyncio
    async def test_a_run_written_within_the_lease_still_blocks(
        self, session: AsyncSession
    ) -> None:
        """Honour a run whose sweep wrote it inside the lease, however old the run.

        :param session: The database session.
        """
        run = await ProbeRunManager.save(
            session, ProbeRun(started_at=utc_now() - timedelta(hours=1))
        )
        await _last_written(session, run, utc_now() - RUN_LEASE / 2)

        blocking = await conflicting_run(session, None, stale_after=STALE_AFTER)

        assert blocking is not None
        assert blocking.id == run.id

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("waited", "reaped"),
        [
            pytest.param(START_WAIT + timedelta(seconds=1), True, id="past-the-wait"),
            pytest.param(RUN_LEASE + timedelta(seconds=1), False, id="past-the-lease"),
            pytest.param(timedelta(seconds=1), False, id="just-queued"),
        ],
    )
    async def test_a_run_no_worker_started_is_given_the_start_wait(
        self, session: AsyncSession, waited: timedelta, *, reaped: bool
    ) -> None:
        """Wait ``START_WAIT``, not the lease, for a run still queued for a worker.

        Its message outlives a restart of the worker alone and waits while every
        worker process is busy, so the lease alone would drop scans still wanted.

        :param session: The database session.
        :param waited: How long ago it was created.
        :param reaped: Whether it is expected failed.
        """
        run = await ProbeRunManager.save(
            session, ProbeRun(created_at=utc_now() - waited)
        )

        blocking = await conflicting_run(session, None, stale_after=STALE_AFTER)

        assert (blocking is None) is reaped
        stored = await _stored(session, run)
        expected = (
            (ProbeRunStatus.FAILED, NOT_STARTED_DETAIL)
            if reaped
            else (ProbeRunStatus.RUNNING, None)
        )
        assert (stored.status, stored.error) == expected


class TestExpiredRunsAreFailedTogether:
    """Fail however many expired runs there are with one write."""

    @pytest.mark.asyncio
    async def test_one_statement_fails_them_all(self, session: AsyncSession) -> None:
        """Fail a pile of lost runs at once, and leave the live one running.

        :param session: The database session.
        """
        lost = [(await _lost_run(session, started=n % 2 == 0))[0] for n in range(6)]
        live = await ProbeRunManager.save(session, ProbeRun(updated_at=utc_now()))

        with patch.object(session, "exec", wraps=session.exec) as statement:
            await fail_expired_runs(session, utc_now(), STALE_AFTER)

        statement.assert_awaited_once()
        assert (await _stored(session, live)).status is ProbeRunStatus.RUNNING
        assert [(await _stored(session, run)).error for run in lost] == [
            INTERRUPTED_DETAIL,
            NOT_STARTED_DETAIL,
        ] * 3


class TestTouchRun:
    """Mark a run alive only while it is still running, and say which."""

    @pytest.mark.asyncio
    async def test_a_running_run_is_marked_alive(self, session: AsyncSession) -> None:
        """Move the run's last write to now.

        :param session: The database session.
        """
        run = await ProbeRunManager.save(session, ProbeRun())
        await _last_written(session, run, utc_now() - timedelta(hours=1))

        assert await touch_run(session, run.id)

        stored = await _stored(session, run)
        assert stored.updated_at is not None
        assert utc_now() - make_datetime_utc(stored.updated_at) < RUN_LEASE

    @pytest.mark.asyncio
    async def test_a_finished_run_is_left_alone(self, session: AsyncSession) -> None:
        """Leave a run that already reached a terminal status as it is.

        :param session: The database session.
        """
        run = await ProbeRunManager.save(
            session, ProbeRun(status=ProbeRunStatus.FAILED, error=INTERRUPTED_DETAIL)
        )
        an_hour_ago = utc_now() - timedelta(hours=1)
        await _last_written(session, run, an_hour_ago)

        assert not await touch_run(session, run.id)

        stored = await _stored(session, run)
        assert stored.updated_at is not None
        assert make_datetime_utc(stored.updated_at) == an_hour_ago


class TestTheHeartbeat:
    """Write the run on a timer while the sweep runs, and stop it once it is lost."""

    @pytest.fixture
    def touched(self, monkeypatch: pytest.MonkeyPatch) -> Iterator[AsyncMock]:
        """Stand in for the write, on an interval short enough to see several.

        :param monkeypatch: Restores the real interval after the test.
        :return: The stub, answering that the run is still running.
        """
        monkeypatch.setattr(
            service_module, "HEARTBEAT_INTERVAL", timedelta(milliseconds=5)
        )
        stub = AsyncMock(return_value=True)
        with (
            patch.object(service_module, "touch_run", stub),
            patch.object(
                service_module,
                "get_async_session_maker",
                return_value=lambda: nullcontext(MagicMock()),
            ),
        ):
            yield stub

    @pytest.mark.asyncio
    async def test_it_beats_until_the_block_ends(self, touched: AsyncMock) -> None:
        """Write again every interval, and never once the block is left.

        :param touched: The write.
        """
        run_id = ProbeRun().id
        repeated = asyncio.Event()

        def write(*_args: object) -> bool:
            if touched.await_count >= BEATS:
                repeated.set()
            return True

        touched.side_effect = write

        async with service_module._heartbeat(run_id):
            await asyncio.wait_for(repeated.wait(), timeout=5)
        beats = touched.await_count
        await asyncio.sleep(0.05)

        assert touched.await_count == beats
        assert {call.args[1] for call in touched.await_args_list} == {run_id}

    @pytest.mark.asyncio
    async def test_a_failed_write_does_not_stop_it(self, touched: AsyncMock) -> None:
        """Log a write that fails and make the next one anyway.

        :param touched: The write.
        """
        retried = asyncio.Event()

        def write(*_args: object) -> bool:
            if touched.await_count == 1:
                raise OSError("connection refused")
            retried.set()
            return True

        touched.side_effect = write

        async with service_module._heartbeat(ProbeRun().id):
            await asyncio.wait_for(retried.wait(), timeout=5)

    @pytest.mark.asyncio
    async def test_a_lost_run_stops_the_block(self, touched: AsyncMock) -> None:
        """Cancel the block and raise ``RunLostError`` once the run is not running.

        :param touched: The write.
        """
        run_id = ProbeRun().id
        touched.side_effect = [True, False]

        with pytest.raises(RunLostError) as raised:
            async with service_module._heartbeat(run_id):
                await asyncio.sleep(FOREVER)

        assert raised.value.run_id == run_id

    @pytest.mark.asyncio
    async def test_another_cancellation_is_kept(self, touched: AsyncMock) -> None:
        """Let a cancellation that is not the heartbeat's own reach the caller.

        :param touched: The write.
        """
        started = asyncio.Event()

        async def sweep() -> None:
            async with service_module._heartbeat(ProbeRun().id):
                started.set()
                await asyncio.sleep(FOREVER)

        task = asyncio.create_task(sweep())
        await asyncio.wait_for(started.wait(), timeout=5)
        task.cancel()

        with pytest.raises(asyncio.CancelledError):
            await task


class TestAHungScanIsStopped:
    """Stop a scan that hangs under a live heartbeat, so the next one may start."""

    @pytest.mark.asyncio
    async def test_its_worker_stops_once_it_is_failed(
        self, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Fail the scan for its age, and free the worker that still runs it.

        :param session: The database session.
        :param monkeypatch: Restores the real interval after the test.
        """
        monkeypatch.setattr(
            service_module, "HEARTBEAT_INTERVAL", timedelta(milliseconds=5)
        )
        run = await ProbeRunManager.save(
            session,
            ProbeRun(
                profile=ScanProfile.MANAGED,
                subjects=[
                    {"subject_kind": "member", "subject_key": "m-1", "host": "db00"}
                ],
                started_at=utc_now() - timedelta(hours=1),
            ),
        )
        # The session is shared, so its users take turns.
        turn = asyncio.Lock()
        probing = asyncio.Event()

        @asynccontextmanager
        async def shared() -> AsyncGenerator[AsyncSession]:
            async with turn:
                yield session

        async def hang(*_args: object, **_kwargs: object) -> None:
            probing.set()
            await asyncio.sleep(FOREVER)

        with (
            patch.object(
                service_module, "get_async_session_maker", return_value=shared
            ),
            patch.object(service_module, "get_internal_token"),
            patch.object(
                service_module,
                "_held_clients",
                return_value=nullcontext((MagicMock(), MagicMock())),
            ),
            patch.object(service_module, "probe_all", hang),
        ):
            worker = asyncio.create_task(run_scan(run.id))
            await asyncio.wait_for(probing.wait(), timeout=5)
            async with turn:
                refusal = await scan_refusal(
                    session,
                    ScanProfile.MANAGED,
                    {"m-2"},
                    workers=4,
                    stale_after=STALE_AFTER,
                    probe_timeout=timedelta(minutes=3),
                    probes_at_once=4,
                )
            stopped = await asyncio.wait_for(worker, timeout=5)

        assert (refusal, stopped) == (None, run.id)
        stored = await _stored(session, run)
        assert (stored.status, stored.error) == (
            ProbeRunStatus.FAILED,
            stuck_detail(timedelta(minutes=21)),
        )


class TestTheScheduledScanReapsALostRun:
    """Reap a lost run on the path beat takes, which never goes through the endpoint."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("started", "silent", "detail"),
        [
            pytest.param(True, RUN_LEASE, INTERRUPTED_DETAIL, id="started"),
            pytest.param(False, START_WAIT, NOT_STARTED_DETAIL, id="never-started"),
        ],
    )
    async def test_the_lost_run_is_failed_and_the_scan_runs(
        self,
        session: AsyncSession,
        monkeypatch: pytest.MonkeyPatch,
        *,
        started: bool,
        silent: timedelta,
        detail: str,
    ) -> None:
        """Fail the lost run, then sweep the estate it was holding.

        :param session: The database session.
        :param monkeypatch: Turns the sweep on for the test.
        :param started: Whether a worker ever wrote the lost run.
        :param silent: How long it has gone without a write.
        :param detail: The failure it is expected to get.
        """
        monkeypatch.setattr(om_inventory_settings, "ENABLED", True)
        since = utc_now() - silent - timedelta(seconds=1)
        lost = await ProbeRunManager.save(
            session, ProbeRun(created_at=since, started_at=since)
        )
        if started:
            await _last_written(session, lost, since)
        sweep = AsyncMock(return_value=CLEAN_OUTCOME)

        with (
            patch.object(
                service_module,
                "get_async_session_maker",
                return_value=lambda: nullcontext(session),
            ),
            patch.object(service_module, "sweep", sweep),
            patch.object(service_module, "persist_estate", AsyncMock()),
        ):
            scheduled = await run_probe()

        sweep.assert_awaited_once()
        stored = await _stored(session, lost)
        assert (stored.status, stored.error) == (ProbeRunStatus.FAILED, detail)
        swept = await ProbeRunManager.get(session, id=scheduled)
        assert swept.status is ProbeRunStatus.SUCCESS

    @pytest.mark.asyncio
    async def test_a_scan_lost_before_its_first_beat_is_given_the_lease(
        self, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Reap a scheduled run lost before its heartbeat after the lease, not the wait.

        Its worker created the run, so the run was started, though not yet written.

        :param session: The database session.
        :param monkeypatch: Turns the sweep on for the test.
        """
        monkeypatch.setattr(om_inventory_settings, "ENABLED", True)
        refused = OSError("connection refused")

        with (
            patch.object(
                service_module,
                "get_async_session_maker",
                return_value=lambda: nullcontext(session),
            ),
            patch.object(
                service_module, "publish_snapshot", AsyncMock(side_effect=refused)
            ),
            pytest.raises(OSError, match="connection refused"),
        ):
            await run_probe()

        [lost] = await crud_module.running_runs(session)
        later = utc_now() + RUN_LEASE + timedelta(seconds=1)
        with patch.object(crud_module, "utc_now", return_value=later):
            assert await conflicting_run(session, None, stale_after=STALE_AFTER) is None

        stored = await _stored(session, lost)
        assert (stored.status, stored.error) == (
            ProbeRunStatus.FAILED,
            INTERRUPTED_DETAIL,
        )


class TestALostFailureWriteIsLeftToTheLease:
    """Reap a run whose failure write was lost while the database was away."""

    @pytest.mark.asyncio
    async def test_the_run_is_failed_once_its_lease_runs_out(
        self, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Leave the run running when the failure write fails, then reap it by lease.

        As when PMM Server restarts mid-scan: the sweep fails, and so does the write
        that should record it, so the task ends with its run still running.

        :param session: The database session.
        :param monkeypatch: Turns the sweep on for the test.
        """
        monkeypatch.setattr(om_inventory_settings, "ENABLED", True)
        run = await ProbeRunManager.save(session, ProbeRun())
        refused = OSError("connection refused")

        with (
            patch.object(
                service_module,
                "get_async_session_maker",
                return_value=lambda: nullcontext(session),
            ),
            patch.object(service_module, "sweep", AsyncMock(side_effect=refused)),
            patch.object(
                service_module, "fail_running_run", AsyncMock(side_effect=refused)
            ),
            pytest.raises(OSError, match="connection refused"),
        ):
            await run_probe(execution_id=run.id, node_ids=[])

        assert (await _stored(session, run)).status is ProbeRunStatus.RUNNING
        await _last_written(session, run, utc_now() - RUN_LEASE - timedelta(seconds=1))

        assert await conflicting_run(session, None, stale_after=STALE_AFTER) is None

        stored = await _stored(session, run)
        assert (stored.status, stored.error) == (
            ProbeRunStatus.FAILED,
            INTERRUPTED_DETAIL,
        )


class TestOneClock:
    """Write ``updated_at`` from the clock the lease is read against."""

    @pytest.mark.asyncio
    async def test_a_progress_write_uses_this_process_clock(
        self, session: AsyncSession
    ) -> None:
        """Stamp the progress write with ``utc_now()``, not the database's ``now()``.

        A database clock behind this process's would make each progress write look
        older than it is, and reap a live sweep between two heartbeats.

        :param session: The database session.
        """
        run = await ProbeRunManager.save(session, ProbeRun())
        then = datetime(2020, 1, 1, tzinfo=UTC)

        with (
            patch.object(
                service_module,
                "get_async_session_maker",
                return_value=lambda: nullcontext(session),
            ),
            patch.object(crud_module, "utc_now", return_value=then),
        ):
            await RunProgress(run.id).started([])

        stored = await _stored(session, run)
        assert stored.updated_at is not None
        assert make_datetime_utc(stored.updated_at) == then


class TestAnEndedRunKeepsItsRecord:
    """Leave a run that reached a terminal status as it ended, whatever writes late."""

    @pytest.mark.asyncio
    async def test_a_late_progress_write_is_dropped(
        self, session: AsyncSession
    ) -> None:
        """Keep the counts a run had when the lease failed it.

        :param session: The database session.
        """
        run = await ProbeRunManager.save(
            session, ProbeRun(status=ProbeRunStatus.FAILED, error=INTERRUPTED_DETAIL)
        )

        with patch.object(
            service_module,
            "get_async_session_maker",
            return_value=lambda: nullcontext(session),
        ):
            await RunProgress(run.id).started([host("db00")])

        stored = await _stored(session, run)
        assert (stored.status, stored.hosts_total, stored.updated_at) == (
            ProbeRunStatus.FAILED,
            0,
            None,
        )

    @pytest.mark.asyncio
    async def test_a_late_skip_is_dropped(
        self, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Keep the failure the lease gave a run while ``run_probe`` was checking it.

        :param session: The database session.
        :param monkeypatch: Turns the sweep off, so ``run_probe`` skips the run.
        """
        monkeypatch.setattr(om_inventory_settings, "ENABLED", False)
        run = await ProbeRunManager.save(session, ProbeRun())

        async def failed_meanwhile(*_args: object) -> None:
            await fail_running_run(session, run.id, INTERRUPTED_DETAIL)

        with (
            patch.object(
                service_module,
                "get_async_session_maker",
                return_value=lambda: nullcontext(session),
            ),
            patch.object(
                service_module,
                "publish_snapshot",
                AsyncMock(side_effect=failed_meanwhile),
            ),
        ):
            await run_probe(execution_id=run.id, node_ids=[])

        stored = await _stored(session, run)
        assert (stored.status, stored.error) == (
            ProbeRunStatus.FAILED,
            INTERRUPTED_DETAIL,
        )


class TestFinaliseAfterTheLease:
    """Record a run the lease failed, but whose sweep finished after all, as finished."""

    @pytest.mark.asyncio
    async def test_the_interrupted_detail_is_cleared(
        self, session: AsyncSession
    ) -> None:
        """Write the real outcome and drop the lease's error with it.

        :param session: The database session.
        """
        run = await ProbeRunManager.save(
            session, ProbeRun(status=ProbeRunStatus.FAILED, error=INTERRUPTED_DETAIL)
        )

        await finalise(session, run.id, CLEAN_OUTCOME)

        stored = await _stored(session, run)
        assert (stored.status, stored.error) == (ProbeRunStatus.SUCCESS, None)


#: Each way a run is ended while it runs, and the status it ends with.
ENDINGS = [
    pytest.param(fail_running_run, ProbeRunStatus.FAILED, id="fail"),
    pytest.param(skip_running_run, ProbeRunStatus.SKIPPED, id="skip"),
]


class TestEndARunningRun:
    """End a run only while it is still running."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("end", "ended"), ENDINGS)
    async def test_a_running_run_is_ended(
        self,
        session: AsyncSession,
        end: Callable[[AsyncSession, UUID, str], Awaitable[bool]],
        ended: ProbeRunStatus,
    ) -> None:
        """Record the ending on a run still in flight.

        :param session: The database session.
        :param end: How the run is ended.
        :param ended: The status it ends with.
        """
        run = await ProbeRunManager.save(session, ProbeRun())

        assert await end(session, run.id, "connection refused")

        stored = await _stored(session, run)
        assert (stored.status, stored.error) == (ended, "connection refused")
        assert stored.finished_at is not None

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "end", [fail_running_run, skip_running_run], ids=["fail", "skip"]
    )
    @pytest.mark.parametrize(
        "run_status",
        [ProbeRunStatus.SUCCESS, ProbeRunStatus.PARTIAL, ProbeRunStatus.FAILED],
    )
    async def test_a_finished_run_is_not_rewritten(
        self,
        session: AsyncSession,
        end: Callable[[AsyncSession, UUID, str], Awaitable[bool]],
        run_status: ProbeRunStatus,
    ) -> None:
        """Leave a run that already reached a terminal status as it is.

        :param session: The database session.
        :param end: How the run would be ended.
        :param run_status: Its terminal status.
        """
        run = await ProbeRunManager.save(
            session, ProbeRun(status=run_status, error="its own")
        )

        assert not await end(session, run.id, "late")

        stored = await _stored(session, run)
        assert (stored.status, stored.error) == (run_status, "its own")
