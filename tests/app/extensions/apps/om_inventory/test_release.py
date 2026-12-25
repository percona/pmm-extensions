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

"""Test that an abandoned probe dispatch is not left in the queue.

The tasks API refuses a queue item identical to one already in flight, and every
sweep dispatches the same ``run-python`` to the same host with the same config. So a
run this app gives up waiting for does not merely cost one probe: it makes that host
answer ``409`` on every later sweep until someone clears the row by hand. These tests
pin the release, and pin the two ways it must not misfire — releasing a run that
already finished, and failing a sweep because its own cleanup failed.
"""

import asyncio
import logging
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.extensions.apps.om_inventory import dispatch as dispatch_module
from app.extensions.apps.om_inventory.config import om_inventory_settings
from app.extensions.apps.om_inventory.dispatch import probe_all, probe_host
from app.extensions.apps.om_inventory.inventory import InventoryService
from app.extensions.apps.om_inventory.mapping import MappedService
from app.extensions.apps.om_inventory.models import NodeResolution, ScanFailure
from tests.app.extensions.apps.om_inventory.conftest import HOST

HISTORY_ID = 779


def entries() -> list[MappedService]:
    """Build the one resolved service a host serves.

    :return: The mapping the dispatch is built from.
    """
    return [
        MappedService(
            service=InventoryService(
                service_id=1,
                external_id="ff0275b6-3633-474a-8068-3c39d3c7a4da",
                name="svc",
                port=27017,
                node_name=HOST,
                node_address="10.0.0.1",
            ),
            executor_host=HOST,
            resolution=NodeResolution.NAME,
        )
    ]


def make_api(
    statuses: list[str],
    *,
    stop_raises: Exception | None = None,
    get_raises: Exception | None = None,
) -> MagicMock:
    """Build a tasks API stub that answers a dispatch and then a poll sequence.

    :param statuses: The statuses ``GET /history/{id}`` returns, in order. The last is
        repeated once exhausted, which is what makes a never-terminal run expressible.
    :param stop_raises: Raised by ``POST /history/{id}/stop/`` when given.
    :param get_raises: Raised by every ``GET`` when given.
    :return: The stub.
    """
    api = MagicMock()
    remaining = list(statuses)

    async def get(path: str, **_: Any) -> dict[str, Any]:
        if get_raises is not None:
            raise get_raises
        status = remaining.pop(0) if len(remaining) > 1 else remaining[0]
        return {"id": HISTORY_ID, "status": status}

    async def post(path: str, **_: Any) -> dict[str, Any]:
        if path.endswith("/stop/"):
            if stop_raises is not None:
                raise stop_raises
            return {"id": HISTORY_ID, "status": "stopped"}
        return {"id": HISTORY_ID}

    api.get = AsyncMock(side_effect=get)
    api.post = AsyncMock(side_effect=post)
    return api


def stop_calls(api: MagicMock) -> list[str]:
    """Return the stop paths the dispatch posted to.

    :param api: The tasks API stub.
    :return: The paths.
    """
    return [
        call.args[0]
        for call in api.post.call_args_list
        if call.args and str(call.args[0]).endswith("/stop/")
    ]


async def _polled(api: MagicMock, *, times: int = 1) -> None:
    """Wait until the dispatched probes are polled.

    :param api: The tasks API stub.
    :param times: How many polls to wait for.
    """
    answer = api.get.side_effect
    polls = asyncio.Semaphore(0)

    async def get(path: str, **kwargs: Any) -> dict[str, Any]:
        polls.release()
        return await answer(path, **kwargs)

    api.get.side_effect = get
    async with asyncio.timeout(5):
        for _ in range(times):
            await polls.acquire()


@pytest.fixture(autouse=True)
def _fast_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """Shorten the wait so a timeout case takes a test's worth of time, not minutes."""
    monkeypatch.setattr(om_inventory_settings, "TASK_TIMEOUT", 1)
    monkeypatch.setattr(om_inventory_settings, "POLL_INTERVAL", 1)


class TestReleaseOnAbandonedDispatch:
    """Pin the release, and the two ways it must not misfire."""

    @pytest.mark.asyncio
    async def test_a_run_we_stop_waiting_for_is_released(self) -> None:
        """Stop a dispatch that never reached a terminal status."""
        api = make_api(["running"])

        result = await probe_host(api, HOST, entries())

        assert stop_calls(api) == [f"/history/{HISTORY_ID}/stop/"]
        assert result.error == (
            f"the scan on {HOST} did not finish within 1s and was cancelled (task "
            f"history {HISTORY_ID})"
        )
        assert result.error_code == ScanFailure.TIMED_OUT
        # The sweep still reports the probe as failed — releasing the queue item is
        # cleanup, not a rescue of the data this host owed.
        assert result.records == {}

    @pytest.mark.asyncio
    async def test_a_release_failure_is_reported_and_not_raised(self) -> None:
        """Say the queue item was left behind, rather than failing the sweep over it."""
        api = make_api(
            ["running"], stop_raises=RuntimeError("500: KeyError TaskStates")
        )

        result = await probe_host(api, HOST, entries())

        assert stop_calls(api) == [f"/history/{HISTORY_ID}/stop/"]
        assert f"the scan on {HOST} did not finish" in (result.error or "")
        # The operator needs to know which id is now blocking this host: the stop
        # route raises exactly where the allocation is gone, which is the case most
        # likely to have caused the abandonment.
        assert f"task history {HISTORY_ID} could not be released" in (
            result.error or ""
        )
        assert "may still be running on this node" in (result.error or "")
        assert "cancelled" not in (result.error or "")
        # The stuck run outranks the timeout: it is the part that will not clear.
        assert result.error_code == ScanFailure.BLOCKED

    @pytest.mark.asyncio
    async def test_a_finished_run_is_not_stopped(self) -> None:
        """Leave a terminal queue item alone when collection failed after it finished."""
        api = make_api(["success"])
        # The run finished; reading its logs is what failed.
        api.stream = MagicMock(side_effect=RuntimeError("log stream closed"))

        result = await probe_host(api, HOST, entries())

        assert stop_calls(api) == []
        assert "log stream closed" in (result.error or "")
        assert "could not be released" not in (result.error or "")

    @pytest.mark.asyncio
    async def test_a_dispatch_that_never_queued_releases_nothing(self) -> None:
        """Skip the release when no queue item was ever created."""
        api = MagicMock()
        api.post = AsyncMock(side_effect=RuntimeError("connection refused"))

        result = await probe_host(api, HOST, entries())

        assert stop_calls(api) == []
        assert "connection refused" in (result.error or "")

    @pytest.mark.asyncio
    async def test_an_unreadable_status_still_releases(self) -> None:
        """Stop the run anyway when its status cannot be read.

        Not knowing whether an item is in flight is not a reason to leave it there;
        an unnecessary stop costs one refused request, a missed one costs the host.
        """
        api = make_api(["running"], get_raises=RuntimeError("gateway timeout"))

        await probe_host(api, HOST, entries())

        assert stop_calls(api) == [f"/history/{HISTORY_ID}/stop/"]


class TestReleaseOnCancelledDispatch:
    """Pin the release of the probes a cancelled scan leaves behind."""

    @pytest.fixture(autouse=True)
    def _poll_until_cancelled(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Keep a probe polling, without a pause, for as long as the test needs it.

        :param monkeypatch: Restores the real settings after the test.
        """
        monkeypatch.setattr(om_inventory_settings, "POLL_INTERVAL", 0)

    @pytest.mark.asyncio
    async def test_a_cancelled_probe_is_released(self) -> None:
        """Stop the dispatch, and let the cancellation through."""
        api = make_api(["running"])
        probe = asyncio.create_task(probe_host(api, HOST, entries()))
        await _polled(api)

        probe.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(probe, timeout=5)

        assert stop_calls(api) == [f"/history/{HISTORY_ID}/stop/"]

    @pytest.mark.asyncio
    async def test_a_release_that_hangs_is_given_up(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Bound the release, so a tasks API that is away does not hold the worker.

        :param monkeypatch: Shortens the time a release may take.
        :param caplog: Captures the warning that names the run left behind.
        """
        monkeypatch.setattr(dispatch_module, "CANCELLED_RELEASE_SECONDS", 0.01)
        api = make_api(["running"])
        probe = asyncio.create_task(probe_host(api, HOST, entries()))
        await _polled(api)

        async def hang(_path: str, **_: Any) -> None:
            await asyncio.sleep(60)

        api.post.side_effect = hang
        probe.cancel()
        with (
            caplog.at_level(logging.WARNING, logger=dispatch_module.__name__),
            pytest.raises(asyncio.CancelledError),
        ):
            await asyncio.wait_for(probe, timeout=5)

        assert [record.getMessage() for record in caplog.records] == [
            f"OM inventory: gave up releasing probe task history {HISTORY_ID} of a cancelled scan"
        ]

    @pytest.mark.asyncio
    async def test_a_cancelled_sweep_waits_for_every_release(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Release every running probe before the caller closes its client.

        :param monkeypatch: Leaves one host waiting for its turn.
        """
        monkeypatch.setattr(om_inventory_settings, "MAX_CONCURRENT_PROBES", 2)
        api = make_api(["running"])
        dispatch = api.post.side_effect
        released: list[str] = []

        async def post(path: str, **kwargs: Any) -> dict[str, Any]:
            if path.endswith("/stop/"):
                await asyncio.sleep(0.01)
                released.append(path)
            return await dispatch(path, **kwargs)

        api.post.side_effect = post
        sweep = asyncio.create_task(probe_all(api, [], ["db00", "db01", "db02"]))
        await _polled(api, times=2)

        sweep.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(sweep, timeout=5)

        assert released == [f"/history/{HISTORY_ID}/stop/"] * 2
