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

"""Assert BootstrapRun persists and round-trips its hosts document correctly."""

import pytest
from sqlmodel.ext.asyncio.session import AsyncSession

from app.extensions.apps.om_bootstrap.models import BootstrapRun, BootstrapRunStatus
from app.extensions.apps.om_bootstrap.persistence import (
    dump_host_states,
    dump_run_steps,
    parse_host_states,
    parse_member_configs,
    parse_run_steps,
)
from app.extensions.apps.om_bootstrap.strategy import (
    HostBootstrapState,
    InstallMethod,
    MemberConfig,
    OperatingSystem,
    StepRecord,
    StepStatus,
)
from tests.app.extensions.apps.om_bootstrap.factories import BootstrapRunFactory

RUNNING_STEP_TASK_HISTORY_ID = 42


def _host_states() -> list[HostBootstrapState]:
    return [
        HostBootstrapState(
            host="node00",
            steps=[
                StepRecord(name="pre_check", status=StepStatus.SUCCEEDED),
                StepRecord(
                    name="configure_repository",
                    status=StepStatus.RUNNING,
                    task_history_id=RUNNING_STEP_TASK_HISTORY_ID,
                ),
                StepRecord(name="install_package"),
            ],
        ),
        HostBootstrapState(host="node01", steps=[StepRecord(name="pre_check")]),
    ]


class TestDumpAndParseHostStatesRoundTrip:
    """Assert the plain-JSON shape a run persists survives the round trip."""

    def test_round_trips_without_a_database(self) -> None:
        """dump_host_states then parse_host_states returns equivalent typed state."""
        original = _host_states()

        parsed = parse_host_states(
            BootstrapRunFactory.build(
                hosts=dump_host_states(original),
            )
        )

        assert parsed == original

    def test_running_step_carries_its_task_history_id_through(self) -> None:
        """Keep StepRecord's dispatch-tracking field through the round trip."""
        parsed = parse_host_states(
            BootstrapRunFactory.build(
                hosts=dump_host_states(_host_states()),
            )
        )

        running_step = parsed[0].steps[1]
        assert running_step.task_history_id == RUNNING_STEP_TASK_HISTORY_ID


def _run_steps() -> list[StepRecord]:
    return [
        StepRecord(name="initiate_replica_set", status=StepStatus.SUCCEEDED),
        StepRecord(
            name="a_later_run_step",
            status=StepStatus.RUNNING,
            task_history_id=RUNNING_STEP_TASK_HISTORY_ID,
        ),
    ]


class TestDumpAndParseRunStepsRoundTrip:
    """Assert run-level steps' plain-JSON shape survives the round trip."""

    def test_round_trips_without_a_database(self) -> None:
        """dump_run_steps then parse_run_steps returns equivalent typed state."""
        original = _run_steps()

        parsed = parse_run_steps(
            BootstrapRunFactory.build(
                run_steps=dump_run_steps(original),
            )
        )

        assert parsed == original


class TestParseMemberConfigs:
    """Assert a run's persisted member settings parse back into typed settings."""

    def test_parses_each_host_s_settings(self) -> None:
        """Return the same settings that were dumped, keyed by host."""
        configs = {
            "node00": MemberConfig(priority=0, votes=False, hidden=True),
            "node01": MemberConfig(priority=2, bind_ip="10.0.0.1"),
        }
        run = BootstrapRunFactory.build(
            member_configs={
                host: config.model_dump(mode="json") for host, config in configs.items()
            }
        )

        assert parse_member_configs(run) == configs

    def test_parses_a_delayed_member_that_votes(self) -> None:
        """Read back a delayed voter, which ``trigger_run`` refuses but an older run may have stored."""
        configs = {
            "node02": MemberConfig(priority=0, votes=True, hidden=True, delay_secs=60)
        }
        run = BootstrapRunFactory.build(
            member_configs={
                host: config.model_dump(mode="json") for host, config in configs.items()
            }
        )

        assert parse_member_configs(run) == configs

    def test_a_run_without_settings_parses_empty(self) -> None:
        """Return no settings, leaving every host on MongoDB's defaults."""
        assert parse_member_configs(BootstrapRunFactory.build(member_configs={})) == {}


class TestBootstrapRunPersistence:
    """Assert a run actually survives a database round trip, not just in memory."""

    @pytest.mark.asyncio
    async def test_insert_and_read_back(self, session: AsyncSession) -> None:
        """Exercise the enum and JSON columns end to end, not just in the model."""
        run = BootstrapRun(
            install_method=InstallMethod.PACKAGES,
            os=OperatingSystem.ROCKY,
            mongodb_version="7.0",
            replica_set_name="rs-persisted",
            hosts=dump_host_states(_host_states()),
            run_steps=dump_run_steps(_run_steps()),
        )
        session.add(run)
        await session.commit()
        await session.refresh(run)

        reloaded = await session.get(BootstrapRun, run.id)

        assert reloaded is not None
        assert reloaded.status == BootstrapRunStatus.RUNNING
        assert reloaded.install_method == InstallMethod.PACKAGES
        assert reloaded.os == OperatingSystem.ROCKY
        assert parse_host_states(reloaded) == _host_states()
        assert parse_run_steps(reloaded) == _run_steps()
