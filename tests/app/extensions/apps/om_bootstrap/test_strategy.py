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

"""Assert the strategy module's derived values and BootstrapSpec's path shape.

A host's status comes from its steps, not a stored field; the seed host follows the
member settings; a spec refuses a data or log path that rollback could misread.
"""

import pytest
from pydantic import ValidationError

from app.extensions.apps.om_bootstrap.strategy import (
    BootstrapSpec,
    choose_seed_host,
    HostBootstrapState,
    InstallMethod,
    MemberConfig,
    OperatingSystem,
    StepRecord,
    StepStatus,
)
from tests.app.extensions.apps.om_bootstrap.factories import BootstrapSpecFactory


def _state(*statuses: StepStatus) -> HostBootstrapState:
    return HostBootstrapState(
        host="node00",
        steps=[
            StepRecord(name=f"step{i}", status=status)
            for i, status in enumerate(statuses)
        ],
    )


class TestHostBootstrapStateStatus:
    """Cover each :meth:`HostBootstrapState.status` branch with one case."""

    def test_all_pending_is_pending(self) -> None:
        """Report pending, not running, for a host nothing has touched yet."""
        assert (
            _state(StepStatus.PENDING, StepStatus.PENDING).status == StepStatus.PENDING
        )

    def test_one_running_is_running(self) -> None:
        """Mark the whole host running while one step is actively running."""
        state = _state(StepStatus.SUCCEEDED, StepStatus.RUNNING, StepStatus.PENDING)

        assert state.status == StepStatus.RUNNING

    def test_a_finished_step_ahead_of_pending_ones_is_running(self) -> None:
        """Report running when a succeeded step is followed by an untouched one."""
        state = _state(StepStatus.SUCCEEDED, StepStatus.PENDING)

        assert state.status == StepStatus.RUNNING

    def test_all_succeeded_is_succeeded(self) -> None:
        """Treat every step succeeding as what "done" actually means."""
        state = _state(StepStatus.SUCCEEDED, StepStatus.SUCCEEDED)

        assert state.status == StepStatus.SUCCEEDED

    def test_succeeded_and_skipped_is_succeeded(self) -> None:
        """Count a skipped step (e.g. TLS on a non-TLS spec) toward completion."""
        state = _state(StepStatus.SUCCEEDED, StepStatus.SKIPPED)

        assert state.status == StepStatus.SUCCEEDED

    def test_any_failed_is_failed_even_after_a_success(self) -> None:
        """Fail the host on one failure, regardless of what already succeeded."""
        state = _state(StepStatus.SUCCEEDED, StepStatus.FAILED, StepStatus.PENDING)

        assert state.status == StepStatus.FAILED

    def test_no_steps_is_pending_not_succeeded(self) -> None:
        """Report no steps as pending, not done, despite all() being vacuously true."""
        assert _state().status == StepStatus.PENDING

    def test_pending_finalize_steps_do_not_make_a_succeeded_host_unfinished(
        self,
    ) -> None:
        """Keep every finalize step pending until the run-level steps succeed.

        A host whose forward steps all succeeded must still read as succeeded
        even though its finalize_steps haven't started yet — otherwise a
        perfectly normal, still-in-progress run would never satisfy
        nextRunStepAction's own "every host succeeded" gate.
        """
        state = HostBootstrapState(
            host="node00",
            steps=[StepRecord(name="only-step", status=StepStatus.SUCCEEDED)],
            finalize_steps=[StepRecord(name="finalize_step")],
        )

        assert state.status == StepStatus.SUCCEEDED


class TestChooseSeedHost:
    """Assert the run initiates on a host no later member takes the primary from."""

    def test_defaults_to_the_first_host(self) -> None:
        """Pick the first host when every host has MongoDB's default settings."""
        assert choose_seed_host(["node00", "node01", "node02"], {}) == "node00"

    def test_skips_a_host_that_cannot_be_primary(self) -> None:
        """Skip a priority-0 host, such as a hidden or delayed member."""
        configs = {"node00": MemberConfig(priority=0, hidden=True)}

        assert choose_seed_host(["node00", "node01"], configs) == "node01"

    def test_picks_the_highest_priority(self) -> None:
        """Pick the highest priority, so adding the others triggers no election."""
        configs = {"node02": MemberConfig(priority=2)}

        assert choose_seed_host(["node00", "node01", "node02"], configs) == "node02"

    def test_keeps_run_order_among_equals(self) -> None:
        """Pick the earliest host among those sharing the highest priority."""
        configs = {
            "node00": MemberConfig(priority=1),
            "node01": MemberConfig(priority=3),
            "node02": MemberConfig(priority=3),
        }

        assert choose_seed_host(["node00", "node01", "node02"], configs) == "node01"

    def test_ignores_settings_for_hosts_outside_the_run(self) -> None:
        """Choose only among ``hosts``, whatever else member_configs names."""
        configs = {"node09": MemberConfig(priority=9)}

        assert choose_seed_host(["node00"], configs) == "node00"

    @pytest.mark.parametrize(
        "config",
        [MemberConfig(priority=0), MemberConfig(priority=0, votes=False)],
    )
    def test_refuses_when_no_host_can_be_primary(self, config: MemberConfig) -> None:
        """Raise when every host has priority 0, leaving nothing to initiate on."""
        with pytest.raises(ValueError, match="no host can be elected primary"):
            choose_seed_host(["node00", "node01"], {"node00": config, "node01": config})


class TestBootstrapSpecSeedHost:
    """Assert a spec exposes the same seed choice and per-host defaults."""

    def test_seed_host_follows_member_configs(self) -> None:
        """Return :func:`choose_seed_host`'s pick for the spec's own hosts."""
        spec = BootstrapSpec(
            install_method=InstallMethod.PACKAGES,
            os=OperatingSystem.UBUNTU,
            mongodb_version="8.0",
            replica_set_name="rs-test",
            data_path="/var/lib/mongo",
            log_path="/var/log/mongodb/mongod.log",
            port=27017,
            bind_ip="0.0.0.0",
            hosts=["node00", "node01"],
            member_configs={"node00": MemberConfig(priority=0)},
        )

        assert spec.seed_host == "node01"
        assert spec.member_config("node00").priority == 0
        assert spec.member_config("node01") == MemberConfig()


class TestBootstrapSpecPaths:
    """Hold a spec rebuilt from a stored run to the shape a new run's request has."""

    @pytest.mark.parametrize("field", ["data_path", "log_path"])
    @pytest.mark.parametrize("path", ["/var", "/srv/db/..", "/var/lib/./mongo"])
    def test_rejects_a_path_rollback_could_misread(self, field: str, path: str) -> None:
        """Refuse a path of one segment, or one with a ``.`` or ``..`` segment."""
        with pytest.raises(ValidationError, match=field):
            BootstrapSpecFactory.build(**{field: path})
