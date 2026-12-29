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

"""Parse scan host output into classified facts over sample command output.

The parsers are pure, so they are exercised from captured text rather than a live
host: the systemd output a scan would collect, and the classes every fact is given
before ingestion.
"""

import json
from typing import Any

import pytest

from app.extensions.apps.om_inventory.scan_facts import (
    classify_cluster_read,
    CLUSTER_NOT_CONFIGURED,
    CLUSTER_READ,
    CLUSTER_UNREADABLE,
    collect_scan_facts,
    parse_systemd_show,
    pbm_cluster_facts,
    pbm_host_facts,
    PBM_SNAPSHOTS_CAP,
    systemd_unit_facts,
)
from app.extensions.apps.shared.om.classification import FactClass
from app.extensions.apps.shared.om.pbm import PBM_UNRECORDED_RESTORE

#: A live-shaped cluster section with one data-bearing agent.
_CLUSTER_STDOUT = (
    '{"cluster":[{"rs":"rs0","nodes":[{"host":"h:27017","agent":"v2.17.0",'
    '"role":"P","ok":true}]}]}'
)
#: A live-shaped backups section naming the storage and no snapshots.
_BACKUPS_STDOUT = (
    '{"backups":{"type":"S3","path":"http://s3:9000/pbm/rs0","snapshot":null}}'
)
#: A reduced resync log whose newest resync could not write the storage's init file.
_FAILED_INIT_LOG = [
    {"ts": 10, "e": "resync", "opid": "a", "msg": None},
    {"ts": 10, "e": "resync", "opid": "a", "msg": "resync: init storage"},
]
#: The cluster section's stderr as PBM 2.17.0 printed it, exit 1, with no config.
_UNCONFIGURED_CLUSTER_STDERR = (
    "Error: get status of cluster: get cluster status: get config: get: mongo: "
    "no documents in result\n"
)


def _section(stdout: str, *, stderr: str = "", exit_code: int | None = 0) -> dict:
    """Return one ``pbm status`` section result in the shape the payload records."""
    return {"stdout": stdout, "stderr": stderr, "exit": exit_code, "truncated": False}


def _backups_section(*snapshots: dict) -> dict:
    """Return the ``backups`` section of a status listing the given snapshots."""
    return _section(json.dumps({"backups": {"type": "S3", "snapshot": snapshots}}))


def _cluster_record(
    cluster: dict,
    *,
    config: dict | None = None,
    resync_log: list[dict] | None = None,
    write_block_mode: int | None = None,
    locks: dict | None = None,
) -> dict:
    """Return a ``pbm_cluster`` record built from the given section results."""
    return {
        "cli_version": "2.17.0",
        "sections": cluster,
        "config": config,
        "resync_log": resync_log,
        "write_block_mode": write_block_mode,
        "locks": locks,
    }


def test_parse_systemd_show_reads_key_value_lines() -> None:
    """Split each line on its first ``=``, keep empty values, skip a line with none."""
    output = (
        "ActiveState=active\nSubState=running\nUnitFileState=\nMainPID=1=2\ngarbage"
    )
    assert parse_systemd_show(output) == {
        "ActiveState": "active",
        "SubState": "running",
        "UnitFileState": "",
        "MainPID": "1=2",
    }


def test_systemd_unit_facts_key_under_the_unit() -> None:
    """Key a unit's state facts under the unit so two units stay apart."""
    output = (
        "ActiveState=active\nSubState=running\nUnitFileState=enabled\nLoadState=loaded"
    )
    assert systemd_unit_facts("mongod.service", output) == {
        "unit.mongod.service.active_state": "active",
        "unit.mongod.service.sub_state": "running",
        "unit.mongod.service.unit_file_state": "enabled",
        "unit.mongod.service.load_state": "loaded",
    }


def test_systemd_unit_facts_absent_property_is_none() -> None:
    """Report a property the output did not carry as ``None``, not a default."""
    facts = systemd_unit_facts("pbm-agent.service", "ActiveState=inactive")
    assert facts["unit.pbm-agent.service.active_state"] == "inactive"
    assert facts["unit.pbm-agent.service.sub_state"] is None


def test_collect_scan_facts_classes_cover_every_fact() -> None:
    """Collect systemd facts, classing each public so none is dropped on ingest."""
    facts, classes = collect_scan_facts(
        systemd_units={"mongod.service": "ActiveState=active"},
    )
    assert facts["unit.mongod.service.active_state"] == "active"
    assert set(classes) == set(facts)
    assert all(cls is FactClass.PUBLIC for cls in classes.values())


def test_collect_scan_facts_folds_probe_facts_and_classes() -> None:
    """Fold the estate payload's facts in, keeping each one's declared class."""
    facts, classes = collect_scan_facts(
        systemd_units={},
        probe_facts={
            "facts": {"installed_version": "7.0.14", "password": "secret"},
            "classes": {
                "installed_version": FactClass.PUBLIC,
                "password": FactClass.SECRET,
            },
        },
    )
    assert facts["installed_version"] == "7.0.14"
    assert classes["password"] is FactClass.SECRET


class TestPbmHostFacts:
    """Map a member's PBM host record to facts, some of them admin-only."""

    def test_keys_the_facts_under_pbm_host(self) -> None:
        """Key every host field under ``pbm.host`` and carry its value."""
        facts, classes = pbm_host_facts(
            {"cli_version": "2.17.0", "uri_user": "pbm", "read_reason": None}
        )

        assert facts["pbm.host.cli_version"] == "2.17.0"
        assert facts["pbm.host.uri_user"] == "pbm"
        assert classes["pbm.host.cli_version"] is FactClass.PUBLIC

    def test_connection_path_is_sensitive_the_rest_public(self) -> None:
        """Classify the connection file path admin-only and the user name public."""
        _, classes = pbm_host_facts({"uri_path": "/etc/pbm.conf", "uri_user": "pbm"})

        assert classes["pbm.host.uri_path"] is FactClass.SENSITIVE
        assert classes["pbm.host.uri_user"] is FactClass.PUBLIC

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("storage_key_items", ["credential"]),
            ("storage_key_ref", "absent"),
            ("storage_key_ref_running", "absent"),
        ],
    )
    def test_which_storage_key_a_host_holds_is_sensitive(
        self, field: str, value: Any
    ) -> None:
        """Classify the key's files and its ids admin-only."""
        facts, classes = pbm_host_facts({field: value})

        assert facts[f"pbm.host.{field}"] == value
        assert classes[f"pbm.host.{field}"] is FactClass.SENSITIVE


class TestClassifyClusterRead:
    """Classify a cluster read's state and reason from its section results."""

    def test_configured_read(self) -> None:
        """Classify a parseable configured cluster as read."""
        record = _cluster_record({"cluster": _section(_CLUSTER_STDOUT)})

        assert classify_cluster_read(record) == (CLUSTER_READ, None)

    def test_not_configured(self) -> None:
        """Classify a cluster with no agents and no config as not configured."""
        record = _cluster_record({"cluster": _section('{"cluster":[]}')})

        assert classify_cluster_read(record) == (CLUSTER_NOT_CONFIGURED, None)

    def test_a_read_refused_for_want_of_a_config_is_not_configured(self) -> None:
        """Classify the cluster section 2.17.0 refuses with no config as not configured."""
        section = _section("", stderr=_UNCONFIGURED_CLUSTER_STDERR, exit_code=1)

        assert classify_cluster_read(_cluster_record({"cluster": section})) == (
            CLUSTER_NOT_CONFIGURED,
            None,
        )

    @pytest.mark.parametrize(
        ("section", "reason"),
        [
            (_section("", stderr="timeout", exit_code=None), "timeout"),
            (_section("", stderr="Error: auth failed", exit_code=1), "auth_failed"),
            (_section("not json", exit_code=0), "bad_output"),
            (_section("", stderr="Error: storage down", exit_code=1), "pbm_error"),
            (
                _section(
                    "",
                    stderr="Error: get status of cluster: get backup meta: get: mongo: "
                    "no documents in result",
                    exit_code=1,
                ),
                "pbm_error",
            ),
        ],
    )
    def test_unreadable_reasons(self, section: dict, reason: str) -> None:
        """Classify each failure channel as unreadable with its own reason."""
        state, got = classify_cluster_read(_cluster_record({"cluster": section}))

        assert state == CLUSTER_UNREADABLE
        assert got == reason


class TestPbmClusterFacts:
    """Build a cluster observation's facts, the storage location admin-only."""

    def test_successful_read_builds_every_fact(self) -> None:
        """Build the storage, agents, backups and config facts of a read."""
        config = {"storage": {"type": "s3", "fields": {"bucket": "b", "prefix": "p"}}}
        record = _cluster_record(
            {
                "cluster": _section(_CLUSTER_STDOUT),
                "backups": _section(_BACKUPS_STDOUT),
            },
            config=config,
            resync_log=[],
        )

        facts, classes = pbm_cluster_facts(record, attempted_at="t0", reader="h:27017")

        assert facts["pbm.cluster.state"] == CLUSTER_READ
        assert facts["pbm.cluster.reader"] == "h:27017"
        assert facts["pbm.cluster.read_at"] == "t0"
        assert facts["pbm.cluster.storage_type"] == "s3"
        assert facts["pbm.cluster.storage_location"]["bucket"] == "b"
        assert facts["pbm.cluster.agents"][0]["host"] == "h:27017"
        # The raw pbm status error text can quote the storage location, so the public
        # agent fact carries only the storage-error flag, never the error strings.
        assert "errors" not in facts["pbm.cluster.agents"][0]
        assert facts["pbm.cluster.agents"][0]["storage_error"] is False
        assert facts["pbm.cluster.config"] == config
        assert facts["pbm.cluster.storage_not_initialized"] is False
        assert classes["pbm.cluster.storage_location"] is FactClass.SENSITIVE
        # The config repeats the storage location for every backend, so it is admin-only too.
        assert classes["pbm.cluster.config"] is FactClass.SENSITIVE
        assert classes["pbm.cluster.storage_type"] is FactClass.PUBLIC
        assert classes["pbm.cluster.storage_not_initialized"] is FactClass.PUBLIC

    def test_every_backup_and_the_running_ones_name_are_listed(self) -> None:
        """List each backup with what PBM says of it, the newest first, for any reader."""
        record = _cluster_record(
            {
                "cluster": _section(_CLUSTER_STDOUT),
                "running": _section(
                    '{"running":{"type":"backup","name":"2026-12-10T00:00:00Z",'
                    '"status":"snapshot backup"}}'
                ),
                "backups": _backups_section(
                    {
                        "name": "2026-12-09T00:00:00Z",
                        "type": "logical",
                        "status": "error",
                        "size": 5,
                        "restoreTo": 7,
                        "pbmVersion": "2.17.0",
                        "nss": ["shop.orders"],
                        "error": "Backup stuck at `running` stage, last beat ts: 5",
                    },
                    {"name": "2026-12-10T00:00:00Z", "status": "dumpDone"},
                ),
            }
        )

        facts, classes = pbm_cluster_facts(record, attempted_at="t0", reader="h:27017")

        assert facts["pbm.cluster.snapshots"] == [
            {
                "name": "2026-12-10T00:00:00Z",
                "type": None,
                "status": "dumpDone",
                "size": None,
                "restore_to": None,
                "pbm_version": None,
                "selective": False,
                "error_code": None,
            },
            {
                "name": "2026-12-09T00:00:00Z",
                "type": "logical",
                "status": "error",
                "size": 5,
                "restore_to": 7,
                "pbm_version": "2.17.0",
                "selective": True,
                "error_code": "stalled",
            },
        ]
        assert facts["pbm.cluster.running"] == {
            "type": "backup",
            "name": "2026-12-10T00:00:00Z",
            "status": "snapshot backup",
            "stalled": False,
        }
        assert facts["pbm.cluster.backups_truncated"] is False
        assert classes["pbm.cluster.snapshots"] is FactClass.PUBLIC
        assert "shop" not in str(facts)

    @pytest.mark.parametrize(
        ("heartbeat_at", "stalled"), [(969, True), (970, False), (None, False)]
    )
    def test_a_running_operation_without_a_sign_of_life_is_stalled(
        self, heartbeat_at: int | None, *, stalled: bool
    ) -> None:
        """Mark an operation that gives no sign of life."""
        lock = {"id": "op1", "type": "delete", "heartbeat_at": heartbeat_at}
        record = _cluster_record(
            {
                "cluster": _section(_CLUSTER_STDOUT),
                "running": _section('{"running":{"type":"delete","opID":"op1"}}'),
            },
            locks={"cluster_time": 1000, "locks": [lock]},
        )

        facts, classes = pbm_cluster_facts(record, attempted_at="t0", reader="h:27017")

        assert facts["pbm.cluster.running"] == {
            "type": "delete",
            "name": None,
            "status": None,
            "stalled": stalled,
        }
        assert classes["pbm.cluster.running"] is FactClass.PUBLIC

    @pytest.mark.parametrize(
        ("error", "lock", "running"),
        [
            (PBM_UNRECORDED_RESTORE, 969, {"stalled": True}),
            (PBM_UNRECORDED_RESTORE, 970, {"stalled": False}),
            (PBM_UNRECORDED_RESTORE, None, {"stalled": False}),
            ("get status of running: get restore info: get: no server", 969, None),
        ],
        ids=["dead", "alive", "locks-not-read", "another-error"],
    )
    def test_a_restore_without_a_record_runs(
        self, error: str, lock: int | None, running: dict[str, bool] | None
    ) -> None:
        """Report the restore PBM's status fails on, and take no other failure for one."""
        held = {"id": "op1", "type": "restore", "heartbeat_at": lock}
        record = _cluster_record(
            {
                "cluster": _section(_CLUSTER_STDOUT),
                "running": _section("", stderr=f"Error: {error}\n", exit_code=1),
            },
            locks=None if lock is None else {"cluster_time": 1000, "locks": [held]},
        )

        facts, _ = pbm_cluster_facts(record, attempted_at="t0", reader="h:27017")

        assert facts["pbm.cluster.running"] == (
            running and {"type": "restore", "name": None, "status": None} | running
        )

    @pytest.mark.parametrize(
        ("listed", "truncated"),
        [(PBM_SNAPSHOTS_CAP, False), (PBM_SNAPSHOTS_CAP + 1, True)],
    )
    def test_the_newest_backups_are_kept_up_to_the_cap(
        self, listed: int, *, truncated: bool
    ) -> None:
        """Keep the newest backups whatever PBM's order, and say that some are left out."""
        names = [f"2026-12-09T{number:06}Z" for number in range(listed)]
        record = _cluster_record(
            {
                "cluster": _section(_CLUSTER_STDOUT),
                "backups": _backups_section(*({"name": name} for name in names)),
            }
        )

        facts, _ = pbm_cluster_facts(record, attempted_at="t0", reader="h:27017")

        kept = [snapshot["name"] for snapshot in facts["pbm.cluster.snapshots"]]
        assert kept == names[::-1][:PBM_SNAPSHOTS_CAP]
        assert facts["pbm.cluster.backup_count"] == listed
        assert facts["pbm.cluster.backups_truncated"] is truncated

    @pytest.mark.parametrize(
        ("backups", "snapshots"),
        [
            (
                _section(
                    "", stderr="Error: get status of backups: timeout", exit_code=1
                ),
                None,
            ),
            (_section('{"backups":{"snapshot":[{"na') | {"truncated": True}, None),
            (_section('{"backups":{"snapshot":null}}'), []),
        ],
        ids=["failed", "cut", "none-yet"],
    )
    def test_an_unread_list_is_not_an_empty_one(
        self, backups: dict, snapshots: list[dict] | None
    ) -> None:
        """Tell a cluster without backups from one whose backups were not read."""
        record = _cluster_record(
            {"cluster": _section(_CLUSTER_STDOUT), "backups": backups}
        )

        facts, _ = pbm_cluster_facts(record, attempted_at="t0", reader="h:27017")

        assert facts["pbm.cluster.state"] == CLUSTER_READ
        assert facts["pbm.cluster.snapshots"] == snapshots

    @pytest.mark.parametrize(
        ("resync_log", "expected"),
        [
            (_FAILED_INIT_LOG, True),
            (
                [
                    *_FAILED_INIT_LOG,
                    {"ts": 20, "e": "resync", "opid": "b", "msg": "succeed"},
                ],
                False,
            ),
            ([], False),
            (None, None),
        ],
        ids=["failed-init", "later-success", "no-resync", "not-read"],
    )
    def test_storage_not_initialized_follows_the_newest_resync(
        self, resync_log: list[dict] | None, *, expected: bool | None
    ) -> None:
        """Flag a storage the newest resync could not initialize, as a flag only."""
        record = _cluster_record(
            {"cluster": _section(_CLUSTER_STDOUT)}, resync_log=resync_log
        )

        facts, _ = pbm_cluster_facts(record, attempted_at="t0", reader="h:27017")

        assert facts["pbm.cluster.storage_not_initialized"] is expected

    def test_an_unconfigured_cluster_records_only_the_attempt(self) -> None:
        """Record no error and no storage facts for the sections 2.17.0 gives with no config."""
        record = _cluster_record(
            {
                "cluster": _section(
                    "", stderr=_UNCONFIGURED_CLUSTER_STDERR, exit_code=1
                ),
                "running": _section('{"running":{}}'),
                "pitr": _section(
                    "",
                    stderr="Error: get status of pitr: unable check PITR config status: "
                    "get config: missed config\n",
                    exit_code=1,
                ),
                "backups": _section(
                    "",
                    stderr="Error: get status of backups: get config: get: mongo: "
                    "no documents in result\n",
                    exit_code=1,
                ),
            }
        )

        facts, _ = pbm_cluster_facts(record, attempted_at="t0", reader="h:27017")

        assert facts == {
            "pbm.cluster.attempted_at": "t0",
            "pbm.cluster.reader": "h:27017",
            "pbm.cluster.state": CLUSTER_NOT_CONFIGURED,
            "pbm.cluster.reason": None,
            "pbm.cluster.write_block_mode": None,
        }

    @pytest.mark.parametrize("mode", [1, 2, None])
    @pytest.mark.parametrize(
        "section",
        [
            pytest.param(_section(_CLUSTER_STDOUT), id="read"),
            pytest.param(
                _section("", stderr="Error: storage down", exit_code=1), id="unreadable"
            ),
        ],
    )
    def test_reports_the_write_block_whatever_pbm_answered(
        self, section: dict, mode: int | None
    ) -> None:
        """Report the write block's mode publicly even when the PBM read failed."""
        facts, classes = pbm_cluster_facts(
            _cluster_record({"cluster": section}, write_block_mode=mode),
            attempted_at="t0",
            reader="h:27017",
        )

        assert facts["pbm.cluster.write_block_mode"] == mode
        assert classes["pbm.cluster.write_block_mode"] is FactClass.PUBLIC

    def test_unreadable_read_records_only_the_attempt(self) -> None:
        """Record the attempt without storage facts when the read failed."""
        record = _cluster_record(
            {"cluster": _section("", stderr="Error: storage down", exit_code=1)}
        )

        facts, _ = pbm_cluster_facts(record, attempted_at="t0", reader="h:27017")

        assert facts["pbm.cluster.state"] == CLUSTER_UNREADABLE
        assert facts["pbm.cluster.reason"] == "pbm_error"
        assert "pbm.cluster.storage_type" not in facts

    def test_bad_output_does_not_raise(self) -> None:
        """Return an unreadable record for garbage output rather than raising."""
        record = _cluster_record({"cluster": _section("}{not json")})

        facts, _ = pbm_cluster_facts(record, attempted_at="t0", reader="h:27017")

        assert facts["pbm.cluster.state"] == CLUSTER_UNREADABLE
