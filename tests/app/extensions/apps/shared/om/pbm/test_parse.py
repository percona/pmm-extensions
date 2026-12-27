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

"""Parse recorded PBM output of every supported release into non-secret structured data.

The parser is pure, so it runs over output recorded from each PBM release from 2.6.0 to
2.18.0 (``fixtures/<release>/``, recorded by ``./om pbm fixtures``) rather than a live
host; ``23-logs-resync.json`` is the resync entries at info level and above of each
release's recorded ``pbm logs``. Two cases the recordings miss are in
``fixtures/synthesized/``: a node whose storage check has failed, built from the design's
wording, and a resync that could not write its init file to a bucket that does not
exist, the ``pbm logs`` entries PBM 2.17.0 logged on a live cluster.
"""

import dataclasses
import json
import re
from pathlib import Path
from typing import Any

import pytest

from app.extensions.apps.shared.om.pbm import (
    backup_status,
    is_supported_release,
    MIN_SUPPORTED_RELEASE,
    operation_stalled,
    parse_backup_start,
    parse_config,
    parse_delete_backup,
    parse_describe_backup,
    parse_status,
    parse_version,
    PBM_BUSY_TEXT,
    pbm_error_text,
    PBM_HEARTBEAT_MAX_S,
    PBM_KNOWN_ERRORS,
    pbm_refusal,
    PBM_RESTORE_ERRORS,
    PBM_UNRECOGNIZED_ERROR,
    PBM_UNRECORDED_RESTORE,
    pbm_version,
    PbmBackupErrorCode,
    PbmBackupReplset,
    PbmBackupStatus,
    PbmError,
    PbmErrorKind,
    PbmKnownError,
    PbmRefusal,
    PbmRestoreErrorCode,
    PbmRunningOp,
    read_pbm_json,
    read_pbm_trailing_json,
    storage_not_initialized,
    unrecorded_restore,
)

_FIXTURES = Path(__file__).parent / "fixtures"

#: Every recorded release, oldest first, discovered from the fixture tree so the corpus
#: stays the source of truth for which releases the parser is tested against.
_RELEASES = sorted(
    (
        path.name
        for path in _FIXTURES.iterdir()
        if path.is_dir() and path.name[0].isdigit()
    ),
    key=lambda release: pbm_version(release) or (0, 0, 0),
)

#: The release at which ``pbm config`` began reporting storage credentials (masked).
_CREDENTIALS_RELEASE = (2, 13, 0)

#: The release at which ``pbm config`` began reporting lifecycle retention.
_LIFECYCLE_RELEASE = (2, 16, 0)

#: The release at which ``pbm describe-backup`` began reporting start and finish.
_START_RELEASE = (2, 16, 0)

#: The first release recorded on a newer MongoDB than the ones before it.
_NEWER_SERVER_RELEASE = (2, 18, 0)

#: The releases that failed to describe a backup canceled before it wrote its files.
_CANCELED_UNREAD_RELEASES = [
    release for release in _RELEASES if (pbm_version(release) or (0, 0, 0)) < (2, 15, 0)
]

#: The releases whose output on a cluster without a configuration was recorded.
_UNCONFIGURED_RELEASES = [
    release
    for release in _RELEASES
    if (_FIXTURES / release / "28-unconfigured-config.json").exists()
]

#: The resync log fixture of every release and the synthesized missing-bucket one.
_RESYNC_LOG = "23-logs-resync.json"
_MISSING_BUCKET_LOG = "missing-bucket-logs-resync.json"


def _read(release: str, filename: str) -> str:
    """Return a recorded output file's text for one release.

    :param release: The release directory name, such as ``2.17.0``.
    :param filename: The recorded file, such as ``02-idle-status.json``.
    :return: The file's text.
    """
    return (_FIXTURES / release / filename).read_text(encoding="utf-8")


def _load(release: str, filename: str) -> dict[str, Any]:
    """Return a recorded JSON output file parsed for one release.

    :param release: The release directory name, such as ``2.17.0``.
    :param filename: The recorded file, such as ``02-idle-status.json``.
    :return: The parsed document.
    """
    return json.loads(_read(release, filename))


def _stderr(release: str, filename: str) -> str | None:
    """Return the stderr recorded beside one output file, if there was any.

    :param release: The release directory name, such as ``2.17.0``.
    :param filename: The recorded output file, such as ``25-broken-backup.json``.
    :return: The recorded stderr, or ``None``.
    """
    path = (_FIXTURES / release / filename).with_suffix(".err")
    return path.read_text(encoding="utf-8") if path.exists() else None


def _exit_code(release: str, filename: str) -> int:
    """Return the exit status a release's manifest recorded for one output file.

    :param release: The release directory name, such as ``2.17.0``.
    :param filename: The recorded file, such as ``25-broken-backup.json``.
    :return: The recorded exit status.
    """
    manifest = _read(release, "manifest.tsv")
    for line in manifest.splitlines():
        columns = line.split("\t")
        if columns and columns[0] == filename:
            return int(columns[1])
    message = f"{filename} is not in {release}'s manifest"
    raise AssertionError(message)


@pytest.mark.parametrize("release", _RELEASES)
def test_parse_version_reads_the_release(release: str) -> None:
    """Read the release string from every recorded ``pbm version`` output."""
    assert parse_version(_load(release, "01-version.json")).version == release


@pytest.mark.parametrize("release", _RELEASES)
def test_parse_status_idle_cluster(release: str) -> None:
    """Read storage, the single agent and idle PITR from every release's idle status."""
    status = parse_status(_load(release, "02-idle-status.json"))

    assert status.configured is True
    assert status.storage_type == "s3"
    assert status.storage_path is not None
    assert status.storage_path.startswith("http")
    assert status.running is None
    assert status.pitr_configured is False
    assert status.pitr_running is False

    assert len(status.agents) == 1
    agent = status.agents[0]
    assert agent.role == "P"
    assert agent.ok is True
    assert agent.storage_error is False
    assert agent.version is not None
    assert agent.version.startswith("v")


@pytest.mark.parametrize("release", _RELEASES)
def test_parse_status_backup_running(release: str) -> None:
    """Name the running backup and carry at least its own snapshot, on every release."""
    status = parse_status(_load(release, "07-backup-running-status.json"))

    assert status.running is not None
    assert status.running.op_type == "backup"
    assert re.fullmatch(r"[0-9a-f]{24}", status.running.op_id or "")
    assert status.backup_count >= 1
    assert status.last_backup is not None


@pytest.mark.parametrize("release", _RELEASES)
def test_parse_status_restore_running(release: str) -> None:
    """Name the running restore on every release's restore-in-progress status."""
    status = parse_status(_load(release, "18-restore-running-status.json"))

    assert status.running is not None
    assert status.running.op_type == "restore"


@pytest.mark.parametrize("release", _RELEASES)
def test_parse_config_idle_cluster(release: str) -> None:
    """Read storage and the optional credential and lifecycle fields on every release."""
    config = parse_config(_load(release, "03-idle-config.json"))
    numeric = pbm_version(release)
    assert numeric is not None

    assert config.storage_type == "s3"
    assert config.storage_location is not None
    assert config.storage_location.bucket == "pbm"
    assert config.pitr_enabled is False

    # Credentials first appear (masked) at 2.13.0; before that the block has no key.
    assert config.credentials_set is (numeric >= _CREDENTIALS_RELEASE)

    # Lifecycle first appears at 2.16.0; an older release does not report it.
    if numeric >= _LIFECYCLE_RELEASE:
        assert config.lifecycle_enabled is False
    else:
        assert config.lifecycle_enabled is None


def test_storage_location_carries_no_credential() -> None:
    """Keep only non-secret location fields, never the masked credential block."""
    config = parse_config(_load("2.17.0", "03-idle-config.json"))

    assert config.credentials_set is True
    location = config.storage_location
    assert location is not None
    assert location.endpoint is not None
    assert location.endpoint.startswith("http")
    assert "***" not in json.dumps(dataclasses.asdict(location))


def test_storage_error_flags_a_failed_storage_check() -> None:
    """Flag a node whose error names a storage-check failure as unreachable storage."""
    status = parse_status(json.loads(_read("synthesized", "storage-error-status.json")))

    assert len(status.agents) == 1
    agent = status.agents[0]
    assert agent.ok is False
    assert agent.storage_error is True
    assert agent.errors[0].startswith("storage:")


def test_newest_backup_is_by_restore_point_not_position() -> None:
    """Pick the snapshot with the greatest restore point, not the first PBM listed."""
    snapshots = [
        {"name": "older", "status": "done", "type": "logical", "restoreTo": 100},
        {"name": "newer", "status": "done", "type": "logical", "restoreTo": 200},
    ]
    status = parse_status({"backups": {"type": "S3", "snapshot": snapshots}})

    assert status.backup_count == len(snapshots)
    assert status.last_backup is not None
    assert status.last_backup.name == "newer"


def test_no_backups_leaves_last_backup_unset() -> None:
    """Report no backups and no newest backup when the snapshot list is ``null``."""
    status = parse_status({"backups": {"type": "S3", "snapshot": None}})

    assert status.backup_count == 0
    assert status.last_backup is None


@pytest.mark.parametrize("release", _RELEASES)
def test_read_pbm_json_reads_successful_output(release: str) -> None:
    """Return the parsed document for a successful command on every release."""
    result = read_pbm_json(0, _read(release, "02-idle-status.json"), None)

    assert not isinstance(result, PbmError)
    assert "cluster" in result


@pytest.mark.parametrize("release", _RELEASES)
def test_read_pbm_json_reads_the_error_channel(release: str) -> None:
    """Read a failed backup's error from whichever channel the release used."""
    stdout = _read(release, "25-broken-backup.json")
    stderr = _stderr(release, "25-broken-backup.json")
    exit_code = _exit_code(release, "25-broken-backup.json")
    assert exit_code != 0

    result = read_pbm_json(exit_code, stdout, stderr)

    assert isinstance(result, PbmError)
    assert result.kind is PbmErrorKind.COMMAND_ERROR
    assert result.message
    # The release's own prefix is stripped: stdout carries a JSON document and stderr an
    # already-unwrapped message.
    assert not result.message.startswith("Error:")


@pytest.mark.parametrize("release", _UNCONFIGURED_RELEASES)
@pytest.mark.parametrize(
    "filename",
    ["26-unconfigured-cluster-status.json", "27-unconfigured-backups-status.json"],
)
def test_read_pbm_json_reads_a_missing_config_as_not_configured(
    filename: str, release: str
) -> None:
    """Type the error a status section that reads a config not yet set gives."""
    stderr = _read(release, filename.replace(".json", ".err"))

    result = read_pbm_json(
        _exit_code(release, filename), _read(release, filename), stderr
    )

    assert isinstance(result, PbmError)
    assert result.kind is PbmErrorKind.NOT_CONFIGURED
    assert result.message == stderr.removeprefix("Error:").strip()


@pytest.mark.parametrize(
    ("stdout", "stderr"),
    [
        ("", _read("2.17.0", "28-unconfigured-config.err")),
        ("", _read("2.18.0", "28-unconfigured-config.err")),
        ("", "Error: get backup meta: get: mongo: no documents in result"),
        ("", "Error: get config: get: mongo: no documents in result; retrying"),
        (
            json.dumps({"Error": "get restore meta: mongo: no documents in result"}),
            None,
        ),
    ],
    ids=[
        "pbm-config-2.17.0",
        "pbm-config-2.18.0",
        "other-read",
        "not-at-the-end",
        "stdout-form",
    ],
)
def test_another_no_documents_error_stays_a_command_error(
    stdout: str, stderr: str | None
) -> None:
    """Keep every other missing-document error a command error.

    ``pbm config``'s own error for a missing config is one of them: only a ``pbm
    status`` section's ``get config: ...`` reads as not configured.
    """
    result = read_pbm_json(1, stdout, stderr)

    assert isinstance(result, PbmError)
    assert result.kind is PbmErrorKind.COMMAND_ERROR


def test_read_pbm_json_rejects_non_json_as_bad_output() -> None:
    """Return a bad-output error rather than raising when stdout is not JSON."""
    result = read_pbm_json(0, "not json at all", None)

    assert isinstance(result, PbmError)
    assert result.kind is PbmErrorKind.BAD_OUTPUT


def test_read_pbm_json_reads_pre_2_9_stdout_error() -> None:
    """Take the ``{"Error": ...}`` document a pre-2.9.0 release writes to stdout."""
    stdout = json.dumps({"Error": "check read access: connection refused"})

    result = read_pbm_json(1, stdout, None)

    assert isinstance(result, PbmError)
    assert result.kind is PbmErrorKind.COMMAND_ERROR
    assert result.message == "check read access: connection refused"


def test_read_pbm_json_reads_post_2_9_stderr_error() -> None:
    """Take and unwrap the ``Error: ...`` line a 2.9.0+ release writes to stderr."""
    result = read_pbm_json(1, "", "Error: no available agent(s)")

    assert isinstance(result, PbmError)
    assert result.kind is PbmErrorKind.COMMAND_ERROR
    assert result.message == "no available agent(s)"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2.17.0", (2, 17, 0)),
        ("v2.17.0", (2, 17, 0)),
        ("2.17.0-1.jammy", (2, 17, 0)),
        ("2.6.0", (2, 6, 0)),
        ("2.17", None),
        ("garbage", None),
        ("", None),
        (None, None),
    ],
)
def test_pbm_version_parses_every_spelling(
    text: str | None, expected: tuple[int, int, int] | None
) -> None:
    """Reduce each version spelling to its numbers, and reject what has no three."""
    assert pbm_version(text) == expected


@pytest.mark.parametrize(
    ("version", "supported"),
    [
        ("2.6.0", True),
        ("v2.6.0", True),
        ("2.17.0", True),
        ("2.5.9", False),
        ("1.9.0", False),
        ("garbage", False),
        (None, False),
    ],
)
def test_is_supported_release(version: str | None, *, supported: bool) -> None:
    """Accept a release at or above the minimum and reject anything below or unparseable."""
    assert is_supported_release(version) is supported


def test_minimum_supported_release_is_recorded() -> None:
    """Pin the minimum at the oldest recorded release, so the corpus and gate agree."""
    assert pbm_version(_RELEASES[0]) == MIN_SUPPORTED_RELEASE


def _load_log(release: str, filename: str) -> list[dict[str, Any]]:
    """Return a recorded ``pbm logs -o json`` file parsed for one release.

    :param release: The release directory name, such as ``2.17.0`` or ``synthesized``.
    :param filename: The recorded file, such as ``23-logs-resync.json``.
    :return: The parsed entries.
    """
    return json.loads(_read(release, filename))


def _resync_entry(opid: str, ts: int, msg: str) -> dict[str, Any]:
    """Return one ``pbm logs -o json`` resync entry in the shape every release prints.

    :param opid: The resync's operation ID.
    :param ts: The entry's timestamp in seconds.
    :param msg: The message the agent logged.
    :return: The entry.
    """
    return {"ts": ts, "s": 3, "e": "resync", "opid": opid, "msg": msg}


@pytest.mark.parametrize("release", _RELEASES)
def test_storage_not_initialized_is_false_on_every_recorded_release(
    release: str,
) -> None:
    """Read every release's recorded resyncs, failed ones included, as initialized."""
    entries = _load_log(release, _RESYNC_LOG)
    assert any(entry["msg"] == "succeed" for entry in entries)

    assert storage_not_initialized(entries) is False


def test_storage_not_initialized_flags_a_missing_bucket() -> None:
    """Flag a resync that failed to write the init file to a missing bucket."""
    entries = _load_log("synthesized", _MISSING_BUCKET_LOG)

    assert storage_not_initialized(entries) is True


def test_a_later_successful_resync_clears_storage_not_initialized() -> None:
    """Read the storage as initialized once a later resync has succeeded."""
    entries = _load_log("synthesized", _MISSING_BUCKET_LOG)
    later = entries[-1]["ts"] + 30
    entries += [
        _resync_entry("next", later, "started"),
        _resync_entry("next", later, "succeed"),
    ]

    assert storage_not_initialized(entries) is False


def test_a_resync_that_has_not_ended_hides_an_older_failure() -> None:
    """Read a configuration's resync that has not ended yet as initialized."""
    entries = _load_log("synthesized", _MISSING_BUCKET_LOG)
    entries.append(_resync_entry("next", entries[-1]["ts"], "started"))

    assert storage_not_initialized(entries) is False


def test_a_resync_failing_for_another_reason_is_not_storage_not_initialized() -> None:
    """Leave a resync that failed before reaching the init file to the agents' check."""
    entries = _load_log("2.6.0", _RESYNC_LOG)[:2]
    assert entries[-1]["msg"].startswith("resync: check read access:")

    assert storage_not_initialized(entries) is False


def test_storage_not_initialized_reads_messages_reduced_to_the_fixed_texts() -> None:
    """Flag the failure when every message but the fixed texts has been dropped."""
    entries = [
        {"ts": 10, "e": "resync", "opid": "a", "msg": None},
        {"ts": 10, "e": "resync", "opid": "a", "msg": "resync: init storage"},
    ]

    assert storage_not_initialized(entries) is True


@pytest.mark.parametrize(
    "document",
    [
        [],
        [1, "resync: init storage"],
        [{"ts": "10", "e": "resync", "opid": "a", "msg": "resync: init storage: x"}],
        [{"ts": 10, "e": "resync", "msg": "resync: init storage: x"}],
        [{"ts": 10, "e": "backup", "opid": "a", "msg": "resync: init storage: x"}],
        [{"ts": 10, "e": "resync", "opid": "a", "msg": "resync: init storages"}],
    ],
    ids=[
        "no-entries",
        "not-entries",
        "text-timestamp",
        "no-opid",
        "other-event",
        "other-message",
    ],
)
def test_storage_not_initialized_reads_a_log_naming_no_failed_resync_as_false(
    document: Any,
) -> None:
    """Return ``False`` rather than raising for a log that names no failed resync."""
    assert storage_not_initialized(document) is False


@pytest.mark.parametrize(
    "document",
    [None, {}, "resync: init storage: write init file"],
    ids=["not-read", "mapping", "text"],
)
def test_storage_not_initialized_is_unknown_for_a_log_not_read(document: Any) -> None:
    """Return ``None``, not ``False``, for a document that is not a log PBM printed."""
    assert storage_not_initialized(document) is None


@pytest.mark.parametrize("release", _RELEASES)
@pytest.mark.parametrize("filename", ["06-backup-start.json", "12-cancel-start.json"])
def test_parse_backup_start_names_the_backup(release: str, filename: str) -> None:
    """Read the started backup's name whichever key carries the storage beside it."""
    document = _load(release, filename)
    assert {"storage", "storagePath"} & document.keys()

    assert parse_backup_start(document) == document["name"]


@pytest.mark.parametrize("document", [{}, {"name": ""}, {"name": 7}, [], None])
def test_parse_backup_start_without_a_name_is_none(document: Any) -> None:
    """Return ``None`` rather than raising for a document that names no backup."""
    assert parse_backup_start(document) is None


@pytest.mark.parametrize("release", _RELEASES)
def test_parse_describe_backup_running(release: str) -> None:
    """Read a running backup with no size and no last write on every release."""
    started = _load(release, "06-backup-start.json")["name"]

    backup = parse_describe_backup(_load(release, "08-backup-running-describe.json"))

    assert backup is not None
    assert backup.name == started
    assert backup.status is PbmBackupStatus.RUNNING
    assert backup.pbm_status in {"running", "dumpDone"}
    assert (backup.size, backup.last_write, backup.finish) == (0, None, None)
    assert backup.has_error is False
    assert backup.collections is None


@pytest.mark.parametrize("release", _RELEASES)
def test_parse_describe_backup_done(release: str) -> None:
    """Read a finished backup's size, times, versions and member on every release."""
    numeric = pbm_version(release)
    assert numeric is not None

    backup = parse_describe_backup(_load(release, "09-backup-done-describe.json"))

    assert backup is not None
    assert backup.status is PbmBackupStatus.DONE
    assert backup.size > 0
    assert backup.last_write is not None
    assert (backup.pbm_version, backup.fcv) == (release, "7.0")
    recorded_on = "7.0.50-26" if numeric >= _NEWER_SERVER_RELEASE else "7.0.48-25"
    assert backup.mongodb_version == recorded_on
    assert backup.replsets == (
        PbmBackupReplset(
            name="replicaset-single",
            status=PbmBackupStatus.DONE,
            node="replicaset-single-node00:27017",
        ),
    )
    reports_times = numeric >= _START_RELEASE
    assert (backup.start is not None) is reports_times
    assert (backup.finish is not None) is reports_times


def test_parse_describe_backup_reads_times_as_unix_seconds() -> None:
    """Read the start, finish and last write of 2.17.0's recorded backup exactly."""
    backup = parse_describe_backup(_load("2.17.0", "09-backup-done-describe.json"))

    assert backup is not None
    assert (backup.start, backup.finish, backup.last_write) == (
        1796824048,
        1796824053,
        1796824052,
    )


def _canceled_describe(release: str) -> Any:
    """Read a release's recorded description of a backup canceled while it ran.

    :param release: The release directory name, such as ``2.17.0``.
    :return: The parsed document, or the error the release gave.
    """
    filename = "14-cancel-describe.json"
    return read_pbm_json(
        _exit_code(release, filename),
        _read(release, filename),
        _stderr(release, filename),
    )


@pytest.mark.parametrize("release", _CANCELED_UNREAD_RELEASES)
def test_an_older_release_cannot_describe_a_canceled_backup(release: str) -> None:
    """Read the error releases before 2.15.0 give, which names no known refusal."""
    result = _canceled_describe(release)

    assert isinstance(result, PbmError)
    assert result.message == "get snapshot size: missed file"
    assert pbm_refusal(result) is PbmRefusal.OTHER


@pytest.mark.parametrize(
    "release", [r for r in _RELEASES if r not in _CANCELED_UNREAD_RELEASES]
)
def test_parse_describe_backup_canceled(release: str) -> None:
    """Read a canceled backup with its error flagged and never quoted."""
    backup = parse_describe_backup(_canceled_describe(release))

    assert backup is not None
    assert backup.status is PbmBackupStatus.CANCELED
    assert backup.has_error is True
    assert "context canceled" not in repr(backup)


def test_parse_describe_backup_merges_the_archives_collections() -> None:
    """Merge every replica set's namespaces, sorted and without repeats."""
    document = _load("2.17.0", "09-backup-done-describe.json")
    replset = document["replsets"][0]
    document["replsets"] = [
        replset | {"collections": ["shop.orders", "shop.items"]},
        replset | {"collections": ["shop.items", 7]},
    ]

    backup = parse_describe_backup(document)

    assert backup is not None
    assert backup.collections == ("shop.items", "shop.orders")


@pytest.mark.parametrize(
    "document", [{}, [], None, {"name": "x"}, {"status": "done"}, {"name": 1}]
)
def test_parse_describe_backup_without_a_backup_is_none(document: Any) -> None:
    """Return ``None`` rather than raising for a document that describes no backup."""
    assert parse_describe_backup(document) is None


@pytest.mark.parametrize(
    ("word", "status"),
    [
        ("done", PbmBackupStatus.DONE),
        ("canceled", PbmBackupStatus.CANCELED),
        ("error", PbmBackupStatus.ERROR),
        ("running", PbmBackupStatus.RUNNING),
        ("starting", PbmBackupStatus.RUNNING),
        ("dumpDone", PbmBackupStatus.RUNNING),
        ("a later release's word", PbmBackupStatus.RUNNING),
        (None, PbmBackupStatus.RUNNING),
    ],
)
def test_backup_status_ends_only_on_a_known_word(
    word: str | None, status: PbmBackupStatus
) -> None:
    """Read any word that does not end a backup as still running."""
    assert backup_status(word) is status


@pytest.mark.parametrize("release", _RELEASES)
def test_parse_delete_backup_reads_the_list_after_the_text(release: str) -> None:
    """Read what PBM still lists from output that mixes text and one JSON line."""
    stdout = _read(release, "20-delete-backup.json")
    deleted = _load(release, "06-backup-start.json")["name"]
    assert deleted in stdout

    left = parse_delete_backup(read_pbm_trailing_json(0, stdout, None))

    assert left is not None
    assert deleted not in left
    assert set(left) == {
        entry["name"]
        for entry in json.loads(stdout.splitlines()[-1])["snapshots"] or []
    }


def test_a_delete_still_in_progress_lists_nothing() -> None:
    """Read PBM's message that the delete still runs as no list, not an empty one."""
    stdout = (
        'Snapshots:\n - "2026-12-09T13:47:28Z"\nWaiting for delete to be done ....'
        '{"msg":"Operation is still in progress, please check status in a while"}'
    )

    document = read_pbm_trailing_json(0, stdout, None)

    assert document == {
        "msg": "Operation is still in progress, please check status in a while"
    }
    assert parse_delete_backup(document) is None


@pytest.mark.parametrize(
    ("stdout", "stderr"),
    [
        ('Snapshots:\n - "x"\nWaiting ..{"Error":"operation stale"}\n', None),
        ('Snapshots:\n - "x"\nWaiting ..', "Error: operation stale\n"),
    ],
    ids=["stdout-form", "stderr-form"],
)
def test_a_failed_delete_reads_its_error_after_the_text(
    stdout: str, stderr: str | None
) -> None:
    """Read a delete's error from either channel, past the text printed before it."""
    result = read_pbm_trailing_json(1, stdout, stderr)

    assert isinstance(result, PbmError)
    assert result.message == "operation stale"


@pytest.mark.parametrize("stdout", ["", None, "Snapshots:\n - x\nWaiting ..[done]\n"])
def test_a_delete_without_a_document_is_bad_output(stdout: str | None) -> None:
    """Refuse a successful delete's output that ends without a JSON object."""
    result = read_pbm_trailing_json(0, stdout, None)

    assert isinstance(result, PbmError)
    assert result.kind is PbmErrorKind.BAD_OUTPUT


@pytest.mark.parametrize("release", _RELEASES)
def test_parse_status_names_the_running_backup_and_lists_it(release: str) -> None:
    """Name the running backup and list its snapshot, unfinished and without a size."""
    started = _load(release, "06-backup-start.json")["name"]

    status = parse_status(_load(release, "07-backup-running-status.json"))

    assert status.running is not None
    assert status.running.name == started
    listed = {snapshot.name: snapshot for snapshot in status.snapshots}
    assert len(listed) == status.backup_count
    assert backup_status(listed[started].status) is PbmBackupStatus.RUNNING
    assert listed[started].size is None


@pytest.mark.parametrize("release", _RELEASES)
def test_parse_status_lists_a_finished_backup(release: str) -> None:
    """List a finished backup with its type, size, restore point and release."""
    described = parse_describe_backup(_load(release, "09-backup-done-describe.json"))
    assert described is not None

    status = parse_status(_load(release, "11-backup-done-status.json"))

    snapshot = next(s for s in status.snapshots if s.name == described.name)
    assert (snapshot.status, snapshot.backup_type) == ("done", "logical")
    assert snapshot.size == described.size
    assert snapshot.restore_to == described.last_write
    assert snapshot.pbm_version == release
    assert snapshot.error_code is None


@pytest.mark.parametrize("release", _RELEASES)
def test_a_recorded_full_backup_is_not_selective(release: str) -> None:
    """Read a full backup of every release, which lists no namespaces, as not selective."""
    described = parse_describe_backup(_load(release, "09-backup-done-describe.json"))
    listed = parse_status(_load(release, "11-backup-done-status.json")).snapshots

    assert described is not None
    assert described.selective is False
    assert {snapshot.selective for snapshot in listed} == {False}


@pytest.mark.parametrize(
    ("namespaces", "selective"),
    [
        (["shop.*"], True),
        (["*.*", "shop.orders"], True),
        (["*.*"], False),
        ([""], False),
        ([], False),
        (None, False),
        ("shop.*", None),
        ([1], None),
    ],
)
def test_a_backup_of_listed_namespaces_is_selective(
    namespaces: Any, *, selective: bool | None
) -> None:
    """Tell a selective backup as PBM does, and leave a list it cannot read unknown."""
    status = _load("2.17.0", "11-backup-done-status.json")
    status["backups"]["snapshot"][0]["nss"] = namespaces
    document = _load("2.17.0", "09-backup-done-describe.json")
    described = parse_describe_backup(document | {"namespaces": namespaces})

    assert parse_status(status).snapshots[0].selective is selective
    assert described is not None
    assert described.selective is selective


#: Each error ``pbm status`` works out for a backup, as PBM 2.17.0 writes it.
_STATUS_ERRORS = [
    (
        "Backup stuck at `running` stage, last beat ts: 1798128156",
        PbmBackupErrorCode.STALLED,
    ),
    (
        'backup FCV "6.0" is incompatible with the running mongo FCV "7.0"',
        PbmBackupErrorCode.INCOMPATIBLE,
    ),
    (
        (
            'backup mongo version "v6.0" is incompatible with the running mongo version '
            '"v7.0"'
        ),
        PbmBackupErrorCode.INCOMPATIBLE,
    ),
    (
        "backup version (v2.0.0) is not compatible with PBM v2.17.0",
        PbmBackupErrorCode.INCOMPATIBLE,
    ),
    (
        (
            "Backup doesn't match current cluster topology - it has different replica set "
            "names. Extra shards in the backup will cause this, for a simple example. The "
            "extra/unknown replica set names found in the backup are: rs9"
        ),
        PbmBackupErrorCode.INCOMPATIBLE,
    ),
    (
        "Backup has no data for the config server or sole replicaset",
        PbmBackupErrorCode.INCOMPATIBLE,
    ),
    ("some of pbm-agents were lost during the backup", PbmBackupErrorCode.FAILED),
    ("backup stuck, last beat ts: 1798128156", PbmBackupErrorCode.FAILED),
    ("dump: Backup stuck at `running` stage", PbmBackupErrorCode.FAILED),
    (PBM_UNRECOGNIZED_ERROR, PbmBackupErrorCode.FAILED),
    (None, PbmBackupErrorCode.FAILED),
]


@pytest.mark.parametrize(("error", "code"), _STATUS_ERRORS)
def test_a_listed_backups_error_names_its_code(
    error: str | None, code: PbmBackupErrorCode
) -> None:
    """Tell a stalled and an incompatible backup from a failed one, by PBM's texts."""
    status = _load("2.17.0", "11-backup-done-status.json")
    status["backups"]["snapshot"][0] |= {"status": "error", "error": error}

    assert parse_status(status).snapshots[0].error_code is code


@pytest.mark.parametrize("word", ["done", "running", "canceled", None])
def test_only_a_backup_in_error_has_an_error_code(word: str | None) -> None:
    """Give no code for another status, whatever text comes with it."""
    status = _load("2.17.0", "11-backup-done-status.json")
    status["backups"]["snapshot"][0] |= {"status": word, "error": "Backup stuck at"}

    assert parse_status(status).snapshots[0].error_code is None


#: The error each release recorded for a backup on a storage it could not reach.
_BROKEN_BACKUP_REFUSALS = {
    "2.8.0": PbmRefusal.NOT_SENT,
    "2.9.1": PbmRefusal.BACKUP_UNREAD,
    "2.11.0": PbmRefusal.BUSY,
}


@pytest.mark.parametrize("release", _RELEASES)
def test_a_recorded_failed_start_names_its_refusal(release: str) -> None:
    """Tell a busy cluster and an unread record from a definite refusal."""
    filename = "25-broken-backup.json"

    error = read_pbm_json(
        _exit_code(release, filename),
        _read(release, filename),
        _stderr(release, filename),
    )

    assert isinstance(error, PbmError)
    assert pbm_refusal(error) is _BROKEN_BACKUP_REFUSALS.get(release, PbmRefusal.OTHER)


@pytest.mark.parametrize(
    ("message", "refusal"),
    [
        (
            "another operation in progress, Snapshot backup/6b [rs0/node:27017]",
            PbmRefusal.BUSY,
        ),
        ("no config set. Set config with <pbm config>", PbmRefusal.NOT_CONFIGURED),
        (
            (
                "backup cannot be deleted: check pitr requirements: get config: "
                "missed config"
            ),
            PbmRefusal.NOT_CONFIGURED,
        ),
        ("get backup meta: get backup meta: not found", PbmRefusal.BACKUP_NOT_FOUND),
        (
            "get backup metadata: get backup meta: not found",
            PbmRefusal.BACKUP_NOT_FOUND,
        ),
        ("check read access: bucket not found", PbmRefusal.OTHER),
        ("backup cannot be deleted: backup is in progress", PbmRefusal.BACKUP_RUNNING),
        (
            (
                "backup cannot be deleted: cannot delete the last PITR base "
                "snapshot while PITR is enabled"
            ),
            PbmRefusal.PITR_BASE,
        ),
        (
            "wait for backup status: no progress from leader, backup metadata not found",
            PbmRefusal.START_UNCONFIRMED,
        ),
        (
            "no confirmation that backup has successfully started. Replsets status:\n",
            PbmRefusal.START_UNCONFIRMED,
        ),
        (
            "send command: (NotWritablePrimary) not primary",
            PbmRefusal.START_UNCONFIRMED,
        ),
        (
            "wait for backup status: get backup metadata: not found",
            PbmRefusal.BACKUP_UNREAD,
        ),
        (
            "wait for backup status: read cluster time: EOF",
            PbmRefusal.START_UNCONFIRMED,
        ),
        (
            'wait for backup status: backup stuck at "starting" status, last heartbeat: 9',
            PbmRefusal.START_UNCONFIRMED,
        ),
        ("connect to mongodb: server selection timeout", PbmRefusal.NOT_SENT),
        (
            "backup cannot be deleted: check pitr requirements: EOF",
            PbmRefusal.NOT_SENT,
        ),
        ("schedule delete: EOF", PbmRefusal.OTHER),
        ("backup '2026-12-24T10:00:00Z' not found", PbmRefusal.BACKUP_NOT_FOUND),
        (
            "backup '2026-12-24T10:00:00Z' didn't finish successfully",
            PbmRefusal.NOT_SENT,
        ),
        ("get epoch: EOF", PbmRefusal.NOT_SENT),
        ("get backup data: EOF", PbmRefusal.NOT_SENT),
        ("wait for backup status: storage is full", PbmRefusal.OTHER),
    ],
)
def test_pbm_refusal_reads_pbms_fixed_texts(message: str, refusal: PbmRefusal) -> None:
    """Name each refusal by the text PBM's source gives it, and nothing else."""
    error = PbmError(kind=PbmErrorKind.COMMAND_ERROR, message=message)

    assert pbm_refusal(error) is refusal


@pytest.mark.parametrize("known", PBM_KNOWN_ERRORS, ids=lambda known: known.text)
def test_the_kept_words_of_an_error_say_the_same(known: PbmKnownError) -> None:
    """Read an error reduced to its fixed words as the refusal the whole error names."""
    error = read_pbm_json(1, "", f"Error: {known.text}\n")

    assert isinstance(error, PbmError)
    assert pbm_refusal(error) is known.refusal


@pytest.mark.parametrize(
    ("error", "code", "namespace"),
    [
        (
            (
                "mongorestore: restore mongo dump (successes: 40500 / fails: 0): big.c0: "
                "error restoring from archive on stdin: bulk write exception: write concern "
                "error: (InterruptedDueToReplStateChange) operation was interrupted"
            ),
            PbmRestoreErrorCode.PRIMARY_CHANGED,
            "big.c0",
        ),
        (
            (
                "mongorestore: restore mongo dump (successes: 25008 / fails: 0): corruption "
                "found in archive; I/O error reading length or terminator ( compose: write "
                "namespaces: split: read bson: SourceReader: download 'p/2026-12-25T22:29:02Z/"
                "rs0/big.c1.s2': operation error S3: GetObject, exceeded maximum number of "
                "attempts, 3, https response error StatusCode: 0"
            ),
            PbmRestoreErrorCode.STORAGE_LOST,
            None,
        ),
        (
            (
                "mongorestore: restore mongo dump (successes: 25008 / fails: 0): corruption "
                "found in archive; I/O error reading length or terminator"
            ),
            PbmRestoreErrorCode.BACKUP_UNREADABLE,
            None,
        ),
        (
            (
                "mongorestore: restore mongo dump (successes: 0 / fails: 0): shop.capped: "
                "error restoring from archive on stdin: received termination signal"
            ),
            PbmRestoreErrorCode.NAMESPACE_FAILED,
            "shop.capped",
        ),
        (
            (
                "mongorestore: restore mongo dump (successes: 0 / fails: 0): shop.a.b: "
                "error restoring from archive on stdin: EOF"
            ),
            PbmRestoreErrorCode.NAMESPACE_FAILED,
            "shop.a.b",
        ),
        (
            "lost agent, last heartbeat: 1798237995",
            PbmRestoreErrorCode.AGENT_LOST,
            None,
        ),
        ("check cluster: something else", None, None),
    ],
)
def test_a_restores_recorded_error_has_one_code(
    error: str, code: PbmRestoreErrorCode | None, namespace: str | None
) -> None:
    """Find the first pattern that names an error, and the namespace of any."""
    found = [known for known in PBM_RESTORE_ERRORS if re.search(known.pattern, error)]
    named = next(
        re.search(known.pattern, error)
        for known in PBM_RESTORE_ERRORS
        if known.code is PbmRestoreErrorCode.NAMESPACE_FAILED
    )

    assert (found[0].code if found else None) is code
    assert (named and named.group(1)) == namespace


@pytest.mark.parametrize(
    "cause",
    [
        "SourceReader: unexpected EOF",
        "download 'p/rs0/big.c1.s2': unexpected EOF",
        "operation error S3: GetObject, https response error StatusCode: 500",
        "exceeded maximum number of attempts, 3",
        "get object: connection refused",
        "storage: no such file",
    ],
)
def test_each_word_of_a_lost_storage_is_enough(cause: str) -> None:
    """Tell a storage error by any one of its words from a corrupt archive."""
    error = f"restore mongo dump: corruption found in archive ( compose: {cause}"

    found = [known for known in PBM_RESTORE_ERRORS if re.search(known.pattern, error)]

    assert found[0].code is PbmRestoreErrorCode.STORAGE_LOST


def test_an_unrecognized_error_names_no_refusal() -> None:
    """Read the words that stand for any other error as no known refusal."""
    error = read_pbm_json(1, "", f"Error: {PBM_UNRECOGNIZED_ERROR}\n")

    assert isinstance(error, PbmError)
    assert pbm_refusal(error) is PbmRefusal.OTHER


def test_an_error_after_a_warning_is_read() -> None:
    """Read the error PBM prints after its warning of an untested MongoDB release."""
    stderr = (
        "WARNING: This PBM works with MongoDB and PSMDB v7.0, v8.0 and you are "
        "running v6.0. Please upgrade your MongoDB to a supported version.\n"
        "Error: get backup meta: get backup meta: not found\n"
        "Error: a later line\n"
    )

    error = read_pbm_json(1, "", stderr)

    assert isinstance(error, PbmError)
    assert error.message == "get backup meta: get backup meta: not found"
    assert pbm_refusal(error) is PbmRefusal.BACKUP_NOT_FOUND


@pytest.mark.parametrize(
    ("stdout", "stderr", "text"),
    [
        ('{"Error":"EOF"}', "Error: later", "EOF"),
        ('{"error":"another operation in progress"}', None, PBM_BUSY_TEXT),
        ('{"name":"2026-12-24T10:00:00Z"}', "Error: EOF", "EOF"),
        ('{"name":"2026-12-24T10:00:00Z"}', "", None),
        ("half a docu", "Terminated", None),
        (None, None, None),
    ],
    ids=["document", "busy-document", "stderr", "another-document", "neither", "none"],
)
def test_only_pbms_own_error_is_an_error_text(
    stdout: str | None, stderr: str | None, text: str | None
) -> None:
    """Return the text PBM marks as an error, and nothing for other output."""
    assert pbm_error_text(stdout, stderr) == text


@pytest.mark.parametrize("exit_code", [0, 1])
@pytest.mark.parametrize(
    "stdout",
    ["[" * 200_000, '{"size":' + "9" * 5000 + "}"],
    ids=["deep", "long-number"],
)
def test_a_document_python_cannot_read_is_an_error(stdout: str, exit_code: int) -> None:
    """Return an error for JSON past the interpreter's limits instead of raising."""
    kinds = {0: PbmErrorKind.BAD_OUTPUT, 1: PbmErrorKind.COMMAND_ERROR}

    result = read_pbm_json(exit_code, stdout, None)

    assert isinstance(result, PbmError)
    assert result.kind is kinds[exit_code]


def test_pbm_refusal_reads_the_busy_document_older_releases_print() -> None:
    """Read the lowercase ``error`` document releases up to 2.8.0 print when busy."""
    stdout = json.dumps(
        {"error": "another operation in progress", "operation": {"type": "backup"}}
    )

    error = read_pbm_json(1, stdout, None)

    assert isinstance(error, PbmError)
    assert pbm_refusal(error) is PbmRefusal.BUSY


@pytest.mark.parametrize("release", _UNCONFIGURED_RELEASES)
def test_a_status_without_a_configuration_is_refused_as_not_configured(
    release: str,
) -> None:
    """Name a status section's missing configuration as the start's own is named."""
    filename = "27-unconfigured-backups-status.json"

    error = read_pbm_json(1, _read(release, filename), _stderr(release, filename))

    assert isinstance(error, PbmError)
    assert pbm_refusal(error) is PbmRefusal.NOT_CONFIGURED


_OP_ID = "6b188f0e8dc575cab31befe4"
_NOW = 1_000
_DEAD = _NOW - PBM_HEARTBEAT_MAX_S - 1
_ALIVE = _NOW - PBM_HEARTBEAT_MAX_S


def _lock(heartbeat_at: Any, op_id: str | None = _OP_ID, kind: str = "delete") -> dict:
    """Return a lock as a host reports it."""
    return {"id": op_id, "type": kind, "heartbeat_at": heartbeat_at}


@pytest.mark.parametrize(
    ("locks", "stalled"),
    [
        pytest.param([_lock(_DEAD)], True, id="dead"),
        pytest.param([_lock(_ALIVE)], False, id="alive"),
        pytest.param([_lock(_NOW + 5)], False, id="renewed-after-the-time-was-read"),
        pytest.param([_lock(_DEAD), _lock(_DEAD - 9)], True, id="every-shard-dead"),
        pytest.param([_lock(_DEAD), _lock(_ALIVE)], False, id="one-shard-alive"),
        pytest.param([_lock(_DEAD), _lock(None)], False, id="one-heartbeat-unknown"),
        pytest.param([_lock(0)], False, id="no-heartbeat"),
        pytest.param([_lock("900")], False, id="not-a-time"),
        pytest.param([], False, id="no-lock"),
        pytest.param([_lock(_DEAD, "other")], False, id="only-of-another-operation"),
        pytest.param(
            [_lock(_DEAD), _lock(_ALIVE, "other", "backup")],
            False,
            id="another-operation-alive",
        ),
        pytest.param(
            [_lock(_DEAD), _lock(_ALIVE, "other", "pitr")], True, id="recovery-alive"
        ),
        pytest.param([_lock(_DEAD), "text"], False, id="not-a-lock"),
        pytest.param(None, False, id="no-list"),
    ],
)
def test_an_operation_is_stalled_only_when_every_lock_is_old(
    locks: Any, *, stalled: bool
) -> None:
    """Call an operation stalled on old heartbeats alone, and never on a doubt."""
    running = PbmRunningOp(op_type="delete", status=None, name=None, op_id=_OP_ID)

    assert operation_stalled(running, {"cluster_time": _NOW, "locks": locks}) is stalled


@pytest.mark.parametrize(
    ("op_id", "reading"),
    [
        (None, {"cluster_time": _NOW, "locks": [_lock(_DEAD, None)]}),
        (_OP_ID, None),
        (_OP_ID, "no_primary"),
        (_OP_ID, {"locks": [_lock(_DEAD)]}),
        (_OP_ID, {"cluster_time": None, "locks": [_lock(_DEAD)]}),
    ],
    ids=["no-operation-id", "not-read", "a-word", "no-time", "time-unknown"],
)
def test_an_operation_is_not_stalled_without_a_full_reading(
    op_id: str | None, reading: Any
) -> None:
    """Count an operation as running when its locks or the time were not read."""
    running = PbmRunningOp(op_type="delete", status=None, name=None, op_id=op_id)

    assert operation_stalled(running, reading) is False


def test_the_error_of_a_restore_without_a_record_is_the_recorded_one() -> None:
    """Read the very text and line the host compares from what PBM printed."""
    release, filename = "2.18.0", "30-unrecorded-restore-status.json"
    stderr = _stderr(release, filename)

    result = read_pbm_json(
        _exit_code(release, filename), _read(release, filename), stderr
    )

    assert isinstance(result, PbmError)
    assert result.message == PBM_UNRECORDED_RESTORE
    assert stderr == f"Error: {PBM_UNRECORDED_RESTORE}\n"


@pytest.mark.parametrize(
    ("locks", "op_id"),
    [
        ([_lock(_DEAD, kind="restore")], _OP_ID),
        ([_lock(_DEAD, kind="restore"), _lock(_ALIVE, kind="restore")], _OP_ID),
        ([_lock(_DEAD, kind="restore"), _lock(_DEAD, "other", "restore")], None),
        ([_lock(_DEAD, kind="backup")], None),
        ([], None),
        (None, None),
    ],
    ids=["one", "two-shards", "two-restores", "another-kind", "no-lock", "not-read"],
)
def test_a_restore_without_a_record_is_known_by_its_lock(
    locks: Any, op_id: str | None
) -> None:
    """Return a restore without a name, and its id only when that is certain."""
    running = unrecorded_restore({"cluster_time": _NOW, "locks": locks})

    assert running == PbmRunningOp(
        op_type="restore", status=None, name=None, op_id=op_id
    )
