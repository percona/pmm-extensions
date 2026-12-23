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
2.17.0 (``fixtures/<release>/``, recorded by ``./om pbm fixtures``) rather than a live
host; ``23-logs-resync.json`` is the resync entries at info level and above of each
release's recorded ``pbm logs``. Two cases the recordings miss are in
``fixtures/synthesized/``: a node whose storage check has failed, built from the design's
wording, and a resync that could not write its init file to a bucket that does not
exist, the ``pbm logs`` entries PBM 2.17.0 logged on a live cluster.
"""

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

from app.extensions.apps.shared.om.pbm import (
    is_supported_release,
    MIN_SUPPORTED_RELEASE,
    parse_config,
    parse_status,
    parse_version,
    pbm_version,
    PbmError,
    PbmErrorKind,
    read_pbm_json,
    storage_not_initialized,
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
    stderr_path = _FIXTURES / release / "25-broken-backup.err"
    stderr = stderr_path.read_text(encoding="utf-8") if stderr_path.exists() else None
    exit_code = _exit_code(release, "25-broken-backup.json")
    assert exit_code != 0

    result = read_pbm_json(exit_code, stdout, stderr)

    assert isinstance(result, PbmError)
    assert result.kind is PbmErrorKind.COMMAND_ERROR
    assert result.message
    # The release's own prefix is stripped: stdout carries a JSON document and stderr an
    # already-unwrapped message.
    assert not result.message.startswith("Error:")


@pytest.mark.parametrize(
    "filename",
    ["26-unconfigured-cluster-status.json", "27-unconfigured-backups-status.json"],
)
def test_read_pbm_json_reads_a_missing_config_as_not_configured(filename: str) -> None:
    """Type the error 2.17.0 gives a status section that reads a config not yet set."""
    stderr = _read("2.17.0", filename.replace(".json", ".err"))

    result = read_pbm_json(
        _exit_code("2.17.0", filename), _read("2.17.0", filename), stderr
    )

    assert isinstance(result, PbmError)
    assert result.kind is PbmErrorKind.NOT_CONFIGURED
    assert result.message == stderr.removeprefix("Error:").strip()


@pytest.mark.parametrize(
    ("stdout", "stderr"),
    [
        ("", _read("2.17.0", "28-unconfigured-config.err")),
        ("", "Error: get backup meta: get: mongo: no documents in result"),
        ("", "Error: get config: get: mongo: no documents in result; retrying"),
        (
            json.dumps({"Error": "get restore meta: mongo: no documents in result"}),
            None,
        ),
    ],
    ids=["pbm-config-recorded", "other-read", "not-at-the-end", "stdout-form"],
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
