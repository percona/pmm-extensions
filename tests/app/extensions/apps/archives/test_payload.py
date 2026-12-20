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

"""Tests for the archives payload script — specifically pt_archive_runner."""

import types
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml


@pytest.fixture(scope="module")
def payload():
    """Import the archives payload script as a module (no .py extension)."""
    payload_path = Path(__file__).parents[5] / "app/extensions/apps/archives/payload"
    loader = SourceFileLoader("archives_payload", str(payload_path))
    mod = types.ModuleType("archives_payload")
    loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("apply", [None, False, "false", True])
def test_preview_before_query_or_archiver(payload, tmp_path, apply, caplog):
    """Only explicit consent can run discovery SQL or the archiver."""
    item = {"SOURCE_DB": "db", "TABLE_PATTERN": "t%", "WHERE": "id=1", "DELETE_DATA": 1}
    if apply is not None:
        item["APPLY_CHANGES"] = apply
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({"ALL": {}, "PURGE_LIST": [item]}))
    with (
        patch("sys.argv", ["payload", "-c", str(path)]),
        patch.object(
            payload,
            "discover_tables",
            return_value=[{"database": "db", "table": "tbl"}],
        ) as query,
        patch.object(payload, "run_cmd", return_value=0) as run,
    ):
        payload.main()
    assert query.called == run.called == (apply is True)
    if apply is not True:
        assert "Preview" in caplog.text
        assert "id=1" in caplog.text


def _base_conf(overrides: dict | None = None) -> dict:
    """Return a minimal conf dict for pt_archive_runner."""
    conf = {
        "prg_alias": "test_task",
        "src_host": "source_host",
        "src_port": 3306,
        "src_db": "mydb",
        "src_tbl": "mytable",
        "dst_host": "dest_host",
        "dst_port": 3306,
        "dst_db": "destdb",
        "dst_tbl": "desttable",
        "dst_file": None,
        "prg_where": "id > 100",
        "prg_limit": 1000,
        "prg_sleep": 1,
        "prg_purge": 0,
        "prg_disable_binlog": 0,
        "prg_disable_bulk_insert": 0,
        "prg_use_index": None,
    }
    if overrides:
        conf.update(overrides)
    return conf


class TestPtArchiveRunnerSafety:
    """Keep the toolkit's safety checks on for legacy configs too."""

    def test_regular_insert(self, payload):
        """Bulk loads can silently skip duplicates before source deletion."""
        with patch.object(payload, "run_cmd", return_value=0) as run:
            payload.pt_archive_runner("pt-archiver", "mydb", "mytable", _base_conf())
        args = run.call_args.args
        assert not {
            "--bulk-insert",
            "--bulk-delete",
            "--skip-foreign-key-checks",
            "--no-check-charset",
        }.intersection(args)
        assert "L=yes" not in next(arg for arg in args if arg.startswith("--dest="))

    def test_purge_branch_writes_nowhere(self, payload):
        """The purge-only branch archives to no destination at all."""
        conf = _base_conf({"prg_purge": 1})
        with patch.object(payload, "run_cmd", return_value=0) as mock_run:
            payload.pt_archive_runner("pt-archiver", "mydb", "mytable", conf)

        args = mock_run.call_args[0]
        assert not any(a.startswith("--dest=") for a in args)
        assert not any(a.startswith("--file=") for a in args)

    def test_bulk_insert_not_in_dest_file_branch(self, payload):
        """--bulk-insert is never added in the dest-file branch; --bulk-delete and --buffer are."""
        conf = _base_conf(
            {"dst_file": "/tmp/archive.csv", "prg_disable_bulk_insert": 0}
        )
        with patch.object(payload, "run_cmd", return_value=0) as mock_run:
            payload.pt_archive_runner("pt-archiver", "mydb", "mytable", conf)

        args = mock_run.call_args[0]
        assert "--bulk-insert" not in args
        assert "--bulk-delete" in args
        assert "--buffer" in args
        assert any(a.startswith("--file=") for a in args)


class TestPtArchiveRunnerArgs:
    """Test argument construction in pt_archive_runner beyond bulk-insert gating."""

    def test_use_index_adds_i_flag_to_source_arg(self, payload):
        """--source= includes i=<index> when prg_use_index is set."""
        conf = _base_conf({"prg_use_index": "PRIMARY"})
        with patch.object(payload, "run_cmd", return_value=0) as mock_run:
            payload.pt_archive_runner("pt-archiver", "mydb", "mytable", conf)

        args = mock_run.call_args[0]
        source_arg = next(a for a in args if a.startswith("--source="))
        assert "i=PRIMARY" in source_arg

    def test_no_use_index_omits_i_flag_from_source_arg(self, payload):
        """--source= has no i= when prg_use_index is None."""
        conf = _base_conf()
        with patch.object(payload, "run_cmd", return_value=0) as mock_run:
            payload.pt_archive_runner("pt-archiver", "mydb", "mytable", conf)

        args = mock_run.call_args[0]
        source_arg = next(a for a in args if a.startswith("--source="))
        assert ",i=" not in source_arg

    def test_disable_binlog_reflected_in_source_arg(self, payload):
        """--source= b= value matches prg_disable_binlog."""
        conf = _base_conf({"prg_disable_binlog": 1})
        with patch.object(payload, "run_cmd", return_value=0) as mock_run:
            payload.pt_archive_runner("pt-archiver", "mydb", "mytable", conf)

        args = mock_run.call_args[0]
        source_arg = next(a for a in args if a.startswith("--source="))
        assert "b=1" in source_arg

    def test_disable_binlog_reflected_in_dest_arg(self, payload):
        """--dest= b= value matches prg_disable_binlog."""
        conf = _base_conf({"prg_disable_binlog": 1})
        with patch.object(payload, "run_cmd", return_value=0) as mock_run:
            payload.pt_archive_runner("pt-archiver", "mydb", "mytable", conf)

        args = mock_run.call_args[0]
        dest_arg = next(a for a in args if a.startswith("--dest="))
        assert "b=1" in dest_arg

    @pytest.mark.parametrize("field", ["SOURCE_QUERY", "EXTRA_ARGS"])
    def test_reject_legacy_inputs(self, payload, tmp_path, field, caplog):
        """Stop before executing or logging unreviewed legacy inputs."""
        path = tmp_path / "config"
        path.write_text(
            yaml.safe_dump(
                {
                    "ALL": {},
                    "PURGE_LIST": [{field: "legacy-value", "APPLY_CHANGES": True}],
                }
            )
        )
        with patch("sys.argv", ["payload", "-c", str(path)]), pytest.raises(SystemExit):
            payload.main()
        assert "legacy-value" not in caplog.text

    def test_no_extra_args_when_none(self, payload):
        """No spurious extra tokens are added when prg_extra_args is None."""
        conf = _base_conf()
        with patch.object(payload, "run_cmd", return_value=0) as mock_run:
            payload.pt_archive_runner("pt-archiver", "mydb", "mytable", conf)

        # call_args[0] = (cmd, *pt_archiver_flags); skip the cmd at index 0
        pt_archiver_flags = mock_run.call_args[0][1:]
        assert all(isinstance(a, str) and a.startswith("--") for a in pt_archiver_flags)


def _ddl_conf() -> dict:
    """Return a minimal conf dict for DDL helpers."""
    return {
        "src_host": "source_host",
        "src_port": 3306,
        "dst_host": "dest_host",
        "dst_port": 3306,
        "dst_db": "destdb",
    }


def _extract_sql(call_args) -> str:
    """Extract the SQL command from a run_cmd("mysql", *cmd) call."""
    args = call_args[0]
    sql_arg = next(a for a in args if isinstance(a, str) and a.startswith("-e"))
    return sql_arg[len("-e") :]


class TestSwapCreateTableQuoting:
    """SQL emitted by swap_create_table backtick-quotes every identifier."""

    def test_plain_identifiers_are_backtick_quoted(self, payload):
        """Standard identifiers are wrapped in backticks in CREATE/RENAME TABLE."""
        with patch.object(payload, "run_cmd", return_value=0) as mock_run:
            payload.swap_create_table("mydb", "mytable", "mytable_old", _ddl_conf())

        sql = _extract_sql(mock_run.call_args_list[0])
        assert "CREATE TABLE `mydb`.`mytable_tmp` LIKE `mydb`.`mytable`;" in sql
        assert (
            "RENAME TABLE `mydb`.`mytable` TO `mydb`.`mytable_old`,"
            " `mydb`.`mytable_tmp` TO `mydb`.`mytable`;"
        ) in sql

    def test_hyphenated_swap_suffix_does_not_break_sql(self, payload):
        """A swap-name like ``my_table_2026-04-29`` survives MySQL parsing via backticks.

        Without backticks MySQL would parse the hyphens as subtraction
        operators in the RENAME TABLE clause and reject the statement.
        """
        with patch.object(payload, "run_cmd", return_value=0) as mock_run:
            payload.swap_create_table(
                "mydb", "my_table", "my_table_2026-04-29", _ddl_conf()
            )

        sql = _extract_sql(mock_run.call_args_list[0])
        assert "`mydb`.`my_table_2026-04-29`" in sql
        assert "mydb.my_table_2026-04-29" not in sql


class TestDropTableQuoting:
    """SQL emitted by drop_table backtick-quotes every identifier."""

    def test_plain_identifiers_are_backtick_quoted(self, payload):
        """Standard identifiers are wrapped in backticks in DROP TABLE."""
        with patch.object(payload, "run_cmd", return_value=0) as mock_run:
            payload.drop_table("mydb", "mytable", _ddl_conf())

        sql = _extract_sql(mock_run.call_args)
        assert sql == "DROP TABLE `mydb`.`mytable`;"

    def test_hyphenated_table_name_does_not_break_sql(self, payload):
        """A table name with hyphens (date suffix) survives MySQL parsing via backticks."""
        with patch.object(payload, "run_cmd", return_value=0) as mock_run:
            payload.drop_table("mydb", "my_table_2026-04-29", _ddl_conf())

        sql = _extract_sql(mock_run.call_args)
        assert sql == "DROP TABLE `mydb`.`my_table_2026-04-29`;"


@pytest.mark.parametrize("result", ["error", "malformed", "empty", "self", "valid"])
def test_discovery_validates_before_archiving(payload, tmp_path, result):
    """Fail discovery before any archive and distinguish a valid empty result."""
    item = {
        "SOURCE_DB": "db",
        "TABLE_PATTERN": "t%",
        "WHERE": "id=1",
        "DEST_TABLE": "target",
        "APPLY_CHANGES": True,
    }
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({"ALL": {}, "PURGE_LIST": [item]}))
    with (
        patch("sys.argv", ["payload", "-c", str(path)]),
        patch.object(payload.mysql, "connect") as connect,
        patch.object(payload, "run_cmd", return_value=0) as run,
    ):
        connect.return_value.unix_socket = "/wrong.sock"
        cursor = connect.return_value.cursor.return_value
        rows: list[tuple[str, ...]] = [("db", "table1")]
        if result == "error":
            connect.side_effect = payload.mysql.err.OperationalError("Discovery failed")
        if result == "malformed":
            rows.append(("db",))
        if result == "self":
            rows.append(("db", "target"))
        cursor.fetchall.return_value = [] if result == "empty" else rows
        if result in ("error", "malformed", "self"):
            with pytest.raises(SystemExit) as failure:
                payload.main()
            assert failure.value.code != 0
        else:
            payload.main()
            assert cursor.execute.call_args.args[1] == ("db", "t%")
            assert connect.call_args.kwargs["read_default_file"].endswith("/.my.cnf")
            assert connect.call_args.kwargs["defer_connect"] is True
            assert connect.return_value.unix_socket is None
            connect.return_value.connect.assert_called_once_with()
        assert run.call_count == int(result == "valid")


def test_legacy_pattern_file(payload, tmp_path, caplog):
    """Refuse a shared file before querying the source."""
    item = {
        "SOURCE_DB": "db",
        "TABLE_PATTERN": "%",
        "WHERE": "id=1",
        "DEST_FILE": "/tmp/archive",
        "APPLY_CHANGES": True,
    }
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({"ALL": {}, "PURGE_LIST": [item]}))
    with (
        patch("sys.argv", ["payload", "-c", str(path)]),
        patch.object(payload, "discover_tables") as discover,
        pytest.raises(SystemExit),
    ):
        payload.main()
    discover.assert_not_called()
    assert "%t" in caplog.text
