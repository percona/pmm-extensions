# PostgreSQL backups

## What the app does

Check the PostgreSQL stanza and back up the cluster with pgBackRest.

## What the form asks

- Task name, execution host, PostgreSQL service, stanza and backup directory are required.
- Backup type defaults to incremental. Differential is available.
- The full backup cycle defaults to Monday. Choose daily or a weekday.
- The displayed binary is `/usr/bin/pgbackrest`.
- The displayed configuration is `/etc/pgbackrest.conf`.
- The data directory and full and archive retention are optional. Existing configuration controls the repository and retention. For a new configuration the defaults are `/var/lib/pgsql/12/data/`, two full backups and no explicit archive count.
- Logs default to the backup user's local Percona log directory.

## What the result looks like

The task reports the stanza check, completion and duration or a failure. Check `pgbackrest info` for the backup type and label.

## What a database server must have

PostgreSQL 17 and pgBackRest 2.60.1 on the test host. The `postgres` account needs access to its configuration, database and repository. The executor must be able to switch to `postgres` without a password.

Install `psql` on the execution host. The `postgres` account must connect without prompting to the `postgres` database. Use `postgres` on the local socket and `pmm` at the selected service address. Both roles need permission to read `pg_control_system()` and the `data_directory` setting. For password authentication, put an entry for that exact address, port, database and user in the `postgres` account’s `.pgpass` file with mode `0600`. Keep passwords out of the task.

## What the tool touches

Reads PostgreSQL data, writes logs and backups and may expire older backups. A missing configuration can trigger stanza creation. The test uses a configured local repository. Task dependencies may download on first use.

## What was tried, and what was not

PMM 3.11.0 ran this task on a local sample host on December 14, 2026. The `dev` stanza passed its check. The task finished in seven seconds and pgBackRest listed a full backup with status `ok`. The optional metrics collector directory was absent. An unknown stanza failed the task. Recovery, incremental backups and differential backups were not tested.

## Where the work stops

Run on the selected PostgreSQL host. PMM compares the system identifier and data directory over both connections and checks the local stanza and port before starting pgBackRest. The stanza must define `pg1-path` in the selected file. Remote stanzas and stanzas defined only in included files are unsupported. Edit and save older tasks without a stored endpoint before their next run.

Use a configured stanza for your PostgreSQL version. Verify recovery separately.

## Before upgrading

Run the following read-only check with the new code and the existing tasks and scheduler databases in the PMM Extensions environment.

    python -m app.extensions.apps.backup_pg.preflight

For the development stack with a generated encryption key, run this command from `sidecar/dev` after mounting the updated checkout.

```sh
docker compose exec -T pmm-extensions bash -ec '
  . ./settings-env.sh
  export ENCRYPTION_KEY="$(cat /home/extensions/state/ENCRYPTION_KEY)"
  python -m app.extensions.apps.backup_pg.preflight
'
```

The check lists tasks with a missing endpoint and their schedules, then exits with code 1 if it found any. Pause those schedules. Confirm the local cluster, edit each task, select the matching service and save. Run the check again, verify a backup in the repository and resume the schedules. The check never changes tasks or schedules.

## Decisions for a reviewer

Keep `backup_pg` and its existing schema and defaults. Verify the repository with `pgbackrest info` after a PMM task.
