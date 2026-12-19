# Duplicate Keys

## What the app does
Runs `pt-duplicate-key-checker` once against a MySQL service that PMM monitors, and keeps the report of each run: every duplicate or redundant index and foreign key, the `ALTER TABLE … DROP` statement the tool suggests for it, and a summary of the space that dropping them would save. It reports only; it never drops anything.

## What the form asks
- **Task name**: a name for this check. No default.
- **Server**: the database server to run on. No default.
- **MySQL service**: the MySQL service on that server, as PMM knows it. No default.
- **Databases**: the databases to check, separated by commas. Empty by default, which means every database except `mysql`, `sys`, `information_schema` and `performance_schema`.
- **Tables**: the tables to check, separated by commas. Empty by default, which means every table.

Always checked, with no field: duplicate indexes and duplicate foreign keys, including a secondary index that ends with the InnoDB primary key columns. The suggested `DROP` statements and the summary are always printed.

## What the result looks like
For each duplicate, the tool prints a block like this one, then a summary:

```text
# ########################################################################
# dupdemo.t1
# ########################################################################

# idx_a is a left-prefix of idx_a_b
# Key definitions:
#   KEY `idx_a` (`a`),
#   KEY `idx_a_b` (`a`,`b`)
# Column types:
#	  `a` int default null
#	  `b` int default null
# To remove this duplicate index, execute:
ALTER TABLE `dupdemo`.`t1` DROP INDEX `idx_a`;

# ########################################################################
# Summary of indexes
# ########################################################################

# Size Duplicate Indexes   …
# Total Duplicate Indexes  1
# Total Indexes            …
```

A server with no duplicates gives only the summary.

## What a database server must have
- Percona Toolkit, with `pt-duplicate-key-checker`. Options checked against 3.7.2 on the test server.
- PMM Client, so that PMM Extensions can run the task there.
- The MySQL login in `/root/.my.cnf`, which the tool reads by itself. The account needs to read table definitions (`SELECT` on the schemas checked).

## What the tool touches
- Reads: table and index definitions (`SHOW CREATE TABLE`, `information_schema`).
- Writes or changes: nothing. The `DROP` statements are printed, never run.
- Internet: none. The tool's version check is turned off.

## What was tried, and what was not
- **Run:** task `dupkeys-run-2`, status `success`, on the MySQL test server (`mysql-host`, Percona Server for MySQL 8.4, Percona Toolkit 3.7.2) of a local PMM 3.10.0 with the released PMM Extensions 3.10.0, on 2026-12-18. The person read the report and agreed that it is what they expect from the tool.
- **Test data:** a scratch schema `dupdemo` on the test server with an exact duplicate index, a left-prefix index, an index ending with the primary key, and a duplicate foreign key. The run, over every non-system database, found all four (Total Duplicate Indexes 4, Total Indexes 26) and nothing in the `employees` sample. Every index and foreign key of `dupdemo` was still there after the run.
- **What it proves:** the app builds a command that this version of the tool accepts, runs it on a database server through PMM, reads the login from `/root/.my.cnf` there, and keeps the full report.
- **Second run:** task `dupkeys-run-3`, status `success`, same server and versions, with Databases `dupdemo` and Tables `orders`. The tool got `--databases=dupdemo --tables=orders` (and no `--ignore-databases`), reported only the three duplicates of `dupdemo.orders` (Total Duplicate Indexes 3, Total Indexes 6), and left out `dupdemo.invoices`. The indexes and foreign keys of `dupdemo` were identical before and after the run.
- **Run from the hand-over image (the one that counts):** task `dupkeys-image-run-1`, status `success`, on the same server, with PMM Extensions served by the image `local/pmm-extensions:3.10.0-duplicate_keys`. That image is the released PMM Extensions 3.10.0 plus this app, with no mounted folder. Empty form: it found the same four duplicates (Total Duplicate Indexes 4, Total Indexes 26), and `dupdemo` was identical before and after. The image's labels say `reviewed-by-percona: false`. The run with Databases and Tables set was made through the mount on the same released 3.10.0, not from the image.
- **What it does not prove:** no server with a login other than `/root/.my.cnf`, no remote MySQL service, and no large schema were tried. The checks ran against the framework at commit `c0235177b1`; the run used the released PMM Extensions 3.10.0, so the parts this run did not reach were not tried on the released version.
- An earlier attempt (`dupkeys-run-1`) timed out in the helper while reaching PMM after the task was created; it was never executed.

## Where the work stops
- The app has no page in PMM's menu. On the local PMM 3.10.0 running the hand-over image, the person opened **Apps** on 2026-12-18 and saw only MySQL Backups and Support diagnostics. The app is started through the PMM Extensions API, as `FOR-THE-PMM-OWNER.md` shows. A page in the menu would need a change to PMM itself, which an app kept for one's own use does not get.
- The app never runs the suggested `DROP` statements. Running them stays your choice, outside the app.
- The form never takes a password. A server without `/root/.my.cnf` cannot run the check.

## Decisions for a reviewer
- **Kind of app:** `task` flavor, `run-command` of `pt-duplicate-key-checker`, generated with the scaffolder (in a private clone of the framework at `c0235177b1`, so `.framework` was never touched) and moved to this workspace. Module `duplicate_keys`, owner constant `DUPLICATE_KEYS`, record name "duplicate key check". No table of its own; derived routes only (update and delete on, as scaffolded).
- **Form:** `task_name` and `hostname` from `TaskFormModel`; `service_id` is a MySQL `ServiceRef` with `check_connectivity=True`; `databases` and `tables` are free-text comma lists (`ArgFormat("--databases=${value}")`, `ArgFormat("--tables=${value}")`), normalised by a validator that strips blanks and rejects `=` through `dsn_safe`. Plain strings rather than `SchemaRef`/`TableRef`, so no inventory lookup is needed and the spec builder stays synchronous; the trade-off is no pick-list in the UI.
- **Fixed options, sent on every run:** `--no-version-check` (no internet), `--key-types=fk`, `--clustered`, `--sql`, `--summary`. They equal the tool's defaults today and are pinned so a later toolkit cannot change what the brief promises.
- **System schemas:** `--ignore-databases=mysql,sys,information_schema,performance_schema` is sent only when `databases` is empty, so an explicit choice by the operator wins.
- **Connection:** `--host=<node address>` unless the address is `localhost`, and `--port=<service port>` when the inventory has one. No user, password or option file is ever sent: the tool reads `~/.my.cnf` of the user that runs the task (root on the host, `/root/.my.cnf`).
- **Read-only:** the tool only issues `SHOW` / `information_schema` reads; `--sql` prints `ALTER TABLE ... DROP` statements as text and never executes them. No field is marked destructive because none is.
- **Tests:** `tests/test_contract.py` (generated contract suite) and `tests/test_form_and_command.py`: the normalisation and `=` rules, the exact command line for an empty and a filled form, the socket case, quoting of a hostile name, and the absence of any credential option.
