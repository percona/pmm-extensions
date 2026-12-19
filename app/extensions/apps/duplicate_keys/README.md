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
- Percona Toolkit, with `pt-duplicate-key-checker`. The options that the app sends were checked against 3.7.2.
- PMM Client, so that PMM Extensions can run the task there.
- The MySQL login in `/root/.my.cnf`, which the tool reads by itself. The account needs to read table definitions (`SELECT` on the schemas checked).

## What the tool touches
- Reads: table and index definitions (`SHOW CREATE TABLE`, `information_schema`).
- Writes or changes: nothing. The `DROP` statements are printed, never run.
- Internet: none. The tool's version check is turned off.

## How the command is built
- Fixed options, sent on every run: `--no-version-check` (no internet), `--key-types=fk`, `--clustered`, `--sql` and `--summary`. They are the tool's defaults today. The app pins them so that a later Percona Toolkit cannot change what the report holds.
- `--ignore-databases` with the system schemas is sent only when Databases is empty, so a choice in the form always wins.
- `--host` is the node address of the service, unless it is `localhost`. `--port` is sent when the inventory has one. No user, password or option file is ever part of the command.
- Databases and Tables are free text, with no pick-list. Each name is trimmed, empty entries are dropped, and a name that holds `=` is refused, because Percona Toolkit reads it as a delimiter.

## Limits
- The app never runs the suggested `DROP` statements. Running them is a separate decision, outside the app.
- The form never takes a password. A server without `/root/.my.cnf` cannot run the check.
