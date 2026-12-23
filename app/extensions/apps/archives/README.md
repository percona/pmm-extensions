# Archives

## What the app does

Move matching rows to a file or another MySQL table, or explicitly delete them without a copy. The default preview shows the plan without running SQL or `pt-archiver`.

## What the form asks

- Task name, execution host and source service are required.
- The supported archive type is Purge Only.
- Choose a source table or enter a database name and a MySQL `LIKE` pattern. Provide a WHERE condition for the rows.
- Choose a destination table or file unless deleting without a copy. Destination host defaults to the source.
- The batch size is 1,000 rows and the pause is one second.
- The index hint is optional. Binary logging stays enabled by default.
- **Delete Without Archiving** is off. It controls whether to keep a copy.
- **Apply Changes** defaults to off. Turning it on permits every run of this task to remove the matching rows.

## What the result looks like

Preview shows the planned operation. A real run reports statistics and errors.

## What a database server must have

MySQL 8.4 with Percona Toolkit 3.7.2 on the test host. Configure the executor account’s `~/.my.cnf` with the appropriate privileges. Pattern discovery uses credentials and TLS settings from `[client]` and connects to the selected TCP endpoint.

## What the tool touches

Reads source data and can write destination rows or a file and remove matching source rows. Tasks may download dependencies, check tool versions or contact a destination host.

## What was tried, and what was not

PMM 3.11.0 ran this task on a local sample host on December 14, 2026. The preview left three rows in the source and none in the destination. The duplicate key test failed and left both tables unchanged. A separate run moved one row and left the other two in the source. Pattern discovery found the sample table. A second pattern that included the destination failed before archiving. File export and deletion without a copy were not tested.

## Where the work stops

Preview does not check SQL syntax, privileges or row counts. Pattern discovery uses a fixed query against visible base tables. Use `%` for any sequence and `_` for one character. Apply mode checks all matches before the first archive. Discovery errors and matches that include the destination fail the run. An empty match leaves the data unchanged.

Recreate tasks that used custom discovery SQL or extra command arguments. These inputs are no longer accepted.

Select inventory tables from their parent database. For a typed database name or a manual host, type the table name too. Include `%t` in a file path when using a pattern so each table has a separate file.

## Decisions for a reviewer

Table copies use regular inserts. The tool checks foreign keys and character sets. A duplicate key stops that copy. Earlier committed batches can remain. The host requires an explicit boolean `APPLY_CHANGES` before table discovery or tool execution. Older configurations without the flag now preview only.
