# Schema Diff

## What the app does

Compare the base tables in two live MySQL databases. The source is the reference. The report suggests how to bring the target into line with it.

## What the form asks

- Name the task and choose an execution host that can reach both services.
- Select the source MySQL service and database, or type a database name.
- Enter the absolute path to the source MySQL client file on the execution host.
- Select the target MySQL service and database, or type a database name.
- Enter the absolute path to the target MySQL client file on the same host.
- Optionally include or exclude comma-separated tables. Empty filters compare all visible base tables.
- Show identical tables defaults to off. Show DDL differences defaults to on.
- Report format defaults to text. Markdown and JSON are also available.

## What the result looks like

The task log distinguishes a match from drift and includes the tool's risk ratings and suggested migration SQL. Both outcomes show **Done**. Open **View log → run-script → stdout** to see the report. JSON reports use the `differences` field. Tool errors and filters that select no tables fail the task. **Alert on failure** covers these errors. To repeat a comparison, open the saved task and choose **Schedule**.

Reports use temporary disk space on the execution host. For a match, the JSON report must fit within 16 MiB so the runner can verify the table count. Narrow the filters or choose text for larger comparisons.

## What a database server must have

The execution host needs Python 3 with virtual environment support and `pt-schema-diff` 0.1.0 on its PATH. Each protected options file supplies a MySQL login in its `[client]` section. Grant each login SELECT on its entire schema. Partial visibility can misrepresent differences.

Install the [v0.1.0 release](https://github.com/Percona-Lab/pt-schema-diff/releases/tag/v0.1.0) for the execution host and verify it against the published `SHA256SUMS`. For example, on Linux x86-64, run these commands in the download directory.

```sh
grep '  pt-schema-diff-linux-amd64$' SHA256SUMS | sha256sum --check -
sudo install -m 0755 pt-schema-diff-linux-amd64 /usr/local/bin/pt-schema-diff
pt-schema-diff --version
```

Keep each client file readable only by the task runner. Put `user` and `password` under `[client]`. PMM supplies the service addresses and ports. The paths and database names cannot contain `,` or `=`.

## What the tool touches

It reads MySQL metadata from both services. It never applies the SQL. PMM retains output, which may include table definitions and comments. No credentials belong in the form. The tool needs network access to both databases. If PMM reports a missing executable, check the task runner’s `PATH` on the execution host.

## What was tried, and what was not

On 2026-12-14 PMM 3.11.0 ran the development checkout of PMM Extensions 3.13.0.dev0. The sample MySQL host ran `pt-schema-diff` 0.1.0. Two databases used separate read-only logins. The report flagged a narrower column, a column present only in the target and a missing index. A second table matched. The four table definitions had the same SHA-256 digest before and after the runs. Selecting just that table succeeded in Markdown and JSON. A missing database and a filter that matched no tables both failed as expected.

PMM also ran the matching comparison on a one-minute schedule. The test removed the schedule after the successful run.

This run used one MySQL server. It did not test network access between servers or a release image.

## Where the work stops

No snapshots, scratch databases, automated migrations or drift-specific alerts. Views, routines, events and triggers are outside the comparison. A database with no visible base tables is an error.

## Decisions for a reviewer

Use a schema-driven task with two service and schema pairs and a host-side Python payload. The payload preserves the tool's report and treats only exit codes 0 and 2 as successful comparisons. The regular command runner collapses the distinction between drift and failure. Scheduling uses PMM's shared task controls.
