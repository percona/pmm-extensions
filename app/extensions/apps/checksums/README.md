# Checksums

## What the app does

Run `pt-table-checksum` to check selected MySQL tables for replication differences.

## What the form asks

- Task name, execution host and MySQL service are required.
- Databases and tables are unrestricted until selected. Inventory tables must belong to the selected service and any selected database filter.
- New tasks default to replica discovery with `processlist`. DSN mode suggests `percona.dsns`.
- **Explain (dry run)** is on for new tasks. Clear it to run checksums and replace previous results for the selected tables.
- Binary boundaries, failure on stopped replication and truncating prior results are off. Truncation is unavailable in a dry run.
- Choose **Default** to use the discovery settings from Percona Toolkit. Saved tasks without a discovery flag keep this choice when edited.
- The pause file and absolute MySQL options file are blank.
- Progress defaults to every 10 seconds.
- Session defaults shown are READ-COMMITTED and a 5-second lock wait.
- Load defaults to 50 running threads.
- Chunk time defaults to 0.5 seconds.
- Maximum replica lag defaults to 150 seconds.

## What the result looks like

Per-table rows, chunks, errors and differences.

## What a database server must have

MySQL 8.4 with Percona Toolkit 3.7.2 on the test host. The MySQL client options file supplies a login that can read the target and write checksum results.

## What the tool touches

A dry run shows the queries. A live run reads selected tables and writes its own `percona.checksums` results. Existing saved commands keep their settings. It may contact replicas and check for tool updates. Truncating previous results is optional.

## What was tried, and what was not

PMM 3.11.0 ran this task on a local sample host on December 14, 2026. The task checked all nine rows of `employees.departments` in one chunk without errors or skipped rows. The row count in `percona.checksums` matched the source. There was no replica to compare.

## Where the work stops

A comparison requires at least one reachable replica.

## Decisions for a reviewer

The live test disabled replica discovery. A separate test used **Default** with dry run on. The checksum records stayed unchanged.
