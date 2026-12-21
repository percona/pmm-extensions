# The sidecar image

PMM Extensions ships as one image, which runs as a sidecar beside PMM Server. This page is the reference for that image. It lists what the image contains, the inputs it reads and the settings an administrator may change. It also lists the image's volumes, its health check and its ports.

For why the image works this way, see [How the sidecar runs inside PMM](../docs/explanation/architecture.md). To run it, see [Run PMM Extensions in a local PMM](../docs/how-to/run-in-local-pmm.md).

## Image

| Property | Value |
|---|---|
| Published name | `percona/pmm-extensions` on Docker Hub. Release candidates go to `perconalab/pmm-extensions`. |
| Tags | The full version, such as `3.10.0`, and the moving tags `3.10`, `3` and `latest`. The version is PMM's. A release candidate has the version, `-rc` and its number, such as `3.11.0-rc1`. `3.11.0-rc` names the newest candidate of that version. |
| Architecture | amd64 |
| Local build | `make builder`, then `make image`. The result is tagged `extensions:<RELEASE_VER>`. See [Get an app into a PMM release](../docs/how-to/get-an-app-into-a-pmm-release.md). |
| Manifest format | docker. The OCI format drops the `HEALTHCHECK` instruction. |
| User | `extensions` |
| Frontend | None. PMM's UI holds the pages. |

## What the image contains

| File | Role |
|---|---|
| `Containerfile.sidecar` | The final build stage. It ships the backend only and starts from the `extensions:builder` image. |
| `entrypoint.sh` | Process 1. It waits for the `SECRET_KEY` file when PMM has not written it yet. It then resolves `ENCRYPTION_KEY`, generates the broker password and resolves the Grafana token, and it waits for a Grafana that is still starting. Then it starts `supervisord`. See [Starting before PMM is ready](#starting-before-pmm-is-ready). |
| `supervisord.conf` | Runs `valkey`, the four `migrate-*` programs, the `extensions`, `inventory` and `tasks` APIs, the Celery worker and Celery beat. |
| `settings-env.sh` | Sourced by `entrypoint.sh`. It expands the deployment inputs into settings variables. |
| `settings.yaml` | The settings profile, placed at `/home/extensions/app/settings.yaml`. |
| `encryption_key.py` | Run before `supervisord`. It resolves `ENCRYPTION_KEY`, and generates one only when no database holds encrypted values. |
| `grafana_service_account.py` | Run before `supervisord`. It resolves the Grafana token, and requests one when no source supplies it. |
| `runtime.py` | Shared by the two scripts above: the state directory, the retry interval and the timeouts. |
| `wait_for_schema.sh` | Run before each API. It holds the API until all four schema steps have written their marker. |
| `wait_for_api.py` | Run before Celery beat. It holds beat until the three APIs answer `/health`. |
| `clear_sentinels.sh` | Run by an operator before a schema step is rerun by hand. |
| `healthcheck.sh` | The image's health check. |
| `restrict_apps.py` | A build step. It removes every app package that the settings profile does not list, and then itself. |
| `verify_image_apps.py`, `verify_image_apps.sh` | A check, run after the build, that an image's apps match its own settings profile. The script is piped into the image and is not part of it. |

## App set

The image holds the apps that `EXTENSIONS.APPS` in `settings.yaml` lists, plus the `framework` and `shared` packages.

| Fact | Detail |
|---|---|
| What sets the list | `EXTENSIONS.APPS` in `sidecar/settings.yaml`, and nothing else. |
| Build argument | `EXTENSIONS_RESTRICT_APPS`. Only the value `1` removes anything. `make image` passes `1`. |
| A listed app with no package | The build fails. |
| Changing the list at runtime | It can only be narrowed. An app whose package is not in the image stops the container at startup, with a validation error that names the module. |
| Where the list can be changed at runtime | A file mounted over `/home/extensions/app/settings.yaml`, or the `EXTENSIONS__APPS` variable. The settings API cannot change it. |
| Migrations of a removed app | Its `version_locations` entry stays in `alembic.ini`. An upgrade then skips that app's revisions in a database that an image with more apps migrated. The entry is what makes that possible. |

`verify_image_apps.sh` prints the app set that it verified.

## Where settings come from

The image reads one YAML file. There is no second file that is merged over it.

| To change | Use |
|---|---|
| A few settings | Environment variables. They take precedence over the file. |
| The whole profile | A file mounted over `/home/extensions/app/settings.yaml`. It replaces the profile completely. |
| A secret, without putting it in the environment | A file in the directory that `SECRETS_DIR` names. The file's name is the setting's name. |

For one setting, the order of precedence is:

1. An environment variable with the setting's full name.
2. A file with that name in `SECRETS_DIR`.
3. The value derived from an `EXTENSIONS_*` deployment input.
4. The YAML file.

Within each of the first three, a name with a service prefix (`EXTENSIONS__`, `INVENTORY__` or `TASKS__`) takes precedence over the same name without one.

### The secrets directory

Inside PMM, PMM Server writes four files into a volume, and the sidecar mounts that volume read-only at the path in `SECRETS_DIR`. The four files are `SECRET_KEY`, `EXTENSIONS__DATABASE__PASSWORD`, `INVENTORY__DATABASE__PASSWORD` and `TASKS__DATABASE__PASSWORD`. The sidecar must be a member of group 0 to read them.

| Rule | Detail |
|---|---|
| Entries | Regular files directly in the directory. A file in a subdirectory matches no setting. |
| Names | Matched without regard to case. Two files whose names differ only in case are not supported. |
| Symbolic links | A link whose target is outside the directory is ignored. The layout that Kubernetes projects is read normally. |
| An empty file | It sets the value to the empty string. So an empty file is not the same as no file. |
| Default | `SECRETS_DIR` has none. A sidecar that mounts nothing is not affected. |

A file can supply these names:

| Name | Notes |
|---|---|
| `SECRET_KEY` | Never exported. Each process reads the file. |
| `ENCRYPTION_KEY` | Never exported. A file stops the sidecar from generating a key. |
| `DATABASE__PASSWORD` | One file serves all three services. A file with a service prefix overrides it for that service. |
| `{EXTENSIONS,INVENTORY,TASKS}__DATABASE__HOST` and `__PORT` | One name for each service. There is no name without a prefix. |
| `AUTH__PROVIDER__GRAFANA__SERVICE_ACCOUNT_TOKEN`, `PMM__API_KEY` | Either one stops the sidecar from requesting a token. The value is also exported to each of the three token settings that has no value. |
| `TASKS__NOMAD__API_KEY` | Sets Nomad's key only. It does not stop the token request. |
| `PMM__ENDPOINT`, `AUTH__PROVIDER__GRAFANA__ENDPOINT`, `TASKS__NOMAD__ENDPOINT` | A file replaces the derived value. |
| `EXTENSIONS_INTERNAL_TOKEN`, `EXTENSIONS_PMM_SERVER_TOKEN`, `BASE_URL`, `CELERY__BEAT_DBURI` | Read as they are. |

A file cannot supply `CELERY__BROKER_URL` or `CELERY__RESULT_BACKEND`: the entrypoint sets both at each start. A file cannot supply an `EXTENSIONS_*` deployment input either, because those are inputs to a script and not settings.

## Deployment inputs

`settings-env.sh` expands these inputs into settings variables.

| Input | Required | Default | Becomes |
|---|---|---|---|
| `SECRET_KEY` | Yes | None. With `SECRETS_DIR` set, the container waits for the file. With `SECRETS_DIR` unset, the container exits without a key. Inside PMM, PMM supplies it as a file. | Itself |
| `ENCRYPTION_KEY` | No | Generated into the state volume, on a deployment with no encrypted values | Itself |
| `EXTENSIONS_DB_PASSWORD` | In practice, unless a file supplies the password | None | The database password of all three services |
| `EXTENSIONS_DB_HOST` | No | `pmm-server` | The database host of all three services, and of the schema steps |
| `EXTENSIONS_DB_PORT` | No | `5432` | The database port, as above |
| `EXTENSIONS_GRAFANA_TOKEN` | No | Requested from Grafana at startup | `AUTH__PROVIDER__GRAFANA__SERVICE_ACCOUNT_TOKEN`, `PMM__API_KEY`, `TASKS__NOMAD__API_KEY` |
| `EXTENSIONS_PMM_ENDPOINT` | No | `https://pmm-server:8443` | `PMM__ENDPOINT`, and `AUTH__PROVIDER__GRAFANA__ENDPOINT` with `/graph` added |
| `EXTENSIONS_NOMAD_ENDPOINT` | No | `https://pmm-server:8443/nomad` | `TASKS__NOMAD__ENDPOINT` |
| `EXTENSIONS_INTERNAL_TOKEN` | No | Derived from `SECRET_KEY` | Itself. It authenticates calls between the services. PMM Server is refused with it. |
| `EXTENSIONS_PMM_SERVER_TOKEN` | No | Derived from `SECRET_KEY` | Itself. PMM Server sends it as `PMM_EXTENSIONS_TOKEN`. It is accepted only on the routes PMM Server calls, and must differ from `EXTENSIONS_INTERNAL_TOKEN`. |
| `BASE_URL` | When tasks download scripts | None | Itself. The sidecar's address as a task host reaches it, with the `/extensions` prefix. |

`SECRET_KEY` must be the same in every process and must not change between restarts. It signs sessions.

`ENCRYPTION_KEY` is 32 bytes in URL-safe base64. `make encryption-key` or `openssl rand -base64 32` produces one. A hexadecimal value is rejected.

A setting variable can also be set directly. It then overrides only itself: `EXTENSIONS__DATABASE__PASSWORD` leaves the other two services as they were.

### Inputs of the token request

| Input | Default | Meaning |
|---|---|---|
| `GF_SECURITY_ADMIN_USER` | `admin` | The Grafana administrator that requests the token. Used only when the sidecar holds no valid token. |
| `GF_SECURITY_ADMIN_PASSWORD` | `admin` | Its password. Removed from the environment before the services start. |
| `EXTENSIONS_STATE_DIR` | `/home/extensions/state` | Where the token and a generated encryption key are stored. |

`EXTENSIONS_GRAFANA_MINT_TIMEOUT` is not read. A deployment that sets it gets one `[grafana-mint]` log line that says so.

`EXTENSIONS_ENCRYPTION_PROBE_TIMEOUT` is not read either. A start that must generate `ENCRYPTION_KEY` while it is set logs one `[encryption-key]` line that says so.

### What is not an input

| Setting | Why it is fixed |
|---|---|
| Database user and name | PMM creates exactly the `pmm_extensions` role and database. |
| Celery broker and result backend | The entrypoint generates the broker's password at each start. |
| The services' hosts and ports | The health check uses `127.0.0.1` and ports 9000 to 9002. |
| TLS certificate and key | The services speak plain HTTP. PMM's nginx ends TLS. |

## Generated credentials

| Credential | Sources, in order | Stored |
|---|---|---|
| Broker password | Generated at each start. Nothing else can supply it. | In `/tmp/valkey.conf`, mode 0600, for the life of the container |
| `ENCRYPTION_KEY` | The variable. A file in `SECRETS_DIR`. A key stored by an earlier start. A new key. | `<state>/ENCRYPTION_KEY`, mode 0600, when generated |
| Grafana token | `EXTENSIONS_GRAFANA_TOKEN`, or one of the two token settings. A token stored by an earlier start. A new token. | `<state>/grafana_service_account_token`, mode 0600, when requested |

A new encryption key is generated only when none of the three service databases holds an encrypted value. If one does, or if a value cannot be parsed, the container does not start. A lost key cannot be recovered.

Two containers that share one state volume take turns through a lock in it, so they do not both generate a key. A start waits up to 120 seconds for a peer that holds the lock, then exits. A peer that waits for the databases holds the lock until they answer.

A new Grafana token belongs to a service account named `pmm-extensions` with the `Admin` role. A stored token is checked with one call at startup. If Grafana rejects it, a new one is requested. If Grafana does not answer, the stored token is used.

## Starting before PMM is ready

A Compose file with a plain `depends_on: pmm-server` starts the sidecar when the `pmm-server` container has started, not when PMM is healthy. `entrypoint.sh` then waits for what PMM supplies while it starts. It starts `supervisord` only when it has all of it.

| It waits for | When | What the container log says |
|---|---|---|
| The `SECRET_KEY` file | `SECRETS_DIR` is set, and neither the environment nor a file in that directory supplies a key. | A line that starts with `[entrypoint] Waiting for PMM to publish SECRET_KEY under <directory>`, every 10 seconds. When the file exists and the sidecar cannot read it, the line says so. It then names the user ID and the groups that the sidecar runs as. |
| The three service databases in PMM's PostgreSQL | The start must generate `ENCRYPTION_KEY`. No key is supplied by the environment, by a file in `SECRETS_DIR` or by the state directory. | A line that starts with `[encryption-key] Waiting for the <service> database to answer before the ENCRYPTION_KEY is minted`, at least 30 seconds apart. The line gives the last error. |
| A Grafana that can create the token | The start must request a token. None is configured or mounted, and either none is stored or Grafana rejected the stored one. | A line that starts with `[grafana-mint] Waiting for Grafana at <endpoint> to accept the service-account mint`, at least 30 seconds apart. The line gives Grafana's last answer. |

| Fact | Detail |
|---|---|
| Time limit | None of the waits has one. |
| Health during a wait | `starting` for about three and a half minutes, and `unhealthy` after that. The container turns healthy without a restart when the wait ends. |
| A stop signal during a wait | The entrypoint ends in about a second, with exit status 143. |
| What the Grafana wait covers | A refused or timed-out connection, and HTTP 500, 502, 503 or 504. Each attempt is given up after 30 seconds and repeated 3 seconds later. |
| A Grafana fault that no wait can clear | A rejected administrator credential, an endpoint that does not serve Grafana's API, or a Grafana certificate that fails verification. It is reported once, in a `[grafana-mint]` line, and not tried again. The programs then start without a token, and sign-in and the inventory copy do not work. The container reports unhealthy until the fault is removed and the container is started again. |
| A start that already holds a token | It does not wait for Grafana. A configured or mounted token skips the request. A stored token is used without a check while Grafana does not answer. |
| After the key file appears | The entrypoint reads the directory once more, one second later. PMM writes the key first and the three database passwords directly after it. |
| What the database wait covers | A database that does not answer, and one that answers with a fault that no wait clears, such as a rejected password. The line then names that fault. Each attempt is given up after 30 seconds and repeated 3 seconds later. |
| Before the key is generated | All three databases must answer and pass the check, and then pass it again. A sidecar that already holds the key may have written to one database while this start waited for another. |

For why the waits have no time limit, see [Why the sidecar waits for PMM](../docs/explanation/architecture.md#why-the-sidecar-waits-for-pmm).

## Settings an administrator may change

`SETTINGS_OVERRIDE.ALLOWED_KEYS` in `settings.yaml` lists every setting that the settings API accepts. A request for any other setting answers `422`.

| Setting class | Keys |
|---|---|
| `Settings` | `LOGGING`, `PMM__annotations_enabled` |
| `ExtensionsSettings` | `SYNC_REFRESH_TIME`, `CONNECTIVITY_CHECK_DEFAULT`, `FOOTER_TEMPLATE`, `DIAGNOSTICS_DELIVERY_INPUTS` |
| `AlertSettings` | `PROVIDERS`, `SOURCE_PREFIX`, `SOURCE_SUFFIX` |
| `AnonymizerSettings` | `DEFAULT_ENTITIES` |
| `TasksSettings` | `PRE_EXECUTION_CONNECTIVITY_CHECK`, `LOG_RETENTION_DAYS`, `PENDING_ALLOCATION_TIMEOUT_SECONDS` |
| `OmInventorySettings` | `AUTO_SCAN`, `SCHEDULE__every`, `SCHEDULE__period`, `PROBE_DATABASE`, `REPO_URL`, `REPO_TIMEOUT`, `CONNECT_TIMEOUT`, `TASK_TIMEOUT`, `POLL_INTERVAL`, `MAX_CONCURRENT_PROBES`, `RUN_RETENTION`, `STALE_RUN_AFTER`, `ENABLED` |

| Fact | Detail |
|---|---|
| Changing the list | Only through the deployment's configuration: the `SETTINGS_OVERRIDE__ALLOWED_KEYS` variable, or a replacement `settings.yaml`. Never through the API. |
| A replacement file without the key | Removes the restriction. Every setting that can be overridden then is. |
| A stored value for a setting that is not on the list | Ignored. `DELETE /settings/<class>/<key>` removes it. |
| `DIAGNOSTICS_DELIVERY_INPUTS` | Empty until an administrator supplies it. It is written as one whole object that names every secret the delivery plan declares. A write to one part of it answers `422`. Stored secrets read back as `**********`. |

## Volumes

| Path | Holds | Mount |
|---|---|---|
| `/home/extensions/state` | The Grafana token and a generated `ENCRYPTION_KEY` | Always. Without it, a recreated container loses the key, and a deployment with encrypted values does not start. |
| The path in `SECRETS_DIR` | The secret files that PMM writes | Read-only, shared with PMM Server |
| `/home/extensions/app/data/health-reports` (`EXTENSIONS.artifact_dir`) | The reports that the `report` app writes | Writable, when the deployment enables the `report` app. Without it, a recreated container loses the reports. |

Every process runs as the `extensions` user, and that user cannot change anything that the image ships. `/home/extensions` and `/home/extensions/app` both belong to `root:extensions` with the mode `0750`. So `extensions` cannot add, remove or rename an entry in them, and nothing under `/home/extensions/app` is writable by group or other. This also holds with the supplementary group 0, which PMM's Compose file adds so that the sidecar can read the secrets that PMM writes.

The sidecar writes only to `/home/extensions/state`, `/home/extensions/app/var`, `/tmp` and mounted volumes. `/home/extensions/app/var` belongs to `extensions` with the mode `0700`. It holds the Celery worker's state file (`CELERY.WORKER_STATE_DB`) and the diagnostics bundle that the `atw` app stages while it uploads (`EXTENSIONS.ATW.bundle_dir`). It is not a volume, so a recreated container loses it. Any other path that a program writes under `/home/extensions/app` needs a writable volume there.

## Health

`healthcheck.sh` exits 0 only when all of these hold:

- the entrypoint has resolved the Grafana token and written its marker, `/tmp/grafana-token.ok`
- every long-running program is `RUNNING`
- each of the four schema steps has written its marker, `/tmp/migrate-<step>.ok`
- the three APIs answer `/health` with 200
- the broker answers `PING`

| Fact | Detail |
|---|---|
| Health check timing | `--interval=15s --timeout=15s --start-period=150s --retries=5`. A program that stops makes the container unhealthy after about 80 seconds. |
| Schema steps | `extensions`, `inventory`, `tasks` and `beat`. Each waits for its database with no time limit. |
| The APIs' gate | Each API waits up to 300 seconds for the four markers, then fails and is restarted. |
| A container restart | Clears the token marker and the four schema markers before any program starts. |
| The token marker | `entrypoint.sh` writes it when the token step ends with a token. It also writes it when the auth provider is not Grafana, because there is then no token to resolve. When the token step cannot read its settings, the marker is not written. |
| Health without a Grafana token | Unhealthy. The token is the first thing the health check tests, and `docker inspect` shows `unhealthy: PMM Extensions holds no Grafana service-account token; …`. That covers an entrypoint that still waits for PMM, and programs that started after a token request failed for good. |
| A token that is held but empty | Not detected. A mounted credential file with no value sets the token to the empty string, and the marker is still written. |

To rerun one schema step in a running container, see [Rerun a schema step in a running sidecar](../docs/how-to/rerun-a-schema-step.md). That page covers `clear_sentinels.sh`.

## Ports

| Port | Service | Reached by |
|---|---|---|
| 9000 | The `extensions` service | PMM's nginx, which forwards `/extensions/` to `pmm-extensions:9000`. `PMM_EXTENSIONS_ADDRESS` on PMM Server changes that address. |
| 9001 | The `inventory` service | The other services, inside the container |
| 9002 | The `tasks` service | The other services, inside the container |
| 6379 | Valkey, on `127.0.0.1` | Celery, inside the container |

The image publishes no port. A browser reaches PMM Extensions only through PMM.
