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

"""Manage the cluster-level PBM point-in-time recovery (PITR) setting.

In PBM, PITR is one cluster-wide setting, so PMM Extensions keeps it per *cluster
scope* rather than per backup task: every MongoDB inventory service sharing one
``cluster`` value shares one setting, and a service with no ``cluster`` value is
its own scope (:func:`scope_for_service`). Backup runs never change PITR -- their
config-apply step carries the cluster's live ``pitr`` section through -- so the only
way PMM Extensions changes it is a save here.

A save stores the setting (:class:`~app.extensions.apps.backup_mongo.models.MongoPitrSetting`)
and dispatches a one-off apply: a per-scope ``pbm_pitr_payload`` task that sets only
the ``pitr.*`` keys with ``pbm config --set`` on the chosen executor host. The
outcome of that run is what the setting's :class:`PitrApplyStatus` reports, so a
setting PBM rejected is never shown as applied.
"""

import asyncio
import hashlib
import logging
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from enum import StrEnum
from http import HTTPStatus
from typing import Any

import aiohttp
import yaml
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter
from sqlmodel import col
from sqlmodel.ext.asyncio.session import AsyncSession

from app.core.db.crud import BaseSQLModelManager
from app.core.exceptions import (
    HTTPConflictException,
    HTTPNotFoundException,
    HTTPUnprocessableEntityException,
)
from app.core.pagination import fetch_all_dict_items, Pagination
from app.core.requests import as_json_object
from app.core.utils.date_time import utc_now
from app.core.utils.fields import (
    EmptyStrToNone,
    make_datetime_utc,
    NonEmptyStr,
    UTCDatetime,
)
from app.core.utils.path import payload_uri
from app.extensions.apps.backup_mongo.forms import (
    BackupConfigPITR,
    CompressionAlgorithm,
    OWNER,
)
from app.extensions.apps.backup_mongo.models import (
    MongoPitrSetting,
    PitrCompression,
    PitrScopeKind,
)
from app.extensions.apps.framework.spec import build_run_python_task
from app.extensions.deps import InventoryAPI, task_path, TaskAPI
from app.inventory.models import ServiceTypeEnum
from app.tasks.models import TaskHistoryStatusEnum, TaskWrite

logger = logging.getLogger(__name__)

#: Failures of a Tasks API call: an error response, a transport or payload error,
#: or an unreadable body.
_TASKS_API_ERRORS: tuple[type[Exception], ...] = (
    HTTPException,
    aiohttp.ClientError,
    OSError,
    ValueError,
)

#: How long after a save its apply may still write to PBM. The apply task carries the
#: resulting deadline and the payload refuses to write past it, so a run that starts
#: late (accepted after the save gave up on it, placed after Tasks lost track of it, or
#: re-executed from the generic Tasks API) cannot undo a newer save.
_APPLY_WINDOW = timedelta(minutes=5)

#: How far the executor host's clock may lag before a payload could write past the
#: deadline as this service sees it.
_CLOCK_SKEW_MARGIN = timedelta(minutes=1)

#: The longest a save may spend storing and starting its apply run. Kept well under
#: :data:`_APPLY_WINDOW`, so a run it starts still has time to apply.
_DISPATCH_TIMEOUT_SECONDS = 60

#: Parses a Tasks API timestamp as an aware UTC datetime.
UTC_DATETIME_ADAPTER: TypeAdapter[datetime] = TypeAdapter(UTCDatetime)

#: ``data.backup_type`` of a PITR apply task; keeps it out of the backups list,
#: which only lists ``pbm_config`` parents.
PITR_APPLY_TASK_TYPE = "pbm_pitr"
_APPLY_TASK_PREFIX = "mongodb-pitr"
_APPLY_REQUIREMENTS = "PyYAML"
_SCOPE_DIGEST_LENGTH = 16
#: ``data.meta`` key tagging an apply run with the setting revision it applies.
#: The Tasks API copies ``data.meta`` into each run's ``execution_request.meta``,
#: so a recovered run can be matched to the save that dispatched it. The leading
#: underscore keeps it out of the executor's dispatch meta.
REVISION_META_KEY = "_pitr_revision"


class PitrApplyStatus(StrEnum):
    """Represent how far the latest save of a PITR setting got on the cluster.

    :cvar APPLYING: The apply run is queued or running.
    :cvar APPLIED: The apply run finished and PBM accepted the setting.
    :cvar FAILED: The apply could not be dispatched, or its run did not succeed.
    :cvar UNKNOWN: The apply run's outcome could not be read from the Tasks API.
    """

    APPLYING = "applying"
    APPLIED = "applied"
    FAILED = "failed"
    UNKNOWN = "unknown"


class PitrSettingWrite(BaseModel):
    """Represent the request body saving a cluster scope's PITR setting.

    :param hostname: The executor host the apply runs on (it needs ``pbm``). The apply
        changes the cluster that host's MongoDB URI connects to.
    :param enabled: Whether PBM oplog slicing (PITR) is on.
    :param oplog_span_min: The PITR oplog chunk span in minutes; omit to keep
        PBM's current value.
    :param compression: The PITR chunk compression algorithm.
    :param credentials_path: Optional MongoDB URI credentials path on the host;
        defaults to ``$HOME/.mongodb_uri`` like the backup tasks.
    :param scope_kind: The scope kind the client edited. When given with
        ``scope_value``, the save is refused with 409 if the service now belongs to
        another scope, so an editor left open never writes into the wrong cluster.
    :param scope_value: The scope value the client edited.
    """

    model_config = ConfigDict(extra="forbid")

    hostname: NonEmptyStr
    enabled: bool
    oplog_span_min: int | None = Field(default=None, ge=1)
    compression: CompressionAlgorithm = CompressionAlgorithm.S2
    credentials_path: NonEmptyStr | EmptyStrToNone = None
    scope_kind: PitrScopeKind | None = None
    scope_value: NonEmptyStr | None = None


class PitrScopeService(BaseModel):
    """Represent one MongoDB inventory service sharing a PITR scope.

    :param id: The inventory service id.
    :param name: The inventory service name.
    :param node_name: The name of the node the service runs on, if known.
    :param node_address: The address of the node the service runs on, if known.
    """

    id: int
    name: str
    node_name: str | None = None
    node_address: str | None = None


class PitrSettingResponse(BaseModel):
    """Represent a stored PITR setting and the outcome of its latest apply.

    :param enabled: Whether PITR is on in the stored setting.
    :param oplog_span_min: The stored oplog span in minutes, if set.
    :param compression: The stored PITR compression algorithm.
    :param service_id: The inventory service the setting was last saved from.
    :param hostname: The executor host the apply runs on.
    :param credentials_path: The credentials path the apply uses, if set.
    :param saved_at: When the setting was last saved.
    :param apply_status: How far the latest apply got.
    :param apply_task_name: The per-scope apply task's name.
    :param apply_task_history_id: The task-history id of the latest apply run.
    :param apply_detail: Why the apply failed or could not be read, if it did.
    """

    enabled: bool
    oplog_span_min: int | None = None
    compression: str
    service_id: int
    hostname: str
    credentials_path: str | None = None
    saved_at: UTCDatetime
    apply_status: PitrApplyStatus
    apply_task_name: str
    apply_task_history_id: int | None = None
    apply_detail: str | None = None


class PitrScopeResponse(BaseModel):
    """Represent one cluster scope with its member services and PITR setting.

    :param scope_kind: ``cluster`` when keyed on an inventory ``cluster`` value,
        ``service`` when keyed on a service with no ``cluster`` value.
    :param scope_value: The cluster name, or the service id as text.
    :param label: A display name: the cluster name, or the service's name.
    :param services: Every MongoDB inventory service that shares this setting.
    :param setting: The stored setting, or ``None`` when none was ever saved, in
        which case PMM Extensions leaves the cluster's PITR state alone.
    """

    scope_kind: PitrScopeKind
    scope_value: str
    label: str
    services: list[PitrScopeService]
    setting: PitrSettingResponse | None = None


class PitrScopeListResponse(BaseModel):
    """Represent every MongoDB PITR scope known from the inventory.

    :param items: The scopes, sorted by label.
    """

    items: list[PitrScopeResponse]


class MongoPitrSettingManager(BaseSQLModelManager):
    """Manage :class:`MongoPitrSetting` rows.

    :cvar Model: The SQLModel class this manager is responsible for.
    """

    Model = MongoPitrSetting


def scope_for_service(service: Mapping[str, Any]) -> tuple[PitrScopeKind, str]:
    """Return the PITR scope a MongoDB inventory service belongs to.

    :param service: The inventory service payload.
    :return: ``(CLUSTER, cluster)`` when the service carries a non-blank
        ``cluster`` value, otherwise ``(SERVICE, str(service_id))``.
    """
    cluster = service.get("cluster")
    if isinstance(cluster, str) and cluster.strip():
        return PitrScopeKind.CLUSTER, cluster.strip()
    return PitrScopeKind.SERVICE, str(service["id"])


def apply_task_name(scope_kind: PitrScopeKind, scope_value: str) -> str:
    """Return the per-scope PITR apply task name.

    The scope value is hashed because a cluster label may hold characters a task
    name (a single URL path segment) cannot.

    :param scope_kind: The scope kind.
    :param scope_value: The scope value.
    :return: A stable, path-safe task name.
    """
    digest = hashlib.sha256(f"{scope_kind.value}:{scope_value}".encode()).hexdigest()
    return f"{_APPLY_TASK_PREFIX}-{scope_kind.value}-{digest[:_SCOPE_DIGEST_LENGTH]}"


def build_pitr_apply_task(
    setting: MongoPitrSetting, service_name: str | None
) -> TaskWrite:
    """Build the ``run-python`` task that applies a stored PITR setting.

    The task's meta is tagged with the setting's revision (``_pitr_revision``), so
    every run it starts records which save dispatched it. Its config carries
    ``apply_before``, the Unix time past which the payload refuses to write.

    :param setting: The stored setting, at the revision this save claimed.
    :param service_name: The inventory name of the service the setting was saved
        from, stamped as ``_service_name`` when known.
    :return: The apply task envelope.
    """
    # Validated by alias: the model's fields only accept their PBM key names.
    pitr = BackupConfigPITR.model_validate(
        {
            "enabled": setting.enabled,
            "oplogSpanMin": setting.oplog_span_min,
            "compression": setting.compression,
        }
    ).model_dump(by_alias=True, exclude_none=True, mode="json")
    config: dict[str, Any] = {
        "pitr": pitr,
        "apply_before": int(_apply_deadline(setting).timestamp()),
    }
    if setting.credentials_path:
        config["credentials_path"] = setting.credentials_path
    task = build_run_python_task(
        name=apply_task_name(setting.scope_kind, setting.scope_value),
        owner=OWNER,
        target=setting.hostname,
        config=yaml.dump(config, default_flow_style=False, allow_unicode=True),
        requirements=_APPLY_REQUIREMENTS,
        payload=payload_uri(__file__, "pbm_pitr_payload"),
        service_name=service_name,
        extra_data={"backup_type": PITR_APPLY_TASK_TYPE},
    )
    task.data["meta"][REVISION_META_KEY] = setting.revision
    return task


def _saved_at(setting: MongoPitrSetting) -> datetime:
    """Return when the setting was last saved, as an aware UTC datetime."""
    return make_datetime_utc(setting.updated_at or setting.created_at)


def _apply_deadline(setting: MongoPitrSetting) -> datetime:
    """Return the time past which the setting's apply payload refuses to write."""
    return _saved_at(setting) + _APPLY_WINDOW


def _apply_may_still_write(setting: MongoPitrSetting) -> bool:
    """Return whether an apply run of the latest save could still write to PBM."""
    return utc_now() < _apply_deadline(setting) + _CLOCK_SKEW_MARGIN


async def list_mongodb_services(inventory_api: InventoryAPI) -> list[dict[str, Any]]:
    """Return every MongoDB service in the inventory.

    :param inventory_api: The Inventory API client.
    :return: The raw inventory service payloads.
    """

    async def _fetch_page(pagination: Pagination) -> Any:
        return await inventory_api.get(
            "/services/",
            params={
                "service_type": ServiceTypeEnum.MONGODB.value,
                "offset": pagination.offset,
                "limit": pagination.limit,
            },
        )

    return [
        service
        for service in await fetch_all_dict_items(_fetch_page)
        if isinstance(service, dict) and service.get("id") is not None
    ]


async def get_mongodb_service(
    inventory_api: InventoryAPI, service_id: int
) -> dict[str, Any]:
    """Return one MongoDB inventory service, or raise when it is not one.

    :param inventory_api: The Inventory API client.
    :param service_id: The inventory service id.
    :return: The raw inventory service payload.
    :raises HTTPNotFoundException: When no such service exists.
    :raises HTTPUnprocessableEntityException: When the service is not MongoDB.
    """
    service = as_json_object(await inventory_api.get(f"/services/{service_id}"))
    if service.get("type") != ServiceTypeEnum.MONGODB.value:
        raise HTTPUnprocessableEntityException(
            detail=f"Service {service_id} is not a MongoDB service."
        )
    return service


def _scope_service(service: Mapping[str, Any]) -> PitrScopeService:
    """Project an inventory service payload onto :class:`PitrScopeService`."""
    raw_node = service.get("node")
    node: Mapping[str, Any] = raw_node if isinstance(raw_node, dict) else {}
    return PitrScopeService(
        id=service["id"],
        name=str(service.get("name") or service["id"]),
        node_name=node.get("name"),
        node_address=node.get("address"),
    )


def group_services_by_scope(
    services: Iterable[Mapping[str, Any]],
) -> dict[tuple[PitrScopeKind, str], list[PitrScopeService]]:
    """Group MongoDB inventory services by the PITR scope they share.

    :param services: The raw inventory service payloads.
    :return: The member services of each scope, each list sorted by name.
    """
    groups: dict[tuple[PitrScopeKind, str], list[PitrScopeService]] = {}
    for service in services:
        groups.setdefault(scope_for_service(service), []).append(
            _scope_service(service)
        )
    for members in groups.values():
        members.sort(key=lambda member: (member.name, member.id))
    return groups


def _run_status(run: Mapping[str, Any]) -> TaskHistoryStatusEnum | None:
    """Return a run's task-history status, or ``None`` when it is not recognized."""
    try:
        return TaskHistoryStatusEnum(run.get("status"))
    except ValueError:
        return None


def _has_ended(status: TaskHistoryStatusEnum | None) -> bool:
    """Return whether a run's status proves its payload is no longer running.

    An interrupted run (``lost``, ``stale``, ``stopped``) does not: Tasks stopped
    tracking it, but withdrawing its Nomad job is best-effort, so it may still start
    or finish. Neither does a status that is not recognized.
    """
    return (
        status is not None
        and status.is_terminal()
        and status not in TaskHistoryStatusEnum.interrupted_statuses()
    )


def _revision_tag(run: Mapping[str, Any]) -> Any:
    """Return the ``_pitr_revision`` tag of an apply run, or ``None`` if untagged."""
    request = run.get("execution_request")
    meta = request.get("meta") if isinstance(request, dict) else None
    return meta.get(REVISION_META_KEY) if isinstance(meta, dict) else None


def _is_revision(tag: Any, revision: int) -> bool:
    """Return whether a run's revision tag names ``revision``."""
    if isinstance(tag, bool):
        return False
    try:
        return int(tag) == revision
    except TypeError, ValueError:
        return False


async def _find_apply_run(
    setting: MongoPitrSetting, tasks_api: TaskAPI
) -> Mapping[str, Any] | None:
    """Return the scope's apply run started by the latest save, if one exists.

    Recovers the run when the save could not confirm it: ``/execute`` may have
    accepted it even though its response was lost. The newest run is matched by
    the revision it is tagged with (``_pitr_revision``), since timestamps alone
    cannot tell apart two saves made in the same second. A run without the tag
    (recorded before runs were tagged) falls back to being matched when it was
    created at or after the save.

    :param setting: The stored setting.
    :param tasks_api: The Tasks API client.
    :return: The newest apply run if it belongs to the setting's revision, else
        ``None``.
    """
    saved_at = _saved_at(setting)
    try:
        response = as_json_object(
            await tasks_api.get(
                task_path(
                    apply_task_name(setting.scope_kind, setting.scope_value),
                    "/history/",
                ),
                params={"limit": 1},
            )
        )
    except HTTPNotFoundException:
        # The apply task itself does not exist yet: nothing has run.
        return None
    items = response.get("items") or []
    latest = items[0] if items and isinstance(items[0], dict) else None
    if latest is None:
        return None
    tag = _revision_tag(latest)
    if tag is not None:
        return latest if _is_revision(tag, setting.revision) else None
    created_raw = latest.get("created_at")
    try:
        created_at = UTC_DATETIME_ADAPTER.validate_python(created_raw)
    except ValueError:
        return None
    return latest if created_at >= saved_at else None


#: ``(status, detail, may_still_run)`` of a scope's latest apply.
_ApplyState = tuple[PitrApplyStatus, str | None, bool]

_NO_RUN_DETAIL = "The setting was saved but no apply run was recorded; save it again."
_RUN_GONE_DETAIL = "The apply run no longer exists in the task history."
_UNRECOGNIZED_STATUS_DETAIL = "The apply run reports a status that is not recognized."


def _state_from_run(
    setting: MongoPitrSetting, history: Mapping[str, Any]
) -> _ApplyState:
    """Return the apply state of a task-history run of the latest save."""
    status = _run_status(history)
    if status is TaskHistoryStatusEnum.SUCCESS:
        return PitrApplyStatus.APPLIED, None, False
    if status is not None and status.is_active():
        return PitrApplyStatus.APPLYING, None, True
    may_still_run = not _has_ended(status) and _apply_may_still_write(setting)
    if status is None:
        return PitrApplyStatus.UNKNOWN, _UNRECOGNIZED_STATUS_DETAIL, may_still_run
    detail = f"The apply run ended {status.value}; see its logs for PBM's error."
    return PitrApplyStatus.FAILED, detail, may_still_run


async def _state_of_unrecorded_run(
    setting: MongoPitrSetting, tasks_api: TaskAPI
) -> _ApplyState:
    """Return the apply state of a save that recorded no run id (yet)."""
    run = await _find_apply_run(setting, tasks_api)
    if run is not None:
        return _state_from_run(setting, run)
    if _apply_may_still_write(setting):
        return PitrApplyStatus.APPLYING, "Starting the apply run.", True
    return PitrApplyStatus.FAILED, _NO_RUN_DETAIL, False


async def _resolve_apply(setting: MongoPitrSetting, tasks_api: TaskAPI) -> _ApplyState:
    """Work out the latest apply's status, detail, and whether it may still run.

    :param setting: The stored setting.
    :param tasks_api: The Tasks API client used to read the apply run.
    :return: ``(status, detail, may_still_run)``. ``may_still_run`` is true while
        the run is queued or running and while its state cannot be read. It is also
        true, until the apply's deadline has passed, while no run was found for the
        save and when the run ended without proof that its payload stopped. A new
        save must wait in all of these cases.
    """
    if setting.apply_error:
        return PitrApplyStatus.FAILED, setting.apply_error, False
    try:
        if setting.apply_task_history_id is None:
            return await _state_of_unrecorded_run(setting, tasks_api)
        history = as_json_object(
            await tasks_api.get(f"/history/{setting.apply_task_history_id}")
        )
    except HTTPNotFoundException:
        return PitrApplyStatus.UNKNOWN, _RUN_GONE_DETAIL, False
    except _TASKS_API_ERRORS as exc:
        logger.warning("Could not read the PITR apply run", exc_info=True)
        return PitrApplyStatus.UNKNOWN, str(exc) or type(exc).__name__, True
    return _state_from_run(setting, history)


async def build_setting_response(
    setting: MongoPitrSetting, tasks_api: TaskAPI
) -> PitrSettingResponse:
    """Render a stored setting with the outcome of its latest apply run.

    :param setting: The stored setting.
    :param tasks_api: The Tasks API client used to read the apply run.
    :return: The setting response.
    """
    status, detail, _ = await _resolve_apply(setting, tasks_api)
    return PitrSettingResponse(
        enabled=setting.enabled,
        oplog_span_min=setting.oplog_span_min,
        compression=setting.compression,
        service_id=setting.service_id,
        hostname=setting.hostname,
        credentials_path=setting.credentials_path,
        saved_at=setting.updated_at or setting.created_at,
        apply_status=status,
        apply_task_name=apply_task_name(setting.scope_kind, setting.scope_value),
        apply_task_history_id=setting.apply_task_history_id,
        apply_detail=detail,
    )


def _scope_label(
    scope_kind: PitrScopeKind, scope_value: str, services: list[PitrScopeService]
) -> str:
    """Return the display label of a scope."""
    if scope_kind is PitrScopeKind.CLUSTER or not services:
        return scope_value
    return services[0].name


async def build_scope_response(
    scope: tuple[PitrScopeKind, str],
    services: list[PitrScopeService],
    setting: MongoPitrSetting | None,
    tasks_api: TaskAPI,
) -> PitrScopeResponse:
    """Render one scope with its member services and stored setting.

    :param scope: The ``(scope_kind, scope_value)`` key.
    :param services: The scope's member services.
    :param setting: The scope's stored setting, if any.
    :param tasks_api: The Tasks API client used to read the apply run.
    :return: The scope response.
    """
    scope_kind, scope_value = scope
    return PitrScopeResponse(
        scope_kind=scope_kind,
        scope_value=scope_value,
        label=_scope_label(scope_kind, scope_value, services),
        services=services,
        setting=(
            await build_setting_response(setting, tasks_api)
            if setting is not None
            else None
        ),
    )


async def list_pitr_scopes(
    session: AsyncSession, inventory_api: InventoryAPI, tasks_api: TaskAPI
) -> PitrScopeListResponse:
    """List every PITR scope of the MongoDB inventory with its stored setting.

    A stored setting whose scope no longer has any inventory service is left out:
    it is only ever applied by a save, which needs a service.

    :param session: The PMM Extensions database session.
    :param inventory_api: The Inventory API client.
    :param tasks_api: The Tasks API client.
    :return: The scopes, sorted by label.
    """
    groups = group_services_by_scope(await list_mongodb_services(inventory_api))
    settings = {
        (row.scope_kind, row.scope_value): row
        for row in await MongoPitrSettingManager.list(session)
    }
    items = await asyncio.gather(
        *(
            build_scope_response(scope, members, settings.get(scope), tasks_api)
            for scope, members in groups.items()
        )
    )
    return PitrScopeListResponse(
        items=sorted(items, key=lambda item: (item.label, item.scope_value))
    )


async def get_service_pitr_scope(
    service_id: int,
    session: AsyncSession,
    inventory_api: InventoryAPI,
    tasks_api: TaskAPI,
) -> PitrScopeResponse:
    """Return the PITR scope, members and setting of one MongoDB service.

    :param service_id: The inventory service id.
    :param session: The PMM Extensions database session.
    :param inventory_api: The Inventory API client.
    :param tasks_api: The Tasks API client.
    :return: The service's scope.
    """
    service = await get_mongodb_service(inventory_api, service_id)
    scope = scope_for_service(service)
    members = group_services_by_scope(await list_mongodb_services(inventory_api)).get(
        scope
    ) or [_scope_service(service)]
    setting = await MongoPitrSettingManager.first(
        session, scope_kind=scope[0], scope_value=scope[1]
    )
    return await build_scope_response(scope, members, setting, tasks_api)


class _ApplyNotStartedError(Exception):
    """Raised when the Tasks API confirmed the apply run was not started."""


async def _dispatch_apply(tasks_api: TaskAPI, task: TaskWrite) -> int | None:
    """Create or update the apply task, run it, and return the run's history id.

    :param tasks_api: The Tasks API client.
    :param task: The apply task envelope.
    :return: The created task-history id, or ``None`` when the Tasks API returned none.
    :raises _ApplyNotStartedError: When the task could not be stored, or ``/execute``
        refused the run with a client error. Any other failure of ``/execute``
        propagates as is: the run may have been accepted.
    """
    path = task_path(task.name)
    payload = task.model_dump()
    try:
        try:
            await tasks_api.get(path)
        except HTTPNotFoundException:
            await tasks_api.post("/", json=payload)
        else:
            await tasks_api.put(path, json=payload)
    except _TASKS_API_ERRORS as exc:
        raise _ApplyNotStartedError(exc) from exc
    try:
        created = await tasks_api.post(f"/execute{path}", json={})
    except HTTPException as exc:
        if exc.status_code < HTTPStatus.INTERNAL_SERVER_ERROR:
            raise _ApplyNotStartedError(exc) from exc
        raise
    return created.get("id") if isinstance(created, dict) else None


_APPLY_IN_FLIGHT_MESSAGE = (
    "A PITR apply for this cluster is still running. Wait for it to finish, then "
    "save again."
)
_APPLY_UNCONFIRMED_MESSAGE = (
    "Could not confirm that the previous PITR apply for this cluster has finished. "
    "Try again shortly."
)
_SCOPE_MOVED_MESSAGE = (
    "This service now belongs to a different cluster than the one you edited. "
    "Reload the PITR settings and save again."
)
_CONCURRENT_SAVE_MESSAGE = (
    "The PITR setting for this cluster was changed by another save. Reload it and "
    "save again."
)


async def _has_unfinished_rerun(setting: MongoPitrSetting, tasks_api: TaskAPI) -> bool:
    """Return whether any recent run of the scope's apply task may still write.

    The apply task is an ordinary task, so the generic Tasks API can execute it again
    without the setting recording that run. Only a run started inside the apply window
    matters: the payload refuses to write past it.

    :param setting: The stored setting.
    :param tasks_api: The Tasks API client.
    :return: Whether a run of the setting's revision has not provably ended.
    """
    if not _apply_may_still_write(setting):
        return False
    try:
        response = as_json_object(
            await tasks_api.get(
                task_path(
                    apply_task_name(setting.scope_kind, setting.scope_value),
                    "/history/",
                )
            )
        )
    except HTTPNotFoundException:
        return False
    return any(
        _is_revision(_revision_tag(run), setting.revision)
        and not _has_ended(_run_status(run))
        for run in response.get("items") or []
        if isinstance(run, dict)
    )


async def _reject_if_apply_in_flight(
    setting: MongoPitrSetting, tasks_api: TaskAPI
) -> None:
    """Refuse a save while an apply of the scope may still be running.

    Two applies of one scope must never run at once: both run the same apply task,
    so whichever finished last would decide the cluster's state regardless of
    which save the UI shows. A run whose state cannot be read counts as running, and
    so does a run of the apply task that was started outside a save.

    :param setting: The stored setting.
    :param tasks_api: The Tasks API client used to read the apply runs.
    :raises HTTPConflictException: When an apply is queued or running, a save is still
        starting it, or it cannot be confirmed to have ended.
    """
    status, _, may_still_run = await _resolve_apply(setting, tasks_api)
    if may_still_run:
        raise HTTPConflictException(
            _APPLY_IN_FLIGHT_MESSAGE
            if status is PitrApplyStatus.APPLYING
            else _APPLY_UNCONFIRMED_MESSAGE
        )
    try:
        rerun = await _has_unfinished_rerun(setting, tasks_api)
    except _TASKS_API_ERRORS as exc:
        logger.warning("Could not read the PITR apply task's runs", exc_info=True)
        raise HTTPConflictException(_APPLY_UNCONFIRMED_MESSAGE) from exc
    if rerun:
        raise HTTPConflictException(_APPLY_IN_FLIGHT_MESSAGE)


async def _claim_revision(
    session: AsyncSession, setting: MongoPitrSetting, values: Mapping[str, Any]
) -> None:
    """Store ``values`` only if no other save changed the setting since it was read.

    :param session: The PMM Extensions database session.
    :param setting: The setting as read by this save; refreshed on success.
    :param values: The columns this save stores.
    :raises HTTPConflictException: When another save bumped the revision first.
    """
    read_revision = setting.revision
    result = await MongoPitrSettingManager.update_where(
        session,
        {**values, "revision": read_revision + 1},
        col(MongoPitrSetting.id) == setting.id,
        col(MongoPitrSetting.revision) == read_revision,
    )
    if getattr(result, "rowcount", 0) != 1:
        raise HTTPConflictException(_CONCURRENT_SAVE_MESSAGE)
    await session.refresh(setting)


async def save_service_pitr_setting(
    service_id: int,
    body: PitrSettingWrite,
    session: AsyncSession,
    inventory_api: InventoryAPI,
    tasks_api: TaskAPI,
) -> PitrScopeResponse:
    """Store a scope's PITR setting from one of its services, then apply it.

    The setting is stored first, so a failed apply still leaves the requested
    value on record -- reported as ``failed``, never as applied. Saves of one
    scope are serialized: a save is refused while the previous apply is still in
    flight, and the stored revision is claimed with a conditional update, so of
    two concurrent saves one gets a 409 rather than both applying.

    :param service_id: The inventory service the setting is saved from.
    :param body: The setting to store.
    :param session: The PMM Extensions database session.
    :param inventory_api: The Inventory API client.
    :param tasks_api: The Tasks API client.
    :return: The service's scope with the stored setting and its apply status.
    """
    service = await get_mongodb_service(inventory_api, service_id)
    scope_kind, scope_value = scope_for_service(service)
    if body.scope_kind is not None and (body.scope_kind, body.scope_value) != (
        scope_kind,
        scope_value,
    ):
        raise HTTPConflictException(_SCOPE_MOVED_MESSAGE)
    setting = await MongoPitrSettingManager.first(
        session, scope_kind=scope_kind, scope_value=scope_value
    )
    values: dict[str, Any] = {
        "enabled": body.enabled,
        "oplog_span_min": body.oplog_span_min,
        "compression": PitrCompression(body.compression.value),
        "service_id": service_id,
        "hostname": body.hostname,
        "credentials_path": body.credentials_path,
        "apply_task_history_id": None,
        "apply_error": None,
    }
    if setting is not None:
        await _reject_if_apply_in_flight(setting, tasks_api)
    # Set explicitly: a server-side ``onupdate`` value would be expired after the
    # commit and lazily reloaded outside the async context on read. Taken after the
    # check above, which may be slow, because the apply window is counted from it.
    values["updated_at"] = utc_now()
    if setting is None:
        # A concurrent first save of the same scope loses on the unique constraint.
        setting = await MongoPitrSettingManager.save(
            session,
            MongoPitrSetting(
                id=None,
                scope_kind=scope_kind,
                scope_value=scope_value,
                revision=1,
                **values,
            ),
        )
    else:
        await _claim_revision(session, setting, values)

    revision = setting.revision
    saved_at = setting.updated_at
    outcome: dict[str, Any] = {}
    try:
        async with asyncio.timeout(_DISPATCH_TIMEOUT_SECONDS):
            run_id = await _dispatch_apply(
                tasks_api, build_pitr_apply_task(setting, service.get("name"))
            )
        if run_id is not None:
            outcome = {"apply_task_history_id": run_id}
    except _ApplyNotStartedError as exc:
        cause = exc.__cause__ or exc
        logger.warning(
            "Could not start the PITR apply for %s %s",
            scope_kind.value,
            scope_value,
            exc_info=True,
        )
        detail = getattr(cause, "detail", None) or str(cause) or type(cause).__name__
        outcome = {"apply_error": f"The apply could not be started: {detail}"}
    except (*_TASKS_API_ERRORS, TimeoutError):
        # ``/execute`` may have accepted the run even though its answer was lost.
        # Record nothing: the scope stays "starting" (and blocks other saves) until
        # the run is found in the task history or its apply window has passed.
        logger.warning(
            "Could not confirm the PITR apply run for %s %s",
            scope_kind.value,
            scope_value,
            exc_info=True,
        )
    if outcome:
        # Record the outcome only on the revision this save claimed, so a slower
        # save can never stamp its run onto a newer save's values. ``updated_at``
        # stays the save time: it bounds the search for an unconfirmed run.
        await MongoPitrSettingManager.update_where(
            session,
            {**outcome, "updated_at": saved_at},
            col(MongoPitrSetting.id) == setting.id,
            col(MongoPitrSetting.revision) == revision,
        )
    await session.refresh(setting)
    return await get_service_pitr_scope(service_id, session, inventory_api, tasks_api)
