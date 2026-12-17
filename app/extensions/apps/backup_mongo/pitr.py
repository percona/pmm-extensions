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
from datetime import timedelta
from enum import StrEnum
from typing import Any

import yaml
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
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
from app.core.utils.fields import EmptyStrToNone, NonEmptyStr, UTCDatetime
from app.core.utils.path import payload_uri
from app.extensions.apps.backup_mongo.forms import (
    BackupConfigPITR,
    CompressionAlgorithm,
    OWNER,
)
from app.extensions.apps.backup_mongo.models import MongoPitrSetting, PitrScopeKind
from app.extensions.apps.framework.spec import build_run_python_task
from app.extensions.deps import InventoryAPI, task_path, TaskAPI
from app.inventory.models import ServiceTypeEnum
from app.tasks.models import TaskHistoryStatusEnum, TaskWrite

logger = logging.getLogger(__name__)

#: ``data.backup_type`` of a PITR apply task; keeps it out of the backups list,
#: which only lists ``pbm_config`` parents.
PITR_APPLY_TASK_TYPE = "pbm_pitr"
_APPLY_TASK_PREFIX = "mongodb-pitr"
_APPLY_REQUIREMENTS = "PyYAML"
_SCOPE_DIGEST_LENGTH = 16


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

    :param hostname: The executor host the apply runs on (it needs ``pbm``).
    :param enabled: Whether PBM oplog slicing (PITR) is on.
    :param oplog_span_min: The PITR oplog chunk span in minutes; omit to keep
        PBM's current value.
    :param compression: The PITR chunk compression algorithm.
    :param credentials_path: Optional MongoDB URI credentials path on the host;
        defaults to ``$HOME/.mongodb_uri`` like the backup tasks.
    """

    model_config = ConfigDict(extra="forbid")

    hostname: NonEmptyStr
    enabled: bool
    oplog_span_min: int | None = Field(default=None, ge=1)
    compression: CompressionAlgorithm = CompressionAlgorithm.S2
    credentials_path: NonEmptyStr | EmptyStrToNone = None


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

    :param setting: The stored setting.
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
    config: dict[str, Any] = {"pitr": pitr}
    if setting.credentials_path:
        config["credentials_path"] = setting.credentials_path
    return build_run_python_task(
        name=apply_task_name(setting.scope_kind, setting.scope_value),
        owner=OWNER,
        target=setting.hostname,
        config=yaml.dump(config, default_flow_style=False, allow_unicode=True),
        requirements=_APPLY_REQUIREMENTS,
        payload=payload_uri(__file__, "pbm_pitr_payload"),
        service_name=service_name,
        extra_data={"backup_type": PITR_APPLY_TASK_TYPE},
    )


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


def _status_from_history(history: Mapping[str, Any]) -> PitrApplyStatus:
    """Map an apply run's task-history status onto :class:`PitrApplyStatus`."""
    try:
        status = TaskHistoryStatusEnum(history.get("status"))
    except ValueError:
        return PitrApplyStatus.UNKNOWN
    if status in (TaskHistoryStatusEnum.PENDING, TaskHistoryStatusEnum.RUNNING):
        return PitrApplyStatus.APPLYING
    if status is TaskHistoryStatusEnum.SUCCESS:
        return PitrApplyStatus.APPLIED
    return PitrApplyStatus.FAILED


async def build_setting_response(
    setting: MongoPitrSetting, tasks_api: TaskAPI
) -> PitrSettingResponse:
    """Render a stored setting with the outcome of its latest apply run.

    :param setting: The stored setting.
    :param tasks_api: The Tasks API client used to read the apply run.
    :return: The setting response.
    """
    detail: str | None = None
    if setting.apply_error:
        status, detail = PitrApplyStatus.FAILED, setting.apply_error
    elif setting.apply_task_history_id is None:
        status = PitrApplyStatus.FAILED
        detail = "The setting was saved but no apply run was recorded; save it again."
    else:
        try:
            history = as_json_object(
                await tasks_api.get(f"/history/{setting.apply_task_history_id}")
            )
        except (HTTPException, OSError, ValueError) as exc:
            logger.warning(
                "Could not read PITR apply run %s",
                setting.apply_task_history_id,
                exc_info=True,
            )
            status, detail = PitrApplyStatus.UNKNOWN, str(exc) or None
        else:
            status = _status_from_history(history)
            if status is PitrApplyStatus.FAILED:
                detail = (
                    f"The apply run ended {history.get('status')}; see its logs "
                    "for PBM's error."
                )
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


async def _dispatch_apply(tasks_api: TaskAPI, task: TaskWrite) -> int | None:
    """Create or update the apply task, run it, and return the run's history id.

    :param tasks_api: The Tasks API client.
    :param task: The apply task envelope.
    :return: The created task-history id, or ``None`` when the Tasks API returned none.
    """
    path = task_path(task.name)
    payload = task.model_dump()
    try:
        await tasks_api.get(path)
    except HTTPNotFoundException:
        await tasks_api.post("/", json=payload)
    else:
        await tasks_api.put(path, json=payload)
    created = await tasks_api.post(f"/execute{path}", json={})
    return created.get("id") if isinstance(created, dict) else None


#: How long a save that has not yet recorded its apply run blocks another save.
_DISPATCH_GRACE = timedelta(minutes=2)

_APPLY_IN_FLIGHT_MESSAGE = (
    "A PITR apply for this cluster is still running. Wait for it to finish, then "
    "save again."
)
_CONCURRENT_SAVE_MESSAGE = (
    "The PITR setting for this cluster was changed by another save. Reload it and "
    "save again."
)


async def _reject_if_apply_in_flight(
    setting: MongoPitrSetting, tasks_api: TaskAPI
) -> None:
    """Refuse a save while the scope's previous apply may still be running.

    Two applies of one scope must never run at once: both run the same apply task,
    so whichever finished last would decide the cluster's state regardless of
    which save the UI shows.

    :param setting: The stored setting.
    :param tasks_api: The Tasks API client used to read the apply run.
    :raises HTTPConflictException: When the previous apply is queued or running, or
        a save has not yet recorded its apply run.
    """
    if setting.apply_error:
        return
    if setting.apply_task_history_id is None:
        saved_at = setting.updated_at or setting.created_at
        if utc_now() - saved_at < _DISPATCH_GRACE:
            raise HTTPConflictException(_APPLY_IN_FLIGHT_MESSAGE)
        return
    current = await build_setting_response(setting, tasks_api)
    if current.apply_status is PitrApplyStatus.APPLYING:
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
    setting = await MongoPitrSettingManager.first(
        session, scope_kind=scope_kind, scope_value=scope_value
    )
    values: dict[str, Any] = {
        "enabled": body.enabled,
        "oplog_span_min": body.oplog_span_min,
        "compression": body.compression.value,
        "service_id": service_id,
        "hostname": body.hostname,
        "credentials_path": body.credentials_path,
        "apply_task_history_id": None,
        "apply_error": None,
        # Set explicitly: a server-side ``onupdate`` value would be expired after
        # the commit and lazily reloaded outside the async context on read.
        "updated_at": utc_now(),
    }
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
        await _reject_if_apply_in_flight(setting, tasks_api)
        await _claim_revision(session, setting, values)

    revision = setting.revision
    outcome: dict[str, Any]
    try:
        outcome = {
            "apply_task_history_id": await _dispatch_apply(
                tasks_api, build_pitr_apply_task(setting, service.get("name"))
            )
        }
    except (HTTPException, OSError, ValueError) as exc:
        logger.warning(
            "Could not dispatch the PITR apply for %s %s",
            scope_kind.value,
            scope_value,
            exc_info=True,
        )
        detail = getattr(exc, "detail", None) or str(exc) or type(exc).__name__
        outcome = {"apply_error": f"The apply could not be started: {detail}"}
    # Record the outcome only on the revision this save claimed, so a slower
    # save can never stamp its run onto a newer save's values.
    await MongoPitrSettingManager.update_where(
        session,
        {**outcome, "updated_at": utc_now()},
        col(MongoPitrSetting.id) == setting.id,
        col(MongoPitrSetting.revision) == revision,
    )
    await session.refresh(setting)
    return await get_service_pitr_scope(service_id, session, inventory_api, tasks_api)
