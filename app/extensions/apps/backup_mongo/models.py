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

"""Define the MongoDB Backups app's self-contained cluster-level PITR table.

This module is intentionally **self-contained**: it imports only from
``app.core``, ``sqlalchemy`` and ``sqlmodel``. The extensions Alembic discovery
loads a plugin's ``models.py`` *by path* to register its tables, so importing the
form DSL, the inventory or the tasks models here would re-enter the app package
mid-initialisation and bleed foreign tables into the extensions autogenerate
comparison. The backup form, request and PBM config models live in
:mod:`app.extensions.apps.backup_mongo.forms` for that reason.
"""

from enum import StrEnum

from sqlalchemy import Column, UniqueConstraint
from sqlalchemy import Enum as EnumField
from sqlmodel import Field as SQLField

from app.core.db.models import BaseSQLModel
from app.core.utils.fields import EnumFieldMixin


class PitrScopeKind(EnumFieldMixin, StrEnum):
    """Represent what a cluster-level PITR setting is keyed on.

    MongoDB inventory services sharing one ``cluster`` value share one setting
    (``CLUSTER``); a service with no ``cluster`` value is its own scope
    (``SERVICE``, keyed on the service id).
    """

    CLUSTER = "cluster"
    SERVICE = "service"


class PitrCompression(EnumFieldMixin, StrEnum):
    """Represent the PITR chunk compression algorithms PBM accepts.

    Mirrors the backup form's ``CompressionAlgorithm``, kept here so this module
    stays self-contained.
    """

    GZIP = "gzip"
    SNAPPY = "snappy"
    LZ4 = "lz4"
    S2 = "s2"
    PGZIP = "pgzip"
    ZSTD = "zstd"


class MongoPitrSetting(BaseSQLModel, table=True):
    """Persist the cluster-level PBM point-in-time recovery setting of one scope.

    The only PITR configuration PMM Extensions keeps: backup runs carry the
    cluster's live ``pitr`` section through unchanged, and only a save of this
    setting applies ``pitr.*`` to PBM. A scope with no row is never touched.

    :param scope_kind: Whether :attr:`scope_value` is a cluster name or a service id.
    :param scope_value: The inventory ``cluster`` value, or the service id as text.
    :param enabled: Whether PBM oplog slicing (PITR) is on.
    :param oplog_span_min: The PITR oplog chunk span in minutes; ``None`` leaves
        PBM's value unchanged.
    :param compression: The PITR chunk compression algorithm.
    :param service_id: The inventory service the setting was last saved from.
    :param hostname: The executor host the apply task runs on. Its MongoDB URI, not
        :attr:`service_id`, decides which cluster the apply changes.
    :param credentials_path: Optional MongoDB URI credentials path on the host.
    :param apply_task_history_id: The task-history id of the latest apply run.
    :param apply_error: Why the latest apply could not be dispatched, if it could not.
    :param revision: Bumped by every save; a save records its apply outcome only on
        the revision it claimed, so concurrent saves cannot cross their results.
    """

    __tablename__ = "mongo_pitr_setting"
    __table_args__ = (
        UniqueConstraint(
            "scope_kind", "scope_value", name="uq_mongo_pitr_setting_scope"
        ),
    )

    scope_kind: PitrScopeKind = SQLField(
        sa_column=Column(
            EnumField(PitrScopeKind, native_enum=False, create_constraint=True),
            nullable=False,
        ),
    )
    scope_value: str = SQLField(nullable=False)
    enabled: bool = SQLField(nullable=False)
    oplog_span_min: int | None = None
    compression: PitrCompression = SQLField(
        sa_column=Column(
            EnumField(PitrCompression, native_enum=False, create_constraint=True),
            nullable=False,
        ),
    )
    service_id: int = SQLField(nullable=False)
    hostname: str = SQLField(nullable=False)
    credentials_path: str | None = None
    apply_task_history_id: int | None = None
    apply_error: str | None = None
    revision: int = SQLField(default=1, nullable=False)
