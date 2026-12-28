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

"""Define the model factories for the MongoDB Backups app's tests."""

from polyfactory import Use
from polyfactory.factories.pydantic_factory import ModelFactory
from polyfactory.factories.sqlalchemy_factory import SQLAlchemyFactory
from polyfactory.field_meta import FieldMeta, Null
from pydantic import BaseModel

from app.core.utils.date_time import utc_now
from app.extensions.apps.backup_mongo.forms import (
    BackupTaskWrite,
    CompressionAlgorithm,
    StorageType,
)
from app.extensions.apps.backup_mongo.models import (
    MongoPitrSetting,
    PitrCompression,
    PitrScopeKind,
)
from app.extensions.apps.backup_mongo.pitr import PitrSettingWrite


class _DefaultsFactory[ModelT: BaseModel](ModelFactory[ModelT]):
    """Define a base factory that keeps the default of every field it does not pin.

    ``__use_defaults__`` alone would also ignore a pinned value of such a field.
    """

    __is_base_factory__ = True

    @classmethod
    def should_use_default_value(cls, field_meta: FieldMeta) -> bool:
        """Return whether ``field_meta`` has a default and no pinned value.

        :param field_meta: The field about to be generated.
        :return: Whether to leave the field to its default.
        """
        return field_meta.default is not Null and not hasattr(cls, field_meta.name)


class BackupTaskWriteFactory(_DefaultsFactory[BackupTaskWrite]):
    """Define factory for BackupTaskWrite instances.

    Pinned to a filesystem backup, since the storage validators refuse a random mix
    of storage fields.
    """

    task_name = "mongo-backup"
    hostname = "mongo-host"
    service_id = 1
    storage_type = StorageType.FILESYSTEM.value
    storage_filesystem_path = "/var/backups/mongo"


class PitrSettingWriteFactory(_DefaultsFactory[PitrSettingWrite]):
    """Define factory for PitrSettingWrite instances.

    ``scope_kind`` and ``scope_value`` stay unset, since a random scope is refused.
    """

    hostname = "rs0-a-node"
    enabled = True
    oplog_span_min = 10
    compression = CompressionAlgorithm.S2


class MongoPitrSettingFactory(SQLAlchemyFactory[MongoPitrSetting]):
    """Define factory for MongoPitrSetting instances, pinned to a just-saved setting."""

    id = None
    scope_kind = PitrScopeKind.CLUSTER
    scope_value = "prod-rs0"
    enabled = True
    oplog_span_min = None
    compression = PitrCompression.S2
    service_id = 1
    hostname = "rs0-a-node"
    credentials_path = None
    apply_task_history_id = None
    apply_error = None
    revision = 1
    created_at = Use(utc_now)
    updated_at = Use(utc_now)
