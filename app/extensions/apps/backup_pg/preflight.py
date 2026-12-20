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

"""Report PostgreSQL backup tasks that need an endpoint before upgrading."""

import asyncio
import sys

from app.core.celery.db import get_async_session_maker as beat_sessions
from app.extensions.apps.backup_pg.deps import _parse_first_server_config
from app.extensions.apps.backup_pg.models import OWNER
from app.tasks.crud import TaskManager
from app.tasks.db import get_async_session_maker as task_sessions
from app.tasks.periodic.crud import PeriodicTaskManager
from app.tasks.periodic.utils import resolve_schedule_task_name


async def main() -> int:
    """List affected tasks and schedules without changing either database."""
    affected = set()
    async with task_sessions()() as tasks:
        async for batch in TaskManager.iter_active_batches(tasks, owner=OWNER):
            for task in batch:
                server = _parse_first_server_config(task)
                if not server.get("HOST") or not server.get("PORT"):
                    affected.add(task.name)
                    sys.stdout.write(f"Missing endpoint: {task.name}\n")
    if affected:
        async with beat_sessions()() as beat:
            for schedule in await PeriodicTaskManager.list(beat):
                name = resolve_schedule_task_name(schedule)
                if name in affected:
                    sys.stdout.write(
                        f"{name}: {schedule.name} (enabled={schedule.enabled})\n"
                    )
    return int(bool(affected))


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
