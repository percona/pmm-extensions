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

"""Define tests for the app.core.alerts.config module."""

import pytest
from pydantic import ValidationError

from app.core.alerts.config import (
    alert_service,
    alert_settings,
    AlertProviderEnum,
    AlertSettings,
)
from app.core.alerts.models import Alert, AlertSeverity, BaseAlertProvider
from app.core.alerts.providers.pagerduty import PagerDutyEventsAlertProvider

_SENT_ALERTS: list[Alert] = []
_RESOLVED_KEYS: list[str] = []


class _CapturingProvider(BaseAlertProvider):
    """A provider that records the alerts and dedup keys it receives."""

    async def send_alert(self, alert: Alert) -> None:
        _SENT_ALERTS.append(alert)

    async def resolve_alert(self, dedup_key: str) -> None:
        _RESOLVED_KEYS.append(dedup_key)


@pytest.fixture
def captured() -> tuple[list[Alert], list[str]]:
    """Reset and expose the capturing-provider record lists."""
    _SENT_ALERTS.clear()
    _RESOLVED_KEYS.clear()
    return _SENT_ALERTS, _RESOLVED_KEYS


def make_provider_entry(name: str, **kwargs):
    """Define helper to build a provider config dict."""
    entry = {"PROVIDER": name}
    entry.update(kwargs)
    return entry


def test_set_alerts_providers_success(tmp_path):
    """Test that valid provider configs produce provider instances."""
    raw = [
        make_provider_entry("pagerduty", routing_key="abc123"),
    ]
    settings = AlertSettings(PROVIDERS=raw, SOURCE_PREFIX="X-", SOURCE_SUFFIX="-Y")
    provs = settings.PROVIDERS
    assert isinstance(provs, set)
    assert len(provs) == 1
    p = next(iter(provs))
    assert isinstance(p, PagerDutyEventsAlertProvider)
    assert p.routing_key.get_secret_value() == "abc123"
    assert settings.SOURCE_PREFIX == "X-"
    assert settings.SOURCE_SUFFIX == "-Y"


def test_set_alerts_providers_missing_provider_key():
    """Ensure missing PROVIDER key raises ValueError."""
    with pytest.raises(ValueError, match="Ensure 'PROVIDER' is set"):
        AlertSettings(PROVIDERS=[{"routing_key": "no-name"}])


def test_set_alerts_providers_invalid_provider_name():
    """Ensure invalid provider names raise ValueError listing options."""
    with pytest.raises(ValueError, match="Invalid alert provider: nope") as exc:
        AlertSettings(PROVIDERS=[make_provider_entry("nope", routing_key="x")])
    for name in AlertProviderEnum.__members__:
        assert name in str(exc.value)


def test_set_alerts_providers_invalid_provider_configuration():
    """Ensure invalid provider configuration raises ValueError."""
    with pytest.raises(ValueError, match="Invalid configuration"):
        AlertSettings(PROVIDERS=[make_provider_entry("pagerduty")])


def test_set_alerts_providers_invalid_configuration_withholds_the_values():
    """Assert the message a settings-override 422 relays names no submitted value."""
    canary = "canary-not-a-string"

    with pytest.raises(ValidationError) as exc_info:
        AlertSettings(
            PROVIDERS=[
                make_provider_entry(
                    "pagerduty", routing_key="abc123", api_endpoint=[canary]
                )
            ]
        )

    messages = [error["msg"] for error in exc_info.value.errors(include_input=False)]
    assert any("Invalid configuration" in message for message in messages)
    assert not any(canary in message for message in messages)


@pytest.mark.asyncio
async def test_live_alert_service_reads_overridden_providers_and_affixes(
    captured: tuple[list[Alert], list[str]],
) -> None:
    """``alert_service.trigger`` reads providers and source affixes per emit."""
    sent, _resolved = captured
    alert_settings._set_snapshot(
        {
            "PROVIDERS": {_CapturingProvider()},
            "SOURCE_PREFIX": "PRE-",
            "SOURCE_SUFFIX": "-SUF",
        }
    )
    await alert_service.trigger(
        Alert(summary="disk full", source="node-1", severity=AlertSeverity.CRITICAL)
    )
    assert len(sent) == 1
    assert sent[0].source == "PRE-node-1-SUF"


@pytest.mark.asyncio
async def test_live_alert_service_resolve_reads_overridden_providers(
    captured: tuple[list[Alert], list[str]],
) -> None:
    """``alert_service.resolve`` routes through the override-configured providers."""
    _sent, resolved = captured
    alert_settings._set_snapshot({"PROVIDERS": {_CapturingProvider()}})
    await alert_service.resolve("dedup-123")
    assert resolved == ["dedup-123"]
