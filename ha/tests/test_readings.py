"""Free space and watched folders (ADR-0237): a sensor per volume and per folder that comes and goes with its entry, the
binary sensor over all of them, and a repair per volume that is low and folder over its limit - with the text for its
code. What was not measured is unknown, never zero and never fine. None of it is an update problem."""

from __future__ import annotations

import json
from pathlib import Path
import string
from typing import Any

from homeassistant.const import STATE_OFF, STATE_ON, STATE_UNAVAILABLE, STATE_UNKNOWN, EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er, issue_registry as ir
import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.vordr import readings as r
from custom_components.vordr.const import DOMAIN
from custom_components.vordr.diagnostics import async_get_config_entry_diagnostics

from .conftest import FakeHub, host_view, wait_until

GIB, MIB = 1 << 30, 1 << 20
BASE = Path(__file__).parents[2] / "custom_components" / "vordr"
LANGS = {f.stem: json.loads(f.read_text(encoding="utf-8")) for f in (BASE / "translations").glob("*.json")}

STORAGE = "binary_sensor.vordr_web_storage"
SYSTEM = "sensor.vordr_web_free_system"
LOGS = "sensor.vordr_web_folder_web_logs"


def volume(ident: str = "system", path: str = "/", **over: Any) -> dict[str, Any]:
    return {"id": ident, "path": path, "state": "ok", "size": 100 * GIB, "free": 40 * GIB, "low": 5 * GIB, **over}


def folder(ident: str = "web-logs", **over: Any) -> dict[str, Any]:
    return {
        "id": ident,
        "name": "Web logs",
        "path": "/var/log/web",
        "max": 1024 * MIB,
        "state": "ok",
        "size": 300 * MIB,
        "count": 12,
        "old_size": 0,
        "old_count": 0,
        "oldest": "2026-10-01T06:00:00Z",
        **over,
    }


def view(volumes: list[dict[str, Any]], folders: list[dict[str, Any]] | None = None, **over: Any) -> dict[str, Any]:
    readings = {"checked_at": "2026-10-29T00:00:00Z", "volumes": volumes, "folders": folders or []}
    return host_view("web", readings=readings, **over)


UNMEASURED = {"state": "unknown", "size": 0, "free": 0, "low": 0}
UNMEASURED_FOLDER = {"state": "unknown", "size": 0, "count": 0, "oldest": None}
OVER = {"state": "over_limit", "size": 2048 * MIB}
OVER_OLD = {**OVER, "older_than_days": 7, "old_size": 1536 * MIB, "old_count": 40}
OVER_RECENT = {**OVER_OLD, "state": "over_limit_recent", "old_size": 10 * MIB, "old_count": 2}


async def setup(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await wait_until(lambda: entry.runtime_data.connected)
    await hass.async_block_till_done()


def repairs(hass: HomeAssistant) -> dict[str, ir.IssueEntry]:
    return {i: e for (d, i), e in ir.async_get(hass).issues.items() if d == DOMAIN and i.startswith("storage_")}


def state(hass: HomeAssistant, entity_id: str) -> str | None:
    s = hass.states.get(entity_id)
    return s.state if s else None


async def test_sensors_per_volume_and_folder(hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry) -> None:
    """A sensor per entry with its size in a unit people read, named after the volume's path and the folder's name; the
    attributes carry the limits and the codes. The host's own volumes and folders are how it is doing in passing:
    diagnostic; the binary sensor over them is what an operator looks at."""
    logs = folder(files="*.log", older_than_days=7, old_size=50 * MIB, old_count=3)
    fake_hub.hosts["web"] = view([volume(), volume("drive-d", "D:\\", free=12 * GIB)], [logs])
    await setup(hass, entry)
    free = hass.states.get(SYSTEM)
    assert float(free.state) == 40 and free.attributes["unit_of_measurement"] == "GiB"
    assert free.attributes["device_class"] == "data_size" and free.attributes["state_class"] == "measurement"
    assert free.attributes["friendly_name"] == "Vördr web Free space /"
    assert {k: free.attributes[k] for k in ("path", "size_gib", "low_gib", "state")} == {
        "path": "/",
        "size_gib": 100,
        "low_gib": 5,
        "state": "ok",
    }
    assert "reason" not in free.attributes
    drive = hass.states.get("sensor.vordr_web_free_drive_d")
    assert float(drive.state) == 12 and drive.attributes["friendly_name"] == "Vördr web Free space D:"
    size = hass.states.get(LOGS)
    assert float(size.state) == 300 and size.attributes["unit_of_measurement"] == "MiB"
    assert size.attributes["friendly_name"] == "Vördr web Folder Web logs"
    assert size.attributes["pattern"] == "*.log" and size.attributes["max_mib"] == 1024
    assert size.attributes["files"] == 12 and size.attributes["older_than_days"] == 7
    assert size.attributes["old_files"] == 3 and size.attributes["old_size_mib"] == 50
    assert size.attributes["oldest"].startswith("2026-09-30") or size.attributes["oldest"].startswith("2026-10-01")
    assert state(hass, STORAGE) == STATE_OFF
    reg = er.async_get(hass)
    assert reg.async_get(SYSTEM).entity_category == reg.async_get(LOGS).entity_category == EntityCategory.DIAGNOSTIC
    assert reg.async_get(STORAGE).entity_category is None
    assert repairs(hass) == {}


async def test_a_host_without_readings_has_none_of_it(
    hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry
) -> None:
    """An agent before this version, or one behind an older hub: no entity that could only say unknown. Neither does a
    value of another form make one, or break the view."""
    fake_hub.hosts["web"] = host_view("web")
    fake_hub.hosts["odd"] = host_view("odd", readings={"volumes": "x", "folders": [None, {"name": "no id"}]})
    fake_hub.hosts["text"] = host_view("text", readings="x")
    await setup(hass, entry)
    made = {e.entity_id for e in er.async_entries_for_config_entry(er.async_get(hass), entry.entry_id)}
    assert [e for e in made if "storage" in e or "_free_" in e or "_folder_" in e] == []
    assert hass.states.get("sensor.vordr_odd_pending_updates").state == "2"
    assert hass.states.get("sensor.vordr_text_pending_updates").state == "2"


async def test_entities_go_with_their_entry(hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry) -> None:
    """agent.yaml no longer names a folder, a drive is gone: so are the entities, also from the registry, and the
    repair. A new entry comes without a restart. While the hub is away they are unavailable, not removed."""
    fake_hub.hosts["web"] = view([volume(), volume("data", "/srv")], [folder(**OVER)])
    await setup(hass, entry)
    reg = er.async_get(hass)
    assert reg.async_get("sensor.vordr_web_free_data") and reg.async_get(LOGS)
    assert set(repairs(hass)) == {"storage_web:folder:web-logs"}
    await fake_hub.push_host(view([volume()], [folder("temp", name="Temp")]))
    await wait_until(lambda: hass.states.get("sensor.vordr_web_folder_temp") is not None)
    await hass.async_block_till_done()
    assert reg.async_get("sensor.vordr_web_free_data") is None and reg.async_get(LOGS) is None
    assert reg.async_get(SYSTEM) is not None and repairs(hass) == {}
    await fake_hub.shut_down()
    await wait_until(lambda: state(hass, SYSTEM) == STATE_UNAVAILABLE)
    assert reg.async_get(SYSTEM) is not None and reg.async_get("sensor.vordr_web_folder_temp") is not None


@pytest.mark.parametrize("reason", r.REASONS)
async def test_not_measured_is_unknown(
    hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry, reason: str
) -> None:
    """Not zero bytes and not fine: the sensors and the binary sensor say unknown, the attributes why. No repair, for
    nothing is known to be full."""
    fake_hub.hosts["web"] = view(
        [volume(), volume("data", "/srv", **UNMEASURED, reason=reason)], [folder(**UNMEASURED_FOLDER, reason=reason)]
    )
    await setup(hass, entry)
    for eid in ("sensor.vordr_web_free_data", LOGS):
        s = hass.states.get(eid)
        assert s.state == STATE_UNKNOWN and s.attributes["reason"] == reason and s.attributes["state"] == "unknown", eid
    assert not {"size_gib", "low_gib"} & set(hass.states.get("sensor.vordr_web_free_data").attributes)
    assert "files" not in hass.states.get(LOGS).attributes and hass.states.get(LOGS).attributes["max_mib"] == 1024
    storage = hass.states.get(STORAGE)
    assert storage.state == STATE_UNKNOWN and storage.attributes["problems"] == []
    assert storage.attributes["unknown"] == [
        {"volume": "data", "state": "unknown", "reason": reason},
        {"folder": "web-logs", "state": "unknown", "reason": reason},
    ]
    assert repairs(hass) == {}


async def test_a_code_of_a_newer_agent_is_not_fine(
    hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry
) -> None:
    fake_hub.hosts["web"] = view([volume(state="growing_fast")])
    await setup(hass, entry)
    storage = hass.states.get(STORAGE)
    assert storage.state == STATE_UNKNOWN
    assert storage.attributes["unknown"] == [{"volume": "system", "state": "growing_fast"}]
    assert float(hass.states.get(SYSTEM).state) == 40  # it was measured
    assert repairs(hass) == {}


async def test_low_volume_is_a_repair_until_it_is_not(
    hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry
) -> None:
    """The binary sensor is on even when something else was not measured. The repair names the volume and the numbers,
    offers no fix, follows the numbers and goes when there is space again. The update problem stays off throughout: a
    full disk holds back no other host."""
    low = volume(state="low", free=512 * MIB)
    fake_hub.hosts["web"] = view([low, volume("data", "/srv", **UNMEASURED, reason="not_mounted")])
    await setup(hass, entry)
    storage = hass.states.get(STORAGE)
    assert storage.state == STATE_ON and storage.attributes["checked_at"] == "2026-10-29T00:00:00Z"
    assert storage.attributes["problems"] == [{"volume": "system", "state": "low"}]
    assert storage.attributes["unknown"] == [{"volume": "data", "state": "unknown", "reason": "not_mounted"}]
    assert hass.states.get("binary_sensor.vordr_web_problem").state == STATE_OFF
    [(issue_id, issue)] = repairs(hass).items()
    assert issue_id == "storage_web:volume:system" and issue.translation_key == "storage_low"
    assert not issue.is_fixable and issue.severity == ir.IssueSeverity.WARNING
    assert issue.translation_placeholders == {
        "node": "web",
        "volume": "/",
        "id": "system",
        "free": "512.0 MiB",
        "size": "100.0 GiB",
        "low": "5.0 GiB",
    }
    await fake_hub.push_host(view([volume(state="low", free=256 * MIB)]))
    await wait_until(lambda: repairs(hass)[issue_id].translation_placeholders["free"] == "256.0 MiB")
    await fake_hub.push_host(view([volume()]))
    await wait_until(lambda: repairs(hass) == {} and state(hass, STORAGE) == STATE_OFF)


@pytest.mark.parametrize(
    ("over", "key"),
    [
        (OVER, "storage_over_limit"),
        (OVER_OLD, "storage_over_limit_old"),
        (OVER_RECENT, "storage_over_limit_recent"),
    ],
)
async def test_folder_over_its_limit_says_what_helps(
    hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry, over: dict[str, Any], key: str
) -> None:
    """Three texts: without an age nothing about old files, with one whether deleting the old files would do."""
    fake_hub.hosts["web"] = view([volume()], [folder(**over)])
    await setup(hass, entry)
    assert state(hass, STORAGE) == STATE_ON
    issue = repairs(hass)["storage_web:folder:web-logs"]
    assert issue.translation_key == key and not issue.is_fixable
    names = issue.translation_placeholders
    assert names["folder"] == "Web logs" and names["path"] == "/var/log/web"
    assert names["size"] == "2.0 GiB" and names["max"] == "1.0 GiB"
    attrs = hass.states.get(LOGS).attributes
    assert attrs["state"] == over["state"] and ("old_files" in attrs) == ("older_than_days" in over)


async def test_a_partial_reading_over_the_limit_says_at_least(
    hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry
) -> None:
    fake_hub.hosts["web"] = view([volume()], [folder(**OVER_OLD, reason="unreadable")])
    await setup(hass, entry)
    names = repairs(hass)["storage_web:folder:web-logs"].translation_placeholders
    assert names["size"] == "≥ 2.0 GiB" and names["old_size"] == "≥ 1.5 GiB" and names["old_count"] == "≥ 40"
    assert names["max"] == "1.0 GiB"
    assert float(hass.states.get(LOGS).state) == 2048 and hass.states.get(LOGS).attributes["reason"] == "unreadable"


def test_text_from_the_host_stays_one_line_of_code() -> None:
    """The repair shows name and path as code: a backtick of the operator's does not end it."""
    host = view([], [folder(name="a`[look](https://example.org)`\nb", path="/srv/`x`", **OVER)])
    names = r.storage_issues("web", host)["folder:web-logs"].placeholders
    assert names["folder"] == "a'[look](https://example.org)' b" and names["path"] == "/srv/'x'"


async def test_a_forgotten_host_takes_its_repairs_along(
    hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry
) -> None:
    """Also one whose name starts another's, and one the hub forgot while this Home Assistant was not connected."""
    low = view([volume(state="low")])
    for node in ("web", "web-2", "web-3"):
        fake_hub.hosts[node] = {**low, "node": node}
    await setup(hass, entry)
    assert len(repairs(hass)) == 3
    await fake_hub.remove_host("web")
    await wait_until(lambda: set(repairs(hass)) == {"storage_web-2:volume:system", "storage_web-3:volume:system"})
    del fake_hub.hosts["web-2"]
    await fake_hub.drop_connections()
    await wait_until(lambda: set(repairs(hass)) == {"storage_web-3:volume:system"})


async def test_a_repair_from_before_a_reload_goes_too(
    hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry
) -> None:
    """The entry is reloaded and the folder is no longer over its limit: the new coordinator does not know the repair of
    the old one, and it goes all the same."""
    fake_hub.hosts["web"] = view([volume()], [folder(**OVER)])
    await setup(hass, entry)
    assert len(repairs(hass)) == 1
    assert await hass.config_entries.async_unload(entry.entry_id)
    fake_hub.hosts["web"] = view([volume()], [folder()])
    assert await hass.config_entries.async_setup(entry.entry_id)
    await wait_until(lambda: entry.runtime_data.connected and repairs(hass) == {})


async def test_diagnostics_name_no_folder(hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry) -> None:
    """ADR-0189: paths, names, patterns and the ids an operator chose stay out of the download; the ids every host has,
    the codes and the numbers stay in."""
    logs = folder("customer-x", name="Customer X", path="/srv/customer-x/logs", files="customer-x-*.log", **OVER)
    fake_hub.hosts["web"] = view([volume(), volume("customer-y", "/mnt/customer-y"), volume("drive-d", "D:\\")], [logs])
    await setup(hass, entry)
    diag = await async_get_config_entry_diagnostics(hass, entry)
    dumped = json.dumps(diag).lower()
    assert "customer" not in dumped and "/srv" not in dumped
    got = diag["hosts"]["host-1"]["readings"]
    assert [v["id"] for v in got["volumes"]] == ["system", "volume-2", "drive-d"]
    assert got["volumes"][0]["free"] == 40 * GIB
    assert got["folders"][0]["id"] == "folder-1" and got["folders"][0]["size"] == 2048 * MIB
    assert got["folders"][0]["state"] == "over_limit"
    assert (
        entry.runtime_data.data.hosts["web"]["readings"]["folders"][0]["name"] == "Customer X"
    )  # the view is untouched


def fields(text: str) -> set[str]:
    return {f for _, f, _, _ in string.Formatter().parse(text) if f}


@pytest.mark.parametrize("lang", sorted(LANGS))
def test_every_code_has_its_text(lang: str) -> None:
    """States and reasons in the entities' attributes, a text per repair with no placeholder the integration does not
    fill - and what tells the three folder repairs apart."""
    sensors = LANGS[lang]["entity"]["sensor"]
    for key, states in (("free_space", r.VOLUME_STATES), ("folder_size", r.FOLDER_STATES)):
        attrs = sensors[key]["state_attributes"]
        assert set(attrs["state"]["state"]) == set(states), key
        assert set(attrs["reason"]["state"]) == set(r.REASONS), key
    assert fields(sensors["free_space"]["name"]) == {"volume"} and fields(sensors["folder_size"]["name"]) == {"folder"}
    issues = LANGS[lang]["issues"]
    assert {k for k in issues if k.startswith("storage_")} == set(r.ISSUE_KEYS)
    for host, key in (
        (view([volume(state="low")]), r.ISSUE_LOW),
        (view([], [folder(**OVER)]), r.ISSUE_OVER_LIMIT),
        (view([], [folder(**OVER_OLD)]), r.ISSUE_OVER_LIMIT_OLD),
        (view([], [folder(**OVER_RECENT)]), r.ISSUE_OVER_LIMIT_RECENT),
    ):
        [issue] = r.storage_issues("web", host).values()
        assert issue.key == key
        assert fields(issues[key]["title"]) == {"node"}
        assert {"node", "size"} <= fields(issues[key]["description"]) <= set(issue.placeholders), key
    assert "days" not in fields(issues[r.ISSUE_OVER_LIMIT]["description"])
    for key in (r.ISSUE_OVER_LIMIT_OLD, r.ISSUE_OVER_LIMIT_RECENT):
        assert {"days", "old_size"} <= fields(issues[key]["description"]), key


def test_the_codes_are_the_agents() -> None:
    """The codes here are those of internal/readings, read from its source: a new one there needs a text here."""
    source = (Path(__file__).parents[2] / "internal" / "readings" / "readings.go").read_text(encoding="utf-8")
    codes: dict[str, set[str]] = {"State": set(), "Reason": set()}
    for line in source.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1] in codes and parts[2] == "=" and parts[0].startswith(parts[1]):
            codes[parts[1]].add(parts[3].strip('"'))
    assert codes["State"] == {*r.VOLUME_STATES, *r.FOLDER_STATES}
    assert codes["Reason"] == set(r.REASONS)
