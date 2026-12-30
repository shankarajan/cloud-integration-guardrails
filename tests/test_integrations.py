import json
import subprocess
import sys
from datetime import date

import pytest

from integration_check.check import check

TODAY = date(2026, 12, 1)
GOOD = {"kind": "api", "from": "a", "to": "b", "owner": "me", "auth": "federated", "access": "read",
        "public": False, "logged": True, "reviewed": "2026-11-01"}


def inventory(*items, data="internal"):
    return {"rules": {"rotate_every_days": 90, "review_every_days": 180},
            "systems": {"a": {"data": "internal"}, "b": {"data": data}},
            "integrations": {f"i{n}": {**GOOD, **item} for n, item in enumerate(items)}}


@pytest.mark.parametrize("changes,data,expected", [
    ({"owner": ""}, "internal", "no owner"),
    ({"auth": "none"}, "internal", "no authentication"),
    ({"auth": "secret"}, "internal", "no rotation date"),
    ({"auth": "api-key", "rotated": "2026-01-01"}, "internal", "days old"),
    ({"access": "admin"}, "internal", "admin access"),
    ({"public": True}, "restricted", "public endpoint"),
    ({"logged": False}, "internal", "not logged"),
    ({"kind": "mcp"}, "internal", "no tool allow list"),
    ({"kind": "mcp", "tools": ["x"], "access": "write"}, "internal", "without approval"),
    ({"kind": "event"}, "internal", "dead-letter"),
    ({"reviewed": None}, "internal", "never reviewed"),
    ({"reviewed": "2026-01-01"}, "internal", "last reviewed"),
])
def test_findings(changes, data, expected):
    found = check(inventory(changes, data=data), TODAY)
    assert len(found) == 1 and expected in found[0][2]


def test_clean():
    assert check(inventory({}, {"kind": "mcp", "tools": ["x"]}, {"kind": "event", "dead_letter": "q"}), TODAY) == []


def test_shared_credential():
    item = {"auth": "secret", "rotated": "2026-11-01", "credential": "k"}
    assert "share the credential k" in check(inventory(item, item), TODAY)[0][2]


@pytest.mark.parametrize("changes", [{"to": "zzz"}, {"kind": "ftp"}, {"auth": "trust-me"}, {"access": "some"}])
def test_bad_values_stop_the_check(changes):
    with pytest.raises(ValueError):
        check(inventory(changes), TODAY)


def test_command_line(tmp_path):
    def cli(*args):
        return subprocess.run([sys.executable, "-m", "integration_check", *args, "--today", "2026-12-01"],
                              capture_output=True, text=True).returncode
    assert cli("examples/inventory.json") == 1
    file = tmp_path / "i.json"
    file.write_text(json.dumps(inventory({"reviewed": None})))
    assert (cli(str(file)), cli(str(file), "--fail-on", "high")) == (1, 0)
    file.write_text("{}")
    assert cli(str(file)) == 2
