"""The comparison of a host read on itself and over SSH, used by the Linux jobs on real machines (#687)."""
import copy
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import linux_ssh_check  # noqa: E402

HOST = {"format": "aisec-inventory", "cloud": "host", "os": {"id": "ubuntu", "name": "Ubuntu 24.04", "version_id": "24.04"},
        "name": "web", "packages": [{"name": "openssl", "version": "3.0.13"}], "listening": [], "processes": [],
        "firewall": {"any": False}, "redacted": ["hardening.services.units[1].unit"],
        "hardening": {"services": {"count": 2, "units": [{"unit": "a.service"}, {"unit": "b[redacted].service"}]}}}


@pytest.fixture
def compare(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(linux_ssh_check.host, "parse", lambda inv: [type("F", (), {"rule_id": "r", "title": "t"})()])

    def run(ssh):
        for name, inv in (("local", HOST), ("ssh", ssh)):
            (tmp_path / name).write_text(json.dumps(inv))
        return linux_ssh_check.main([str(tmp_path / "local"), str(tmp_path / "ssh")]), capsys.readouterr()
    return run


def test_a_service_that_ended_between_the_two_readings_is_printed_and_does_not_fail(compare):
    ssh = copy.deepcopy(HOST)
    del ssh["redacted"], ssh["hardening"]["services"]["units"][1]
    code, said = compare(ssh)
    assert code == 0 and "differs: hardening.services" in said.out and "redacted was read" not in said.err


def test_a_part_that_only_one_reading_has_still_fails(compare):
    ssh = copy.deepcopy(HOST)
    del ssh["hardening"]["services"]
    code, said = compare(ssh)
    assert code == 1 and "hardening.services was read on the host only" in said.err
