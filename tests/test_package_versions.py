"""How rpm, dpkg and apk order versions (aisec.core.package_versions): verdicts recorded from rpm and dpkg
themselves, the tools asked again when they are installed, and Alpine's specification for apk."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from aisec.core import package_versions as pv

FIX = Path(__file__).resolve().parent / "fixtures" / "versions"
RPM_PAIRS = json.loads((FIX / "rpm-pairs.json").read_text())["pairs"]
DEB_PAIRS = json.loads((FIX / "deb-pairs.json").read_text())["pairs"]


def test_rpm_comparison_gives_the_verdicts_recorded_from_rpm():
    assert len(RPM_PAIRS) == 500 and {v for _, _, v in RPM_PAIRS} == {-1, 0, 1}
    for a, b, verdict in RPM_PAIRS:
        assert pv.rpm_vercmp(a, b) == verdict and pv.rpm_vercmp(b, a) == -verdict, (a, b)
    # distribution builds that differ after the fourth number: what a key on the first fields cannot order
    assert pv.rpm_compare("2.9.13-18.el9_9.2", "2.9.13-18.el9_9.1") == 1
    assert pv.rpm_compare("2.10.4-1.amzn2023.0.22", "2.10.4-1.amzn2023.0.9") == 1
    # the epoch first, then the version, then the release
    assert pv.evr("32:9.11.36-3.el8") == (32, "9.11.36", "3.el8") and pv.evr("5.2.15-1.amzn2023.0.2") == (0, "5.2.15", "1.amzn2023.0.2")
    assert pv.rpm_compare("1:3.0.8-1", "3.9.0-1") == 1 and pv.rpm_compare("3.0.8-1", "0:3.0.8-1") == 0
    assert pv.shown((0, "1.0", "2")) == "1.0-2" and pv.shown((1, "3.5.8", "1.amzn2023.0.3")) == "1:3.5.8-1.amzn2023.0.3"


def test_dpkg_comparison_gives_the_verdicts_recorded_from_dpkg():
    assert len(DEB_PAIRS) == 500 and {v for _, _, v in DEB_PAIRS} == {-1, 0, 1}
    for a, b, verdict in DEB_PAIRS:
        assert pv.deb_compare(a, b) == verdict and pv.deb_compare(b, a) == -verdict, (a, b)
    assert pv.deb_compare("2.36-9+deb12u10", "2.36-9+deb12u7") == 1            # a number, not text
    assert pv.deb_compare("1.0~rc1-1", "1.0-1") == -1 and pv.deb_compare("1:0.9-1", "1.0-1") == 1


@pytest.mark.skipif(not shutil.which("rpm"), reason="rpm is not installed")
def test_rpm_itself_agrees_when_it_is_installed():
    for a, b, verdict in RPM_PAIRS[::10]:
        lua = f'%{{lua: print(rpm.vercmp("{a}", "{b}"))}}'
        out = subprocess.run(["rpm", "--eval", lua], capture_output=True, text=True, timeout=30).stdout.strip()
        if not out.lstrip("-").isdigit():       # an rpm without the lua call: nothing to compare with
            pytest.skip("this rpm does not expose vercmp")
        assert int(out) == verdict == pv.rpm_vercmp(a, b), (a, b)


@pytest.mark.skipif(not shutil.which("dpkg"), reason="dpkg is not installed")
def test_dpkg_itself_agrees_when_it_is_installed():
    for a, b, verdict in DEB_PAIRS[::10]:
        op = {-1: "lt", 0: "eq", 1: "gt"}[verdict]
        assert subprocess.run(["dpkg", "--compare-versions", a, op, b], capture_output=True, timeout=30).returncode == 0, (a, b)
        assert pv.deb_compare(a, b) == verdict


def test_alpine_versions_follow_the_specification():
    # apk-package(5): "The list of valid suffixes (and their sorting order) is: alpha, beta, pre, rc, <no suffix>,
    # cvs, svn, git, hg, p."
    assert pv.APK_SUFFIXES == ("alpha", "beta", "pre", "rc", "", "cvs", "svn", "git", "hg", "p")
    ladder = ["1.0_alpha", "1.0_beta", "1.0_pre", "1.0_rc", "1.0", "1.0_cvs", "1.0_svn", "1.0_git", "1.0_hg", "1.0_p"]
    for i, low in enumerate(ladder):
        for high in ladder[i + 1:]:
            assert pv.apk_compare(low, high) == -1 and pv.apk_compare(high, low) == 1, (low, high)
    rising = [("1.2", "1.10"), ("1.0", "1.0.1"), ("1.9", "2"), ("1.0", "1.0a"), ("1.0a", "1.0b"), ("1.0_rc", "1.0_rc1"),
              ("1.0_rc1", "1.0_rc2"), ("1.0_p1", "1.0_p2"), ("1.0_rc9", "1.0"), ("1.0", "1.0-r0"), ("1.0-r9", "1.0-r10"),
              # the build number, which a key on the first fields does not read
              ("1.36.1-r16", "1.36.1-r21"), ("3.1.8-r0", "3.1.8-r1"), ("1.2.4_git20230717-r5", "1.2.4_git20230717-r6"),
              ("1.2.4_git20230717-r6", "1.2.5-r0"), ("1.0-r5", "1.0_p1-r0"),
              # a number after a dot that starts with a zero is compared as text
              ("1.01", "1.1"), ("1.010", "1.02")]
    for low, high in rising:
        assert pv.apk_compare(low, high) == -1 and pv.apk_compare(high, low) == 1, (low, high)
    assert pv.apk_compare("1.36.1-r19", "1.36.1-r19") == 0 and pv.apk_compare("1.0~1a2b", "1.0") == 1
    assert all(pv.apk_valid(v) for v in ("1", "1.0", "1.0a_rc1-r2", "0.1_git20240101_pre1", "0.1_pre2~1234abcd", "1.36.1-r21"))
    assert not any(pv.apk_valid(v) for v in ("", "a1", "1.0bc", "1.0_foo", "1.0-1", "1.", "1.0-r", "1.0~", "1.0-r1-r2"))


def test_the_highest_of_several_versions_is_the_package_managers_own():
    assert set(pv.COMPARE) == {"rpm", "dpkg", "apk"}
    assert pv.highest(["2.9.13-18.el9_9.1", "2.9.13-18.el9_9.2", "2.9.13-18.el9_9"], "rpm") == "2.9.13-18.el9_9.2"
    assert pv.highest(["1.21.1-2.el9_4.1", "1.21.1-2.el9_4.2", "1.21.1-2.el9_4"], "rpm") == "1.21.1-2.el9_4.2"
    assert pv.highest(["1:1.0-1", "9.0-1"], "rpm") == "1:1.0-1"
    assert pv.highest(["3.0.2-0ubuntu1.9", "3.0.2-0ubuntu1.18", "3.0.2-0ubuntu1.10"], "dpkg") == "3.0.2-0ubuntu1.18"
    assert pv.highest(["1.36.1-r16", "1.36.1-r17", "1.36.1-r19", "1.36.1-r21"], "apk") == "1.36.1-r21"
    with pytest.raises(KeyError):
        pv.highest(["1.0"], "pacman")
