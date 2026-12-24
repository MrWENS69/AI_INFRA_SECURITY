"""Only the value ``true`` is a written authorization (#601).

``authorized`` was read with ``bool()``: ``authorized: "false"`` in quotes, ``"no"`` or a typo let the active checks
run on a host listed in the scope. Reproduced on the guard before the fix, with nothing sent anywhere."""
import re

import pytest
from conftest import ROOT

from aisec.collectors import base
from aisec.core.scope import ScopeError, check_target, confirmed
from aisec.orchestrator import Config


@pytest.mark.parametrize("written,yes", [(True, True), (False, False), (None, False), ("true", False), ("false", False),
                                         ("no", False), ("off", False), ("yes", False), (1, False), (0, False), ([True], False)])
def test_only_true_is_a_written_authorization(written, yes):
    assert confirmed(written) is yes
    if yes:
        assert check_target("https://example.com", ("example.com",), confirmed(written)) == "example.com"
    else:
        with pytest.raises(ScopeError, match="--authorized was not given"):
            check_target("https://example.com", ("example.com",), confirmed(written))


def test_no_module_reads_the_authorization_with_bool():
    """``bool("false")`` is True: the nine places that read it that way now go through ``confirmed``."""
    pattern = re.compile(r"bool\([^)]*authorized")
    found = [f"{p.relative_to(ROOT)}:{n}" for p in (ROOT / "aisec").rglob("*.py")
             for n, line in enumerate(p.read_text().splitlines(), 1) if pattern.search(line)]
    assert found == []


@pytest.mark.parametrize("kind,target", [("recon-web", {"url": "https://example.com"}), ("scan-nuclei", {"urls": ["https://example.com"]}),
                                         ("recon-vault", {"url": "https://example.com:8200"}), ("zap-baseline", {"url": "https://example.com"}),
                                         ("scan-mcp", {"urls": ["https://example.com/mcp"]}), ("scan-network", {"targets": ["192.0.2.10"]})])
def test_a_collector_called_past_the_configuration_check_refuses_a_text(tmp_path, kind, target):
    """A direct call, as a collector of another package or a test would make: the guard answers before anything is
    sent (the address is one of documentation, and nothing listens on it)."""
    from aisec.core.kb import KnowledgeBase

    spec = {"kind": kind, **target, "scope": ["example.com", "192.0.2.10"], "authorized": "false"}
    ctx = base.Context(out=tmp_path / "out" / "out.json", name=kind, kb=KnowledgeBase(str(tmp_path / "kb.db")))
    with pytest.raises(ScopeError):
        base.get(kind).collect(spec, ctx)
    assert not (tmp_path / "out").exists()


def test_a_campaign_with_a_text_for_authorization_is_not_authorized(monkeypatch, tmp_path):
    from aisec.redteam import runner

    seen = []
    monkeypatch.setattr(runner, "run_llm_campaign", lambda c, scope, authorized, out=None: seen.append(authorized) or [])
    campaigns = [{"kind": "llm", "authorized": written} for written in ("false", "no", True, False)]
    runner.run_configured(Config(out_dir=str(tmp_path), fuzz=campaigns))
    assert seen == [False, False, True, False]
