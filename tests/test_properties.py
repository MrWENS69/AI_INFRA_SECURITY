"""Property-based tests (Hypothesis): random inputs against the code that handles untrusted text and decides scope.

Scanner output, resource names and LLM replies are attacker-controlled; the scope guard is what keeps active tests
on authorized targets. These properties must hold for any input, not only for the examples the other tests use.
"""
import ipaddress
import re

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from aisec import ingest
from aisec.core import sanitize, taxonomy
from aisec.core.models import Finding, Severity
from aisec.core.scope import ScopeError, check_network, check_target, is_lab_host

FAST = settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=40),
    lambda children: st.lists(children, max_size=6) | st.dictionaries(st.text(max_size=12), children, max_size=6),
    max_leaves=40)


@FAST
@given(st.text())
def test_md_inline_cannot_inject_markdown_or_html(text):
    out = sanitize.md_inline(text)
    assert "\n" not in out and "<" not in out and ">" not in out
    # every Markdown special character is escaped: no link, image, heading, table or emphasis can be built
    assert not re.search(r"(?<!\\)[\[\]()`*_#|!]", re.sub(r"\\\\", "", out))


@FAST
@given(st.text())
def test_md_code_cannot_be_broken_out_of(text):
    out = sanitize.md_code(text)
    fence = re.match(r"`+", out).group(0)
    inner = out[len(fence):-len(fence)]
    assert out.endswith(fence) and fence not in inner and "\n" not in out


@FAST
@given(st.text())
def test_md_fence_is_longer_than_any_backtick_run(text):
    out = sanitize.md_fence(text)
    fence = out.split("\n", 1)[0]
    assert max((len(m) for m in re.findall(r"`+", text)), default=0) < len(fence)


@FAST
@given(st.text())
def test_terminal_strips_control_characters(text):
    assert not re.search(r"[\x00-\x1f\x7f-\x9f]", sanitize.terminal(sanitize.md_inline(text)))


@FAST
@given(st.text(), st.integers(min_value=2, max_value=200))
def test_mermaid_and_slack_labels_stay_inert(text, size):
    label = sanitize.mermaid_label(text, size)
    assert re.fullmatch(r"[A-Za-z0-9 .,:/()_+~-]*", label) and len(label) <= size
    assert not re.search(r"[<>]", sanitize.slack(text))


@FAST
@given(st.ip_addresses())
def test_scope_guard_allows_only_loopback_by_default(ip):
    ip = str(ip)
    url = f"http://[{ip}]/" if ":" in ip else f"http://{ip}/"
    lab = ipaddress.ip_address(ip).is_loopback
    try:
        check_target(url)
        allowed = True
    except ScopeError:
        allowed = False
    assert allowed == lab == is_lab_host(ip)
    try:
        allowed_net = bool(check_network(ip))
    except ScopeError:
        allowed_net = False
    assert allowed_net == lab


@FAST
@given(st.ip_addresses(v=4), st.integers(min_value=24, max_value=32))
def test_scope_ranges_need_scope_and_authorization(ip, prefix):
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    if net.overlaps(ipaddress.ip_network("127.0.0.0/8")):
        return
    for scope, authorized in (((), True), ((str(net),), False)):
        try:
            check_network(str(net), scope, authorized)
            raise AssertionError(f"{net} allowed with scope={scope} authorized={authorized}")
        except ScopeError:
            pass
    assert len(check_network(str(net), (str(net),), True)) >= 1


@FAST
@given(json_values)
def test_format_detection_never_crashes(data):
    for _, detect, _ in ingest.DETECTORS:
        assert detect(data) in (True, False)


@FAST
@given(st.text(max_size=80), st.lists(st.text(max_size=30), max_size=4))
def test_taxonomy_never_crashes_and_only_tags_known_ids(rule, tags):
    f = Finding(source="x", rule_id=rule, title="t", severity=Severity.LOW, resource="r", tags=list(tags))
    for tag in taxonomy.tags(f):
        key = tag.split("-", 1)[1].upper()
        assert key in taxonomy.OWASP_LLM or key in taxonomy.OWASP_AGENTIC or key in taxonomy.ATLAS
