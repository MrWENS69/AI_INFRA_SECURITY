Closes #

**What changes**

**How it was tested**
- [ ] `uv run pytest -q` (and the lab tests if the change touches a collector, a fuzzer or an executor)
- [ ] `uv run aisec fuzz k8s` reports 0 gaps (when Kyverno policies or `collectors/kubernetes/policies.py` change)
- [ ] `tests/test_layers.py` and `tests/test_public_hygiene.py` pass

**Docs**
- [ ] `docs/`, `README.md` and the `Unreleased` section of `CHANGELOG.md` updated

Nothing private in the diff, the tests or this description: no account ids, hostnames, IP addresses, e-mail
addresses, tokens or internal links.
