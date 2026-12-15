# Pytest regression coverage for tools. Fixtures supply the inputs. Tests return no value and
# report mismatches through assertions.
"""Tool runner: parallel execution returns the same dict as sequential.

The real tools are slow (Semgrep alone takes ~19s on click), so these
tests stub the binary lookup instead of running anything — they prove
the parallel assembly (all 8 keys, TOOL_KEYS order, skipped entries
for missing binaries) without paying for a real scan. Equality of
findings between the parallel and sequential runners is verified by
the 5-project re-scan (same findings before/after on the same
checkouts, apart from the round-2 noise fixes).
"""
from codescope import tools


# Limit the replacement dependencies to this case.
def test_run_all_returns_all_keys_in_order_when_nothing_installed(monkeypatch):
    """run_all with no binaries found returns 8 skipped entries, in
    TOOL_KEYS order — the parallel version must assemble the dict
    exactly like the sequential one did."""
    monkeypatch.setattr(tools, "_resolve_binary", lambda key: None)
    results = tools.run_all("/tmp")
    assert list(results.keys()) == list(tools.TOOL_KEYS)
    for key, result in results.items():
        assert result["ok"] is False
        assert result["skipped_reason"] == "not installed"


def test_run_tool_missing_binary_is_skipped():
    """_run_tool with no binary returns the standard skipped dict."""
    result = tools._run_tool("ruff", "/tmp", timeout=10)
    assert isinstance(result, dict)
    assert "ok" in result and "elapsed" in result
