# Regression tests for cross-platform Trivy cache directory resolution.
from __future__ import annotations

from pathlib import Path

from codescope.config import default_trivy_cache_dir


def test_trivy_cache_dir_override():
    out = default_trivy_cache_dir(
        platform_name="darwin",
        os_name="posix",
        env={"TRIVY_CACHE_DIR": "/custom/trivy-cache"},
        home=Path("/Users/alice"),
    )
    assert out == Path("/custom/trivy-cache")


def test_trivy_cache_dir_macos():
    out = default_trivy_cache_dir(
        platform_name="darwin",
        os_name="posix",
        env={},
        home=Path("/Users/alice"),
    )
    assert out == Path("/Users/alice/Library/Caches/trivy")


def test_trivy_cache_dir_linux_default_and_xdg():
    default = default_trivy_cache_dir(
        platform_name="linux",
        os_name="posix",
        env={},
        home=Path("/home/alice"),
    )
    assert default == Path("/home/alice/.cache/trivy")

    xdg = default_trivy_cache_dir(
        platform_name="linux",
        os_name="posix",
        env={"XDG_CACHE_HOME": "/tmp/xdg-cache"},
        home=Path("/home/alice"),
    )
    assert xdg == Path("/tmp/xdg-cache/trivy")


def test_trivy_cache_dir_windows():
    out = default_trivy_cache_dir(
        platform_name="win32",
        os_name="nt",
        env={"LOCALAPPDATA": "C:/Users/alice/AppData/Local"},
        home=Path("C:/Users/alice"),
    )
    assert out == Path("C:/Users/alice/AppData/Local") / "trivy"
