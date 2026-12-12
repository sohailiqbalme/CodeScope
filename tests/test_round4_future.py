"""Regression tests for audit round 4 (F1 workspace packages).

Both directions: a workspace-internal package produces no
registry lookup, no F1 finding, and no misleading offline
warning; an external dependency is still registry-checked.
"""
import json

from codescope import future


def _write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _package(root, rel, data):
    return _write(root, rel, json.dumps(data, indent=2) + "\n")


def test_workspace_package_not_registry_checked(tmp_path, monkeypatch):
    _package(tmp_path, "package.json", {
        "name": "demo-root",
        "private": True,
        "workspaces": ["packages/*", "apps/*"],
        "dependencies": {
            "@demo/api-types": "*",
            "@demo/i18n": "^1.0.0",
            "left-pad": "^1.3.0",
        },
    })
    _package(tmp_path, "packages/api-types/package.json", {
        "name": "@demo/api-types", "version": "1.0.0"})
    _package(tmp_path, "packages/i18n/package.json", {
        "name": "@demo/i18n", "version": "1.2.0"})
    _write(tmp_path, "src/app.js",
           "import types from '@demo/api-types';\n"
           "import pad from 'left-pad';\n")

    deps = {d.name: d for d in future.parse_manifests(tmp_path)}
    assert deps["@demo/api-types"].non_registry is True
    assert deps["@demo/i18n"].non_registry is True
    assert deps["left-pad"].non_registry is False

    looked_up = []

    def fake_npm_info(name):
        looked_up.append(name)
        return None  # registry offline for the external package

    monkeypatch.setattr(future, "npm_info", fake_npm_info)
    warnings = []
    findings = future.check_dependencies(
        tmp_path, ["src/app.js"], warnings=warnings)
    # Only the external package was looked up; the warning
    # names it alone, never the workspace packages.
    assert looked_up == ["left-pad"]
    assert len(warnings) == 1
    assert "left-pad" in warnings[0]
    assert "@demo/api-types" not in warnings[0]
    assert "@demo/i18n" not in warnings[0]
    assert all("@demo" not in f.message for f in findings)


def test_packages_layout_without_workspaces_field(tmp_path):
    _package(tmp_path, "apps/web/package.json", {
        "name": "web",
        "dependencies": {"@demo/shared": "*"},
    })
    _package(tmp_path, "packages/shared/package.json", {
        "name": "@demo/shared", "version": "0.1.0"})
    deps = {d.name: d for d in future.parse_manifests(tmp_path)}
    assert deps["@demo/shared"].non_registry is True


def test_spec_excluding_local_version_stays_registry(tmp_path):
    # A spec the workspace copy cannot satisfy is not the
    # workspace package; it stays registry-checked.
    _package(tmp_path, "package.json", {
        "name": "demo-root",
        "private": True,
        "workspaces": ["packages/*"],
        "dependencies": {"@demo/shared": "^9.0.0"},
    })
    _package(tmp_path, "packages/shared/package.json", {
        "name": "@demo/shared", "version": "1.0.0"})
    deps = {d.name: d for d in future.parse_manifests(tmp_path)}
    assert deps["@demo/shared"].non_registry is False
