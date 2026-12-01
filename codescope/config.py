"""CodeScope shared constants. Setup agent fills TOOL_VERSIONS after install."""
from __future__ import annotations

EXCLUDE_DIRS = {
    "node_modules", ".git", "venv", ".venv", "__pycache__", "dist", "build",
    ".idea", ".vscode", ".tox", "site-packages",
}
SOURCE_EXTENSIONS = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".java": "java",
    ".go": "go", ".c": "c", ".cpp": "cpp", ".h": "c", ".cs": "csharp",
    ".rb": "ruby", ".php": "php", ".rs": "rust",
    # Added 2026-12-01 (12-language test): Kotlin was invisible —
    # a Kotlin project scanned 0 files and reported "done". Swift and
    # Scala get the same treatment: jscpd already counts them as code.
    ".kt": "kotlin", ".kts": "kotlin",
    ".swift": "swift", ".scala": "scala",
}
MANIFEST_FILES = {
    "requirements.txt", "pyproject.toml", "package.json", "package-lock.json",
    "pom.xml", "go.mod", "Cargo.toml", "Gemfile",
    # Added 2026-12-01 (12-language test): PHP manifest.
    "composer.json",
}

# Company-banned old functions -> replacement (R6). Configurable per project.
BANNED_FUNCTIONS = {
    "connect_db_v1": "connect_db_v2",
    "login_old": "login_new",
    "old_login": "login_new",
    "get_data_v1": "get_data_v2",
}

# Known dead/deprecated packages -> suggested replacement (R9 / F1).
DEPRECATED_PACKAGES = {
    "moment": "date-fns",
    "request": "node-fetch or axios",
    "node-sass": "sass",
    "nose": "pytest",
    "pycrypto": "pycryptodome",
}

TOOL_TIMEOUT = 300
NETWORK_TIMEOUT = 10
# Overall wall-clock budget for the parallel registry-lookup stage of
# the dependency checks (future.py): lookups not started by the
# deadline are skipped and reported incomplete, never blocking the
# scan. Per-lookup timeouts (NETWORK_TIMEOUT / npm 15 s) still apply.
REGISTRY_STAGE_BUDGET_SECONDS = 180
MAX_ZIP_MB = 200
MAX_FILES = 5000

# Filled in by the setup wave with the actually installed versions.
# None means: not installed on this machine (see README for the reason).
TOOL_VERSIONS: dict[str, str | None] = {
    "semgrep": "1.187.0", "trivy": "0.76.2", "gitleaks": "8.30.1",
    "ruff": "0.17.6", "biome": "2.6.9", "lizard": "1.26.1",
    "jscpd": "5.4.3", "osv-scanner": "2.7.1",
}
