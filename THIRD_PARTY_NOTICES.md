# Third-Party Notices

CodeScope itself is released under the MIT License (see [`LICENSE`](LICENSE)).
It works by running the following free, open-source tools as separate local
programs and reading their output. Their source code is not copied into this
repository, and each tool remains under its own license. Versions listed are
the versions CodeScope is developed and tested against.

| Tool | Version | License | Project |
|---|---|---|---|
| Semgrep CE (engine) | 1.187.0 | LGPL-2.1 | https://github.com/semgrep/semgrep |
| Trivy | 0.76.2 | Apache-2.0 | https://github.com/aquasecurity/trivy |
| Gitleaks | 8.30.1 | MIT | https://github.com/gitleaks/gitleaks |
| Ruff | 0.17.6 | MIT | https://github.com/astral-sh/ruff |
| Biome | 2.6.9 | MIT OR Apache-2.0 | https://github.com/biomejs/biome |
| Lizard | 1.26.1 | MIT | https://github.com/terryyin/lizard |
| jscpd | 5.4.3 | MIT | https://github.com/kucherenko/jscpd |
| OSV-Scanner | 2.7.1 | Apache-2.0 | https://github.com/google/osv-scanner |

## Semgrep rules note

The Semgrep CE engine is licensed under LGPL-2.1. The Semgrep-maintained
registry rules are under the Semgrep Rules License v1.0. CodeScope does not
bundle or redistribute those rules: they are downloaded by Semgrep itself to
the user's machine at first run and cached there. Users are responsible for
using Semgrep and its rules in accordance with their licenses.

## Libraries

CodeScope also uses open-source libraries, including FastAPI, Uvicorn,
Tree-sitter (with its JavaScript, TypeScript, and Python grammars), React,
Three.js, and ReportLab. Each library remains under its own license; see the
package metadata in `requirements.txt` and `frontend/package.json` for the
full dependency lists.
