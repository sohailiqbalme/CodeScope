# Pytest regression coverage for normalizer. Fixtures supply the inputs. Tests return no value and
# report mismatches through assertions.
"""Regression tests for audit round 4b jscpd residuals.

Both directions: scaffold/fragment residuals must drop and
scaffold-heavy spans must stay Low, while real duplicated
units (JSX form field, error-class cluster, dense logic,
copied class/JSX unit) must still fire at honest severity.
Fixtures are synthetic clone pairs.
"""
import json

from codescope import normalizer


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_jscpd_dense_unit_medium, test_jscpd_dense_jsx_unit_medium. Inputs: root, rel,
# text. Returns path. Writes files.
def _write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


# Convert the synthetic clone pairs to findings using the production normalizer.
# Called by test_jscpd_dense_unit_medium, test_jscpd_dense_jsx_unit_medium. Inputs: root, clones.
# Returns normalize result.
def _jscpd(root, clones):
    """clones: [(first, first_start, second, second_start, lines)]"""
    raw = json.dumps({"duplicates": [{
        "firstFile": {"name": str(root / first), "start": first_start,
                      "end": first_start + lines - 1},
        "secondFile": {"name": str(root / second),
                       "start": second_start,
                       "end": second_start + lines - 1},
        "lines": lines, "tokens": 80,
    } for first, first_start, second, second_start, lines in clones]})
    return normalizer.normalize("jscpd", raw, root)


# --------------------------------- residual 3: scaffold fragments

# Expected classification for jscpd docstring empty init fragment: excluded.
def test_jscpd_docstring_empty_init_fragment_dropped(tmp_path):
    side_a = ('def rule_a(items):\n'
              '    """Rule A: flag stale items."""\n'
              '    flags: list[Flag] = []\n'
              '    bad_ids: set[str] = set()\n'
              '    for item in items:\n'
              '        check_alpha(item, flags, bad_ids)\n')
    side_b = ('def rule_b(items):\n'
              '    """Rule B: flag orphan items."""\n'
              '    flags: list[Flag] = []\n'
              '    bad_ids: set[str] = set()\n'
              '    for item in items:\n'
              '        check_beta(item, flags, bad_ids)\n')
    _write(tmp_path, "src/a.py", side_a)
    _write(tmp_path, "src/b.py", side_b)
    assert _jscpd(tmp_path, [("src/a.py", 2, "src/b.py", 2, 3)]) == []


# Expected classification for jscpd orm columns multiline: excluded.
def test_jscpd_orm_columns_multiline_dropped(tmp_path):
    columns = (
        "    id: Mapped[str] = mapped_column(String(36),"
        " primary_key=True)\n"
        "    owner_id: Mapped[str] = mapped_column(\n"
        "        String(36), ForeignKey(\"owners.id\"),"
        " nullable=False, index=True\n"
        "    )\n"
        "    payload: Mapped[dict] = mapped_column(JSON,"
        " nullable=False)\n"
        "    created_at: Mapped[datetime] = mapped_column(\n"
        "        DateTime(timezone=True), nullable=False,"
        " default=_utc_now\n"
        "    )\n")
    _write(tmp_path, "src/a.py",
           "class AlphaRow(Base):\n"
           "    __tablename__ = \"alphas\"\n" + columns)
    _write(tmp_path, "src/b.py",
           "class BetaRow(Base):\n"
           "    __tablename__ = \"betas\"\n" + columns)
    assert _jscpd(tmp_path, [("src/a.py", 1, "src/b.py", 1, 10)]) == []


# Expected classification for jscpd orm surface with stray code: excluded.
def test_jscpd_orm_surface_with_stray_code_dropped(tmp_path):
    # A whole ORM model surface (field declarations plus the
    # _utc_now helper and listener registration) is scaffold,
    # not a duplicated logic unit.
    # Called by test_jscpd_orm_surface_with_stray_code_dropped. Inputs: name, table.
    def model(name, table):
        fields = "".join(
            f"    field_{i}: Mapped[str] = mapped_column("
            f"String({32 + i}), nullable=False)\n"
            for i in range(10))
        return (
            "from sqlalchemy.orm import Mapped, mapped_column\n"
            "from app.db import Base\n\n\n"
            "def _utc_now():\n"
            "    return datetime.now(UTC)\n\n\n"
            f"class {name}Row(Base):\n"
            f"    __tablename__ = \"{table}\"\n"
            "    id: Mapped[str] = mapped_column(String(36),"
            " primary_key=True)\n"
            + fields
            + "    created_at: Mapped[datetime] = mapped_column(\n"
            "        DateTime(timezone=True), nullable=False,"
            " default=_utc_now\n"
            "    )\n\n\n"
            f"event.listen({name}Row, \"before_update\", _guard)\n")
    _write(tmp_path, "src/a.py", model("Alpha", "alphas"))
    _write(tmp_path, "src/b.py", model("Beta", "betas"))
    assert _jscpd(tmp_path, [("src/a.py", 1, "src/b.py", 1, 24)]) == []


# Check that jscpd type declarations dropped logic kept.
def test_jscpd_type_declarations_dropped_logic_kept(tmp_path):
    fields = "".join(f"  field_{i}: string;\n" for i in range(12))
    _write(tmp_path, "src/a.ts",
           "export type Alpha = {\n" + fields + "};\n")
    _write(tmp_path, "src/b.ts",
           "export type Beta = {\n" + fields + "};\n")
    assert _jscpd(tmp_path, [("src/a.ts", 1, "src/b.ts", 1, 14)]) == []
    logic = "".join(
        f"  total = total + step_{i}(value);\n" for i in range(10))
    _write(tmp_path, "src/c.ts", "export function c(value) {\n"
           + logic + "  return total;\n}\n")
    _write(tmp_path, "src/d.ts", "export function d(value) {\n"
           + logic + "  return total;\n}\n")
    kept = _jscpd(tmp_path, [("src/c.ts", 2, "src/d.ts", 2, 11)])
    assert len(kept) == 1 and kept[0].severity == "Medium"


# Expected classification for jscpd kwargs tail fragment: excluded.
def test_jscpd_kwargs_tail_fragment_dropped(tmp_path):
    tail_a = ("        return build_finding(\n"
              "            rule_id=\"RULE-001\",\n"
              "            formula=TEXT[\"RULE-001\"],\n"
              "            source=source,\n"
              "            filing_or_field=filing_or_field,\n"
              "        )\n")
    tail_b = tail_a.replace("RULE-001", "RULE-002")
    _write(tmp_path, "src/a.py", "def a(source, filing_or_field):\n"
           + tail_a)
    _write(tmp_path, "src/b.py", "def b(source, filing_or_field):\n"
           + tail_b)
    assert _jscpd(tmp_path, [("src/a.py", 3, "src/b.py", 3, 4)]) == []


# Expected classification for jscpd signature docstring fragment: excluded.
def test_jscpd_signature_docstring_fragment_dropped(tmp_path):
    side_a = ("    def describe_call(\n"
              "        self, prompt: Prompt, draft: Draft,"
              " response_ms: float\n"
              "    ) -> Record:\n"
              "        \"\"\"Aggregate record for the failover"
              " adapter.\"\"\"\n"
              "        return aggregate_failover(prompt, draft)\n")
    side_b = ("    def describe_call(\n"
              "        self, prompt: Prompt, draft: Draft,"
              " response_ms: float\n"
              "    ) -> Record:\n"
              "        \"\"\"Record for the fake adapter.\"\"\"\n"
              "        return LlmDraft(statements=[])\n")
    _write(tmp_path, "src/a.py", "class A:\n" + side_a)
    _write(tmp_path, "src/b.py", "class B:\n" + side_b)
    assert _jscpd(tmp_path, [("src/a.py", 2, "src/b.py", 2, 4)]) == []


# Expected classification for jscpd effect cleanup fragment: excluded.
def test_jscpd_effect_cleanup_fragment_dropped(tmp_path):
    side_a = ("  useEffect(() => {\n"
              "    let active = true;\n"
              "    void listCompanies().then((items) => {\n"
              "      if (active) setCompanies(items);\n"
              "    }).catch(() => {\n"
              "      if (active) setError(true);\n"
              "    });\n"
              "    return () => {\n"
              "      active = false;\n"
              "    };\n"
              "  }, []);\n")
    side_b = ("  useEffect(() => {\n"
              "    let active = true;\n"
              "    void loadSession().then((user) => {\n"
              "      if (active) setUser(user);\n"
              "    }).catch(() => {\n"
              "      if (active) setChecking(false);\n"
              "    });\n"
              "    return () => {\n"
              "      active = false;\n"
              "    };\n"
              "  }, []);\n")
    _write(tmp_path, "src/a.tsx",
           "export function A() {\n" + side_a + "}\n")
    _write(tmp_path, "src/b.tsx",
           "export function B() {\n" + side_b + "}\n")
    # Clone anchored on the cleanup tail only.
    assert _jscpd(tmp_path, [("src/a.tsx", 8, "src/b.tsx", 8, 5)]) == []


# Expected classification for jscpd single t call fragment: excluded.
def test_jscpd_single_t_call_fragment_dropped(tmp_path):
    side_a = ("      <p>\n"
              "        {t(\"market.unavailable\", {\n"
              "          label: indicatorLabel(item.id),\n"
              "          source: item.source,\n"
              "        })}\n"
              "      </p>\n")
    _write(tmp_path, "src/a.tsx",
           "export function A({ item }) {\n  return (\n"
           + side_a + "  );\n}\n")
    _write(tmp_path, "src/b.tsx",
           "export function B({ item }) {\n  return (\n"
           + side_a + "  );\n}\n")
    assert _jscpd(tmp_path, [("src/a.tsx", 4, "src/b.tsx", 4, 4)]) == []


# Expected classification for jscpd generic error ternary fragment: excluded.
def test_jscpd_generic_error_ternary_fragment_dropped(tmp_path):
    side_a = ("        setSignOutError(\n"
              "          err instanceof ApiError\n"
              "            ? err.localizedMessage(language)\n"
              "            : t(\"auth.genericError\"),\n"
              "        );\n")
    side_b = side_a.replace("setSignOutError", "setError")
    _write(tmp_path, "src/a.tsx",
           "export function A() {\n  const f = (err) => {\n"
           + side_a + "  };\n}\n")
    _write(tmp_path, "src/b.tsx",
           "export function B() {\n  const f = (err) => {\n"
           + side_b + "  };\n}\n")
    assert _jscpd(tmp_path, [("src/a.tsx", 3, "src/b.tsx", 3, 5)]) == []


# Expected classification for jscpd import utc now fragment: excluded.
def test_jscpd_import_utc_now_fragment_dropped(tmp_path):
    side_a = ("from sqlalchemy.orm import Mapped, mapped_column\n"
              "\n"
              "from app.core.db import Base\n"
              "\n\n"
              "def _utc_now() -> datetime:\n"
              "    return datetime.now(UTC)\n")
    side_b = side_a.replace(
        "from sqlalchemy.orm import Mapped, mapped_column",
        "from sqlalchemy.orm import Mapped, Mapper, mapped_column")
    _write(tmp_path, "src/a.py", side_a)
    _write(tmp_path, "src/b.py", side_b)
    assert _jscpd(tmp_path, [("src/a.py", 1, "src/b.py", 1, 7)]) == []


# Expected classification for jscpd error class cluster kept once: Low.
def test_jscpd_error_class_cluster_kept_once_low(tmp_path):
    # The same error-class __init__ in many files is one
    # boilerplate unit: reported once at Low, not dropped and
    # not pairwise.
    # Called by test_jscpd_error_class_cluster_kept_once_low. Inputs: name, label.
    def error_file(name, label):
        return (
            f"class {name}(Exception):\n"
            f'    """{label} domain error."""\n'
            "\n"
            "    def __init__(self, code: str,"
            " status_code: int) -> None:\n"
            "        super().__init__(code)\n"
            "        self.code = code\n"
            "        self.status_code = status_code\n")
    clones = []
    names = ["Alpha", "Beta", "Gamma", "Delta"]
    for name in names:
        _write(tmp_path, f"src/{name.lower()}.py",
               error_file(f"{name}Error", name))
    for i in range(len(names) - 1):
        clones.append((f"src/{names[i].lower()}.py", 4,
                       f"src/{names[i + 1].lower()}.py", 4, 4))
    findings = _jscpd(tmp_path, clones)
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# Expected classification for jscpd jsx form field unit: Low.
def test_jscpd_jsx_form_field_unit_kept_low(tmp_path):
    # A duplicated email field is a real UI unit even though
    # its lines are declaration-shaped and the handlers differ.
    field_a = ("      <label>\n"
               "        {t(\"auth.email\")}\n"
               "        <input\n"
               "          type=\"email\"\n"
               "          name=\"email\"\n"
               "          autoComplete=\"email\"\n"
               "          value={email}\n"
               "          onChange={(e) => setEmail(e.target.value)}\n"
               "          required\n"
               "        />\n"
               "      </label>\n")
    field_b = field_a.replace(
        "onChange={(e) => setEmail(e.target.value)}",
        "onChange={(e) => {\n"
        "            setEmail(e.target.value);\n"
        "            setErrors({});\n"
        "          }}")
    _write(tmp_path, "src/LoginForm.tsx",
           "export function LoginForm() {\n  return (\n    <form>\n"
           + field_a + "    </form>\n  );\n}\n")
    _write(tmp_path, "src/RegisterForm.tsx",
           "export function RegisterForm() {\n  return (\n    <form>\n"
           + field_b + "    </form>\n  );\n}\n")
    findings = _jscpd(tmp_path, [(
        "src/LoginForm.tsx", 4, "src/RegisterForm.tsx", 4, 11)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# Check that jscpd small logic clone two lines kept.
def test_jscpd_small_logic_clone_two_lines_kept(tmp_path):
    body = "    total = compute(value)\n    return total + 1\n"
    _write(tmp_path, "src/a.py", "def a(value):\n" + body)
    _write(tmp_path, "src/b.py", "def b(value):\n" + body)
    findings = _jscpd(tmp_path, [("src/a.py", 1, "src/b.py", 1, 3)])
    assert len(findings) == 1
    assert findings[0].severity == "Low"


# --------------------------------- residual 4: severity scale

# Expected classification for jscpd scaffold span not: Medium.
def test_jscpd_scaffold_span_not_medium(tmp_path):
    # Long screen-scaffold span: hook bindings, effect frame
    # and generic setters shared, bodies unlike. Low, never
    # Medium on span/frame lines.
    # Called by test_jscpd_scaffold_span_not_medium. Inputs: name, fetch, setter. Returns
    # '\n'.join(lines) + '\n'.
    def screen(name, fetch, setter):
        lines = [
            f"export function {name}Screen() {{",
            "  const { palette, fonts } = useTheme();",
            "  const styles = makeStyles(palette, fonts);",
            "  const { t, i18n } = useTranslation();",
            "  const [data, setData] = useState(null);",
            "  const [error, setError] = useState(null);",
            "  const [loading, setLoading] = useState(true);",
            "  useEffect(() => {",
            "    let active = true;",
            f"    void {fetch}().then(",
            "      (loaded) => {",
            "        if (active) {",
            f"          {setter}(loaded);",
            "          setLoading(false);",
            "        }",
            "      },",
            "      (err) => {",
            "        if (active) {",
            "          setError(err);",
            "          setLoading(false);",
            "        }",
            "      },",
            "    );",
            "    return () => {",
            "      active = false;",
            "    };",
            "  }, []);",
        ]
        # Divergent screen body between the shared frame:
        # different derived values, handlers and sections
        # (member names and shapes differ, not just locals).
        if name == "Alpha":
            lines += [f"  const alpha_{i} = data?.rows"
                      f".filter((row) => row.score > {i})"
                      f".map((row) => row.label);"
                      for i in range(10)]
            lines += [f"  const onAlpha{i} = () =>"
                      f" navigate.toDetail(data?.id, {i});"
                      for i in range(8)]
        else:
            lines += [f"  const beta_{i} = summary.totals"
                      f".reduce((acc, entry) => acc + entry.{i}, 0);"
                      for i in range(10)]
            lines += [f"  const onBeta{i} = () =>"
                      f" dialogs.openSheet({{ section: {i} }});"
                      for i in range(8)]
        lines.append("  return null;")
        lines.append("}")
        return "\n".join(lines) + "\n"
    _write(tmp_path, "src/A.tsx", screen("Alpha", "fetchAlpha",
                                         "setData"))
    _write(tmp_path, "src/B.tsx", screen("Beta", "fetchBeta",
                                         "setData"))
    findings = _jscpd(tmp_path, [("src/A.tsx", 1, "src/B.tsx", 1, 50)])
    assert all(f.severity == "Low" for f in findings), findings


# Expected classification for jscpd dense unit: Medium.
def test_jscpd_dense_unit_medium(tmp_path):
    # A copied error class: >=15 identical lines forming one
    # dense unit, many declaration-shaped. Medium.
    body = (
        "export interface ApiErrorShape {\n"
        "  error?: string;\n"
        "  message: string;\n"
        "  message_ur?: string;\n"
        "  request_id?: string;\n"
        "}\n"
        "export class ApiError extends Error {\n"
        "  readonly code: string;\n"
        "  readonly messageUr: string;\n"
        "  readonly requestId: string;\n"
        "  readonly status: number;\n"
        "  constructor(payload: ApiErrorShape, status: number) {\n"
        "    super(payload.message);\n"
        "    this.code = payload.error ?? \"unknown_error\";\n"
        "    this.messageUr = payload.message_ur ?? payload.message;\n"
        "    this.requestId = payload.request_id ?? \"-\";\n"
        "    this.status = status;\n"
        "  }\n"
        "  localizedMessage(language: string | undefined): string {\n"
        "    return language === \"ur\" && this.messageUr"
        " ? this.messageUr : this.message;\n"
        "  }\n"
        "}\n")
    _write(tmp_path, "src/a.ts", body)
    _write(tmp_path, "src/b.ts", body)
    findings = _jscpd(tmp_path, [("src/a.ts", 1, "src/b.ts", 1, 22)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"


# Expected classification for jscpd dense jsx unit: Medium.
def test_jscpd_dense_jsx_unit_medium(tmp_path):
    # A copied pill-row JSX unit: >=15 identical lines, mostly
    # JSX frame. Medium.
    body = (
        "      {sectors.length > 0 ? (\n"
        "        <div className=\"pill-row\">\n"
        "          <button\n"
        "            type=\"button\"\n"
        "            className=\"pill\"\n"
        "            aria-pressed={sector === null}\n"
        "            onClick={() => setSector(null)}\n"
        "          >\n"
        "            {t(\"companies.allSectors\")}\n"
        "          </button>\n"
        "          {sectors.map((sectorName) => (\n"
        "            <button\n"
        "              key={sectorName}\n"
        "              type=\"button\"\n"
        "              className=\"pill\"\n"
        "              aria-pressed={sector === sectorName}\n"
        "              onClick={() => setSector(sectorName)}\n"
        "            >\n"
        "              {sectorName}\n"
        "            </button>\n"
        "          ))}\n"
        "        </div>\n"
        "      ) : null}\n")
    _write(tmp_path, "src/A.tsx",
           "export function A() {\n  return (\n    <div>\n"
           + body + "    </div>\n  );\n}\n")
    _write(tmp_path, "src/B.tsx",
           "export function B() {\n  return (\n    <div>\n"
           + body + "    </div>\n  );\n}\n")
    findings = _jscpd(tmp_path, [("src/A.tsx", 4, "src/B.tsx", 4, 23)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"


# Check that jscpd absolute substantive medium in long span.
def test_jscpd_absolute_substantive_medium_in_long_span(tmp_path):
    # >=15 identical logic lines inside a longer, partly
    # divergent span is Medium even at moderate density.
    logic = "".join(
        f"    total = total + step_{i}(value, scale)\n"
        for i in range(16))
    filler_a = "".join(f"    alpha_{i} = alpha_{i} + {i}\n"
                       for i in range(20))
    filler_b = "".join(f"    beta_{i} = beta_{i} * {i + 2}\n"
                       for i in range(20))
    _write(tmp_path, "src/a.py",
           "def a(value, scale):\n" + filler_a + logic
           + "    return total\n")
    _write(tmp_path, "src/b.py",
           "def b(value, scale):\n" + filler_b + logic
           + "    return total\n")
    findings = _jscpd(tmp_path, [("src/a.py", 1, "src/b.py", 1, 38)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"


# Expected classification for jscpd small exact clone: Low.
def test_jscpd_small_exact_clone_low(tmp_path):
    # A 9-10 line exact clone with a few code lines is Low on
    # the documented scale (Medium needs the paths above).
    body = (
        "  const indicatorLabel = (id: string) =>\n"
        "    KNOWN_IDS.has(id) ? t(`market.${id}`)"
        " : t(\"market.unknown\");\n"
        "  const unitLabel = (unit: string) => {\n"
        "    const normalized = unit.trim().toLowerCase();\n"
        "    return KNOWN_UNITS.has(normalized)\n"
        "      ? t(`market.units.${normalized}`)\n"
        "      : t(\"market.units.unknown\");\n"
        "  };\n")
    _write(tmp_path, "src/a.tsx",
           "export function A() {\n" + body + "  return null;\n}\n")
    _write(tmp_path, "src/b.tsx",
           "export function B() {\n" + body + "  return null;\n}\n")
    findings = _jscpd(tmp_path, [("src/a.tsx", 2, "src/b.tsx", 2, 8)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"
