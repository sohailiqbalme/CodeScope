# Pytest regression coverage for normalizer. Fixtures supply the inputs. Tests return no value and
# report mismatches through assertions.
"""Regression tests for audit round 4 (jscpd scaffold/severity).

Both directions: declaration/signature/JSX-closing/import
scaffold and generic fragments must drop, inflated spans must
not reach Medium, boilerplate duplicates must cluster — and
real duplicated logic (including a large duplicated
declaration/config surface) must still fire at honest
severity. Fixtures are synthetic clone pairs.
"""
import json

from codescope import normalizer


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_jscpd_imports_only_dropped, test_jscpd_signature_only_dropped. Inputs: root, rel,
# text. Returns path. Writes files.
def _write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


# Convert the synthetic clone pairs to findings using the production normalizer.
# Called by test_jscpd_imports_only_dropped, test_jscpd_signature_only_dropped. Inputs: root,
# clones. Returns normalize result.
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


_LOGIC = "".join(
    f"    total = total + step_{i}(value, scale)\n"
    for i in range(12))


# Check that jscpd declaration scaffold dropped logic kept.
def test_jscpd_declaration_scaffold_dropped_logic_kept(tmp_path):
    fields = (
        "    name: str\n"
        "    code: str\n"
        "    amount: Decimal\n"
        "    currency: str = \"USD\"\n"
        "    active: bool = True\n"
        "    retries: int = 0\n"
        "    note: str | None = None\n"
        "    tags: list[str] = field(default_factory=list)\n")
    _write(tmp_path, "src/a.py",
           "class Alpha:\n" + fields + "\n\ndef work_a(value):\n"
           + _LOGIC + "    return total\n")
    _write(tmp_path, "src/b.py",
           "class Beta:\n" + fields + "\n\ndef work_b(value):\n"
           + _LOGIC + "    return total\n")
    # Dataclass-field scaffold only: not duplicated logic.
    assert _jscpd(tmp_path, [("src/a.py", 1, "src/b.py", 1, 9)]) == []
    # The identical logic body below it is real duplication.
    kept = _jscpd(tmp_path, [("src/a.py", 12, "src/b.py", 12, 13)])
    assert len(kept) == 1 and kept[0].severity == "Medium"


# Expected classification for jscpd orm and type fields: excluded.
def test_jscpd_orm_and_type_fields_dropped(tmp_path):
    columns = (
        "    id: Mapped[str] = mapped_column(String(36), "
        "primary_key=True)\n"
        "    owner_id: Mapped[str] = mapped_column(String(36))\n"
        "    created_at: Mapped[datetime] = mapped_column(\n"
        "        DateTime(timezone=True), nullable=False)\n"
        "    payload: Mapped[dict] = mapped_column(JSON, "
        "nullable=False)\n")
    _write(tmp_path, "src/a.py", "class Alpha:\n" + columns)
    _write(tmp_path, "src/b.py", "class Beta:\n" + columns)
    assert _jscpd(tmp_path, [("src/a.py", 1, "src/b.py", 1, 6)]) == []

    type_fields = "".join(
        f"  field_{i}: string;\n" for i in range(8))
    _write(tmp_path, "src/a.ts",
           "export type Alpha = {\n" + type_fields + "};\n")
    _write(tmp_path, "src/b.ts",
           "export type Beta = {\n" + type_fields + "};\n")
    assert _jscpd(tmp_path, [("src/a.ts", 1, "src/b.ts", 1, 10)]) == []


# Expected classification for jscpd large declaration surface kept: Medium.
def test_jscpd_large_declaration_surface_kept_medium(tmp_path):
    # A large identical type/config surface is a real duplicated
    # surface that drifts, not scaffold.
    fields = "".join(
        f"  token_{i}: string;\n" for i in range(20))
    body = "export interface Palette {\n" + fields + "}\n"
    _write(tmp_path, "src/a.ts", body)
    _write(tmp_path, "src/b.ts", body)
    kept = _jscpd(tmp_path, [("src/a.ts", 1, "src/b.ts", 1, 22)])
    assert len(kept) == 1 and kept[0].severity == "Medium"


# Expected classification for jscpd signature only: excluded.
def test_jscpd_signature_only_dropped(tmp_path):
    signature = (
        "def validate_record(\n"
        "    record: Record | Mapping[str, object],\n"
        "    *,\n"
        "    strict: bool = True,\n"
        "    limit: int = 10,\n"
        ") -> bool:\n")
    _write(tmp_path, "src/a.py",
           signature + "    return check_alpha(record)\n")
    _write(tmp_path, "src/b.py",
           signature.replace("validate_record", "validate_entry")
           + "    return check_beta(record)\n")
    assert _jscpd(tmp_path, [("src/a.py", 1, "src/b.py", 1, 6)]) == []


# Expected classification for jscpd jsx closing scaffold: excluded.
def test_jscpd_jsx_closing_scaffold_dropped(tmp_path):
    closing = (
        "        </button>\n"
        "      </li>\n"
        "    ))}\n"
        "    </ul>\n"
        "  </div>\n"
        "  );\n"
        "}\n")
    _write(tmp_path, "src/a.tsx",
           "export function A() {\n  return (\n    <ul>\n"
           + closing)
    _write(tmp_path, "src/b.tsx",
           "export function B() {\n  return (\n    <ul>\n"
           + closing)
    assert _jscpd(tmp_path, [("src/a.tsx", 4, "src/b.tsx", 4, 7)]) == []


# Expected classification for jscpd imports only: excluded.
def test_jscpd_imports_only_dropped(tmp_path):
    imports = (
        "from helpers import (\n"
        "    parse_amount,\n"
        "    parse_date,\n"
        "    parse_volume,\n"
        "    build_record,\n"
        "    ProviderClient,\n"
        ")\n")
    _write(tmp_path, "src/a.py", imports + "\nvalue = 1\n")
    _write(tmp_path, "src/b.py", imports + "\nvalue = 2\n")
    assert _jscpd(tmp_path, [("src/a.py", 1, "src/b.py", 1, 7)]) == []


# Expected classification for jscpd generic effect fragment: excluded.
def test_jscpd_generic_effect_fragment_dropped(tmp_path):
    fragment_a = (
        "  useEffect(() => {\n"
        "    let active = true;\n"
        "    void loadAlphaRecords(alphaFilter, alphaPage)\n"
        "      .then((records) => setAlphaRecords(records));\n"
        "    return () => {\n"
        "      active = false;\n"
        "    };\n"
        "  }, [attempt]);\n")
    fragment_b = (
        "  useEffect(() => {\n"
        "    let active = true;\n"
        "    void fetchBetaSummary(betaRegion, betaWindow)\n"
        "      .then((summary) => setBetaSummary(summary));\n"
        "    return () => {\n"
        "      active = false;\n"
        "    };\n"
        "  }, [attempt]);\n")
    _write(tmp_path, "src/a.tsx",
           "export function A() {\n" + fragment_a + "}\n")
    _write(tmp_path, "src/b.tsx",
           "export function B() {\n" + fragment_b + "}\n")
    assert _jscpd(tmp_path, [("src/a.tsx", 2, "src/b.tsx", 2, 8)]) == []


# Expected classification for jscpd dict mapping is low not: Medium.
def test_jscpd_dict_mapping_is_low_not_medium(tmp_path):
    entries = "".join(
        f'        "{name}": record.{name},\n'
        for name in ("alpha", "beta", "gamma", "delta", "epsilon",
                     "zeta", "eta", "theta", "iota", "kappa"))
    body = "def to_dict(record):\n    return {\n" + entries + "    }\n"
    _write(tmp_path, "src/a.py", body)
    _write(tmp_path, "src/b.py", body)
    kept = _jscpd(tmp_path, [("src/a.py", 1, "src/b.py", 1, 13)])
    assert len(kept) == 1 and kept[0].severity == "Low"


# Expected classification for jscpd inflated span not: Medium.
def test_jscpd_inflated_span_not_medium(tmp_path):
    # A long claimed span sharing only a generic cleanup
    # fragment: exact-common substance is small, so no Medium
    # (and no inflated line claim).
    side_a = "".join(
        f"  const alpha_{i} = computeAlpha(input_{i}, option_{i});\n"
        for i in range(18))
    side_b = "".join(
        f"  const beta_{i} = computeBeta(source_{i}, setting_{i});\n"
        for i in range(18))
    cleanup = (
        "  return () => {\n"
        "    active = false;\n"
        "  };\n")
    _write(tmp_path, "src/a.tsx",
           "export function A() {\n" + side_a + cleanup + "}\n")
    _write(tmp_path, "src/b.tsx",
           "export function B() {\n" + side_b + cleanup + "}\n")
    findings = _jscpd(tmp_path, [("src/a.tsx", 1, "src/b.tsx", 1, 22)])
    assert all(f.severity == "Low" for f in findings), findings
    for finding in findings:
        assert "(22 lines)" not in finding.message


# Check that jscpd boilerplate duplicate clusters.
def test_jscpd_boilerplate_duplicate_clusters(tmp_path):
    # The same error-class boilerplate in three files, reported
    # as two overlapping pairs, is ONE finding.
    # Called by test_jscpd_boilerplate_duplicate_clusters. Inputs: name, label.
    def error_file(name, label):
        return (
            f"class {name}(Exception):\n"
            f'    """{label} domain error."""\n'
            "\n"
            "    def __init__(self, code: str, "
            "status_code: int = 400) -> None:\n"
            "        super().__init__(code)\n"
            "        self.code = code\n"
            "        self.status_code = status_code\n")
    _write(tmp_path, "src/err_a.py", error_file("AlphaError", "Alpha"))
    _write(tmp_path, "src/err_b.py", error_file("BetaError", "Beta"))
    _write(tmp_path, "src/err_c.py", error_file("GammaError", "Gamma"))
    findings = _jscpd(tmp_path, [
        ("src/err_a.py", 1, "src/err_b.py", 1, 7),
        # Offset pair overlapping the first cluster's err_b
        # region by most of itself: same boilerplate text.
        ("src/err_b.py", 3, "src/err_c.py", 3, 5),
    ])
    assert len(findings) == 1, findings


# Check that jscpd distinct neighbouring clones stay separate.
def test_jscpd_distinct_neighbouring_clones_stay_separate(tmp_path):
    block_one = "".join(
        f"    alpha = alpha + first_step_{i}(value)\n"
        for i in range(6))
    block_two = "".join(
        f"    beta = beta * second_step_{i}(other)\n"
        for i in range(6))
    _write(tmp_path, "src/a.py",
           "def a_one(value):\n" + block_one
           + "def a_two(other):\n" + block_two)
    _write(tmp_path, "src/b.py", "def b_one(value):\n" + block_one)
    _write(tmp_path, "src/c.py", "def c_two(other):\n" + block_two)
    findings = _jscpd(tmp_path, [
        ("src/a.py", 2, "src/b.py", 2, 6),
        ("src/a.py", 8, "src/c.py", 2, 6),
    ])
    assert len(findings) == 2, findings
