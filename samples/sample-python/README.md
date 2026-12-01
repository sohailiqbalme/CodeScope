# sample-python — a small Python project with KNOWN planted errors for CodeScope tests and end-to-end scans.

Planted errors (each one should be found by a named rule):
- R1: `main.py` calls `undefined_function()`, defined nowhere.
- R2: `main.py` calls `greet_user("Sara", 30)` with 2 arguments; `helpers.py` defines it with 1.
- R4: `helpers.py` imports from `db.py` and `db.py` imports from `helpers.py` (circular import).
- R5: `dead_function()` in `helpers.py` is never called anywhere.
- R6: `main.py` calls banned `connect_db_v1()` (use `connect_db_v2` instead).
- R7: `main.py` reads `config["missing_key"]`, which is not in `config.json`.
- R8: `db.py` runs `SELECT * FROM payments ...`; `schema.sql` only creates the `users` table.
- B5: unreachable `print` after `return` in `early_return()` in `main.py`.
- B6: division by zero (`10 / 0`) in `main.py`.
- Complex function: `classify_score()` in `utils.py` has CCN > 15 (Lizard).
- Ruff-fixable: unused `import os` in `main.py` (F401).

`clean.py` has no planted errors: both of its functions are called correctly from `main.py`.
