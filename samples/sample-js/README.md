# sample-js — a small JavaScript project with KNOWN planted errors for CodeScope tests and end-to-end scans.

Planted errors (each one should be found by a named rule):
- R1: `app.js` calls `missingHelper()`, defined nowhere.
- R3: `formatDate()` is defined in both `app.js` and `utils.js`.
- R9: `dates.js` imports deprecated `moment` and actually uses it.
- R10: `app.js` fetches the old `https://api.acme-corp.com/v1/users` API URL.
- Duplication (jscpd): the `totalA()` block in `app.js` and the `totalB()` block in `utils.js` are identical code (different names, so no extra R3).
- Biome-fixable: unused variable `unusedVar` and unused import `path` in `app.js`.

`clean.js` has no planted errors: both of its functions are called correctly from `app.js`.
