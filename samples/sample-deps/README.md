# sample-deps — a project with KNOWN bad dependencies for CodeScope tests and end-to-end scans.

Planted errors (each one should be found by a named rule):
- F1 + R9: `nose==1.3.7` in `requirements.txt`, imported and used in `app.py` (deprecated; use pytest).
- F1: `pycrypto==2.6.1` in `requirements.txt`, imported and used in `app.py` (`from Crypto.Cipher import AES`; use pycryptodome).
- F1: `requests==2.18.0` in `requirements.txt` (old; a much newer version exists).
- F1 + R9: `moment` in `package.json`, imported and used in `main.js` (deprecated; use date-fns).
- F1: `lodash 3.10.0` in `package.json` (old; lodash 4.x exists).

`clean.py` has no planted errors: its function is called from `app.py`.
