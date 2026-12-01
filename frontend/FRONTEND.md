# CodeScope Frontend

A single-page app for running CodeScope scans and reviewing findings. Built
with Vite + React + TypeScript, hand-rolled CSS, no UI kit.

## Run it

**Development mode** (hot reload; `/api` calls are proxied to the FastAPI
server on `http://127.0.0.1:8000`):

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173
```

**Production** — the built files are served by the backend itself on the same
origin, so no proxy or CORS setup is needed:

```bash
cd frontend
npm run build      # writes frontend/dist/
python -m codescope serve
```

## Rebuilding `dist/`

`dist/` is committed to git on purpose: `python -m codescope serve` must work
after a plain clone with no npm step. Whenever the frontend changes, rebuild
and commit the result:

```bash
cd frontend
npm run build
git add frontend/
```

## What the app does

One flow, three screens:

1. **Input** — GitHub URL field (validated inline before anything is sent),
   ZIP upload with drag & drop (non-.zip / empty / over-50 MB files are
   rejected inline with a plain-words reason), and three sample buttons
   (`sample-python`, `sample-js`, `sample-deps`).
2. **Progress** — stage list from the API with checkmarks, a spinner on the
   current stage, progress bar, ticking elapsed time, live file/finding
   counts, and a Cancel button that really cancels.
3. **Results** — summary cards (total, per severity, files scanned / in
   project / with findings, duration), severity and category breakdown bars,
   per-tool and per-rule counts, working filters (severity chips, tool and
   rule dropdowns, text search over file + message), an expandable findings
   table with per-row Apply (only when `safe_fix` is true, otherwise
   "Manual fix" + the suggestion) and Dismiss (local review decision, row
   visibly marked), a Re-scan button that shows the resolved/remaining
   comparison, and a "Start a new scan" reset. Scan warnings are shown in a
   visible box, never dropped. A scan with 0 findings shows an explicit
   empty state ("No findings — this project is clean") with the file counts.

Any failure — bad input, submit error, scan failure, refused fix, failed
re-scan, server unreachable — goes through one `ErrorPanel`: a plain-words
title, what happened, why, what to do next, Retry / Start over buttons, and
an expandable "Technical detail" section with the raw error. The page never
shows a blank screen or a stuck spinner.

Light and dark themes follow `prefers-color-scheme` by default; a header
toggle overrides it and persists in `localStorage`.

## API contract (same origin, relative `/api` paths)

| Call | Purpose |
| --- | --- |
| `GET /api/health` | `{"status":"ok"}` — checked once on load; a dead server shows a dismissible banner |
| `POST /api/scans` | JSON `{"source": "https://github.com/owner/repo"}` or multipart `file` (.zip) → `202 {job_id, status:"queued", source}` |
| `POST /api/scans/sample` | JSON `{"sample": "sample-python" \| "sample-js" \| "sample-deps"}` |
| `GET /api/scans/{job_id}` | Job status; polled every 1s while `queued`/`running`/`cancelling` |
| `GET /api/scans/{job_id}/results` | Full results once done (`409` if not done) |
| `POST /api/scans/{job_id}/apply` | `{"finding": N}` → `{applied, finding, reason, preview?}` |
| `POST /api/scans/{job_id}/rescan` | `{before_scan_id, after_scan_id, resolved, remaining, resolved_findings, remaining_findings}` |
| `POST /api/scans/{job_id}/cancel` | `{"status": "cancelled" \| "cancelling"}` |

Every error body is `{error, detail, what_to_do}` and is surfaced through the
error panel. No call is assumed to succeed.

## Files

- `src/api.ts` — typed API client, `ApiError`, GitHub-URL and ZIP validation
- `src/App.tsx` — screen state machine, 1s polling, theme, error handling
- `src/components/InputScreen.tsx` — hero, GitHub field, ZIP dropzone, samples
- `src/components/ProgressScreen.tsx` — stages, progress bar, live counts, cancel
- `src/components/ResultsScreen.tsx` — summary, breakdowns, filters, findings table, apply/dismiss, re-scan
- `src/components/ErrorPanel.tsx` — the one error panel for all failures
- `src/index.css` — all styling, light + dark themes
