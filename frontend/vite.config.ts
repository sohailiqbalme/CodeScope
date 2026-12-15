/** Builds React sources into dist for server.py and proxies development API traffic to the local FastAPI process. */
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    // In dev mode, /api calls go to the FastAPI server on :8000 so the app
    // can be developed against the real backend with no CORS setup.
    // In production the built files are served by the backend itself on the
    // same origin, so no proxy is needed.
    proxy: {
      '/api': 'http://127.0.0.1:8000',
    },
  },
})
