import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The browser talks to /api on this server, which forwards to CyberShield without the
// /api prefix. That keeps everything on one origin (no CORS) and the session cookie private.
export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 3000,
    strictPort: true,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8010',
        rewrite: (path) => path.replace(/^\/api/, ''),
      },
    },
  },
})
