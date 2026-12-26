import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'path'
import http from 'node:http'

/**
 * Find the running GitShield backend so the dev server always talks to the
 * right API (several services can occupy port 8080 on the same machine).
 * The probe asks for /api/features and only accepts a GitShield-shaped answer.
 */
function probeGitShieldApi(port: number, timeoutMs = 1200): Promise<boolean> {
  return new Promise((resolve) => {
    let settled = false
    const done = (ok: boolean) => {
      if (!settled) {
        settled = true
        resolve(ok)
      }
    }
    const req = http.get(
      { host: '127.0.0.1', port, path: '/api/features', timeout: timeoutMs },
      (res) => {
        let body = ''
        res.on('data', (chunk) => {
          body += chunk
          if (body.length > 20000) req.destroy()
        })
        res.on('end', () => done((res.statusCode || 0) === 200 && /"features"\s*:/.test(body)))
      },
    )
    req.on('timeout', () => {
      req.destroy()
      done(false)
    })
    req.on('error', () => done(false))
  })
}

async function resolveApiTarget(): Promise<string> {
  const explicit = process.env.VITE_API_PROXY_TARGET
  if (explicit) return explicit
  const candidates = [
    process.env.DASHBOARD_PORT,
    process.env.GITSHIELD_PORT,
    '8080',
  ].filter(Boolean) as string[]
  for (const candidate of candidates) {
    const port = Number(candidate)
    if (!port) continue
    if (await probeGitShieldApi(port)) return `http://127.0.0.1:${port}`
  }
  return 'http://127.0.0.1:8080'
}

export default defineConfig(async () => {
  const apiTarget = await resolveApiTarget()

  return {
    plugins: [react()],
    resolve: {
      alias: {
        '@': path.resolve(__dirname, './src'),
        '@components': path.resolve(__dirname, './src/components'),
        '@hooks': path.resolve(__dirname, './src/hooks'),
        '@store': path.resolve(__dirname, './src/store'),
        '@api': path.resolve(__dirname, './src/api'),
        '@types': path.resolve(__dirname, './src/types'),
        '@utils': path.resolve(__dirname, './src/utils'),
      },
    },
    server: {
      // 3001 keeps this dashboard clear of the git-shield security-audit UI on 3000.
      // Override with VITE_DEV_PORT when a different port is free.
      port: Number(process.env.VITE_DEV_PORT || 3001),
      strictPort: false,
      proxy: {
        '/api': {
          // auto-detected GitShield backend (override with VITE_API_PROXY_TARGET)
          target: apiTarget,
          changeOrigin: true,
          rewrite: (requestPath) => requestPath.replace(/^\/api/, '/api'),
        },
      },
    },
    build: {
      outDir: 'dist',
      sourcemap: true,
      rollupOptions: {
        output: {
          manualChunks: {
            vendor: ['react', 'react-dom', 'react-router-dom'],
            charts: ['recharts'],
            query: ['@tanstack/react-query'],
            state: ['zustand'],
          },
        },
      },
    },
  }
})
