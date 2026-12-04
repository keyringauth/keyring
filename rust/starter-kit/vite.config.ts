import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import laravel from 'laravel-vite-plugin'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [
    // Writes public/hot while the dev server runs, and the build to
    // public/build with its manifest, which Laravel for Rust's `vite()` reads.
    laravel({
      input: ['resources/css/app.css', 'resources/js/app.tsx'],
      refresh: ['resources/views/**'],
    }),
    react(),
    tailwindcss(),
  ],
  resolve: {
    alias: {
      '@': '/resources/js',
    },
    // One copy of each, whichever copy of @keyringjs/keyring imports them:
    // a local package brings its own node_modules along.
    dedupe: ['react', 'react-dom', '@inertiajs/core', '@inertiajs/react'],
  },
  server: {
    host: '127.0.0.1',
  },
})
