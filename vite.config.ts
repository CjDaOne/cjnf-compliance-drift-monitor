import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

/**
 * Vite build & Vitest test configuration.
 * Enforces deterministic content-hashed output bundles for Vercel Edge deployment.
 */
export default defineConfig({
  plugins: [react()],
  build: {
    sourcemap: false, // Prevent source exposure in production PCI environments
    rollupOptions: {
      output: {
        manualChunks: {
          vendor: ['react', 'react-dom', '@supabase/supabase-js', 'zod'],
        },
      },
    },
  },
  test: {
    environment: 'node',
    globals: true,
  },
});
