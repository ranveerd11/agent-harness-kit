import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Matches GitHub Pages path for https://github.com/ranveerd11/shearpin
export default defineConfig({
  base: process.env.VITE_BASE_PATH ?? '/shearpin/',
  plugins: [react()],
  build: {
    target: 'es2022',
    outDir: 'dist',
    sourcemap: false,
  },
});
