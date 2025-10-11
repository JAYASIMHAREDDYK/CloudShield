import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwind from '@tailwindcss/vite';

export default defineConfig({
  plugins: [react(), tailwind()],
  server: {
    proxy: Object.fromEntries(['/api', '/app-api', '/health', '/docs', '/openapi.json', '/socket.io'].map(path =>
      [path, { target: 'http://127.0.0.1:8080', ws: path === '/socket.io', changeOrigin: false }])),
  },
});
