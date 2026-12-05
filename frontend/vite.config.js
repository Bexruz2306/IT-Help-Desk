import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Dev rejimda /api so'rovlari FastAPI (8000-port) ga proksi qilinadi — brauzer uchun bitta origin
// (http://localhost:5173), shuning uchun cookie va CSRF tekshiruvi production'dagidek ishlaydi.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': { target: 'http://127.0.0.1:8000', changeOrigin: false },
    },
  },
  build: { outDir: 'dist', sourcemap: false },
});
