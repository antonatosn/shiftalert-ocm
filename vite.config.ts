import { copyFileSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig, type Plugin } from 'vite';

const rootDir = dirname(fileURLToPath(import.meta.url));

function copyMv3AssetsPlugin(): Plugin {
  return {
    name: 'copy-mv3-assets',
    closeBundle() {
      const distDir = resolve(rootDir, 'dist');
      mkdirSync(distDir, { recursive: true });

      const manifestSrc = resolve(rootDir, 'manifest.json');
      if (existsSync(manifestSrc)) {
        copyFileSync(manifestSrc, resolve(distDir, 'manifest.json'));
      }

      const iconsSrcDir = resolve(rootDir, 'public', 'icons');
      const iconsDestDir = resolve(distDir, 'icons');
      if (existsSync(iconsSrcDir)) {
        mkdirSync(iconsDestDir, { recursive: true });
        for (const entry of readdirSync(iconsSrcDir)) {
          if (entry.endsWith('.png')) {
            copyFileSync(resolve(iconsSrcDir, entry), resolve(iconsDestDir, entry));
          }
        }
      }
    },
  };
}

export default defineConfig({
  base: './',
  publicDir: 'public',
  plugins: [react(), tailwindcss(), copyMv3AssetsPlugin()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    modulePreload: {
      polyfill: false,
    },
    rolldownOptions: {
      input: {
        'service-worker': resolve(rootDir, 'src/background/service-worker.ts'),
        popup: resolve(rootDir, 'src/ui/popup/popup.html'),
        sidepanel: resolve(rootDir, 'src/ui/sidepanel/sidepanel.html'),
        alert: resolve(rootDir, 'src/ui/alert/alert.html'),
        options: resolve(rootDir, 'src/ui/options/options.html'),
        offscreen: resolve(rootDir, 'src/offscreen/offscreen.html'),
      },
      output: {
        entryFileNames: (chunkInfo) => {
          if (chunkInfo.name === 'service-worker') {
            return 'service-worker.js';
          }
          return 'assets/[name]-[hash].js';
        },
        chunkFileNames: 'assets/[name]-[hash].js',
        assetFileNames: 'assets/[name]-[hash][extname]',
      },
    },
  },
});
