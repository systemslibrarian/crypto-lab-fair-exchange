import { defineConfig, configDefaults } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

// base must match the GitHub Pages project subpath: https://<user>.github.io/crypto-lab-fair-exchange/
export default defineConfig({
  base: '/crypto-lab-fair-exchange/',
  plugins: [
    pyodideAssets(),
    pythonKit({ fileName: 'fair-exchange-python-kit.zip', prefix: 'fair-exchange-python-kit' }),
  ],
  build: {
    sourcemap: true,
    rollupOptions: {
      input: { index: 'index.html' },
      output: {
        // The shared Challenge component (Hidden Bit's experiments module) loads only with the
        // Challenge tab, so it gets its own deferred chunk and scripts/size-budget.mjs its own budget.
        // So do BLS12-381 ('pairing') and Ed25519/SHA-2 ('noble'); each has its own budget too.
        manualChunks: (id) => {
          if (/crypto-lab-hidden-bit\/src\/experiments\/.*\.ts$/.test(id)) return 'challenge-kit';
          // BLS12-381 (pairing, tower fields, hash-to-curve) loads only with exhibits 03–04 and the Challenge.
          if (/@noble\/curves\/(bls12-381|abstract\/(bls|tower|weierstrass|hash-to-curve))\.js$/.test(id) || /src\/fx\/(bls|optimistic)\.ts$/.test(id)) return 'pairing';
          // Ed25519 and SHA-2, used from the first exhibit on.
          if (/@noble\//.test(id)) return 'noble';
          return undefined;
        },
      },
    },
  },
  test: {
    // Colocated unit tests only; keep Playwright specs in e2e/ out of the Vitest run.
    include: ['src/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'e2e/**'],
  },
});
