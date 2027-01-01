// Compressed-size budgets for the initial page and the newly deferred Python
// path. The historical 35/10 KiB limits continue to govern the index entry and
// its CSS; putting lazy Pyodide code into that initial budget would erase the
// distinction this rollout is required to measure. Deferred component/runtime
// chunks have their own fail-closed caps instead of disappearing from the gate.
import { readdirSync, readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { join } from 'node:path';

const BUDGETS = {
  'initial JS': 35 * 1024,
  'initial CSS': 10 * 1024,
  // Ed25519 and SHA-2 (@noble), loaded with exhibit 01. Its own chunk, so the index entry's
  // historical 35 KiB budget still measures only this lab's page code.
  'initial crypto JS': 18 * 1024,
  // BLS12-381: the pairing, tower fields and hash-to-curve, with this lab's BLS/VES and exchange
  // modules. Loaded only with exhibits 03–04 or the Challenge.
  'deferred pairing JS': 26 * 1024,
  'deferred exhibit JS': 8 * 1024,
  // This lab's Challenge chunk carries the five-exercise game and src/reading.json (six annotated
  // papers), which no eagerly loaded exhibit imports.
  'deferred Challenge JS': 12 * 1024,
  'deferred Challenge kit JS': 25 * 1024,
  'deferred Challenge CSS': 5 * 1024,
  'deferred Python loader JS': 10 * 1024,
}; // gzip bytes
const assetsDir = join('dist', 'assets');

let files;
try {
  files = readdirSync(assetsDir);
} catch {
  console.error('No dist/assets — run `npm run build` first.');
  process.exit(1);
}

const totals = Object.fromEntries(Object.keys(BUDGETS).map((key) => [key, 0]));
const seen = Object.fromEntries(Object.keys(BUDGETS).map((key) => [key, 0]));
let unbudgeted = 0;
for (const f of files) {
  const bucket = /^index-.*\.js$/.test(f) ? 'initial JS'
    : /^index-.*\.css$/.test(f) ? 'initial CSS'
    : /^noble-.*\.js$/.test(f) ? 'initial crypto JS'
    : /^pairing-.*\.js$/.test(f) ? 'deferred pairing JS'
    : /^(optimisticPanel|ttpPanel)-.*\.js$/.test(f) ? 'deferred exhibit JS'
      : /^student-challenge-.*\.js$/.test(f) ? 'deferred Challenge JS'
        : /^challenge-kit-.*\.js$/.test(f) ? 'deferred Challenge kit JS'
        : /^student-challenge-.*\.css$/.test(f) ? 'deferred Challenge CSS'
          : /^runtime-.*\.js$/.test(f) ? 'deferred Python loader JS'
            : null;
  if (!bucket) {
    // Every script must be in a budget: an unbudgeted chunk is weight nobody measures.
    if (f.endsWith('.js')) { console.log(`FAIL unbudgeted script chunk: ${f}`); unbudgeted += 1; }
    continue;
  }
  const gz = gzipSync(readFileSync(join(assetsDir, f))).length;
  totals[bucket] += gz;
  seen[bucket] += 1;
  console.log(`  ${f}: ${(gz / 1024).toFixed(2)} kB gzip`);
}

let failed = unbudgeted > 0;
for (const [bucket, used] of Object.entries(totals)) {
  const budget = BUDGETS[bucket];
  const exactCount = bucket.startsWith('initial ') || bucket === 'deferred pairing JS' ? 1 : bucket === 'deferred exhibit JS' ? 2 : null;
  const present = exactCount === null ? seen[bucket] >= 1 : seen[bucket] === exactCount;
  const ok = present && used <= budget;
  failed ||= !ok;
  console.log(
    `${ok ? 'OK  ' : 'FAIL'} ${bucket}: ${(used / 1024).toFixed(2)} kB / ${(budget / 1024).toFixed(0)} kB gzip budget (${seen[bucket]} chunk${seen[bucket] === 1 ? '' : 's'})`,
  );
}
process.exit(failed ? 1 : 0);
