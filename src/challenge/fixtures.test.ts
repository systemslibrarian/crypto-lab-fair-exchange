/**
 * Shared browser/Python fixtures: games the page played. For each, the seed, every oracle
 * call each program made with the reply it got, and the outcome. The Python kit replays every
 * game through its OWN implementation (RFC 8032's Python Ed25519, hashlib SHA-256) and must
 * reproduce the naive and gradual replies byte for byte, and every program's moves and
 * outcome in all five exercises.
 * Regenerate with WRITE_FIXTURES=1 npx vitest run src/challenge/fixtures.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { createFxGame, EXERCISES, GAME_BYTES, type ExerciseId } from './fx-game';
import { control, worked, type Oracle } from './strategies';
import { hexOf } from '../fx/bytes';

const FILE = resolve('python/fixtures/cases.json');
type Call = { method: string; argument: unknown; reply: unknown };

async function record(id: ExerciseId, strategy: typeof worked, seed: Uint8Array) {
  const g = await createFxGame(id, { randomBytes: () => seed.slice() });
  const calls: Call[] = [];
  const spy: Record<string, (a?: unknown) => Promise<unknown>> = {};
  for (const [name, fn] of Object.entries(g.oracles as Record<string, (a: unknown) => Promise<unknown>>)) {
    spy[name] = async (a?: unknown) => {
      const reply = await fn(a);
      calls.push({ method: name, argument: a === undefined ? null : a, reply });
      return reply;
    };
  }
  const answer = await strategy(spy as unknown as Oracle);
  const out = await g.finish(g.parseResult(answer));
  return { calls, answer, won: out.won };
}

describe('shared browser/Python fixtures', () => {
  it('cases.json: real games, every oracle call and reply, and the outcome', { timeout: 60_000 }, async () => {
    if (process.env.WRITE_FIXTURES) {
      const cases = [];
      for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
        for (const s of [1, 2]) {
          const seed = Uint8Array.from({ length: GAME_BYTES }, (_, i) => (s * 101 + i * 29 + id.length * 7) & 255);
          cases.push({ exercise: id, seed: hexOf(seed), worked: await record(id, worked, seed), control: await record(id, control, seed) });
        }
      }
      writeFileSync(FILE, `${JSON.stringify({ cases }, null, 1)}\n`);
    }
    const data = JSON.parse(readFileSync(FILE, 'utf8')) as { cases: { exercise: ExerciseId; seed: string; worked: Awaited<ReturnType<typeof record>>; control: Awaited<ReturnType<typeof record>> }[] };
    expect(data.cases).toHaveLength(10);
    for (const c of data.cases) {
      const seed = Uint8Array.from(c.seed.match(/../g)!, (x) => parseInt(x, 16));
      for (const which of ['worked', 'control'] as const) {
        expect(await record(c.exercise, which === 'worked' ? worked : control, seed), `${c.exercise} ${which}`).toEqual(JSON.parse(JSON.stringify(c[which])));
      }
      expect(c.control.won).toBe(false);
    }
    const won = data.cases.map((c) => c.worked.won);
    expect(won.slice(0, 4)).toEqual([true, true, true, true]);
    expect(won.slice(6)).toEqual([false, false, true, true]);
  });
});
