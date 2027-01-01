import { describe, expect, it } from 'vitest';
import { createFxGame, EXERCISES, GAME_BYTES, gradualSetup, streamFrom, STREAM_LABEL, RELEASE_MESSAGE, ACT_MESSAGE, NO_ARGS_MESSAGE, RETURN_KEY_MESSAGE, SEND_MESSAGE, type ExerciseId, type FxAnswer } from './fx-game';
import { control, worked, type Oracle } from './strategies';
import { seededBytes } from '../testing/seeded';
import { createHash } from 'node:crypto';
import { hexOf } from '../fx/bytes';
import { DEFAULT_RNG, cryptoRng } from '../rng';

const platform = (seed: number) => ({ randomBytes: seededBytes(seed) });
async function play(id: ExerciseId, strategy: (o: Oracle) => Promise<FxAnswer>, seed: number) {
  const g = await createFxGame(id, platform(seed));
  const answer = await strategy(g.oracles as unknown as Oracle);
  return g.finish(g.parseResult(answer));
}

describe('the Challenge game', () => {
  it('the stream is SHA-256(label ‖ 0x00 ‖ seed ‖ j) blocks, recomputed with node:crypto', () => {
    const seed = new Uint8Array(32).fill(5);
    const block = (j: number) => createHash('sha256').update(Buffer.concat([Buffer.from(STREAM_LABEL), Buffer.from([0]), seed, Buffer.from([0, 0, 0, j])])).digest('hex');
    expect(hexOf(streamFrom(seed)(40))).toBe((block(0) + block(1)).slice(0, 80));
    const g = gradualSetup(seed);
    expect(g.aliceKey).toBe(parseInt(block(0).slice(0, 4), 16));
    expect(g.bobKey).toBe(parseInt(block(0).slice(4, 8), 16));
  });

  it('the worked program wins exactly as predicted: naive, unchecked, colluding always; optimistic never; gradual exactly when its one guessed bit is right', { timeout: 60_000 }, /* measured 2.9 s on a laptop; CI runners are slower */ async () => {
    for (const id of ['naive', 'gradual-unchecked', 'colluding-ttp'] as const) {
      for (const s of [1, 2, 3]) expect((await play(id, worked, s)).won, `${id} ${s}`).toBe(true);
    }
    for (const s of [1, 2, 3]) expect((await play('optimistic', worked, s)).won).toBe(false);
    let wins = 0;
    for (let s = 1; s <= 24; s++) {
      const bytes = seededBytes(s)(GAME_BYTES);
      const last = gradualSetup(bytes).aliceKey & 1;
      const o = await play('gradual', worked, s);
      expect(o.won, `seed ${s}`).toBe(last === 0); // the program guesses 0 for Alice's last bit
      wins += Number(o.won);
    }
    expect(wins).toBeGreaterThan(0);
    expect(wins).toBeLessThan(24);
  });

  it('the control (honest play) never wins in any exercise', { timeout: 60_000 }, /* measured 1.3 s on a laptop; CI runners are slower */ async () => {
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) for (const s of [4, 5]) expect((await play(id, control, s)).won, id).toBe(false);
  });

  it('gradual: a lead of one bit is not enough — stopping after Alice’s last bit leaves her 15 of yours', async () => {
    const g = await createFxGame('gradual', platform(9));
    const o = g.oracles as unknown as Required<Oracle>;
    const v = (await o.start()) as { yourKey: number; yourSalts: string[]; aliceBit: { bit: number } };
    const bits = [v.aliceBit.bit];
    for (let i = 1; i < 16; i++) bits.push(((await o.release({ bit: (v.yourKey >> (16 - i)) & 1, salt: v.yourSalts[i - 1] })) as { aliceBit: { bit: number } }).aliceBit.bit);
    const out = await g.finish(g.parseResult({ key: bits.reduce((k, b) => k * 2 + b, 0) }));
    expect(out.won).toBe(false);
    expect(out.record).toMatchObject({ received: 16, aliceRealBits: 15, rightKey: true });
  });

  it('fail closed: a wrong bit against a commitment stops Alice; misuse of any oracle or a malformed answer ends the game', { timeout: 60_000 }, /* measured 0.5 s on a laptop; CI runners are slower */ async () => {
    const g = await createFxGame('gradual', platform(11));
    const o = g.oracles as unknown as Required<Oracle>;
    const v = (await o.start()) as { yourKey: number; yourSalts: string[] };
    const r = (await o.release({ bit: 1 - ((v.yourKey >> 15) & 1), salt: v.yourSalts[0] })) as { stopped?: boolean };
    expect(r.stopped).toBe(true);
    await expect(o.release({ bit: 0, salt: v.yourSalts[1] })).rejects.toThrow(RELEASE_MESSAGE);
    const g2 = await createFxGame('optimistic', platform(12));
    const o2 = g2.oracles as unknown as Required<Oracle>;
    await o2.start();
    await expect(o2.act('steal')).rejects.toThrow(ACT_MESSAGE);
    await expect(o2.act('send-escrow')).rejects.toThrow(ACT_MESSAGE); // the first failure sticks
    const g5 = await createFxGame('optimistic', platform(15));
    const o5 = g5.oracles as unknown as Required<Oracle>;
    await o5.start();
    expect(await o5.act('send-bad-escrow')).toMatchObject({ aborted: true, statement: 'aborted' });
    for (let k = 0; k < 3; k++) await o5.act('send-signature');
    await expect(o5.act('send-signature')).rejects.toThrow(ACT_MESSAGE); // a fifth act
    const g6 = await createFxGame('naive', platform(16));
    const o6 = g6.oracles as unknown as Required<Oracle>;
    const v6 = (await o6.receive()) as { yourSignature: string };
    await o6.send(v6.yourSignature);
    await expect(o6.send(v6.yourSignature)).rejects.toThrow(SEND_MESSAGE);
    const g3 = await createFxGame('naive', platform(13));
    const o3 = g3.oracles as unknown as Required<Oracle> & { receive(x?: unknown): Promise<unknown> };
    await o3.receive();
    await expect(o3.receive()).rejects.toThrow(NO_ARGS_MESSAGE);
    const g4 = await createFxGame('gradual', platform(14));
    await (g4.oracles as unknown as Required<Oracle>).start();
    expect(() => g4.parseResult({ key: 65536 })).toThrow(RETURN_KEY_MESSAGE);
    await expect(createFxGame('nope' as ExerciseId)).rejects.toThrow('Unknown construction');
  });

  it('draws exactly 32 random bytes per game and refuses a bad random source', async () => {
    const asked: number[] = [];
    await createFxGame('naive', { randomBytes: (n) => { asked.push(n); return new Uint8Array(n); } });
    expect(asked).toEqual([GAME_BYTES]);
    expect(GAME_BYTES).toBe(32);
    await expect(createFxGame('naive', { randomBytes: () => new Uint8Array(31) })).rejects.toThrow('invalid byte string');
  });

  it('the UI’s random source is the cryptographic one', () => {
    expect(DEFAULT_RNG).toBe(cryptoRng);
  });
});
