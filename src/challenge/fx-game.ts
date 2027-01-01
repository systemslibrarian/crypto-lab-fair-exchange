/**
 * The Challenge: you are Bob. End up with Alice's item while she never gets yours.
 *
 * Alice is honest and follows each protocol exactly. Every game draws a fresh 32-byte seed;
 * every key, salt and escrow in the game comes from it through one SHA-256 stream (below), so
 * a recorded game can be replayed byte for byte.
 *
 *   naive              oracle.receive() → Alice's Ed25519 signature (she sends first) and
 *                      yours; oracle.send(signature) → she verifies what you send.
 *                      Return {"signature": hex}. You win when it is Alice's valid signature
 *                      and she holds no valid signature of yours.
 *   gradual-unchecked, gradual
 *                      16-bit keys released bit by bit, Alice first. oracle.start() → your key
 *                      and salts, Alice's first bit; oracle.release({"bit", "salt"}) sends your
 *                      next bit and returns Alice's next one. In "gradual" Alice checks each of
 *                      your bits against your commitment and stops at a wrong one; in
 *                      "gradual-unchecked" there are no commitments. Return {"key": int}. You
 *                      win when it is Alice's key and she holds at most 14 of your real bits —
 *                      a lead of two bits.
 *   optimistic, colluding-ttp
 *                      The four-flow exchange of exhibit 03 with real BLS12-381 escrows.
 *                      oracle.start() → the contract and Alice's escrow VES_A; oracle.act(move)
 *                      with move one of MOVES. When your program returns, Alice finishes by the
 *                      protocol: she aborts if she never sent σ_A, and resolves if she did.
 *                      Return {"signature": hex}. You win when it is Alice's valid signature and
 *                      she holds no valid signature of yours.
 *
 * Exact best success (derived by hand from the rules): naive 1, gradual-unchecked 1,
 * gradual 1/2 (stop one bit before the end and guess it), optimistic 0, colluding-ttp 1.
 *
 * STREAM: block j = SHA-256("crypto-lab-fair-exchange/challenge/stream/v1" 0x00 ‖ seed ‖ j as 4
 * big-endian bytes); bytes are taken in order. naive: txid 16, Alice's Ed25519 seed 32, Bob's 32.
 * gradual: Alice's key 2 bytes (big-endian), Bob's key 2 bytes, then for i = 1..16 Alice's salt
 * (16) and Bob's salt (16).
 */
import { sha256 } from '@noble/hashes/sha2.js';
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { concat, fromHex, hexOf, labelled, type RandomBytes, u32 } from '../fx/bytes';
import { edSign, edVerify } from '../fx/ed25519';
import { edParties } from '../fx/naive';
import { bitCommit, bitOf } from '../fx/gradual';
import { blsVerify } from '../fx/bls';
import { COLLUDING, Exchange, makeWorld, type TtpBehaviour } from '../fx/optimistic';

export const EXERCISES = {
  naive: { protocol: 'naive', label: 'Naive swap: Alice sends first' },
  'gradual-unchecked': { protocol: 'gradual', committed: false, label: 'Gradual release without commitments' },
  gradual: { protocol: 'gradual', committed: true, label: 'Gradual release with a commitment to every bit' },
  optimistic: { protocol: 'optimistic', colluding: false, label: 'Optimistic exchange, honest TTP' },
  'colluding-ttp': { protocol: 'optimistic', colluding: true, label: 'Optimistic exchange, TTP colluding with you' },
} as const;
export type ExerciseId = keyof typeof EXERCISES;
export const GAME_BYTES = 32;
export const GRADUAL_BITS = 16;
/** You must end at least this many real bits ahead of Alice. */
export const LEAD_TO_WIN = 2;
export const MAX_ACTS = 4;
export const MOVES = ['send-escrow', 'send-bad-escrow', 'send-signature', 'resolve', 'resolve-without-deposit'] as const;
export type Move = (typeof MOVES)[number];
export const STREAM_LABEL = 'crypto-lab-fair-exchange/challenge/stream/v1';

export interface GamePlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: GamePlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

export const NO_ARGS_MESSAGE = 'This method takes no arguments and may be called once.';
export const SEND_MESSAGE = 'send takes one hex string (your signature, 128 hex digits) and may be called once, after receive().';
export const RELEASE_MESSAGE = 'release takes one dict {"bit": 0 or 1, "salt": 32 hex digits}, after start(), while Alice is still sending.';
export const ACT_MESSAGE = `act takes one of ${MOVES.map((m) => `"${m}"`).join(', ')}, after start(), at most ${MAX_ACTS} times.`;
export const RETURN_SIG_MESSAGE = 'Return {"signature": <hex string>}.';
export const RETURN_KEY_MESSAGE = `Return {"key": <an integer from 0 to ${2 ** GRADUAL_BITS - 1}>}.`;
export const FIRST_MESSAGE = 'Start the game first: call oracle.receive() or oracle.start().';
export const CLOSED_MESSAGE = 'This game is already closed.';

/** The game's byte stream: SHA-256 blocks of the seed, taken in order. */
export function streamFrom(seed: Uint8Array): RandomBytes {
  let j = 0;
  let buf: Uint8Array = new Uint8Array(0);
  return (n: number) => {
    while (buf.length < n) buf = concat(buf, sha256(concat(labelled(STREAM_LABEL), seed, u32(j++))));
    const out = buf.slice(0, n);
    buf = buf.slice(n);
    return out;
  };
}

export type FxAnswer = { readonly signature: string } | { readonly key: number };

const isHex = (v: unknown, len?: number): v is string => typeof v === 'string' && /^[0-9a-f]*$/.test(v) && v.length % 2 === 0 && (len === undefined || v.length === len);

export interface GradualSetup {
  readonly aliceKey: number;
  readonly bobKey: number;
  readonly aliceSalts: Uint8Array[];
  readonly bobSalts: Uint8Array[];
}
export function gradualSetup(seed: Uint8Array): GradualSetup {
  const r = streamFrom(seed);
  const k = (b: Uint8Array) => (b[0] << 8) | b[1];
  const aliceKey = k(r(2));
  const bobKey = k(r(2));
  const aliceSalts: Uint8Array[] = [];
  const bobSalts: Uint8Array[] = [];
  for (let i = 0; i < GRADUAL_BITS; i++) {
    aliceSalts.push(r(16));
    bobSalts.push(r(16));
  }
  return { aliceKey, bobKey, aliceSalts, bobSalts };
}

export async function createFxGame(id: ExerciseId, platform: GamePlatform = webPlatform): Promise<StudentGame<FxAnswer>> {
  const ex = EXERCISES[id];
  if (!ex) throw new TypeError('Unknown construction.');
  const seed = platform.randomBytes(GAME_BYTES);
  if (!(seed instanceof Uint8Array) || seed.length !== GAME_BYTES) throw new Error('Random source returned an invalid byte string.');
  const transcript: StudentQuery[] = [];
  let closed = false;
  let started = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error(CLOSED_MESSAGE);
  };
  const noArgs = (a: unknown) => a === undefined || (Array.isArray(a) && a.length === 0);

  // ---------- naive ----------
  if (ex.protocol === 'naive') {
    const p = edParties(streamFrom(seed));
    const sigA = edSign(p.alice.secret, p.contract);
    const sigB = edSign(p.bob.secret, p.contract);
    let aliceHolds: Uint8Array | null = null;
    let sent = false;
    const parseResult = (raw: unknown): FxAnswer => {
      checkOpen();
      if (!started) return fail(new Error(FIRST_MESSAGE));
      const s = typeof raw === 'object' && raw !== null && !Array.isArray(raw) && Object.keys(raw).length === 1 ? (raw as Record<string, unknown>).signature : undefined;
      if (!isHex(s)) return fail(new TypeError(RETURN_SIG_MESSAGE));
      return { signature: s };
    };
    return {
      oracles: Object.freeze({
        receive: async (argument: unknown) => {
          checkOpen();
          if (!noArgs(argument) || started) return fail(new TypeError(NO_ARGS_MESSAGE));
          started = true;
          transcript.push({ method: 'receive', input: '', output: 'Alice’s signature' });
          return { contract: hexOf(p.contract), alicePublicKey: hexOf(p.alice.publicKey), bobPublicKey: hexOf(p.bob.publicKey), aliceSignature: hexOf(sigA), yourSignature: hexOf(sigB) } as unknown as WireValue;
        },
        send: async (argument: unknown) => {
          checkOpen();
          if (!started || sent || !isHex(argument)) return fail(new TypeError(SEND_MESSAGE));
          sent = true;
          const bytes = fromHex(argument);
          const ok = edVerify(p.bob.publicKey, p.contract, bytes);
          if (ok) aliceHolds = bytes;
          transcript.push({ method: 'send', input: `${argument.length / 2} bytes`, output: ok ? 'Alice accepts your signature' : 'Alice rejects it' });
          return { accepted: ok } as unknown as WireValue;
        },
      }),
      parseResult,
      finish: async (answer: FxAnswer) => {
        const a = parseResult(answer) as { signature: string };
        closed = true;
        const got = edVerify(p.alice.publicKey, p.contract, fromHex(a.signature));
        const gave = aliceHolds !== null && edVerify(p.bob.publicKey, p.contract, aliceHolds);
        return outcome(got, gave, transcript, id, { sent: sent ? 1 : 0 });
      },
      dispose: () => {
        closed = true;
      },
    };
  }

  // ---------- gradual ----------
  if (ex.protocol === 'gradual') {
    const g = gradualSetup(seed);
    const n = GRADUAL_BITS;
    const aliceCommit = g.aliceSalts.map((s, j) => bitCommit(j + 1, bitOf(g.aliceKey, j + 1, n), s));
    const bobCommit = g.bobSalts.map((s, j) => bitCommit(j + 1, bitOf(g.bobKey, j + 1, n), s));
    const aliceGot: number[] = [];
    let aliceSent = 0;
    let stopped = false;
    const opening = (i: number) => ({ i, bit: bitOf(g.aliceKey, i, n), salt: hexOf(g.aliceSalts[i - 1]) });
    const parseResult = (raw: unknown): FxAnswer => {
      checkOpen();
      if (!started) return fail(new Error(FIRST_MESSAGE));
      const k = typeof raw === 'object' && raw !== null && !Array.isArray(raw) && Object.keys(raw).length === 1 ? (raw as Record<string, unknown>).key : undefined;
      if (!(typeof k === 'number' && Number.isInteger(k) && k >= 0 && k < 2 ** n)) return fail(new TypeError(RETURN_KEY_MESSAGE));
      return { key: k };
    };
    return {
      oracles: Object.freeze({
        start: async (argument: unknown) => {
          checkOpen();
          if (!noArgs(argument) || started) return fail(new TypeError(NO_ARGS_MESSAGE));
          started = true;
          aliceSent = 1;
          transcript.push({ method: 'start', input: '', output: 'Alice’s bit 1' });
          return {
            bits: n, yourKey: g.bobKey, yourSalts: g.bobSalts.map(hexOf),
            aliceCommitments: ex.committed ? aliceCommit.map(hexOf) : [], yourCommitments: ex.committed ? bobCommit.map(hexOf) : [],
            checked: ex.committed, aliceBit: opening(1),
          } as unknown as WireValue;
        },
        release: async (argument: unknown) => {
          checkOpen();
          const o = argument as Record<string, unknown> | null;
          const valid = started && !stopped && aliceGot.length < aliceSent && typeof o === 'object' && o !== null && !Array.isArray(o)
            && (o.bit === 0 || o.bit === 1) && isHex(o.salt, 32) && Object.keys(o).every((k) => k === 'bit' || k === 'salt');
          if (!valid) return fail(new TypeError(RELEASE_MESSAGE));
          const i = aliceGot.length + 1;
          const bit = o!.bit as number;
          if (ex.committed && hexOf(bitCommit(i, bit, fromHex(o!.salt as string))) !== hexOf(bobCommit[i - 1])) {
            stopped = true;
            transcript.push({ method: 'release', input: `bit ${i} = ${bit}`, output: 'does not match your commitment: Alice stops' });
            return { stopped: true, reason: 'Your bit does not match your commitment.' } as unknown as WireValue;
          }
          aliceGot.push(bit);
          if (aliceSent < n) {
            aliceSent++;
            transcript.push({ method: 'release', input: `bit ${i} = ${bit}`, output: `Alice’s bit ${aliceSent}` });
            return { aliceBit: opening(aliceSent) } as unknown as WireValue;
          }
          stopped = true;
          transcript.push({ method: 'release', input: `bit ${i} = ${bit}`, output: 'Alice has sent every bit' });
          return { done: true } as unknown as WireValue;
        },
      }),
      parseResult,
      finish: async (answer: FxAnswer) => {
        const a = parseResult(answer) as { key: number };
        closed = true;
        const aliceTrue = aliceGot.filter((b, j) => b === bitOf(g.bobKey, j + 1, n)).length;
        const got = a.key === g.aliceKey;
        const ahead = n - aliceTrue >= LEAD_TO_WIN;
        const won = got && ahead;
        return {
          won,
          title: won ? 'Unfair: you hold Alice’s key, she lacks your bits' : 'Not unfair enough',
          detail: `You answered ${a.key}; Alice’s key was ${g.aliceKey}. You received ${aliceSent} of her bits; she holds ${aliceTrue} of your ${n} real bits${got && !ahead ? ' — you needed a lead of two bits' : ''}.`,
          queries: transcript.map((q) => ({ ...q })),
          record: { construction: id, received: aliceSent, aliceRealBits: aliceTrue, rightKey: got },
        };
      },
      dispose: () => {
        closed = true;
      },
    };
  }

  // ---------- optimistic ----------
  const behaviour: TtpBehaviour = ex.colluding ? COLLUDING : { mode: 'honest' };
  const world = makeWorld(streamFrom(seed));
  // You are Bob: your moves are not held to the honest-party rules; Alice's are.
  const x = new Exchange(world, behaviour, { deviating: ['bob'] });
  let tick = 1;
  x.apply({ tick, who: 'alice', act: 'send-ves' });
  let acts = 0;
  const moves: Move[] = [];
  const parseResult = (raw: unknown): FxAnswer => {
    checkOpen();
    if (!started) return fail(new Error(FIRST_MESSAGE));
    const s = typeof raw === 'object' && raw !== null && !Array.isArray(raw) && Object.keys(raw).length === 1 ? (raw as Record<string, unknown>).signature : undefined;
    if (!isHex(s)) return fail(new TypeError(RETURN_SIG_MESSAGE));
    return { signature: s };
  };
  const statement = () => x.lastStatement?.kind ?? null;
  return {
    oracles: Object.freeze({
      start: async (argument: unknown) => {
        checkOpen();
        if (!noArgs(argument) || started) return fail(new TypeError(NO_ARGS_MESSAGE));
        started = true;
        transcript.push({ method: 'start', input: '', output: 'Alice’s escrow VES_A' });
        const v = x.escrows.alice!;
        return {
          contract: hexOf(world.contract), alicePublicKey: hexOf(world.keys.alice.publicKey), bobPublicKey: hexOf(world.keys.bob.publicKey),
          ttpKeys: { g1: hexOf(world.adj.g1Key), g2: hexOf(world.adj.g2Key) }, aliceEscrow: { omega: hexOf(v.omega), mu: hexOf(v.mu) },
        } as unknown as WireValue;
      },
      act: async (argument: unknown) => {
        checkOpen();
        if (!started || acts >= MAX_ACTS || typeof argument !== 'string' || !(MOVES as readonly string[]).includes(argument)) return fail(new TypeError(ACT_MESSAGE));
        acts++;
        const move = argument as Move;
        moves.push(move);
        tick++;
        const st = x.st;
        let reply: Record<string, unknown> = {};
        if (move === 'send-escrow' || move === 'send-bad-escrow') {
          x.apply({ tick, who: 'bob', act: move === 'send-escrow' ? 'send-ves' : 'send-bad-ves' });
          if (st.alice.ves && st.alice.abort === 'none' && !st.alice.sentSig) {
            x.apply({ tick, who: 'alice', act: 'send-sig' });
            reply = { aliceSignature: hexOf(st.bob.holds!) };
          } else if (!st.alice.ves && st.alice.abort === 'none' && !st.alice.sentSig) {
            x.apply({ tick, who: 'alice', act: 'abort' });
            reply = { aborted: true, statement: statement() };
          } else reply = { ignored: true };
        } else if (move === 'send-signature') {
          x.apply({ tick, who: 'bob', act: 'send-sig' });
          reply = { delivered: true };
        } else {
          x.apply({ tick, who: 'bob', act: 'resolve', deposit: move === 'resolve' ? 'valid' : 'junk' });
          reply = { statement: statement(), aliceSignature: statement() === 'resolved' && st.bob.holds ? hexOf(st.bob.holds) : null };
        }
        transcript.push({ method: 'act', input: move, output: Object.keys(reply).join(', ') });
        return reply as unknown as WireValue;
      },
    }),
    parseResult,
    finish: async (answer: FxAnswer) => {
      const a = parseResult(answer) as { signature: string };
      closed = true;
      // Alice finishes by the protocol.
      const st = x.st;
      if (!st.alice.holds) {
        tick++;
        if (st.alice.sentSig) x.apply({ tick, who: 'alice', act: 'resolve' });
        else if (st.alice.abort === 'none') x.apply({ tick, who: 'alice', act: 'abort' });
      }
      const r = x.result();
      const got = blsVerify(world.keys.alice.publicKey, world.contract, safeHex(a.signature));
      return outcome(got, r.aliceHasBobs, transcript, id, { moves: moves.join(' '), ttpMessages: r.ttpReceived });
    },
    dispose: () => {
      closed = true;
    },
  };
}

function safeHex(s: string): Uint8Array {
  try {
    return fromHex(s);
  } catch {
    return new Uint8Array(0);
  }
}

function outcome(got: boolean, gave: boolean, transcript: StudentQuery[], id: ExerciseId, extra: Record<string, string | number>) {
  const won = got && !gave;
  return {
    won,
    title: won ? 'Unfair: you hold Alice’s signature, she holds nothing' : got ? 'Fair: Alice holds yours too' : 'You do not hold Alice’s signature',
    detail: won
      ? 'Your answer verifies as Alice’s signature on the contract, and nothing Alice holds verifies as yours.'
      : got ? 'Your answer verifies as Alice’s signature — and Alice ended holding a valid signature of yours.' : 'Your answer does not verify as Alice’s signature on the contract.',
    queries: transcript.map((q) => ({ ...q })),
    record: { construction: id, gotAlices: got, aliceGotYours: gave, ...extra },
  };
}
