/**
 * Exhibit 02 — gradual release, after Even, Goldreich and Lempel (CRYPTO '82), step (4):
 * each party's signature is encrypted under a key, and the keys are then disclosed one bit
 * at a time, alternately. Whoever stops first is ahead by at most one bit (EGL §5).
 *
 * This page's simplifications, declared: one key per party (EGL use n keys and oblivious
 * transfer, so a cheater is caught with high probability); each key bit is checked against a
 * salted SHA-256 commitment sent up front (EGL check bits against the keys half-received by
 * oblivious transfer); and the keys are toy-sized so the remaining search can run on the page.
 *
 * EXACT ENCODINGS (k is the key as a 4-byte big-endian integer; i and b one byte each):
 *   key stream  SHA-512("crypto-lab-fair-exchange/gradual/pad/v1" 0x00 ‖ k)   — 64 bytes, XORed with the signature
 *   check tag   SHA-256("crypto-lab-fair-exchange/gradual/tag/v1" 0x00 ‖ k)   — public; a key guess is right iff it matches
 *   bit i       SHA-256("crypto-lab-fair-exchange/gradual/bit/v1" 0x00 ‖ i ‖ b ‖ salt16)
 * Bits are released most significant first; Alice sends bit i, then Bob sends his bit i.
 *
 * WHAT THE COMMITMENTS DO NOT CHECK (review F3, 2027-01-01). A commitment binds each released bit
 * to the key the sender committed to. Nothing here checks that this key is the one the locked
 * signature is encrypted under: an honest sender makes the lock, tag and commitments together, a
 * malicious one need not. `lockMismatched` is that sender — commitments and check tag for one key,
 * the signature encrypted under another. Every commitment check passes and the search finds the
 * committed key, but what it decrypts is not a signature. So the one-bit lead is conditional on a
 * consistent lock, valid commitments and equal search power; EGL's oblivious transfer (or a proof
 * that the lock is well formed) is what this page leaves out.
 */
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { concat, equalBytes, labelled, type RandomBytes, u32, webRandom } from './bytes';
import { edSign, edVerify } from './ed25519';
import { edParties, type EdParties } from './naive';
import { check, type CheckRow } from './types';

export const PAD_LABEL = 'crypto-lab-fair-exchange/gradual/pad/v1';
export const TAG_LABEL = 'crypto-lab-fair-exchange/gradual/tag/v1';
export const BIT_LABEL = 'crypto-lab-fair-exchange/gradual/bit/v1';
/** Key length on the page. */
export const GR_BITS = 24;
/** Searches longer than 2^SEARCH_CAP candidates are counted, not run. */
export const SEARCH_CAP = 16;

export const keyStream = (k: number): Uint8Array => sha512(concat(labelled(PAD_LABEL), u32(k)));
export const checkTag = (k: number): Uint8Array => sha256(concat(labelled(TAG_LABEL), u32(k)));
export const bitCommit = (i: number, b: number, salt: Uint8Array): Uint8Array => sha256(concat(labelled(BIT_LABEL), Uint8Array.of(i, b), salt));
export const xor = (a: Uint8Array, b: Uint8Array): Uint8Array => Uint8Array.from(a, (x, i) => x ^ b[i]);

/** Bit i (1-based, most significant first) of an n-bit key. */
export const bitOf = (k: number, i: number, n: number): number => (k >>> (n - i)) & 1;

export interface Locked {
  /** The key the ciphertext is encrypted under. */
  readonly key: number;
  /** The key the check tag and the bit commitments are for — equal to `key` for an honest lock. */
  readonly committedKey: number;
  readonly ciphertext: Uint8Array;
  readonly tag: Uint8Array;
  readonly salts: readonly Uint8Array[];
  readonly commitments: readonly Uint8Array[];
}

const drawKey = (random: RandomBytes, n: number): number => {
  const kb = random(4);
  return (((kb[0] << 24) | (kb[1] << 16) | (kb[2] << 8) | kb[3]) >>> 0) % 2 ** n;
};

function build(signature: Uint8Array, n: number, key: number, committedKey: number, random: RandomBytes): Locked {
  const salts = Array.from({ length: n }, () => random(16));
  return {
    key, committedKey,
    ciphertext: xor(signature, keyStream(key)),
    tag: checkTag(committedKey),
    salts,
    commitments: salts.map((s, j) => bitCommit(j + 1, bitOf(committedKey, j + 1, n), s)),
  };
}

export function lock(signature: Uint8Array, n: number, random: RandomBytes): Locked {
  const key = drawKey(random, n);
  return build(signature, n, key, key, random);
}

/**
 * A malicious lock (review F3): the check tag and every bit commitment are for one key, the
 * signature is encrypted under a different one. Each piece is well formed on its own.
 */
export function lockMismatched(signature: Uint8Array, n: number, random: RandomBytes): Locked {
  const committedKey = drawKey(random, n);
  const drawn = drawKey(random, n);
  const key = drawn === committedKey ? drawn ^ 1 : drawn;
  return build(signature, n, key, committedKey, random);
}

/** Whether a lock's committed key opens it to a signature valid under `ownerPk` — what no check in the release can see. */
export const lockLinked = (l: Locked, ownerPk: Uint8Array, contract: Uint8Array): boolean => edVerify(ownerPk, contract, xor(l.ciphertext, keyStream(l.committedKey)));

export interface Opening { readonly i: number; readonly bit: number; readonly salt: Uint8Array }

export interface Search {
  readonly missing: number;
  /** 2^missing: every candidate for the missing bits. */
  readonly worstCase: number;
  readonly ran: boolean;
  readonly tried: number;
  readonly found: number | null;
  /** The decrypted signature verified under its owner's key (only when found). */
  readonly holds: boolean;
}

/** Search the missing low bits after the known high bits, against the public check tag. */
export function search(known: readonly number[], n: number, target: Locked, ownerPk: Uint8Array, contract: Uint8Array, cap = SEARCH_CAP): Search {
  const missing = n - known.length;
  const worstCase = 2 ** missing;
  if (missing > cap) return { missing, worstCase, ran: false, tried: 0, found: null, holds: false };
  const prefix = known.reduce((acc, b) => acc * 2 + b, 0) * worstCase;
  let tried = 0;
  for (let s = 0; s < worstCase; s++) {
    tried++;
    const k = prefix + s;
    if (equalBytes(checkTag(k), target.tag)) {
      const sig = xor(target.ciphertext, keyStream(k));
      return { missing, worstCase, ran: true, tried, found: k, holds: edVerify(ownerPk, contract, sig) };
    }
  }
  return { missing, worstCase, ran: true, tried, found: null, holds: false };
}

export interface GradualOptions {
  readonly n?: number;
  /** Bob stops after receiving this many of Alice's bits; null = he completes honestly. */
  readonly stopAfter: number | null;
  /** Alice checks each of Bob's bits against his commitment. */
  readonly committed: boolean;
  /** Bob sends the complement of each of his bits. */
  readonly bobLies: boolean;
  /** Review F3: Bob's lock is under a different key from the one his tag and commitments are for. */
  readonly bobMismatched?: boolean;
  readonly cap?: number;
}

export interface GradualRun {
  readonly n: number;
  readonly parties: EdParties;
  readonly aliceLock: Locked;
  readonly bobLock: Locked;
  /** Bits each side received, in order (Bob's are as sent, true or not). */
  readonly bobReceived: readonly number[];
  readonly aliceReceived: readonly number[];
  /** How many of the bits Alice received are Bob's real bits, in place. */
  readonly aliceTrueBits: number;
  readonly aliceStoppedOnBadBit: boolean;
  readonly checks: readonly CheckRow[];
  readonly bobSearch: Search;
  readonly aliceSearch: Search;
  /** Bob's real-bit lead over Alice (real = bits of the key that opens his lock). */
  readonly lead: number;
  /** Bob's committed key opens his lock to his valid signature (false only for a mismatched lock). */
  readonly bobLockLinked: boolean;
}

export function runGradual(opts: GradualOptions, parties: EdParties = edParties(), random: RandomBytes = webRandom): GradualRun {
  const n = opts.n ?? GR_BITS;
  const stop = opts.stopAfter;
  if (stop !== null && (!Number.isInteger(stop) || stop < 0 || stop > n)) throw new RangeError(`stopAfter must be 0 to ${n}`);
  const sigA = edSign(parties.alice.secret, parties.contract);
  const sigB = edSign(parties.bob.secret, parties.contract);
  const aliceLock = lock(sigA, n, random);
  const bobLock = opts.bobMismatched ? lockMismatched(sigB, n, random) : lock(sigB, n, random);
  const bobReceived: number[] = [];
  const aliceReceived: number[] = [];
  const checks: CheckRow[] = [];
  let aliceStoppedOnBadBit = false;
  // Alice sends bit i first; Bob answers with his bit i. Bob stopping after k bits has sent k − 1.
  for (let i = 1; i <= n && stop !== 0; i++) {
    const a: Opening = { i, bit: bitOf(aliceLock.key, i, n), salt: aliceLock.salts[i - 1] };
    const aOk = equalBytes(bitCommit(a.i, a.bit, a.salt), aliceLock.commitments[i - 1]);
    checks.push(check(`bob-checks-${i}`, `Bob checks Alice’s bit ${i} against her commitment`, aOk));
    bobReceived.push(a.bit);
    if (stop !== null && i >= stop) break;
    // Bob releases the bits he committed to (for an honest lock, the key's own bits).
    const real = bitOf(bobLock.committedKey, i, n);
    const b: Opening = { i, bit: opts.bobLies ? 1 - real : real, salt: bobLock.salts[i - 1] };
    if (opts.committed) {
      const bOk = equalBytes(bitCommit(b.i, b.bit, b.salt), bobLock.commitments[i - 1]);
      checks.push(check(`alice-checks-${i}`, `Alice checks Bob’s bit ${i} against his commitment`, bOk));
      if (!bOk) {
        aliceStoppedOnBadBit = true;
        break;
      }
    }
    aliceReceived.push(b.bit);
  }
  const aliceTrueBits = aliceReceived.filter((b, j) => b === bitOf(bobLock.key, j + 1, n)).length;
  const bobSearch = search(bobReceived, n, aliceLock, parties.alice.publicKey, parties.contract, opts.cap);
  const aliceSearch = search(aliceReceived, n, bobLock, parties.bob.publicKey, parties.contract, opts.cap);
  return {
    n, parties, aliceLock, bobLock, bobReceived, aliceReceived, aliceTrueBits, aliceStoppedOnBadBit, checks,
    bobSearch, aliceSearch, lead: bobReceived.length - aliceTrueBits,
    bobLockLinked: lockLinked(bobLock, parties.bob.publicKey, parties.contract),
  };
}
