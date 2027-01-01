/**
 * Exhibit 01 — the naive swap. Each party holds an Ed25519 signature on one contract and
 * sends it to the other. Whoever sends second can verify what arrived and walk away.
 *
 * EXACT ENCODING of the signed contract (Ed25519):
 *   "crypto-lab-fair-exchange/contract/ed25519/v1" 0x00 ‖ txid (16 bytes) ‖ Alice's key (32)
 *   ‖ Bob's key (32) ‖ UTF-8 contract text.
 */
import { concat, labelled, type RandomBytes, utf8, webRandom } from './bytes';
import { edKeyFromSeed, edSign, edVerify, type EdKey } from './ed25519';
import { check, CONTRACT_TEXT, type CheckRow } from './types';

export const ED_CONTRACT_LABEL = 'crypto-lab-fair-exchange/contract/ed25519/v1';

export interface EdParties {
  readonly txid: Uint8Array;
  readonly alice: EdKey;
  readonly bob: EdKey;
  readonly contract: Uint8Array;
}

export function edContract(txid: Uint8Array, alicePk: Uint8Array, bobPk: Uint8Array, text = CONTRACT_TEXT): Uint8Array {
  if (txid.length !== 16) throw new RangeError('A transaction id is 16 bytes.');
  return concat(labelled(ED_CONTRACT_LABEL), txid, alicePk, bobPk, utf8(text));
}

export function edParties(random: RandomBytes = webRandom): EdParties {
  const txid = random(16);
  const alice = edKeyFromSeed(random(32));
  const bob = edKeyFromSeed(random(32));
  return { txid, alice, bob, contract: edContract(txid, alice.publicKey, bob.publicKey) };
}

export type Who = 'alice' | 'bob';
export interface NaiveStep { readonly from: Who; readonly to: Who; readonly what: string; readonly signature: Uint8Array | null; readonly check: CheckRow | null }
export interface NaiveRun {
  readonly parties: EdParties;
  readonly first: Who;
  readonly secondSends: boolean;
  readonly steps: readonly NaiveStep[];
  /** What each party ends holding (the other's signature), or null. */
  readonly aliceHolds: Uint8Array | null;
  readonly bobHolds: Uint8Array | null;
  /** Computed by verifying what each holds under the other's key. */
  readonly aliceHasBobs: boolean;
  readonly bobHasAlices: boolean;
  readonly fair: boolean;
}

/** Run the swap: `first` sends its signature; the second sends back only if `secondSends`. */
export function runNaive(first: Who, secondSends: boolean, parties: EdParties = edParties()): NaiveRun {
  const second: Who = first === 'alice' ? 'bob' : 'alice';
  const key = (w: Who) => (w === 'alice' ? parties.alice : parties.bob);
  const name = (w: Who) => (w === 'alice' ? 'Alice' : 'Bob');
  const held: Record<Who, Uint8Array | null> = { alice: null, bob: null };
  const steps: NaiveStep[] = [];
  const send = (from: Who): void => {
    const to: Who = from === 'alice' ? 'bob' : 'alice';
    const sig = edSign(key(from).secret, parties.contract);
    const ok = edVerify(key(from).publicKey, parties.contract, sig);
    held[to] = ok ? sig : null;
    steps.push({ from, to, what: `${name(from)} sends her signature`.replace('Bob sends her', 'Bob sends his'), signature: sig, check: check(`${to}-verifies`, `${name(to)} verifies ${name(from)}’s Ed25519 signature on the contract`, ok) });
  };
  send(first);
  if (secondSends) send(second);
  else steps.push({ from: second, to: first, what: `${name(second)} verifies, keeps the signature, and walks away`, signature: null, check: null });
  const aliceHasBobs = held.alice !== null && edVerify(parties.bob.publicKey, parties.contract, held.alice);
  const bobHasAlices = held.bob !== null && edVerify(parties.alice.publicKey, parties.contract, held.bob);
  return { parties, first, secondSends, steps, aliceHolds: held.alice, bobHolds: held.bob, aliceHasBobs, bobHasAlices, fair: aliceHasBobs === bobHasAlices };
}
