import { describe, expect, it } from 'vitest';
import vectors from './rfc9380-g1-vectors.json';
import { bls12_381 } from '@noble/curves/bls12-381.js';
import {
  _internals, adjudicate, adjudicatorFromBytes, adjudicatorKeyConsistent, badVes, blsKeyFromBytes, blsSign, blsVerify,
  hashToG1, junkSignature, ORDER, popVerify, scalarFrom, vesCreate, vesVerify,
} from './bls';
import { hexOf, utf8 } from './bytes';
import { seededBytes } from '../testing/seeded';

const { G1, G2, Fp12, pairing } = _internals;

describe('hash-to-curve known answers (RFC 9380 Appendix J.9.1)', () => {
  it('all five BLS12381G1_XMD:SHA-256_SSWU_RO_ vectors, including the 517-byte message, give the RFC’s P.x and P.y', () => {
    expect(vectors.vectors.map((v) => v.msg.length)).toEqual([0, 3, 16, 133, 517]);
    for (const v of vectors.vectors) {
      const p = bls12_381.G1.hashToCurve(utf8(v.msg), { DST: vectors.dst }).toAffine();
      expect(p.x.toString(16).padStart(96, '0'), v.msg.slice(0, 8)).toBe(v.Px);
      expect(p.y.toString(16).padStart(96, '0'), v.msg.slice(0, 8)).toBe(v.Py);
    }
  });

  it('the pairing is bilinear: e(aP, bQ) = e(P, Q)^(ab) (an algebraic check independent of any signature code)', () => {
    const a = 0x1234567n, b = 0xabcdefn;
    const left = pairing(G1.BASE.multiply(a), G2.BASE.multiply(b));
    const right = Fp12.pow(pairing(G1.BASE, G2.BASE), a * b);
    expect(Fp12.eql(left, right)).toBe(true);
    expect(Fp12.eql(left, pairing(G1.BASE.multiply(a + 1n), G2.BASE.multiply(b)))).toBe(false);
  });
});

describe('BLS signatures and the BGLS verifiably encrypted signature (§4.4)', () => {
  const rnd = seededBytes(7);
  const alice = blsKeyFromBytes(rnd(48));
  const ttp = adjudicatorFromBytes(rnd(48));
  const m = utf8('contract bytes');

  it('σ = H(M)^x verifies, and its bytes equal H(M) multiplied by x computed directly', () => {
    const sig = blsSign(alice.x, m);
    expect(blsVerify(alice.publicKey, m, sig)).toBe(true);
    expect(hexOf(sig)).toBe(hexOf(hashToG1(m).multiply(alice.x).toBytes(true)));
    expect(blsVerify(alice.publicKey, utf8('other'), sig)).toBe(false);
    expect(blsVerify(blsKeyFromBytes(rnd(48)).publicKey, m, sig)).toBe(false);
  });

  it('keys carry a valid proof of possession; a proof for another key fails', () => {
    const bob = blsKeyFromBytes(rnd(48));
    expect(popVerify(alice.publicKey, alice.pop)).toBe(true);
    expect(popVerify(alice.publicKey, bob.pop)).toBe(false);
  });

  it('the adjudicator’s two keys are the same scalar: e(v′₁, g2) = e(g1, v′); a mismatched pair fails', () => {
    expect(adjudicatorKeyConsistent(ttp.g1Key, ttp.g2Key)).toBe(true);
    expect(adjudicatorKeyConsistent(adjudicatorFromBytes(rnd(48)).g1Key, ttp.g2Key)).toBe(false);
  });

  it('VESigVerify accepts; Adjudicate returns exactly σ = H(M)^x; μ is g1^r and ω − σ is (v′₁)^r (recomputed from r)', () => {
    const rBytes = rnd(48);
    const ves = vesCreate(alice.x, m, ttp.g1Key, rBytes);
    expect(vesVerify(alice.publicKey, m, ttp.g2Key, ves)).toBe(true);
    const r = scalarFrom(rBytes);
    expect(hexOf(ves.mu)).toBe(hexOf(G1.BASE.multiply(r).toBytes(true)));
    const sigma = hashToG1(m).multiply(alice.x);
    expect(hexOf(ves.omega)).toBe(hexOf(sigma.add(G1.BASE.multiply((ttp.x * r) % ORDER)).toBytes(true)));
    const out = adjudicate(ttp, alice.publicKey, m, ves)!;
    expect(hexOf(out)).toBe(hexOf(blsSign(alice.x, m)));
    expect(blsVerify(alice.publicKey, m, out)).toBe(true);
  });

  it('fail closed: a VES under the wrong key, message or adjudicator, a tampered μ, or malformed bytes is rejected and never adjudicated', () => {
    const ves = vesCreate(alice.x, m, ttp.g1Key, rnd(48));
    const other = adjudicatorFromBytes(rnd(48));
    expect(vesVerify(blsKeyFromBytes(rnd(48)).publicKey, m, ttp.g2Key, ves)).toBe(false);
    expect(vesVerify(alice.publicKey, utf8('x'), ttp.g2Key, ves)).toBe(false);
    expect(vesVerify(alice.publicKey, m, other.g2Key, ves)).toBe(false);
    const bad = badVes(alice.x, m, ttp.g1Key, rnd(48));
    expect(vesVerify(alice.publicKey, m, ttp.g2Key, bad)).toBe(false);
    expect(adjudicate(ttp, alice.publicKey, m, bad)).toBeNull();
    expect(vesVerify(alice.publicKey, m, ttp.g2Key, { omega: new Uint8Array(48), mu: ves.mu })).toBe(false);
    expect(vesVerify(alice.publicKey, m, ttp.g2Key, { omega: ves.omega.subarray(1), mu: ves.mu })).toBe(false);
    expect(blsVerify(alice.publicKey, m, junkSignature(rnd(48)))).toBe(false);
  });

  it('without the adjudicator key, ω alone is not a signature: ω fails BLS verification', () => {
    const ves = vesCreate(alice.x, m, ttp.g1Key, rnd(48));
    expect(blsVerify(alice.publicKey, m, ves.omega)).toBe(false);
  });
});
