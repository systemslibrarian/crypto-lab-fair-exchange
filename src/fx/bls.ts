/**
 * BLS signatures on BLS12-381 and the Boneh–Gentry–Lynn–Shacham verifiably encrypted
 * signature (EUROCRYPT 2003, §4.4), for the optimistic exchange.
 *
 * Arithmetic, hash-to-curve (RFC 9380, BLS12381G1_XMD:SHA-256_SSWU_RO_) and the pairing are
 * @noble/curves; the BLS and VES algebra below is this lab's own, written out so each step can
 * be read against the paper. Signatures live in G1 (48-byte compressed points), public keys in
 * G2 (96 bytes): h = H(M) ∈ G1, σ = h^x, v = g2^x, and Verify checks e(σ, g2) = e(h, v).
 * Written additively below: h^x is h.multiply(x), σ·σ' is σ.add(σ').
 *
 * VES (BGLS §4.4), with the adjudicator (the TTP) holding x':
 *   create:     r random; μ = g1^r; σ' = (v'₁)^r; ω = σ·σ'.   The VES is (ω, μ) — ElGamal
 *               encryption of σ under the adjudicator's key.
 *   verify:     e(ω, g2) = e(h, v) · e(μ, v').
 *   adjudicate: check the VES first (BGLS: otherwise the adjudicator can be tricked into
 *               signing arbitrary messages), then σ = ω / μ^{x'}.
 *
 * TYPE-3 ADAPTATION. BGLS assume a computable isomorphism ψ: G2 → G1 and set σ' = ψ(v')^r.
 * BLS12-381 has no efficient ψ, so the adjudicator publishes its key in both groups,
 * v'₁ = g1^{x'} and v' = g2^{x'}, and every party checks e(v'₁, g2) = e(g1, v') before use
 * (adjudicatorKeyConsistent). That is this lab's adaptation, not the paper's text.
 *
 * Keys carry a proof of possession (popProve: H_pop(v)^x), standing in for BGLS's requirement
 * that the adjudicator act only for certified keys whose owner knows the private key.
 *
 * Domain separation tags are this lab's own. EXACT ENCODINGS: signed messages are the bytes
 * given; the proof of possession signs the 96-byte compressed public key.
 */
import { bls12_381 as bls } from '@noble/curves/bls12-381.js';
import { concat } from './bytes';

export const SIG_DST = 'CRYPTO-LAB-FAIR-EXCHANGE-V01-with-BLS12381G1_XMD:SHA-256_SSWU_RO_SIG_';
export const POP_DST = 'CRYPTO-LAB-FAIR-EXCHANGE-V01-with-BLS12381G1_XMD:SHA-256_SSWU_RO_POP_';
export const REQ_DST = 'CRYPTO-LAB-FAIR-EXCHANGE-V01-with-BLS12381G1_XMD:SHA-256_SSWU_RO_REQ_';

const G1 = bls.G1.Point;
const G2 = bls.G2.Point;
type P1 = InstanceType<typeof G1>;
type P2 = InstanceType<typeof G2>;
const Fp12 = bls.fields.Fp12;
export const ORDER: bigint = bls.fields.Fr.ORDER;

export const G1_BYTES = 48;
export const G2_BYTES = 96;

export interface BlsKey {
  readonly x: bigint;
  /** v = g2^x, 96 bytes compressed. */
  readonly publicKey: Uint8Array;
  /** H_pop(v)^x, 48 bytes. */
  readonly pop: Uint8Array;
}

export interface AdjudicatorKey {
  readonly x: bigint;
  /** v' = g2^{x'} (96 bytes). */
  readonly g2Key: Uint8Array;
  /** v'₁ = g1^{x'} (48 bytes), the type-3 stand-in for ψ(v'). */
  readonly g1Key: Uint8Array;
}

export interface Ves {
  /** ω = σ · (v'₁)^r, 48 bytes. */
  readonly omega: Uint8Array;
  /** μ = g1^r, 48 bytes. */
  readonly mu: Uint8Array;
}

/** A scalar in [1, r − 1] from 48 random bytes (bias below 2^-128). */
export function scalarFrom(bytes: Uint8Array): bigint {
  if (bytes.length !== 48) throw new TypeError('A scalar is drawn from 48 bytes.');
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return (n % (ORDER - 1n)) + 1n;
}

const h1 = (m: Uint8Array, dst: string): P1 => G1.fromAffine(bls.G1.hashToCurve(m, { DST: dst }).toAffine());

/** H(M) ∈ G1 under the signature tag. */
export const hashToG1 = (m: Uint8Array): P1 => h1(m, SIG_DST);

/** Decode a compressed point; anything malformed, off-curve, outside the subgroup or at infinity is null. */
function g1(bytes: Uint8Array): P1 | null {
  if (!(bytes instanceof Uint8Array) || bytes.length !== G1_BYTES) return null;
  try {
    const p = G1.fromBytes(bytes);
    p.assertValidity();
    return p.is0() ? null : p;
  } catch {
    return null;
  }
}
function g2(bytes: Uint8Array): P2 | null {
  if (!(bytes instanceof Uint8Array) || bytes.length !== G2_BYTES) return null;
  try {
    const p = G2.fromBytes(bytes);
    p.assertValidity();
    return p.is0() ? null : p;
  } catch {
    return null;
  }
}

const e = (p: P1, q: P2) => bls.pairing(p, q);
const enc1 = (p: P1): Uint8Array => p.toBytes(true);
const enc2 = (p: P2): Uint8Array => p.toBytes(true);

export function blsKeyFromBytes(bytes: Uint8Array): BlsKey {
  const x = scalarFrom(bytes);
  const publicKey = enc2(G2.BASE.multiply(x));
  return { x, publicKey, pop: enc1(h1(publicKey, POP_DST).multiply(x)) };
}

export function adjudicatorFromBytes(bytes: Uint8Array): AdjudicatorKey {
  const x = scalarFrom(bytes);
  return { x, g2Key: enc2(G2.BASE.multiply(x)), g1Key: enc1(G1.BASE.multiply(x)) };
}

/** σ = H(M)^x. */
export function blsSign(x: bigint, m: Uint8Array): Uint8Array {
  return enc1(hashToG1(m).multiply(x));
}

/** e(σ, g2) = e(H(M), v). */
export function blsVerify(publicKey: Uint8Array, m: Uint8Array, sig: Uint8Array): boolean {
  const v = g2(publicKey);
  const s = g1(sig);
  if (!v || !s) return false;
  return Fp12.eql(e(s, G2.BASE), e(hashToG1(m), v));
}

/** A request signature (abort / resolve requests to the TTP), under its own tag. */
export function blsSignRequest(x: bigint, m: Uint8Array): Uint8Array {
  return enc1(h1(m, REQ_DST).multiply(x));
}
export function blsVerifyRequest(publicKey: Uint8Array, m: Uint8Array, sig: Uint8Array): boolean {
  const v = g2(publicKey);
  const s = g1(sig);
  if (!v || !s) return false;
  return Fp12.eql(e(s, G2.BASE), e(h1(m, REQ_DST), v));
}

/** Proof of possession: e(pop, g2) = e(H_pop(v), v). */
export function popVerify(publicKey: Uint8Array, pop: Uint8Array): boolean {
  const v = g2(publicKey);
  const s = g1(pop);
  if (!v || !s) return false;
  return Fp12.eql(e(s, G2.BASE), e(h1(publicKey, POP_DST), v));
}

/** The type-3 check: e(v'₁, g2) = e(g1, v'). */
export function adjudicatorKeyConsistent(g1Key: Uint8Array, g2Key: Uint8Array): boolean {
  const a = g1(g1Key);
  const b = g2(g2Key);
  if (!a || !b) return false;
  return Fp12.eql(e(a, G2.BASE), e(G1.BASE, b));
}

/** VESigCreate: ω = H(M)^x · (v'₁)^r, μ = g1^r. */
export function vesCreate(x: bigint, m: Uint8Array, adjG1Key: Uint8Array, rBytes: Uint8Array): Ves {
  const v1 = g1(adjG1Key);
  if (!v1) throw new TypeError('The adjudicator’s G1 key is not a valid point.');
  const r = scalarFrom(rBytes);
  const sigma = hashToG1(m).multiply(x);
  return { omega: enc1(sigma.add(v1.multiply(r))), mu: enc1(G1.BASE.multiply(r)) };
}

/** VESigVerify: e(ω, g2) = e(H(M), v) · e(μ, v'). */
export function vesVerify(publicKey: Uint8Array, m: Uint8Array, adjG2Key: Uint8Array, ves: Ves): boolean {
  const v = g2(publicKey);
  const vp = g2(adjG2Key);
  const omega = g1(ves.omega);
  const mu = g1(ves.mu);
  if (!v || !vp || !omega || !mu) return false;
  const right = Fp12.mul(e(hashToG1(m), v), e(mu, vp));
  return Fp12.eql(e(omega, G2.BASE), right);
}

/** Adjudicate: validate, then σ = ω / μ^{x'}. Returns null for an invalid VES. */
export function adjudicate(adj: AdjudicatorKey, publicKey: Uint8Array, m: Uint8Array, ves: Ves): Uint8Array | null {
  if (!vesVerify(publicKey, m, adj.g2Key, ves)) return null;
  const omega = g1(ves.omega)!;
  const mu = g1(ves.mu)!;
  return enc1(omega.subtract(mu.multiply(adj.x)));
}

/** A VES that fails the pairing check (the wrong r in ω): what a cheater's "escrow" might be. */
export function badVes(x: bigint, m: Uint8Array, adjG1Key: Uint8Array, rBytes: Uint8Array): Ves {
  const good = vesCreate(x, m, adjG1Key, rBytes);
  const mu = g1(good.mu)!;
  return { omega: good.omega, mu: enc1(mu.add(G1.BASE)) };
}

/** 48 bytes that decode to a valid G1 point but are not anyone's signature (a junk deposit). */
export function junkSignature(rBytes: Uint8Array): Uint8Array {
  return enc1(G1.BASE.multiply(scalarFrom(rBytes)));
}

/** For tests: the raw point operations, so an independent check can recompute pairings. */
export const _internals = { G1, G2, Fp12, pairing: e, concat };
